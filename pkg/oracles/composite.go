package oracles

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
	"github.com/NurdauletDoszhanov/vtcp/pkg/tnr"
)

// Evaluator is implemented by oracles that return structured Verdicts
// distinguishing verified, inconclusive (missing evidence), and regressed.
type Evaluator interface {
	Evaluate(ctx context.Context, step tnr.StepCheck, opts EvalOptions) (Verdict, error)
}

var (
	_ tnr.Oracle = (*Composite)(nil)
	_ Lifecycle  = (*Composite)(nil)
)

type afterRecorder interface {
	After(txID string, stepK int, completedAt time.Time)
}

// Composite combines Kubernetes workload health checks with an optional
// telemetry oracle (such as *PromOracle). Both must pass for a step to commit.
type Composite struct {
	K8s       *K8sHealth
	Telemetry tnr.Oracle
}

// NewComposite constructs a Composite oracle requiring a non-nil K8sHealth
// oracle and an optional telemetry oracle (nil disables telemetry checks).
func NewComposite(k8s *K8sHealth, telemetry tnr.Oracle) (*Composite, error) {
	if k8s == nil {
		return nil, fmt.Errorf("%w: Composite requires non-nil K8sHealth oracle", oracle.ErrInvalidInput)
	}
	if isNilOracle(telemetry) {
		telemetry = nil
	}
	return &Composite{K8s: k8s, Telemetry: telemetry}, nil
}

// Before captures pre-mutation snapshots for both K8sHealth and Telemetry (if
// it implements Lifecycle). If Telemetry.Before fails, the K8sHealth snapshot
// for that step is rolled back without disturbing earlier steps in txID.
func (c *Composite) Before(ctx context.Context, req tnr.ExecRequest) error {
	if c == nil || c.K8s == nil {
		return fmt.Errorf("%w: uninitialized Composite oracle", oracle.ErrInvalidInput)
	}
	if err := c.K8s.Before(ctx, req); err != nil {
		return err
	}
	if !isNilOracle(c.Telemetry) {
		if lc, ok := c.Telemetry.(Lifecycle); ok {
			if err := lc.Before(ctx, req); err != nil {
				c.K8s.forgetStep(req.TxID, req.StepK)
				return err
			}
		}
	}
	return nil
}

// After forwards mutation completion timestamps to Telemetry if supported.
func (c *Composite) After(txID string, stepK int, completedAt time.Time) {
	if c == nil || isNilOracle(c.Telemetry) {
		return
	}
	if ar, ok := c.Telemetry.(afterRecorder); ok {
		ar.After(txID, stepK, completedAt)
	}
}

// Forget releases all transaction snapshots held by K8sHealth and Telemetry.
func (c *Composite) Forget(txID string) {
	if c == nil {
		return
	}
	if c.K8s != nil {
		c.K8s.Forget(txID)
	}
	if !isNilOracle(c.Telemetry) {
		if lc, ok := c.Telemetry.(Lifecycle); ok {
			lc.Forget(txID)
		}
	}
}

// Check evaluates K8sHealth first, then Telemetry (if configured). Any error or
// non-finite/negative reading from either oracle fails closed.
func (c *Composite) Check(ctx context.Context, step tnr.StepCheck) (tnr.OracleReading, error) {
	if c == nil || c.K8s == nil {
		return tnr.OracleReading{}, fmt.Errorf("%w: uninitialized Composite oracle", oracle.ErrInvalidInput)
	}

	k8sReading, kerr := c.K8s.Check(ctx, step)
	k8sValid := finiteNonNeg(k8sReading.PreMu) && finiteNonNeg(k8sReading.PostMu)
	if kerr != nil {
		if !k8sValid {
			k8sReading = tnr.OracleReading{}
		}
		return k8sReading, kerr
	}
	if !k8sValid {
		return tnr.OracleReading{}, fmt.Errorf("%w: k8s oracle returned invalid mu (%v, %v)", oracle.ErrInvalidInput, k8sReading.PreMu, k8sReading.PostMu)
	}

	if isNilOracle(c.Telemetry) {
		return k8sReading, nil
	}

	telReading, terr := c.Telemetry.Check(ctx, step)
	telValid := finiteNonNeg(telReading.PreMu) && finiteNonNeg(telReading.PostMu)
	if terr != nil {
		if telValid {
			return tnr.OracleReading{
				PreMu:  max(k8sReading.PreMu, telReading.PreMu),
				PostMu: max(k8sReading.PostMu, telReading.PostMu),
			}, terr
		}
		return k8sReading, terr
	}
	if !telValid {
		return tnr.OracleReading{}, fmt.Errorf("%w: telemetry oracle returned invalid mu (%v, %v)", oracle.ErrInvalidInput, telReading.PreMu, telReading.PostMu)
	}

	return tnr.OracleReading{
		PreMu:  max(k8sReading.PreMu, telReading.PreMu),
		PostMu: max(k8sReading.PostMu, telReading.PostMu),
	}, nil
}

// Evaluate combines K8sHealth and optional Telemetry structured verdicts with
// strict precedence: VerdictRegressed > VerdictInconclusive > VerdictVerified.
func (c *Composite) Evaluate(ctx context.Context, step tnr.StepCheck, opts EvalOptions) (Verdict, error) {
	if c == nil || c.K8s == nil {
		return Verdict{}, fmt.Errorf("%w: uninitialized Composite oracle", oracle.ErrInvalidInput)
	}

	k8sV, err := c.K8s.Evaluate(ctx, step, opts)
	if err != nil {
		return Verdict{}, err
	}
	if k8sV.Status == VerdictRegressed {
		return k8sV, nil
	}
	if isNilOracle(c.Telemetry) {
		return k8sV, nil
	}

	telOpts := opts
	if telOpts.Mode == "" {
		telOpts.Mode = k8sV.Mode
	}

	var telV Verdict
	if ev, ok := c.Telemetry.(Evaluator); ok {
		telV, err = ev.Evaluate(ctx, step, telOpts)
		if err != nil {
			return Verdict{}, err
		}
	} else {
		reading, terr := c.Telemetry.Check(ctx, step)
		switch {
		case errors.Is(terr, ErrNoTelemetry), errors.Is(terr, oracle.ErrStaleTelemetry):
			telV = Verdict{Status: VerdictInconclusive, Mode: telOpts.Mode, PreMu: reading.PreMu, PostMu: reading.PostMu, Reason: terr.Error(), Evidence: []string{terr.Error()}}
		case errors.Is(terr, oracle.ErrRegression), errors.Is(terr, oracle.ErrHardViolation):
			telV = Verdict{Status: VerdictRegressed, Mode: telOpts.Mode, PreMu: reading.PreMu, PostMu: reading.PostMu, Reason: terr.Error(), Evidence: []string{terr.Error()}}
		case terr != nil:
			return Verdict{}, terr
		default:
			telV = Verdict{Status: VerdictVerified, Mode: telOpts.Mode, PreMu: reading.PreMu, PostMu: reading.PostMu, Reason: "telemetry check passed"}
		}
	}

	merged := Verdict{
		Mode:     k8sV.Mode,
		PreMu:    max(k8sV.PreMu, telV.PreMu),
		PostMu:   max(k8sV.PostMu, telV.PostMu),
		Evidence: append(append([]string(nil), k8sV.Evidence...), telV.Evidence...),
	}
	switch {
	case telV.Status == VerdictRegressed:
		merged.Status = VerdictRegressed
		merged.Reason = telV.Reason
	case k8sV.Status == VerdictInconclusive || telV.Status == VerdictInconclusive:
		merged.Status = VerdictInconclusive
		if telV.Status == VerdictInconclusive {
			merged.Reason = telV.Reason
		} else {
			merged.Reason = k8sV.Reason
		}
	default:
		merged.Status = VerdictVerified
		merged.Reason = k8sV.Reason + "; " + telV.Reason
	}
	return merged, nil
}

func isNilOracle(o tnr.Oracle) bool {
	if o == nil {
		return true
	}
	v := reflect.ValueOf(o)
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}
