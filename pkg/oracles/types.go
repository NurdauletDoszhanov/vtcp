package oracles

import (
	"context"
	"errors"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
)

// ExecRequest identifies one mutation step for oracle baseline capture.
type ExecRequest struct {
	TxID         string
	StepK        int
	Tool         string
	Args         map[string]any
	ResourceKey  string
	FencingToken int64
	Compensation bool
}

// StepCheck identifies the step an oracle must evaluate.
type StepCheck struct {
	TxID        string
	StepK       int
	Tool        string
	ResourceKey string
}

// OracleReading holds the severity values mu before and after a mutation.
type OracleReading struct {
	PreMu  float64
	PostMu float64
}

// Oracle is the post-mutation non-regression evaluation hook.
type Oracle interface {
	Check(ctx context.Context, step StepCheck) (OracleReading, error)
}

// OracleFunc adapts a function to Oracle.
type OracleFunc func(ctx context.Context, step StepCheck) (OracleReading, error)

// Check implements Oracle.
func (f OracleFunc) Check(ctx context.Context, s StepCheck) (OracleReading, error) {
	return f(ctx, s)
}

// Sampler fetches pre-mutation baseline scores and post-mutation samples.
type Sampler func(ctx context.Context, step StepCheck) (baseline, samples []oracle.SeverityScore, err error)

// CheckerOracle adapts pkg/oracle.Checker to the Oracle interface.
type CheckerOracle struct {
	Checker *oracle.Checker
	Sample  Sampler
}

// Check implements Oracle.
func (o CheckerOracle) Check(ctx context.Context, step StepCheck) (OracleReading, error) {
	if o.Checker == nil || o.Sample == nil {
		return OracleReading{}, errors.New("oracles: CheckerOracle needs a checker and a sampler")
	}
	baseline, samples, err := o.Sample(ctx, step)
	if err != nil {
		return OracleReading{}, err
	}
	if err := o.Checker.CheckNonRegression(baseline, samples); err != nil {
		return OracleReading{}, err
	}
	var sum float64
	for _, b := range baseline {
		sum += b.Mu
	}
	newest := samples[0]
	for _, s := range samples {
		if s.TelemetryTS.After(newest.TelemetryTS) {
			newest = s
		}
	}
	return OracleReading{PreMu: sum / float64(len(baseline)), PostMu: newest.Mu}, nil
}
