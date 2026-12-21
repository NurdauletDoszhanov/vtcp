package tnr

import (
	"context"
	"errors"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
)

// Sampler fetches the severity scores the checker needs for a step: the
// pre-mutation baseline and the post-mutation samples (telemetry newer than
// the mutation completion plus pipeline lag).
type Sampler func(ctx context.Context, step StepCheck) (baseline, samples []oracle.SeverityScore, err error)

// CheckerOracle adapts pkg/oracle.Checker to the engine's Oracle hook:
// CheckNonRegression decides, and the audit pre_mu/post_mu are the baseline
// mean and the newest sample's mu. Sampler errors fail closed.
type CheckerOracle struct {
	Checker *oracle.Checker
	Sample  Sampler
}

// Check implements Oracle.
func (o CheckerOracle) Check(ctx context.Context, step StepCheck) (OracleReading, error) {
	if o.Checker == nil || o.Sample == nil {
		return OracleReading{}, errors.New("tnr: CheckerOracle needs a checker and a sampler")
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
