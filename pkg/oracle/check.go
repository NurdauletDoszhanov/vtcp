package oracle

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// Sentinel errors. All of them mean "do not proceed" (fail closed).
var (
	ErrStaleTelemetry = errors.New("oracle: telemetry older than mutation_completed_at + pipeline_lag")
	ErrInvalidInput   = errors.New("oracle: invalid input")
	ErrHardViolation  = errors.New("oracle: hard violation")
	ErrRegression     = errors.New("oracle: severity regression on consecutive checks")
)

// SeverityScore is one calibrated observation of mu(s) plus the hard-cutoff
// signals taken at the same instant.
type SeverityScore struct {
	Mu                  float64   `json:"mu"`                              // composite severity mu(s)
	Error5xxRate        float64   `json:"error_5xx_rate"`                  // fraction of 5xx responses, 0..1
	MemFullStall        float64   `json:"mem_full_stall"`                  // memory psi.full stall fraction 0..1; hard cutoff
	IOFullStall         float64   `json:"io_full_stall"`                   // io psi.full stall fraction 0..1; hard cutoff
	CPUSomeStall        float64   `json:"cpu_some_stall"`                  // cpu psi.some stall fraction 0..1; soft, informational input for Mu only
	TelemetryTS         time.Time `json:"telemetry_ts,omitzero"`           // timestamp of the newest telemetry behind this score
	MutationCompletedAt time.Time `json:"mutation_completed_at,omitzero"`  // when the mutation under evaluation finished (post-mutation samples)
}

// Config tunes CheckNonRegression.
type Config struct {
	// Epsilon, if non-nil, is the absolute deadband. Otherwise
	// EpsilonSigmas * sigma(baseline) is used.
	Epsilon *float64
	// EpsilonSigmas is the sigma multiplier when Epsilon is nil (default 2.5).
	EpsilonSigmas float64
	// Max5xxRate: a sample with Error5xxRate strictly above it is a hard violation.
	Max5xxRate float64
	// MaxMemFullStall / MaxIOFullStall: strictly-above trips the hard cutoff
	// (default 0.0: any memory/io full stall). CPU pressure never does.
	MaxMemFullStall, MaxIOFullStall float64
	// PipelineLag is the telemetry pipeline delay added to the watermark.
	PipelineLag time.Duration
	// Consecutive is the number of consecutive exceeding samples that fail (default 2).
	Consecutive int
	// KillSwitch, if set and tripped, makes every check fail closed.
	KillSwitch *KillSwitch
}

// DefaultConfig: eps = 2.5 sigma, 2 consecutive checks, 5% 5xx cutoff, 30s lag.
func DefaultConfig() Config {
	return Config{EpsilonSigmas: 2.5, Max5xxRate: 0.05, PipelineLag: 30 * time.Second, Consecutive: 2}
}

// CheckNonRegression applies DefaultConfig.
func CheckNonRegression(baseline, samples []SeverityScore) error {
	return NewChecker(DefaultConfig()).CheckNonRegression(baseline, samples)
}

// Checker evaluates non-regression with a fixed Config.
type Checker struct{ cfg Config }

// NewChecker returns a Checker; zero Consecutive becomes 2, zero EpsilonSigmas 2.5.
func NewChecker(cfg Config) *Checker {
	if cfg.Consecutive <= 0 {
		cfg.Consecutive = 2
	}
	if cfg.EpsilonSigmas == 0 {
		cfg.EpsilonSigmas = 2.5
	}
	return &Checker{cfg: cfg}
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func validScore(s SeverityScore, post bool) error {
	if !finite(s.Mu) || !finite(s.Error5xxRate) || !finite(s.MemFullStall) || !finite(s.IOFullStall) || !finite(s.CPUSomeStall) {
		return fmt.Errorf("%w: non-finite value", ErrInvalidInput)
	}
	if s.Error5xxRate < 0 || s.Error5xxRate > 1 || s.MemFullStall < 0 || s.IOFullStall < 0 || s.CPUSomeStall < 0 || s.MemFullStall > 1 || s.IOFullStall > 1 || s.CPUSomeStall > 1 {
		return fmt.Errorf("%w: value out of range", ErrInvalidInput)
	}
	if post && (s.TelemetryTS.IsZero() || s.MutationCompletedAt.IsZero()) {
		return fmt.Errorf("%w: missing telemetry or mutation timestamp", ErrInvalidInput)
	}
	return nil
}

// CheckNonRegression returns nil only if the post-mutation samples show no
// regression versus baseline. Order: kill switch, input validation,
// watermark (ErrStaleTelemetry), hard violations, deadband on N consecutive.
func (c *Checker) CheckNonRegression(baseline, samples []SeverityScore) error {
	if c.cfg.KillSwitch != nil {
		if err := c.cfg.KillSwitch.Check(); err != nil {
			return err
		}
	}
	if len(baseline) == 0 || len(samples) == 0 {
		return fmt.Errorf("%w: empty baseline or samples", ErrInvalidInput)
	}
	if c.cfg.Epsilon != nil && (!finite(*c.cfg.Epsilon) || *c.cfg.Epsilon < 0) {
		return fmt.Errorf("%w: bad epsilon", ErrInvalidInput)
	}
	if !finite(c.cfg.EpsilonSigmas) || c.cfg.EpsilonSigmas < 0 || !finite(c.cfg.Max5xxRate) || !finite(c.cfg.MaxMemFullStall) || !finite(c.cfg.MaxIOFullStall) || c.cfg.MaxMemFullStall < 0 || c.cfg.MaxIOFullStall < 0 || c.cfg.PipelineLag < 0 {
		return fmt.Errorf("%w: bad config", ErrInvalidInput)
	}
	var sum float64
	for _, b := range baseline {
		if err := validScore(b, false); err != nil {
			return err
		}
		sum += b.Mu
	}
	mean := sum / float64(len(baseline))
	var sq float64
	for _, b := range baseline {
		d := b.Mu - mean
		sq += d * d
	}
	sigma := math.Sqrt(sq / float64(len(baseline)))
	if !finite(mean) || !finite(sigma) {
		return fmt.Errorf("%w: baseline overflow", ErrInvalidInput)
	}
	eps := c.cfg.EpsilonSigmas * sigma
	if c.cfg.Epsilon != nil {
		eps = *c.cfg.Epsilon
	}
	limit := mean + eps
	if !finite(limit) {
		return fmt.Errorf("%w: threshold overflow", ErrInvalidInput)
	}

	var newest, mutated time.Time
	for _, s := range samples {
		if err := validScore(s, true); err != nil {
			return err
		}
		if s.TelemetryTS.After(newest) {
			newest = s.TelemetryTS
		}
		if s.MutationCompletedAt.After(mutated) {
			mutated = s.MutationCompletedAt
		}
	}
	if newest.Before(mutated.Add(c.cfg.PipelineLag)) {
		return fmt.Errorf("%w: newest=%s watermark=%s", ErrStaleTelemetry,
			newest.Format(time.RFC3339Nano), mutated.Add(c.cfg.PipelineLag).Format(time.RFC3339Nano))
	}
	for i, s := range samples {
		if s.MemFullStall > c.cfg.MaxMemFullStall {
			return fmt.Errorf("%w: memory psi.full stall %g > %g at sample %d", ErrHardViolation, s.MemFullStall, c.cfg.MaxMemFullStall, i)
		}
		if s.IOFullStall > c.cfg.MaxIOFullStall {
			return fmt.Errorf("%w: io psi.full stall %g > %g at sample %d", ErrHardViolation, s.IOFullStall, c.cfg.MaxIOFullStall, i)
		}
		if s.Error5xxRate > c.cfg.Max5xxRate {
			return fmt.Errorf("%w: 5xx rate %g > %g at sample %d", ErrHardViolation, s.Error5xxRate, c.cfg.Max5xxRate, i)
		}
	}
	run := 0
	for i, s := range samples {
		if s.TelemetryTS.Before(s.MutationCompletedAt) {
			continue // predates the mutation: not evidence about it (hard cutoffs above still apply)
		}
		if s.Mu > limit { // exactly on the boundary passes
			run++
			if run >= c.cfg.Consecutive {
				return fmt.Errorf("%w: mu=%g > %g (mean %g + eps %g) at sample %d", ErrRegression, s.Mu, limit, mean, eps, i)
			}
		} else {
			run = 0
		}
	}
	return nil
}
