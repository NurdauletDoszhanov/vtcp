package oracles

import (
	"fmt"
	"math"
	"time"
)

// VerdictStatus represents the structured outcome of an oracle evaluation.
// Unlike a boolean pass/fail, missing evidence is surfaced explicitly as
// VerdictInconclusive rather than silently treated as healthy.
type VerdictStatus string

const (
	VerdictVerified     VerdictStatus = "verified"
	VerdictInconclusive VerdictStatus = "inconclusive"
	VerdictRegressed    VerdictStatus = "regressed"
)

// Evaluation modes.
const (
	ModeChange      = "change"
	ModeRemediation = "remediation"
)

// Verdict is the structured result returned by oracle Evaluate calls.
type Verdict struct {
	Status   VerdictStatus `json:"status"`
	Mode     string        `json:"mode"`
	PreMu    float64       `json:"pre_mu"`
	PostMu   float64       `json:"post_mu"`
	Reason   string        `json:"reason"`
	Evidence []string      `json:"evidence,omitempty"`
}

// AnalysisPolicy mirrors Argo Rollouts AnalysisTemplate semantics for
// Prometheus/metric checks while defaulting inconclusive outcomes to
// VerdictInconclusive (never silently verified).
type AnalysisPolicy struct {
	SuccessMaxErrorRate float64       `json:"success_max_error_rate,omitempty"`
	FailureLimit        int           `json:"failure_limit,omitempty"`
	InconclusiveLimit   int           `json:"inconclusive_limit,omitempty"`
	Interval            time.Duration `json:"interval,omitempty"`
	Count               int           `json:"count,omitempty"`
	InconclusiveAction  string        `json:"inconclusive_action,omitempty"`
}

// DefaultAnalysisPolicy returns safe defaults aligned with non-regression.
func DefaultAnalysisPolicy() AnalysisPolicy {
	return AnalysisPolicy{
		SuccessMaxErrorRate: 0.05,
		FailureLimit:        2,
		InconclusiveLimit:   2,
		Interval:            15 * time.Second,
		Count:               2,
		InconclusiveAction:  string(VerdictInconclusive),
	}
}

// Validate checks AnalysisPolicy fields.
func (p AnalysisPolicy) Validate() error {
	if math.IsNaN(p.SuccessMaxErrorRate) || math.IsInf(p.SuccessMaxErrorRate, 0) || p.SuccessMaxErrorRate < 0 || p.SuccessMaxErrorRate > 1 {
		return fmt.Errorf("analysis policy: success_max_error_rate must be finite in [0, 1], got %v", p.SuccessMaxErrorRate)
	}
	if p.FailureLimit < 0 || p.InconclusiveLimit < 0 || p.Count < 0 {
		return fmt.Errorf("analysis policy: limits and count must be >= 0")
	}
	if p.Interval < 0 {
		return fmt.Errorf("analysis policy: interval must be >= 0")
	}
	switch p.InconclusiveAction {
	case "", string(VerdictInconclusive), string(VerdictRegressed):
		return nil
	default:
		return fmt.Errorf("analysis policy: invalid inconclusive_action %q (want inconclusive or regressed)", p.InconclusiveAction)
	}
}

// EvalOptions allows callers (such as commit-confirmed controllers) to pass
// per-saga timing overrides, pre-captured baseline state, or mode hints.
type EvalOptions struct {
	OverrideSettle   *time.Duration
	OverrideInterval *time.Duration
	OverrideSamples  *int
	Mode             string // optional override: "change" | "remediation"
}

// DynamicWindow derives bounded observation timings (settle delay, polling
// interval, sample count) from Deployment rollout geometry and Prometheus
// scrape cadence.
func DynamicWindow(replicas, maxSurge, minReadySeconds int32, scrapeInterval time.Duration) (settle, interval time.Duration, samples int) {
	if replicas < 1 {
		replicas = 1
	}
	if maxSurge < 1 {
		maxSurge = 1
	}
	if minReadySeconds < 0 {
		minReadySeconds = 0
	}
	waves := int(math.Ceil(float64(replicas) / float64(maxSurge)))
	if waves < 1 {
		waves = 1
	}
	if waves > 6 {
		waves = 6
	}
	settle = time.Duration(waves)*10*time.Second + time.Duration(minReadySeconds)*time.Second
	if scrapeInterval > 0 {
		if settle < scrapeInterval {
			settle = scrapeInterval
		}
		interval = scrapeInterval
	} else {
		interval = 10 * time.Second
	}
	// Clamp to practical operational bounds.
	if settle < 10*time.Second {
		settle = 10 * time.Second
	}
	if settle > 5*time.Minute {
		settle = 5 * time.Minute
	}
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	if interval > 60*time.Second {
		interval = 60 * time.Second
	}
	samples = 2
	if replicas >= 4 || scrapeInterval >= 30*time.Second {
		samples = 3
	}
	return settle, interval, samples
}
