package oracle

import (
	"errors"
	"math"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func base() []SeverityScore {
	// mean 2, population sigma 1 => eps = 2.5, limit = 4.5 (all exactly representable)
	return []SeverityScore{{Mu: 1}, {Mu: 3}}
}

func post(mu float64) SeverityScore {
	return SeverityScore{Mu: mu, TelemetryTS: t0.Add(time.Minute), MutationCompletedAt: t0}
}

func TestEpsilonBoundary(t *testing.T) {
	c := NewChecker(DefaultConfig())
	cases := []struct {
		name string
		mus  []float64
		want error
	}{
		{"exactly on boundary twice passes", []float64{4.5, 4.5}, nil},
		{"just above once passes", []float64{math.Nextafter(4.5, 10), 2}, nil},
		{"just above twice fails", []float64{math.Nextafter(4.5, 10), math.Nextafter(4.5, 10)}, ErrRegression},
		{"above, reset, above passes", []float64{9, 2, 9}, nil},
		{"above, boundary, above passes", []float64{9, 4.5, 9}, nil},
		{"above x3 fails", []float64{2, 9, 9, 9}, ErrRegression},
		{"improvement passes", []float64{0, -5}, nil},
	}
	for _, tc := range cases {
		var s []SeverityScore
		for _, m := range tc.mus {
			s = append(s, post(m))
		}
		if err := c.CheckNonRegression(base(), s); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v want %v", tc.name, err, tc.want)
		}
	}
}

func TestAbsoluteEpsilonAndConsecutive(t *testing.T) {
	e := 1.0
	cfg := DefaultConfig()
	cfg.Epsilon = &e // limit = 3
	if err := NewChecker(cfg).CheckNonRegression(base(), []SeverityScore{post(3), post(3)}); err != nil {
		t.Fatalf("boundary: %v", err)
	}
	if err := NewChecker(cfg).CheckNonRegression(base(), []SeverityScore{post(3.1), post(3.1)}); !errors.Is(err, ErrRegression) {
		t.Fatalf("got %v", err)
	}
	cfg.Consecutive = 3
	if err := NewChecker(cfg).CheckNonRegression(base(), []SeverityScore{post(3.1), post(3.1)}); err != nil {
		t.Fatalf("only 2 of 3: %v", err)
	}
}

func TestStaleTelemetryWatermark(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PipelineLag = 30 * time.Second
	c := NewChecker(cfg)
	mk := func(ts time.Time) SeverityScore {
		return SeverityScore{Mu: 2, TelemetryTS: ts, MutationCompletedAt: t0}
	}
	if err := c.CheckNonRegression(base(), []SeverityScore{mk(t0.Add(29 * time.Second))}); !errors.Is(err, ErrStaleTelemetry) {
		t.Fatalf("29s: %v", err)
	}
	if err := c.CheckNonRegression(base(), []SeverityScore{mk(t0.Add(30 * time.Second))}); err != nil {
		t.Fatalf("exactly at watermark must pass: %v", err)
	}
	// newest wins: old sample + fresh sample is fine, old only is stale.
	if err := c.CheckNonRegression(base(), []SeverityScore{mk(t0), mk(t0.Add(time.Hour))}); err != nil {
		t.Fatalf("mixed: %v", err)
	}
	// stale beats a hard violation (data untrustworthy), and beats regression.
	bad := SeverityScore{Mu: 99, MemFullStall: 1, TelemetryTS: t0, MutationCompletedAt: t0}
	if err := c.CheckNonRegression(base(), []SeverityScore{bad, bad}); !errors.Is(err, ErrStaleTelemetry) {
		t.Fatalf("stale first: %v", err)
	}
}

func TestHardViolations(t *testing.T) {
	c := NewChecker(DefaultConfig())
	psi := post(2)
	psi.MemFullStall = 0.0001
	if err := c.CheckNonRegression(base(), []SeverityScore{post(2), psi, post(2)}); !errors.Is(err, ErrHardViolation) {
		t.Fatalf("mem psi: %v", err)
	}
	io := post(2)
	io.IOFullStall = 0.0001
	if err := c.CheckNonRegression(base(), []SeverityScore{io}); !errors.Is(err, ErrHardViolation) {
		t.Fatalf("io psi: %v", err)
	}
	// CPU pressure is soft: never a hard cutoff, only feeds Mu.
	cpu := post(2)
	cpu.CPUSomeStall = 1
	if err := c.CheckNonRegression(base(), []SeverityScore{cpu, cpu}); err != nil {
		t.Fatalf("cpu must not hard-fail: %v", err)
	}
	// configurable threshold: at threshold passes, above trips
	cfg := DefaultConfig()
	cfg.MaxMemFullStall = 0.01
	atThr := post(2)
	atThr.MemFullStall = 0.01
	if err := NewChecker(cfg).CheckNonRegression(base(), []SeverityScore{atThr}); err != nil {
		t.Fatalf("at threshold: %v", err)
	}
	atThr.MemFullStall = 0.0100001
	if err := NewChecker(cfg).CheckNonRegression(base(), []SeverityScore{atThr}); !errors.Is(err, ErrHardViolation) {
		t.Fatalf("above threshold: %v", err)
	}
	e5 := post(2)
	e5.Error5xxRate = 0.0501
	if err := c.CheckNonRegression(base(), []SeverityScore{e5}); !errors.Is(err, ErrHardViolation) {
		t.Fatalf("5xx: %v", err)
	}
	ok := post(2)
	ok.Error5xxRate = 0.05 // exactly at threshold is not above it
	if err := c.CheckNonRegression(base(), []SeverityScore{ok}); err != nil {
		t.Fatalf("5xx at threshold: %v", err)
	}
}

func TestInvalidInputFailsClosed(t *testing.T) {
	c := NewChecker(DefaultConfig())
	bad := []float64{math.NaN(), math.Inf(1), math.Inf(-1)}
	for _, v := range bad {
		for field := 0; field < 5; field++ {
			s := post(2)
			switch field {
			case 0:
				s.Mu = v
			case 1:
				s.Error5xxRate = v
			case 2:
				s.MemFullStall = v
			case 3:
				s.IOFullStall = v
			case 4:
				s.CPUSomeStall = v
			}
			if err := c.CheckNonRegression(base(), []SeverityScore{s, s}); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("sample field %d=%v: %v", field, v, err)
			}
			b := base()
			switch field {
			case 0:
				b[0].Mu = v
			case 1:
				b[0].Error5xxRate = v
			case 2:
				b[0].MemFullStall = v
			case 3:
				b[0].IOFullStall = v
			case 4:
				b[0].CPUSomeStall = v
			}
			if err := c.CheckNonRegression(b, []SeverityScore{post(2)}); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("baseline field %d=%v: %v", field, v, err)
			}
		}
	}
	nan := math.NaN()
	cfg := DefaultConfig()
	cfg.Epsilon = &nan
	if err := NewChecker(cfg).CheckNonRegression(base(), []SeverityScore{post(2)}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("nan eps: %v", err)
	}
	for name, args := range map[string][2][]SeverityScore{
		"empty samples":  {base(), nil},
		"empty baseline": {nil, {post(2)}},
		"no timestamps":  {base(), {{Mu: 2}}},
		"rate >1":        {base(), {{Mu: 2, Error5xxRate: 1.5, TelemetryTS: t0, MutationCompletedAt: t0}}},
		"overflow":       {{{Mu: math.MaxFloat64}, {Mu: math.MaxFloat64}, {Mu: -math.MaxFloat64}}, {post(2)}},
	} {
		if err := c.CheckNonRegression(args[0], args[1]); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKillSwitchBlocksCheck(t *testing.T) {
	ks := NewKillSwitch(nil)
	cfg := DefaultConfig()
	cfg.KillSwitch = ks
	c := NewChecker(cfg)
	if err := c.CheckNonRegression(base(), []SeverityScore{post(2)}); err != nil {
		t.Fatal(err)
	}
	ks.Trip("manual")
	if err := c.CheckNonRegression(base(), []SeverityScore{post(2)}); !errors.Is(err, ErrKillSwitchTripped) {
		t.Fatalf("got %v", err)
	}
}

func TestPackageLevelFunctionUsesDefaults(t *testing.T) {
	if err := CheckNonRegression(base(), []SeverityScore{post(9), post(9)}); !errors.Is(err, ErrRegression) {
		t.Fatalf("got %v", err)
	}
}

func TestPreMutationSamplesExcludedFromEpsilonWindow(t *testing.T) {
	c := NewChecker(DefaultConfig())
	pre := func(mu float64) SeverityScore {
		return SeverityScore{Mu: mu, TelemetryTS: t0.Add(-time.Second), MutationCompletedAt: t0}
	}
	// two high pre-mutation samples must not count as a regression
	if err := c.CheckNonRegression(base(), []SeverityScore{pre(9), pre(9), post(2)}); err != nil {
		t.Fatalf("pre-mutation samples counted: %v", err)
	}
	// a skipped pre-mutation sample neither breaks nor extends a run
	if err := c.CheckNonRegression(base(), []SeverityScore{post(9), pre(1), post(9)}); !errors.Is(err, ErrRegression) {
		t.Fatalf("regress,pre,regress must FAIL: %v", err)
	}
	if err := c.CheckNonRegression(base(), []SeverityScore{post(9), pre(1), post(2)}); err != nil {
		t.Fatalf("regress,pre,ok must PASS: %v", err)
	}
	if err := c.CheckNonRegression(base(), []SeverityScore{post(9), pre(9), pre(9)}); err != nil {
		t.Fatalf("single regress then only pre must PASS: %v", err)
	}
	// pre-mutation hard violation still fails closed
	bad := pre(2)
	bad.IOFullStall = 1
	if err := c.CheckNonRegression(base(), []SeverityScore{bad, post(2)}); !errors.Is(err, ErrHardViolation) {
		t.Fatalf("got %v", err)
	}
}
