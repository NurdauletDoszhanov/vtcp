package oracle

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSoak(t *testing.T) {
	clk := NewFakeClock(t0)
	s := NewSoak(time.Minute, clk)
	clk.Advance(time.Hour)
	if s.Complete() || !errors.Is(s.Check(), ErrSoakIncomplete) {
		t.Fatal("unstarted soak must not be complete")
	}
	s.Start()
	clk.Advance(59 * time.Second)
	if s.Complete() || s.Remaining() != time.Second {
		t.Fatalf("remaining %v", s.Remaining())
	}
	clk.Advance(time.Second)
	if !s.Complete() || s.Check() != nil {
		t.Fatal("must be complete at exactly duration")
	}
	s.Start()
	clk.Advance(-time.Hour) // clock skew backwards: fail closed
	if s.Complete() {
		t.Fatal("backwards clock must not complete")
	}
}

func TestTokenBucket(t *testing.T) {
	clk := NewFakeClock(t0)
	b, err := NewTokenBucket(3, 1, clk)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if !b.Allow() {
			t.Fatalf("burst %d", i)
		}
	}
	if b.Allow() {
		t.Fatal("empty bucket allowed")
	}
	clk.Advance(1500 * time.Millisecond)
	if !b.Allow() || b.Allow() {
		t.Fatal("1.5 tokens => exactly one")
	}
	clk.Advance(time.Hour)
	if !b.AllowN(3) || b.AllowN(1) {
		t.Fatal("capped at capacity")
	}
	clk.Advance(-time.Hour)
	if b.Allow() {
		t.Fatal("backwards clock must not mint tokens")
	}
	if b.AllowN(0) || b.AllowN(-1) {
		t.Fatal("non-positive n")
	}
	for _, p := range [][2]float64{{0, 1}, {1, 0}, {-1, 1}, {1, -1}} {
		if _, err := NewTokenBucket(p[0], p[1], clk); err == nil {
			t.Fatalf("params %v accepted", p)
		}
	}
}

func TestTokenBucketRace(t *testing.T) {
	clk := NewFakeClock(t0)
	b, _ := NewTokenBucket(100, 1, clk)
	var granted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if b.Allow() {
					granted.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if granted.Load() != 100 {
		t.Fatalf("granted %d, want exactly capacity 100", granted.Load())
	}
}

func newBreaker(t *testing.T, clk Clock) *Breaker {
	t.Helper()
	b, err := NewBreaker(BreakerConfig{FailureThreshold: 3, OpenTimeout: 10 * time.Second, HalfOpenMax: 2}, clk)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBreakerLifecycle(t *testing.T) {
	clk := NewFakeClock(t0)
	b := newBreaker(t, clk)
	fail := func() {
		if err := b.Allow(); err != nil {
			t.Fatal(err)
		}
		b.RecordFailure()
	}
	fail()
	fail()
	_ = b.Allow()
	b.RecordSuccess() // resets the consecutive count
	fail()
	fail()
	if b.State() != BreakerClosed {
		t.Fatal("2 consecutive failures must not open")
	}
	fail()
	if b.State() != BreakerOpen || !errors.Is(b.Allow(), ErrBreakerOpen) {
		t.Fatal("must be open")
	}
	clk.Advance(9 * time.Second)
	if b.State() != BreakerOpen {
		t.Fatal("still open before timeout")
	}
	clk.Advance(time.Second)
	if b.State() != BreakerHalfOpen {
		t.Fatal("half-open at timeout")
	}
	if b.Allow() != nil || b.Allow() != nil || !errors.Is(b.Allow(), ErrBreakerOpen) {
		t.Fatal("exactly HalfOpenMax probes")
	}
	b.RecordSuccess()
	if b.State() != BreakerHalfOpen {
		t.Fatal("needs 2 successes")
	}
	b.RecordSuccess()
	if b.State() != BreakerClosed {
		t.Fatal("must close after 2 successes")
	}
	// reopen via half-open failure
	fail()
	fail()
	fail()
	clk.Advance(10 * time.Second)
	if b.Allow() != nil {
		t.Fatal("probe")
	}
	b.RecordFailure()
	if b.State() != BreakerOpen || !errors.Is(b.Allow(), ErrBreakerOpen) {
		t.Fatal("half-open failure must reopen")
	}
	clk.Advance(9 * time.Second)
	if b.State() != BreakerOpen {
		t.Fatal("timeout restarts from the reopen")
	}
}

func TestBreakerLateSuccessWhileOpenIgnored(t *testing.T) {
	clk := NewFakeClock(t0)
	b := newBreaker(t, clk)
	for i := 0; i < 3; i++ {
		_ = b.Allow()
	}
	b.RecordFailure()
	b.RecordFailure()
	b.RecordFailure()
	b.RecordSuccess()
	if b.State() != BreakerOpen {
		t.Fatal("late success must not close an open breaker")
	}
}

func TestBreakerConfigValidation(t *testing.T) {
	for _, c := range []BreakerConfig{{0, time.Second, 1}, {1, 0, 1}, {1, time.Second, 0}} {
		if _, err := NewBreaker(c, nil); err == nil {
			t.Fatalf("%+v accepted", c)
		}
	}
}

func TestBreakerRace(t *testing.T) {
	clk := NewFakeClock(t0)
	b := newBreaker(t, clk)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if b.Allow() == nil {
					if (i+j)%3 == 0 {
						b.RecordSuccess()
					} else {
						b.RecordFailure()
					}
				}
				if j%50 == 0 {
					clk.Advance(5 * time.Second)
				}
				_ = b.State()
			}
		}(i)
	}
	wg.Wait()
	// invariant: from any state, once open and timeout elapsed, a probe is admitted
	for b.State() == BreakerClosed {
		_ = b.Allow()
		b.RecordFailure()
	}
	clk.Advance(time.Minute)
	if b.State() != BreakerHalfOpen {
		t.Fatalf("state %s", b.State())
	}
}

func TestKillSwitchFailsClosedUntilReset(t *testing.T) {
	clk := NewFakeClock(t0)
	k := NewKillSwitch(clk)
	if k.Check() != nil {
		t.Fatal("fresh")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancelled ctx must still trip
	if err := k.TriggerKillSwitch(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	k.Trip("second")
	on, why := k.Tripped()
	if !on || why != "first" || !errors.Is(k.Check(), ErrKillSwitchTripped) {
		t.Fatalf("%v %q", on, why)
	}
	clk.Advance(24 * time.Hour) // time never heals it
	if k.Check() == nil {
		t.Fatal("must stay tripped")
	}
	k.Reset()
	if k.Check() != nil {
		t.Fatal("reset")
	}
}

func TestKillSwitchRace(t *testing.T) {
	k := NewKillSwitch(nil)
	g := Guard{Kill: k}
	var wg sync.WaitGroup
	var admittedAfterTrip atomic.Int64
	var tripped atomic.Bool
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				wasTripped := tripped.Load()
				if g.Admit() == nil && wasTripped {
					admittedAfterTrip.Add(1)
				}
			}
		}()
		go func(i int) {
			defer wg.Done()
			if i == 3 {
				k.Trip("race")
				tripped.Store(true)
			}
		}(i)
	}
	wg.Wait()
	if admittedAfterTrip.Load() != 0 {
		t.Fatalf("%d admissions after trip completed", admittedAfterTrip.Load())
	}
}

func TestGuardOrderAndRelease(t *testing.T) {
	clk := NewFakeClock(t0)
	k := NewKillSwitch(clk)
	b := newBreaker(t, clk)
	l, _ := NewTokenBucket(1, 0.001, clk)
	g := Guard{Kill: k, Breaker: b, Limiter: l}
	if err := g.Admit(); err != nil {
		t.Fatal(err)
	}
	b.RecordSuccess()
	if err := g.Admit(); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("got %v", err)
	}
	k.Trip("x")
	if err := g.Admit(); !errors.Is(err, ErrKillSwitchTripped) {
		t.Fatalf("kill first: %v", err)
	}
	// half-open slot is released when the limiter rejects after the breaker admitted
	k.Reset()
	b2 := newBreaker(t, clk)
	for i := 0; i < 3; i++ {
		_ = b2.Allow()
		b2.RecordFailure()
	}
	clk.Advance(10 * time.Second)
	g2 := Guard{Breaker: b2, Limiter: l}
	for i := 0; i < 5; i++ {
		if err := g2.Admit(); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("iter %d: %v", i, err)
		}
	}
	if b2.Allow() != nil {
		t.Fatal("probe slots leaked by limiter rejection")
	}
}

func TestFakeClock(t *testing.T) {
	c := NewFakeClock(t0)
	c.Advance(time.Second)
	if !c.Now().Equal(t0.Add(time.Second)) {
		t.Fatal()
	}
	if orReal(nil).Now().IsZero() {
		t.Fatal()
	}
}
