package oracle

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

var (
	ErrKillSwitchTripped = errors.New("oracle: kill switch tripped; failing closed")
	ErrBreakerOpen       = errors.New("oracle: circuit breaker open")
	ErrRateLimited       = errors.New("oracle: rate limited")
	ErrSoakIncomplete    = errors.New("oracle: soak period not complete")
)

// ---- Kill switch ----

// KillSwitch, once tripped, fails everything closed until Reset is called explicitly.
type KillSwitch struct {
	mu      sync.Mutex
	tripped bool
	reason  string
	clock   Clock
	at      time.Time
}

// NewKillSwitch returns an untripped switch.
func NewKillSwitch(clock Clock) *KillSwitch { return &KillSwitch{clock: orReal(clock)} }

// Trip trips the switch; the first reason wins. Never fails, regardless of ctx.
func (k *KillSwitch) Trip(reason string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.tripped {
		k.tripped, k.reason, k.at = true, reason, k.clock.Now()
	}
}

// TriggerKillSwitch matches the Oracle interface. A cancelled ctx still trips.
func (k *KillSwitch) TriggerKillSwitch(_ context.Context, reason string) error {
	k.Trip(reason)
	return nil
}

// Tripped reports the state and the first reason.
func (k *KillSwitch) Tripped() (bool, string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.tripped, k.reason
}

// Check returns ErrKillSwitchTripped once tripped.
func (k *KillSwitch) Check() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.tripped {
		return fmt.Errorf("%w: %s", ErrKillSwitchTripped, k.reason)
	}
	return nil
}

// Reset is the only way back to the untripped state.
func (k *KillSwitch) Reset() {
	k.mu.Lock()
	k.tripped, k.reason = false, ""
	k.mu.Unlock()
}

// ---- Soak ----

// Soak tracks a post-mutation observation window. Not started = not complete.
type Soak struct {
	mu      sync.Mutex
	clock   Clock
	dur     time.Duration
	started bool
	start   time.Time
}

// NewSoak returns a soak of duration d (must be > 0 to ever complete sensibly).
func NewSoak(d time.Duration, clock Clock) *Soak { return &Soak{clock: orReal(clock), dur: d} }

// Start begins (or restarts) the window.
func (s *Soak) Start() {
	s.mu.Lock()
	s.started, s.start = true, s.clock.Now()
	s.mu.Unlock()
}

// Remaining is the time left; not-started returns the full duration.
func (s *Soak) Remaining() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		return s.dur
	}
	el := s.clock.Now().Sub(s.start)
	if el < 0 { // clock went backwards: fail closed
		return s.dur
	}
	return max(s.dur-el, 0)
}

// Complete is true only when started and the full duration elapsed.
func (s *Soak) Complete() bool {
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	return started && s.Remaining() == 0
}

// Check returns ErrSoakIncomplete until Complete.
func (s *Soak) Check() error {
	if !s.Complete() {
		return ErrSoakIncomplete
	}
	return nil
}

// ---- Token bucket ----

// TokenBucket is a classic refilling bucket.
type TokenBucket struct {
	mu       sync.Mutex
	clock    Clock
	capacity float64
	rate     float64 // tokens per second
	tokens   float64
	last     time.Time
}

// NewTokenBucket starts full. capacity and ratePerSec must be finite and > 0.
func NewTokenBucket(capacity, ratePerSec float64, clock Clock) (*TokenBucket, error) {
	if !(capacity > 0) || !(ratePerSec > 0) || math.IsInf(capacity, 0) || math.IsInf(ratePerSec, 0) {
		return nil, fmt.Errorf("%w: bucket params", ErrInvalidInput)
	}
	c := orReal(clock)
	return &TokenBucket{clock: c, capacity: capacity, rate: ratePerSec, tokens: capacity, last: c.Now()}, nil
}

func (b *TokenBucket) refill() {
	now := b.clock.Now()
	if d := now.Sub(b.last); d > 0 {
		b.tokens = math.Min(b.capacity, b.tokens+d.Seconds()*b.rate)
	}
	b.last = now // a backwards clock only resets the reference point, never mints tokens
}

// AllowN takes n tokens if available.
func (b *TokenBucket) AllowN(n float64) bool {
	if !(n > 0) || math.IsInf(n, 0) {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill()
	if b.tokens+1e-9 < n {
		return false
	}
	b.tokens = math.Max(b.tokens-n, 0)
	return true
}

// Allow takes one token.
func (b *TokenBucket) Allow() bool { return b.AllowN(1) }

// ---- Circuit breaker ----

// BreakerState is closed, open or half-open.
type BreakerState int

const (
	BreakerClosed BreakerState = iota
	BreakerOpen
	BreakerHalfOpen
)

func (s BreakerState) String() string {
	switch s {
	case BreakerClosed:
		return "closed"
	case BreakerOpen:
		return "open"
	case BreakerHalfOpen:
		return "half-open"
	}
	return "unknown"
}

// BreakerConfig tunes a Breaker.
type BreakerConfig struct {
	FailureThreshold int           // consecutive failures that open it (>=1)
	OpenTimeout      time.Duration // time open before probing (half-open)
	HalfOpenMax      int           // concurrent probes allowed, and successes needed to close (>=1)
}

// Breaker: closed -> open after N consecutive failures -> half-open after the
// timeout -> closed after HalfOpenMax successful probes, or open again on any failure.
type Breaker struct {
	mu       sync.Mutex
	cfg      BreakerConfig
	clock    Clock
	state    BreakerState
	fails    int
	openedAt time.Time
	inflight int // half-open probes admitted, not yet reported
	succ     int // half-open successes
}

// NewBreaker validates cfg.
func NewBreaker(cfg BreakerConfig, clock Clock) (*Breaker, error) {
	if cfg.FailureThreshold < 1 || cfg.HalfOpenMax < 1 || cfg.OpenTimeout <= 0 {
		return nil, fmt.Errorf("%w: breaker config", ErrInvalidInput)
	}
	return &Breaker{cfg: cfg, clock: orReal(clock)}, nil
}

func (b *Breaker) tick() {
	if b.state == BreakerOpen {
		el := b.clock.Now().Sub(b.openedAt)
		if el >= b.cfg.OpenTimeout {
			b.state, b.inflight, b.succ = BreakerHalfOpen, 0, 0
		}
	}
}

// State returns the current state (applying open-timeout expiry).
func (b *Breaker) State() BreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tick()
	return b.state
}

// Allow admits a call or returns ErrBreakerOpen. Every admitted call MUST be
// followed by exactly one RecordSuccess or RecordFailure.
func (b *Breaker) Allow() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tick()
	switch b.state {
	case BreakerOpen:
		return ErrBreakerOpen
	case BreakerHalfOpen:
		if b.inflight+b.succ >= b.cfg.HalfOpenMax {
			return ErrBreakerOpen
		}
		b.inflight++
	}
	return nil
}

// RecordSuccess reports a successful admitted call.
func (b *Breaker) RecordSuccess() {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case BreakerClosed:
		b.fails = 0
	case BreakerHalfOpen:
		if b.inflight > 0 {
			b.inflight--
			b.succ++
		}
		if b.succ >= b.cfg.HalfOpenMax {
			b.state, b.fails, b.inflight, b.succ = BreakerClosed, 0, 0, 0
		}
	}
	// A late success while open is ignored: only the timeout reopens probing.
}

// RecordFailure reports a failed admitted call.
func (b *Breaker) RecordFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case BreakerClosed:
		b.fails++
		if b.fails >= b.cfg.FailureThreshold {
			b.open()
		}
	case BreakerHalfOpen:
		b.open()
	}
}

func (b *Breaker) open() {
	b.state, b.openedAt, b.fails, b.inflight, b.succ = BreakerOpen, b.clock.Now(), 0, 0, 0
}

// ---- Guard ----

// Guard composes kill switch, breaker and limiter into one admission check.
type Guard struct {
	Kill    *KillSwitch
	Breaker *Breaker
	Limiter *TokenBucket
}

// Admit checks the kill switch first, then the breaker, then the limiter. Nil
// members are skipped, except that a nil Kill is allowed only deliberately.
// If it returns nil and a Breaker is set, the caller must report the outcome.
func (g Guard) Admit() error {
	if g.Kill != nil {
		if err := g.Kill.Check(); err != nil {
			return err
		}
	}
	if g.Breaker != nil {
		if err := g.Breaker.Allow(); err != nil {
			return err
		}
	}
	if g.Limiter != nil && !g.Limiter.Allow() {
		if g.Breaker != nil {
			g.Breaker.release()
		}
		return ErrRateLimited
	}
	return nil
}

// release returns an admitted-but-unused half-open probe slot.
func (b *Breaker) release() {
	b.mu.Lock()
	if b.state == BreakerHalfOpen && b.inflight > 0 {
		b.inflight--
	}
	b.mu.Unlock()
}
