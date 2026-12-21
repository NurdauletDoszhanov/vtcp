package commitconfirmed

import (
	"context"
	"errors"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

func TestLeaseLockerAcquireRenewReleaseCooldown(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	cs := fake.NewSimpleClientset()
	locker := NewLeaseLocker(cs, "vtcp-state")
	locker.Now = func() time.Time { return now }

	ctx := context.Background()
	rk := "k8s/demo/deployments/api"

	tok1, err := locker.Acquire(ctx, rk, "saga-1", 5*time.Minute)
	if err != nil || tok1 != 1 {
		t.Fatalf("first acquire: tok=%d err=%v", tok1, err)
	}
	// Concurrent holder denied.
	if _, err := locker.Acquire(ctx, rk, "saga-2", 5*time.Minute); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("expected ErrLockHeld, got %v", err)
	}
	// Fence check (holder + transition token).
	if ok, err := locker.ValidateFence(ctx, rk, tok1); err != nil || !ok {
		t.Fatalf("expected valid fence %d: ok=%v err=%v", tok1, ok, err)
	}
	if ok, err := locker.ValidateFenceHolder(ctx, rk, "saga-1", tok1); err != nil || !ok {
		t.Fatalf("expected valid fence holder saga-1/%d: ok=%v err=%v", tok1, ok, err)
	}
	if ok, err := locker.ValidateFenceHolder(ctx, rk, "saga-2", tok1); err != nil || ok {
		t.Fatalf("expected mismatched holder rejected: ok=%v err=%v", ok, err)
	}
	if ok, err := locker.ValidateFence(ctx, rk, tok1+1); err != nil || ok {
		t.Fatalf("expected invalid fence: ok=%v err=%v", ok, err)
	}
	// Renew extends TTL.
	now = now.Add(4 * time.Minute)
	if err := locker.Renew(ctx, rk, "saga-1", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	// Release with cooldown blocks immediate retry and invalidates old fence.
	if err := locker.Release(ctx, rk, "saga-1", 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	if ok, err := locker.ValidateFence(ctx, rk, tok1); err != nil || ok {
		t.Fatalf("expected released lease fence invalid: ok=%v err=%v", ok, err)
	}
	if ok, err := locker.ValidateFenceHolder(ctx, rk, "saga-1", tok1); err != nil || ok {
		t.Fatalf("expected released lease holder fence invalid: ok=%v err=%v", ok, err)
	}
	if until, active, err := locker.CheckCooldown(ctx, rk); err != nil || !active || until.IsZero() {
		t.Fatalf("expected active cooldown: until=%v active=%v err=%v", until, active, err)
	}
	if _, err := locker.Acquire(ctx, rk, "saga-2", 5*time.Minute); !errors.Is(err, ErrCooldownActive) {
		t.Fatalf("expected ErrCooldownActive, got %v", err)
	}
	// After cooldown expires, second saga acquires with incremented token.
	now = now.Add(3 * time.Minute)
	tok2, err := locker.Acquire(ctx, rk, "saga-2", 5*time.Minute)
	if err != nil || tok2 <= tok1 {
		t.Fatalf("expected incremented token > %d, got %d (err=%v)", tok1, tok2, err)
	}
}
