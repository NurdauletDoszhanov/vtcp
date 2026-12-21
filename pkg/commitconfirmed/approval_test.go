package commitconfirmed

import (
	"context"
	"errors"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

func TestConfigMapApprovalStoreLifecycle(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	cs := fake.NewSimpleClientset()
	store := NewConfigMapApprovalStore(cs, "vtcp-state")
	store.Now = func() time.Time { return now }
	ctx := context.Background()

	rec, err := store.Record(ctx, ApprovalRecord{
		Namespace:  "demo",
		Deployment: "api",
		OpDigest:   "digest-1",
		State:      ApprovalApproved,
		Operator:   "alice",
		ExpiresAt:  now.Add(10 * time.Minute),
	})
	if err != nil || rec.ID == "" {
		t.Fatalf("Record failed: rec=%+v err=%v", rec, err)
	}

	if err := store.VerifyApproval(ctx, rec.ID, "digest-1"); err != nil {
		t.Fatalf("expected VerifyApproval success, got %v", err)
	}
	if err := store.VerifyApproval(ctx, rec.ID, "digest-wrong"); err == nil {
		t.Fatal("expected digest mismatch error")
	}
	if _, err := store.Get(ctx, "missing"); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("expected ErrApprovalNotFound, got %v", err)
	}

	denied, err := store.Record(ctx, ApprovalRecord{
		ID:        "deny-1",
		Namespace: "demo",
		OpDigest:  "digest-2",
		State:     ApprovalDenied,
		Operator:  "bob",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyApproval(ctx, denied.ID, "digest-2"); err == nil {
		t.Fatal("expected denied approval rejected")
	}

	// Expiry check.
	now = now.Add(15 * time.Minute)
	if err := store.VerifyApproval(ctx, rec.ID, "digest-1"); err == nil {
		t.Fatal("expected expired approval rejected")
	}

	list, err := store.List(ctx, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 approvals, got %d err=%v", len(list), err)
	}
}
