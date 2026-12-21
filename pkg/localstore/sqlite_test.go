package localstore_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auditcp"
	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/localpki"
	"github.com/NurdauletDoszhanov/vtcp/pkg/localstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
	"github.com/NurdauletDoszhanov/vtcp/pkg/tnr"
)

func newTestStore(t *testing.T) *localstore.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "nested", "vtcp.db")
	s, err := localstore.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("Open(%q): %v", dbPath, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpenPragmasAndIdempotentMigrate(t *testing.T) {
	if _, err := localstore.Open(context.Background(), ""); err == nil {
		t.Fatal("empty path must fail")
	}
	s := newTestStore(t)
	ctx := context.Background()

	var journalMode string
	if err := s.DB().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}
	var fk, busy int
	if err := s.DB().QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d (err=%v), want 1", fk, err)
	}
	if err := s.DB().QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 5000 {
		t.Fatalf("busy_timeout = %d (err=%v), want 5000", busy, err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.Migrate(ctx)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Migrate: %v", err)
		}
	}
}

func TestLocks50GoroutinesAndExpiryTakeover(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	const key = "ns/vtcp/deploy/web"

	var wins, held atomic.Int32
	var mu sync.Mutex
	var winner graphstore.ALock
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			l, err := s.Acquire(ctx, key, fmt.Sprintf("tx-%d", i), time.Minute)
			switch {
			case err == nil:
				wins.Add(1)
				mu.Lock()
				winner = l
				mu.Unlock()
			case errors.Is(err, graphstore.ErrLockHeld):
				held.Add(1)
			default:
				t.Errorf("acquire %d: %v", i, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || held.Load() != 49 {
		t.Fatalf("wins=%d held=%d, want 1/49", wins.Load(), held.Load())
	}
	if ok, err := s.ValidateFence(ctx, key, winner.FencingToken); err != nil || !ok {
		t.Fatalf("ValidateFence winner: ok=%v err=%v", ok, err)
	}
	// Live lease cannot be re-acquired even by its own owner.
	if _, err := s.Acquire(ctx, key, winner.OwnerTxID, time.Minute); !errors.Is(err, graphstore.ErrLockHeld) {
		t.Fatalf("re-acquire own live lease: %v", err)
	}
	renewed, err := s.Renew(ctx, key, winner.OwnerTxID, winner.FencingToken, 2*time.Minute)
	if err != nil || !renewed.ExpiresAt.After(winner.ExpiresAt) || !renewed.AcquiredAt.Equal(winner.AcquiredAt) {
		t.Fatalf("renew: %+v err=%v", renewed, err)
	}
	if _, err := s.Renew(ctx, key, "tx-other", winner.FencingToken, time.Minute); !errors.Is(err, graphstore.ErrStaleFence) {
		t.Fatalf("renew non-owner: %v", err)
	}
	if err := s.Release(ctx, key, winner.OwnerTxID, winner.FencingToken); err != nil {
		t.Fatalf("release: %v", err)
	}
	if ok, _ := s.ValidateFence(ctx, key, winner.FencingToken); ok {
		t.Fatal("fence valid after release")
	}

	// Expiry takeover with injectable clock (including exact-second boundary vs fractional nanoseconds).
	base := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	now := base
	s.Now = func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	setNow := func(ts time.Time) {
		clkMu.Lock()
		now = ts
		clkMu.Unlock()
	}

	a, err := s.Acquire(ctx, key, "tx-A", 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if a.FencingToken <= winner.FencingToken {
		t.Fatalf("fencing token did not increase across release: %d <= %d", a.FencingToken, winner.FencingToken)
	}
	// Advance to 99ms: still live.
	setNow(base.Add(99 * time.Millisecond))
	if _, err := s.Acquire(ctx, key, "tx-B", time.Minute); !errors.Is(err, graphstore.ErrLockHeld) {
		t.Fatalf("expected ErrLockHeld at 99ms, got %v", err)
	}
	// Advance to 100ms: expired.
	setNow(base.Add(100 * time.Millisecond))
	if ok, _ := s.ValidateFence(ctx, key, a.FencingToken); ok {
		t.Fatal("expired fence still valid")
	}
	if _, err := s.Renew(ctx, key, "tx-A", a.FencingToken, time.Minute); !errors.Is(err, graphstore.ErrStaleFence) {
		t.Fatalf("renew expired lease: %v", err)
	}
	b, err := s.Acquire(ctx, key, "tx-B", time.Minute)
	if err != nil {
		t.Fatalf("takeover: %v", err)
	}
	if b.FencingToken <= a.FencingToken {
		t.Fatalf("takeover token not strictly larger: %d <= %d", b.FencingToken, a.FencingToken)
	}
	if err := s.Release(ctx, key, "tx-A", a.FencingToken); !errors.Is(err, graphstore.ErrStaleFence) {
		t.Fatalf("stale release must fail: %v", err)
	}
	// Expired-but-untaken lease may be released cleanly.
	setNow(base.Add(2 * time.Minute))
	if err := s.Release(ctx, key, "tx-B", b.FencingToken); err != nil {
		t.Fatalf("release expired untaken lease: %v", err)
	}
	if _, err := s.Acquire(ctx, key, "tx-C", 0); err == nil {
		t.Fatal("zero ttl must be rejected")
	}
}

func TestWALConcurrencyTerminalImmutabilityAndOrdering(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	var createdCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			created, err := s.Create(ctx, graphstore.TxWALRecord{
				TxID:  "tx-race",
				State: graphstore.TxPending,
			})
			if err != nil {
				t.Errorf("Create: %v", err)
				return
			}
			if created {
				createdCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if createdCount.Load() != 1 {
		t.Fatalf("createdCount = %d, want 1", createdCount.Load())
	}

	if _, err := s.Get(ctx, "missing"); !errors.Is(err, graphstore.ErrNotFound) {
		t.Fatalf("missing Get: %v", err)
	}
	if err := s.SaveCheckpoint(ctx, graphstore.TxWALRecord{TxID: "bad", State: "bogus"}); !errors.Is(err, graphstore.ErrInvalidState) {
		t.Fatalf("invalid state: %v", err)
	}
	if err := s.SaveCheckpoint(ctx, graphstore.TxWALRecord{TxID: "bad", State: graphstore.TxPending, StepK: -1}); err == nil {
		t.Fatal("negative step_k must fail")
	}
	if err := s.SaveCheckpoint(ctx, graphstore.TxWALRecord{TxID: "bad", State: graphstore.TxPending, Steps: []byte("{bad")}); err == nil {
		t.Fatal("invalid JSON steps must fail")
	}

	steps := []byte(`[{"tool":"k8s_scale","pre_state":{"replicas":3}}]`)
	if err := s.SaveCheckpoint(ctx, graphstore.TxWALRecord{
		TxID:  "tx-race",
		State: graphstore.TxExecuting,
		StepK: 1,
		Steps: steps,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "tx-race")
	if err != nil || got.State != graphstore.TxExecuting || got.StepK != 1 {
		t.Fatalf("Get: %+v %v", got, err)
	}
	if !got.UpdatedAt.After(got.CreatedAt) {
		t.Fatalf("updated_at not advanced: created=%v updated=%v", got.CreatedAt, got.UpdatedAt)
	}

	// Second transaction finishes as committed.
	if err := s.SaveCheckpoint(ctx, graphstore.TxWALRecord{TxID: "tx-done", State: graphstore.TxPending}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCheckpoint(ctx, graphstore.TxWALRecord{TxID: "tx-done", State: graphstore.TxCommitted}); err != nil {
		t.Fatal(err)
	}
	// Terminal row cannot change state/step/steps.
	if err := s.SaveCheckpoint(ctx, graphstore.TxWALRecord{TxID: "tx-done", State: graphstore.TxExecuting}); !errors.Is(err, graphstore.ErrTxTerminal) {
		t.Fatalf("expected ErrTxTerminal, got %v", err)
	}
	// Identical terminal re-save (including JSON whitespace) is a no-op.
	if err := s.SaveCheckpoint(ctx, graphstore.TxWALRecord{TxID: "tx-done", State: graphstore.TxCommitted, Steps: []byte(" [ ] ")}); err != nil {
		t.Fatalf("idempotent terminal re-save: %v", err)
	}
	// Create on an existing terminal tx returns (false, nil).
	if created, err := s.Create(ctx, graphstore.TxWALRecord{TxID: "tx-done", State: graphstore.TxPending}); err != nil || created {
		t.Fatalf("Create over terminal tx: created=%v err=%v", created, err)
	}

	pend, err := s.ListPending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pend) != 1 || pend[0].TxID != "tx-race" {
		t.Fatalf("ListPending = %+v, want [tx-race]", pend)
	}
}

func auditRec(txID string, k int) ooc.AuditRecord {
	return ooc.AuditRecord{
		TxID:               txID,
		StepK:              k,
		SpiffeID:           localpki.DefaultSPIFFEID,
		ActorChain:         []string{localpki.DefaultSPIFFEID},
		Audience:           localpki.DefaultSPIFFEID,
		ToolName:           "k8s_scale",
		ReversibilityClass: ooc.ReversibilityCompensable,
		PreMu:              0.2,
		PostMu:             0.4,
		Outcome:            ooc.OutcomeCommitted,
	}
}

func TestAudit20ConcurrentAppendsAndTriggers(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	v, err := ooc.NewValidator()
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([]ooc.AuditRecord, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			r, err := s.Append(ctx, auditRec("tx-audit", i))
			if err != nil {
				t.Errorf("append %d: %v", i, err)
				return
			}
			results[i] = r
		}(i)
	}
	close(start)
	wg.Wait()
	if t.Failed() {
		return
	}

	recs, err := s.ListFrom(ctx, 0)
	if err != nil || len(recs) != 20 {
		t.Fatalf("ListFrom: len=%d err=%v", len(recs), err)
	}
	if err := v.VerifyAuditChainFrom(recs, 0, ooc.GenesisPrevHash); err != nil {
		t.Fatalf("VerifyAuditChainFrom: %v", err)
	}

	// Triggers must reject UPDATE and DELETE on audit_records.
	if _, err := s.DB().ExecContext(ctx, `UPDATE audit_records SET tx_id='tampered' WHERE seq=0`); err == nil {
		t.Fatal("UPDATE on audit_records must be rejected by trigger")
	}
	if _, err := s.DB().ExecContext(ctx, `DELETE FROM audit_records WHERE seq=0`); err == nil {
		t.Fatal("DELETE on audit_records must be rejected by trigger")
	}

	// Chain break on direct SQL INSERT must be rejected.
	if _, err := s.DB().ExecContext(ctx, `
INSERT INTO audit_records (seq, ts, prev_hash, hash, tx_id, step_k, reversibility_class, outcome, record)
VALUES (99, '2026-12-21T00:00:00.000000000Z', ?, ?, 'bad', 0, 'readonly', 'committed', '{}')`,
		strings.Repeat("a", 64), strings.Repeat("b", 64)); err == nil {
		t.Fatal("chain-breaking SQL insert must be rejected by trigger")
	}

	// unknown + committed CHECK failure must not advance audit_chain_head.
	headBefore, hashBefore, err := s.AuditHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bad := auditRec("tx-bad", 0)
	bad.ReversibilityClass = ooc.ReversibilityUnknown
	if _, err := s.Append(ctx, bad); err == nil {
		t.Fatal("unknown+committed must be rejected")
	}
	headAfter, hashAfter, err := s.AuditHead(ctx)
	if err != nil || headAfter != headBefore || hashAfter != hashBefore {
		t.Fatalf("failed append moved head: (%d,%s) -> (%d,%s)", headBefore, hashBefore, headAfter, hashAfter)
	}
}

func TestCheckpointsWithLocalPKIAndConcurrentCheckpointers(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	pki, err := localpki.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Empty chain: WithHeadLock must return (nil, nil) without calling fn.
	called := false
	cp, err := s.WithHeadLock(ctx, func(h auditcp.Head, last *auditcp.Checkpoint) (*auditcp.Checkpoint, error) {
		called = true
		return nil, nil
	})
	if err != nil || cp != nil || called {
		t.Fatalf("WithHeadLock on empty chain: cp=%v err=%v called=%v", cp, err, called)
	}

	if _, err := s.Append(ctx, auditRec("tx-cp", 0)); err != nil {
		t.Fatal(err)
	}
	seq, _, ok, err := s.Head(ctx)
	if err != nil || !ok {
		t.Fatalf("Head: ok=%v err=%v", ok, err)
	}

	key, chain, err := pki.SVIDSource()()
	if err != nil {
		t.Fatal(err)
	}
	badCP, err := auditcp.SignV2(key, chain, seq, strings.Repeat("f", 64), time.Now().UTC(), auditcp.ZeroDigest)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Insert(ctx, badCP); err == nil {
		t.Fatal("checkpoint with mismatched head_hash must be rejected by trigger")
	}

	mkCpr := func() *auditcp.Checkpointer {
		return &auditcp.Checkpointer{
			Store:        s,
			SVID:         pki.SVIDSource(),
			EveryRecords: 1,
			Every:        time.Hour,
		}
	}
	c1, c2 := mkCpr(), mkCpr()

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for _, c := range []*auditcp.Checkpointer{c1, c2} {
		wg.Add(1)
		go func(c *auditcp.Checkpointer) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				if _, err := c.Tick(ctx); err != nil {
					errs <- err
					return
				}
			}
		}(c)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= 15; i++ {
			if _, err := s.Append(ctx, auditRec("tx-cp", i)); err != nil {
				errs <- err
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if _, err := c1.Tick(ctx); err != nil {
		t.Fatal(err)
	}

	cps, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) < 2 {
		t.Fatalf("expected >= 2 checkpoints, got %d", len(cps))
	}
	for i := 1; i < len(cps); i++ {
		if cps[i].Seq <= cps[i-1].Seq {
			t.Fatalf("non-increasing checkpoint seq at %d: %d <= %d", i, cps[i].Seq, cps[i-1].Seq)
		}
	}

	// Duplicate Insert is ignored, but triggers reject UPDATE and DELETE.
	if err := s.Insert(ctx, cps[0]); err != nil {
		t.Fatalf("idempotent Insert: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE audit_checkpoints SET alg='ed25519' WHERE seq=?`, int64(cps[0].Seq)); err == nil {
		t.Fatal("UPDATE on audit_checkpoints must be rejected by trigger")
	}
	if _, err := s.DB().ExecContext(ctx, `DELETE FROM audit_checkpoints WHERE seq=?`, int64(cps[0].Seq)); err == nil {
		t.Fatal("DELETE on audit_checkpoints must be rejected by trigger")
	}

	recs, err := s.ListFrom(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := auditcp.ParseTrustBundle(pki.TrustBundlePEM())
	if err != nil {
		t.Fatal(err)
	}
	res, err := auditcp.Verify(&auditcp.Export{
		Format:      auditcp.ExportFormat,
		Records:     recs,
		Checkpoints: cps,
	}, auditcp.Options{
		Roots:             pool,
		ExpectedID:        pki.SPIFFEID(),
		RequireSignedTail: true,
	})
	if err != nil {
		t.Fatalf("auditcp.Verify: %v", err)
	}
	if res.Checkpoints != len(cps) || res.UnsignedTail != 0 {
		t.Fatalf("unexpected verify result: %+v", res)
	}
}

func TestApprovalGateOnPendingSyncAndLifecycle(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	// Synchronous OnPending calling GetApproval, ListPending, and Decide must NOT deadlock.
	g := localstore.NewApprovalGate(s)
	g.PollInterval = 10 * time.Millisecond
	var hookSeen atomic.Bool
	g.OnPending = func(a localstore.Approval) {
		hookSeen.Store(true)
		pending, err := g.ListPending(ctx)
		if err != nil || len(pending) != 1 || pending[0].ID != a.ID {
			t.Errorf("ListPending inside OnPending: %+v err=%v", pending, err)
			return
		}
		got, err := g.GetApproval(ctx, a.ID)
		if err != nil || got.ID != a.ID {
			t.Errorf("GetApproval inside OnPending: %+v err=%v", got, err)
			return
		}
		if _, err := g.Decide(ctx, a.ID, true, "operator-sync"); err != nil {
			t.Errorf("Decide inside OnPending: %v", err)
		}
	}

	req := auth.ApprovalRequest{
		TxID:        "tx-sync",
		StepK:       1,
		ToolName:    "k8s_rollout_restart",
		ResourceKey: "ns/web",
		Request:     []byte(`{"name":"web"}`),
		RequestedBy: localpki.DefaultSPIFFEID,
		TTL:         time.Minute,
	}
	dec, err := g.RequestApproval(ctx, req)
	if err != nil || !dec.Approved() || dec.DecidedBy != "operator-sync" || !hookSeen.Load() {
		t.Fatalf("sync OnPending decision=%+v err=%v hook=%v", dec, err, hookSeen.Load())
	}

	// Single-shot trigger rejects direct SQL UPDATE on decided row.
	if _, err := s.DB().ExecContext(ctx, `UPDATE approvals SET state='denied', decided_by='evil' WHERE id=?`, dec.ID); err == nil {
		t.Fatal("trigger must forbid re-deciding a decided approval")
	}

	// Idempotent replay with reformatted JSON reuses approved row.
	reformatted := req
	reformatted.Request = []byte(`{ "name" : "web" }`)
	dec2, err := g.RequestApproval(ctx, reformatted)
	if err != nil || dec2.ID != dec.ID || !dec2.Approved() {
		t.Fatalf("replay: %+v err=%v", dec2, err)
	}

	// Different operation on same (tx_id, step_k) fails with ErrApprovalMismatch.
	mismatch := req
	mismatch.ToolName = "k8s_scale"
	if d, err := g.RequestApproval(ctx, mismatch); !errors.Is(err, auth.ErrApprovalMismatch) || d.Approved() {
		t.Fatalf("expected ErrApprovalMismatch, got d=%+v err=%v", d, err)
	}
}

func TestApprovalGateErrorsConcurrencyExpiryAndCancel(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	g := localstore.NewApprovalGate(s)
	g.PollInterval = 15 * time.Millisecond

	// Self-approval, unknown ID, empty operator, concurrent Decide -> 1 wins.
	pendingCh := make(chan localstore.Approval, 4)
	g.OnPending = func(a localstore.Approval) { pendingCh <- a }

	goErrCh := make(chan auth.ApprovalDecision, 1)
	go func() {
		d, err := g.RequestApproval(ctx, auth.ApprovalRequest{
			TxID: "tx-life", StepK: 0, ToolName: "t", RequestedBy: "requester", TTL: time.Minute,
		})
		if err != nil {
			t.Errorf("RequestApproval: %v", err)
		}
		goErrCh <- d
	}()
	a := <-pendingCh

	// Trigger forbids mutating immutable request fields while pending.
	if _, err := s.DB().ExecContext(ctx, `UPDATE approvals SET op_digest='tamper' WHERE id=?`, a.ID); err == nil {
		t.Fatal("trigger must forbid mutating op_digest on pending row")
	}
	if _, err := g.Decide(ctx, a.ID, true, "requester"); !errors.Is(err, auth.ErrSelfApproval) {
		t.Fatalf("self-approval: %v", err)
	}
	if _, err := g.Decide(ctx, "missing-id", true, "op"); !errors.Is(err, auth.ErrApprovalNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
	if _, err := g.Decide(ctx, a.ID, true, ""); err == nil {
		t.Fatal("empty operator must be rejected")
	}

	var wins, already atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := g.Decide(ctx, a.ID, i%2 == 0, "operator-alice")
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, auth.ErrAlreadyDecided):
				already.Add(1)
			default:
				t.Errorf("concurrent Decide %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 || already.Load() != 19 {
		t.Fatalf("wins=%d already=%d, want 1/19", wins.Load(), already.Load())
	}
	<-goErrCh

	// TTL expiry returns expired decision with nil error, and late Decide returns ErrApprovalExpired.
	expDec, err := g.RequestApproval(ctx, auth.ApprovalRequest{
		TxID: "tx-exp", StepK: 0, ToolName: "t", RequestedBy: "requester", TTL: 80 * time.Millisecond,
	})
	if err != nil || expDec.Approved() || expDec.State != auth.ApprovalExpired {
		t.Fatalf("expired decision: %+v err=%v", expDec, err)
	}
	if _, err := g.Decide(ctx, expDec.ID, true, "op"); !errors.Is(err, auth.ErrApprovalExpired) {
		t.Fatalf("late decide: %v", err)
	}

	// Context cancellation at every yield point must deterministically expire and leave 0 pending rows.
	g.OnPending = nil
	for i := 0; i < 30; i++ {
		tx := fmt.Sprintf("tx-cancel-%d", i)
		cctx, cancel := context.WithCancel(ctx)
		resCh := make(chan struct {
			d   auth.ApprovalDecision
			err error
		}, 1)
		go func() {
			d, err := g.RequestApproval(cctx, auth.ApprovalRequest{
				TxID: tx, StepK: 0, ToolName: "t", RequestedBy: "requester", TTL: time.Minute,
			})
			resCh <- struct {
				d   auth.ApprovalDecision
				err error
			}{d, err}
		}()
		for y := 0; y < i%8; y++ {
			runtime.Gosched()
		}
		cancel()
		res := <-resCh
		if !errors.Is(res.err, context.Canceled) || res.d.Approved() || res.d.State != auth.ApprovalExpired {
			t.Fatalf("cancel iter %d: d=%+v err=%v", i, res.d, res.err)
		}
		var pending int
		if err := s.DB().QueryRowContext(ctx, `SELECT count(*) FROM approvals WHERE tx_id=? AND state='pending'`, tx).Scan(&pending); err != nil || pending != 0 {
			t.Fatalf("cancel iter %d left %d pending rows (err=%v)", i, pending, err)
		}
	}
}

type mapExecutor struct {
	mu      sync.Mutex
	state   map[string]float64
	history []string
}

func (m *mapExecutor) Execute(_ context.Context, req tnr.ExecRequest) (tnr.Envelope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.history = append(m.history, req.Tool)
	switch req.Tool {
	case "k8s_get":
		return tnr.Envelope{
			Input:  req.Args,
			Output: map[string]any{"replicas": m.state[req.ResourceKey]},
		}, nil
	case "k8s_scale":
		prev := m.state[req.ResourceKey]
		next := req.Args["replicas"].(float64)
		m.state[req.ResourceKey] = next
		return tnr.Envelope{
			PreState: map[string]any{"replicas": prev},
			Input:    req.Args,
			Output:   map[string]any{"replicas": next},
		}, nil
	case "k8s_restart":
		return tnr.Envelope{
			Input:  req.Args,
			Output: map[string]any{"restarted": true},
		}, nil
	default:
		return tnr.Envelope{}, fmt.Errorf("unknown tool %s", req.Tool)
	}
}

func TestTNREngineEndToEndWithLocalStoreAndPKI(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	gate := localstore.NewApprovalGate(s)
	gate.PollInterval = 10 * time.Millisecond
	gate.OnPending = func(a localstore.Approval) {
		go func() {
			_, _ = gate.Decide(context.Background(), a.ID, true, "operator-alice")
		}()
	}

	reg, err := tnr.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range []ooc.ToolReversibility{
		{ToolName: "k8s_get", Version: "1.0.0", ReversibilityClass: ooc.ReversibilityReadonly, RiskTier: ooc.RiskLow},
		{
			ToolName:           "k8s_scale",
			Version:            "1.0.0",
			ReversibilityClass: ooc.ReversibilityCompensable,
			InverseTool:        "k8s_scale",
			ParamMapping:       []ooc.ParamMapping{{SourceJSONPath: "$.pre_state.replicas", TargetPath: "replicas"}},
			RiskTier:           ooc.RiskMedium,
		},
		{
			ToolName:           "k8s_restart",
			Version:            "1.0.0",
			ReversibilityClass: ooc.ReversibilityIrreversible,
			RequiresApproval:   true,
			RiskTier:           ooc.RiskHigh,
		},
	} {
		if err := reg.Register(tr); err != nil {
			t.Fatal(err)
		}
	}

	exec := &mapExecutor{state: map[string]float64{"ns/web": 2}}
	var regress atomic.Bool
	engine, err := tnr.NewEngine(tnr.Config{
		Registry:    reg,
		Executor:    exec,
		Locks:       s,
		WAL:         s,
		Audit:       s,
		Gate:        gate,
		LockTTL:     5 * time.Second,
		RenewEvery:  time.Second,
		ApprovalTTL: time.Minute,
		Oracle: tnr.OracleFunc(func(_ context.Context, sc tnr.StepCheck) (tnr.OracleReading, error) {
			if regress.Load() && sc.Tool == "k8s_scale" {
				return tnr.OracleReading{PreMu: 0.1, PostMu: 0.9}, errors.New("5xx spike")
			}
			return tnr.OracleReading{PreMu: 0.1, PostMu: 0.1}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	id, err := auth.FromVerifiedIdentity(localpki.DefaultSPIFFEID, localpki.DefaultSPIFFEID, []string{localpki.DefaultSPIFFEID})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Happy path commit across readonly + compensable + approved irreversible.
	res, err := engine.Execute(ctx, tnr.Chain{
		TxID:     "tx-e2e-ok",
		Identity: id,
		Calls: []tnr.ToolCall{
			{Tool: "k8s_get", ResourceKey: "ns/web"},
			{Tool: "k8s_scale", ResourceKey: "ns/web", Args: map[string]any{"replicas": 4}},
			{Tool: "k8s_restart", ResourceKey: "ns/web"},
		},
	})
	if err != nil || res.State != graphstore.TxCommitted {
		t.Fatalf("Execute happy path: state=%s err=%v", res.State, err)
	}
	if exec.state["ns/web"] != 4 {
		t.Fatalf("replicas = %v, want 4", exec.state["ns/web"])
	}

	// 2. Regression path triggers Zero-LLM LIFO compensation back to 4.
	regress.Store(true)
	res2, err2 := engine.Execute(ctx, tnr.Chain{
		TxID:     "tx-e2e-rollback",
		Identity: id,
		Calls: []tnr.ToolCall{
			{Tool: "k8s_scale", ResourceKey: "ns/web", Args: map[string]any{"replicas": 1}},
		},
	})
	if !errors.Is(err2, tnr.ErrRegression) || res2.State != graphstore.TxCompensated {
		t.Fatalf("Execute regression: state=%s err=%v", res2.State, err2)
	}
	if exec.state["ns/web"] != 4 {
		t.Fatalf("compensation did not restore replicas=4, got %v", exec.state["ns/web"])
	}

	// 3. Crash recovery on an open TxExecuting WAL record rolls back LIFO to TxCompensated.
	regress.Store(false)
	crashSteps, _ := json.Marshal(map[string]any{
		"v": 1,
		"identity": map[string]any{
			"spiffe_id":   localpki.DefaultSPIFFEID,
			"actor_chain": []string{localpki.DefaultSPIFFEID},
			"audience":    localpki.DefaultSPIFFEID,
		},
		"steps": []map[string]any{
			{
				"tool":          "k8s_scale",
				"resource_key":  "ns/crash",
				"args":          map[string]any{"replicas": 9},
				"class":         "compensable",
				"inverse_tool":  "k8s_scale",
				"param_mapping": []ooc.ParamMapping{{SourceJSONPath: "$.pre_state.replicas", TargetPath: "replicas"}},
				"status":        "done",
				"envelope": map[string]any{
					"pre_state": map[string]any{"replicas": 5},
				},
			},
		},
	})
	exec.state["ns/crash"] = 9
	if err := s.SaveCheckpoint(ctx, graphstore.TxWALRecord{
		TxID:  "tx-e2e-crash",
		State: graphstore.TxExecuting,
		StepK: 0,
		Steps: crashSteps,
	}); err != nil {
		t.Fatal(err)
	}
	recs, err := engine.Recover(ctx, tnr.WithTxIDs("tx-e2e-crash"))
	if err != nil || len(recs) != 1 || recs[0].Err != nil || recs[0].Result.State != graphstore.TxCompensated {
		t.Fatalf("Recover: %+v err=%v", recs, err)
	}
	if exec.state["ns/crash"] != 5 {
		t.Fatalf("crash recover did not restore replicas=5, got %v", exec.state["ns/crash"])
	}

	// Verify full unbroken audit chain.
	allAudit, err := s.ListFrom(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	v, err := ooc.NewValidator()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyAuditChainFrom(allAudit, 0, ooc.GenesisPrevHash); err != nil {
		t.Fatalf("VerifyAuditChainFrom: %v", err)
	}
}

func TestAuditCheckpointsV2RejectsNullPrevDigest(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	pki, err := localpki.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	rec, err := s.Append(ctx, auditRec("tx-cp-v2-null", 0))
	if err != nil {
		t.Fatal(err)
	}
	key, chain, err := pki.SVIDSource()()
	if err != nil {
		t.Fatal(err)
	}
	validCP, err := auditcp.SignV2(key, chain, uint64(rec.Seq), rec.Hash, time.Now().UTC(), auditcp.ZeroDigest)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Raw SQL INSERT with version = 2 and prev_checkpoint_digest = NULL must be rejected by CHECK.
	if _, err := s.DB().ExecContext(ctx, `
INSERT INTO audit_checkpoints (version, seq, head_hash, created_at, spiffe_id, alg, sig, leaf_cert_pem, intermediates_pem, prev_checkpoint_digest)
VALUES (2, ?, ?, ?, ?, ?, ?, ?, '', NULL)`,
		int64(validCP.Seq), validCP.HeadHash, validCP.CreatedAt, validCP.SpiffeID, validCP.Alg, validCP.Sig, validCP.LeafCertPEM); err == nil {
		t.Fatal("raw SQL INSERT with version=2 and prev_checkpoint_digest=NULL must be rejected")
	}

	// 2. Store.Insert with Version = 2 and PrevCheckpointDigest = "" must be rejected by CHECK.
	badCP := validCP
	badCP.PrevCheckpointDigest = ""
	if err := s.Insert(ctx, badCP); err == nil {
		t.Fatal("Store.Insert with Version=2 and empty PrevCheckpointDigest must be rejected")
	}

	// Confirm nothing was persisted, and a valid v2 checkpoint still inserts cleanly.
	cps, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 0 {
		t.Fatalf("expected 0 checkpoints after rejected inserts, got %d", len(cps))
	}
	if err := s.Insert(ctx, validCP); err != nil {
		t.Fatalf("valid v2 Insert failed: %v", err)
	}
}
