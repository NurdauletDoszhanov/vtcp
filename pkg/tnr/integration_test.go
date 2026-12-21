//go:build integration

package tnr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/auth/authtest"
	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
)

const defaultDSN = "postgresql://vtcp:vtcp@127.0.0.1:15432/vtcp"

// pgRig runs the engine against the REAL PostgreSQL. Unreachable PG fails the test (never skips).
type pgRig struct {
	pg     *graphstore.PG
	gate   *graphstore.PGApprovalGate
	exec   *fakeExec
	prefix string
	id     auth.Identity
}

func newPGRig(t *testing.T, initial func(prefix string) map[string]float64) *pgRig {
	t.Helper()
	dsn := os.Getenv("VTCP_POSTGRES_DSN")
	if dsn == "" {
		dsn = defaultDSN
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pg, err := graphstore.New(ctx, dsn)
	if err != nil {
		t.Fatalf("PostgreSQL unreachable at %s (integration tests require it): %v", dsn, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	if err := pg.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	prefix := fmt.Sprintf("it%d-%s-", time.Now().UnixNano(), t.Name())
	id := authtest.NewCA(t).Identity(t, callerID, gatewayID)
	g := graphstore.NewApprovalGate(pg)
	g.PollInterval = 20 * time.Millisecond
	r := &pgRig{pg: pg, gate: g, prefix: prefix, id: id}
	r.exec = newFakeExec(initial(prefix))
	return r
}

func (r *pgRig) engine(t *testing.T, ttl, renew time.Duration, oracleErr func(StepCheck) error) *Engine {
	t.Helper()
	e, err := NewEngine(Config{Registry: testRegistry(t), Executor: r.exec, Locks: r.pg, WAL: r.pg, Audit: r.pg, Gate: r.gate,
		Oracle: OracleFunc(func(_ context.Context, s StepCheck) (OracleReading, error) {
			if oracleErr != nil {
				if err := oracleErr(s); err != nil {
					return OracleReading{}, err
				}
			}
			return OracleReading{PreMu: 1, PostMu: 1.2}, nil
		}),
		LockTTL: ttl, RenewEvery: renew, ApprovalTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (r *pgRig) chain(tx string, calls ...ToolCall) Chain {
	return Chain{TxID: r.prefix + tx, Identity: r.id, Calls: calls}
}

func (r *pgRig) res(n string) string { return r.prefix + n }

// verifyFrom checks that all audit records appended since startSeq form one valid, gap-free chain.
func verifyFrom(t *testing.T, pg *graphstore.PG, startSeq uint64, startPrev string) []ooc.AuditRecord {
	t.Helper()
	recs, err := pg.ListFrom(context.Background(), startSeq)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := ooc.NewValidator()
	if len(recs) > 0 {
		if err := v.VerifyAuditChainFrom(recs, startSeq, startPrev); err != nil {
			t.Fatalf("audit chain broken: %v", err)
		}
	}
	return recs
}

func head(t *testing.T, pg *graphstore.PG) (uint64, string) {
	t.Helper()
	n, h, err := pg.AuditHead(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return n, h
}

func TestIntegrationConcurrentAuditAppendsKeepOneChain(t *testing.T) {
	const n = 12
	r := newPGRig(t, func(p string) map[string]float64 {
		m := map[string]float64{}
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("%sr%d", p, i)] = float64(i)
		}
		return m
	})
	seq0, prev0 := head(t, r.pg)
	e := r.engine(t, 30*time.Second, 0, nil)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := r.res(fmt.Sprintf("r%d", i))
			out, err := e.Execute(context.Background(), r.chain(fmt.Sprintf("c%d", i), scale(res, 50), scale(res, 60)))
			if err != nil || out.State != graphstore.TxCommitted {
				t.Errorf("chain %d: %+v %v", i, out, err)
			}
		}()
	}
	wg.Wait()
	recs := verifyFrom(t, r.pg, seq0, prev0)
	mine := 0
	for _, rec := range recs {
		if len(rec.TxID) >= len(r.prefix) && rec.TxID[:len(r.prefix)] == r.prefix {
			mine++
		}
	}
	if mine != 2*n {
		t.Fatalf("own records = %d, want %d", mine, 2*n)
	}
}

func TestIntegrationRegressionCompensationOnRealStores(t *testing.T) {
	r := newPGRig(t, func(p string) map[string]float64 { return map[string]float64{p + "a": 4, p + "b": 6} })
	seq0, prev0 := head(t, r.pg)
	e := r.engine(t, 30*time.Second, 0, func(s StepCheck) error {
		if s.StepK == 1 {
			return oracle.ErrRegression
		}
		return nil
	})
	res, err := e.Execute(context.Background(), r.chain("tx", scale(r.res("a"), 40), scale(r.res("b"), 60)))
	if !errors.Is(err, ErrRegression) || res.State != graphstore.TxCompensated {
		t.Fatalf("res %+v err %v", res, err)
	}
	if r.exec.get(r.res("a")) != 4 || r.exec.get(r.res("b")) != 6 {
		t.Fatal("state not restored")
	}
	rec, err := r.pg.Get(context.Background(), r.prefix+"tx")
	if err != nil || rec.State != graphstore.TxCompensated {
		t.Fatalf("wal %+v %v", rec, err)
	}
	if len(verifyFrom(t, r.pg, seq0, prev0)) < 4 {
		t.Fatal("expected >= 4 audit records")
	}
	// Locks must be free again.
	l, err := r.pg.Acquire(context.Background(), r.res("a"), "probe", time.Second)
	if err != nil {
		t.Fatalf("lock not released: %v", err)
	}
	_ = r.pg.Release(context.Background(), r.res("a"), "probe", l.FencingToken)
}

func TestIntegrationLockContention(t *testing.T) {
	r := newPGRig(t, func(p string) map[string]float64 { return map[string]float64{p + "a": 1} })
	e := r.engine(t, 30*time.Second, 0, nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	committed, held := 0, 0
	gate := make(chan struct{})
	r.exec.failOn = func(c call) error { <-gate; return nil } // keep the winner inside its step
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := e.Execute(context.Background(), r.chain(fmt.Sprintf("t%d", i), scale(r.res("a"), float64(10+i))))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && res.State == graphstore.TxCommitted:
				committed++
			case errors.Is(err, graphstore.ErrLockHeld) && res.State == graphstore.TxAborted:
				held++
			default:
				t.Errorf("tx %d: %+v %v", i, res, err)
			}
		}()
	}
	// Losers return quickly while the winner is parked; then release it.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		h := held
		mu.Unlock()
		if h == 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(gate)
	wg.Wait()
	if committed != 1 || held != 5 {
		t.Fatalf("committed=%d held=%d", committed, held)
	}
	if n := len(r.exec.callList()); n != 1 {
		t.Fatalf("exactly one executor call expected, got %d", n)
	}
}

func TestIntegrationLeaseExpiryFencesOutStaleOwner(t *testing.T) {
	r := newPGRig(t, func(p string) map[string]float64 { return map[string]float64{p + "a": 1} })
	// Renewal disabled and TTL tiny: the lease dies while step 0 is running.
	stale := r.engine(t, 300*time.Millisecond, time.Hour, nil)
	var thief graphstore.ALock
	var thiefErr error
	r.exec.failOn = func(c call) error {
		if c.Compensation {
			return nil
		}
		time.Sleep(450 * time.Millisecond) // lease expires
		thief, thiefErr = r.pg.Acquire(context.Background(), r.res("a"), "other-tx", time.Minute)
		return nil
	}
	res, err := stale.Execute(context.Background(), r.chain("tx", scale(r.res("a"), 2), scale(r.res("a"), 3)))
	if thiefErr != nil {
		t.Fatalf("takeover failed: %v", thiefErr)
	}
	t.Cleanup(func() { _ = r.pg.Release(context.Background(), r.res("a"), "other-tx", thief.FencingToken) })
	if !errors.Is(err, ErrFenceLost) {
		t.Fatalf("want ErrFenceLost, got %v (%+v)", err, res)
	}
	// Step 1 never ran and no compensation touched the resource now owned by another tx.
	calls := r.exec.callList()
	if len(calls) != 1 || calls[0].Compensation {
		t.Fatalf("calls %+v", calls)
	}
	if res.State != graphstore.TxFailed {
		t.Fatalf("a stale owner cannot compensate: state %s", res.State)
	}
	if ok, err := r.pg.ValidateFence(context.Background(), r.res("a"), thief.FencingToken); err != nil || !ok {
		t.Fatalf("thief's fence must remain valid: %v %v", ok, err)
	}
}

func TestIntegrationCrashReplay(t *testing.T) {
	r := newPGRig(t, func(p string) map[string]float64 { return map[string]float64{p + "a": 7, p + "b": 9} })
	seq0, prev0 := head(t, r.pg)
	crashed := r.engine(t, 400*time.Millisecond, time.Hour, nil)
	b := r.res("b")
	r.exec.mu.Lock()
	r.exec.crashOn = func(c call) bool { return c.Resource == b && !c.Compensation }
	r.exec.mu.Unlock()
	go func() {
		_, _ = crashed.Execute(context.Background(), r.chain("tx", scale(r.res("a"), 70), scale(b, 90)))
	}()
	select {
	case <-r.exec.crashSig:
	case <-time.After(10 * time.Second):
		t.Fatal("crash point never reached")
	}
	r.exec.mu.Lock()
	r.exec.crashOn = nil
	r.exec.mu.Unlock()

	rec, err := r.pg.Get(context.Background(), r.prefix+"tx")
	if err != nil || rec.State != graphstore.TxExecuting || rec.StepK != 1 {
		t.Fatalf("crash left %+v %v", rec, err)
	}
	fresh := r.engine(t, 30*time.Second, 0, nil)
	var rc *Recovery
	deadline := time.Now().Add(10 * time.Second)
	for rc == nil || errors.Is(rc.Err, graphstore.ErrLockHeld) {
		if time.Now().After(deadline) {
			t.Fatalf("recovery never acquired the lease: %+v", rc)
		}
		recs, err := fresh.Recover(context.Background(), WithTxPrefix(r.prefix))
		if err != nil {
			t.Fatal(err)
		}
		rc = nil
		for i := range recs {
			if recs[i].TxID == r.prefix+"tx" {
				rc = &recs[i]
			}
		}
		if rc == nil {
			t.Fatal("crashed tx missing from pending list")
		}
		if errors.Is(rc.Err, graphstore.ErrLockHeld) {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if rc.Result.State != graphstore.TxFailed || r.exec.get(r.res("a")) != 7 {
		t.Fatalf("recovery %+v a=%v", rc, r.exec.get(r.res("a")))
	}
	got, _ := r.pg.Get(context.Background(), r.prefix+"tx")
	if got.State != graphstore.TxFailed {
		t.Fatalf("wal state %s", got.State)
	}
	verifyFrom(t, r.pg, seq0, prev0)
}

func TestIntegrationIrreversibleApprovalViaPostgresGate(t *testing.T) {
	r := newPGRig(t, func(p string) map[string]float64 { return map[string]float64{p + "a": 1} })
	seq0, prev0 := head(t, r.pg)
	e := r.engine(t, 30*time.Second, 0, nil)
	restart := ToolCall{Tool: "k8s_rollout_restart", ResourceKey: r.res("web"), Args: map[string]any{"name": "web"}}
	for _, approve := range []bool{false, true} {
		tx := fmt.Sprintf("tx-%v", approve)
		type out struct {
			res Result
			err error
		}
		ch := make(chan out, 1)
		go func() {
			res, err := e.Execute(context.Background(), r.chain(tx, scale(r.res("a"), 5), restart))
			ch <- out{res, err}
		}()
		var pending graphstore.Approval
		deadline := time.Now().Add(10 * time.Second)
		for pending.ID == "" && time.Now().Before(deadline) {
			list, err := r.gate.ListPending(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range list {
				if a.TxID == r.prefix+tx {
					pending = a
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		if pending.ID == "" {
			t.Fatal("approval never requested")
		}
		if got := len(r.exec.callList()); approve == false && got != 0 {
			t.Fatalf("nothing may run before approval, %d calls", got)
		}
		if _, err := r.gate.Decide(context.Background(), pending.ID, approve, "operator-alice"); err != nil {
			t.Fatal(err)
		}
		o := <-ch
		if approve {
			if o.err != nil || o.res.State != graphstore.TxCommitted {
				t.Fatalf("approved: %+v %v", o.res, o.err)
			}
			if last := o.res.Records[len(o.res.Records)-1]; last.ApprovalRef != pending.ID {
				t.Fatalf("audit approval_ref %q != %q", last.ApprovalRef, pending.ID)
			}
		} else if !errors.Is(o.err, ErrApprovalDenied) || o.res.State != graphstore.TxAborted {
			t.Fatalf("denied: %+v %v", o.res, o.err)
		}
	}
	verifyFrom(t, r.pg, seq0, prev0)
}

func TestIntegrationUnknownToolFailsClosedAndIsAudited(t *testing.T) {
	r := newPGRig(t, func(p string) map[string]float64 { return map[string]float64{} })
	seq0, prev0 := head(t, r.pg)
	e := r.engine(t, 30*time.Second, 0, nil)
	res, err := e.Execute(context.Background(), r.chain("tx", ToolCall{Tool: "delete_everything", ResourceKey: r.res("x")}))
	if !errors.Is(err, ErrUnknownReversibility) || res.State != graphstore.TxAborted || len(r.exec.callList()) != 0 {
		t.Fatalf("res %+v err %v", res, err)
	}
	recs := verifyFrom(t, r.pg, seq0, prev0)
	if len(recs) != 1 || recs[0].Outcome != ooc.OutcomeDenied || recs[0].ReversibilityClass != ooc.ReversibilityUnknown {
		t.Fatalf("audit %+v", recs)
	}
}

func TestIntegrationConcurrentExecuteSameTxIDRunsOnce(t *testing.T) {
	r := newPGRig(t, func(p string) map[string]float64 { return map[string]float64{p + "a": 1} })
	e := r.engine(t, 30*time.Second, 0, nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, dup := 0, 0
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.Execute(context.Background(), r.chain("same", scale(r.res("a"), 9)))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrTxExists):
				dup++
			default:
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 || dup != 9 || len(r.exec.callList()) != 1 {
		t.Fatalf("ok=%d dup=%d executor calls=%d", ok, dup, len(r.exec.callList()))
	}
}

func TestIntegrationApprovedRowDoesNotAuthorizeDifferentOperation(t *testing.T) {
	r := newPGRig(t, func(p string) map[string]float64 { return map[string]float64{} })
	e := r.engine(t, 30*time.Second, 0, nil)
	web := r.res("web")
	call := func(name string) ToolCall {
		return ToolCall{Tool: "k8s_rollout_restart", ResourceKey: web, Args: map[string]any{"name": name}}
	}
	// Pre-seed an approved row for (tx, step 0) bound to name=web.
	req := auth.ApprovalRequest{TxID: r.prefix + "tx", StepK: 0, ToolName: "k8s_rollout_restart", ResourceKey: web,
		RequestedBy: callerID, Request: []byte(`{"name":"web"}`), TTL: time.Minute}
	ch := make(chan error, 1)
	go func() { _, err := r.gate.RequestApproval(context.Background(), req); ch <- err }()
	var row graphstore.Approval
	for row.ID == "" {
		list, _ := r.gate.ListPending(context.Background())
		for _, a := range list {
			if a.TxID == req.TxID {
				row = a
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := r.gate.Decide(context.Background(), row.ID, true, "operator-alice"); err != nil {
		t.Fatal(err)
	}
	if err := <-ch; err != nil {
		t.Fatal(err)
	}
	// Same tx/step/tool/requester but different args: must NOT run.
	res, err := e.Execute(context.Background(), r.chain("tx", call("db")))
	if !errors.Is(err, ErrApprovalDenied) || res.State != graphstore.TxAborted || len(r.exec.callList()) != 0 {
		t.Fatalf("res %+v err %v calls %d", res, err, len(r.exec.callList()))
	}
}
