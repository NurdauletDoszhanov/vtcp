package tnr

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
)

// crash runs Execute in a goroutine that is parked forever (inside the
// executor) at the first call matching crashOn, leaving the WAL exactly as a
// killed process would: no cleanup, lease not released.
func crash(t *testing.T, r *rig, eng *Engine, ch Chain, crashOn func(call) bool) {
	t.Helper()
	r.exec.mu.Lock()
	r.exec.crashOn = crashOn
	r.exec.mu.Unlock()
	go func() { _, _ = eng.Execute(context.Background(), ch) }()
	select {
	case <-r.exec.crashSig:
	case <-time.After(5 * time.Second):
		t.Fatal("crash point never reached")
	}
	r.exec.mu.Lock()
	r.exec.crashOn = nil
	r.exec.mu.Unlock()
}

// recoverUntilAcquired retries while the crashed process' lease is still live.
func recoverUntilAcquired(t *testing.T, e *Engine, txID string) Recovery {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		recs, err := e.Recover(context.Background(), WithTxPrefix(txID))
		if err != nil {
			t.Fatal(err)
		}
		for _, rc := range recs {
			if rc.TxID != txID {
				continue
			}
			if errors.Is(rc.Err, graphstore.ErrLockHeld) && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
				goto again
			}
			return rc
		}
		t.Fatalf("tx %s not found among pending", txID)
	again:
	}
}

func TestRecoverCompensatesAfterCrashInFlightStepIsIndeterminate(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 11, "ns/b": 22})
	// Crashing process: leases are never renewed (RenewEvery huge) and expire after 250ms.
	crashed := r.engine(t, 250*time.Millisecond, time.Hour)
	crash(t, r, crashed, r.chain("tx-crash", scale("ns/a", 100), scale("ns/b", 200)),
		func(c call) bool { return c.Resource == "ns/b" && !c.Compensation })

	rec, _ := r.wal.Get(context.Background(), "tx-crash")
	if rec.State != graphstore.TxExecuting || rec.StepK != 1 {
		t.Fatalf("crash left WAL at %s/%d", rec.State, rec.StepK)
	}
	fresh := r.engine(t, 30*time.Second, 0)
	rc := recoverUntilAcquired(t, fresh, "tx-crash")
	// Step a is compensated; step b was in flight so its outcome is unknown: tx ends failed for an operator.
	if rc.Result.State != graphstore.TxFailed || r.exec.get("ns/a") != 11 {
		t.Fatalf("recovery %+v a=%v", rc, r.exec.get("ns/a"))
	}
	if rc.Err == nil {
		t.Fatal("an indeterminate step must surface as an error")
	}
	if recs, _ := fresh.Recover(context.Background(), WithTxPrefix("tx-crash")); len(recs) != 0 {
		t.Fatalf("terminal tx must not be recovered again: %+v", recs)
	}
	verifyChain(t, r.audit.recs)
}

func TestRecoverResumesInterruptedCompensation(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1, "ns/b": 2, "ns/c": 3})
	r.oracleErr = func(s StepCheck) error {
		if s.StepK == 2 {
			return oracle.ErrRegression
		}
		return nil
	}
	crashed := r.engine(t, 250*time.Millisecond, time.Hour)
	// Die during the compensation of ns/b (after ns/c was compensated).
	crash(t, r, crashed, r.chain("tx-comp-crash", scale("ns/a", 10), scale("ns/b", 20), scale("ns/c", 30)),
		func(c call) bool { return c.Compensation && c.Resource == "ns/b" })
	rec, _ := r.wal.Get(context.Background(), "tx-comp-crash")
	if rec.State != graphstore.TxCompensating {
		t.Fatalf("WAL state %s", rec.State)
	}
	fresh := r.engine(t, 30*time.Second, 0)
	rc := recoverUntilAcquired(t, fresh, "tx-comp-crash")
	if rc.Err != nil || rc.Result.State != graphstore.TxCompensated {
		t.Fatalf("recovery %+v", rc)
	}
	if r.exec.get("ns/a") != 1 || r.exec.get("ns/b") != 2 || r.exec.get("ns/c") != 3 {
		t.Fatalf("not fully restored: %v %v %v", r.exec.get("ns/a"), r.exec.get("ns/b"), r.exec.get("ns/c"))
	}
	// ns/c compensation happened exactly once (it was already compensated before the crash).
	n := 0
	for _, c := range r.exec.callList() {
		if c.Compensation && c.Resource == "ns/c" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("ns/c compensated %d times", n)
	}
	verifyChain(t, r.audit.recs)
}

func TestRecoverPendingIsAbortedAndLiveLeaseDefers(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1})
	// A crashed tx that only reached "pending".
	doc := walDoc{V: 1, Identity: walIdentity{SpiffeID: callerID, ActorChain: []string{callerID}, Audience: gatewayID},
		Steps: []stepRec{{Tool: "k8s_scale", ResourceKey: "ns/a", Args: map[string]any{"replicas": 2.0}, Class: ooc.ReversibilityCompensable, Status: stPending}}}
	raw, _ := jsonMarshal(doc)
	if err := r.wal.SaveCheckpoint(context.Background(), graphstore.TxWALRecord{TxID: "tx-pend", State: graphstore.TxPending, Steps: raw}); err != nil {
		t.Fatal(err)
	}
	recs, err := r.eng.Recover(context.Background(), WithTxIDs("tx-pend", "tx-live"))
	if err != nil || len(recs) != 1 || recs[0].Err != nil || recs[0].Result.State != graphstore.TxAborted {
		t.Fatalf("recs %+v err %v", recs, err)
	}
	if len(r.exec.callList()) != 0 {
		t.Fatal("pending tx must not execute anything")
	}

	// Live lease of the (supposedly dead) owner defers recovery instead of racing it.
	crashed := r.engine(t, time.Minute, time.Hour)
	crash(t, r, crashed, r.chain("tx-live", scale("ns/a", 5)), func(c call) bool { return !c.Compensation })
	// step in flight => no done steps => no lock needed; make one done step instead:
	rec, _ := r.wal.Get(context.Background(), "tx-live")
	if rec.State != graphstore.TxExecuting {
		t.Fatalf("state %s", rec.State)
	}
	r.wal.mu.Lock()
	d, _ := decodeDoc(rec.Steps)
	d.Steps[0].Status = stDone
	d.Steps[0].Envelope = []byte(`{"pre_state":{"replicas":1},"input":{},"output":{}}`)
	raw, _ = jsonMarshal(d)
	r.wal.txs["tx-live"] = graphstore.TxWALRecord{TxID: "tx-live", State: graphstore.TxExecuting, StepK: 0, Steps: raw}
	r.wal.mu.Unlock()
	recs, _ = r.eng.Recover(context.Background(), WithTxIDs("tx-pend", "tx-live"))
	var live *Recovery
	for i := range recs {
		if recs[i].TxID == "tx-live" {
			live = &recs[i]
		}
	}
	if live == nil || !errors.Is(live.Err, graphstore.ErrLockHeld) {
		t.Fatalf("recovery must be deferred while the old lease is live: %+v", live)
	}
	if rec, _ := r.wal.Get(context.Background(), "tx-live"); terminal(rec.State) {
		t.Fatal("deferred tx must stay open")
	}
}

func TestRecoverIsScopedByPrefixOrIDs(t *testing.T) {
	r := newRig(t, nil)
	mk := func(id string) {
		doc := walDoc{V: 1, Identity: walIdentity{SpiffeID: callerID, ActorChain: []string{callerID}, Audience: gatewayID},
			Steps: []stepRec{{Tool: "k8s_get", Class: ooc.ReversibilityReadonly, Status: stPending}}}
		raw, _ := jsonMarshal(doc)
		if err := r.wal.SaveCheckpoint(context.Background(), graphstore.TxWALRecord{TxID: id, State: graphstore.TxPending, Steps: raw}); err != nil {
			t.Fatal(err)
		}
	}
	mk("mine-1")
	mk("mine-2")
	mk("theirs-1")
	recs, err := r.eng.Recover(context.Background(), WithTxPrefix("mine-"))
	if err != nil || len(recs) != 2 {
		t.Fatalf("prefix: %+v %v", recs, err)
	}
	if rec, _ := r.wal.Get(context.Background(), "theirs-1"); rec.State != graphstore.TxPending {
		t.Fatal("foreign tx must be untouched")
	}
	recs, _ = r.eng.Recover(context.Background(), WithTxIDs("nothing"))
	if len(recs) != 0 {
		t.Fatalf("ids: %+v", recs)
	}
	recs, _ = r.eng.Recover(context.Background())
	if len(recs) != 1 || recs[0].TxID != "theirs-1" {
		t.Fatalf("unscoped recovers the rest: %+v", recs)
	}
}
