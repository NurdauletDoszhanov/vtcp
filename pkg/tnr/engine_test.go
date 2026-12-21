package tnr

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
)

func TestCommitTwoStepsAuditsAndReleasesLocks(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 2, "ns/b": 5})
	res, err := r.eng.Execute(context.Background(), r.chain("tx1", scale("ns/a", 4), scale("ns/b", 9)))
	if err != nil || res.State != graphstore.TxCommitted {
		t.Fatalf("res %+v err %v", res, err)
	}
	if r.exec.get("ns/a") != 4 || r.exec.get("ns/b") != 9 {
		t.Fatal("mutations not applied")
	}
	if len(res.Records) != 2 {
		t.Fatalf("records = %d", len(res.Records))
	}
	for i, rec := range res.Records {
		if rec.Outcome != ooc.OutcomeCommitted || rec.StepK != i || rec.SpiffeID != callerID || rec.Audience != gatewayID ||
			len(rec.ActorChain) != 1 || rec.PreMu != 1 || rec.PostMu != 1.5 {
			t.Fatalf("record %d: %+v", i, rec)
		}
	}
	verifyChain(t, r.audit.recs)
	if r.locks.held("ns/a") || r.locks.held("ns/b") {
		t.Fatal("locks must be released")
	}
	if got := r.wal.hist["tx1"]; len(got) < 2 || got[len(got)-1] != graphstore.TxCommitted || got[0] != graphstore.TxPending {
		t.Fatalf("wal states %v", got)
	}
}

func TestRegressionTriggersLIFOCompensationFromPreState(t *testing.T) {
	// Randomised so the inverse parameters cannot be hardcoded: they must come from each step's pre_state.
	a0, b0 := float64(1+rand.Intn(50)), float64(1+rand.Intn(50))
	r := newRig(t, map[string]float64{"ns/a": a0, "ns/b": b0})
	r.oracleErr = func(s StepCheck) error {
		if s.StepK == 1 {
			return oracle.ErrRegression
		}
		return nil
	}
	res, err := r.eng.Execute(context.Background(), r.chain("tx2", scale("ns/a", 100), scale("ns/b", 200)))
	if !errors.Is(err, ErrRegression) || res.State != graphstore.TxCompensated {
		t.Fatalf("res %+v err %v", res, err)
	}
	calls := r.exec.callList()
	want := []struct {
		res  string
		comp bool
		n    float64
	}{{"ns/a", false, 100}, {"ns/b", false, 200}, {"ns/b", true, b0}, {"ns/a", true, a0}}
	if len(calls) != len(want) {
		t.Fatalf("calls %+v", calls)
	}
	for i, w := range want {
		if calls[i].Resource != w.res || calls[i].Compensation != w.comp || calls[i].Args["replicas"] != w.n {
			t.Fatalf("call %d = %+v, want %+v", i, calls[i], w)
		}
	}
	if r.exec.get("ns/a") != a0 || r.exec.get("ns/b") != b0 {
		t.Fatal("state not restored")
	}
	// audit: step0 committed, step1 aborted (regression), compensation b, compensation a
	outs := []ooc.AuditOutcome{ooc.OutcomeCommitted, ooc.OutcomeAborted, ooc.OutcomeAborted, ooc.OutcomeAborted}
	steps := []int{0, 1, 1, 0}
	if len(res.Records) != 4 {
		t.Fatalf("records %d", len(res.Records))
	}
	for i := range outs {
		if res.Records[i].Outcome != outs[i] || res.Records[i].StepK != steps[i] {
			t.Fatalf("record %d: %+v", i, res.Records[i])
		}
	}
	verifyChain(t, r.audit.recs)
	if r.locks.held("ns/a") || r.locks.held("ns/b") {
		t.Fatal("locks must be released after rollback")
	}
}

func TestStaleTelemetryOracleErrorFailsClosed(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 3})
	r.oracleErr = func(StepCheck) error { return oracle.ErrStaleTelemetry }
	res, err := r.eng.Execute(context.Background(), r.chain("tx-stale", scale("ns/a", 8)))
	if !errors.Is(err, ErrRegression) || res.State != graphstore.TxCompensated || r.exec.get("ns/a") != 3 {
		t.Fatalf("res %+v err %v replicas %v", res, err, r.exec.get("ns/a"))
	}
}

func TestInvalidOracleReadingIsRegression(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 3})
	e, err := NewEngine(Config{Registry: testRegistry(t), Executor: r.exec, Locks: r.locks, WAL: r.wal, Audit: r.audit,
		Oracle: OracleFunc(func(context.Context, StepCheck) (OracleReading, error) {
			return OracleReading{PreMu: math.NaN(), PostMu: 1}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Execute(context.Background(), r.chain("tx-nan", scale("ns/a", 8)))
	if !errors.Is(err, ErrRegression) || res.State != graphstore.TxCompensated {
		t.Fatalf("res %+v err %v", res, err)
	}
}

func TestUnknownReversibilityFailsClosed(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1})
	for _, tool := range []string{"never_registered", "mystery_tool"} {
		tx := "tx-unknown-" + tool
		res, err := r.eng.Execute(context.Background(), r.chain(tx,
			scale("ns/a", 5), ToolCall{Tool: tool, ResourceKey: "ns/a", Args: map[string]any{}}))
		if !errors.Is(err, ErrUnknownReversibility) || res.State != graphstore.TxAborted {
			t.Fatalf("%s: res %+v err %v", tool, res, err)
		}
		if len(res.Records) != 1 || res.Records[0].Outcome != ooc.OutcomeDenied ||
			res.Records[0].ReversibilityClass != ooc.ReversibilityUnknown || res.Records[0].StepK != 1 {
			t.Fatalf("%s: audit %+v", tool, res.Records)
		}
	}
	if n := len(r.exec.callList()); n != 0 {
		t.Fatalf("executor must not run any step of a chain containing an unknown tool, ran %d", n)
	}
	if r.exec.get("ns/a") != 1 {
		t.Fatal("nothing may be mutated")
	}
}

func TestIrreversibleNeedsApproval(t *testing.T) {
	call := ToolCall{Tool: "k8s_rollout_restart", ResourceKey: "ns/web", Args: map[string]any{"name": "web"}}
	t.Run("approved", func(t *testing.T) {
		r := newRig(t, map[string]float64{"ns/a": 1})
		res, err := r.eng.Execute(context.Background(), r.chain("tx-ok", scale("ns/a", 2), call))
		if err != nil || res.State != graphstore.TxCommitted {
			t.Fatalf("res %+v err %v", res, err)
		}
		last := res.Records[len(res.Records)-1]
		if last.ReversibilityClass != ooc.ReversibilityIrreversible || last.ApprovalRef != "appr-1" || last.Outcome != ooc.OutcomeCommitted {
			t.Fatalf("record %+v", last)
		}
		if len(last.ActorChain) != 2 || last.ActorChain[1] != "operator:alice" || len(res.Records[0].ActorChain) != 1 {
			t.Fatalf("operator must be appended from the approval row only for the approved step: %v / %v", last.ActorChain, res.Records[0].ActorChain)
		}
		if g := r.gate.reqs[0]; g.ResourceKey != "ns/web" {
			t.Fatalf("approval request must carry the resource key: %+v", g)
		}
		if len(r.gate.reqs) != 1 || r.gate.reqs[0].StepK != 1 || r.gate.reqs[0].RequestedBy != callerID {
			t.Fatalf("gate requests %+v", r.gate.reqs)
		}
		verifyChain(t, r.audit.recs)
	})
	t.Run("denied before any mutation", func(t *testing.T) {
		r := newRig(t, map[string]float64{"ns/a": 1})
		r.gate.decision = auth.ApprovalDecision{ID: "appr-9", State: auth.ApprovalDenied}
		res, err := r.eng.Execute(context.Background(), r.chain("tx-deny", scale("ns/a", 2), call))
		if !errors.Is(err, ErrApprovalDenied) || res.State != graphstore.TxAborted {
			t.Fatalf("res %+v err %v", res, err)
		}
		if len(r.exec.callList()) != 0 || r.exec.get("ns/a") != 1 {
			t.Fatal("approval must be obtained before any step runs")
		}
		if res.Records[0].Outcome != ooc.OutcomeDenied || res.Records[0].ApprovalRef != "appr-9" {
			t.Fatalf("record %+v", res.Records[0])
		}
	})
	t.Run("gate error is deny", func(t *testing.T) {
		r := newRig(t, nil)
		r.gate.decision, r.gate.err = auth.ApprovalDecision{State: auth.ApprovalApproved}, errBoom
		_, err := r.eng.Execute(context.Background(), r.chain("tx-gerr", call))
		if !errors.Is(err, ErrApprovalDenied) || len(r.exec.callList()) != 0 {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("no gate configured is deny", func(t *testing.T) {
		r := newRig(t, nil)
		e, err := NewEngine(Config{Registry: testRegistry(t), Executor: r.exec, Locks: r.locks, WAL: r.wal, Audit: r.audit,
			Oracle: OracleFunc(func(context.Context, StepCheck) (OracleReading, error) { return OracleReading{}, nil })})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Execute(context.Background(), r.chain("tx-nogate", call)); !errors.Is(err, ErrApprovalDenied) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("must be last", func(t *testing.T) {
		r := newRig(t, map[string]float64{"ns/a": 1})
		res, err := r.eng.Execute(context.Background(), r.chain("tx-order", call, scale("ns/a", 2)))
		if !errors.Is(err, ErrInvalidChain) || res.State != graphstore.TxAborted || len(r.exec.callList()) != 0 {
			t.Fatalf("res %+v err %v", res, err)
		}
	})
	t.Run("regression after irreversible escalates", func(t *testing.T) {
		r := newRig(t, map[string]float64{"ns/a": 1})
		r.oracleErr = func(s StepCheck) error {
			if s.StepK == 1 {
				return oracle.ErrRegression
			}
			return nil
		}
		res, err := r.eng.Execute(context.Background(), r.chain("tx-irrev-reg", scale("ns/a", 2), call))
		if !errors.Is(err, ErrCompensationFailed) || !errors.Is(err, ErrRegression) || res.State != graphstore.TxFailed {
			t.Fatalf("res %+v err %v", res, err)
		}
		if last := res.Records[len(res.Records)-1]; last.Outcome != ooc.OutcomeEscalated {
			t.Fatalf("last record %+v", last)
		}
	})
}

func TestCompensationFailureStopsLIFO(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1, "ns/b": 2, "ns/c": 3})
	r.oracleErr = func(s StepCheck) error {
		if s.StepK == 2 {
			return oracle.ErrRegression
		}
		return nil
	}
	r.exec.failOn = func(c call) error {
		if c.Compensation && c.Resource == "ns/b" {
			return errBoom
		}
		return nil
	}
	res, err := r.eng.Execute(context.Background(), r.chain("tx-compfail", scale("ns/a", 10), scale("ns/b", 20), scale("ns/c", 30)))
	if !errors.Is(err, ErrCompensationFailed) || !errors.Is(err, ErrRegression) || res.State != graphstore.TxFailed {
		t.Fatalf("res %+v err %v", res, err)
	}
	// c compensated, b failed, a must NOT have been compensated.
	if r.exec.get("ns/c") != 3 || r.exec.get("ns/a") != 10 {
		t.Fatalf("a=%v c=%v", r.exec.get("ns/a"), r.exec.get("ns/c"))
	}
	last := res.Records[len(res.Records)-1]
	if last.Outcome != ooc.OutcomeEscalated || last.StepK != 1 {
		t.Fatalf("last %+v", last)
	}
	rec, _ := r.wal.Get(context.Background(), "tx-compfail")
	doc, _ := decodeDoc(rec.Steps)
	if doc.Steps[1].Status != stCompensationFailed || doc.Steps[2].Status != stCompensated || doc.Steps[0].Status != stDone {
		t.Fatalf("step statuses %v %v %v", doc.Steps[0].Status, doc.Steps[1].Status, doc.Steps[2].Status)
	}
	if r.locks.held("ns/a") {
		t.Fatal("locks released even on failure")
	}
	verifyChain(t, r.audit.recs)
}

func TestStepFailureCompensatesPrevious(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1, "ns/b": 2})
	r.exec.failOn = func(c call) error {
		if c.Resource == "ns/b" && !c.Compensation {
			return errBoom
		}
		return nil
	}
	res, err := r.eng.Execute(context.Background(), r.chain("tx-stepfail", scale("ns/a", 10), scale("ns/b", 20)))
	if !errors.Is(err, ErrStepFailed) || res.State != graphstore.TxCompensated || r.exec.get("ns/a") != 1 {
		t.Fatalf("res %+v err %v a=%v", res, err, r.exec.get("ns/a"))
	}
	// First step fails: nothing applied -> aborted.
	r2 := newRig(t, map[string]float64{"ns/a": 1})
	r2.exec.failOn = func(call) error { return errBoom }
	res, err = r2.eng.Execute(context.Background(), r2.chain("tx-stepfail0", scale("ns/a", 10)))
	if !errors.Is(err, ErrStepFailed) || res.State != graphstore.TxAborted {
		t.Fatalf("res %+v err %v", res, err)
	}
}

func TestLockContentionAbortsWithoutMutation(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1, "ns/b": 1})
	if _, err := r.locks.Acquire(context.Background(), "ns/b", "someone-else", time.Minute); err != nil {
		t.Fatal(err)
	}
	res, err := r.eng.Execute(context.Background(), r.chain("tx-contend", scale("ns/a", 5), scale("ns/b", 5)))
	if !errors.Is(err, graphstore.ErrLockHeld) || res.State != graphstore.TxAborted {
		t.Fatalf("res %+v err %v", res, err)
	}
	if len(r.exec.callList()) != 0 || r.locks.held("ns/a") {
		t.Fatal("no step may run and acquired locks must be returned")
	}
}

func TestStaleFenceBeforeMutationStopsAndCompensatesEarlierSteps(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1, "ns/b": 1})
	// ns/b's fence goes stale as soon as step 0 has executed.
	r.exec.failOn = func(c call) error {
		if c.Resource == "ns/a" && !c.Compensation {
			r.locks.mu.Lock()
			r.locks.forced["ns/b"] = true
			r.locks.mu.Unlock()
		}
		return nil
	}
	res, err := r.eng.Execute(context.Background(), r.chain("tx-fence", scale("ns/a", 7), scale("ns/b", 8)))
	if !errors.Is(err, ErrFenceLost) || res.State != graphstore.TxCompensated {
		t.Fatalf("res %+v err %v", res, err)
	}
	for _, c := range r.exec.callList() {
		if c.Resource == "ns/b" {
			t.Fatalf("stale-fence step must never execute: %+v", c)
		}
	}
	if r.exec.get("ns/a") != 1 || r.exec.get("ns/b") != 1 {
		t.Fatal("state must be restored / untouched")
	}
}

func TestLeaseRenewedDuringLongStep(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1})
	e := r.engine(t, 150*time.Millisecond, 30*time.Millisecond)
	r.exec.failOn = func(c call) error {
		if !c.Compensation {
			time.Sleep(450 * time.Millisecond) // three TTLs
		}
		return nil
	}
	res, err := e.Execute(context.Background(), r.chain("tx-renew", scale("ns/a", 2)))
	if err != nil || res.State != graphstore.TxCommitted {
		t.Fatalf("res %+v err %v", res, err)
	}
}

func TestDuplicateTxAndInvalidChains(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1})
	if _, err := r.eng.Execute(context.Background(), r.chain("dup", scale("ns/a", 2))); err != nil {
		t.Fatal(err)
	}
	if _, err := r.eng.Execute(context.Background(), r.chain("dup", scale("ns/a", 3))); !errors.Is(err, ErrTxExists) {
		t.Fatalf("dup: %v", err)
	}
	bad := map[string]Chain{
		"empty tx":       r.chain("", scale("ns/a", 2)),
		"no calls":       r.chain("x1"),
		"no resource":    r.chain("x2", ToolCall{Tool: "k8s_scale", Args: map[string]any{"replicas": 1.0}}),
		"bad tool name":  r.chain("x3", ToolCall{Tool: "bad\nname", ResourceKey: "r"}),
		"unencodable":    r.chain("x4", ToolCall{Tool: "k8s_scale", ResourceKey: "r", Args: map[string]any{"c": make(chan int)}}),
		"zero identity":  {TxID: "x5", Calls: []ToolCall{scale("ns/a", 1)}},
		"newline tx id":  r.chain("a\nb", scale("ns/a", 2)),
		"overlong tx id": r.chain(string(make([]byte, 200)), scale("ns/a", 2)),
	}
	for name, c := range bad {
		if _, err := r.eng.Execute(context.Background(), c); !errors.Is(err, ErrInvalidChain) {
			t.Fatalf("%s: want ErrInvalidChain, got %v", name, err)
		}
	}
}

func TestReadonlyStepNeedsNoLockOrOracle(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 4})
	oracleCalls := 0
	r.oracleErr = func(StepCheck) error { oracleCalls++; return nil }
	res, err := r.eng.Execute(context.Background(), r.chain("tx-ro", ToolCall{Tool: "k8s_get", Args: map[string]any{}}))
	if err != nil || res.State != graphstore.TxCommitted || oracleCalls != 0 {
		t.Fatalf("res %+v err %v oracle calls %d", res, err, oracleCalls)
	}
	if res.Records[0].ReversibilityClass != ooc.ReversibilityReadonly {
		t.Fatalf("record %+v", res.Records[0])
	}
}

func TestConcurrentChainsKeepOneValidAuditChain(t *testing.T) {
	init := map[string]float64{}
	for i := 0; i < 16; i++ {
		init[fmt.Sprintf("ns/r%d", i)] = float64(i)
	}
	r := newRig(t, init)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := fmt.Sprintf("ns/r%d", i)
			if _, err := r.eng.Execute(context.Background(), r.chain(fmt.Sprintf("tx-c%d", i), scale(res, 99), scale(res, 100))); err != nil {
				t.Errorf("chain %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	verifyChain(t, r.audit.recs)
	if len(r.audit.recs) != 32 {
		t.Fatalf("records = %d", len(r.audit.recs))
	}
}

func TestCheckerOracleAdapter(t *testing.T) {
	now := time.Now()
	base := []oracle.SeverityScore{{Mu: 1}, {Mu: 1.1}, {Mu: 0.9}}
	good := []oracle.SeverityScore{{Mu: 1.0, TelemetryTS: now.Add(time.Minute), MutationCompletedAt: now}}
	bad := []oracle.SeverityScore{
		{Mu: 50, TelemetryTS: now.Add(time.Minute), MutationCompletedAt: now},
		{Mu: 50, TelemetryTS: now.Add(70 * time.Second), MutationCompletedAt: now},
	}
	var samples []oracle.SeverityScore
	o := CheckerOracle{Checker: oracle.NewChecker(oracle.DefaultConfig()),
		Sample: func(context.Context, StepCheck) ([]oracle.SeverityScore, []oracle.SeverityScore, error) {
			return base, samples, nil
		}}
	samples = good
	rd, err := o.Check(context.Background(), StepCheck{})
	if err != nil || math.Abs(rd.PreMu-1) > 1e-9 || rd.PostMu != 1.0 {
		t.Fatalf("good: %+v %v", rd, err)
	}
	samples = bad
	if _, err := o.Check(context.Background(), StepCheck{}); !errors.Is(err, oracle.ErrRegression) {
		t.Fatalf("bad: %v", err)
	}
	samples = []oracle.SeverityScore{{Mu: 1, TelemetryTS: now, MutationCompletedAt: now}} // inside pipeline lag
	if _, err := o.Check(context.Background(), StepCheck{}); !errors.Is(err, oracle.ErrStaleTelemetry) {
		t.Fatalf("stale: %v", err)
	}
	failing := CheckerOracle{Checker: o.Checker, Sample: func(context.Context, StepCheck) ([]oracle.SeverityScore, []oracle.SeverityScore, error) {
		return nil, nil, errBoom
	}}
	if _, err := failing.Check(context.Background(), StepCheck{}); !errors.Is(err, errBoom) {
		t.Fatalf("sampler error: %v", err)
	}
	if _, err := (CheckerOracle{}).Check(context.Background(), StepCheck{}); err == nil {
		t.Fatal("unconfigured adapter must fail closed")
	}
}

func TestNewEngineValidatesWiring(t *testing.T) {
	r := newRig(t, nil)
	ok := Config{Registry: testRegistry(t), Executor: r.exec, Locks: r.locks, WAL: r.wal, Audit: r.audit,
		Oracle: OracleFunc(func(context.Context, StepCheck) (OracleReading, error) { return OracleReading{}, nil })}
	noOracle := ok
	noOracle.Oracle = nil
	noExec := ok
	noExec.Executor = nil
	for name, c := range map[string]Config{"no oracle": noOracle, "no executor": noExec, "empty": {}} {
		if _, err := NewEngine(c); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
	// Dangling inverse tool.
	reg, _ := NewRegistry()
	if err := reg.Register(ooc.ToolReversibility{ToolName: "do", Version: "v1.0.0", ReversibilityClass: ooc.ReversibilityCompensable,
		RiskTier: ooc.RiskLow, InverseTool: "undo", ParamMapping: []ooc.ParamMapping{{TargetPath: "x", SourceJSONPath: "$.pre_state.x"}}}); err != nil {
		t.Fatal(err)
	}
	bad := ok
	bad.Registry = reg
	if _, err := NewEngine(bad); err == nil {
		t.Fatal("dangling inverse tool must be rejected")
	}
}

type panicExec struct{ *fakeExec }

func (p panicExec) Execute(ctx context.Context, req ExecRequest) (Envelope, error) {
	if req.Tool == "k8s_scale" && req.ResourceKey == "ns/b" {
		panic("executor exploded")
	}
	return p.fakeExec.Execute(ctx, req)
}

func TestPanicReleasesLocksAndStopsRenewal(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1, "ns/b": 1})
	e, err := NewEngine(Config{Registry: testRegistry(t), Executor: panicExec{r.exec}, Locks: r.locks, WAL: r.wal, Audit: r.audit,
		Oracle: OracleFunc(func(context.Context, StepCheck) (OracleReading, error) {
			return OracleReading{PreMu: 1, PostMu: 1}, nil
		}),
		LockTTL: time.Minute, RenewEvery: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if p := recover(); p != "executor exploded" {
				t.Fatalf("panic must propagate unchanged, got %v", p)
			}
		}()
		_, _ = e.Execute(context.Background(), r.chain("tx-panic", scale("ns/a", 5), scale("ns/b", 6)))
		t.Fatal("expected panic")
	}()
	if r.locks.held("ns/a") || r.locks.held("ns/b") {
		t.Fatal("locks must be released on panic")
	}
	// Renewal stopped: a new owner's lease is not extended by a zombie renewer.
	l, err := r.locks.Acquire(context.Background(), "ns/a", "other", 60*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := r.locks.Renew(context.Background(), "ns/a", "other", l.FencingToken, time.Second); err == nil {
		t.Fatal("lease should have expired untouched")
	}
	// WAL stays open for Recover (step a done, step b in flight).
	if rec, _ := r.wal.Get(context.Background(), "tx-panic"); terminal(rec.State) {
		t.Fatalf("wal state %s", rec.State)
	}
}

func TestSameTxIDRunsOnce(t *testing.T) {
	r := newRig(t, map[string]float64{"ns/a": 1})
	var wg sync.WaitGroup
	var ok, dup int32
	var mu sync.Mutex
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.eng.Execute(context.Background(), r.chain("same", ToolCall{Tool: "k8s_get", Args: map[string]any{}}))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else if errors.Is(err, ErrTxExists) {
				dup++
			} else {
				t.Errorf("err %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 || dup != 9 || len(r.exec.callList()) != 1 {
		t.Fatalf("ok=%d dup=%d calls=%d", ok, dup, len(r.exec.callList()))
	}
}

func TestLockSetReleaseIsIdempotent(t *testing.T) {
	ml := newMemLocks()
	ls, err := acquireAll(context.Background(), ml, "tx", []string{"a", "b"}, time.Minute, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ls.start(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ls.release()
		ls.release() // e.g. finish() followed by the deferred release
		var nilSet *lockSet
		nilSet.release()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("release deadlocked")
	}
	if ml.held("a") || ml.held("b") {
		t.Fatal("locks must be released")
	}
	// Never started (acquire only): release still works twice.
	ls2, _ := acquireAll(context.Background(), ml, "tx2", []string{"c"}, time.Minute, time.Second)
	ls2.release()
	ls2.release()
}
