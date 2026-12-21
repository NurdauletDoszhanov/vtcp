package tnr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/auth/authtest"
	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

// ---- in-memory stores: pure-logic fakes for unit tests only. The real
// PostgreSQL behaviour is covered by integration_test.go (build tag integration).

type memLocks struct {
	mu     sync.Mutex
	next   int64
	locks  map[string]graphstore.ALock
	forced map[string]bool // keys for which ValidateFence reports stale
}

func newMemLocks() *memLocks {
	return &memLocks{locks: map[string]graphstore.ALock{}, forced: map[string]bool{}}
}

func (m *memLocks) Acquire(_ context.Context, key, owner string, ttl time.Duration) (graphstore.ALock, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.locks[key]; ok && l.ExpiresAt.After(time.Now()) {
		return graphstore.ALock{}, graphstore.ErrLockHeld
	}
	m.next++
	l := graphstore.ALock{ResourceKey: key, OwnerTxID: owner, FencingToken: m.next, ExpiresAt: time.Now().Add(ttl)}
	m.locks[key] = l
	return l, nil
}

func (m *memLocks) Renew(_ context.Context, key, owner string, tok int64, ttl time.Duration) (graphstore.ALock, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.locks[key]
	if !ok || l.OwnerTxID != owner || l.FencingToken != tok || !l.ExpiresAt.After(time.Now()) {
		return graphstore.ALock{}, graphstore.ErrStaleFence
	}
	l.ExpiresAt = time.Now().Add(ttl)
	m.locks[key] = l
	return l, nil
}

func (m *memLocks) Release(_ context.Context, key, owner string, tok int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.locks[key]
	if !ok || l.OwnerTxID != owner || l.FencingToken != tok {
		return graphstore.ErrStaleFence
	}
	delete(m.locks, key)
	return nil
}

func (m *memLocks) ValidateFence(_ context.Context, key string, tok int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.forced[key] {
		return false, nil
	}
	l, ok := m.locks[key]
	return ok && l.FencingToken == tok && l.ExpiresAt.After(time.Now()), nil
}

func (m *memLocks) held(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.locks[key]
	return ok
}

type memWAL struct {
	mu   sync.Mutex
	txs  map[string]graphstore.TxWALRecord
	hist map[string][]string // tx -> states in order
}

func newMemWAL() *memWAL {
	return &memWAL{txs: map[string]graphstore.TxWALRecord{}, hist: map[string][]string{}}
}

func terminal(s string) bool {
	return s == graphstore.TxCommitted || s == graphstore.TxCompensated || s == graphstore.TxAborted || s == graphstore.TxFailed
}

func (w *memWAL) SaveCheckpoint(_ context.Context, tx graphstore.TxWALRecord) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if old, ok := w.txs[tx.TxID]; ok && terminal(old.State) {
		return graphstore.ErrTxTerminal
	}
	w.txs[tx.TxID] = tx
	if h := w.hist[tx.TxID]; len(h) == 0 || h[len(h)-1] != tx.State {
		w.hist[tx.TxID] = append(h, tx.State)
	}
	return nil
}

func (w *memWAL) Create(_ context.Context, tx graphstore.TxWALRecord) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.txs[tx.TxID]; ok {
		return false, nil
	}
	w.txs[tx.TxID] = tx
	w.hist[tx.TxID] = append(w.hist[tx.TxID], tx.State)
	return true, nil
}

func (w *memWAL) Get(_ context.Context, id string) (graphstore.TxWALRecord, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	tx, ok := w.txs[id]
	if !ok {
		return graphstore.TxWALRecord{}, graphstore.ErrNotFound
	}
	return tx, nil
}

func (w *memWAL) ListPending(_ context.Context) ([]graphstore.TxWALRecord, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []graphstore.TxWALRecord
	for _, tx := range w.txs {
		if !terminal(tx.State) {
			out = append(out, tx)
		}
	}
	return out, nil
}

type memAudit struct {
	mu   sync.Mutex
	recs []ooc.AuditRecord
}

func (a *memAudit) Append(_ context.Context, rec ooc.AuditRecord) (ooc.AuditRecord, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec.Seq = len(a.recs)
	rec.PrevHash = ooc.GenesisPrevHash
	if rec.Seq > 0 {
		rec.PrevHash = a.recs[rec.Seq-1].Hash
	}
	if rec.Timestamp == "" {
		rec.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	h, err := ooc.ComputeAuditHash(rec)
	if err != nil {
		return ooc.AuditRecord{}, err
	}
	rec.Hash = h
	a.recs = append(a.recs, rec)
	return rec, nil
}

func (a *memAudit) ListFrom(_ context.Context, start uint64) ([]ooc.AuditRecord, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]ooc.AuditRecord(nil), a.recs[start:]...), nil
}

// ---- executor fake: an in-memory "cluster" of replica counts.

type call struct {
	Tool         string
	Resource     string
	Args         map[string]any
	Compensation bool
}

type fakeExec struct {
	mu       sync.Mutex
	replicas map[string]float64
	calls    []call
	// failOn returns an error for a matching call (before applying).
	failOn func(c call) error
	// crashOn parks the calling goroutine forever before applying, simulating a process crash.
	crashOn  func(c call) bool
	crashSig chan struct{}
}

func newFakeExec(initial map[string]float64) *fakeExec {
	return &fakeExec{replicas: initial, crashSig: make(chan struct{}, 1)}
}

func (f *fakeExec) Execute(_ context.Context, req ExecRequest) (Envelope, error) {
	c := call{Tool: req.Tool, Resource: req.ResourceKey, Args: req.Args, Compensation: req.Compensation}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	failOn, crashOn := f.failOn, f.crashOn
	f.mu.Unlock()
	if crashOn != nil && crashOn(c) {
		// Simulated kill -9: the goroutine parks forever, so no deferred
		// cleanup (lock release, WAL write) runs, exactly like a dead process.
		f.crashSig <- struct{}{}
		select {}
	}
	if failOn != nil {
		if err := failOn(c); err != nil {
			return Envelope{}, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch req.Tool {
	case "k8s_get":
		return Envelope{PreState: nil, Input: req.Args, Output: map[string]any{"replicas": f.replicas[req.ResourceKey]}}, nil
	case "k8s_scale":
		want, ok := req.Args["replicas"].(float64)
		if !ok {
			return Envelope{}, fmt.Errorf("replicas missing in %v", req.Args)
		}
		old := f.replicas[req.ResourceKey]
		f.replicas[req.ResourceKey] = want
		return Envelope{
			PreState: map[string]any{"replicas": old, "meta": map[string]any{"rv": "7"}},
			Input:    req.Args, Output: map[string]any{"replicas": want},
		}, nil
	case "k8s_rollout_restart":
		return Envelope{PreState: map[string]any{}, Input: req.Args, Output: map[string]any{"restarted": true}}, nil
	}
	return Envelope{}, fmt.Errorf("unexpected tool %q", req.Tool)
}

func (f *fakeExec) callList() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call(nil), f.calls...)
}

func (f *fakeExec) get(res string) float64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.replicas[res]
}

// ---- gate fake

type fakeGate struct {
	mu       sync.Mutex
	decision auth.ApprovalDecision
	err      error
	reqs     []auth.ApprovalRequest
}

func (g *fakeGate) RequestApproval(_ context.Context, req auth.ApprovalRequest) (auth.ApprovalDecision, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reqs = append(g.reqs, req)
	return g.decision, g.err
}

// ---- wiring helpers

const (
	callerID  = "spiffe://vtcp.local/ns/vtcp/sa/finops"
	gatewayID = "spiffe://vtcp.local/ns/vtcp/sa/gateway"
)

func testRegistry(t testing.TB) *Registry {
	t.Helper()
	r, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range []ooc.ToolReversibility{
		{ToolName: "k8s_get", Version: "v1.0.0", ReversibilityClass: ooc.ReversibilityReadonly, RiskTier: ooc.RiskLow},
		{ToolName: "k8s_scale", Version: "v1.0.0", ReversibilityClass: ooc.ReversibilityCompensable, RiskTier: ooc.RiskMedium,
			InverseTool: "k8s_scale", ParamMapping: []ooc.ParamMapping{{TargetPath: "replicas", SourceJSONPath: "$.pre_state.replicas"}}},
		{ToolName: "k8s_rollout_restart", Version: "v1.0.0", ReversibilityClass: ooc.ReversibilityIrreversible,
			RequiresApproval: true, RiskTier: ooc.RiskHigh},
		{ToolName: "mystery_tool", Version: "v1.0.0", ReversibilityClass: ooc.ReversibilityUnknown, RequiresApproval: true, RiskTier: ooc.RiskHigh},
	} {
		if err := r.Register(tr); err != nil {
			t.Fatalf("register %s: %v", tr.ToolName, err)
		}
	}
	return r
}

type rig struct {
	eng   *Engine
	exec  *fakeExec
	locks *memLocks
	wal   *memWAL
	audit *memAudit
	gate  *fakeGate
	mu    float64 // oracle post mu
	// oracleErr returns an error for the given step.
	oracleErr func(StepCheck) error
	id        auth.Identity
}

func newRig(t *testing.T, initial map[string]float64) *rig {
	t.Helper()
	r := &rig{exec: newFakeExec(initial), locks: newMemLocks(), wal: newMemWAL(), audit: &memAudit{},
		gate: &fakeGate{decision: auth.ApprovalDecision{ID: "appr-1", State: auth.ApprovalApproved, DecidedBy: "alice"}}}
	r.id = authtest.NewCA(t).Identity(t, callerID, gatewayID)
	r.eng = r.engine(t, 30*time.Second, 0)
	return r
}

// engine builds an engine over the rig's shared stores.
func (r *rig) engine(t *testing.T, ttl, renew time.Duration) *Engine {
	t.Helper()
	e, err := NewEngine(Config{
		Registry: testRegistry(t), Executor: r.exec, Locks: r.locks, WAL: r.wal, Audit: r.audit, Gate: r.gate,
		Oracle: OracleFunc(func(_ context.Context, s StepCheck) (OracleReading, error) {
			if r.oracleErr != nil {
				if err := r.oracleErr(s); err != nil {
					return OracleReading{}, err
				}
			}
			return OracleReading{PreMu: 1, PostMu: 1.5}, nil
		}),
		LockTTL: ttl, RenewEvery: renew,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (r *rig) chain(tx string, calls ...ToolCall) Chain {
	return Chain{TxID: tx, Identity: r.id, Calls: calls}
}

func scale(res string, n float64) ToolCall {
	return ToolCall{Tool: "k8s_scale", ResourceKey: res, Args: map[string]any{"replicas": n}}
}

func verifyChain(t *testing.T, recs []ooc.AuditRecord) {
	t.Helper()
	v, err := ooc.NewValidator()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) == 0 {
		return
	}
	if err := v.VerifyAuditChain(recs); err != nil {
		t.Fatalf("audit chain invalid: %v", err)
	}
}

var errBoom = errors.New("boom")

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
