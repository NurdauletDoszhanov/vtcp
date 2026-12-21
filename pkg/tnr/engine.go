package tnr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

var toolNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$`)

// WALStore is the saga WAL: checkpoints plus atomic creation (graphstore.PG implements it).
type WALStore interface {
	graphstore.TxWALStore
	Create(ctx context.Context, tx graphstore.TxWALRecord) (created bool, err error)
}

// Config wires the engine. All dependencies except Gate are mandatory; with a
// nil Gate every step that needs approval is denied.
type Config struct {
	Registry *Registry
	Executor Executor
	Locks    graphstore.LockStore
	WAL      WALStore
	Audit    graphstore.AuditStore
	Gate     auth.ApprovalGate
	Oracle   Oracle

	LockTTL       time.Duration // default 30s
	RenewEvery    time.Duration // default LockTTL/3
	ApprovalTTL   time.Duration // 0 = gate default
	RollbackLimit time.Duration // wall-clock cap for one rollback, default 2m
}

// Engine runs chains. It is safe for concurrent use; tx ids must be unique.
type Engine struct {
	cfg Config
	v   *ooc.Validator
}

// NewEngine validates the wiring and the registry cross references.
func NewEngine(cfg Config) (*Engine, error) {
	switch {
	case cfg.Registry == nil, cfg.Executor == nil, cfg.Locks == nil, cfg.WAL == nil, cfg.Audit == nil:
		return nil, errors.New("tnr: registry, executor, locks, wal and audit are required")
	case cfg.Oracle == nil:
		return nil, errors.New("tnr: an oracle is required (no oracle means no regression detection)")
	}
	if err := cfg.Registry.Validate(); err != nil {
		return nil, err
	}
	if cfg.LockTTL <= 0 {
		cfg.LockTTL = 30 * time.Second
	}
	if cfg.RenewEvery <= 0 {
		cfg.RenewEvery = cfg.LockTTL / 3
	}
	if cfg.RollbackLimit <= 0 {
		cfg.RollbackLimit = 2 * time.Minute
	}
	v, err := ooc.NewValidator()
	if err != nil {
		return nil, err
	}
	return &Engine{cfg: cfg, v: v}, nil
}

// run is the mutable state of one transaction.
type run struct {
	e       *Engine
	txID    string
	id      walIdentity
	doc     walDoc
	k       int
	locks   *lockSet
	records []ooc.AuditRecord
}

func (r *run) save(ctx context.Context, state string, k int) error {
	r.k = k
	raw, err := json.Marshal(r.doc)
	if err != nil {
		return fmt.Errorf("tnr: encode wal: %w", err)
	}
	return r.e.cfg.WAL.SaveCheckpoint(ctx, graphstore.TxWALRecord{TxID: r.txID, State: state, StepK: k, Steps: raw})
}

func (r *run) audit(ctx context.Context, k int, tool string, class ooc.ReversibilityClass,
	outcome ooc.AuditOutcome, approval string, pre, post float64) error {
	rec := ooc.AuditRecord{TxID: r.txID, StepK: k, ToolName: tool, ReversibilityClass: class,
		PreMu: pre, PostMu: post, ApprovalRef: approval, Outcome: outcome}
	chain := append([]string(nil), r.id.ActorChain...)
	if k >= 0 && k < len(r.doc.Steps) && r.doc.Steps[k].ApprovedBy != "" {
		chain = append(chain, "operator:"+r.doc.Steps[k].ApprovedBy)
	}
	rec.SpiffeID, rec.ActorChain, rec.Audience = r.id.SpiffeID, chain, r.id.Audience
	probe := rec
	zero := strings.Repeat("0", 64)
	probe.Timestamp, probe.PrevHash, probe.Hash = time.Now().UTC().Format(time.RFC3339Nano), zero, zero
	if err := r.e.v.ValidateAuditRecord(probe); err != nil {
		return fmt.Errorf("tnr: audit record violates schema: %w", err)
	}
	out, err := r.e.cfg.Audit.Append(ctx, rec)
	if err != nil {
		return fmt.Errorf("tnr: audit append: %w", err)
	}
	r.records = append(r.records, out)
	return nil
}

// finish writes the terminal WAL state, releases locks and builds the Result.
func (r *run) finish(state, reason string) Result {
	r.doc.Reason = reason
	bg, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := r.save(bg, state, r.k)
	r.locks.release()
	if err != nil {
		reason += "; wal: " + err.Error()
	}
	return Result{TxID: r.txID, State: state, Records: r.records, Reason: reason}
}

func finiteNonNeg(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }

// Execute runs the chain: classify (unknown fails closed), approvals for
// irreversible steps, fenced locks, steps with an oracle check after each
// mutation, and on any regression or failure a LIFO Zero-LLM compensation.
// A nil error means committed. Otherwise the error wraps one of the Err*
// sentinels and Result.State is aborted (nothing applied), compensated,
// or failed (needs an operator; see the audit chain, outcome escalated).
func (e *Engine) Execute(ctx context.Context, chain Chain) (Result, error) {
	if chain.TxID == "" || len(chain.TxID) > 128 || strings.ContainsAny(chain.TxID, "\r\n") {
		return Result{}, fmt.Errorf("%w: tx_id must be 1..128 chars without newlines", ErrInvalidChain)
	}
	if len(chain.Calls) == 0 {
		return Result{}, fmt.Errorf("%w: no calls", ErrInvalidChain)
	}
	if !chain.Identity.Verified() {
		return Result{}, fmt.Errorf("%w: identity was not produced by SVID verification", ErrInvalidChain)
	}
	if err := chain.Identity.Validate(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidChain, err)
	}
	wid := walIdentity{SpiffeID: chain.Identity.SpiffeID(), ActorChain: chain.Identity.ActorChain(), Audience: chain.Identity.Audience()}
	r := &run{e: e, txID: chain.TxID, id: wid, doc: walDoc{V: 1, Identity: wid}}

	// Classification. Unknown reversibility never executes.
	unknownAt, irrevAt := -1, -1
	for i, c := range chain.Calls {
		if !toolNameRE.MatchString(c.Tool) {
			return Result{}, fmt.Errorf("%w: call %d has an invalid tool name", ErrInvalidChain, i)
		}
		args, err := normalize(c.Args)
		if err != nil {
			return Result{}, fmt.Errorf("%w: call %d args: %v", ErrInvalidChain, i, err)
		}
		am, _ := args.(map[string]any)
		if am == nil {
			am = map[string]any{}
		}
		st := stepRec{Tool: c.Tool, ResourceKey: c.ResourceKey, Args: am, Class: ooc.ReversibilityUnknown, Status: stPending}
		if spec, ok := e.cfg.Registry.Lookup(c.Tool); ok {
			st.Class, st.InverseTool, st.ParamMapping = spec.ReversibilityClass, spec.InverseTool, spec.ParamMapping
			st.NeedsApproval = spec.RequiresApproval || st.Class == ooc.ReversibilityIrreversible
		}
		if st.Class == ooc.ReversibilityUnknown && unknownAt < 0 {
			unknownAt = i
		}
		if st.Class == ooc.ReversibilityIrreversible && irrevAt < 0 {
			irrevAt = i
		}
		if st.Class != ooc.ReversibilityReadonly && st.Class != ooc.ReversibilityUnknown && c.ResourceKey == "" {
			return Result{}, fmt.Errorf("%w: call %d (%s) needs a resource_key", ErrInvalidChain, i, c.Tool)
		}
		r.doc.Steps = append(r.doc.Steps, st)
	}
	raw, err := json.Marshal(r.doc)
	if err != nil {
		return Result{}, err
	}
	created, err := e.cfg.WAL.Create(ctx, graphstore.TxWALRecord{TxID: r.txID, State: graphstore.TxPending, Steps: raw})
	if err != nil {
		return Result{}, err
	}
	if !created {
		return Result{}, fmt.Errorf("%w: %q", ErrTxExists, r.txID)
	}
	if unknownAt >= 0 {
		return e.reject(ctx, r, unknownAt, ooc.OutcomeDenied, ErrUnknownReversibility,
			fmt.Sprintf("tool %q has unknown reversibility", r.doc.Steps[unknownAt].Tool))
	}
	if irrevAt >= 0 && irrevAt != len(r.doc.Steps)-1 {
		return e.reject(ctx, r, irrevAt, ooc.OutcomeDenied, ErrInvalidChain,
			"an irreversible step must be the last step of a chain")
	}
	// Approvals are collected before anything mutates.
	for i := range r.doc.Steps {
		st := &r.doc.Steps[i]
		if !st.NeedsApproval {
			continue
		}
		var dec auth.ApprovalDecision
		var err error
		if e.cfg.Gate == nil {
			err = errors.New("no approval gate configured")
		} else {
			body, _ := json.Marshal(st.Args)
			dec, err = e.cfg.Gate.RequestApproval(ctx, auth.ApprovalRequest{TxID: r.txID, StepK: i,
				ToolName: st.Tool, ResourceKey: st.ResourceKey, Request: body, RequestedBy: r.id.SpiffeID, TTL: e.cfg.ApprovalTTL})
		}
		if err != nil || !dec.Approved() {
			reason := fmt.Sprintf("step %d (%s) not approved (state %q)", i, st.Tool, dec.State)
			if err != nil {
				reason += ": " + err.Error()
			}
			st.Error = reason
			if aerr := r.audit(context.WithoutCancel(ctx), i, st.Tool, st.Class, ooc.OutcomeDenied, dec.ID, 0, 0); aerr != nil {
				return r.finishErr(graphstore.TxAborted, reason, aerr)
			}
			res := r.finish(graphstore.TxAborted, reason)
			return res, fmt.Errorf("%w: %s", ErrApprovalDenied, reason)
		}
		st.ApprovalRef, st.ApprovedBy = dec.ID, dec.DecidedBy
	}

	var keys []string
	firstLocked := -1
	for i, st := range r.doc.Steps {
		if st.Class != ooc.ReversibilityReadonly {
			keys = append(keys, st.ResourceKey)
			if firstLocked < 0 {
				firstLocked = i
			}
		}
	}
	if len(keys) > 0 {
		ls, err := acquireAll(ctx, e.cfg.Locks, r.txID, keys, e.cfg.LockTTL, e.cfg.RenewEvery)
		if err != nil {
			st := r.doc.Steps[firstLocked]
			reason := "cannot acquire A-Lock: " + err.Error()
			if aerr := r.audit(context.WithoutCancel(ctx), firstLocked, st.Tool, st.Class, ooc.OutcomeAborted, "", 0, 0); aerr != nil {
				return r.finishErr(graphstore.TxAborted, reason, aerr)
			}
			res := r.finish(graphstore.TxAborted, reason)
			return res, fmt.Errorf("tnr: %w", err)
		}
		r.locks = ls
		// Every exit path, including a panic in the executor or oracle, stops
		// renewal and releases the leases; the WAL row stays open for Recover.
		defer r.locks.release()
	}
	stepCtx := ctx
	if r.locks != nil {
		stepCtx = r.locks.start(ctx)
	}
	return r.forward(ctx, stepCtx)
}

// finishErr ends a transaction whose audit append failed.
func (r *run) finishErr(state, reason string, cause error) (Result, error) {
	res := r.finish(state, reason+"; "+cause.Error())
	return res, cause
}

// reject records a pre-execution denial (unknown reversibility, bad ordering).
func (e *Engine) reject(ctx context.Context, r *run, k int, outcome ooc.AuditOutcome, cause error, reason string) (Result, error) {
	st := r.doc.Steps[k]
	st.Error = reason
	r.doc.Steps[k] = st
	if err := r.audit(ctx, k, st.Tool, st.Class, outcome, "", 0, 0); err != nil {
		return Result{}, err
	}
	res := r.finish(graphstore.TxAborted, reason)
	return res, fmt.Errorf("%w: %s", cause, reason)
}

func (r *run) forward(ctx, stepCtx context.Context) (Result, error) {
	e := r.e
	for k := range r.doc.Steps {
		st := &r.doc.Steps[k]
		mutating := st.Class != ooc.ReversibilityReadonly
		if mutating {
			if err := r.locks.valid(ctx, st.ResourceKey); err != nil {
				return r.rollback(k, err)
			}
		}
		st.Status = stExecuting
		if err := r.save(ctx, graphstore.TxExecuting, k); err != nil {
			st.Status = stPending
			return r.rollback(k, err)
		}
		env, err := e.cfg.Executor.Execute(stepCtx, ExecRequest{TxID: r.txID, StepK: k, Tool: st.Tool,
			Args: st.Args, ResourceKey: st.ResourceKey, FencingToken: r.locks.token(st.ResourceKey)})
		if err != nil {
			st.Error = err.Error()
			st.Status = stFailed
			if stepCtx.Err() != nil {
				st.Status = stIndeterminate // cancelled or lease lost mid-call: effect unknown
			}
			if aerr := r.audit(context.WithoutCancel(ctx), k, st.Tool, st.Class, ooc.OutcomeAborted, st.ApprovalRef, 0, 0); aerr != nil {
				return r.rollback(k, aerr)
			}
			return r.rollback(k, fmt.Errorf("%w: %v", ErrStepFailed, err))
		}
		norm, nerr := normalize(env)
		raw, merr := json.Marshal(norm)
		if nerr != nil || merr != nil {
			st.Status = stIndeterminate // applied, but the envelope cannot be recorded
			st.Error = fmt.Sprintf("unencodable envelope: %v %v", nerr, merr)
			return r.rollback(k, fmt.Errorf("%w: %s", ErrStepFailed, st.Error))
		}
		st.Envelope, st.Status = raw, stDone
		if err := r.save(context.WithoutCancel(ctx), graphstore.TxExecuting, k); err != nil {
			return r.rollback(k, err)
		}
		if mutating {
			reading, oerr := e.cfg.Oracle.Check(stepCtx, StepCheck{TxID: r.txID, StepK: k, Tool: st.Tool, ResourceKey: st.ResourceKey})
			if oerr == nil && (!finiteNonNeg(reading.PreMu) || !finiteNonNeg(reading.PostMu)) {
				oerr = fmt.Errorf("oracle returned invalid mu (%v, %v)", reading.PreMu, reading.PostMu)
			}
			if oerr != nil {
				st.Error = oerr.Error()
				if finiteNonNeg(reading.PreMu) && finiteNonNeg(reading.PostMu) {
					st.PreMu, st.PostMu = reading.PreMu, reading.PostMu
				}
				if aerr := r.audit(context.WithoutCancel(ctx), k, st.Tool, st.Class, ooc.OutcomeAborted, st.ApprovalRef, st.PreMu, st.PostMu); aerr != nil {
					return r.rollback(k, aerr)
				}
				return r.rollback(k, fmt.Errorf("%w: %v", ErrRegression, oerr))
			}
			st.PreMu, st.PostMu = reading.PreMu, reading.PostMu
		}
		if err := r.audit(context.WithoutCancel(ctx), k, st.Tool, st.Class, ooc.OutcomeCommitted, st.ApprovalRef, st.PreMu, st.PostMu); err != nil {
			return r.rollback(k, err)
		}
	}
	res := r.finish(graphstore.TxCommitted, "committed")
	return res, nil
}

// rollback compensates LIFO. It never calls an LLM: parameters come from
// static JSONPath lookups into each step's recorded envelope. It stops at the
// first compensation that fails (state failed, audit outcome escalated).
func (r *run) rollback(k int, cause error) (Result, error) {
	e := r.e
	ctx, cancel := context.WithTimeout(context.Background(), e.cfg.RollbackLimit)
	defer cancel()
	if err := r.save(ctx, graphstore.TxCompensating, k); err != nil {
		// Leave the WAL as it is; Recover finishes the job. Locks expire by TTL.
		r.locks.release()
		return Result{TxID: r.txID, State: graphstore.TxExecuting, Records: r.records, Reason: err.Error()}, errors.Join(cause, err)
	}
	applied, indeterminate := false, false
	for i := len(r.doc.Steps) - 1; i >= 0; i-- {
		st := &r.doc.Steps[i]
		switch st.Status {
		case stIndeterminate, stExecuting:
			if st.Class != ooc.ReversibilityReadonly {
				indeterminate = true
				st.Status = stIndeterminate
			}
			continue
		case stDone, stCompensating, stCompensated:
			applied = true
		}
		if st.Status != stDone && st.Status != stCompensating {
			continue
		}
		switch st.Class {
		case ooc.ReversibilityReadonly:
			continue
		case ooc.ReversibilityCompensable:
		default:
			return r.compFail(ctx, i, cause, st.Tool, fmt.Errorf("%s step cannot be compensated", st.Class))
		}
		st.Status = stCompensating
		if err := r.save(ctx, graphstore.TxCompensating, i); err != nil {
			r.locks.release()
			return Result{TxID: r.txID, State: graphstore.TxCompensating, Records: r.records, Reason: err.Error()}, errors.Join(cause, err)
		}
		if err := r.locks.valid(ctx, st.ResourceKey); err != nil {
			return r.compFail(ctx, i, cause, st.InverseTool, err)
		}
		var envelope any
		if err := json.Unmarshal(st.Envelope, &envelope); err != nil {
			return r.compFail(ctx, i, cause, st.InverseTool, fmt.Errorf("%w: stored envelope: %v", ErrCompensationParameters, err))
		}
		args, err := CompensationArgs(st.ParamMapping, envelope)
		if err != nil {
			return r.compFail(ctx, i, cause, st.InverseTool, err)
		}
		if _, err := e.cfg.Executor.Execute(ctx, ExecRequest{TxID: r.txID, StepK: i, Tool: st.InverseTool,
			Args: args, ResourceKey: st.ResourceKey, FencingToken: r.locks.token(st.ResourceKey), Compensation: true}); err != nil {
			return r.compFail(ctx, i, cause, st.InverseTool, err)
		}
		if err := r.audit(ctx, i, st.InverseTool, ooc.ReversibilityCompensable, ooc.OutcomeAborted, "", st.PostMu, st.PreMu); err != nil {
			// Compensation ran but is not audited: stay in compensating so replay re-runs it (idempotent).
			r.locks.release()
			return Result{TxID: r.txID, State: graphstore.TxCompensating, Records: r.records, Reason: err.Error()}, errors.Join(cause, err)
		}
		st.Status = stCompensated
		if err := r.save(ctx, graphstore.TxCompensating, i); err != nil {
			r.locks.release()
			return Result{TxID: r.txID, State: graphstore.TxCompensating, Records: r.records, Reason: err.Error()}, errors.Join(cause, err)
		}
	}
	state, reason := graphstore.TxCompensated, "compensated: "+cause.Error()
	switch {
	case indeterminate:
		state, reason = graphstore.TxFailed, "an in-flight step has an unknown outcome; operator must verify: "+cause.Error()
	case !applied:
		state, reason = graphstore.TxAborted, "aborted before any mutation: "+cause.Error()
	}
	return r.finish(state, reason), cause
}

func (r *run) compFail(ctx context.Context, i int, cause error, tool string, err error) (Result, error) {
	st := &r.doc.Steps[i]
	st.Status, st.Error = stCompensationFailed, err.Error()
	if tool == "" {
		tool = st.Tool
	}
	_ = r.audit(ctx, i, tool, st.Class, ooc.OutcomeEscalated, "", st.PostMu, st.PreMu)
	res := r.finish(graphstore.TxFailed, "compensation_failed: "+err.Error())
	return res, errors.Join(cause, fmt.Errorf("%w: step %d (%s): %v", ErrCompensationFailed, i, st.Tool, err))
}
