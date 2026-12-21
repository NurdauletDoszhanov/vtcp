package tnr

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

// Recovery is the outcome of replaying one unfinished transaction.
type Recovery struct {
	TxID   string
	Result Result
	// Err is non-nil when the transaction could not be brought to a terminal
	// state yet (for example its old lease is still live: retry later) or when
	// compensation failed (state failed, needs an operator).
	Err error
}

// Recover replays every open WAL transaction after a restart. It never moves
// forward: pending transactions are aborted, executing and compensating ones
// are rolled back LIFO from their recorded envelopes (a compensation that was
// in flight is re-run, so inverse tools must be idempotent). A step that was in
// flight when the process died has an unknown outcome and ends the transaction
// in state failed after the other steps are compensated.
func (e *Engine) Recover(ctx context.Context, opts ...RecoverOption) ([]Recovery, error) {
	var o recoverOpts
	for _, f := range opts {
		f(&o)
	}
	open, err := e.cfg.WAL.ListPending(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Recovery, 0, len(open))
	for _, rec := range open {
		if !o.match(rec.TxID) {
			continue
		}
		res, err := e.recoverOne(ctx, rec)
		out = append(out, Recovery{TxID: rec.TxID, Result: res, Err: err})
	}
	return out, nil
}

type recoverOpts struct {
	prefix string
	ids    map[string]bool
	scoped bool
}

func (o recoverOpts) match(id string) bool {
	if !o.scoped {
		return true
	}
	return (o.prefix != "" && strings.HasPrefix(id, o.prefix)) || o.ids[id]
}

// RecoverOption restricts which open transactions Recover touches.
type RecoverOption func(*recoverOpts)

// WithTxPrefix limits recovery to tx ids with the given prefix.
func WithTxPrefix(prefix string) RecoverOption {
	return func(o *recoverOpts) { o.scoped, o.prefix = true, prefix }
}

// WithTxIDs limits recovery to the given tx ids.
func WithTxIDs(ids ...string) RecoverOption {
	return func(o *recoverOpts) {
		o.scoped = true
		if o.ids == nil {
			o.ids = map[string]bool{}
		}
		for _, id := range ids {
			o.ids[id] = true
		}
	}
}

var errRecovered = errors.New("tnr: recovered after restart")

func (e *Engine) recoverOne(ctx context.Context, rec graphstore.TxWALRecord) (Result, error) {
	doc, err := decodeDoc(rec.Steps)
	if err != nil {
		return Result{TxID: rec.TxID, State: rec.State}, err
	}
	r := &run{e: e, txID: rec.TxID, id: doc.Identity, doc: doc, k: rec.StepK}
	if err := auth.ValidateAuditIdentity(r.id.SpiffeID, r.id.ActorChain, r.id.Audience); err != nil {
		return Result{TxID: rec.TxID, State: rec.State}, err
	}
	if rec.State == graphstore.TxPending {
		// Nothing was mutated before the first executing checkpoint.
		k := 0
		if len(doc.Steps) > 0 {
			st := doc.Steps[0]
			if err := r.audit(ctx, k, st.Tool, st.Class, ooc.OutcomeAborted, "", 0, 0); err != nil {
				return Result{TxID: rec.TxID, State: rec.State}, err
			}
		}
		return r.finish(graphstore.TxAborted, "recovered: never started"), nil
	}
	var keys []string
	for _, st := range doc.Steps {
		switch st.Status {
		case stDone, stCompensating:
			if st.Class == ooc.ReversibilityCompensable {
				keys = append(keys, st.ResourceKey)
			}
		}
	}
	if len(keys) > 0 {
		ls, err := acquireAll(ctx, e.cfg.Locks, rec.TxID, keys, e.cfg.LockTTL, e.cfg.RenewEvery)
		if err != nil {
			return Result{TxID: rec.TxID, State: rec.State}, fmt.Errorf("tnr: recover %q deferred: %w", rec.TxID, err)
		}
		r.locks = ls
		r.locks.start(ctx)
		defer r.locks.release()
	}
	res, err := r.rollback(rec.StepK, errRecovered)
	if errors.Is(err, errRecovered) && !errors.Is(err, ErrCompensationFailed) && res.State != graphstore.TxFailed {
		err = nil // a clean rollback is a successful recovery
	}
	return res, err
}
