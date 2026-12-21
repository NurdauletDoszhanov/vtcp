package localstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
)

// Approval mirrors graphstore.Approval for local SQLite approval rows.
type Approval = graphstore.Approval

// ApprovalGate implements auth.ApprovalGate on SQLite with single-shot triggers,
// operation-digest binding, context-cancellation withdrawal, and an optional
// OnPending notification hook invoked outside write transactions.
type ApprovalGate struct {
	store *Store
	// DefaultTTL applies when a request has TTL 0 (default 15 minutes).
	DefaultTTL time.Duration
	// PollInterval is the wait-loop fallback period (default 200ms).
	PollInterval time.Duration
	// OnPending, if set, is called after a new pending approval row commits.
	// It is always invoked outside any SQLite transaction.
	OnPending func(Approval)

	mu      sync.Mutex
	waiters map[string][]chan struct{}
}

var _ auth.ApprovalGate = (*ApprovalGate)(nil)

// NewApprovalGate returns an ApprovalGate backed by store.
func NewApprovalGate(store *Store) *ApprovalGate {
	return &ApprovalGate{
		store:        store,
		DefaultTTL:   15 * time.Minute,
		PollInterval: 200 * time.Millisecond,
	}
}

func (g *ApprovalGate) subscribe(id string) (chan struct{}, func()) {
	ch := make(chan struct{})
	g.mu.Lock()
	if g.waiters == nil {
		g.waiters = make(map[string][]chan struct{})
	}
	g.waiters[id] = append(g.waiters[id], ch)
	g.mu.Unlock()

	return ch, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		list := g.waiters[id]
		for i, c := range list {
			if c == ch {
				list[i] = list[len(list)-1]
				list = list[:len(list)-1]
				break
			}
		}
		if len(list) == 0 {
			delete(g.waiters, id)
		} else {
			g.waiters[id] = list
		}
	}
}

func (g *ApprovalGate) notify(id string) {
	if id == "" {
		return
	}
	g.mu.Lock()
	list := g.waiters[id]
	delete(g.waiters, id)
	g.mu.Unlock()
	for _, ch := range list {
		close(ch)
	}
}

const approvalCols = `id, tx_id, step_k, tool_name, resource_key, op_digest, request, state, requested_by,
 COALESCE(decided_by,''), created_at, expires_at, decided_at`

func scanApproval(row rowScanner) (Approval, error) {
	var a Approval
	var reqStr, createdStr, expiresStr string
	var decidedStr sql.NullString
	if err := row.Scan(
		&a.ID, &a.TxID, &a.StepK, &a.ToolName, &a.ResourceKey, &a.OpDigest,
		&reqStr, &a.State, &a.RequestedBy, &a.DecidedBy,
		&createdStr, &expiresStr, &decidedStr,
	); err != nil {
		return Approval{}, err
	}
	ca, err := parseTS(createdStr)
	if err != nil {
		return Approval{}, fmt.Errorf("localstore: parse approval created_at: %w", err)
	}
	ea, err := parseTS(expiresStr)
	if err != nil {
		return Approval{}, fmt.Errorf("localstore: parse approval expires_at: %w", err)
	}
	a.CreatedAt = ca
	a.ExpiresAt = ea
	a.Request = json.RawMessage(reqStr)
	if decidedStr.Valid && decidedStr.String != "" {
		da, err := parseTS(decidedStr.String)
		if err != nil {
			return Approval{}, fmt.Errorf("localstore: parse approval decided_at: %w", err)
		}
		a.DecidedAt = &da
	}
	return a, nil
}

func decisionOf(a Approval) auth.ApprovalDecision {
	d := auth.ApprovalDecision{ID: a.ID, State: a.State, DecidedBy: a.DecidedBy}
	if a.DecidedAt != nil {
		d.DecidedAt = *a.DecidedAt
	}
	return d
}

// GetApproval returns one approval by ID or graphstore.ErrNotFound.
func (g *ApprovalGate) GetApproval(ctx context.Context, id string) (Approval, error) {
	a, err := scanApproval(g.store.db.QueryRowContext(ctx,
		`SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, graphstore.ErrNotFound
	}
	if err != nil {
		return Approval{}, fmt.Errorf("localstore: get approval %q: %w", id, err)
	}
	return a, nil
}

// ListPending returns approvals still awaiting a decision (unexpired), oldest first.
func (g *ApprovalGate) ListPending(ctx context.Context) ([]Approval, error) {
	nowStr := formatTS(g.store.now())
	rows, err := g.store.db.QueryContext(ctx,
		`SELECT `+approvalCols+` FROM approvals WHERE state = 'pending' AND expires_at > ? ORDER BY created_at, id`,
		nowStr)
	if err != nil {
		return nil, fmt.Errorf("localstore: list approvals: %w", err)
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, fmt.Errorf("localstore: scan approval: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (g *ApprovalGate) expire(ctx context.Context, id string) (Approval, error) {
	var out Approval
	err := g.store.withWriteTx(ctx, func(conn *sql.Conn) error {
		nowStr := formatTS(g.store.now())
		if _, err := conn.ExecContext(ctx, `
UPDATE approvals SET state = 'expired', decided_at = ?
WHERE id = ? AND state = 'pending' AND expires_at <= ?`,
			nowStr, id, nowStr); err != nil {
			return fmt.Errorf("localstore: expire approval %q: %w", id, err)
		}
		a, err := scanApproval(conn.QueryRowContext(ctx,
			`SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return graphstore.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("localstore: load approval %q: %w", id, err)
		}
		out = a
		return nil
	})
	if err != nil {
		return Approval{}, err
	}
	return out, nil
}

// RequestApproval records a pending approval for (tx_id, step_k) and waits
// until it is decided, expires, or ctx is cancelled.
func (g *ApprovalGate) RequestApproval(ctx context.Context, req auth.ApprovalRequest) (auth.ApprovalDecision, error) {
	if req.TxID == "" || req.ToolName == "" || req.RequestedBy == "" || req.StepK < 0 {
		return auth.ApprovalDecision{}, errors.New("localstore: approval needs tx_id, tool_name, requested_by and step_k >= 0")
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = g.DefaultTTL
	}
	if err := validateTTL(ttl); err != nil {
		return auth.ApprovalDecision{}, err
	}
	body := []byte(req.Request)
	if len(body) == 0 {
		body = []byte("{}")
	}
	if !json.Valid(body) {
		return auth.ApprovalDecision{}, errors.New("localstore: approval request is not valid JSON")
	}
	digest, err := auth.OperationDigest(req.RequestedBy, req.ToolName, req.ResourceKey, req.TxID, req.StepK, body)
	if err != nil {
		return auth.ApprovalDecision{}, err
	}

	var cur Approval
	var inserted bool
	err = g.store.withWriteTx(ctx, func(conn *sql.Conn) error {
		now := g.store.now()
		nowStr := formatTS(now)
		expStr := formatTS(now.Add(ttl))

		if _, err := conn.ExecContext(ctx, `
UPDATE approvals SET state = 'expired', decided_at = ?
WHERE tx_id = ? AND step_k = ? AND state = 'pending' AND expires_at <= ?`,
			nowStr, req.TxID, req.StepK, nowStr); err != nil {
			return fmt.Errorf("localstore: expire stale approval: %w", err)
		}

		newID, err := newUUID()
		if err != nil {
			return fmt.Errorf("localstore: approval id: %w", err)
		}
		res, err := conn.ExecContext(ctx, `
INSERT INTO approvals (id, tx_id, step_k, tool_name, resource_key, op_digest, request, state, requested_by, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
ON CONFLICT (tx_id, step_k) WHERE state IN ('pending','approved') DO NOTHING`,
			newID, req.TxID, req.StepK, req.ToolName, req.ResourceKey, digest, string(body), req.RequestedBy, nowStr, expStr)
		if err != nil {
			return fmt.Errorf("localstore: insert approval: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("localstore: approval insert rows: %w", err)
		}
		inserted = n == 1

		loaded, err := scanApproval(conn.QueryRowContext(ctx, `
SELECT `+approvalCols+` FROM approvals
WHERE tx_id = ? AND step_k = ?
ORDER BY (state IN ('pending','approved')) DESC, created_at DESC LIMIT 1`,
			req.TxID, req.StepK))
		if err != nil {
			return fmt.Errorf("localstore: load approval: %w", err)
		}
		cur = loaded
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return g.withdraw(ctx, req.TxID, req.StepK, digest)
		}
		return auth.ApprovalDecision{}, err
	}

	if cur.OpDigest != digest && (cur.State == auth.ApprovalPending || cur.State == auth.ApprovalApproved) {
		return auth.ApprovalDecision{}, fmt.Errorf("%w: approval %s", auth.ErrApprovalMismatch, cur.ID)
	}

	// Invoke OnPending strictly outside any SQLite write transaction so callbacks
	// may synchronously call Decide, GetApproval, or ListPending without deadlocking.
	if inserted && cur.State == auth.ApprovalPending && g.OnPending != nil {
		g.OnPending(cur)
	}

	id := cur.ID
	poll := g.PollInterval
	if poll <= 0 {
		poll = 200 * time.Millisecond
	}
	tick := time.NewTicker(poll)
	defer tick.Stop()

	for {
		ch, unsub := g.subscribe(id)
		if cur.State == auth.ApprovalPending {
			next, eerr := g.expire(ctx, id)
			if eerr == nil {
				cur = next
			} else if ctx.Err() == nil {
				unsub()
				return auth.ApprovalDecision{}, eerr
			}
		}
		if cur.State != auth.ApprovalPending {
			unsub()
			return decisionOf(cur), nil
		}
		if ctx.Err() != nil {
			unsub()
			return g.withdraw(ctx, req.TxID, req.StepK, digest)
		}
		select {
		case <-ctx.Done():
			unsub()
			return g.withdraw(ctx, req.TxID, req.StepK, digest)
		case <-ch:
			unsub()
		case <-tick.C:
			unsub()
		}
	}
}

const withdrawTimeout = 5 * time.Second

func (g *ApprovalGate) withdraw(ctx context.Context, txID string, stepK int, digest string) (auth.ApprovalDecision, error) {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), withdrawTimeout)
	defer cancel()

	var loaded Approval
	var hasRow bool
	err := g.store.withWriteTx(wctx, func(conn *sql.Conn) error {
		nowStr := formatTS(g.store.now())
		_, _ = conn.ExecContext(wctx, `
UPDATE approvals SET state = 'expired', decided_at = ?
WHERE tx_id = ? AND step_k = ? AND op_digest = ? AND state = 'pending'`,
			nowStr, txID, stepK, digest)
		a, err := scanApproval(conn.QueryRowContext(wctx, `
SELECT `+approvalCols+` FROM approvals
WHERE tx_id = ? AND step_k = ? AND op_digest = ?
ORDER BY created_at DESC LIMIT 1`,
			txID, stepK, digest))
		if err != nil {
			return err
		}
		loaded = a
		hasRow = true
		return nil
	})
	if hasRow {
		g.notify(loaded.ID)
	}
	if err != nil || !hasRow || loaded.State == auth.ApprovalPending {
		return auth.ApprovalDecision{ID: loaded.ID, State: auth.ApprovalExpired}, ctx.Err()
	}
	return decisionOf(loaded), ctx.Err()
}

// Decide records the operator's single-shot decision.
func (g *ApprovalGate) Decide(ctx context.Context, id string, approve bool, operator string) (auth.ApprovalDecision, error) {
	if operator == "" {
		return auth.ApprovalDecision{}, errors.New("localstore: operator is required")
	}
	state := auth.ApprovalDenied
	if approve {
		state = auth.ApprovalApproved
	}

	var decided bool
	var out Approval
	err := g.store.withWriteTx(ctx, func(conn *sql.Conn) error {
		nowStr := formatTS(g.store.now())
		res, err := conn.ExecContext(ctx, `
UPDATE approvals SET state = ?, decided_by = ?, decided_at = ?
WHERE id = ? AND state = 'pending' AND expires_at > ? AND requested_by <> ?`,
			state, operator, nowStr, id, nowStr, operator)
		if err != nil {
			return fmt.Errorf("localstore: decide approval %q: %w", id, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("localstore: decide rows %q: %w", id, err)
		}
		if n == 1 {
			a, err := scanApproval(conn.QueryRowContext(ctx,
				`SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id))
			if err != nil {
				return fmt.Errorf("localstore: load decided %q: %w", id, err)
			}
			out = a
			decided = true
		}
		return nil
	})
	if err != nil {
		return auth.ApprovalDecision{}, err
	}
	if decided {
		g.notify(id)
		return decisionOf(out), nil
	}

	cur, err := g.expire(ctx, id)
	if errors.Is(err, graphstore.ErrNotFound) {
		return auth.ApprovalDecision{}, fmt.Errorf("%w: %w", auth.ErrApprovalNotFound, graphstore.ErrNotFound)
	}
	if err != nil {
		return auth.ApprovalDecision{}, err
	}
	switch {
	case cur.State == auth.ApprovalExpired:
		g.notify(id)
		return decisionOf(cur), auth.ErrApprovalExpired
	case cur.State != auth.ApprovalPending:
		return decisionOf(cur), auth.ErrAlreadyDecided
	case cur.RequestedBy == operator:
		return auth.ApprovalDecision{ID: id, State: cur.State}, auth.ErrSelfApproval
	}
	return auth.ApprovalDecision{}, fmt.Errorf("localstore: approval %q could not be decided", id)
}
