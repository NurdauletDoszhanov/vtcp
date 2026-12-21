package localstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
)

var validTxStates = map[string]bool{
	graphstore.TxPending:      true,
	graphstore.TxExecuting:    true,
	graphstore.TxCompensating: true,
	graphstore.TxCommitted:    true,
	graphstore.TxCompensated:  true,
	graphstore.TxAborted:      true,
	graphstore.TxFailed:       true,
}

func isOpenTxState(state string) bool {
	return state == graphstore.TxPending || state == graphstore.TxExecuting || state == graphstore.TxCompensating
}

func validateTxRecord(tx graphstore.TxWALRecord) ([]byte, error) {
	if tx.TxID == "" {
		return nil, errors.New("localstore: tx_id required")
	}
	if !validTxStates[tx.State] {
		return nil, fmt.Errorf("%w: %q", graphstore.ErrInvalidState, tx.State)
	}
	if tx.StepK < 0 {
		return nil, errors.New("localstore: step_k must be >= 0")
	}
	steps := []byte(tx.Steps)
	if len(steps) == 0 {
		steps = []byte("[]")
	}
	if !json.Valid(steps) {
		return nil, errors.New("localstore: steps is not valid JSON")
	}
	return steps, nil
}

func jsonEqual(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	var va, vb any
	if err := json.Unmarshal(a, &va); err != nil {
		return false
	}
	if err := json.Unmarshal(b, &vb); err != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

// Create inserts a new transaction atomically (INSERT ... ON CONFLICT DO NOTHING).
// created is false when the tx_id already exists, whatever its state.
func (s *Store) Create(ctx context.Context, tx graphstore.TxWALRecord) (created bool, err error) {
	steps, err := validateTxRecord(tx)
	if err != nil {
		return false, err
	}
	err = s.withWriteTx(ctx, func(conn *sql.Conn) error {
		nowStr := formatTS(s.now())
		res, err := conn.ExecContext(ctx, `
INSERT INTO tnr_transactions (tx_id, state, step_k, steps, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (tx_id) DO NOTHING`,
			tx.TxID, tx.State, tx.StepK, string(steps), nowStr, nowStr)
		if err != nil {
			return fmt.Errorf("localstore: create tx %q: %w", tx.TxID, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("localstore: create tx rows %q: %w", tx.TxID, err)
		}
		created = n == 1
		return nil
	})
	return created, err
}

// SaveCheckpoint upserts a saga checkpoint. Transitions out of open states are allowed;
// terminal states are immutable (re-saving an identical terminal checkpoint is a no-op).
func (s *Store) SaveCheckpoint(ctx context.Context, tx graphstore.TxWALRecord) error {
	steps, err := validateTxRecord(tx)
	if err != nil {
		return err
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var curState, curSteps, curUpdated string
		var curStepK int
		err := conn.QueryRowContext(ctx,
			`SELECT state, step_k, steps, updated_at FROM tnr_transactions WHERE tx_id = ?`,
			tx.TxID).Scan(&curState, &curStepK, &curSteps, &curUpdated)
		if errors.Is(err, sql.ErrNoRows) {
			nowStr := formatTS(s.now())
			if _, err := conn.ExecContext(ctx, `
INSERT INTO tnr_transactions (tx_id, state, step_k, steps, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?)`,
				tx.TxID, tx.State, tx.StepK, string(steps), nowStr, nowStr); err != nil {
				return fmt.Errorf("localstore: insert checkpoint %q: %w", tx.TxID, err)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("localstore: load checkpoint %q: %w", tx.TxID, err)
		}

		if !isOpenTxState(curState) {
			if curState == tx.State && curStepK == tx.StepK && jsonEqual([]byte(curSteps), steps) {
				return nil
			}
			return fmt.Errorf("%w: %q", graphstore.ErrTxTerminal, tx.TxID)
		}

		now := s.now()
		if prevUpd, perr := parseTS(curUpdated); perr == nil && !now.After(prevUpd) {
			now = prevUpd.Add(time.Nanosecond)
		}
		if _, err := conn.ExecContext(ctx, `
UPDATE tnr_transactions SET state = ?, step_k = ?, steps = ?, updated_at = ? WHERE tx_id = ?`,
			tx.State, tx.StepK, string(steps), formatTS(now), tx.TxID); err != nil {
			return fmt.Errorf("localstore: update checkpoint %q: %w", tx.TxID, err)
		}
		return nil
	})
}

const txCols = `tx_id, state, step_k, steps, created_at, updated_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanTx(row rowScanner) (graphstore.TxWALRecord, error) {
	var r graphstore.TxWALRecord
	var stepsStr, createdStr, updatedStr string
	if err := row.Scan(&r.TxID, &r.State, &r.StepK, &stepsStr, &createdStr, &updatedStr); err != nil {
		return graphstore.TxWALRecord{}, err
	}
	ca, err := parseTS(createdStr)
	if err != nil {
		return graphstore.TxWALRecord{}, fmt.Errorf("localstore: parse tx created_at: %w", err)
	}
	ua, err := parseTS(updatedStr)
	if err != nil {
		return graphstore.TxWALRecord{}, fmt.Errorf("localstore: parse tx updated_at: %w", err)
	}
	r.Steps = json.RawMessage(stepsStr)
	r.CreatedAt = ca
	r.UpdatedAt = ua
	return r, nil
}

// Get returns one transaction or graphstore.ErrNotFound.
func (s *Store) Get(ctx context.Context, txID string) (graphstore.TxWALRecord, error) {
	r, err := scanTx(s.db.QueryRowContext(ctx, `SELECT `+txCols+` FROM tnr_transactions WHERE tx_id = ?`, txID))
	if errors.Is(err, sql.ErrNoRows) {
		return graphstore.TxWALRecord{}, graphstore.ErrNotFound
	}
	if err != nil {
		return graphstore.TxWALRecord{}, fmt.Errorf("localstore: get tx %q: %w", txID, err)
	}
	return r, nil
}

// ListPending returns open transactions (pending/executing/compensating), oldest first.
func (s *Store) ListPending(ctx context.Context) ([]graphstore.TxWALRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+txCols+` FROM tnr_transactions
WHERE state IN ('pending','executing','compensating') ORDER BY created_at, tx_id`)
	if err != nil {
		return nil, fmt.Errorf("localstore: list pending: %w", err)
	}
	defer rows.Close()
	var out []graphstore.TxWALRecord
	for rows.Next() {
		r, err := scanTx(rows)
		if err != nil {
			return nil, fmt.Errorf("localstore: scan tx: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
