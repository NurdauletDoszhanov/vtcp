package localstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

// Append extends the append-only audit hash chain by one record. Seq, PrevHash,
// and Hash are assigned atomically under BEGIN IMMEDIATE.
func (s *Store) Append(ctx context.Context, rec ooc.AuditRecord) (ooc.AuditRecord, error) {
	if rec.Timestamp == "" {
		rec.Timestamp = s.now().UTC().Format(time.RFC3339Nano)
	}
	ts, err := time.Parse(time.RFC3339Nano, rec.Timestamp)
	if err != nil {
		return ooc.AuditRecord{}, fmt.Errorf("localstore: audit timestamp: %w", err)
	}
	if rec.ActorChain == nil {
		rec.ActorChain = []string{}
	}

	err = s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var nextSeq int64
		var lastHash string
		if err := conn.QueryRowContext(ctx,
			`SELECT next_seq, last_hash FROM audit_chain_head WHERE id = 1`).
			Scan(&nextSeq, &lastHash); err != nil {
			return fmt.Errorf("localstore: audit lock head: %w", err)
		}
		rec.Seq = int(nextSeq)
		rec.PrevHash = lastHash
		rec.Hash, err = ooc.ComputeAuditHash(rec)
		if err != nil {
			return err
		}
		body, err := json.Marshal(rec)
		if err != nil {
			return fmt.Errorf("localstore: audit marshal: %w", err)
		}
		if _, err := conn.ExecContext(ctx, `
INSERT INTO audit_records (seq, ts, prev_hash, hash, tx_id, step_k, reversibility_class, outcome, record)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			nextSeq, formatTS(ts), rec.PrevHash, rec.Hash, rec.TxID, rec.StepK,
			string(rec.ReversibilityClass), string(rec.Outcome), string(body)); err != nil {
			return fmt.Errorf("localstore: audit insert: %w", err)
		}
		return nil
	})
	if err != nil {
		return ooc.AuditRecord{}, err
	}
	return rec, nil
}

// ListFrom returns records with seq >= startSeq in ascending order.
func (s *Store) ListFrom(ctx context.Context, startSeq uint64) ([]ooc.AuditRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT record FROM audit_records WHERE seq >= ? ORDER BY seq`, int64(startSeq))
	if err != nil {
		return nil, fmt.Errorf("localstore: audit list: %w", err)
	}
	defer rows.Close()
	var out []ooc.AuditRecord
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("localstore: audit scan: %w", err)
		}
		var r ooc.AuditRecord
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			return nil, fmt.Errorf("localstore: audit decode: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AuditHead returns the next sequence number and last hash of the chain.
func (s *Store) AuditHead(ctx context.Context) (nextSeq uint64, lastHash string, err error) {
	var n int64
	err = s.db.QueryRowContext(ctx,
		`SELECT next_seq, last_hash FROM audit_chain_head WHERE id = 1`).Scan(&n, &lastHash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", graphstore.ErrNotFound
	}
	if err != nil {
		return 0, "", fmt.Errorf("localstore: audit head: %w", err)
	}
	return uint64(n), lastHash, nil
}
