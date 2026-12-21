package localstore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auditcp"
)

// Head returns the newest audit record's seq and hash; ok is false for an empty chain.
func (s *Store) Head(ctx context.Context) (seq uint64, hash string, ok bool, err error) {
	var next int64
	if err = s.db.QueryRowContext(ctx,
		`SELECT next_seq, last_hash FROM audit_chain_head WHERE id = 1`).Scan(&next, &hash); err != nil {
		return 0, "", false, fmt.Errorf("localstore: checkpoint head: %w", err)
	}
	if next <= 0 {
		return 0, "", false, nil
	}
	return uint64(next - 1), hash, true, nil
}

// Last returns the checkpoint with the highest seq (ok false if there is none).
func (s *Store) Last(ctx context.Context) (auditcp.Checkpoint, bool, error) {
	cps, err := queryCheckpoints(ctx, s.db, `ORDER BY seq DESC, id DESC LIMIT 1`)
	if err != nil || len(cps) == 0 {
		return auditcp.Checkpoint{}, false, err
	}
	return cps[0], true, nil
}

// List returns all checkpoints ordered by seq, id.
func (s *Store) List(ctx context.Context) ([]auditcp.Checkpoint, error) {
	return queryCheckpoints(ctx, s.db, `ORDER BY seq, id`)
}

type cpQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func queryCheckpoints(ctx context.Context, q cpQuerier, tail string) ([]auditcp.Checkpoint, error) {
	rows, err := q.QueryContext(ctx, `SELECT version, seq, head_hash, created_at, spiffe_id, alg, sig, leaf_cert_pem, intermediates_pem, COALESCE(prev_checkpoint_digest, '')
FROM audit_checkpoints `+tail)
	if err != nil {
		return nil, fmt.Errorf("localstore: checkpoint list: %w", err)
	}
	defer rows.Close()
	out := []auditcp.Checkpoint{}
	for rows.Next() {
		var cp auditcp.Checkpoint
		var seq int64
		var createdAt string
		if err := rows.Scan(&cp.Version, &seq, &cp.HeadHash, &createdAt, &cp.SpiffeID, &cp.Alg, &cp.Sig, &cp.LeafCertPEM, &cp.IntermediatesPEM, &cp.PrevCheckpointDigest); err != nil {
			return nil, fmt.Errorf("localstore: checkpoint scan: %w", err)
		}
		at, err := time.Parse(auditcp.TimeFormat, createdAt)
		if err != nil {
			return nil, fmt.Errorf("localstore: checkpoint created_at: %w", err)
		}
		cp.Seq = uint64(seq)
		cp.CreatedAt = at.UTC().Format(auditcp.TimeFormat)
		out = append(out, cp)
	}
	return out, rows.Err()
}

const insertCheckpointSQL = `
INSERT INTO audit_checkpoints (version, seq, head_hash, created_at, spiffe_id, alg, sig, leaf_cert_pem, intermediates_pem, prev_checkpoint_digest)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

func checkpointInsertArgs(cp auditcp.Checkpoint, at time.Time) []any {
	var prev any
	if cp.PrevCheckpointDigest != "" {
		prev = cp.PrevCheckpointDigest
	}
	return []any{
		cp.Version,
		int64(cp.Seq),
		cp.HeadHash,
		at.UTC().Format(auditcp.TimeFormat),
		cp.SpiffeID,
		cp.Alg,
		cp.Sig,
		cp.LeafCertPEM,
		cp.IntermediatesPEM,
		prev,
	}
}

func parseCheckpointTime(s string) (time.Time, error) {
	at, err := time.Parse(auditcp.TimeFormat, s)
	if err != nil || at.UTC().Format(auditcp.TimeFormat) != s {
		return time.Time{}, fmt.Errorf("localstore: checkpoint created_at must match %s", auditcp.TimeFormat)
	}
	return at.UTC(), nil
}

// Insert stores cp; a second checkpoint for the same (seq, spiffe_id) is ignored.
func (s *Store) Insert(ctx context.Context, cp auditcp.Checkpoint) error {
	at, err := parseCheckpointTime(cp.CreatedAt)
	if err != nil {
		return err
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx,
			insertCheckpointSQL+` ON CONFLICT (seq, spiffe_id) DO NOTHING`,
			checkpointInsertArgs(cp, at)...); err != nil {
			return fmt.Errorf("localstore: checkpoint insert: %w", err)
		}
		return nil
	})
}

// WithHeadLock runs fn inside a single BEGIN IMMEDIATE transaction holding the chain write lock.
// If the audit chain is empty (next_seq <= 0), it returns (nil, nil) without calling fn.
func (s *Store) WithHeadLock(ctx context.Context, fn func(head auditcp.Head, last *auditcp.Checkpoint) (*auditcp.Checkpoint, error)) (*auditcp.Checkpoint, error) {
	var result *auditcp.Checkpoint
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var next int64
		var hash string
		if err := conn.QueryRowContext(ctx,
			`SELECT next_seq, last_hash FROM audit_chain_head WHERE id = 1`).Scan(&next, &hash); err != nil {
			return fmt.Errorf("localstore: lock head: %w", err)
		}
		if next <= 0 {
			return nil
		}
		var last *auditcp.Checkpoint
		cps, err := queryCheckpoints(ctx, conn, `ORDER BY seq DESC, id DESC LIMIT 1`)
		if err != nil {
			return err
		}
		if len(cps) == 1 {
			last = &cps[0]
		}
		cp, err := fn(auditcp.Head{Seq: uint64(next - 1), Hash: hash}, last)
		if err != nil || cp == nil {
			return err
		}
		at, err := parseCheckpointTime(cp.CreatedAt)
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, insertCheckpointSQL, checkpointInsertArgs(*cp, at)...); err != nil {
			return fmt.Errorf("localstore: checkpoint insert: %w", err)
		}
		result = cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
