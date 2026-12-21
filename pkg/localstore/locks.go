package localstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
)

func validateTTL(ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("localstore: ttl must be positive")
	}
	return nil
}

// Acquire grants a lease on resourceKey. A fresh fencing token is drawn from
// alocks_fencing_seq on every grant, so takeover of an expired lease always
// yields a strictly larger token. A live lease (even the caller's own) yields
// ErrLockHeld; use Renew to extend.
func (s *Store) Acquire(ctx context.Context, resourceKey, ownerTxID string, ttl time.Duration) (graphstore.ALock, error) {
	if err := validateTTL(ttl); err != nil {
		return graphstore.ALock{}, err
	}
	if resourceKey == "" || ownerTxID == "" {
		return graphstore.ALock{}, errors.New("localstore: resource key and owner are required")
	}

	var out graphstore.ALock
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		now := s.now()
		nowStr := formatTS(now)
		expStr := formatTS(now.Add(ttl))

		var existingExp string
		err := conn.QueryRowContext(ctx,
			`SELECT expires_at FROM alocks WHERE resource_key = ?`, resourceKey).Scan(&existingExp)
		if err == nil && existingExp > nowStr {
			return graphstore.ErrLockHeld
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("localstore: check lock %q: %w", resourceKey, err)
		}

		var tok int64
		if err := conn.QueryRowContext(ctx, `SELECT next FROM alocks_fencing_seq WHERE id = 1`).Scan(&tok); err != nil {
			return fmt.Errorf("localstore: read fencing seq: %w", err)
		}
		if _, err := conn.ExecContext(ctx, `UPDATE alocks_fencing_seq SET next = next + 1 WHERE id = 1`); err != nil {
			return fmt.Errorf("localstore: advance fencing seq: %w", err)
		}

		res, err := conn.ExecContext(ctx, `
INSERT INTO alocks (resource_key, owner_tx_id, fencing_token, acquired_at, expires_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (resource_key) DO UPDATE SET
  owner_tx_id = excluded.owner_tx_id,
  fencing_token = excluded.fencing_token,
  acquired_at = excluded.acquired_at,
  expires_at = excluded.expires_at
WHERE alocks.expires_at <= ?`,
			resourceKey, ownerTxID, tok, nowStr, expStr, nowStr)
		if err != nil {
			return fmt.Errorf("localstore: acquire %q: %w", resourceKey, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("localstore: acquire rows %q: %w", resourceKey, err)
		}
		if n == 0 {
			return graphstore.ErrLockHeld
		}

		acqAt, _ := parseTS(nowStr)
		expAt, _ := parseTS(expStr)
		out = graphstore.ALock{
			ResourceKey:  resourceKey,
			OwnerTxID:    ownerTxID,
			FencingToken: tok,
			AcquiredAt:   acqAt,
			ExpiresAt:    expAt,
		}
		return nil
	})
	if err != nil {
		return graphstore.ALock{}, err
	}
	return out, nil
}

// Renew extends a live lease held with the exact owner and token; otherwise ErrStaleFence.
func (s *Store) Renew(ctx context.Context, resourceKey, ownerTxID string, fencingToken int64, ttl time.Duration) (graphstore.ALock, error) {
	if err := validateTTL(ttl); err != nil {
		return graphstore.ALock{}, err
	}
	var out graphstore.ALock
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		now := s.now()
		nowStr := formatTS(now)
		expStr := formatTS(now.Add(ttl))

		res, err := conn.ExecContext(ctx, `
UPDATE alocks SET expires_at = ?
WHERE resource_key = ? AND owner_tx_id = ? AND fencing_token = ? AND expires_at > ?`,
			expStr, resourceKey, ownerTxID, fencingToken, nowStr)
		if err != nil {
			return fmt.Errorf("localstore: renew %q: %w", resourceKey, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("localstore: renew rows %q: %w", resourceKey, err)
		}
		if n == 0 {
			return graphstore.ErrStaleFence
		}

		var acqStr string
		if err := conn.QueryRowContext(ctx,
			`SELECT acquired_at FROM alocks WHERE resource_key = ? AND owner_tx_id = ? AND fencing_token = ?`,
			resourceKey, ownerTxID, fencingToken).Scan(&acqStr); err != nil {
			return fmt.Errorf("localstore: read renewed lock %q: %w", resourceKey, err)
		}
		acqAt, err := parseTS(acqStr)
		if err != nil {
			return fmt.Errorf("localstore: parse acquired_at: %w", err)
		}
		expAt, _ := parseTS(expStr)
		out = graphstore.ALock{
			ResourceKey:  resourceKey,
			OwnerTxID:    ownerTxID,
			FencingToken: fencingToken,
			AcquiredAt:   acqAt,
			ExpiresAt:    expAt,
		}
		return nil
	})
	if err != nil {
		return graphstore.ALock{}, err
	}
	return out, nil
}

// Release deletes the lease if owner and token still match (expired-but-untaken leases may be released).
func (s *Store) Release(ctx context.Context, resourceKey, ownerTxID string, fencingToken int64) error {
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx,
			`DELETE FROM alocks WHERE resource_key = ? AND owner_tx_id = ? AND fencing_token = ?`,
			resourceKey, ownerTxID, fencingToken)
		if err != nil {
			return fmt.Errorf("localstore: release %q: %w", resourceKey, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("localstore: release rows %q: %w", resourceKey, err)
		}
		if n == 0 {
			return graphstore.ErrStaleFence
		}
		return nil
	})
}

// ValidateFence reports whether fencingToken is the current, unexpired token for resourceKey.
func (s *Store) ValidateFence(ctx context.Context, resourceKey string, fencingToken int64) (bool, error) {
	nowStr := formatTS(s.now())
	var ok bool
	err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM alocks WHERE resource_key = ? AND fencing_token = ? AND expires_at > ?)`,
		resourceKey, fencingToken, nowStr).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("localstore: validate fence %q: %w", resourceKey, err)
	}
	return ok, nil
}
