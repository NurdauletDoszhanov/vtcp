package localstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auditcp"
	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/tnr"
)

// tsLayout is a fixed-width 30-character UTC timestamp layout.
// Unlike time.RFC3339Nano, zero fractional seconds are never stripped,
// preserving exact lexicographical ordering in SQLite TEXT comparisons.
const tsLayout = "2006-01-02T15:04:05.000000000Z"

func formatTS(t time.Time) string {
	return t.UTC().Format(tsLayout)
}

func parseTS(s string) (time.Time, error) {
	return time.Parse(tsLayout, s)
}

// Store implements VTCP's local control-plane persistence on an embedded pure-Go SQLite database.
type Store struct {
	db  *sql.DB
	Now func() time.Time
}

var (
	_ graphstore.LockStore    = (*Store)(nil)
	_ graphstore.TxWALStore   = (*Store)(nil)
	_ tnr.WALStore            = (*Store)(nil)
	_ graphstore.AuditStore   = (*Store)(nil)
	_ auditcp.CheckpointStore = (*Store)(nil)
)

// Open opens (or creates) a SQLite database at path, applies required PRAGMAs,
// and executes idempotent schema migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("localstore: sqlite path is required")
	}
	isMem := path == ":memory:" || strings.Contains(path, "mode=memory")
	if !isMem && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("localstore: mkdir %q: %w", filepath.Dir(path), err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("localstore: open sqlite: %w", err)
	}
	// Single-connection pool prevents intra-process SQLITE_BUSY and guarantees
	// per-connection PRAGMAs (foreign_keys, busy_timeout) apply consistently.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	s := &Store{db: db, Now: time.Now}
	if err := s.configurePragmas(ctx, isMem); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.Migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) configurePragmas(ctx context.Context, isMem bool) error {
	for _, q := range []string{
		`PRAGMA busy_timeout = 5000`,
		`PRAGMA foreign_keys = ON`,
		`PRAGMA synchronous = NORMAL`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("localstore: %s: %w", q, err)
		}
	}
	var mode string
	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode = WAL`).Scan(&mode); err != nil {
		return fmt.Errorf("localstore: journal_mode=WAL: %w", err)
	}
	if !isMem && !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("localstore: journal_mode = %q, want wal", mode)
	}
	return nil
}

// Migrate applies the embedded SQLite schema idempotently inside an immediate write transaction.
func (s *Store) Migrate(ctx context.Context) error {
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, schemaSQL); err != nil {
			return fmt.Errorf("localstore: migrate: %w", err)
		}
		return nil
	})
}

// Close closes the underlying SQLite database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying *sql.DB for diagnostics or raw schema tests.
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// withWriteTx acquires the single pooled connection and executes fn inside an
// explicit BEGIN IMMEDIATE transaction so SQLite acquires the write lock up front.
func (s *Store) withWriteTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		}
	}()
	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

const schemaSQL = `
-- A-Locks & monotonic fencing sequence
CREATE TABLE IF NOT EXISTS alocks_fencing_seq (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    next INTEGER NOT NULL DEFAULT 1
);
INSERT INTO alocks_fencing_seq (id, next) VALUES (1, 1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS alocks (
    resource_key  TEXT    PRIMARY KEY,
    owner_tx_id   TEXT    NOT NULL,
    fencing_token INTEGER NOT NULL,
    acquired_at   TEXT    NOT NULL,
    expires_at    TEXT    NOT NULL,
    CHECK (expires_at > acquired_at)
);

-- Append-only SHA-256 audit hash chain
CREATE TABLE IF NOT EXISTS audit_records (
    seq                 INTEGER PRIMARY KEY CHECK (seq >= 0),
    ts                  TEXT    NOT NULL,
    prev_hash           TEXT    NOT NULL CHECK (length(prev_hash) = 64 AND prev_hash NOT GLOB '*[^0-9a-f]*'),
    hash                TEXT    NOT NULL UNIQUE CHECK (length(hash) = 64 AND hash NOT GLOB '*[^0-9a-f]*'),
    tx_id               TEXT    NOT NULL,
    step_k              INTEGER NOT NULL CHECK (step_k >= 0),
    reversibility_class TEXT    NOT NULL CHECK (reversibility_class IN ('readonly','compensable','irreversible','unknown')),
    outcome             TEXT    NOT NULL CHECK (outcome IN ('committed','aborted','denied','escalated')),
    record              TEXT    NOT NULL,
    CHECK (reversibility_class <> 'unknown' OR outcome <> 'committed')
);
CREATE INDEX IF NOT EXISTS audit_records_tx ON audit_records (tx_id, step_k);

CREATE TABLE IF NOT EXISTS audit_chain_head (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    next_seq  INTEGER NOT NULL DEFAULT 0,
    last_hash TEXT    NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
);
INSERT INTO audit_chain_head (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS audit_records_no_update
BEFORE UPDATE ON audit_records FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_records is append-only (UPDATE rejected)');
END;

CREATE TRIGGER IF NOT EXISTS audit_records_no_delete
BEFORE DELETE ON audit_records FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_records is append-only (DELETE rejected)');
END;

CREATE TRIGGER IF NOT EXISTS audit_records_link_check
BEFORE INSERT ON audit_records FOR EACH ROW
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1 FROM audit_chain_head
            WHERE id = 1 AND next_seq = NEW.seq AND last_hash = NEW.prev_hash
        )
        THEN RAISE(ABORT, 'audit chain break: seq or prev_hash mismatch')
    END;
END;

CREATE TRIGGER IF NOT EXISTS audit_records_advance_head
AFTER INSERT ON audit_records FOR EACH ROW
BEGIN
    UPDATE audit_chain_head SET next_seq = NEW.seq + 1, last_hash = NEW.hash WHERE id = 1;
END;

-- Signed audit checkpoints (v1 & v2)
CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    version                INTEGER NOT NULL CHECK (version IN (1, 2)),
    seq                    INTEGER NOT NULL CHECK (seq >= 0) REFERENCES audit_records (seq),
    head_hash              TEXT    NOT NULL CHECK (length(head_hash) = 64 AND head_hash NOT GLOB '*[^0-9a-f]*'),
    created_at             TEXT    NOT NULL,
    spiffe_id              TEXT    NOT NULL CHECK (spiffe_id GLOB 'spiffe://*'),
    alg                    TEXT    NOT NULL CHECK (alg IN ('ecdsa-p256-sha256','ecdsa-p384-sha384','ed25519','rsa-pss-sha256')),
    sig                    BLOB    NOT NULL CHECK (length(sig) > 0),
    leaf_cert_pem          TEXT    NOT NULL CHECK (leaf_cert_pem <> ''),
    intermediates_pem      TEXT    NOT NULL DEFAULT '',
    prev_checkpoint_digest TEXT,
    UNIQUE (seq, spiffe_id),
    CHECK (
        (version = 1 AND prev_checkpoint_digest IS NULL) OR
        (version = 2 AND prev_checkpoint_digest IS NOT NULL AND length(prev_checkpoint_digest) = 64 AND prev_checkpoint_digest NOT GLOB '*[^0-9a-f]*')
    )
);
CREATE INDEX IF NOT EXISTS audit_checkpoints_seq ON audit_checkpoints (seq DESC);

CREATE TRIGGER IF NOT EXISTS audit_checkpoints_check
BEFORE INSERT ON audit_checkpoints FOR EACH ROW
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1 FROM audit_records WHERE seq = NEW.seq AND hash = NEW.head_hash
        )
        THEN RAISE(ABORT, 'audit checkpoint seq/head_hash does not match the chain')
    END;
END;

CREATE TRIGGER IF NOT EXISTS audit_checkpoints_no_update
BEFORE UPDATE ON audit_checkpoints FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_checkpoints is append-only (UPDATE rejected)');
END;

CREATE TRIGGER IF NOT EXISTS audit_checkpoints_no_delete
BEFORE DELETE ON audit_checkpoints FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_checkpoints is append-only (DELETE rejected)');
END;

-- TNR saga WAL
CREATE TABLE IF NOT EXISTS tnr_transactions (
    tx_id      TEXT    PRIMARY KEY,
    state      TEXT    NOT NULL CHECK (state IN ('pending','executing','compensating','committed','compensated','aborted','failed')),
    step_k     INTEGER NOT NULL DEFAULT 0 CHECK (step_k >= 0),
    steps      TEXT    NOT NULL DEFAULT '[]',
    created_at TEXT    NOT NULL,
    updated_at TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS tnr_transactions_open ON tnr_transactions (state)
    WHERE state IN ('pending','executing','compensating');

-- Human-in-the-loop approvals
CREATE TABLE IF NOT EXISTS approvals (
    id           TEXT    PRIMARY KEY,
    tx_id        TEXT    NOT NULL CHECK (tx_id <> ''),
    step_k       INTEGER NOT NULL CHECK (step_k >= 0),
    tool_name    TEXT    NOT NULL CHECK (tool_name <> ''),
    resource_key TEXT    NOT NULL DEFAULT '',
    op_digest    TEXT    NOT NULL DEFAULT '',
    request      TEXT    NOT NULL DEFAULT '{}',
    state        TEXT    NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','denied','expired')),
    requested_by TEXT    NOT NULL CHECK (requested_by <> ''),
    decided_by   TEXT,
    created_at   TEXT    NOT NULL,
    expires_at   TEXT    NOT NULL,
    decided_at   TEXT,
    CHECK (expires_at > created_at),
    CHECK ((state = 'pending') = (decided_at IS NULL)),
    CHECK ((state IN ('approved','denied')) = (decided_by IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS approvals_live_step ON approvals (tx_id, step_k)
    WHERE state IN ('pending','approved');
CREATE INDEX IF NOT EXISTS approvals_pending ON approvals (created_at)
    WHERE state = 'pending';

CREATE TRIGGER IF NOT EXISTS approvals_single_shot
BEFORE UPDATE ON approvals FOR EACH ROW
BEGIN
    SELECT CASE
        WHEN OLD.state <> 'pending'
        THEN RAISE(ABORT, 'approval already decided')
        WHEN NEW.id <> OLD.id OR NEW.tx_id <> OLD.tx_id OR NEW.step_k <> OLD.step_k
          OR NEW.tool_name <> OLD.tool_name OR NEW.request <> OLD.request
          OR NEW.requested_by <> OLD.requested_by OR NEW.created_at <> OLD.created_at
          OR NEW.resource_key <> OLD.resource_key OR NEW.op_digest <> OLD.op_digest
          OR NEW.expires_at <> OLD.expires_at
        THEN RAISE(ABORT, 'approval request fields are immutable')
    END;
END;
`
