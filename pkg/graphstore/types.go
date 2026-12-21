package graphstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

var (
	// ErrLockHeld means the resource is locked by a live (unexpired) lease.
	ErrLockHeld = errors.New("graphstore: a-lock held by another lease")
	// ErrStaleFence means the presented owner/fencing token is not the current live lease.
	ErrStaleFence = errors.New("graphstore: stale or unknown fencing token")
	// ErrNotFound is returned when a requested row does not exist.
	ErrNotFound = errors.New("graphstore: not found")
	// ErrInvalidState is returned for TNR states outside the schema CHECK.
	ErrInvalidState = errors.New("graphstore: invalid tnr state")
	// ErrTxTerminal is returned when a checkpoint tries to change a terminal transaction.
	ErrTxTerminal = errors.New("graphstore: tnr transaction already in terminal state")
	// ErrBudgetTooSmall means even the root node does not fit into maxTokens.
	ErrBudgetTooSmall = errors.New("graphstore: token budget too small for root node")
	// ErrBadBudget means maxTokens is outside (0, MaxSubgraphTokens].
	ErrBadBudget = errors.New("graphstore: maxTokens must be in 1..2000")
)

// MaxSubgraphTokens is the hard G* budget (ADR-001).
const MaxSubgraphTokens = 2000

// Node is a vertex of the structural graph.
type Node struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Namespace string         `json:"namespace"`
	Name      string         `json:"name"`
	Attrs     map[string]any `json:"attrs,omitempty"`
	ValidFrom time.Time      `json:"valid_from,omitempty"`
	ValidTo   *time.Time     `json:"valid_to,omitempty"`
}

// Edge is a directed typed relation. Zero Weight is stored as given; use 1.0 for default.
type Edge struct {
	Src       string         `json:"src"`
	Dst       string         `json:"dst"`
	Kind      string         `json:"kind"`
	Weight    float64        `json:"weight"`
	Attrs     map[string]any `json:"attrs,omitempty"`
	FirstSeen time.Time      `json:"first_seen,omitempty"`
	LastSeen  time.Time      `json:"last_seen,omitempty"`
}

// Event is a state change attached to a node (the T of G=(V,E,T)).
type Event struct {
	ID       int64          `json:"id,omitempty"`
	NodeID   string         `json:"node_id"`
	TS       time.Time      `json:"ts"`
	Kind     string         `json:"kind"`
	Severity int            `json:"severity"`
	Summary  string         `json:"summary"`
	Attrs    map[string]any `json:"attrs,omitempty"`
}

// Subgraph is the minimal causal subgraph G*.
type Subgraph struct {
	Root   string  `json:"root"`
	Nodes  []Node  `json:"nodes"`
	Edges  []Edge  `json:"edges"`
	Events []Event `json:"events"`
	// Tokens is EstimateTokens of the compact serialization (see TokenPayload).
	Tokens int `json:"tokens"`
	// Pruned is the number of candidate nodes dropped to fit the budget.
	Pruned int `json:"pruned"`
}

// GraphStore manages structural causal graph data (no A-Lock methods).
type GraphStore interface {
	UpsertNode(ctx context.Context, node Node) error
	UpsertEdge(ctx context.Context, edge Edge) error
	DeleteNode(ctx context.Context, id string) error
	// DeleteEdge removes one edge; deleting a missing edge is not an error (idempotent).
	DeleteEdge(ctx context.Context, src, dst, kind string) error
	RecordEvent(ctx context.Context, ev Event) error
	ExtractCausalSubgraph(ctx context.Context, rootID string, window time.Duration, maxTokens int) (Subgraph, error)
	Close() error
}

// ALock is a granted resource-scoped lease.
type ALock struct {
	ResourceKey  string
	OwnerTxID    string
	FencingToken int64
	AcquiredAt   time.Time
	ExpiresAt    time.Time
}

// LockStore provides Resource-Scoped A-Locks with Kleppmann fencing tokens.
type LockStore interface {
	Acquire(ctx context.Context, resourceKey, ownerTxID string, ttl time.Duration) (ALock, error)
	Renew(ctx context.Context, resourceKey, ownerTxID string, fencingToken int64, ttl time.Duration) (ALock, error)
	Release(ctx context.Context, resourceKey, ownerTxID string, fencingToken int64) error
	ValidateFence(ctx context.Context, resourceKey string, fencingToken int64) (bool, error)
}

// AuditStore is the append-only SHA-256 hash chain. Append assigns Seq, PrevHash and Hash.
type AuditStore interface {
	Append(ctx context.Context, rec ooc.AuditRecord) (ooc.AuditRecord, error)
	ListFrom(ctx context.Context, startSeq uint64) ([]ooc.AuditRecord, error)
}

// TNR WAL states (mirror the DDL CHECK).
const (
	TxPending      = "pending"
	TxExecuting    = "executing"
	TxCompensating = "compensating"
	TxCommitted    = "committed"
	TxCompensated  = "compensated"
	TxAborted      = "aborted"
	TxFailed       = "failed"
)

// TxWALRecord is a saga checkpoint.
type TxWALRecord struct {
	TxID      string          `json:"tx_id"`
	State     string          `json:"state"`
	StepK     int             `json:"step_k"`
	Steps     json.RawMessage `json:"steps"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// TxWALStore persists saga checkpoints for crash recovery.
type TxWALStore interface {
	SaveCheckpoint(ctx context.Context, tx TxWALRecord) error
	Get(ctx context.Context, txID string) (TxWALRecord, error)
	ListPending(ctx context.Context) ([]TxWALRecord, error)
}

// Approval is one row of the approvals table.
type Approval struct {
	ID          string          `json:"id"`
	TxID        string          `json:"tx_id"`
	StepK       int             `json:"step_k"`
	ToolName    string          `json:"tool_name"`
	ResourceKey string          `json:"resource_key"`
	OpDigest    string          `json:"op_digest"`
	Request     json.RawMessage `json:"request"`
	State       string          `json:"state"`
	RequestedBy string          `json:"requested_by"`
	DecidedBy   string          `json:"decided_by,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	ExpiresAt   time.Time       `json:"expires_at"`
	DecidedAt   *time.Time      `json:"decided_at,omitempty"`
}
