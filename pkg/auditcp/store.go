package auditcp

import "context"

// Head is the audit chain head seen under the chain lock.
type Head struct {
	Seq  uint64
	Hash string
}

// CheckpointStore persists signed checkpoints and serializes signing with the audit chain head.
type CheckpointStore interface {
	Head(ctx context.Context) (seq uint64, hash string, ok bool, err error)
	Last(ctx context.Context) (Checkpoint, bool, error)
	List(ctx context.Context) ([]Checkpoint, error)
	Insert(ctx context.Context, cp Checkpoint) error
	WithHeadLock(ctx context.Context, fn func(head Head, last *Checkpoint) (*Checkpoint, error)) (*Checkpoint, error)
}
