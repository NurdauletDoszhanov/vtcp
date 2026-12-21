package tnr

import (
	"context"
	"errors"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

// Errors returned (possibly wrapped) by the engine. A non-nil error from
// Execute means the chain did not commit; Result.State tells where it ended.
var (
	ErrInvalidChain           = errors.New("tnr: invalid chain")
	ErrTxExists               = errors.New("tnr: transaction id already exists")
	ErrUnknownReversibility   = errors.New("tnr: tool reversibility unknown (fail closed)")
	ErrApprovalDenied         = errors.New("tnr: approval denied or expired")
	ErrRegression             = errors.New("tnr: oracle reported a regression")
	ErrStepFailed             = errors.New("tnr: step execution failed")
	ErrCompensationFailed     = errors.New("tnr: compensation failed")
	ErrFenceLost              = errors.New("tnr: fencing token lost")
	ErrCompensationParameters = errors.New("tnr: cannot resolve compensation parameters")
)

// ToolCall is one step of a chain.
type ToolCall struct {
	Tool string
	// ResourceKey is the A-Lock scope; required for every non-readonly tool.
	ResourceKey string
	Args        map[string]any
}

// Chain is an ordered saga. Identity is audited on every record.
type Chain struct {
	TxID     string
	Identity auth.Identity
	Calls    []ToolCall
}

// Envelope is what an Executor returns for every call and what compensation
// JSONPaths address: $.pre_state.*, $.input.*, $.output.*.
type Envelope struct {
	PreState any `json:"pre_state"`
	Input    any `json:"input"`
	Output   any `json:"output"`
}

// ExecRequest is one executor invocation (forward or compensation).
type ExecRequest struct {
	TxID         string
	StepK        int
	Tool         string
	Args         map[string]any
	ResourceKey  string
	FencingToken int64 // 0 for readonly tools; resources should reject stale tokens
	Compensation bool
}

// Executor performs a tool call. Contract: a nil error means the mutation was
// applied and the envelope describes it; a non-nil error means it was not
// applied (the executor must be atomic). Compensation tools must be idempotent
// because a crash can replay them. The real implementation is vtcp-mcp-k8s (M3b).
type Executor interface {
	Execute(ctx context.Context, req ExecRequest) (Envelope, error)
}

// StepCheck identifies the step the oracle must evaluate.
type StepCheck struct {
	TxID        string
	StepK       int
	Tool        string
	ResourceKey string
}

// OracleReading are the severity values mu before and after the mutation.
type OracleReading struct{ PreMu, PostMu float64 }

// Oracle is the post-mutation non-regression hook (pkg/oracle). Any returned
// error, including oracle.ErrStaleTelemetry, is a regression and triggers
// LIFO compensation (fail closed).
type Oracle interface {
	Check(ctx context.Context, step StepCheck) (OracleReading, error)
}

// OracleFunc adapts a function to Oracle.
type OracleFunc func(ctx context.Context, step StepCheck) (OracleReading, error)

// Check implements Oracle.
func (f OracleFunc) Check(ctx context.Context, s StepCheck) (OracleReading, error) { return f(ctx, s) }

// Result is the outcome of Execute or of one recovered transaction.
type Result struct {
	TxID string
	// State is the final WAL state: committed, compensated, aborted or failed.
	State string
	// Records are the audit records appended by this call, in order.
	Records []ooc.AuditRecord
	Reason  string
}
