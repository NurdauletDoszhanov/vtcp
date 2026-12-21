package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Approval states.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	ApprovalExpired  = "expired"
)

// ApprovalRequest asks a human operator to authorize one saga step.
type ApprovalRequest struct {
	TxID        string
	StepK       int
	ToolName    string
	ResourceKey string
	Request     json.RawMessage // tool arguments shown to the operator and bound by the digest
	RequestedBy string          // SPIFFE ID of the requester
	TTL         time.Duration   // 0 means the gate default; elapsing means deny
}

// ApprovalDecision is the final outcome; only State == ApprovalApproved allows execution.
type ApprovalDecision struct {
	ID        string // approval_ref recorded in the audit chain
	State     string
	DecidedBy string
	DecidedAt time.Time
}

// Approved reports whether execution may proceed.
func (d ApprovalDecision) Approved() bool { return d.State == ApprovalApproved }

// ApprovalGate blocks until a human decides or the request expires. Any error,
// cancellation or non-approved state must be treated as deny.
type ApprovalGate interface {
	RequestApproval(ctx context.Context, req ApprovalRequest) (ApprovalDecision, error)
}

var (
	// ErrApprovalNotFound: no approval with that id.
	ErrApprovalNotFound = errors.New("auth: approval not found")
	// ErrAlreadyDecided: decisions are single-shot.
	ErrAlreadyDecided = errors.New("auth: approval already decided")
	// ErrApprovalExpired: TTL elapsed before the decision.
	ErrApprovalExpired = errors.New("auth: approval expired")
	// ErrSelfApproval: the operator equals the requester.
	ErrSelfApproval = errors.New("auth: operator must differ from requester")
)

// ErrApprovalMismatch: an existing approval for the step is bound to a different operation.
var ErrApprovalMismatch = errors.New("auth: approval is bound to a different operation")

// OperationDigest is the sha256 (hex) over the canonical JSON of everything an
// approval authorizes: requester SPIFFE ID, tool, args, resource key, tx_id and
// step_k. Object keys are sorted (encoding/json map ordering) and the args are
// re-encoded from their decoded form, so formatting differences do not matter.
func OperationDigest(requester, tool, resourceKey, txID string, stepK int, args json.RawMessage) (string, error) {
	var a any = map[string]any{}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &a); err != nil {
			return "", fmt.Errorf("auth: args are not valid JSON: %w", err)
		}
	}
	canon, err := json.Marshal(map[string]any{
		"requester": requester, "tool": tool, "args": a,
		"resource_key": resourceKey, "tx_id": txID, "step_k": stepK,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}
