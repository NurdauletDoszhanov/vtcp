package tnr

import (
	"encoding/json"
	"fmt"

	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

// Step statuses inside the WAL document.
const (
	stPending            = "pending"
	stExecuting          = "executing"     // in flight; outcome unknown after a crash
	stDone               = "done"          // applied, envelope recorded
	stFailed             = "failed"        // executor reported not applied
	stIndeterminate      = "indeterminate" // may or may not have been applied
	stCompensating       = "compensating"  // compensation in flight (replayed after a crash)
	stCompensated        = "compensated"
	stCompensationFailed = "compensation_failed"
)

type walIdentity struct {
	SpiffeID   string   `json:"spiffe_id"`
	ActorChain []string `json:"actor_chain"`
	Audience   string   `json:"audience"`
}

// stepRec is one step as persisted in tnr_transactions.steps. The reversibility
// declaration is snapshotted so replay does not depend on the live registry.
type stepRec struct {
	Tool          string                 `json:"tool"`
	ResourceKey   string                 `json:"resource_key"`
	Args          map[string]any         `json:"args"`
	Class         ooc.ReversibilityClass `json:"class"`
	InverseTool   string                 `json:"inverse_tool,omitempty"`
	ParamMapping  []ooc.ParamMapping     `json:"param_mapping,omitempty"`
	Status        string                 `json:"status"`
	NeedsApproval bool                   `json:"needs_approval"`
	ApprovalRef   string                 `json:"approval_ref"`
	ApprovedBy    string                 `json:"approved_by,omitempty"`
	Envelope      json.RawMessage        `json:"envelope,omitempty"`
	PreMu         float64                `json:"pre_mu"`
	PostMu        float64                `json:"post_mu"`
	Error         string                 `json:"error,omitempty"`
}

type walDoc struct {
	V        int         `json:"v"`
	Identity walIdentity `json:"identity"`
	Reason   string      `json:"reason,omitempty"`
	Steps    []stepRec   `json:"steps"`
}

func decodeDoc(raw json.RawMessage) (walDoc, error) {
	var d walDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		return walDoc{}, fmt.Errorf("tnr: decode wal steps: %w", err)
	}
	if d.V != 1 {
		return walDoc{}, fmt.Errorf("tnr: unsupported wal document version %d", d.V)
	}
	return d, nil
}

// normalize round-trips v through JSON so executed, persisted and replayed
// values are identical (numbers become float64, structs become maps).
func normalize(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}
