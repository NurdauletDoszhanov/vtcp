// Package commitconfirmed implements JunOS-style "commit confirmed" execution
// for Kubernetes Deployments: every mutating tool produces an RFC 6902 JSON
// Patch with "test" preconditions, records a ConfigMap saga guarded by a
// coordination.k8s.io/v1 Lease lock, verifies the outcome via K8s and optional
// Prometheus oracles, and rolls back deterministically without any LLM call.
package commitconfirmed

import (
	"errors"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracles"
)

// Confirm mode controls how inconclusive/expired sagas are handled.
const (
	ConfirmModeRequired     = "confirm-required"
	ConfirmModeAutoRollback = "auto-rollback"
)

// SagaPhase represents the structured lifecycle state of a commit-confirmed saga.
type SagaPhase string

const (
	PhaseAccepted         SagaPhase = "accepted"
	PhasePendingApproval  SagaPhase = "pending_approval"
	PhaseApplied          SagaPhase = "applied"
	PhaseConverged        SagaPhase = "converged"
	PhaseAwaitingConfirm  SagaPhase = "awaiting_confirm"
	PhaseVerified         SagaPhase = "verified"
	PhaseInconclusive     SagaPhase = "inconclusive"
	PhaseRolledBack       SagaPhase = "rolled_back"
	PhaseRollbackConflict SagaPhase = "rollback_conflict"
	PhaseRollbackFailed   SagaPhase = "rollback_failed"
	PhaseOutcomeUnknown   SagaPhase = "outcome_unknown"
	PhaseDenied           SagaPhase = "denied"
)

// IsTerminal reports whether p is a final saga phase requiring no further reconciliation.
func (p SagaPhase) IsTerminal() bool {
	switch p {
	case PhaseVerified, PhaseInconclusive, PhaseRolledBack, PhaseRollbackConflict, PhaseRollbackFailed, PhaseOutcomeUnknown, PhaseDenied:
		return true
	default:
		return false
	}
}

// Tool names exposed by the standalone commit-confirmed MCP surface.
const (
	ToolSetImage = "k8s_set_image"
	ToolPatchEnv = "k8s_patch_env"
	ToolScale    = "k8s_scale"

	ToolList     = "k8s_list"
	ToolGet      = "k8s_get"
	ToolDescribe = "k8s_describe"
	ToolLogs     = "k8s_logs"
	ToolEvents   = "k8s_events"
	ToolPlan     = "vtcp_plan"
	ToolStatus   = "vtcp_status"
	ToolConfirm  = "vtcp_confirm"
)

// Kubernetes annotation and label keys used for coordination, attribution, and storage.
const (
	AnnotationSaga          = "vtcp.io/saga"
	AnnotationCooldownUntil = "vtcp.io/cooldown-until"
	AnnotationResourceKey   = "vtcp.io/resource-key"
	LabelSaga               = "vtcp.io/saga"
	LabelSagaPhase          = "vtcp.io/saga-phase"
	LabelApproval           = "vtcp.io/approval"
	LabelManagedBy          = "app.kubernetes.io/managed-by"
	ManagedByValue          = "vtcp"
)

// Sentinel errors returned by the commit-confirmed engine.
var (
	ErrHPAManaged         = errors.New("commitconfirmed: deployment is managed by an HPA")
	ErrGitOpsManaged      = errors.New("commitconfirmed: deployment is managed by GitOps")
	ErrCooldownActive     = errors.New("commitconfirmed: resource is in post-rollback cooldown")
	ErrLockHeld           = errors.New("commitconfirmed: resource lock lease is held by another saga")
	ErrFenceStale         = errors.New("commitconfirmed: lease fencing token is stale")
	ErrRollbackConflict   = errors.New("commitconfirmed: rollback rejected by RFC 6902 test precondition")
	ErrPlanDigestMismatch = errors.New("commitconfirmed: plan digest does not match expected digest")
	ErrUnsafeEnvSource    = errors.New("commitconfirmed: env var uses valueFrom/secretKeyRef; refusing auto-reversible patch")
	ErrNamespaceDenied    = errors.New("commitconfirmed: namespace is not in allowed namespaces")
	ErrUnknownTool        = errors.New("commitconfirmed: unknown tool")
	ErrApprovalRequired   = errors.New("commitconfirmed: human approval required")
	ErrApprovalNotFound   = errors.New("commitconfirmed: approval not found")
	ErrInvalidArgs        = errors.New("commitconfirmed: invalid arguments")
	ErrSagaNotFound       = errors.New("commitconfirmed: saga not found")
	ErrSagaConflict       = errors.New("commitconfirmed: saga modified concurrently")
	ErrSagaTerminal       = errors.New("commitconfirmed: saga is already in a terminal phase")
)

// JSONPatchOp is one RFC 6902 JSON Patch operation.
type JSONPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// HazardReport captures pre-flight ownership and side-effect hazards detected
// on a target Deployment before any mutation is applied.
type HazardReport struct {
	HPAManaged      bool     `json:"hpa_managed,omitempty"`
	HPAName         string   `json:"hpa_name,omitempty"`
	GitOpsTool      string   `json:"gitops_tool,omitempty"`
	HelmRelease     string   `json:"helm_release,omitempty"`
	HasInitCont     bool     `json:"has_init_containers,omitempty"`
	InitContainers  []string `json:"init_containers,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	BlockingReasons []string `json:"blocking_reasons,omitempty"`
}

// MutateRequest describes one commit-confirmed Deployment mutation.
// Actor is never deserialized from untrusted wire JSON; callers must populate
// it server-side from an authenticated principal.
type MutateRequest struct {
	Tool           string         `json:"tool"`
	Namespace      string         `json:"namespace"`
	Deployment     string         `json:"deployment"`
	Args           map[string]any `json:"args"`
	Actor          string         `json:"-"`
	ExpectedDigest string         `json:"expected_digest,omitempty"`
	ApprovalRef    string         `json:"approval_ref,omitempty"`
	TTL            time.Duration  `json:"ttl,omitempty"`
}

// Plan is the deterministic pre-execution preview bound to a SHA-256 Digest
// covering pre-state, forward patch, and precomputed rollback patch.
type Plan struct {
	Tool             string         `json:"tool"`
	Namespace        string         `json:"namespace"`
	Deployment       string         `json:"deployment"`
	ResourceKey      string         `json:"resource_key"`
	PreState         map[string]any `json:"pre_state"`
	ForwardPatch     []JSONPatchOp  `json:"forward_patch"`
	RollbackPatch    []JSONPatchOp  `json:"rollback_patch"`
	Digest           string         `json:"digest"`
	Hazards          HazardReport   `json:"hazards"`
	DryRunOK         bool           `json:"dry_run_ok"`
	DryRunError      string         `json:"dry_run_error,omitempty"`
	Mode             string         `json:"mode"` // "change" | "remediation"
	VerifyWindowS    int            `json:"verify_window_s"`
	SettleDelayS     int            `json:"settle_delay_s"`
	SampleIntervalS  int            `json:"sample_interval_s"`
	Samples          int            `json:"samples"`
	BaselineDegraded bool           `json:"baseline_degraded"`
	PreReplicas      int32          `json:"pre_replicas"`
	TargetReplicas   int32          `json:"target_replicas"`
	PreReadyReplicas int32          `json:"pre_ready_replicas"`
	PreImage         string         `json:"pre_image,omitempty"`
	TargetImage      string         `json:"target_image,omitempty"`
	RequiresApproval bool           `json:"requires_approval"`
	CooldownUntil    *time.Time     `json:"cooldown_until,omitempty"`
}

// Saga is the persisted state of one commit-confirmed mutation stored in a
// Kubernetes ConfigMap (vtcp-saga-<id>) so an in-cluster controller outlives
// any disconnected MCP stdio/HTTP client.
type Saga struct {
	ID               string                        `json:"id"`
	Tool             string                        `json:"tool"`
	Namespace        string                        `json:"namespace"`
	Deployment       string                        `json:"deployment"`
	ResourceKey      string                        `json:"resource_key"`
	Phase            SagaPhase                     `json:"phase"`
	Mode             string                        `json:"mode"`
	ConfirmMode      string                        `json:"confirm_mode,omitempty"`
	ConfirmedBy      string                        `json:"confirmed_by,omitempty"`
	ConfirmedAt      *time.Time                    `json:"confirmed_at,omitempty"`
	Actor            string                        `json:"actor,omitempty"`
	ApprovalRef      string                        `json:"approval_ref,omitempty"`
	FencingToken     int64                         `json:"fencing_token"`
	Digest           string                        `json:"digest"`
	PreState         map[string]any                `json:"pre_state"`
	ForwardPatch     []JSONPatchOp                 `json:"forward_patch"`
	RollbackPatch    []JSONPatchOp                 `json:"rollback_patch"`
	PreReplicas      int32                         `json:"pre_replicas"`
	TargetReplicas   int32                         `json:"target_replicas"`
	PreReadyReplicas int32                         `json:"pre_ready_replicas"`
	BaselineDegraded bool                          `json:"baseline_degraded"`
	PreImage         string                        `json:"pre_image,omitempty"`
	TargetImage      string                        `json:"target_image,omitempty"`
	PromBaseline     *oracles.PromBaselineSnapshot `json:"prom_baseline,omitempty"`
	VerifyWindowS    int                           `json:"verify_window_s"`
	SettleDelayS     int                           `json:"settle_delay_s"`
	SampleIntervalS  int                           `json:"sample_interval_s"`
	Samples          int                           `json:"samples"`
	Reason           string                        `json:"reason,omitempty"`
	Evidence         []string                      `json:"evidence,omitempty"`
	CreatedAt        time.Time                     `json:"created_at"`
	AppliedAt        *time.Time                    `json:"applied_at,omitempty"`
	ExpiresAt        time.Time                     `json:"expires_at"`
	CompletedAt      *time.Time                    `json:"completed_at,omitempty"`
	LeaseReleased    bool                          `json:"lease_released,omitempty"`

	// Optimistic concurrency metadata populated by SagaStore (never serialized).
	ResourceVersion string    `json:"-"`
	LoadedPhase     SagaPhase `json:"-"`
}

// IsMutatingTool reports whether tool is one of the reversible v1.0 Deployment mutations.
func IsMutatingTool(tool string) bool {
	switch tool {
	case ToolSetImage, ToolPatchEnv, ToolScale:
		return true
	default:
		return false
	}
}

// IsReadonlyTool reports whether tool is one of the read-only standalone tools.
func IsReadonlyTool(tool string) bool {
	switch tool {
	case ToolList, ToolGet, ToolDescribe, ToolLogs, ToolEvents, ToolPlan, ToolStatus:
		return true
	default:
		return false
	}
}
