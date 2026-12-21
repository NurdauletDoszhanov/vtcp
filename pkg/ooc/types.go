// Package ooc provides Go types, Draft 2020-12 JSON Schema validators, and
// audit hash-chain verification for the Open Operational Contract (OOC v1alpha1).
package ooc

// ReversibilityClass classifies an MCP/Kubernetes tool operation for ChronoMCP TNR gating.
type ReversibilityClass string

const (
	ReversibilityReadonly     ReversibilityClass = "readonly"
	ReversibilityCompensable  ReversibilityClass = "compensable"
	ReversibilityIrreversible ReversibilityClass = "irreversible"
	ReversibilityUnknown      ReversibilityClass = "unknown"
)

// RiskTier classifies the operational blast radius of a tool invocation.
type RiskTier string

const (
	RiskLow      RiskTier = "low"
	RiskMedium   RiskTier = "medium"
	RiskHigh     RiskTier = "high"
	RiskCritical RiskTier = "critical"
)

// ParamMapping defines a static RFC 9535 JSONPath parameter mapping for Zero-LLM LIFO compensation.
type ParamMapping struct {
	TargetPath     string `json:"target_path"`
	SourceJSONPath string `json:"source_jsonpath"`
}

// ToolReversibility corresponds to spec/ooc/v1alpha1/tool-reversibility.json.
type ToolReversibility struct {
	ToolName           string             `json:"tool_name"`
	Version            string             `json:"version"`
	ReversibilityClass ReversibilityClass `json:"reversibility_class"`
	InverseTool        string             `json:"inverse_tool,omitempty"`
	ParamMapping       []ParamMapping     `json:"param_mapping,omitempty"`
	CheckpointFields   []string           `json:"checkpoint_fields,omitempty"`
	RequiresApproval   bool               `json:"requires_approval"`
	RiskTier           RiskTier           `json:"risk_tier"`
}

// WorkloadType enumerates supported VTCP PlatformContract workload profiles.
type WorkloadType string

const (
	WorkloadMicroservice WorkloadType = "microservice"
	WorkloadStatefulDB   WorkloadType = "stateful-db"
	WorkloadAIInference  WorkloadType = "ai-inference"
	WorkloadSandbox      WorkloadType = "sandbox"
)

// PlatformContract corresponds to spec/ooc/v1alpha1/platform-contract.json.
// Callers must initialize non-nil empty slices (e.g., Security.EgressAllowlist = []string{})
// because Go nil slices marshal to JSON null and fail JSON Schema array validation.
type PlatformContract struct {
	APIVersion string                   `json:"apiVersion"`
	Kind       string                   `json:"kind"`
	Metadata   PlatformContractMetadata `json:"metadata"`
	Spec       PlatformContractSpec     `json:"spec"`
}

// PlatformContractMetadata holds Kubernetes object metadata and mandatory contract labels.
type PlatformContractMetadata struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// PlatformContractSpec captures the 4 mandatory PlatformContract attributes.
type PlatformContractSpec struct {
	WorkloadType WorkloadType `json:"workload_type"`
	SLO          SLOSpec      `json:"slo"`
	Security     SecuritySpec `json:"security"`
	Budget       BudgetSpec   `json:"budget"`
}

// SLOSpec defines availability and latency targets (ttft_ms required for ai-inference).
type SLOSpec struct {
	Availability float64  `json:"availability"`
	P99Ms        *float64 `json:"p99_ms,omitempty"`
	TTFTMs       *float64 `json:"ttft_ms,omitempty"`
}

// SecuritySpec enforces gVisor sandboxing, zero static secrets, and egress allow-lists.
type SecuritySpec struct {
	RuntimeClass      string   `json:"runtime_class"`
	ZeroStaticSecrets bool     `json:"zero_static_secrets"`
	EgressAllowlist   []string `json:"egress_allowlist"`
}

// BudgetSpec defines FinOps monthly spend ceilings and alert thresholds.
type BudgetSpec struct {
	MonthlyCapUSD     float64 `json:"monthly_cap_usd"`
	AlertThresholdPct float64 `json:"alert_threshold_pct"`
}

// EpistemicStatus calibrates confidence of a DiagnosisEnvelope.
type EpistemicStatus string

const (
	EpistemicVerified     EpistemicStatus = "Verified"
	EpistemicInferred     EpistemicStatus = "Inferred"
	EpistemicInconclusive EpistemicStatus = "Inconclusive"
)

// CausalEdge represents one directed step in the minimal causal subgraph G*.
type CausalEdge struct {
	NodeID      string `json:"node_id"`
	Kind        string `json:"kind"`
	EdgeType    string `json:"edge_type"`
	EvidenceRef string `json:"evidence_ref"`
}

// DiagnosisEnvelope corresponds to spec/ooc/v1alpha1/diagnosis-envelope.json.
// Callers must initialize non-nil empty slices (e.g., []CausalEdge{} and []string{}
// for CausalPath, RejectedHypotheses, Recommendations, and EvidenceRefs) because
// Go nil slices marshal to JSON null and fail JSON Schema array validation.
type DiagnosisEnvelope struct {
	IncidentID         string          `json:"incident_id"`
	Timestamp          string          `json:"timestamp"`
	SubgraphTokens     int             `json:"subgraph_tokens"`
	CausalPath         []CausalEdge    `json:"causal_path"`
	EpistemicStatus    EpistemicStatus `json:"epistemic_status"`
	Summary            string          `json:"summary"`
	RejectedHypotheses []string        `json:"rejected_hypotheses"`
	Recommendations    []string        `json:"recommendations"`
	EvidenceRefs       []string        `json:"evidence_refs"`
}

// AuditOutcome enumerates final states for TNR gateway audit records.
type AuditOutcome string

const (
	OutcomeCommitted AuditOutcome = "committed"
	OutcomeAborted   AuditOutcome = "aborted"
	OutcomeDenied    AuditOutcome = "denied"
	OutcomeEscalated AuditOutcome = "escalated"
)

// AuditRecord corresponds to spec/ooc/v1alpha1/audit-record.json.
type AuditRecord struct {
	Seq                int                `json:"seq"`
	Timestamp          string             `json:"timestamp"`
	PrevHash           string             `json:"prev_hash"`
	Hash               string             `json:"hash"`
	TxID               string             `json:"tx_id"`
	StepK              int                `json:"step_k"`
	SpiffeID           string             `json:"spiffe_id"`
	ActorChain         []string           `json:"actor_chain"`
	Audience           string             `json:"audience"`
	ToolName           string             `json:"tool_name"`
	ReversibilityClass ReversibilityClass `json:"reversibility_class"`
	PreMu              float64            `json:"pre_mu"`
	PostMu             float64            `json:"post_mu"`
	ApprovalRef        string             `json:"approval_ref"`
	Outcome            AuditOutcome       `json:"outcome"`
}
