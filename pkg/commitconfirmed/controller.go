package commitconfirmed

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracles"
)

// Notification describes a terminal incident or approval event sent to Notifier.
type Notification struct {
	Type       string    `json:"type"`
	SagaID     string    `json:"saga_id"`
	Phase      SagaPhase `json:"phase"`
	Namespace  string    `json:"namespace"`
	Deployment string    `json:"deployment"`
	Tool       string    `json:"tool"`
	Actor      string    `json:"actor,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Evidence   []string  `json:"evidence,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

// Notifier delivers out-of-band notifications (e.g., webhook) without blocking reconciliation.
type Notifier interface {
	Notify(ctx context.Context, ev Notification)
}

// ClientFactory optionally constructs a per-call Kubernetes client carrying a
// custom User-Agent (vtcp-saga/<id>) without cluster-wide impersonation.
type ClientFactory func(userAgent string) (kubernetes.Interface, error)

// ApprovalChecker optionally validates an out-of-band approval reference.
type ApprovalChecker interface {
	VerifyApproval(ctx context.Context, approvalRef, expectedDigest string) error
}

// Config configures the commit-confirmed Engine.
type Config struct {
	Client            kubernetes.Interface
	ClientFactory     ClientFactory
	StateNamespace    string
	AllowedNamespaces []string
	Store             SagaStore
	Locker            *LeaseLocker
	K8sOracle         *oracles.K8sHealth
	Oracle            *oracles.Composite
	Notifier          Notifier
	Approvals         ApprovalChecker
	Log               *slog.Logger

	Autonomy         string        // "L0" | "L2" | "L3" (default "L3")
	ConfirmMode      string        // "confirm-required" (default) | "auto-rollback"
	FailClosedGitOps bool          // if true, deny imperative mutations on Argo/Flux deployments
	MaxReplicas      int32         // default 50
	DefaultTTL       time.Duration // default 15m
	RollbackCooldown time.Duration // default 5m
	ScrapeInterval   time.Duration // default 30s
	OverrideSettle   *time.Duration
	OverrideInterval *time.Duration
	OverrideSamples  *int
	SkipDryRun       bool // only for unit tests with fake clients lacking DryRun semantics
	Now              func() time.Time
}

// Engine executes commit-confirmed Plans, Applies, Confirms, and background ReconcileLoop.
type Engine struct {
	cfg     Config
	allowed map[string]bool
	log     *slog.Logger
	wake    chan struct{}

	mu         sync.Mutex
	inProgress map[string]bool
}

// NewEngine validates cfg and returns an Engine.
func NewEngine(cfg Config) (*Engine, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("%w: kubernetes client is required", ErrInvalidArgs)
	}
	if len(cfg.AllowedNamespaces) == 0 {
		return nil, fmt.Errorf("%w: at least one allowed namespace is required", ErrInvalidArgs)
	}
	allowed := make(map[string]bool, len(cfg.AllowedNamespaces))
	for _, ns := range cfg.AllowedNamespaces {
		ns = strings.TrimSpace(ns)
		if ns == "" || ns == "*" {
			return nil, fmt.Errorf("%w: invalid allowed namespace %q", ErrInvalidArgs, ns)
		}
		allowed[ns] = true
	}
	if cfg.StateNamespace == "" {
		cfg.StateNamespace = cfg.AllowedNamespaces[0]
	}
	if cfg.Store == nil {
		cfg.Store = NewConfigMapStore(cfg.Client, cfg.StateNamespace)
	}
	if cfg.Locker == nil {
		cfg.Locker = NewLeaseLocker(cfg.Client, cfg.StateNamespace)
		if cfg.Now != nil {
			cfg.Locker.Now = cfg.Now
		}
	}
	if cfg.Autonomy == "" {
		cfg.Autonomy = "L3"
	}
	if cfg.ConfirmMode == "" {
		cfg.ConfirmMode = ConfirmModeRequired
	}
	if cfg.ConfirmMode != ConfirmModeRequired && cfg.ConfirmMode != ConfirmModeAutoRollback {
		return nil, fmt.Errorf("%w: invalid confirm mode %q (want %s or %s)", ErrInvalidArgs, cfg.ConfirmMode, ConfirmModeRequired, ConfirmModeAutoRollback)
	}
	if cfg.MaxReplicas <= 0 {
		cfg.MaxReplicas = 50
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 15 * time.Minute
	}
	if cfg.RollbackCooldown <= 0 {
		cfg.RollbackCooldown = 5 * time.Minute
	}
	if cfg.ScrapeInterval <= 0 {
		cfg.ScrapeInterval = 30 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.K8sOracle == nil && cfg.Oracle != nil {
		cfg.K8sOracle = cfg.Oracle.K8s
	}
	if cfg.Oracle == nil && cfg.K8sOracle != nil {
		comp, err := oracles.NewComposite(cfg.K8sOracle, nil)
		if err != nil {
			return nil, err
		}
		cfg.Oracle = comp
	}
	return &Engine{
		cfg:        cfg,
		allowed:    allowed,
		log:        cfg.Log,
		wake:       make(chan struct{}, 1),
		inProgress: make(map[string]bool),
	}, nil
}

func (e *Engine) now() time.Time {
	if e.cfg.Now != nil {
		return e.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) clientFor(userAgent string) (kubernetes.Interface, error) {
	if e.cfg.ClientFactory != nil {
		return e.cfg.ClientFactory(userAgent)
	}
	return e.cfg.Client, nil
}

func (e *Engine) newSagaID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (e *Engine) checkNamespace(ns string) error {
	if !e.allowed[ns] {
		return fmt.Errorf("%w: %q", ErrNamespaceDenied, ns)
	}
	return nil
}

func (e *Engine) buildPlanForDeployment(d *appsv1.Deployment, req MutateRequest) (Plan, error) {
	switch req.Tool {
	case ToolSetImage:
		container, _ := req.Args["container"].(string)
		image, _ := req.Args["image"].(string)
		return BuildSetImagePlan(d, container, image)
	case ToolPatchEnv:
		container, _ := req.Args["container"].(string)
		envName, _ := req.Args["name"].(string)
		rawVal, hasVal := req.Args["value"]
		var valPtr *string
		if hasVal && rawVal != nil {
			s, ok := rawVal.(string)
			if !ok {
				return Plan{}, fmt.Errorf("%w: env value must be string or null", ErrInvalidArgs)
			}
			valPtr = &s
		}
		return BuildPatchEnvPlan(d, container, envName, valPtr)
	case ToolScale:
		reps, err := parseInt32Arg(req.Args, "replicas")
		if err != nil {
			return Plan{}, err
		}
		return BuildScalePlan(d, reps, e.cfg.MaxReplicas)
	default:
		return Plan{}, fmt.Errorf("%w: %q (unknown reversibility fails closed)", ErrUnknownTool, req.Tool)
	}
}

func parseInt32Arg(args map[string]any, key string) (int32, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return 0, fmt.Errorf("%w: missing required argument %q", ErrInvalidArgs, key)
	}
	switch v := raw.(type) {
	case int:
		return int32(v), nil
	case int32:
		return v, nil
	case int64:
		return int32(v), nil
	case float64:
		if v != float64(int32(v)) {
			return 0, fmt.Errorf("%w: %q must be an integer", ErrInvalidArgs, key)
		}
		return int32(v), nil
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, fmt.Errorf("%w: invalid %q: %v", ErrInvalidArgs, key, err)
		}
		return int32(n), nil
	default:
		return 0, fmt.Errorf("%w: unsupported type %T for %q", ErrInvalidArgs, raw, key)
	}
}

// Plan computes the deterministic RFC 6902 forward/rollback patch plan, runs
// hazard detection (HPA, GitOps, Helm, initContainers), checks cooldown, runs
// server-side DryRun=All, derives the dynamic verification window, and returns
// the digest-bound Plan without mutating the cluster.
func (e *Engine) Plan(ctx context.Context, req MutateRequest) (Plan, error) {
	if err := e.checkNamespace(req.Namespace); err != nil {
		return Plan{}, err
	}
	if !IsMutatingTool(req.Tool) {
		return Plan{}, fmt.Errorf("%w: %q (unknown reversibility fails closed)", ErrUnknownTool, req.Tool)
	}
	if strings.TrimSpace(req.Deployment) == "" {
		return Plan{}, fmt.Errorf("%w: deployment name is required", ErrInvalidArgs)
	}
	if strings.EqualFold(e.cfg.Autonomy, "L0") {
		return Plan{}, fmt.Errorf("%w: autonomy L0 is read-only", ErrApprovalRequired)
	}

	cs, err := e.clientFor("vtcp-plan")
	if err != nil {
		return Plan{}, err
	}
	d, err := cs.AppsV1().Deployments(req.Namespace).Get(ctx, req.Deployment, metav1.GetOptions{})
	if err != nil {
		return Plan{}, fmt.Errorf("commitconfirmed: get deployment %s/%s: %w", req.Namespace, req.Deployment, err)
	}

	p, err := e.buildPlanForDeployment(d, req)
	if err != nil {
		return Plan{}, err
	}

	haz, err := DetectHazards(ctx, e.cfg.Client, d)
	if err != nil {
		return Plan{}, err
	}
	p.Hazards = haz

	if req.Tool == ToolScale && haz.HPAManaged {
		p.Hazards.BlockingReasons = append(p.Hazards.BlockingReasons, fmt.Sprintf("HPA %q manages replicas", haz.HPAName))
		return p, fmt.Errorf("%w: %s/%s managed by HPA %q", ErrHPAManaged, req.Namespace, req.Deployment, haz.HPAName)
	}
	if e.cfg.FailClosedGitOps && haz.GitOpsTool != "" {
		p.Hazards.BlockingReasons = append(p.Hazards.BlockingReasons, fmt.Sprintf("managed by %s", haz.GitOpsTool))
		return p, fmt.Errorf("%w: %s/%s managed by %s", ErrGitOpsManaged, req.Namespace, req.Deployment, haz.GitOpsTool)
	}

	if until, active, cerr := e.cfg.Locker.CheckCooldown(ctx, p.ResourceKey); cerr != nil {
		return p, cerr
	} else if active {
		p.CooldownUntil = &until
		return p, fmt.Errorf("%w: %s until %s", ErrCooldownActive, p.ResourceKey, until.Format(time.RFC3339))
	}

	if !e.cfg.SkipDryRun {
		rawPatch, merr := json.Marshal(p.ForwardPatch)
		if merr != nil {
			return p, merr
		}
		_, dryErr := cs.AppsV1().Deployments(req.Namespace).Patch(
			ctx, req.Deployment, types.JSONPatchType, rawPatch,
			metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}},
		)
		if dryErr != nil {
			p.DryRunOK = false
			p.DryRunError = dryErr.Error()
			return p, fmt.Errorf("commitconfirmed: server-side dry-run failed: %w", dryErr)
		}
	}
	p.DryRunOK = true

	var maxSurge int32 = 1
	if d.Spec.Strategy.RollingUpdate != nil && d.Spec.Strategy.RollingUpdate.MaxSurge != nil {
		scaled, serr := intstr.GetScaledValueFromIntOrPercent(d.Spec.Strategy.RollingUpdate.MaxSurge, int(max(1, p.TargetReplicas)), true)
		if serr == nil && scaled > 0 {
			maxSurge = int32(scaled)
		}
	}
	settle, interval, samples := oracles.DynamicWindow(p.TargetReplicas, maxSurge, d.Spec.MinReadySeconds, e.cfg.ScrapeInterval)
	if e.cfg.OverrideSettle != nil {
		settle = *e.cfg.OverrideSettle
	}
	if e.cfg.OverrideInterval != nil {
		interval = *e.cfg.OverrideInterval
	}
	if e.cfg.OverrideSamples != nil && *e.cfg.OverrideSamples > 0 {
		samples = *e.cfg.OverrideSamples
	}
	p.SettleDelayS = int(settle.Seconds())
	p.SampleIntervalS = int(interval.Seconds())
	p.Samples = samples
	p.VerifyWindowS = int((settle + time.Duration(samples)*interval).Seconds())
	if p.VerifyWindowS < 1 {
		p.VerifyWindowS = 1
	}

	p.BaselineDegraded = d.Status.ReadyReplicas < p.PreReplicas
	if p.BaselineDegraded {
		p.Mode = oracles.ModeRemediation
	} else {
		p.Mode = oracles.ModeChange
	}
	p.RequiresApproval = strings.EqualFold(e.cfg.Autonomy, "L2")
	return p, nil
}

// Apply executes a commit-confirmed mutation and returns immediately once the
// patch is applied (PhaseApplied) so the caller never holds a long-lived HTTP
// or stdio tool call open across the observation window.
func (e *Engine) Apply(ctx context.Context, req MutateRequest) (*Saga, error) {
	p, err := e.Plan(ctx, req)
	if err != nil {
		return nil, err
	}
	if req.ExpectedDigest != "" && req.ExpectedDigest != p.Digest {
		return nil, fmt.Errorf("%w: got %s want %s", ErrPlanDigestMismatch, req.ExpectedDigest, p.Digest)
	}
	if p.RequiresApproval {
		if req.ApprovalRef == "" || e.cfg.Approvals == nil {
			return nil, fmt.Errorf("%w: digest %s requires out-of-band approval", ErrApprovalRequired, p.Digest)
		}
		if err := e.cfg.Approvals.VerifyApproval(ctx, req.ApprovalRef, p.Digest); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrApprovalRequired, err)
		}
	}

	sagaID, err := e.newSagaID()
	if err != nil {
		return nil, err
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = e.cfg.DefaultTTL
	}
	token, err := e.cfg.Locker.Acquire(ctx, p.ResourceKey, sagaID, ttl)
	if err != nil {
		return nil, err
	}

	releaseOnErr := func() {
		_ = e.cfg.Locker.Release(context.Background(), p.ResourceKey, sagaID, 0)
	}

	var promSnap *oracles.PromBaselineSnapshot
	if e.cfg.Oracle != nil {
		execReq := oracles.ExecRequest{
			TxID:        sagaID,
			StepK:       0,
			Tool:        req.Tool,
			ResourceKey: p.ResourceKey,
			Args:        req.Args,
		}
		if err := e.cfg.Oracle.Before(ctx, execReq); err != nil {
			releaseOnErr()
			return nil, fmt.Errorf("commitconfirmed: oracle baseline capture failed: %w", err)
		}
		if po, ok := e.cfg.Oracle.Telemetry.(*oracles.PromOracle); ok && po != nil {
			if snap, ok := po.ExportBaseline(sagaID, 0); ok {
				cp := snap
				promSnap = &cp
			}
		}
	}

	now := e.now()
	saga := &Saga{
		ID:               sagaID,
		Tool:             req.Tool,
		Namespace:        req.Namespace,
		Deployment:       req.Deployment,
		ResourceKey:      p.ResourceKey,
		Phase:            PhaseAccepted,
		Mode:             p.Mode,
		ConfirmMode:      e.cfg.ConfirmMode,
		Actor:            req.Actor,
		ApprovalRef:      req.ApprovalRef,
		FencingToken:     token,
		Digest:           p.Digest,
		PreState:         p.PreState,
		ForwardPatch:     p.ForwardPatch,
		RollbackPatch:    p.RollbackPatch,
		PreReplicas:      p.PreReplicas,
		TargetReplicas:   p.TargetReplicas,
		PreReadyReplicas: p.PreReadyReplicas,
		BaselineDegraded: p.BaselineDegraded,
		PreImage:         p.PreImage,
		TargetImage:      p.TargetImage,
		PromBaseline:     promSnap,
		VerifyWindowS:    p.VerifyWindowS,
		SettleDelayS:     p.SettleDelayS,
		SampleIntervalS:  p.SampleIntervalS,
		Samples:          p.Samples,
		CreatedAt:        now,
		ExpiresAt:        now.Add(ttl),
	}
	if err := e.cfg.Store.Create(ctx, saga); err != nil {
		releaseOnErr()
		return nil, err
	}

	// Validate lease fencing token immediately before mutating the Deployment.
	if ok, ferr := e.cfg.Locker.ValidateFenceHolder(ctx, saga.ResourceKey, saga.ID, saga.FencingToken); ferr != nil || !ok {
		completed := e.now()
		saga.Phase = PhaseDenied
		if ferr != nil {
			saga.Reason = "validate fencing token before apply: " + ferr.Error()
		} else {
			saga.Reason = "lease fencing token stale before apply; aborting mutation"
		}
		saga.CompletedAt = &completed
		saga.LeaseReleased = true
		_ = e.cfg.Store.Update(context.Background(), saga)
		releaseOnErr()
		return saga, fmt.Errorf("%w: %s", ErrFenceStale, saga.ResourceKey)
	}

	// Re-fetch metadata only so WithSagaAnnotation handles existing vs empty annotations.
	cs, err := e.clientFor("vtcp-saga/" + sagaID)
	if err != nil {
		releaseOnErr()
		return nil, err
	}
	curDep, err := cs.AppsV1().Deployments(req.Namespace).Get(ctx, req.Deployment, metav1.GetOptions{})
	if err != nil {
		releaseOnErr()
		return nil, err
	}
	patchOps := WithSagaAnnotation(curDep, p.ForwardPatch, sagaID)
	rawPatch, err := json.Marshal(patchOps)
	if err != nil {
		releaseOnErr()
		return nil, err
	}
	if _, err := cs.AppsV1().Deployments(req.Namespace).Patch(ctx, req.Deployment, types.JSONPatchType, rawPatch, metav1.PatchOptions{}); err != nil {
		completed := e.now()
		saga.Phase = PhaseDenied
		saga.Reason = "apply patch rejected: " + err.Error()
		saga.CompletedAt = &completed
		saga.LeaseReleased = true
		_ = e.cfg.Store.Update(context.Background(), saga)
		releaseOnErr()
		return saga, fmt.Errorf("commitconfirmed: apply patch failed: %w", err)
	}

	appliedAt := e.now()
	saga.Phase = PhaseApplied
	saga.AppliedAt = &appliedAt
	if saga.PromBaseline != nil {
		saga.PromBaseline.CompletedAt = appliedAt
	}
	if err := e.cfg.Store.Update(ctx, saga); err != nil {
		e.log.Error("failed to persist applied phase", "saga", sagaID, "err", err)
	}
	if e.cfg.Oracle != nil {
		e.cfg.Oracle.After(sagaID, 0, appliedAt)
	}
	e.emitEvent(ctx, req.Namespace, req.Deployment, corev1.EventTypeNormal, "VTCPSagaApplied",
		fmt.Sprintf("saga %s applied %s (digest=%s, confirm_mode=%s, expires=%s)", sagaID, req.Tool, p.Digest[:12], saga.ConfirmMode, saga.ExpiresAt.Format(time.RFC3339)))

	select {
	case e.wake <- struct{}{}:
	default:
	}
	return saga, nil
}

// Confirm explicitly confirms a non-terminal saga (JunOS commit confirmed).
// It transitions the saga to PhaseVerified via CAS, records actor attribution,
// and releases the resource Lease.
func (e *Engine) Confirm(ctx context.Context, sagaID, actor string) (*Saga, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "unknown"
	}
	saga, err := e.cfg.Store.Get(ctx, sagaID)
	if err != nil {
		return nil, err
	}
	if saga.Phase.IsTerminal() {
		return saga, fmt.Errorf("%w: saga %s already in %s", ErrSagaTerminal, saga.ID, saga.Phase)
	}
	if saga.Phase == PhaseAccepted {
		d, derr := e.cfg.Client.AppsV1().Deployments(saga.Namespace).Get(ctx, saga.Deployment, metav1.GetOptions{})
		if derr != nil || d.Annotations == nil || d.Annotations[AnnotationSaga] != saga.ID {
			return saga, fmt.Errorf("%w: saga %s patch has not been applied", ErrInvalidArgs, saga.ID)
		}
	}

	now := e.now()
	saga.Phase = PhaseVerified
	saga.ConfirmedBy = actor
	saga.ConfirmedAt = &now
	saga.CompletedAt = &now
	saga.LeaseReleased = true
	saga.Reason = fmt.Sprintf("explicitly confirmed by %s", actor)
	saga.Evidence = append(append([]string(nil), saga.Evidence...), "confirmed by "+actor)

	if err := e.cfg.Store.Update(ctx, saga); err != nil {
		return saga, err
	}
	if e.cfg.Oracle != nil {
		e.cfg.Oracle.Forget(saga.ID)
	}
	if err := e.cfg.Locker.Release(context.Background(), saga.ResourceKey, saga.ID, 0); err != nil {
		e.log.Error("failed to release resource lease after confirm", "saga", saga.ID, "err", err)
	}
	e.emitEvent(context.Background(), saga.Namespace, saga.Deployment, corev1.EventTypeNormal, "VTCPSagaConfirmed",
		fmt.Sprintf("saga %s explicitly confirmed by %s", saga.ID, actor))
	return saga, nil
}

// Status fetches a saga by ID.
func (e *Engine) Status(ctx context.Context, sagaID string) (*Saga, error) {
	return e.cfg.Store.Get(ctx, sagaID)
}

// ListSagas returns recent sagas newest first.
func (e *Engine) ListSagas(ctx context.Context, limit int) ([]*Saga, error) {
	return e.cfg.Store.ListRecent(ctx, limit)
}

func (e *Engine) effectiveConfirmMode(saga *Saga) string {
	if saga.ConfirmMode == ConfirmModeAutoRollback || saga.ConfirmMode == ConfirmModeRequired {
		return saga.ConfirmMode
	}
	if e.cfg.ConfirmMode == ConfirmModeAutoRollback {
		return ConfirmModeAutoRollback
	}
	return ConfirmModeRequired
}

// ReconcileOne advances a single non-terminal saga through crash recovery,
// oracle verification, and (on regression or unconfirmed deadline in
// confirm-required mode) deterministic RFC 6902 "test" rollback + VerifyRecovery.
func (e *Engine) ReconcileOne(ctx context.Context, sagaID string) (*Saga, error) {
	saga, err := e.cfg.Store.Get(ctx, sagaID)
	if err != nil {
		return nil, err
	}
	if saga.Phase.IsTerminal() {
		return saga, nil
	}

	now := e.now()

	// Crash recovery for PhaseAccepted: determine whether the forward patch landed
	// by inspecting the vtcp.io/saga annotation before evaluating or rolling back.
	if saga.Phase == PhaseAccepted {
		d, derr := e.cfg.Client.AppsV1().Deployments(saga.Namespace).Get(ctx, saga.Deployment, metav1.GetOptions{})
		if derr != nil && !apierrors.IsNotFound(derr) {
			return saga, derr
		}
		if derr == nil && d.Annotations != nil && d.Annotations[AnnotationSaga] == saga.ID {
			saga.Phase = PhaseApplied
			if saga.AppliedAt == nil {
				appliedAt := now
				saga.AppliedAt = &appliedAt
			}
			if uerr := e.cfg.Store.Update(ctx, saga); uerr != nil {
				if errors.Is(uerr, ErrSagaConflict) || errors.Is(uerr, ErrSagaTerminal) {
					return saga, nil
				}
				return saga, uerr
			}
		} else {
			return e.finalize(ctx, saga, PhaseDenied, "apply did not complete before controller restart", []string{"annotation " + AnnotationSaga + " missing"}, 0, corev1.EventTypeWarning, "VTCPSagaDenied")
		}
	}

	confirmMode := e.effectiveConfirmMode(saga)

	if !saga.ExpiresAt.IsZero() && now.After(saga.ExpiresAt) {
		ev := append(append([]string(nil), saga.Evidence...), "expires_at="+saga.ExpiresAt.Format(time.RFC3339))
		if confirmMode == ConfirmModeRequired {
			ev = append(ev, "confirm deadline expired without vtcp_confirm")
			return e.rollback(ctx, saga, oracles.Verdict{
				Status:   oracles.VerdictRegressed,
				Mode:     saga.Mode,
				Reason:   "unconfirmed before deadline (commit confirmed); rolling back",
				Evidence: ev,
			})
		}
		return e.finalize(ctx, saga, PhaseOutcomeUnknown, "saga TTL expired before verdict; refusing blind rollback", ev, 0, corev1.EventTypeWarning, "VTCPSagaOutcomeUnknown")
	}

	// Re-seed K8sHealth and Prometheus s0 baselines after controller Pod restart.
	if e.cfg.K8sOracle != nil && !e.cfg.K8sOracle.HasSnapshot(saga.ID, 0) {
		target, perr := oracles.ParseResourceKey(saga.ResourceKey)
		if perr == nil {
			e.cfg.K8sOracle.SeedDeploymentSnapshot(saga.ID, 0, target, saga.PreReplicas, saga.TargetReplicas, saga.PreReadyReplicas, saga.BaselineDegraded)
		}
	}
	if saga.PromBaseline != nil && e.cfg.Oracle != nil {
		if po, ok := e.cfg.Oracle.Telemetry.(*oracles.PromOracle); ok && po != nil && !po.HasBaseline(saga.ID, 0) {
			snap := *saga.PromBaseline
			if snap.CompletedAt.IsZero() && saga.AppliedAt != nil {
				snap.CompletedAt = *saga.AppliedAt
			}
			po.SeedBaseline(saga.ID, 0, snap)
		}
	}

	var verdict oracles.Verdict
	if e.cfg.Oracle != nil {
		settle := time.Duration(saga.SettleDelayS) * time.Second
		interval := time.Duration(saga.SampleIntervalS) * time.Second
		samples := saga.Samples
		if samples <= 0 {
			samples = 2
		}
		if e.cfg.OverrideSettle != nil {
			settle = *e.cfg.OverrideSettle
		}
		if e.cfg.OverrideInterval != nil {
			interval = *e.cfg.OverrideInterval
		}
		if e.cfg.OverrideSamples != nil && *e.cfg.OverrideSamples > 0 {
			samples = *e.cfg.OverrideSamples
		}
		verdict, err = e.cfg.Oracle.Evaluate(ctx, oracles.StepCheck{TxID: saga.ID, StepK: 0}, oracles.EvalOptions{
			OverrideSettle:   &settle,
			OverrideInterval: &interval,
			OverrideSamples:  &samples,
			Mode:             saga.Mode,
		})
		if err != nil {
			if ctx.Err() != nil {
				return saga, ctx.Err()
			}
			// Transient oracle API error: keep saga open until TTL expires.
			e.log.Warn("oracle evaluate error; retrying before TTL", "saga", saga.ID, "err", err)
			return saga, err
		}
	} else {
		verdict = oracles.Verdict{Status: oracles.VerdictInconclusive, Mode: saga.Mode, Reason: "no oracle configured"}
	}

	switch verdict.Status {
	case oracles.VerdictVerified:
		return e.finalize(ctx, saga, PhaseVerified, verdict.Reason, verdict.Evidence, 0, corev1.EventTypeNormal, "VTCPSagaVerified")
	case oracles.VerdictInconclusive:
		if confirmMode == ConfirmModeRequired {
			if !saga.ExpiresAt.IsZero() && !e.now().Before(saga.ExpiresAt) {
				ev := append(append([]string(nil), verdict.Evidence...), "confirm deadline expired without vtcp_confirm")
				return e.rollback(ctx, saga, oracles.Verdict{
					Status:   oracles.VerdictRegressed,
					Mode:     saga.Mode,
					Reason:   "unconfirmed before deadline (commit confirmed); rolling back",
					Evidence: ev,
				})
			}
			if saga.Phase != PhaseAwaitingConfirm {
				saga.Phase = PhaseAwaitingConfirm
				saga.Reason = "oracle inconclusive; awaiting vtcp_confirm before deadline"
				saga.Evidence = verdict.Evidence
				if uerr := e.cfg.Store.Update(ctx, saga); uerr != nil {
					if errors.Is(uerr, ErrSagaConflict) || errors.Is(uerr, ErrSagaTerminal) {
						return saga, nil
					}
					return saga, uerr
				}
				e.emitEvent(ctx, saga.Namespace, saga.Deployment, corev1.EventTypeWarning, "VTCPSagaAwaitingConfirm",
					fmt.Sprintf("saga %s awaiting vtcp_confirm before %s: %s", saga.ID, saga.ExpiresAt.Format(time.RFC3339), verdict.Reason))
			}
			if rem := saga.ExpiresAt.Sub(e.now()); rem > 0 {
				_ = e.cfg.Locker.Renew(ctx, saga.ResourceKey, saga.ID, rem)
			}
			return saga, nil
		}
		return e.finalize(ctx, saga, PhaseInconclusive, verdict.Reason, verdict.Evidence, 0, corev1.EventTypeWarning, "VTCPSagaInconclusive")
	case oracles.VerdictRegressed:
		return e.rollback(ctx, saga, verdict)
	default:
		return e.finalize(ctx, saga, PhaseInconclusive, "unexpected verdict status: "+string(verdict.Status), verdict.Evidence, 0, corev1.EventTypeWarning, "VTCPSagaInconclusive")
	}
}

func (e *Engine) rollback(ctx context.Context, saga *Saga, verdict oracles.Verdict) (*Saga, error) {
	// Verify we still hold the Lease with the exact fencing token before patching.
	if ok, ferr := e.cfg.Locker.ValidateFenceHolder(ctx, saga.ResourceKey, saga.ID, saga.FencingToken); ferr != nil || !ok {
		reason := "lease fencing token stale before rollback; refusing blind overwrite"
		ev := append([]string(nil), verdict.Evidence...)
		if ferr != nil {
			ev = append(ev, "validate fence error: "+ferr.Error())
		} else {
			ev = append(ev, fmt.Sprintf("fencing_token=%d no longer held by saga=%s", saga.FencingToken, saga.ID))
		}
		return e.finalize(ctx, saga, PhaseRollbackConflict, reason, ev, e.cfg.RollbackCooldown, corev1.EventTypeWarning, "VTCPSagaRollbackConflict")
	}

	// Zero-LLM deterministic rollback path: RFC 6902 JSON Patch with "test" preconditions.
	cs, err := e.clientFor("vtcp-saga/" + saga.ID)
	if err != nil {
		return e.finalize(ctx, saga, PhaseRollbackFailed, "build rollback client: "+err.Error(), verdict.Evidence, e.cfg.RollbackCooldown, corev1.EventTypeWarning, "VTCPSagaRollbackFailed")
	}
	rawPatch, err := json.Marshal(saga.RollbackPatch)
	if err != nil {
		return e.finalize(ctx, saga, PhaseRollbackFailed, "marshal rollback patch: "+err.Error(), verdict.Evidence, e.cfg.RollbackCooldown, corev1.EventTypeWarning, "VTCPSagaRollbackFailed")
	}
	if _, err := cs.AppsV1().Deployments(saga.Namespace).Patch(ctx, saga.Deployment, types.JSONPatchType, rawPatch, metav1.PatchOptions{}); err != nil {
		if IsRollbackConflict(err) {
			ev := append(append([]string(nil), verdict.Evidence...), "rollback patch rejected by test precondition: "+err.Error())
			return e.finalize(ctx, saga, PhaseRollbackConflict, "concurrent edit conflicted with RFC 6902 test precondition", ev, e.cfg.RollbackCooldown, corev1.EventTypeWarning, "VTCPSagaRollbackConflict")
		}
		ev := append(append([]string(nil), verdict.Evidence...), "rollback patch error: "+err.Error())
		return e.finalize(ctx, saga, PhaseRollbackFailed, "rollback patch failed: "+err.Error(), ev, e.cfg.RollbackCooldown, corev1.EventTypeWarning, "VTCPSagaRollbackFailed")
	}

	if e.cfg.K8sOracle != nil {
		settle := time.Duration(saga.SettleDelayS) * time.Second
		interval := time.Duration(saga.SampleIntervalS) * time.Second
		samples := saga.Samples
		if samples <= 0 {
			samples = 2
		}
		if e.cfg.OverrideSettle != nil {
			settle = *e.cfg.OverrideSettle
		}
		if e.cfg.OverrideInterval != nil {
			interval = *e.cfg.OverrideInterval
		}
		if e.cfg.OverrideSamples != nil && *e.cfg.OverrideSamples > 0 {
			samples = *e.cfg.OverrideSamples
		}
		recV, rerr := e.cfg.K8sOracle.VerifyRecovery(ctx, saga.Namespace, saga.Deployment, saga.PreReplicas, saga.PreImage, oracles.EvalOptions{
			OverrideSettle:   &settle,
			OverrideInterval: &interval,
			OverrideSamples:  &samples,
			Mode:             saga.Mode,
		})
		if rerr != nil {
			ev := append(append([]string(nil), verdict.Evidence...), "recovery check error: "+rerr.Error())
			return e.finalize(ctx, saga, PhaseRollbackFailed, "rollback applied but recovery verification errored: "+rerr.Error(), ev, e.cfg.RollbackCooldown, corev1.EventTypeWarning, "VTCPSagaRollbackFailed")
		}
		if recV.Status != oracles.VerdictVerified {
			ev := append(append([]string(nil), verdict.Evidence...), recV.Evidence...)
			return e.finalize(ctx, saga, PhaseRollbackFailed, recV.Reason, ev, e.cfg.RollbackCooldown, corev1.EventTypeWarning, "VTCPSagaRollbackFailed")
		}
		ev := append(append([]string(nil), verdict.Evidence...), recV.Evidence...)
		return e.finalize(ctx, saga, PhaseRolledBack, "regressed change rolled back and recovery verified: "+verdict.Reason, ev, e.cfg.RollbackCooldown, corev1.EventTypeWarning, "VTCPSagaRolledBack")
	}

	return e.finalize(ctx, saga, PhaseRolledBack, "regressed change rolled back: "+verdict.Reason, verdict.Evidence, e.cfg.RollbackCooldown, corev1.EventTypeWarning, "VTCPSagaRolledBack")
}

func (e *Engine) finalize(ctx context.Context, saga *Saga, phase SagaPhase, reason string, evidence []string, cooldown time.Duration, evType, evReason string) (*Saga, error) {
	completed := e.now()
	saga.Phase = phase
	saga.Reason = reason
	saga.Evidence = evidence
	saga.CompletedAt = &completed
	saga.LeaseReleased = true

	if err := e.cfg.Store.Update(context.Background(), saga); err != nil {
		if errors.Is(err, ErrSagaConflict) || errors.Is(err, ErrSagaTerminal) {
			e.log.Info("skipping terminal finalize after concurrent state transition", "saga", saga.ID, "phase", phase, "err", err)
			return saga, nil
		}
		e.log.Error("failed to persist terminal saga phase", "saga", saga.ID, "phase", phase, "err", err)
	}
	if e.cfg.Oracle != nil {
		e.cfg.Oracle.Forget(saga.ID)
	}
	if err := e.cfg.Locker.Release(context.Background(), saga.ResourceKey, saga.ID, cooldown); err != nil {
		e.log.Error("failed to release resource lease", "saga", saga.ID, "err", err)
	}
	e.emitEvent(context.Background(), saga.Namespace, saga.Deployment, evType, evReason,
		fmt.Sprintf("saga %s -> %s: %s", saga.ID, phase, reason))
	if e.cfg.Notifier != nil && phase != PhaseVerified {
		e.cfg.Notifier.Notify(context.Background(), Notification{
			Type:       "saga." + string(phase),
			SagaID:     saga.ID,
			Phase:      phase,
			Namespace:  saga.Namespace,
			Deployment: saga.Deployment,
			Tool:       saga.Tool,
			Actor:      saga.Actor,
			Reason:     reason,
			Evidence:   evidence,
			Timestamp:  completed,
		})
	}
	return saga, nil
}

func (e *Engine) emitEvent(ctx context.Context, ns, deployName, evType, reason, msg string) {
	now := metav1.NewTime(e.now())
	ev := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "vtcp-" + deployName + "-",
			Namespace:    ns,
		},
		InvolvedObject: corev1.ObjectReference{
			Kind:       "Deployment",
			Namespace:  ns,
			Name:       deployName,
			APIVersion: "apps/v1",
		},
		Reason:         reason,
		Message:        msg,
		Type:           evType,
		FirstTimestamp: now,
		LastTimestamp:  now,
		Count:          1,
		Source:         corev1.EventSource{Component: "vtcp-commit-confirmed"},
	}
	_, _ = e.cfg.Client.CoreV1().Events(ns).Create(ctx, ev, metav1.CreateOptions{})
}

// RunReconciler continuously lists active ConfigMap sagas and reconciles each
// one in its own goroutine (deduplicated per saga ID) until ctx is cancelled.
func (e *Engine) RunReconciler(ctx context.Context, pollInterval time.Duration) error {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var wg sync.WaitGroup
	sweep := func() {
		active, err := e.cfg.Store.ListActive(ctx)
		if err != nil {
			if ctx.Err() == nil {
				e.log.Warn("list active sagas failed", "err", err)
			}
			return
		}
		for _, sg := range active {
			e.mu.Lock()
			if e.inProgress[sg.ID] {
				e.mu.Unlock()
				continue
			}
			e.inProgress[sg.ID] = true
			e.mu.Unlock()

			wg.Add(1)
			go func(id string) {
				defer wg.Done()
				defer func() {
					e.mu.Lock()
					delete(e.inProgress, id)
					e.mu.Unlock()
				}()
				if _, err := e.ReconcileOne(ctx, id); err != nil && ctx.Err() == nil {
					e.log.Warn("reconcile saga failed", "saga", id, "err", err)
				}
			}(sg.ID)
		}
	}

	sweep()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-ticker.C:
			sweep()
		case <-e.wake:
			sweep()
		}
	}
}
