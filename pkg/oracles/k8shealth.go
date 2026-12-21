package oracles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
	"github.com/NurdauletDoszhanov/vtcp/pkg/tnr"
)

var (
	_ tnr.Oracle = (*K8sHealth)(nil)
	_ Lifecycle  = (*K8sHealth)(nil)
)

const defaultMaxPSIPods = 5

var badContainerReasons = map[string]bool{
	"ImagePullBackOff":           true,
	"ErrImagePull":               true,
	"CrashLoopBackOff":           true,
	"CreateContainerConfigError": true,
	"InvalidImageName":           true,
	"CreateContainerError":       true,
	"RunContainerError":          true,
}

// K8sHealthConfig configures a K8sHealth oracle.
type K8sHealthConfig struct {
	Client      kubernetes.Interface
	PSI         oracle.PSISource // optional; nil disables PSI checks
	StrictPSI   bool             // if true, PSI read errors fail closed; otherwise logged/recorded and skipped
	SettleDelay time.Duration    // initial wait before first post-mutation sample (>= 0)
	Interval    time.Duration    // delay between samples (default 5s if 0; must be >= 0)
	Samples     int              // number of samples to take (default 2 if 0; must be >= 2)
	Consecutive int              // consecutive unready samples required to fail (default 2 if 0; 1..Samples)
	MaxMemFull  float64          // hard cutoff for memory psi.full (default 0.0; 0..1)
	MaxIOFull   float64          // hard cutoff for io psi.full (default 0.0; 0..1)
	IsReadonly  func(tool string) bool
	Now         func() time.Time
	Sleep       func(ctx context.Context, d time.Duration) error
	Logf        func(format string, args ...any)
}

// DefaultK8sHealthConfig returns production defaults for K8sHealth.
func DefaultK8sHealthConfig(client kubernetes.Interface) K8sHealthConfig {
	return K8sHealthConfig{
		Client:      client,
		SettleDelay: 5 * time.Second,
		Interval:    5 * time.Second,
		Samples:     2,
		Consecutive: 2,
		MaxMemFull:  0,
		MaxIOFull:   0,
	}
}

type containerOOMSnap struct {
	hadLastTermOOM bool
	lastFinishedAt time.Time
	restarts       int32
}

type warningSnap struct {
	count int32
	ts    time.Time
}

type k8sSnapshot struct {
	target             Target
	capturedAt         time.Time
	preDesiredReplicas int32
	targetReplicas     int32
	preReadyReplicas   int32
	prePodRestarts     map[string]int32
	preOOMs            map[string]containerOOMSnap
	preReadyPods       map[string]bool
	preBadReasons      map[string]string
	preReplicaSets     map[string]string
	preWarnings        map[string]warningSnap
	preMu              float64
	baselineDegraded   bool
	psiSkips           []string
}

// K8sHealth evaluates Kubernetes workload health, container states, restarts,
// Warning events, and optional PSI pressure after a mutation.
type K8sHealth struct {
	cfg K8sHealthConfig

	mu    sync.Mutex
	snaps map[string]map[int]*k8sSnapshot
}

// NewK8sHealth validates cfg and constructs a K8sHealth oracle.
func NewK8sHealth(cfg K8sHealthConfig) (*K8sHealth, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("%w: k8s client is required", oracle.ErrInvalidInput)
	}
	if cfg.SettleDelay < 0 {
		return nil, fmt.Errorf("%w: settle delay must be >= 0", oracle.ErrInvalidInput)
	}
	if cfg.Interval == 0 {
		cfg.Interval = 5 * time.Second
	}
	if cfg.Interval < 0 {
		return nil, fmt.Errorf("%w: interval must be >= 0", oracle.ErrInvalidInput)
	}
	if cfg.Samples == 0 {
		cfg.Samples = 2
	}
	if cfg.Samples < 2 {
		return nil, fmt.Errorf("%w: samples must be >= 2 (got %d)", oracle.ErrInvalidInput, cfg.Samples)
	}
	if cfg.Consecutive == 0 {
		cfg.Consecutive = 2
	}
	if cfg.Consecutive < 1 || cfg.Consecutive > cfg.Samples {
		return nil, fmt.Errorf("%w: consecutive (%d) must be between 1 and samples (%d)", oracle.ErrInvalidInput, cfg.Consecutive, cfg.Samples)
	}
	if !finiteNonNeg(cfg.MaxMemFull) || cfg.MaxMemFull > 1 || !finiteNonNeg(cfg.MaxIOFull) || cfg.MaxIOFull > 1 {
		return nil, fmt.Errorf("%w: PSI thresholds must be finite in [0, 1]", oracle.ErrInvalidInput)
	}
	return &K8sHealth{
		cfg:   cfg,
		snaps: make(map[string]map[int]*k8sSnapshot),
	}, nil
}

func (h *K8sHealth) now() time.Time {
	if h.cfg.Now != nil {
		return h.cfg.Now()
	}
	return time.Now()
}

func (h *K8sHealth) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	if h.cfg.Sleep != nil {
		return h.cfg.Sleep(ctx, d)
	}
	return realSleep(ctx, d)
}

func (h *K8sHealth) isReadonly(tool string) bool {
	if h.cfg.IsReadonly != nil {
		return h.cfg.IsReadonly(tool)
	}
	return defaultIsReadonly(tool)
}

func (h *K8sHealth) logf(format string, args ...any) {
	if h.cfg.Logf != nil {
		h.cfg.Logf(format, args...)
	}
}

// Before captures pre-mutation workload replicas, pod restarts, prior OOMKilled
// state, Warning events, and primes PSI deltas before a mutating step runs.
func (h *K8sHealth) Before(ctx context.Context, req tnr.ExecRequest) error {
	if h == nil || h.cfg.Client == nil {
		return fmt.Errorf("%w: uninitialized K8sHealth oracle", oracle.ErrInvalidInput)
	}
	if req.Compensation {
		return nil
	}
	if h.isReadonly(req.Tool) {
		return nil
	}
	if strings.TrimSpace(req.TxID) == "" {
		return fmt.Errorf("%w: empty tx_id", oracle.ErrInvalidInput)
	}
	if strings.TrimSpace(req.ResourceKey) == "" {
		return fmt.Errorf("%w: empty resource key for mutating tool %q", oracle.ErrInvalidInput, req.Tool)
	}
	target, err := ParseResourceKey(req.ResourceKey)
	if err != nil {
		return err
	}
	if !isSupportedHealthKind(target.Kind) {
		return fmt.Errorf("%w: unsupported kind %q for K8sHealth", oracle.ErrInvalidInput, target.Kind)
	}

	ws, err := h.fetchWorkloadState(ctx, target)
	if err != nil {
		return err
	}

	targetReplicas := ws.desiredReplicas
	if req.Tool == "k8s_scale" {
		reps, err := parseScaleReplicas(req.Args)
		if err != nil {
			return err
		}
		targetReplicas = reps
	}

	capturedAt := h.now()
	prePodRestarts := make(map[string]int32, len(ws.pods))
	preOOMs := make(map[string]containerOOMSnap)
	preReadyPods := make(map[string]bool)
	var psiSkips []string

	for i := range ws.pods {
		p := &ws.pods[i]
		pid := podIdentity(p)
		var restarts int32
		for _, cs := range append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
			restarts += cs.RestartCount
			if cs.LastTerminationState.Terminated != nil && isOOMTerminated(cs.LastTerminationState.Terminated) {
				preOOMs[pid+"/"+cs.Name] = containerOOMSnap{
					hadLastTermOOM: true,
					lastFinishedAt: cs.LastTerminationState.Terminated.FinishedAt.Time,
					restarts:       cs.RestartCount,
				}
			}
		}
		prePodRestarts[pid] = restarts
		if p.Spec.NodeName != "" && isPodReady(p) {
			preReadyPods[pid] = true
			if h.cfg.PSI != nil {
				_, perr := h.cfg.PSI.Rates(ctx, oracle.PSITarget{
					Node:         p.Spec.NodeName,
					PodNamespace: p.Namespace,
					PodName:      p.Name,
				})
				if perr != nil && !errors.Is(perr, oracle.ErrNoPriorSample) {
					if h.cfg.StrictPSI {
						return fmt.Errorf("k8shealth: prime psi for %s/%s: %w", p.Namespace, p.Name, perr)
					}
					msg := fmt.Sprintf("prime psi skipped for %s/%s: %v", p.Namespace, p.Name, perr)
					psiSkips = append(psiSkips, msg)
					h.logf("k8shealth: %s", msg)
				}
			}
		}
	}

	events, err := h.listWorkloadWarnings(ctx, target, ws.ownedRSNames, ws.podNames)
	if err != nil {
		return err
	}
	preWarnings := make(map[string]warningSnap, len(events))
	for _, ev := range events {
		preWarnings[eventKey(ev)] = warningSnap{
			count: eventCount(ev),
			ts:    eventTimestamp(ev),
		}
	}

	preMu := float64(maxInt32(0, ws.desiredReplicas-ws.readyReplicas)) / float64(maxInt32(1, ws.desiredReplicas)) * 10.0
	if !finiteNonNeg(preMu) {
		preMu = 0
	}
	preBadReasons := collectBadContainerReasons(ws.pods)
	baselineDegraded := (ws.readyReplicas < ws.desiredReplicas) || len(preBadReasons) > 0

	snap := &k8sSnapshot{
		target:             target,
		capturedAt:         capturedAt,
		preDesiredReplicas: ws.desiredReplicas,
		targetReplicas:     targetReplicas,
		preReadyReplicas:   ws.readyReplicas,
		prePodRestarts:     prePodRestarts,
		preOOMs:            preOOMs,
		preReadyPods:       preReadyPods,
		preBadReasons:      preBadReasons,
		preReplicaSets:     ws.rsHashes,
		preWarnings:        preWarnings,
		preMu:              preMu,
		baselineDegraded:   baselineDegraded,
		psiSkips:           psiSkips,
	}

	h.mu.Lock()
	if h.snaps[req.TxID] == nil {
		h.snaps[req.TxID] = make(map[int]*k8sSnapshot)
	}
	h.snaps[req.TxID][req.StepK] = snap
	h.mu.Unlock()
	return nil
}

// SeedDeploymentSnapshot populates a baseline snapshot from persisted saga
// state so an in-cluster controller recovering after restart can continue
// evaluating an in-flight saga without losing its pre-mutation baseline.
func (h *K8sHealth) SeedDeploymentSnapshot(txID string, stepK int, target Target, preDesired, targetReplicas, preReady int32, baselineDegraded bool) {
	if h == nil {
		return
	}
	preMu := float64(maxInt32(0, preDesired-preReady)) / float64(maxInt32(1, preDesired)) * 10.0
	if !finiteNonNeg(preMu) {
		preMu = 0
	}
	snap := &k8sSnapshot{
		target:             target,
		capturedAt:         h.now(),
		preDesiredReplicas: preDesired,
		targetReplicas:     targetReplicas,
		preReadyReplicas:   preReady,
		prePodRestarts:     make(map[string]int32),
		preOOMs:            make(map[string]containerOOMSnap),
		preReadyPods:       make(map[string]bool),
		preBadReasons:      make(map[string]string),
		preReplicaSets:     make(map[string]string),
		preWarnings:        make(map[string]warningSnap),
		preMu:              preMu,
		baselineDegraded:   baselineDegraded,
	}
	h.mu.Lock()
	if h.snaps[txID] == nil {
		h.snaps[txID] = make(map[int]*k8sSnapshot)
	}
	h.snaps[txID][stepK] = snap
	h.mu.Unlock()
}

// HasSnapshot reports whether a baseline snapshot is cached for (txID, stepK).
func (h *K8sHealth) HasSnapshot(txID string, stepK int) bool {
	_, ok := h.lookupSnapshot(txID, stepK)
	return ok
}

// BaselineDegraded reports whether the captured pre-mutation snapshot was
// already degraded (so remediation mode applies).
func (h *K8sHealth) BaselineDegraded(txID string, stepK int) (bool, bool) {
	snap, ok := h.lookupSnapshot(txID, stepK)
	if !ok {
		return false, false
	}
	return snap.baselineDegraded, true
}

// Forget removes all snapshots associated with txID.
func (h *K8sHealth) Forget(txID string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	delete(h.snaps, txID)
	h.mu.Unlock()
}

func (h *K8sHealth) forgetStep(txID string, stepK int) {
	if h == nil {
		return
	}
	h.mu.Lock()
	if steps := h.snaps[txID]; steps != nil {
		delete(steps, stepK)
		if len(steps) == 0 {
			delete(h.snaps, txID)
		}
	}
	h.mu.Unlock()
}

// PSISkips returns any non-fatal PSI skip notices recorded for (txID, stepK)
// when StrictPSI is false.
func (h *K8sHealth) PSISkips(txID string, stepK int) []string {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	steps := h.snaps[txID]
	if steps == nil {
		return nil
	}
	snap := steps[stepK]
	if snap == nil || len(snap.psiSkips) == 0 {
		return nil
	}
	out := make([]string, len(snap.psiSkips))
	copy(out, snap.psiSkips)
	return out
}

// Check evaluates post-mutation Kubernetes workload health against the
// pre-mutation snapshot captured by Before.
func (h *K8sHealth) Check(ctx context.Context, step tnr.StepCheck) (tnr.OracleReading, error) {
	if h == nil || h.cfg.Client == nil {
		return tnr.OracleReading{}, fmt.Errorf("%w: uninitialized K8sHealth oracle", oracle.ErrInvalidInput)
	}
	snap, ok := h.lookupSnapshot(step.TxID, step.StepK)
	if !ok {
		return tnr.OracleReading{}, fmt.Errorf("k8shealth: missing pre-mutation snapshot for tx=%q step=%d", step.TxID, step.StepK)
	}

	if h.cfg.SettleDelay > 0 {
		if err := h.sleep(ctx, h.cfg.SettleDelay); err != nil {
			return tnr.OracleReading{PreMu: snap.preMu, PostMu: snap.preMu}, err
		}
	}

	expectedReady := minInt32(snap.preReadyReplicas, snap.targetReplicas)
	consecutiveUnready := 0
	var lastMu float64

	for i := 0; i < h.cfg.Samples; i++ {
		if i > 0 && h.cfg.Interval > 0 {
			if err := h.sleep(ctx, h.cfg.Interval); err != nil {
				return tnr.OracleReading{PreMu: snap.preMu, PostMu: lastMu}, err
			}
		}

		ws, err := h.fetchWorkloadState(ctx, snap.target)
		if err != nil {
			failMu := max(snap.preMu, 10.0)
			return tnr.OracleReading{PreMu: snap.preMu, PostMu: failMu}, err
		}

		var restartDelta int32
		var unreadyPods int32
		var readyScheduled []corev1.Pod

		for idx := range ws.pods {
			p := &ws.pods[idx]
			pid := podIdentity(p)
			if p.Status.Phase == corev1.PodFailed || p.Status.Reason == "Evicted" {
				failMu := max(snap.preMu, 10.0)
				return tnr.OracleReading{PreMu: snap.preMu, PostMu: failMu},
					fmt.Errorf("k8shealth: pod %s/%s unhealthy (phase=%s reason=%s)", p.Namespace, p.Name, p.Status.Phase, p.Status.Reason)
			}

			statuses := append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
			var curRestarts int32
			for _, cs := range statuses {
				curRestarts += cs.RestartCount
				if err := checkContainerStatus(snap, p, pid, cs); err != nil {
					failMu := max(snap.preMu, 10.0+float64(maxInt32(0, curRestarts)))
					return tnr.OracleReading{PreMu: snap.preMu, PostMu: failMu}, err
				}
			}

			if prevRestarts, existed := snap.prePodRestarts[pid]; existed {
				if curRestarts > prevRestarts {
					delta := curRestarts - prevRestarts
					restartDelta += delta
					failMu := max(snap.preMu, 10.0+float64(delta))
					return tnr.OracleReading{PreMu: snap.preMu, PostMu: failMu},
						fmt.Errorf("k8shealth: pod %s/%s restart count increased from %d to %d", p.Namespace, p.Name, prevRestarts, curRestarts)
				}
			} else if curRestarts > 0 {
				restartDelta += curRestarts
				failMu := max(snap.preMu, 10.0+float64(curRestarts))
				return tnr.OracleReading{PreMu: snap.preMu, PostMu: failMu},
					fmt.Errorf("k8shealth: new pod %s/%s restarted %d times", p.Namespace, p.Name, curRestarts)
			}

			if isPodReady(p) {
				if p.Spec.NodeName != "" {
					readyScheduled = append(readyScheduled, *p)
				}
			} else {
				unreadyPods++
			}
		}

		if len(ws.pods) == 0 && snap.targetReplicas > 0 {
			unreadyPods++
		}

		events, err := h.listWorkloadWarnings(ctx, snap.target, ws.ownedRSNames, ws.podNames)
		if err != nil {
			failMu := max(snap.preMu, 10.0)
			return tnr.OracleReading{PreMu: snap.preMu, PostMu: failMu}, err
		}
		var newWarnings []corev1.Event
		for _, ev := range events {
			if isNewOrIncrementedWarning(ev, snap) {
				newWarnings = append(newWarnings, ev)
			}
		}
		if len(newWarnings) > 0 && (unreadyPods > 0 || restartDelta > 0 || ws.readyReplicas < snap.targetReplicas) {
			first := newWarnings[0]
			failMu := max(snap.preMu, 10.0)
			return tnr.OracleReading{PreMu: snap.preMu, PostMu: failMu},
				fmt.Errorf("k8shealth: warning event %s (%s) with %d unready pod(s) / %d restart(s): %s",
					first.Reason, first.InvolvedObject.Name, unreadyPods, restartDelta, first.Message)
		}

		var worstMemFull, worstIOFull float64
		if h.cfg.PSI != nil && len(readyScheduled) > 0 {
			sort.Slice(readyScheduled, func(a, b int) bool {
				return readyScheduled[a].Name < readyScheduled[b].Name
			})
			limit := min(len(readyScheduled), defaultMaxPSIPods)
			for _, p := range readyScheduled[:limit] {
				tgt := oracle.PSITarget{
					Node:         p.Spec.NodeName,
					PodNamespace: p.Namespace,
					PodName:      p.Name,
				}
				rates, perr := h.cfg.PSI.Rates(ctx, tgt)
				if errors.Is(perr, oracle.ErrNoPriorSample) && h.cfg.Interval > 0 {
					if serr := h.sleep(ctx, h.cfg.Interval); serr != nil {
						return tnr.OracleReading{PreMu: snap.preMu, PostMu: lastMu}, serr
					}
					rates, perr = h.cfg.PSI.Rates(ctx, tgt)
				}
				if perr != nil {
					if h.cfg.StrictPSI {
						failMu := max(snap.preMu, 10.0)
						return tnr.OracleReading{PreMu: snap.preMu, PostMu: failMu},
							fmt.Errorf("k8shealth: psi check for %s/%s: %w", p.Namespace, p.Name, perr)
					}
					msg := fmt.Sprintf("psi skipped for %s/%s: %v", p.Namespace, p.Name, perr)
					h.recordPSISkip(step.TxID, step.StepK, msg)
					h.logf("k8shealth: %s", msg)
					continue
				}
				worstMemFull = max(worstMemFull, rates.MemFull)
				worstIOFull = max(worstIOFull, rates.IOFull)
				if rates.MemFull > h.cfg.MaxMemFull || rates.IOFull > h.cfg.MaxIOFull {
					failMu := max(snap.preMu, 5*rates.MemFull+5*rates.IOFull+10.0)
					return tnr.OracleReading{PreMu: snap.preMu, PostMu: failMu},
						fmt.Errorf("%w: psi stall on %s/%s (mem_full=%.4f max=%.4f, io_full=%.4f max=%.4f)",
							oracle.ErrHardViolation, p.Namespace, p.Name, rates.MemFull, h.cfg.MaxMemFull, rates.IOFull, h.cfg.MaxIOFull)
				}
			}
		}

		unreadyRatio := float64(maxInt32(0, expectedReady-ws.readyReplicas)) / float64(maxInt32(1, expectedReady))
		sampleMu := 10.0*unreadyRatio + float64(restartDelta) + 5.0*worstMemFull + 5.0*worstIOFull
		if !finiteNonNeg(sampleMu) {
			sampleMu = 0
		}
		lastMu = sampleMu

		if ws.readyReplicas < expectedReady {
			consecutiveUnready++
			if consecutiveUnready >= h.cfg.Consecutive {
				return tnr.OracleReading{PreMu: snap.preMu, PostMu: sampleMu},
					fmt.Errorf("k8shealth: %s/%s/%s ready replicas %d < expected %d for %d consecutive samples",
						snap.target.Namespace, snap.target.Kind, snap.target.Name, ws.readyReplicas, expectedReady, consecutiveUnready)
			}
		} else {
			consecutiveUnready = 0
		}
	}

	if !finiteNonNeg(snap.preMu) || !finiteNonNeg(lastMu) {
		return tnr.OracleReading{}, fmt.Errorf("k8shealth: non-finite severity reading (%v, %v)", snap.preMu, lastMu)
	}
	return tnr.OracleReading{PreMu: snap.preMu, PostMu: lastMu}, nil
}

// Evaluate runs structured Kubernetes health verification for step, supporting
// both change (non-regression) and remediation (improvement) modes as well as
// new-ReplicaSet pod attribution via pod-template-hash.
func (h *K8sHealth) Evaluate(ctx context.Context, step tnr.StepCheck, opts EvalOptions) (Verdict, error) {
	if h == nil || h.cfg.Client == nil {
		return Verdict{}, fmt.Errorf("%w: uninitialized K8sHealth oracle", oracle.ErrInvalidInput)
	}
	snap, ok := h.lookupSnapshot(step.TxID, step.StepK)
	if !ok {
		return Verdict{}, fmt.Errorf("k8shealth: missing pre-mutation snapshot for tx=%q step=%d", step.TxID, step.StepK)
	}

	mode := opts.Mode
	if mode == "" {
		if snap.baselineDegraded {
			mode = ModeRemediation
		} else {
			mode = ModeChange
		}
	}

	settle := h.cfg.SettleDelay
	if opts.OverrideSettle != nil {
		settle = *opts.OverrideSettle
	}
	interval := h.cfg.Interval
	if opts.OverrideInterval != nil {
		interval = *opts.OverrideInterval
	}
	samples := h.cfg.Samples
	if opts.OverrideSamples != nil && *opts.OverrideSamples > 0 {
		samples = *opts.OverrideSamples
	}
	consecutiveReq := h.cfg.Consecutive
	if consecutiveReq > samples {
		consecutiveReq = samples
	}

	if settle > 0 {
		if err := h.sleep(ctx, settle); err != nil {
			return Verdict{Mode: mode, PreMu: snap.preMu, PostMu: snap.preMu}, err
		}
	}

	expectedReady := minInt32(snap.preReadyReplicas, snap.targetReplicas)
	if mode == ModeRemediation {
		expectedReady = snap.preReadyReplicas
	}
	consecutiveUnready := 0
	var lastMu float64
	var evidence []string

	for i := 0; i < samples; i++ {
		if i > 0 && interval > 0 {
			if err := h.sleep(ctx, interval); err != nil {
				return Verdict{Mode: mode, PreMu: snap.preMu, PostMu: lastMu}, err
			}
		}

		ws, err := h.fetchWorkloadState(ctx, snap.target)
		if err != nil {
			return Verdict{Mode: mode, PreMu: snap.preMu, PostMu: max(snap.preMu, 10.0)}, err
		}

		curBad := collectBadContainerReasons(ws.pods)
		var restartDelta int32
		var unreadyPods int32
		var readyScheduled []corev1.Pod

		if mode == ModeRemediation {
			if ws.readyReplicas < snap.preReadyReplicas {
				failMu := max(snap.preMu, 10.0)
				reason := fmt.Sprintf("k8shealth: remediation worsened ready replicas from %d to %d", snap.preReadyReplicas, ws.readyReplicas)
				return Verdict{
					Status:   VerdictRegressed,
					Mode:     mode,
					PreMu:    snap.preMu,
					PostMu:   failMu,
					Reason:   reason,
					Evidence: append(evidence, reason),
				}, nil
			}
			for idx := range ws.pods {
				p := &ws.pods[idx]
				pid := podIdentity(p)
				prefix := podAttrPrefix(p, snap.preReplicaSets)
				statuses := append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
				var curRestarts int32
				for _, cs := range statuses {
					curRestarts += cs.RestartCount
					key := pid + "/" + cs.Name
					if badReason, isBad := curBad[key]; isBad {
						if prevReason, wasBad := snap.preBadReasons[key]; !wasBad || prevReason != badReason {
							failMu := max(snap.preMu, 10.0+float64(maxInt32(0, curRestarts)))
							msg := fmt.Sprintf("%spod %s/%s container %q entered %s", prefix, p.Namespace, p.Name, cs.Name, badReason)
							return Verdict{
								Status:   VerdictRegressed,
								Mode:     mode,
								PreMu:    snap.preMu,
								PostMu:   failMu,
								Reason:   msg,
								Evidence: append(evidence, msg),
							}, nil
						}
					}
				}
				if prevRestarts, existed := snap.prePodRestarts[pid]; existed && snap.preReadyPods[pid] && curRestarts > prevRestarts {
					delta := curRestarts - prevRestarts
					failMu := max(snap.preMu, 10.0+float64(delta))
					msg := fmt.Sprintf("%shealthy pod %s/%s restart count increased from %d to %d", prefix, p.Namespace, p.Name, prevRestarts, curRestarts)
					return Verdict{
						Status:   VerdictRegressed,
						Mode:     mode,
						PreMu:    snap.preMu,
						PostMu:   failMu,
						Reason:   msg,
						Evidence: append(evidence, msg),
					}, nil
				}
				if isPodReady(p) && p.Spec.NodeName != "" {
					readyScheduled = append(readyScheduled, *p)
				}
			}
			worstMemFull, worstIOFull, psiFail, psiErr := h.samplePSIPods(ctx, step, snap, readyScheduled, interval, lastMu)
			if psiErr != nil {
				return Verdict{Mode: mode, PreMu: snap.preMu, PostMu: lastMu}, psiErr
			}
			if psiFail != "" {
				failMu := max(snap.preMu, 5*worstMemFull+5*worstIOFull+10.0)
				return Verdict{
					Status:   VerdictRegressed,
					Mode:     mode,
					PreMu:    snap.preMu,
					PostMu:   failMu,
					Reason:   psiFail,
					Evidence: append(evidence, psiFail),
				}, nil
			}
			unreadyRatio := float64(maxInt32(0, snap.targetReplicas-ws.readyReplicas)) / float64(maxInt32(1, snap.targetReplicas))
			lastMu = 10.0*unreadyRatio + 5.0*worstMemFull + 5.0*worstIOFull
			if !finiteNonNeg(lastMu) {
				lastMu = 0
			}
			improved := ws.readyReplicas > snap.preReadyReplicas ||
				(ws.readyReplicas >= snap.targetReplicas && len(curBad) == 0) ||
				(len(curBad) < len(snap.preBadReasons) && ws.readyReplicas >= snap.preReadyReplicas)
			if improved && i == samples-1 {
				ev := append(evidence, fmt.Sprintf("ready %d->%d, bad_containers %d->%d", snap.preReadyReplicas, ws.readyReplicas, len(snap.preBadReasons), len(curBad)))
				return Verdict{
					Status:   VerdictVerified,
					Mode:     mode,
					PreMu:    snap.preMu,
					PostMu:   lastMu,
					Reason:   "remediation improved workload health",
					Evidence: ev,
				}, nil
			}
			continue
		}

		// ModeChange: strict non-regression with new-RS attribution.
		for idx := range ws.pods {
			p := &ws.pods[idx]
			pid := podIdentity(p)
			prefix := podAttrPrefix(p, snap.preReplicaSets)
			if p.Status.Phase == corev1.PodFailed || p.Status.Reason == "Evicted" {
				failMu := max(snap.preMu, 10.0)
				msg := fmt.Sprintf("k8shealth: %spod %s/%s unhealthy (phase=%s reason=%s)", prefix, p.Namespace, p.Name, p.Status.Phase, p.Status.Reason)
				return Verdict{
					Status:   VerdictRegressed,
					Mode:     mode,
					PreMu:    snap.preMu,
					PostMu:   failMu,
					Reason:   msg,
					Evidence: append(evidence, msg),
				}, nil
			}
			statuses := append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
			var curRestarts int32
			for _, cs := range statuses {
				curRestarts += cs.RestartCount
				if cerr := checkContainerStatus(snap, p, pid, cs); cerr != nil {
					failMu := max(snap.preMu, 10.0+float64(maxInt32(0, curRestarts)))
					msg := cerr.Error()
					if prefix != "" {
						msg = prefix + msg
					}
					return Verdict{
						Status:   VerdictRegressed,
						Mode:     mode,
						PreMu:    snap.preMu,
						PostMu:   failMu,
						Reason:   msg,
						Evidence: append(evidence, msg),
					}, nil
				}
			}
			if prevRestarts, existed := snap.prePodRestarts[pid]; existed {
				if curRestarts > prevRestarts {
					delta := curRestarts - prevRestarts
					restartDelta += delta
					failMu := max(snap.preMu, 10.0+float64(delta))
					msg := fmt.Sprintf("k8shealth: %spod %s/%s restart count increased from %d to %d", prefix, p.Namespace, p.Name, prevRestarts, curRestarts)
					return Verdict{
						Status:   VerdictRegressed,
						Mode:     mode,
						PreMu:    snap.preMu,
						PostMu:   failMu,
						Reason:   msg,
						Evidence: append(evidence, msg),
					}, nil
				}
			} else if curRestarts > 0 {
				restartDelta += curRestarts
				failMu := max(snap.preMu, 10.0+float64(curRestarts))
				msg := fmt.Sprintf("k8shealth: %spod %s/%s restarted %d times", prefix, p.Namespace, p.Name, curRestarts)
				return Verdict{
					Status:   VerdictRegressed,
					Mode:     mode,
					PreMu:    snap.preMu,
					PostMu:   failMu,
					Reason:   msg,
					Evidence: append(evidence, msg),
				}, nil
			}
			if isPodReady(p) {
				if p.Spec.NodeName != "" {
					readyScheduled = append(readyScheduled, *p)
				}
			} else {
				unreadyPods++
			}
		}

		if len(ws.pods) == 0 && snap.targetReplicas > 0 {
			unreadyPods++
		}

		events, err := h.listWorkloadWarnings(ctx, snap.target, ws.ownedRSNames, ws.podNames)
		if err != nil {
			return Verdict{Mode: mode, PreMu: snap.preMu, PostMu: max(snap.preMu, 10.0)}, err
		}
		var newWarnings []corev1.Event
		for _, ev := range events {
			if isNewOrIncrementedWarning(ev, snap) {
				newWarnings = append(newWarnings, ev)
			}
		}
		if len(newWarnings) > 0 && (unreadyPods > 0 || restartDelta > 0 || ws.readyReplicas < snap.targetReplicas) {
			first := newWarnings[0]
			failMu := max(snap.preMu, 10.0)
			msg := fmt.Sprintf("k8shealth: warning event %s (%s) with %d unready pod(s) / %d restart(s): %s",
				first.Reason, first.InvolvedObject.Name, unreadyPods, restartDelta, first.Message)
			return Verdict{
				Status:   VerdictRegressed,
				Mode:     mode,
				PreMu:    snap.preMu,
				PostMu:   failMu,
				Reason:   msg,
				Evidence: append(evidence, msg),
			}, nil
		}

		worstMemFull, worstIOFull, psiFail, psiErr := h.samplePSIPods(ctx, step, snap, readyScheduled, interval, lastMu)
		if psiErr != nil {
			return Verdict{Mode: mode, PreMu: snap.preMu, PostMu: lastMu}, psiErr
		}
		if psiFail != "" {
			failMu := max(snap.preMu, 5*worstMemFull+5*worstIOFull+10.0)
			return Verdict{
				Status:   VerdictRegressed,
				Mode:     mode,
				PreMu:    snap.preMu,
				PostMu:   failMu,
				Reason:   psiFail,
				Evidence: append(evidence, psiFail),
			}, nil
		}

		unreadyRatio := float64(maxInt32(0, expectedReady-ws.readyReplicas)) / float64(maxInt32(1, expectedReady))
		sampleMu := 10.0*unreadyRatio + float64(restartDelta) + 5.0*worstMemFull + 5.0*worstIOFull
		if !finiteNonNeg(sampleMu) {
			sampleMu = 0
		}
		lastMu = sampleMu

		if ws.readyReplicas < expectedReady {
			consecutiveUnready++
			if consecutiveUnready >= consecutiveReq {
				msg := fmt.Sprintf("k8shealth: %s/%s/%s ready replicas %d < expected %d for %d consecutive samples",
					snap.target.Namespace, snap.target.Kind, snap.target.Name, ws.readyReplicas, expectedReady, consecutiveUnready)
				return Verdict{
					Status:   VerdictRegressed,
					Mode:     mode,
					PreMu:    snap.preMu,
					PostMu:   sampleMu,
					Reason:   msg,
					Evidence: append(evidence, msg),
				}, nil
			}
		} else {
			consecutiveUnready = 0
		}
	}

	if mode == ModeRemediation {
		msg := fmt.Sprintf("remediation did not improve degraded baseline (ready=%d/%d)", snap.preReadyReplicas, snap.targetReplicas)
		return Verdict{
			Status:   VerdictInconclusive,
			Mode:     mode,
			PreMu:    snap.preMu,
			PostMu:   lastMu,
			Reason:   msg,
			Evidence: append(evidence, msg),
		}, nil
	}

	return Verdict{
		Status:   VerdictVerified,
		Mode:     mode,
		PreMu:    snap.preMu,
		PostMu:   lastMu,
		Reason:   "kubernetes workload healthy",
		Evidence: append(evidence, fmt.Sprintf("samples=%d expected_ready=%d", samples, expectedReady)),
	}, nil
}

// VerifyRecovery checks after a rollback patch whether the Deployment returned
// to expectedReplicas, expectedImage, and healthy pod states.
func (h *K8sHealth) VerifyRecovery(ctx context.Context, namespace, deployment string, expectedReplicas int32, expectedImage string, opts EvalOptions) (Verdict, error) {
	if h == nil || h.cfg.Client == nil {
		return Verdict{}, fmt.Errorf("%w: uninitialized K8sHealth oracle", oracle.ErrInvalidInput)
	}
	mode := opts.Mode
	if mode == "" {
		mode = ModeChange
	}
	settle := h.cfg.SettleDelay
	if opts.OverrideSettle != nil {
		settle = *opts.OverrideSettle
	}
	interval := h.cfg.Interval
	if opts.OverrideInterval != nil {
		interval = *opts.OverrideInterval
	}
	samples := h.cfg.Samples
	if opts.OverrideSamples != nil && *opts.OverrideSamples > 0 {
		samples = *opts.OverrideSamples
	}

	if settle > 0 {
		if err := h.sleep(ctx, settle); err != nil {
			return Verdict{Mode: mode}, err
		}
	}

	var lastReason string
	var lastEvidence []string
	for i := 0; i < samples; i++ {
		if i > 0 && interval > 0 {
			if err := h.sleep(ctx, interval); err != nil {
				return Verdict{Mode: mode}, err
			}
		}
		d, err := h.cfg.Client.AppsV1().Deployments(namespace).Get(ctx, deployment, metav1.GetOptions{})
		if err != nil {
			return Verdict{Mode: mode}, fmt.Errorf("k8shealth: verify recovery get deployment %s/%s: %w", namespace, deployment, err)
		}
		var problems []string
		desired := replicasOrDefault(d.Spec.Replicas, 1)
		if expectedReplicas >= 0 && desired != expectedReplicas {
			problems = append(problems, fmt.Sprintf("desired replicas %d != expected %d", desired, expectedReplicas))
		}
		if expectedImage != "" {
			matched := false
			for _, c := range d.Spec.Template.Spec.Containers {
				if c.Image == expectedImage {
					matched = true
					break
				}
			}
			if !matched {
				problems = append(problems, fmt.Sprintf("deployment template missing expected image %q", expectedImage))
			}
		}
		if expectedReplicas > 0 && d.Status.ReadyReplicas < expectedReplicas {
			problems = append(problems, fmt.Sprintf("ready replicas %d < expected %d", d.Status.ReadyReplicas, expectedReplicas))
		}

		if d.Spec.Selector != nil {
			ls, serr := metav1.LabelSelectorAsSelector(d.Spec.Selector)
			if serr != nil {
				return Verdict{Mode: mode}, fmt.Errorf("k8shealth: invalid selector for %s/%s: %w", namespace, deployment, serr)
			}
			podList, perr := h.cfg.Client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: ls.String()})
			if perr != nil {
				return Verdict{Mode: mode}, fmt.Errorf("k8shealth: verify recovery list pods %s/%s: %w", namespace, deployment, perr)
			}
			for idx := range podList.Items {
				p := &podList.Items[idx]
				if p.DeletionTimestamp != nil || !ls.Matches(labels.Set(p.Labels)) {
					continue
				}
				if p.Status.Phase == corev1.PodFailed || p.Status.Reason == "Evicted" {
					problems = append(problems, fmt.Sprintf("pod %s/%s phase=%s reason=%s", p.Namespace, p.Name, p.Status.Phase, p.Status.Reason))
					continue
				}
				bad := collectBadContainerReasons([]corev1.Pod{*p})
				for k, r := range bad {
					problems = append(problems, fmt.Sprintf("pod %s unhealthy: %s", k, r))
				}
			}
		}

		if len(problems) == 0 {
			return Verdict{
				Status:   VerdictVerified,
				Mode:     mode,
				Reason:   "rollback recovery verified",
				Evidence: []string{fmt.Sprintf("deployment %s/%s ready=%d expected=%d", namespace, deployment, d.Status.ReadyReplicas, expectedReplicas)},
			}, nil
		}
		lastReason = strings.Join(problems, "; ")
		lastEvidence = problems
	}
	return Verdict{
		Status:   VerdictRegressed,
		Mode:     mode,
		PostMu:   10.0,
		Reason:   "rollback recovery failed: " + lastReason,
		Evidence: lastEvidence,
	}, nil
}

func (h *K8sHealth) samplePSIPods(ctx context.Context, step tnr.StepCheck, snap *k8sSnapshot, readyScheduled []corev1.Pod, interval time.Duration, lastMu float64) (worstMemFull, worstIOFull float64, failMsg string, err error) {
	if h.cfg.PSI == nil || len(readyScheduled) == 0 {
		return 0, 0, "", nil
	}
	sort.Slice(readyScheduled, func(a, b int) bool {
		return readyScheduled[a].Name < readyScheduled[b].Name
	})
	limit := min(len(readyScheduled), defaultMaxPSIPods)
	for _, p := range readyScheduled[:limit] {
		tgt := oracle.PSITarget{
			Node:         p.Spec.NodeName,
			PodNamespace: p.Namespace,
			PodName:      p.Name,
		}
		rates, perr := h.cfg.PSI.Rates(ctx, tgt)
		if errors.Is(perr, oracle.ErrNoPriorSample) && interval > 0 {
			if serr := h.sleep(ctx, interval); serr != nil {
				return worstMemFull, worstIOFull, "", serr
			}
			rates, perr = h.cfg.PSI.Rates(ctx, tgt)
		}
		if perr != nil {
			if h.cfg.StrictPSI {
				return worstMemFull, worstIOFull, fmt.Sprintf("k8shealth: psi check for %s/%s: %v", p.Namespace, p.Name, perr), nil
			}
			msg := fmt.Sprintf("psi skipped for %s/%s: %v", p.Namespace, p.Name, perr)
			h.recordPSISkip(step.TxID, step.StepK, msg)
			h.logf("k8shealth: %s", msg)
			continue
		}
		worstMemFull = max(worstMemFull, rates.MemFull)
		worstIOFull = max(worstIOFull, rates.IOFull)
		if rates.MemFull > h.cfg.MaxMemFull || rates.IOFull > h.cfg.MaxIOFull {
			return worstMemFull, worstIOFull,
				fmt.Sprintf("%s: psi stall on %s/%s (mem_full=%.4f max=%.4f, io_full=%.4f max=%.4f)",
					oracle.ErrHardViolation, p.Namespace, p.Name, rates.MemFull, h.cfg.MaxMemFull, rates.IOFull, h.cfg.MaxIOFull), nil
		}
	}
	_ = lastMu
	return worstMemFull, worstIOFull, "", nil
}

func collectBadContainerReasons(pods []corev1.Pod) map[string]string {
	out := make(map[string]string)
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		pid := podIdentity(p)
		statuses := append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
		for _, cs := range statuses {
			key := pid + "/" + cs.Name
			if w := cs.State.Waiting; w != nil && badContainerReasons[w.Reason] {
				out[key] = w.Reason
				continue
			}
			if t := cs.State.Terminated; t != nil {
				if isOOMTerminated(t) {
					out[key] = "OOMKilled"
					continue
				}
				if badContainerReasons[t.Reason] {
					out[key] = t.Reason
					continue
				}
				if t.ExitCode != 0 {
					out[key] = fmt.Sprintf("ExitCode%d", t.ExitCode)
					continue
				}
			}
		}
	}
	return out
}

func podAttrPrefix(p *corev1.Pod, preReplicaSets map[string]string) string {
	hash := p.Labels["pod-template-hash"]
	if hash == "" || len(preReplicaSets) == 0 {
		return ""
	}
	for _, oldHash := range preReplicaSets {
		if oldHash == hash {
			return ""
		}
	}
	return "new-rs "
}

func (h *K8sHealth) lookupSnapshot(txID string, stepK int) (*k8sSnapshot, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	steps := h.snaps[txID]
	if steps == nil {
		return nil, false
	}
	snap, ok := steps[stepK]
	if !ok || snap == nil {
		return nil, false
	}
	// Clone mutable scalar fields and map references safely (maps in snap are
	// read-only after creation in Before; psiSkips is updated via recordPSISkip).
	cp := *snap
	return &cp, true
}

func (h *K8sHealth) recordPSISkip(txID string, stepK int, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if steps := h.snaps[txID]; steps != nil {
		if snap := steps[stepK]; snap != nil {
			snap.psiSkips = append(snap.psiSkips, msg)
		}
	}
}

type workloadState struct {
	desiredReplicas int32
	readyReplicas   int32
	pods            []corev1.Pod
	podNames        map[string]bool
	ownedRSNames    map[string]bool
	rsHashes        map[string]string
}

func (h *K8sHealth) fetchWorkloadState(ctx context.Context, target Target) (workloadState, error) {
	var out workloadState
	out.podNames = make(map[string]bool)
	out.ownedRSNames = make(map[string]bool)
	out.rsHashes = make(map[string]string)

	var sel *metav1.LabelSelector
	switch target.Kind {
	case "pods":
		p, err := h.cfg.Client.CoreV1().Pods(target.Namespace).Get(ctx, target.Name, metav1.GetOptions{})
		if err != nil {
			return out, fmt.Errorf("k8shealth: get pod %s/%s: %w", target.Namespace, target.Name, err)
		}
		out.desiredReplicas = 1
		if isPodReady(p) {
			out.readyReplicas = 1
		}
		out.pods = []corev1.Pod{*p}
		out.podNames[p.Name] = true
		return out, nil
	case "deployments":
		d, err := h.cfg.Client.AppsV1().Deployments(target.Namespace).Get(ctx, target.Name, metav1.GetOptions{})
		if err != nil {
			return out, fmt.Errorf("k8shealth: get deployment %s/%s: %w", target.Namespace, target.Name, err)
		}
		out.desiredReplicas = replicasOrDefault(d.Spec.Replicas, 1)
		out.readyReplicas = d.Status.ReadyReplicas
		sel = d.Spec.Selector
		rsList, err := h.cfg.Client.AppsV1().ReplicaSets(target.Namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return out, fmt.Errorf("k8shealth: list replicasets %s: %w", target.Namespace, err)
		}
		for i := range rsList.Items {
			rs := &rsList.Items[i]
			if isOwnedReplicaSet(d, rs) {
				out.ownedRSNames[rs.Name] = true
				if h := rs.Labels["pod-template-hash"]; h != "" {
					out.rsHashes[rs.Name] = h
				}
			}
		}
	case "statefulsets":
		s, err := h.cfg.Client.AppsV1().StatefulSets(target.Namespace).Get(ctx, target.Name, metav1.GetOptions{})
		if err != nil {
			return out, fmt.Errorf("k8shealth: get statefulset %s/%s: %w", target.Namespace, target.Name, err)
		}
		out.desiredReplicas = replicasOrDefault(s.Spec.Replicas, 1)
		out.readyReplicas = s.Status.ReadyReplicas
		sel = s.Spec.Selector
	case "daemonsets":
		ds, err := h.cfg.Client.AppsV1().DaemonSets(target.Namespace).Get(ctx, target.Name, metav1.GetOptions{})
		if err != nil {
			return out, fmt.Errorf("k8shealth: get daemonset %s/%s: %w", target.Namespace, target.Name, err)
		}
		out.desiredReplicas = ds.Status.DesiredNumberScheduled
		out.readyReplicas = ds.Status.NumberReady
		sel = ds.Spec.Selector
	case "replicasets":
		rs, err := h.cfg.Client.AppsV1().ReplicaSets(target.Namespace).Get(ctx, target.Name, metav1.GetOptions{})
		if err != nil {
			return out, fmt.Errorf("k8shealth: get replicaset %s/%s: %w", target.Namespace, target.Name, err)
		}
		out.desiredReplicas = replicasOrDefault(rs.Spec.Replicas, 1)
		out.readyReplicas = rs.Status.ReadyReplicas
		sel = rs.Spec.Selector
	default:
		return out, fmt.Errorf("%w: unsupported kind %q", oracle.ErrInvalidInput, target.Kind)
	}

	if sel == nil {
		return out, fmt.Errorf("k8shealth: %s %s/%s has nil selector", target.Kind, target.Namespace, target.Name)
	}
	ls, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return out, fmt.Errorf("k8shealth: invalid selector for %s %s/%s: %w", target.Kind, target.Namespace, target.Name, err)
	}
	podList, err := h.cfg.Client.CoreV1().Pods(target.Namespace).List(ctx, metav1.ListOptions{LabelSelector: ls.String()})
	if err != nil {
		return out, fmt.Errorf("k8shealth: list pods for %s %s/%s: %w", target.Kind, target.Namespace, target.Name, err)
	}
	for i := range podList.Items {
		p := podList.Items[i]
		// Filter client-side as well in case a mock/client skips LabelSelector.
		if ls.Matches(labels.Set(p.Labels)) {
			out.pods = append(out.pods, p)
			out.podNames[p.Name] = true
		}
	}
	return out, nil
}

func (h *K8sHealth) listWorkloadWarnings(ctx context.Context, target Target, ownedRSNames, podNames map[string]bool) ([]corev1.Event, error) {
	evList, err := h.cfg.Client.CoreV1().Events(target.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("k8shealth: list events %s: %w", target.Namespace, err)
	}
	expectedKind := singularKindTitle(target.Kind)
	var out []corev1.Event
	for _, ev := range evList.Items {
		if ev.Type != corev1.EventTypeWarning {
			continue
		}
		if ev.InvolvedObject.Namespace != "" && ev.InvolvedObject.Namespace != target.Namespace {
			continue
		}
		invKind := ev.InvolvedObject.Kind
		invName := ev.InvolvedObject.Name
		switch {
		case (invKind == "" || strings.EqualFold(invKind, expectedKind)) && invName == target.Name:
			out = append(out, ev)
		case strings.EqualFold(invKind, "ReplicaSet") && ownedRSNames[invName]:
			out = append(out, ev)
		case strings.EqualFold(invKind, "Pod") && podNames[invName]:
			out = append(out, ev)
		}
	}
	return out, nil
}

func checkContainerStatus(snap *k8sSnapshot, p *corev1.Pod, pid string, cs corev1.ContainerStatus) error {
	if w := cs.State.Waiting; w != nil {
		if badContainerReasons[w.Reason] {
			return fmt.Errorf("k8shealth: pod %s/%s container %q waiting with %s: %s",
				p.Namespace, p.Name, cs.Name, w.Reason, w.Message)
		}
	}
	if t := cs.State.Terminated; t != nil {
		if isOOMTerminated(t) {
			return fmt.Errorf("k8shealth: pod %s/%s container %q terminated with OOMKilled (exit=%d)",
				p.Namespace, p.Name, cs.Name, t.ExitCode)
		}
		if badContainerReasons[t.Reason] {
			return fmt.Errorf("k8shealth: pod %s/%s container %q terminated with %s: %s",
				p.Namespace, p.Name, cs.Name, t.Reason, t.Message)
		}
		if t.ExitCode != 0 {
			return fmt.Errorf("k8shealth: pod %s/%s container %q terminated with exit code %d (%s)",
				p.Namespace, p.Name, cs.Name, t.ExitCode, t.Reason)
		}
	}
	if lt := cs.LastTerminationState.Terminated; lt != nil && isOOMTerminated(lt) {
		prev, hadPre := snap.preOOMs[pid+"/"+cs.Name]
		if !hadPre || !prev.hadLastTermOOM || cs.RestartCount > prev.restarts || !lt.FinishedAt.Time.Equal(prev.lastFinishedAt) {
			return fmt.Errorf("k8shealth: pod %s/%s container %q experienced new OOMKilled (exit=%d)",
				p.Namespace, p.Name, cs.Name, lt.ExitCode)
		}
	}
	return nil
}

func isNewOrIncrementedWarning(ev corev1.Event, snap *k8sSnapshot) bool {
	key := eventKey(ev)
	evTS := eventTimestamp(ev)
	evCount := eventCount(ev)
	prev, seen := snap.preWarnings[key]
	if seen {
		if evCount > prev.count {
			return true
		}
		if !evTS.IsZero() && evTS.After(prev.ts) && !evTS.Before(snap.capturedAt) {
			return true
		}
		return false
	}
	// Newly observed event: ignore only if it carries an explicit timestamp
	// strictly before the pre-mutation snapshot was captured.
	if !evTS.IsZero() && evTS.Before(snap.capturedAt) {
		return false
	}
	return true
}

func eventCount(ev corev1.Event) int32 {
	c := ev.Count
	if ev.Series != nil && ev.Series.Count > c {
		c = ev.Series.Count
	}
	return c
}

func isSupportedHealthKind(kind string) bool {
	switch kind {
	case "deployments", "statefulsets", "daemonsets", "replicasets", "pods":
		return true
	default:
		return false
	}
}

func singularKindTitle(kind string) string {
	switch kind {
	case "deployments":
		return "Deployment"
	case "statefulsets":
		return "StatefulSet"
	case "daemonsets":
		return "DaemonSet"
	case "replicasets":
		return "ReplicaSet"
	case "pods":
		return "Pod"
	default:
		return kind
	}
}

func isOwnedReplicaSet(d *appsv1.Deployment, rs *appsv1.ReplicaSet) bool {
	for _, ref := range rs.OwnerReferences {
		if ref.Kind == "Deployment" && (ref.Name == d.Name || (d.UID != "" && ref.UID == d.UID)) {
			return true
		}
	}
	if d.Spec.Selector != nil {
		if sel, err := metav1.LabelSelectorAsSelector(d.Spec.Selector); err == nil {
			if sel.Matches(labels.Set(rs.Labels)) {
				return true
			}
		}
	}
	return false
}

func isPodReady(p *corev1.Pod) bool {
	if p.DeletionTimestamp != nil {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func isOOMTerminated(t *corev1.ContainerStateTerminated) bool {
	return t.Reason == "OOMKilled" || t.ExitCode == 137
}

func podIdentity(p *corev1.Pod) string {
	if p.UID != "" {
		return string(p.UID)
	}
	return p.Namespace + "/" + p.Name
}

func eventKey(ev corev1.Event) string {
	if ev.UID != "" {
		return "uid:" + string(ev.UID)
	}
	return ev.InvolvedObject.Kind + "/" + ev.InvolvedObject.Name + "/" + ev.Reason + "/" + ev.Message
}

func eventTimestamp(ev corev1.Event) time.Time {
	var best time.Time
	candidates := []time.Time{
		ev.LastTimestamp.Time,
		ev.EventTime.Time,
		ev.CreationTimestamp.Time,
	}
	if ev.Series != nil {
		candidates = append(candidates, ev.Series.LastObservedTime.Time)
	}
	for _, ts := range candidates {
		if !ts.IsZero() && ts.After(best) {
			best = ts
		}
	}
	return best
}

func parseScaleReplicas(args map[string]any) (int32, error) {
	if args == nil {
		return 0, fmt.Errorf("%w: k8s_scale requires replicas argument", oracle.ErrInvalidInput)
	}
	raw, ok := args["replicas"]
	if !ok || raw == nil {
		return 0, fmt.Errorf("%w: k8s_scale requires replicas argument", oracle.ErrInvalidInput)
	}
	var val int64
	switch n := raw.(type) {
	case int:
		val = int64(n)
	case int32:
		val = int64(n)
	case int64:
		val = n
	case uint:
		if n > math.MaxInt32 {
			return 0, fmt.Errorf("%w: replicas %d out of range", oracle.ErrInvalidInput, n)
		}
		val = int64(n)
	case uint32:
		if n > math.MaxInt32 {
			return 0, fmt.Errorf("%w: replicas %d out of range", oracle.ErrInvalidInput, n)
		}
		val = int64(n)
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < 0 || n > math.MaxInt32 {
			return 0, fmt.Errorf("%w: invalid replicas %v", oracle.ErrInvalidInput, n)
		}
		val = int64(n)
	case json.Number:
		parsed, err := n.Int64()
		if err != nil {
			return 0, fmt.Errorf("%w: invalid replicas %q", oracle.ErrInvalidInput, n)
		}
		val = parsed
	default:
		return 0, fmt.Errorf("%w: unsupported replicas type %T", oracle.ErrInvalidInput, raw)
	}
	if val < 0 || val > math.MaxInt32 {
		return 0, fmt.Errorf("%w: replicas %d must be in [0, %d]", oracle.ErrInvalidInput, val, math.MaxInt32)
	}
	return int32(val), nil
}

func replicasOrDefault(p *int32, def int32) int32 {
	if p == nil {
		return def
	}
	return *p
}

func minInt32(a, b int32) int32 {
	if a < b {
		return a
	}
	return b
}

func maxInt32(a, b int32) int32 {
	if a > b {
		return a
	}
	return b
}
