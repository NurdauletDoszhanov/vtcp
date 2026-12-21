package commitconfirmed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracles"
)

type spyNotifier struct {
	mu     sync.Mutex
	events []Notification
}

func (s *spyNotifier) Notify(_ context.Context, ev Notification) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *spyNotifier) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

func newRFC6902FakeClient(objs ...runtime.Object) *fake.Clientset {
	cs := fake.NewSimpleClientset(objs...)
	var cmMu sync.Mutex
	var cmSeq int64
	nextRV := func() string {
		cmSeq++
		return strconv.FormatInt(cmSeq, 10)
	}
	cmGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"}
	cs.PrependReactor("create", "configmaps", func(action k8stesting.Action) (bool, runtime.Object, error) {
		ca := action.(k8stesting.CreateAction)
		cm := ca.GetObject().(*corev1.ConfigMap).DeepCopy()
		cmMu.Lock()
		defer cmMu.Unlock()
		if _, err := cs.Tracker().Get(cmGVR, ca.GetNamespace(), cm.Name); err == nil {
			return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "configmaps"}, cm.Name)
		}
		cm.ResourceVersion = nextRV()
		if err := cs.Tracker().Add(cm); err != nil {
			return true, nil, err
		}
		return true, cm.DeepCopy(), nil
	})
	cs.PrependReactor("update", "configmaps", func(action k8stesting.Action) (bool, runtime.Object, error) {
		ua := action.(k8stesting.UpdateAction)
		cm := ua.GetObject().(*corev1.ConfigMap).DeepCopy()
		cmMu.Lock()
		defer cmMu.Unlock()
		curObj, err := cs.Tracker().Get(cmGVR, ua.GetNamespace(), cm.Name)
		if err != nil {
			return true, nil, err
		}
		cur := curObj.(*corev1.ConfigMap)
		if cm.ResourceVersion != cur.ResourceVersion {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, cm.Name, fmt.Errorf("resourceVersion mismatch: got %q want %q", cm.ResourceVersion, cur.ResourceVersion))
		}
		cm.ResourceVersion = nextRV()
		if err := cs.Tracker().Update(cmGVR, cm, ua.GetNamespace()); err != nil {
			return true, nil, err
		}
		return true, cm.DeepCopy(), nil
	})
	cs.PrependReactor("patch", "deployments", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchAction)
		if pa.GetPatchType() != types.JSONPatchType {
			return false, nil, nil
		}
		gvr := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}
		obj, err := cs.Tracker().Get(gvr, pa.GetNamespace(), pa.GetName())
		if err != nil {
			return true, nil, err
		}
		raw, err := json.Marshal(obj)
		if err != nil {
			return true, nil, err
		}
		patch, err := jsonpatch.DecodePatch(pa.GetPatch())
		if err != nil {
			return true, nil, apierrors.NewInvalid(schema.GroupKind{Group: "apps", Kind: "Deployment"}, pa.GetName(), field.ErrorList{field.Invalid(field.NewPath("patch"), string(pa.GetPatch()), err.Error())})
		}
		patched, err := patch.Apply(raw)
		if err != nil {
			return true, nil, apierrors.NewInvalid(schema.GroupKind{Group: "apps", Kind: "Deployment"}, pa.GetName(), field.ErrorList{field.Invalid(field.NewPath("patch"), "test", err.Error())})
		}
		var out appsv1.Deployment
		if err := json.Unmarshal(patched, &out); err != nil {
			return true, nil, err
		}
		if err := cs.Tracker().Update(gvr, &out, pa.GetNamespace()); err != nil {
			return true, nil, err
		}
		return true, &out, nil
	})
	return cs
}

func makeHealthySetup(image string) (*appsv1.Deployment, *corev1.Pod) {
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "demo", UID: types.UID("uid-api")},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(1),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: image}}},
			},
		},
		Status: appsv1.DeploymentStatus{Replicas: 1, ReadyReplicas: 1, AvailableReplicas: 1},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: "demo", UID: types.UID("uid-p1"), Labels: map[string]string{"app": "api"}},
		Spec:       corev1.PodSpec{NodeName: "n1", Containers: []corev1.Container{{Name: "web", Image: image}}},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{Name: "web", Ready: true}},
		},
	}
	return dep, pod
}

func newTestEngine(t *testing.T, cs *fake.Clientset, notif Notifier, nowFn func() time.Time) *Engine {
	t.Helper()
	return newTestEngineWithMode(t, cs, notif, nowFn, ConfirmModeRequired, nil)
}

func newTestEngineWithMode(t *testing.T, cs *fake.Clientset, notif Notifier, nowFn func() time.Time, confirmMode string, prom *oracles.PromOracle) *Engine {
	t.Helper()
	kh, err := oracles.NewK8sHealth(oracles.K8sHealthConfig{
		Client: cs, SettleDelay: 0, Interval: time.Millisecond, Samples: 2, Consecutive: 2,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	var comp *oracles.Composite
	if prom != nil {
		comp, err = oracles.NewComposite(kh, prom)
	} else {
		comp, err = oracles.NewComposite(kh, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	zero := time.Duration(0)
	samples := 2
	eng, err := NewEngine(Config{
		Client:            cs,
		StateNamespace:    "vtcp-state",
		AllowedNamespaces: []string{"demo"},
		K8sOracle:         kh,
		Oracle:            comp,
		Notifier:          notif,
		ConfirmMode:       confirmMode,
		DefaultTTL:        5 * time.Minute,
		RollbackCooldown:  2 * time.Minute,
		OverrideSettle:    &zero,
		OverrideInterval:  &zero,
		OverrideSamples:   &samples,
		SkipDryRun:        true,
		Now:               nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func TestEngineVerifiedRollbackConflictAndTTL(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0).UTC()
	nowFn := func() time.Time { return now }

	// 1. Healthy commit -> verified.
	dep, pod := makeHealthySetup("app:v1")
	cs := newRFC6902FakeClient(dep, pod)
	notif := &spyNotifier{}
	eng := newTestEngine(t, cs, notif, nowFn)

	sg, err := eng.Apply(ctx, MutateRequest{
		Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil || sg.Phase != PhaseApplied {
		t.Fatalf("apply failed: sg=%+v err=%v", sg, err)
	}
	got, err := eng.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != PhaseVerified {
		t.Fatalf("expected verified, got %+v err=%v", got, err)
	}

	// 2. Concurrent deploy -> rollback_conflict preserving v3.
	dep, pod = makeHealthySetup("app:v1")
	cs = newRFC6902FakeClient(dep, pod)
	notif = &spyNotifier{}
	eng = newTestEngine(t, cs, notif, nowFn)
	sg, err = eng.Apply(ctx, MutateRequest{
		Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := cs.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	cur.Spec.Template.Spec.Containers[0].Image = "app:v3"
	_, _ = cs.AppsV1().Deployments("demo").Update(ctx, cur, metav1.UpdateOptions{})
	badPod := pod.DeepCopy()
	badPod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	_, _ = cs.CoreV1().Pods("demo").Update(ctx, badPod, metav1.UpdateOptions{})

	got, err = eng.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != PhaseRollbackConflict {
		t.Fatalf("expected rollback_conflict, got %+v err=%v", got, err)
	}
	after, _ := cs.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	if after.Spec.Template.Spec.Containers[0].Image != "app:v3" {
		t.Fatalf("expected concurrent image app:v3 preserved, got %s", after.Spec.Template.Spec.Containers[0].Image)
	}
	if notif.count() != 1 {
		t.Fatalf("expected webhook notification on conflict, got %d", notif.count())
	}

	// 3. Opt-in auto-rollback mode: TTL expiry -> outcome_unknown, Deployment untouched.
	dep, pod = makeHealthySetup("app:v1")
	cs = newRFC6902FakeClient(dep, pod)
	eng = newTestEngineWithMode(t, cs, nil, nowFn, ConfirmModeAutoRollback, nil)
	sg, err = eng.Apply(ctx, MutateRequest{
		Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	got, err = eng.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != PhaseOutcomeUnknown {
		t.Fatalf("expected outcome_unknown in auto-rollback mode, got %+v err=%v", got, err)
	}
	after, _ = cs.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	if after.Spec.Template.Spec.Containers[0].Image != "app:v2" {
		t.Fatalf("auto-rollback TTL expiry must NOT blindly revert, got %s", after.Spec.Template.Spec.Containers[0].Image)
	}

	// 4. HPA blocks k8s_scale.
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Name: "api-hpa", Namespace: "demo"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "api"},
			MaxReplicas:    10,
		},
	}
	cs = newRFC6902FakeClient(dep, pod, hpa)
	eng = newTestEngine(t, cs, nil, nowFn)
	if _, err := eng.Plan(ctx, MutateRequest{Tool: ToolScale, Namespace: "demo", Deployment: "api", Args: map[string]any{"replicas": 3}}); !errors.Is(err, ErrHPAManaged) {
		t.Fatalf("expected ErrHPAManaged, got %v", err)
	}
}

func TestConfigMapCASAndTerminalImmutability(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0).UTC()
	dep, pod := makeHealthySetup("app:v1")
	cs := newRFC6902FakeClient(dep, pod)
	store := NewConfigMapStore(cs, "vtcp-state")

	sg := &Saga{
		ID:         "cas-1",
		Tool:       ToolSetImage,
		Namespace:  "demo",
		Deployment: "api",
		Phase:      PhaseApplied,
		CreatedAt:  now,
		ExpiresAt:  now.Add(5 * time.Minute),
	}
	if err := store.Create(ctx, sg); err != nil {
		t.Fatal(err)
	}
	// Two reconcilers load the same ResourceVersion.
	r1, err := store.Get(ctx, "cas-1")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := store.Get(ctx, "cas-1")
	if err != nil {
		t.Fatal(err)
	}

	r1.Phase = PhaseRolledBack
	if err := store.Update(ctx, r1); err != nil {
		t.Fatalf("first writer should succeed: %v", err)
	}

	// Second stale writer MUST fail with ErrSagaConflict (cannot overwrite rolled_back).
	r2.Phase = PhaseRollbackConflict
	if err := store.Update(ctx, r2); !errors.Is(err, ErrSagaConflict) {
		t.Fatalf("expected ErrSagaConflict on stale writer, got %v", err)
	}

	// Loaded terminal saga MUST refuse any further mutation with ErrSagaTerminal.
	r1.Phase = PhaseVerified
	if err := store.Update(ctx, r1); !errors.Is(err, ErrSagaTerminal) {
		t.Fatalf("expected ErrSagaTerminal on terminal overwrite, got %v", err)
	}

	final, _ := store.Get(ctx, "cas-1")
	if final.Phase != PhaseRolledBack {
		t.Fatalf("terminal phase overwritten: got %s", final.Phase)
	}
}

func TestPhaseAcceptedCrashRecovery(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0).UTC()
	nowFn := func() time.Time { return now }

	// Case A: annotation present -> advances to applied and verifies.
	depA, podA := makeHealthySetup("app:v2")
	depA.Annotations = map[string]string{AnnotationSaga: "acc-yes"}
	csA := newRFC6902FakeClient(depA, podA)
	engA := newTestEngine(t, csA, nil, nowFn)
	if _, err := engA.cfg.Locker.Acquire(ctx, resourceKey("demo", "api"), "acc-yes", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := engA.cfg.Store.Create(ctx, &Saga{
		ID: "acc-yes", Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		ResourceKey: resourceKey("demo", "api"), Phase: PhaseAccepted, Mode: oracles.ModeChange,
		PreReplicas: 1, TargetReplicas: 1, PreReadyReplicas: 1, PreImage: "app:v1", TargetImage: "app:v2",
		FencingToken: 1, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	gotA, err := engA.ReconcileOne(ctx, "acc-yes")
	if err != nil || gotA.Phase != PhaseVerified {
		t.Fatalf("expected applied crash recovery -> verified, got %+v err=%v", gotA, err)
	}

	// Case B: annotation absent -> forward patch never landed -> PhaseDenied, Lease released.
	depB, podB := makeHealthySetup("app:v1")
	csB := newRFC6902FakeClient(depB, podB)
	engB := newTestEngine(t, csB, nil, nowFn)
	if _, err := engB.cfg.Locker.Acquire(ctx, resourceKey("demo", "api"), "acc-no", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := engB.cfg.Store.Create(ctx, &Saga{
		ID: "acc-no", Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		ResourceKey: resourceKey("demo", "api"), Phase: PhaseAccepted, Mode: oracles.ModeChange,
		PreReplicas: 1, TargetReplicas: 1, PreReadyReplicas: 1, PreImage: "app:v1", TargetImage: "app:v2",
		FencingToken: 1, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	gotB, err := engB.ReconcileOne(ctx, "acc-no")
	if err != nil || gotB.Phase != PhaseDenied {
		t.Fatalf("expected unapplied crash recovery -> denied, got %+v err=%v", gotB, err)
	}
	if ok, _ := engB.cfg.Locker.ValidateFenceHolder(ctx, resourceKey("demo", "api"), "acc-no", 1); ok {
		t.Fatal("expected Lease released after denied crash recovery")
	}
}

func TestStaleFenceBlocksRollbackAndNonTest422IsRollbackFailed(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0).UTC()
	nowFn := func() time.Time { return now }

	// 1. Stale fencing token before rollback -> rollback_conflict, Deployment untouched.
	dep, pod := makeHealthySetup("app:v1")
	cs := newRFC6902FakeClient(dep, pod)
	eng := newTestEngine(t, cs, nil, nowFn)
	sg, err := eng.Apply(ctx, MutateRequest{
		Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Lease expires and another saga steals it with higher fencing token.
	now = now.Add(6 * time.Minute)
	eng.cfg.Locker.Now = nowFn
	if _, err := eng.cfg.Locker.Acquire(ctx, sg.ResourceKey, "thief", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	// Trigger unconfirmed deadline rollback on stale saga.
	got, err := eng.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != PhaseRollbackConflict {
		t.Fatalf("expected rollback_conflict on stale fence, got %+v err=%v", got, err)
	}
	after, _ := cs.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	if after.Spec.Template.Spec.Containers[0].Image != "app:v2" {
		t.Fatalf("stale fence MUST NOT patch Deployment, got %s", after.Spec.Template.Spec.Containers[0].Image)
	}

	// 2. Non-test HTTP 422 validation error -> rollback_failed (NOT rollback_conflict).
	dep2, pod2 := makeHealthySetup("app:v1")
	cs2 := newRFC6902FakeClient(dep2, pod2)
	eng2 := newTestEngine(t, cs2, nil, func() time.Time { return time.Unix(1700000000, 0).UTC() })
	sg2, err := eng2.Apply(ctx, MutateRequest{
		Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cs2.PrependReactor("patch", "deployments", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInvalid(schema.GroupKind{Group: "apps", Kind: "Deployment"}, "api", field.ErrorList{
			field.Invalid(field.NewPath("spec", "replicas"), -1, "must be greater than or equal to 0"),
		})
	})
	badPod := pod2.DeepCopy()
	badPod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	_, _ = cs2.CoreV1().Pods("demo").Update(ctx, badPod, metav1.UpdateOptions{})
	got2, err := eng2.ReconcileOne(ctx, sg2.ID)
	if err != nil || got2.Phase != PhaseRollbackFailed {
		t.Fatalf("expected rollback_failed on non-test 422, got %+v err=%v", got2, err)
	}
}

func TestPromBaselinePersistedAcrossControllerRestart(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0).UTC()
	var errRate float64 = 0.0
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "timestamp("):
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"%d"]}]}}`, now.Unix(), now.Unix())
		case strings.Contains(q, "5.."):
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"%f"]}]}}`, now.Unix(), errRate)
		default:
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"20"]}]}}`, now.Unix())
		}
	}))
	defer promSrv.Close()

	makeProm := func() *oracles.PromOracle {
		po, err := oracles.NewPromOracle(oracles.PromConfig{
			Endpoint:                  promSrv.URL,
			Preset:                    oracles.PresetHTTP,
			Now:                       func() time.Time { return now },
			Sleep:                     func(context.Context, time.Duration) error { return nil },
			BaselineBuckets:           3,
			BaselineStep:              time.Minute,
			Samples:                   2,
			SampleInterval:            time.Second,
			AllowInconclusiveBaseline: true,
			CheckerConfig: oracle.Config{
				EpsilonSigmas: 2.5,
				Max5xxRate:    0.05,
				PipelineLag:   0,
				Consecutive:   2,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return po
	}

	dep, pod := makeHealthySetup("app:v1")
	cs := newRFC6902FakeClient(dep, pod)
	eng1 := newTestEngineWithMode(t, cs, nil, func() time.Time { return now }, ConfirmModeRequired, makeProm())

	sg, err := eng1.Apply(ctx, MutateRequest{
		Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sg.PromBaseline == nil || len(sg.PromBaseline.Scores) != 3 {
		t.Fatalf("expected PromBaseline persisted on Saga, got %+v", sg.PromBaseline)
	}

	// Simulate controller restart: brand-new empty PromOracle + Engine, fresh telemetry past 30s pipeline lag, and 5xx spike.
	errRate = 0.50
	now = now.Add(2 * time.Minute)
	eng2 := newTestEngineWithMode(t, cs, nil, func() time.Time { return now }, ConfirmModeRequired, makeProm())
	got, err := eng2.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != PhaseRolledBack {
		t.Fatalf("expected rolled_back after restart using persisted s0 baseline, got %+v err=%v", got, err)
	}
	after, _ := cs.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	if after.Spec.Template.Spec.Containers[0].Image != "app:v1" {
		t.Fatalf("expected rollback to app:v1, got %s", after.Spec.Template.Spec.Containers[0].Image)
	}
}

func TestConfirmRequiredLifecycleAndMaxSurgePercent(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0).UTC()
	nowFn := func() time.Time { return now }

	// Prometheus returns zero traffic -> VerdictInconclusive.
	zeroPromSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(q, "timestamp(") {
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"%d"]}]}}`, now.Unix(), now.Unix())
			return
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"0"]}]}}`, now.Unix())
	}))
	defer zeroPromSrv.Close()
	makeZeroProm := func() *oracles.PromOracle {
		po, err := oracles.NewPromOracle(oracles.PromConfig{
			Endpoint: zeroPromSrv.URL, Preset: oracles.PresetHTTP,
			Now: nowFn, Sleep: func(context.Context, time.Duration) error { return nil },
			BaselineBuckets: 2, BaselineStep: time.Minute, Samples: 2, SampleInterval: time.Second,
			AllowInconclusiveBaseline: true,
			CheckerConfig:             oracle.Config{EpsilonSigmas: 2.5, Max5xxRate: 0.05, PipelineLag: 0, Consecutive: 2},
		})
		if err != nil {
			t.Fatal(err)
		}
		return po
	}

	// 1. Inconclusive -> awaiting_confirm -> deadline expires -> rolled_back.
	dep, pod := makeHealthySetup("app:v1")
	cs := newRFC6902FakeClient(dep, pod)
	eng := newTestEngineWithMode(t, cs, nil, nowFn, ConfirmModeRequired, makeZeroProm())
	sg, err := eng.Apply(ctx, MutateRequest{
		Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := eng.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != PhaseAwaitingConfirm {
		t.Fatalf("expected awaiting_confirm on inconclusive, got %+v err=%v", got, err)
	}
	now = now.Add(10 * time.Minute)
	eng.cfg.Locker.Now = nowFn
	got, err = eng.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != PhaseRolledBack {
		t.Fatalf("expected automatic rollback after unconfirmed deadline, got %+v err=%v", got, err)
	}

	// 2. Inconclusive -> awaiting_confirm -> explicit Confirm -> verified.
	now = time.Unix(1700000000, 0).UTC()
	dep2, pod2 := makeHealthySetup("app:v1")
	cs2 := newRFC6902FakeClient(dep2, pod2)
	eng2 := newTestEngineWithMode(t, cs2, nil, nowFn, ConfirmModeRequired, makeZeroProm())
	sg2, err := eng2.Apply(ctx, MutateRequest{
		Tool: ToolSetImage, Namespace: "demo", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got2, err := eng2.ReconcileOne(ctx, sg2.ID)
	if err != nil || got2.Phase != PhaseAwaitingConfirm {
		t.Fatalf("expected awaiting_confirm, got %+v err=%v", got2, err)
	}
	confirmed, err := eng2.Confirm(ctx, sg2.ID, "alice")
	if err != nil || confirmed.Phase != PhaseVerified || confirmed.ConfirmedBy != "alice" {
		t.Fatalf("expected confirmed verified by alice, got %+v err=%v", confirmed, err)
	}

	// 3. MaxSurge: "25%" on 8 replicas computes 2 (not 0 -> 1).
	dep8, _ := makeHealthySetup("app:v1")
	dep8.Spec.Replicas = int32Ptr(8)
	dep8.Status.Replicas = 8
	dep8.Status.ReadyReplicas = 8
	surge := intstr.FromString("25%")
	dep8.Spec.Strategy = appsv1.DeploymentStrategy{
		Type:          appsv1.RollingUpdateDeploymentStrategyType,
		RollingUpdate: &appsv1.RollingUpdateDeployment{MaxSurge: &surge},
	}
	cs8 := newRFC6902FakeClient(dep8)
	kh, _ := oracles.NewK8sHealth(oracles.K8sHealthConfig{Client: cs8, Sleep: func(context.Context, time.Duration) error { return nil }})
	eng8, err := NewEngine(Config{
		Client: cs8, StateNamespace: "vtcp-state", AllowedNamespaces: []string{"demo"},
		K8sOracle: kh, ScrapeInterval: 30 * time.Second, SkipDryRun: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pl, err := eng8.Plan(ctx, MutateRequest{Tool: ToolSetImage, Namespace: "demo", Deployment: "api", Args: map[string]any{"container": "web", "image": "app:v2"}})
	if err != nil {
		t.Fatal(err)
	}
	// With 8 replicas and maxSurge=2 (25%), waves=4; vs buggy IntValue()->1 (waves=8).
	wantSettle, _, _ := oracles.DynamicWindow(8, 2, 0, 30*time.Second)
	buggySettle, _, _ := oracles.DynamicWindow(8, 1, 0, 30*time.Second)
	if pl.SettleDelayS != int(wantSettle.Seconds()) || pl.SettleDelayS == int(buggySettle.Seconds()) {
		t.Fatalf("expected MaxSurge 25%% settle=%ds (not buggy %ds), got %ds", int(wantSettle.Seconds()), int(buggySettle.Seconds()), pl.SettleDelayS)
	}
}
