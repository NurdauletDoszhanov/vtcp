package chaos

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
	"sync/atomic"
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
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracles"
)

func int32Ptr(v int32) *int32 { return &v }

type spyNotifier struct {
	mu     sync.Mutex
	events []commitconfirmed.Notification
}

func (s *spyNotifier) Notify(_ context.Context, ev commitconfirmed.Notification) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *spyNotifier) phases() []commitconfirmed.SagaPhase {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]commitconfirmed.SagaPhase, 0, len(s.events))
	for _, ev := range s.events {
		out = append(out, ev.Phase)
	}
	return out
}

// newRFC6902FakeClient wraps fake.Clientset with a Deployment JSON Patch
// reactor enforcing RFC 6902 "test" preconditions (returning HTTP 422 Invalid
// on mismatch, matching Kubernetes apiserver behavior).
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
			return true, nil, apierrors.NewInvalid(
				schema.GroupKind{Group: "apps", Kind: "Deployment"},
				pa.GetName(),
				field.ErrorList{field.Invalid(field.NewPath("patch"), "decode", err.Error())},
			)
		}
		patched, err := patch.Apply(raw)
		if err != nil {
			return true, nil, apierrors.NewInvalid(
				schema.GroupKind{Group: "apps", Kind: "Deployment"},
				pa.GetName(),
				field.ErrorList{field.Invalid(field.NewPath("patch"), "test", err.Error())},
			)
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

func makeFixture(image string, replicas int32) (*appsv1.Deployment, *appsv1.ReplicaSet, *corev1.Pod) {
	ctrl := true
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "prod", UID: types.UID("dep-uid")},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(replicas),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "web",
						Image: image,
						Env: []corev1.EnvVar{
							{Name: "LOG_LEVEL", Value: "info"},
							{Name: "DB_SECRET", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "db"}}}},
						},
					}},
				},
			},
		},
		Status: appsv1.DeploymentStatus{Replicas: replicas, ReadyReplicas: replicas, AvailableReplicas: replicas},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "api-old",
			Namespace:       "prod",
			Labels:          map[string]string{"app": "api", "pod-template-hash": "old1"},
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "api", UID: types.UID("dep-uid"), Controller: &ctrl}},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-old-1",
			Namespace: "prod",
			UID:       types.UID("pod-old-1"),
			Labels:    map[string]string{"app": "api", "pod-template-hash": "old1"},
		},
		Spec: corev1.PodSpec{
			NodeName:   "node-1",
			Containers: []corev1.Container{{Name: "web", Image: image}},
		},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{Name: "web", Ready: true}},
		},
	}
	return dep, rs, pod
}

func makeEngine(t *testing.T, cs *fake.Clientset, prom *oracles.PromOracle, notif commitconfirmed.Notifier, nowFn func() time.Time) *commitconfirmed.Engine {
	t.Helper()
	return makeEngineWithMode(t, cs, prom, notif, nowFn, commitconfirmed.ConfirmModeRequired)
}

func makeEngineWithMode(t *testing.T, cs *fake.Clientset, prom *oracles.PromOracle, notif commitconfirmed.Notifier, nowFn func() time.Time, confirmMode string) *commitconfirmed.Engine {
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
	eng, err := commitconfirmed.NewEngine(commitconfirmed.Config{
		Client:            cs,
		StateNamespace:    "vtcp-state",
		AllowedNamespaces: []string{"prod"},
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

// Failure 1: Client killed mid-window -> in-cluster controller rolls back broken image and verifies recovery.
func TestFailure1_ClientKilledMidWindow(t *testing.T) {
	dep, rs, oldPod := makeFixture("app:v1", 1)
	cs := newRFC6902FakeClient(dep, rs, oldPod)
	notif := &spyNotifier{}
	eng := makeEngine(t, cs, nil, notif, nil)

	clientCtx, cancelClient := context.WithCancel(context.Background())
	sg, err := eng.Apply(clientCtx, commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:broken-500"},
	})
	if err != nil || sg.Phase != commitconfirmed.PhaseApplied {
		t.Fatalf("apply failed: sg=%+v err=%v", sg, err)
	}
	// Simulate editor/stdio client killed right after applied.
	cancelClient()

	// New ReplicaSet pod fails with ImagePullBackOff.
	ctrl := true
	newRS := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: "api-new", Namespace: "prod",
			Labels:          map[string]string{"app": "api", "pod-template-hash": "new2"},
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "api", UID: types.UID("dep-uid"), Controller: &ctrl}},
		},
	}
	badPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "api-new-1", Namespace: "prod", UID: types.UID("pod-new-1"),
			Labels: map[string]string{"app": "api", "pod-template-hash": "new2"},
		},
		Spec: corev1.PodSpec{NodeName: "node-1", Containers: []corev1.Container{{Name: "web", Image: "app:broken-500"}}},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "web",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}},
			}},
		},
	}
	_, _ = cs.AppsV1().ReplicaSets("prod").Create(context.Background(), newRS, metav1.CreateOptions{})
	_, _ = cs.CoreV1().Pods("prod").Create(context.Background(), badPod, metav1.CreateOptions{})

	// Once rollback removes the bad pod (simulated DeletionTimestamp), VerifyRecovery passes.
	cs.PrependReactor("patch", "deployments", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchAction)
		if strings.Contains(string(pa.GetPatch()), `"app:v1"`) {
			podGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}
			if obj, err := cs.Tracker().Get(podGVR, "prod", "api-new-1"); err == nil {
				p := obj.(*corev1.Pod).DeepCopy()
				now := metav1.Now()
				p.DeletionTimestamp = &now
				_ = cs.Tracker().Update(podGVR, p, "prod")
			}
		}
		return false, nil, nil // fall through to RFC 6902 reactor
	})

	// Controller reconciles on its own context.
	got, err := eng.ReconcileOne(context.Background(), sg.ID)
	if err != nil || got.Phase != commitconfirmed.PhaseRolledBack {
		t.Fatalf("expected rolled_back, got sg=%+v err=%v", got, err)
	}
	after, _ := cs.AppsV1().Deployments("prod").Get(context.Background(), "api", metav1.GetOptions{})
	if after.Spec.Template.Spec.Containers[0].Image != "app:v1" {
		t.Fatalf("expected image restored to app:v1, got %s", after.Spec.Template.Spec.Containers[0].Image)
	}
	if !strings.Contains(got.Reason, "new-rs") {
		t.Fatalf("expected new-rs attribution in reason, got %q", got.Reason)
	}
}

// Failure 2: HPA blocks k8s_scale, and concurrent replica change causes rollback_conflict.
func TestFailure2_HPABlocksScaleAndConcurrentHPAConflicts(t *testing.T) {
	ctx := context.Background()
	dep, rs, pod := makeFixture("app:v1", 2)
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Name: "api-hpa", Namespace: "prod"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "api"},
			MaxReplicas:    10,
		},
	}
	cs := newRFC6902FakeClient(dep, rs, pod, hpa)
	eng := makeEngine(t, cs, nil, nil, nil)

	if _, err := eng.Apply(ctx, commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolScale, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"replicas": 4},
	}); !errors.Is(err, commitconfirmed.ErrHPAManaged) {
		t.Fatalf("expected ErrHPAManaged, got %v", err)
	}

	// Without HPA, concurrent external replica update during window -> rollback_conflict.
	dep2, rs2, pod2 := makeFixture("app:v1", 2)
	cs2 := newRFC6902FakeClient(dep2, rs2, pod2)
	eng2 := makeEngine(t, cs2, nil, nil, nil)
	sg, err := eng2.Apply(ctx, commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolScale, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"replicas": 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := cs2.AppsV1().Deployments("prod").Get(ctx, "api", metav1.GetOptions{})
	cur.Spec.Replicas = int32Ptr(7) // external HPA/human changed replicas
	_, _ = cs2.AppsV1().Deployments("prod").Update(ctx, cur, metav1.UpdateOptions{})
	badPod := pod2.DeepCopy()
	badPod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	_, _ = cs2.CoreV1().Pods("prod").Update(ctx, badPod, metav1.UpdateOptions{})

	got, err := eng2.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != commitconfirmed.PhaseRollbackConflict {
		t.Fatalf("expected rollback_conflict, got sg=%+v err=%v", got, err)
	}
	after, _ := cs2.AppsV1().Deployments("prod").Get(ctx, "api", metav1.GetOptions{})
	if *after.Spec.Replicas != 7 {
		t.Fatalf("expected external replicas 7 preserved, got %d", *after.Spec.Replicas)
	}
}

// Failure 3: Healthy pods with zero traffic in Prometheus -> inconclusive (never verified, never rolled back).
func TestFailure3_NoTrafficIsInconclusive(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	var postPhase atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		ts := float64(now.Add(30 * time.Second).Unix())
		if strings.Contains(q, "timestamp(") {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{
				"resultType": "vector", "result": []any{map[string]any{"metric": map[string]string{}, "value": []any{ts, "1700000030"}}},
			}})
			return
		}
		if strings.Contains(q, "status=~\"5..\"") {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{
				"resultType": "vector", "result": []any{map[string]any{"metric": map[string]string{}, "value": []any{ts, "0.0"}}},
			}})
			return
		}
		if postPhase.Load() {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{
				"resultType": "vector", "result": []any{},
			}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{
			"resultType": "vector", "result": []any{map[string]any{"metric": map[string]string{}, "value": []any{ts, "10.0"}}},
		}})
	}))
	defer srv.Close()

	dep, rs, pod := makeFixture("app:v1", 1)
	cs := newRFC6902FakeClient(dep, rs, pod)
	po, err := oracles.NewPromOracle(oracles.PromConfig{
		Endpoint:                  srv.URL,
		Preset:                    oracles.PresetHTTP,
		BaselineBuckets:           2,
		Samples:                   2,
		SampleInterval:            time.Millisecond,
		CheckerConfig:             oracle.Config{PipelineLag: 0, Consecutive: 2, Max5xxRate: 0.05, EpsilonSigmas: 2.5},
		Now:                       func() time.Time { return now },
		Sleep:                     func(context.Context, time.Duration) error { return nil },
		AllowInconclusiveBaseline: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// (a) Default confirm-required mode: zero traffic -> awaiting_confirm -> deadline rolls back.
	engReq := makeEngineWithMode(t, cs, po, nil, func() time.Time { return now }, commitconfirmed.ConfirmModeRequired)
	sgReq, err := engReq.Apply(context.Background(), commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	postPhase.Store(true)
	gotReq, err := engReq.ReconcileOne(context.Background(), sgReq.ID)
	if err != nil || gotReq.Phase != commitconfirmed.PhaseAwaitingConfirm {
		t.Fatalf("expected awaiting_confirm on zero traffic in confirm-required mode, got sg=%+v err=%v", gotReq, err)
	}
	now = now.Add(10 * time.Minute)
	gotReq, err = engReq.ReconcileOne(context.Background(), sgReq.ID)
	if err != nil || gotReq.Phase != commitconfirmed.PhaseRolledBack {
		t.Fatalf("expected automatic rollback after unconfirmed deadline, got sg=%+v err=%v", gotReq, err)
	}

	// (b) Opt-in auto-rollback mode: zero traffic -> terminal inconclusive (never verified, never reverted).
	now = time.Unix(1700000000, 0).UTC()
	postPhase.Store(false)
	dep2, rs2, pod2 := makeFixture("app:v1", 1)
	cs2 := newRFC6902FakeClient(dep2, rs2, pod2)
	eng := makeEngineWithMode(t, cs2, po, nil, func() time.Time { return now }, commitconfirmed.ConfirmModeAutoRollback)
	sg, err := eng.Apply(context.Background(), commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	postPhase.Store(true)
	got, err := eng.ReconcileOne(context.Background(), sg.ID)
	if err != nil || got.Phase != commitconfirmed.PhaseInconclusive {
		t.Fatalf("expected inconclusive on zero traffic in auto-rollback mode, got sg=%+v err=%v", got, err)
	}
	after, _ := cs2.AppsV1().Deployments("prod").Get(context.Background(), "api", metav1.GetOptions{})
	if after.Spec.Template.Spec.Containers[0].Image != "app:v2" {
		t.Fatalf("inconclusive in auto-rollback mode must NOT blindly revert, got %s", after.Spec.Template.Spec.Containers[0].Image)
	}
}

// Failure 4: Concurrent deploy v2 -> v3 fails RFC 6902 test (HTTP 422) -> rollback_conflict, preserving v3.
func TestFailure4_ConcurrentDeployTriggersRollbackConflict(t *testing.T) {
	ctx := context.Background()
	dep, rs, pod := makeFixture("app:v1", 1)
	cs := newRFC6902FakeClient(dep, rs, pod)
	notif := &spyNotifier{}
	eng := makeEngine(t, cs, nil, notif, nil)

	sg, err := eng.Apply(ctx, commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := cs.AppsV1().Deployments("prod").Get(ctx, "api", metav1.GetOptions{})
	cur.Spec.Template.Spec.Containers[0].Image = "app:v3"
	_, _ = cs.AppsV1().Deployments("prod").Update(ctx, cur, metav1.UpdateOptions{})
	badPod := pod.DeepCopy()
	badPod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	_, _ = cs.CoreV1().Pods("prod").Update(ctx, badPod, metav1.UpdateOptions{})

	got, err := eng.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != commitconfirmed.PhaseRollbackConflict {
		t.Fatalf("expected rollback_conflict, got sg=%+v err=%v", got, err)
	}
	after, _ := cs.AppsV1().Deployments("prod").Get(ctx, "api", metav1.GetOptions{})
	if after.Spec.Template.Spec.Containers[0].Image != "app:v3" {
		t.Fatalf("expected app:v3 preserved, got %s", after.Spec.Template.Spec.Containers[0].Image)
	}
	if len(notif.phases()) != 1 || notif.phases()[0] != commitconfirmed.PhaseRollbackConflict {
		t.Fatalf("expected rollback_conflict notification, got %v", notif.phases())
	}
}

// Failure 5: (a) Rollback succeeds but pods remain unhealthy -> rollback_failed; (b) TTL expired -> outcome_unknown.
func TestFailure5_RollbackRecoveryFailsAndTTLExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0).UTC()
	nowFn := func() time.Time { return now }

	// (a) Rollback patch succeeds, but pod stays CrashLoopBackOff -> rollback_failed.
	dep, rs, pod := makeFixture("app:v1", 1)
	cs := newRFC6902FakeClient(dep, rs, pod)
	notif := &spyNotifier{}
	eng := makeEngine(t, cs, nil, notif, nowFn)

	sg, err := eng.Apply(ctx, commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	badPod := pod.DeepCopy()
	badPod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	_, _ = cs.CoreV1().Pods("prod").Update(ctx, badPod, metav1.UpdateOptions{})

	got, err := eng.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != commitconfirmed.PhaseRollbackFailed {
		t.Fatalf("expected rollback_failed, got sg=%+v err=%v", got, err)
	}
	if len(notif.phases()) != 1 || notif.phases()[0] != commitconfirmed.PhaseRollbackFailed {
		t.Fatalf("expected rollback_failed webhook, got %v", notif.phases())
	}

	// (b) Opt-in auto-rollback mode: controller wakes past TTL -> outcome_unknown, Deployment untouched.
	dep2, rs2, pod2 := makeFixture("app:v1", 1)
	cs2 := newRFC6902FakeClient(dep2, rs2, pod2)
	notif2 := &spyNotifier{}
	eng2 := makeEngineWithMode(t, cs2, nil, notif2, nowFn, commitconfirmed.ConfirmModeAutoRollback)
	sg2, err := eng2.Apply(ctx, commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	got2, err := eng2.ReconcileOne(ctx, sg2.ID)
	if err != nil || got2.Phase != commitconfirmed.PhaseOutcomeUnknown {
		t.Fatalf("expected outcome_unknown, got sg=%+v err=%v", got2, err)
	}
	after, _ := cs2.AppsV1().Deployments("prod").Get(ctx, "api", metav1.GetOptions{})
	if after.Spec.Template.Spec.Containers[0].Image != "app:v2" {
		t.Fatalf("expected Deployment untouched after TTL expiry, got %s", after.Spec.Template.Spec.Containers[0].Image)
	}
	if len(notif2.phases()) != 1 || notif2.phases()[0] != commitconfirmed.PhaseOutcomeUnknown {
		t.Fatalf("expected outcome_unknown webhook, got %v", notif2.phases())
	}
}

func TestCooldownBlocksRetryLoop(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0).UTC()
	dep, rs, pod := makeFixture("app:v1", 1)
	cs := newRFC6902FakeClient(dep, rs, pod)
	eng := makeEngine(t, cs, nil, nil, func() time.Time { return now })

	sg, err := eng.Apply(ctx, commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Trigger rollback_failed (also starts cooldown).
	badPod := pod.DeepCopy()
	badPod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	_, _ = cs.CoreV1().Pods("prod").Update(ctx, badPod, metav1.UpdateOptions{})
	if _, err := eng.ReconcileOne(ctx, sg.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := eng.Apply(ctx, commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	}); !errors.Is(err, commitconfirmed.ErrCooldownActive) {
		t.Fatalf("expected ErrCooldownActive, got %v", err)
	}
}

func TestSecretAndEnvRedaction(t *testing.T) {
	ctx := context.Background()
	dep, rs, pod := makeFixture("app:v1", 1)
	dep.Spec.Template.Spec.Containers[0].Env = append(dep.Spec.Template.Spec.Containers[0].Env,
		corev1.EnvVar{Name: "API_TOKEN", Value: "plain-secret-xyz"},
	)
	cs := newRFC6902FakeClient(dep, rs, pod)
	eng := makeEngine(t, cs, nil, nil, nil)
	reader := commitconfirmed.NewReader(cs, []string{"prod"})

	if _, err := reader.List(ctx, "secrets", "prod"); !errors.Is(err, commitconfirmed.ErrInvalidArgs) {
		t.Fatalf("secrets list must fail, got %v", err)
	}
	if _, err := reader.Get(ctx, "secret", "prod", "db"); !errors.Is(err, commitconfirmed.ErrInvalidArgs) {
		t.Fatalf("secret get must fail, got %v", err)
	}
	got, err := reader.Describe(ctx, "deployments", "prod", "api")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "plain-secret-xyz") {
		t.Fatalf("env value leaked in describe: %s", raw)
	}
	if red := commitconfirmed.RedactSecrets("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 password=topsecret"); strings.Contains(red, "eyJhbGciOiJIUzI1NiJ9") || strings.Contains(red, "topsecret") {
		t.Fatalf("log secret redaction failed: %q", red)
	}
	if _, err := eng.Plan(ctx, commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolPatchEnv, Namespace: "prod", Deployment: "api",
		Args: map[string]any{"container": "web", "name": "DB_SECRET", "value": "overwrite"},
	}); !errors.Is(err, commitconfirmed.ErrUnsafeEnvSource) {
		t.Fatalf("expected ErrUnsafeEnvSource, got %v", err)
	}
}
