package commitconfirmed

import (
	"context"
	"encoding/json"
	"errors"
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
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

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
	kh, err := oracles.NewK8sHealth(oracles.K8sHealthConfig{
		Client: cs, SettleDelay: 0, Interval: time.Millisecond, Samples: 2, Consecutive: 2,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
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
		Notifier:          notif,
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
	// Simulate concurrent human edit to app:v3 AND broken pod.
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

	// 3. TTL expiry -> outcome_unknown, Deployment untouched.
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
	now = now.Add(10 * time.Minute)
	got, err = eng.ReconcileOne(ctx, sg.ID)
	if err != nil || got.Phase != PhaseOutcomeUnknown {
		t.Fatalf("expected outcome_unknown, got %+v err=%v", got, err)
	}
	after, _ = cs.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	if after.Spec.Template.Spec.Containers[0].Image != "app:v2" {
		t.Fatalf("TTL expiry must NOT blindly revert, got %s", after.Spec.Template.Spec.Containers[0].Image)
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
