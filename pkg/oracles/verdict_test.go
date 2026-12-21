package oracles

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
	"github.com/NurdauletDoszhanov/vtcp/pkg/tnr"
)

func int32Ptr(v int32) *int32 { return &v }

func makeDeploy(ns, name string, replicas, ready int32, image string, annotations map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   ns,
			UID:         types.UID("uid-" + name),
			Annotations: annotations,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(replicas),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": name}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "web", Image: image}},
				},
			},
		},
		Status: appsv1.DeploymentStatus{
			Replicas:          replicas,
			ReadyReplicas:     ready,
			AvailableReplicas: ready,
		},
	}
}

func makeRS(ns, name, deployName, deployUID, hash string) *appsv1.ReplicaSet {
	ctrl := true
	return &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			Labels:    map[string]string{"app": deployName, "pod-template-hash": hash},
			OwnerReferences: []metav1.OwnerReference{{
				Kind:       "Deployment",
				Name:       deployName,
				UID:        types.UID(deployUID),
				Controller: &ctrl,
			}},
		},
	}
}

func makePod(ns, name, app, hash string, ready bool, waitReason string) *corev1.Pod {
	condStatus := corev1.ConditionFalse
	if ready {
		condStatus = corev1.ConditionTrue
	}
	cs := corev1.ContainerStatus{Name: "web", Ready: ready}
	if waitReason != "" {
		cs.State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: waitReason, Message: "simulated " + waitReason}}
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			UID:       types.UID("uid-" + name),
			Labels:    map[string]string{"app": app, "pod-template-hash": hash},
		},
		Spec: corev1.PodSpec{
			NodeName:   "node-1",
			Containers: []corev1.Container{{Name: "web", Image: "app:v1"}},
		},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: condStatus}},
			ContainerStatuses: []corev1.ContainerStatus{cs},
		},
	}
}

func TestDynamicWindowAndAnalysisPolicy(t *testing.T) {
	settle, interval, samples := DynamicWindow(2, 1, 5, 30*time.Second)
	if settle < 30*time.Second || interval != 30*time.Second || samples != 3 {
		t.Fatalf("unexpected window: settle=%v interval=%v samples=%d", settle, interval, samples)
	}
	settle, interval, samples = DynamicWindow(10, 1, 0, 2*time.Second)
	if settle != 60*time.Second || interval != 5*time.Second || samples != 3 {
		t.Fatalf("unexpected clamped window: settle=%v interval=%v samples=%d", settle, interval, samples)
	}

	p := DefaultAnalysisPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("default policy invalid: %v", err)
	}
	bad := p
	bad.SuccessMaxErrorRate = 1.5
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for rate > 1")
	}
	bad2 := p
	bad2.InconclusiveAction = "verified"
	if err := bad2.Validate(); err == nil {
		t.Fatal("expected error for invalid inconclusive_action")
	}
}

func TestK8sHealthEvaluateChangeAndNewRSAttribution(t *testing.T) {
	dep := makeDeploy("demo", "api", 2, 2, "app:v1", nil)
	oldRS := makeRS("demo", "api-old", "api", "uid-api", "old1")
	p1 := makePod("demo", "api-old-1", "api", "old1", true, "")
	p2 := makePod("demo", "api-old-2", "api", "old1", true, "")
	cs := fake.NewSimpleClientset(dep, oldRS, p1, p2)

	h, err := NewK8sHealth(K8sHealthConfig{
		Client:      cs,
		SettleDelay: 0,
		Interval:    time.Millisecond,
		Samples:     2,
		Consecutive: 2,
		Sleep:       func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	req := tnr.ExecRequest{TxID: "tx-1", StepK: 0, Tool: "k8s_set_image", ResourceKey: "k8s/demo/deployments/api"}
	if err := h.Before(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	// Healthy change.
	v, err := h.Evaluate(context.Background(), tnr.StepCheck{TxID: "tx-1", StepK: 0}, EvalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != VerdictVerified || v.Mode != ModeChange {
		t.Fatalf("expected verified change, got %+v", v)
	}

	// Add broken pod from a new ReplicaSet.
	newRS := makeRS("demo", "api-new", "api", "uid-api", "new2")
	newPod := makePod("demo", "api-new-1", "api", "new2", false, "ImagePullBackOff")
	if _, err := cs.AppsV1().ReplicaSets("demo").Create(context.Background(), newRS, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Pods("demo").Create(context.Background(), newPod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	v, err = h.Evaluate(context.Background(), tnr.StepCheck{TxID: "tx-1", StepK: 0}, EvalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != VerdictRegressed || v.Mode != ModeChange || !strings.Contains(v.Reason, "new-rs") {
		t.Fatalf("expected regressed with new-rs attribution, got %+v", v)
	}
}

func TestK8sHealthEvaluateRemediationModes(t *testing.T) {
	ctx := context.Background()
	setup := func() (*fake.Clientset, *K8sHealth) {
		dep := makeDeploy("demo", "api", 2, 1, "app:broken", nil)
		oldRS := makeRS("demo", "api-old", "api", "uid-api", "old1")
		p1 := makePod("demo", "api-old-1", "api", "old1", true, "")
		p2 := makePod("demo", "api-old-2", "api", "old1", false, "CrashLoopBackOff")
		cs := fake.NewSimpleClientset(dep, oldRS, p1, p2)
		h, err := NewK8sHealth(K8sHealthConfig{
			Client: cs, SettleDelay: 0, Interval: time.Millisecond, Samples: 2, Consecutive: 2,
			Sleep: func(context.Context, time.Duration) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Before(ctx, tnr.ExecRequest{TxID: "rem", StepK: 0, Tool: "k8s_set_image", ResourceKey: "k8s/demo/deployments/api"}); err != nil {
			t.Fatal(err)
		}
		return cs, h
	}

	// Unchanged degraded -> inconclusive.
	_, h := setup()
	v, err := h.Evaluate(ctx, tnr.StepCheck{TxID: "rem", StepK: 0}, EvalOptions{})
	if err != nil || v.Status != VerdictInconclusive || v.Mode != ModeRemediation {
		t.Fatalf("unchanged remediation: err=%v v=%+v", err, v)
	}

	// Improved -> verified.
	cs, h := setup()
	dep, _ := cs.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	dep.Status.ReadyReplicas = 2
	_, _ = cs.AppsV1().Deployments("demo").Update(ctx, dep, metav1.UpdateOptions{})
	p2 := makePod("demo", "api-old-2", "api", "old1", true, "")
	_, _ = cs.CoreV1().Pods("demo").Update(ctx, p2, metav1.UpdateOptions{})
	v, err = h.Evaluate(ctx, tnr.StepCheck{TxID: "rem", StepK: 0}, EvalOptions{})
	if err != nil || v.Status != VerdictVerified || v.Mode != ModeRemediation {
		t.Fatalf("improved remediation: err=%v v=%+v", err, v)
	}

	// Worsened -> regressed.
	cs, h = setup()
	dep, _ = cs.AppsV1().Deployments("demo").Get(ctx, "api", metav1.GetOptions{})
	dep.Status.ReadyReplicas = 0
	_, _ = cs.AppsV1().Deployments("demo").Update(ctx, dep, metav1.UpdateOptions{})
	v, err = h.Evaluate(ctx, tnr.StepCheck{TxID: "rem", StepK: 0}, EvalOptions{})
	if err != nil || v.Status != VerdictRegressed || v.Mode != ModeRemediation {
		t.Fatalf("worsened remediation: err=%v v=%+v", err, v)
	}
}

func TestK8sHealthVerifyRecovery(t *testing.T) {
	dep := makeDeploy("demo", "api", 2, 2, "app:v1", nil)
	p1 := makePod("demo", "api-1", "api", "old", true, "")
	cs := fake.NewSimpleClientset(dep, p1)
	h, err := NewK8sHealth(K8sHealthConfig{
		Client: cs, SettleDelay: 0, Interval: time.Millisecond, Samples: 2, Consecutive: 2,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	zero := time.Duration(0)
	v, err := h.VerifyRecovery(context.Background(), "demo", "api", 2, "app:v1", EvalOptions{OverrideSettle: &zero})
	if err != nil || v.Status != VerdictVerified {
		t.Fatalf("expected recovery verified, got err=%v v=%+v", err, v)
	}

	// Break pod -> recovery fails.
	bad := makePod("demo", "api-2", "api", "old", false, "CrashLoopBackOff")
	_, _ = cs.CoreV1().Pods("demo").Create(context.Background(), bad, metav1.CreateOptions{})
	v, err = h.VerifyRecovery(context.Background(), "demo", "api", 2, "app:v1", EvalOptions{OverrideSettle: &zero})
	if err != nil || v.Status != VerdictRegressed {
		t.Fatalf("expected recovery regressed, got err=%v v=%+v", err, v)
	}
}

func promVector(ts float64, val string) map[string]any {
	return map[string]any{
		"status": "success",
		"data": map[string]any{
			"resultType": "vector",
			"result":     []any{map[string]any{"metric": map[string]string{}, "value": []any{ts, val}}},
		},
	}
}

func promEmpty() map[string]any {
	return map[string]any{
		"status": "success",
		"data":   map[string]any{"resultType": "vector", "result": []any{}},
	}
}

func TestPromOracleEvaluateInconclusiveRegressedAndOverrides(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	var mode atomic.Int32 // 0=healthy, 1=zero-traffic, 2=5xx-spike
	var sawOverride atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		if strings.Contains(q, "custom_err_metric") {
			sawOverride.Store(true)
		}
		ts := float64(now.Add(60 * time.Second).Unix())
		var resp map[string]any
		switch {
		case strings.Contains(q, "timestamp("):
			resp = promVector(ts, "1700000060")
		case strings.Contains(q, "status=~\"5..\"") || strings.Contains(q, "custom_err_metric"):
			if mode.Load() == 2 {
				resp = promVector(ts, "0.5")
			} else {
				resp = promVector(ts, "0.0")
			}
		default: // traffic
			if mode.Load() == 1 {
				resp = promEmpty()
			} else {
				resp = promVector(ts, "10.0")
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	dep := makeDeploy("demo", "api", 2, 2, "app:v1", map[string]string{
		AnnotationPromQLErrorRate: `custom_err_metric{ns="{{.Namespace}}"}`,
	})
	p1 := makePod("demo", "api-1", "api", "h1", true, "")
	p2 := makePod("demo", "api-2", "api", "h1", true, "")
	cs := fake.NewSimpleClientset(dep, p1, p2)

	po, err := NewPromOracle(PromConfig{
		Endpoint:                  srv.URL,
		Preset:                    PresetHTTP,
		BaselineBuckets:           2,
		Samples:                   2,
		SampleInterval:            time.Millisecond,
		CheckerConfig:             oracle.Config{PipelineLag: 0, Consecutive: 2, Max5xxRate: 0.05, EpsilonSigmas: 2.5},
		Now:                       func() time.Time { return now },
		Sleep:                     func(context.Context, time.Duration) error { return nil },
		QueryOverrides:            DeploymentAnnotationQueryOverrides(cs),
		AllowInconclusiveBaseline: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := tnr.ExecRequest{TxID: "p1", StepK: 0, Tool: "k8s_set_image", ResourceKey: "k8s/demo/deployments/api"}
	if err := po.Before(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if !sawOverride.Load() {
		t.Fatal("expected Deployment annotation PromQL override to be executed")
	}
	po.After("p1", 0, now)

	// Zero traffic -> inconclusive (never verified).
	mode.Store(1)
	v, err := po.Evaluate(context.Background(), tnr.StepCheck{TxID: "p1", StepK: 0}, EvalOptions{})
	if err != nil || v.Status != VerdictInconclusive {
		t.Fatalf("expected inconclusive on zero traffic, got err=%v v=%+v", err, v)
	}

	// 5xx spike -> regressed.
	mode.Store(2)
	v, err = po.Evaluate(context.Background(), tnr.StepCheck{TxID: "p1", StepK: 0}, EvalOptions{})
	if err != nil || v.Status != VerdictRegressed {
		t.Fatalf("expected regressed on 5xx spike, got err=%v v=%+v", err, v)
	}

	// Composite precedence: K8s verified + Prometheus inconclusive => inconclusive.
	mode.Store(1)
	kh, err := NewK8sHealth(K8sHealthConfig{
		Client: cs, SettleDelay: 0, Interval: time.Millisecond, Samples: 2, Consecutive: 2,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	comp, err := NewComposite(kh, po)
	if err != nil {
		t.Fatal(err)
	}
	req2 := tnr.ExecRequest{TxID: "c1", StepK: 0, Tool: "k8s_set_image", ResourceKey: "k8s/demo/deployments/api"}
	if err := comp.Before(context.Background(), req2); err != nil {
		t.Fatal(err)
	}
	comp.After("c1", 0, now)
	v, err = comp.Evaluate(context.Background(), tnr.StepCheck{TxID: "c1", StepK: 0}, EvalOptions{})
	if err != nil || v.Status != VerdictInconclusive {
		t.Fatalf("expected composite inconclusive, got err=%v v=%+v", err, v)
	}
}
