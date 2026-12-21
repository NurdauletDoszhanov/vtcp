package oracles

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/graphstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/localstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
	"github.com/NurdauletDoszhanov/vtcp/pkg/tnr"
)

type fakePSISource struct {
	mu    sync.Mutex
	calls int
	fn    func(call int, tgt oracle.PSITarget) (oracle.PSIRates, error)
}

func (f *fakePSISource) Rates(_ context.Context, tgt oracle.PSITarget) (oracle.PSIRates, error) {
	f.mu.Lock()
	f.calls++
	c := f.calls
	f.mu.Unlock()
	return f.fn(c, tgt)
}

func makeReadyPod(ns, name, uid, node string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID(uid),
			Labels:    labels,
		},
		Spec: corev1.PodSpec{
			NodeName: node,
			Containers: []corev1.Container{
				{Name: "app", Image: "nginx:1.27"},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			},
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "app", Ready: true, RestartCount: 0, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
		},
	}
}

func makeDeployment(ns, name, uid string, replicas int32, ready int32, labels map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID(uid),
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: labels},
		},
		Status: appsv1.DeploymentStatus{
			Replicas:          replicas,
			ReadyReplicas:     ready,
			AvailableReplicas: ready,
		},
	}
}

func TestNewK8sHealth_Validation(t *testing.T) {
	cs := fake.NewClientset()
	cases := []struct {
		name string
		cfg  K8sHealthConfig
	}{
		{"nil client", K8sHealthConfig{}},
		{"negative settle", K8sHealthConfig{Client: cs, SettleDelay: -time.Second}},
		{"negative interval", K8sHealthConfig{Client: cs, Interval: -time.Second}},
		{"samples 1", K8sHealthConfig{Client: cs, Samples: 1}},
		{"consecutive negative", K8sHealthConfig{Client: cs, Samples: 2, Consecutive: -1}},
		{"consecutive > samples", K8sHealthConfig{Client: cs, Samples: 2, Consecutive: 3}},
		{"mem nan", K8sHealthConfig{Client: cs, MaxMemFull: math.NaN()}},
		{"io > 1", K8sHealthConfig{Client: cs, MaxIOFull: 1.5}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewK8sHealth(tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestK8sHealth_BeforeSkipsAndValidation(t *testing.T) {
	cs := fake.NewClientset()
	h, err := NewK8sHealth(K8sHealthConfig{Client: cs})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Compensation skipped.
	if err := h.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_scale", Compensation: true}); err != nil {
		t.Fatalf("compensation before: %v", err)
	}
	// Readonly skipped even with empty ResourceKey.
	for _, ro := range []string{"k8s_get", "k8s_describe", "vtcp_plan"} {
		if err := h.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: ro}); err != nil {
			t.Fatalf("readonly %s before: %v", ro, err)
		}
	}
	// Mutating with empty ResourceKey fails closed.
	if err := h.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_scale"}); err == nil {
		t.Fatal("expected error on empty ResourceKey for mutating tool")
	}
	// Malformed or unsupported keys fail closed.
	for _, bad := range []string{"bad", "k8s/ns/services/web", "k8s/../deployments/web", "k8s/ns/deployments/Bad_Name"} {
		if err := h.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: bad}); err == nil {
			t.Fatalf("expected error for ResourceKey %q", bad)
		}
	}

	// k8s_scale requires valid replicas arg.
	lbl := map[string]string{"app": "api"}
	cs2 := fake.NewClientset(
		makeDeployment("prod", "api", "dep-1", 2, 2, lbl),
		makeReadyPod("prod", "api-1", "pod-1", "node-1", lbl),
	)
	h2, err := NewK8sHealth(K8sHealthConfig{Client: cs2})
	if err != nil {
		t.Fatal(err)
	}
	if err := h2.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_scale", ResourceKey: "k8s/prod/deployments/api"}); err == nil {
		t.Fatal("expected error when k8s_scale misses replicas arg")
	}
	if err := h2.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_scale", ResourceKey: "k8s/prod/deployments/api", Args: map[string]any{"replicas": -1}}); err == nil {
		t.Fatal("expected error on negative replicas")
	}
}

func TestK8sHealth_HealthyWorkloads(t *testing.T) {
	clk := oracle.NewFakeClock(time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC))
	lbl := map[string]string{"app": "web"}
	var nilReps *int32
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web", UID: "dep-uid"},
		Spec:       appsv1.DeploymentSpec{Replicas: nilReps, Selector: &metav1.LabelSelector{MatchLabels: lbl}},
		Status:     appsv1.DeploymentStatus{Replicas: 1, ReadyReplicas: 1},
	}
	stsReps := int32(2)
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "db", UID: "sts-uid"},
		Spec:       appsv1.StatefulSetSpec{Replicas: &stsReps, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}},
		Status:     appsv1.StatefulSetStatus{Replicas: 2, ReadyReplicas: 2},
	}
	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "agent", UID: "ds-uid"},
		Spec:       appsv1.DaemonSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "agent"}}},
		Status:     appsv1.DaemonSetStatus{DesiredNumberScheduled: 1, NumberReady: 1},
	}
	rsReps := int32(1)
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "rs-only", UID: "rs-uid"},
		Spec:       appsv1.ReplicaSetSpec{Replicas: &rsReps, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "rs"}}},
		Status:     appsv1.ReplicaSetStatus{Replicas: 1, ReadyReplicas: 1},
	}

	cs := fake.NewClientset(
		dep, makeReadyPod("prod", "web-0", "p-web", "n1", lbl),
		sts, makeReadyPod("prod", "db-0", "p-db0", "n1", map[string]string{"app": "db"}), makeReadyPod("prod", "db-1", "p-db1", "n2", map[string]string{"app": "db"}),
		ds, makeReadyPod("prod", "agent-0", "p-ds", "n1", map[string]string{"app": "agent"}),
		rs, makeReadyPod("prod", "rs-0", "p-rs", "n1", map[string]string{"app": "rs"}),
		makeReadyPod("prod", "solo", "p-solo", "n1", map[string]string{"app": "solo"}),
	)

	h, err := NewK8sHealth(K8sHealthConfig{
		Client:      cs,
		SettleDelay: 30 * time.Second,
		Interval:    10 * time.Second,
		Samples:     2,
		Consecutive: 2,
		Now:         clk.Now,
		Sleep:       func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	keys := []string{
		"k8s/prod/deployments/web",
		"k8s/prod/statefulsets/db",
		"k8s/prod/daemonsets/agent",
		"k8s/prod/replicasets/rs-only",
		"k8s/prod/pods/solo",
	}
	ctx := context.Background()
	for idx, rk := range keys {
		txID := fmt.Sprintf("tx-%d", idx)
		if err := h.Before(ctx, tnr.ExecRequest{TxID: txID, StepK: 0, Tool: "k8s_rollout_restart", ResourceKey: rk}); err != nil {
			t.Fatalf("Before(%s): %v", rk, err)
		}
		reading, err := h.Check(ctx, tnr.StepCheck{TxID: txID, StepK: 0, Tool: "k8s_rollout_restart", ResourceKey: rk})
		if err != nil {
			t.Fatalf("Check(%s): %v", rk, err)
		}
		if reading.PreMu != 0 || reading.PostMu != 0 {
			t.Fatalf("expected 0 mu for healthy %s, got %+v", rk, reading)
		}
		// Repeated check still works before Forget.
		if _, err := h.Check(ctx, tnr.StepCheck{TxID: txID, StepK: 0, Tool: "k8s_rollout_restart", ResourceKey: rk}); err != nil {
			t.Fatalf("second Check(%s): %v", rk, err)
		}
		h.Forget(txID)
		if _, err := h.Check(ctx, tnr.StepCheck{TxID: txID, StepK: 0, Tool: "k8s_rollout_restart", ResourceKey: rk}); err == nil {
			t.Fatalf("expected Check(%s) to fail closed after Forget", rk)
		}
	}
}

func TestK8sHealth_ScaleDownAndScaleUp(t *testing.T) {
	ctx := context.Background()
	lbl := map[string]string{"app": "api"}
	dep := makeDeployment("prod", "api", "dep-1", 3, 3, lbl)
	cs := fake.NewClientset(
		dep,
		makeReadyPod("prod", "api-0", "p0", "n1", lbl),
		makeReadyPod("prod", "api-1", "p1", "n1", lbl),
		makeReadyPod("prod", "api-2", "p2", "n1", lbl),
	)
	h, err := NewK8sHealth(K8sHealthConfig{
		Client: cs,
		Sleep:  func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Before(ctx, tnr.ExecRequest{
		TxID: "scale-down", StepK: 0, Tool: "k8s_scale",
		ResourceKey: "k8s/prod/deployments/api", Args: map[string]any{"replicas": 1},
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate scale down to 1 ready pod.
	one := int32(1)
	dep.Spec.Replicas = &one
	dep.Status.Replicas = 1
	dep.Status.ReadyReplicas = 1
	_, _ = cs.AppsV1().Deployments("prod").Update(ctx, dep, metav1.UpdateOptions{})
	_ = cs.CoreV1().Pods("prod").Delete(ctx, "api-1", metav1.DeleteOptions{})
	_ = cs.CoreV1().Pods("prod").Delete(ctx, "api-2", metav1.DeleteOptions{})

	reading, err := h.Check(ctx, tnr.StepCheck{TxID: "scale-down", StepK: 0, Tool: "k8s_scale", ResourceKey: "k8s/prod/deployments/api"})
	if err != nil {
		t.Fatalf("scale-down check failed: %v", err)
	}
	if reading.PreMu != 0 || reading.PostMu != 0 {
		t.Fatalf("unexpected mu: %+v", reading)
	}

	// Scale up from 0 -> 2.
	dep0 := makeDeployment("prod", "zero", "dep-0", 0, 0, map[string]string{"app": "zero"})
	cs0 := fake.NewClientset(dep0)
	h0, _ := NewK8sHealth(K8sHealthConfig{Client: cs0, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err := h0.Before(ctx, tnr.ExecRequest{
		TxID: "scale-up", StepK: 0, Tool: "k8s_scale",
		ResourceKey: "k8s/prod/deployments/zero", Args: map[string]any{"replicas": 2},
	}); err != nil {
		t.Fatal(err)
	}
	two := int32(2)
	dep0.Spec.Replicas = &two
	dep0.Status.Replicas = 2
	dep0.Status.ReadyReplicas = 2
	_, _ = cs0.AppsV1().Deployments("prod").Update(ctx, dep0, metav1.UpdateOptions{})
	_, _ = cs0.CoreV1().Pods("prod").Create(ctx, makeReadyPod("prod", "zero-0", "pz0", "n1", map[string]string{"app": "zero"}), metav1.CreateOptions{})
	_, _ = cs0.CoreV1().Pods("prod").Create(ctx, makeReadyPod("prod", "zero-1", "pz1", "n1", map[string]string{"app": "zero"}), metav1.CreateOptions{})
	if _, err := h0.Check(ctx, tnr.StepCheck{TxID: "scale-up", StepK: 0, Tool: "k8s_scale", ResourceKey: "k8s/prod/deployments/zero"}); err != nil {
		t.Fatalf("scale-up 0->2 failed: %v", err)
	}
}

func TestK8sHealth_HardRegressions(t *testing.T) {
	ctx := context.Background()
	lbl := map[string]string{"app": "api"}

	waitingReasons := []string{
		"ImagePullBackOff", "ErrImagePull", "CrashLoopBackOff",
		"CreateContainerConfigError", "InvalidImageName", "CreateContainerError", "RunContainerError",
	}
	for _, reason := range waitingReasons {
		for _, isInit := range []bool{false, true} {
			name := reason
			if isInit {
				name += "_init"
			}
			t.Run(name, func(t *testing.T) {
				pod := makeReadyPod("prod", "api-0", "p0", "n1", lbl)
				cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), pod)
				h, _ := NewK8sHealth(K8sHealthConfig{Client: cs, Sleep: func(context.Context, time.Duration) error { return nil }})
				if err := h.Before(ctx, tnr.ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_set_image", ResourceKey: "k8s/prod/deployments/api"}); err != nil {
					t.Fatal(err)
				}
				bad := corev1.ContainerStatus{
					Name:  "c",
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason, Message: "boom"}},
				}
				if isInit {
					pod.Status.InitContainerStatuses = []corev1.ContainerStatus{bad}
				} else {
					pod.Status.ContainerStatuses = []corev1.ContainerStatus{bad}
				}
				_, _ = cs.CoreV1().Pods("prod").Update(ctx, pod, metav1.UpdateOptions{})
				reading, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0})
				if err == nil || !strings.Contains(err.Error(), reason) {
					t.Fatalf("expected error mentioning %s, got %v", reason, err)
				}
				if !finiteNonNeg(reading.PreMu) || !finiteNonNeg(reading.PostMu) || reading.PostMu <= 0 {
					t.Fatalf("expected finite positive PostMu on failure, got %+v", reading)
				}
			})
		}
	}

	t.Run("pod_failed_and_evicted", func(t *testing.T) {
		for _, mut := range []func(*corev1.Pod){
			func(p *corev1.Pod) { p.Status.Phase = corev1.PodFailed },
			func(p *corev1.Pod) { p.Status.Reason = "Evicted" },
		} {
			pod := makeReadyPod("prod", "api-0", "p0", "n1", lbl)
			cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), pod)
			h, _ := NewK8sHealth(K8sHealthConfig{Client: cs, Sleep: func(context.Context, time.Duration) error { return nil }})
			_ = h.Before(ctx, tnr.ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
			mut(pod)
			_, _ = cs.CoreV1().Pods("prod").Update(ctx, pod, metav1.UpdateOptions{})
			if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err == nil {
				t.Fatal("expected failure on failed/evicted pod")
			}
		}
	})

	t.Run("terminated_exit_code_nonzero_and_oom", func(t *testing.T) {
		for _, term := range []corev1.ContainerStateTerminated{
			{Reason: "OOMKilled", ExitCode: 137},
			{Reason: "Error", ExitCode: 1},
		} {
			pod := makeReadyPod("prod", "api-0", "p0", "n1", lbl)
			cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), pod)
			h, _ := NewK8sHealth(K8sHealthConfig{Client: cs, Sleep: func(context.Context, time.Duration) error { return nil }})
			_ = h.Before(ctx, tnr.ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
			tcopy := term
			pod.Status.ContainerStatuses = []corev1.ContainerStatus{
				{Name: "app", State: corev1.ContainerState{Terminated: &tcopy}},
			}
			_, _ = cs.CoreV1().Pods("prod").Update(ctx, pod, metav1.UpdateOptions{})
			if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err == nil {
				t.Fatalf("expected failure for terminated %+v", term)
			}
		}
	})

	t.Run("restart_delta_existing_and_new_pod", func(t *testing.T) {
		pod := makeReadyPod("prod", "api-0", "p0", "n1", lbl)
		pod.Status.ContainerStatuses[0].RestartCount = 1
		cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), pod)
		h, _ := NewK8sHealth(K8sHealthConfig{Client: cs, Sleep: func(context.Context, time.Duration) error { return nil }})
		_ = h.Before(ctx, tnr.ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
		// Untouched restart count=1 passes.
		if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err != nil {
			t.Fatalf("untouched restarts should pass, got %v", err)
		}
		// Increment restart count -> fails.
		pod.Status.ContainerStatuses[0].RestartCount = 2
		_, _ = cs.CoreV1().Pods("prod").Update(ctx, pod, metav1.UpdateOptions{})
		if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err == nil {
			t.Fatal("expected failure on restart count increase")
		}
		// New pod with RestartCount > 0 -> fails.
		pod.Status.ContainerStatuses[0].RestartCount = 1
		_, _ = cs.CoreV1().Pods("prod").Update(ctx, pod, metav1.UpdateOptions{})
		newPod := makeReadyPod("prod", "api-new", "p-new", "n1", lbl)
		newPod.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "init", RestartCount: 1}}
		_, _ = cs.CoreV1().Pods("prod").Create(ctx, newPod, metav1.CreateOptions{})
		if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err == nil {
			t.Fatal("expected failure when new pod has restarts > 0")
		}
	})
}

func TestK8sHealth_OOMKilledPreExistingVsNew(t *testing.T) {
	ctx := context.Background()
	lbl := map[string]string{"app": "api"}
	t0 := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

	pod := makeReadyPod("prod", "api-0", "p0", "n1", lbl)
	pod.Status.ContainerStatuses[0].RestartCount = 1
	pod.Status.ContainerStatuses[0].LastTerminationState.Terminated = &corev1.ContainerStateTerminated{
		Reason:     "OOMKilled",
		ExitCode:   137,
		FinishedAt: metav1.NewTime(t0),
	}
	cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), pod)
	h, _ := NewK8sHealth(K8sHealthConfig{Client: cs, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err := h.Before(ctx, tnr.ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}); err != nil {
		t.Fatal(err)
	}

	// Untouched prior OOMKilled must NOT false-positive.
	if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err != nil {
		t.Fatalf("untouched prior OOMKilled should not fail: %v", err)
	}

	// Updated FinishedAt -> new OOMKilled fails closed.
	pod.Status.ContainerStatuses[0].LastTerminationState.Terminated.FinishedAt = metav1.NewTime(t0.Add(time.Minute))
	_, _ = cs.CoreV1().Pods("prod").Update(ctx, pod, metav1.UpdateOptions{})
	if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err == nil || !strings.Contains(err.Error(), "OOMKilled") {
		t.Fatalf("expected OOMKilled failure on new FinishedAt, got %v", err)
	}
}

func TestK8sHealth_WarningEventsClientSideFiltering(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	clk := oracle.NewFakeClock(t0)
	lbl := map[string]string{"app": "api"}

	dep := makeDeployment("prod", "api", "dep-uid", 1, 1, lbl)
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod", Name: "api-rs", UID: "rs-uid", Labels: lbl,
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "api", UID: "dep-uid"}},
		},
	}
	pod := makeReadyPod("prod", "api-0", "pod-uid", "n1", lbl)

	staleWarn := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "prod", Name: "ev-stale", UID: "ev-stale-uid"},
		Type:           corev1.EventTypeWarning,
		Reason:         "OldIssue",
		Message:        "predated mutation",
		Count:          1,
		LastTimestamp:  metav1.NewTime(t0.Add(-5 * time.Minute)),
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-0", Namespace: "prod"},
	}
	unrelatedWarn := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "prod", Name: "ev-other", UID: "ev-other-uid"},
		Type:           corev1.EventTypeWarning,
		Reason:         "FailedScheduling",
		Message:        "unrelated workload",
		Count:          1,
		LastTimestamp:  metav1.NewTime(t0.Add(time.Minute)),
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "other-pod", Namespace: "prod"},
	}

	cs := fake.NewClientset(dep, rs, pod, staleWarn, unrelatedWarn)
	h, _ := NewK8sHealth(K8sHealthConfig{
		Client: cs,
		Now:    clk.Now,
		Sleep:  func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil },
	})
	if err := h.Before(ctx, tnr.ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}); err != nil {
		t.Fatal(err)
	}

	// Unrelated + stale warning events must NOT trigger failure even if pod briefly unready once? Keep pod ready first.
	if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err != nil {
		t.Fatalf("unexpected error with stale/unrelated warnings: %v", err)
	}

	// New warning on owned ReplicaSet with pods STILL ready -> must NOT fail alone.
	clk.Advance(time.Minute)
	rsWarn := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "prod", Name: "ev-rs", UID: "ev-rs-uid"},
		Type:           corev1.EventTypeWarning,
		Reason:         "ScalingReplicaSet",
		Message:        "transient warning",
		Count:          1,
		EventTime:      metav1.NewMicroTime(clk.Now()),
		InvolvedObject: corev1.ObjectReference{Kind: "ReplicaSet", Name: "api-rs", Namespace: "prod"},
	}
	_, _ = cs.CoreV1().Events("prod").Create(ctx, rsWarn, metav1.CreateOptions{})
	if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err != nil {
		t.Fatalf("warning alone with ready pods should pass: %v", err)
	}

	// Now make pod unready -> warning + unreadyPods > 0 MUST fail closed quoting Reason/Message.
	pod.Status.Conditions[0].Status = corev1.ConditionFalse
	_, _ = cs.CoreV1().Pods("prod").Update(ctx, pod, metav1.UpdateOptions{})
	_, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0})
	if err == nil || !strings.Contains(err.Error(), "ScalingReplicaSet") || !strings.Contains(err.Error(), "transient warning") {
		t.Fatalf("expected warning+unready error quoting ScalingReplicaSet, got %v", err)
	}

	// Incrementing Count on a pre-existing Warning event paired with unready pod also fails closed.
	staleWarn.Count = 2
	staleWarn.Series = &corev1.EventSeries{Count: 2, LastObservedTime: metav1.NewMicroTime(clk.Now())}
	_, _ = cs.CoreV1().Events("prod").Update(ctx, staleWarn, metav1.UpdateOptions{})
	if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx", StepK: 0}); err == nil {
		t.Fatal("expected failure when pre-existing warning count increments with unready pod")
	}
}

func TestK8sHealth_ConsecutiveUnreadyAndRecovery(t *testing.T) {
	ctx := context.Background()
	lbl := map[string]string{"app": "api"}
	dep := makeDeployment("prod", "api", "d0", 2, 2, lbl)
	p0 := makeReadyPod("prod", "api-0", "p0", "n1", lbl)
	p1 := makeReadyPod("prod", "api-1", "p1", "n1", lbl)
	cs := fake.NewClientset(dep, p0, p1)

	var mu sync.Mutex
	sampleCall := 0
	h, _ := NewK8sHealth(K8sHealthConfig{
		Client:      cs,
		Samples:     2,
		Consecutive: 2,
		Sleep: func(_ context.Context, _ time.Duration) error {
			mu.Lock()
			sampleCall++
			c := sampleCall
			mu.Unlock()
			if c == 1 {
				// Recover before 2nd sample.
				dep.Status.ReadyReplicas = 2
				_, _ = cs.AppsV1().Deployments("prod").Update(ctx, dep, metav1.UpdateOptions{})
			}
			return nil
		},
	})
	_ = h.Before(ctx, tnr.ExecRequest{TxID: "rec", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
	// Drop ready to 1 before sample 0; sleep hook restores to 2 before sample 1.
	dep.Status.ReadyReplicas = 1
	_, _ = cs.AppsV1().Deployments("prod").Update(ctx, dep, metav1.UpdateOptions{})
	if _, err := h.Check(ctx, tnr.StepCheck{TxID: "rec", StepK: 0}); err != nil {
		t.Fatalf("expected recovery after 1 unready sample, got %v", err)
	}

	// Now 2 consecutive unready samples must fail closed.
	h2, _ := NewK8sHealth(K8sHealthConfig{
		Client: cs, Samples: 2, Consecutive: 2,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	dep.Status.ReadyReplicas = 2
	_, _ = cs.AppsV1().Deployments("prod").Update(ctx, dep, metav1.UpdateOptions{})
	_ = h2.Before(ctx, tnr.ExecRequest{TxID: "fail", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
	dep.Status.ReadyReplicas = 1
	_, _ = cs.AppsV1().Deployments("prod").Update(ctx, dep, metav1.UpdateOptions{})
	if _, err := h2.Check(ctx, tnr.StepCheck{TxID: "fail", StepK: 0}); err == nil {
		t.Fatal("expected failure on 2 consecutive unready samples")
	}
}

func TestK8sHealth_PSIIntegration(t *testing.T) {
	ctx := context.Background()
	lbl := map[string]string{"app": "api"}

	t.Run("prime_ignores_ErrNoPriorSample_and_cpu_some_passes", func(t *testing.T) {
		cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), makeReadyPod("prod", "api-0", "p0", "n1", lbl))
		psi := &fakePSISource{fn: func(call int, _ oracle.PSITarget) (oracle.PSIRates, error) {
			if call == 1 {
				return oracle.PSIRates{}, oracle.ErrNoPriorSample
			}
			return oracle.PSIRates{CPUSome: 0.75, MemFull: 0, IOFull: 0}, nil
		}}
		h, _ := NewK8sHealth(K8sHealthConfig{
			Client: cs, PSI: psi, StrictPSI: true,
			Sleep: func(context.Context, time.Duration) error { return nil },
		})
		if err := h.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}); err != nil {
			t.Fatalf("Before should ignore ErrNoPriorSample: %v", err)
		}
		if _, err := h.Check(ctx, tnr.StepCheck{TxID: "t1", StepK: 0}); err != nil {
			t.Fatalf("CPUSome alone should pass: %v", err)
		}
	})

	t.Run("mem_full_hard_violation", func(t *testing.T) {
		cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), makeReadyPod("prod", "api-0", "p0", "n1", lbl))
		psi := &fakePSISource{fn: func(call int, _ oracle.PSITarget) (oracle.PSIRates, error) {
			if call == 1 {
				return oracle.PSIRates{}, nil
			}
			return oracle.PSIRates{MemFull: 0.12}, nil
		}}
		h, _ := NewK8sHealth(K8sHealthConfig{
			Client: cs, PSI: psi, StrictPSI: false,
			Sleep: func(context.Context, time.Duration) error { return nil },
		})
		_ = h.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
		_, err := h.Check(ctx, tnr.StepCheck{TxID: "t1", StepK: 0})
		if !errors.Is(err, oracle.ErrHardViolation) {
			t.Fatalf("expected ErrHardViolation, got %v", err)
		}
	})

	t.Run("strict_psi_retries_once_on_ErrNoPriorSample_in_check", func(t *testing.T) {
		cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), makeReadyPod("prod", "api-0", "p0", "n1", lbl))
		psi := &fakePSISource{fn: func(call int, _ oracle.PSITarget) (oracle.PSIRates, error) {
			if call <= 2 { // call 1 in Before, call 2 first try in Check -> retry succeeds on call 3
				return oracle.PSIRates{}, oracle.ErrNoPriorSample
			}
			return oracle.PSIRates{CPUSome: 0.2}, nil
		}}
		h, _ := NewK8sHealth(K8sHealthConfig{
			Client: cs, PSI: psi, StrictPSI: true, Interval: time.Millisecond,
			Sleep: func(context.Context, time.Duration) error { return nil },
		})
		_ = h.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
		if _, err := h.Check(ctx, tnr.StepCheck{TxID: "t1", StepK: 0}); err != nil {
			t.Fatalf("expected retry on ErrNoPriorSample to succeed, got %v", err)
		}
	})

	t.Run("strict_vs_non_strict_psi_error", func(t *testing.T) {
		for _, strict := range []bool{true, false} {
			cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), makeReadyPod("prod", "api-0", "p0", "n1", lbl))
			psi := &fakePSISource{fn: func(call int, _ oracle.PSITarget) (oracle.PSIRates, error) {
				if call == 1 {
					return oracle.PSIRates{}, oracle.ErrNoPriorSample
				}
				return oracle.PSIRates{}, errors.New("kubelet unreachable")
			}}
			var logs []string
			h, _ := NewK8sHealth(K8sHealthConfig{
				Client: cs, PSI: psi, StrictPSI: strict,
				Sleep: func(context.Context, time.Duration) error { return nil },
				Logf:  func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) },
			})
			_ = h.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
			_, err := h.Check(ctx, tnr.StepCheck{TxID: "t1", StepK: 0})
			if strict && err == nil {
				t.Fatal("StrictPSI=true should fail closed on kubelet error")
			}
			if !strict {
				if err != nil {
					t.Fatalf("StrictPSI=false should gracefully degrade, got %v", err)
				}
				if len(h.PSISkips("t1", 0)) == 0 || len(logs) == 0 {
					t.Fatalf("expected skip to be recorded and logged")
				}
			}
		}
	})
}

func TestK8sHealth_ContextCancelAndConcurrencyRace(t *testing.T) {
	lbl := map[string]string{"app": "api"}
	cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), makeReadyPod("prod", "api-0", "p0", "n1", lbl))
	h, _ := NewK8sHealth(K8sHealthConfig{
		Client:      cs,
		SettleDelay: time.Second,
		Interval:    time.Millisecond,
	})

	cctx, cancel := context.WithCancel(context.Background())
	_ = h.Before(context.Background(), tnr.ExecRequest{TxID: "cancel", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
	cancel()
	if _, err := h.Check(cctx, tnr.StepCheck{TxID: "cancel", StepK: 0}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	hFast, _ := NewK8sHealth(K8sHealthConfig{
		Client: cs,
		Sleep:  func(context.Context, time.Duration) error { return nil },
	})
	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tx := fmt.Sprintf("tx-%d", id)
			req := tnr.ExecRequest{TxID: tx, StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}
			if err := hFast.Before(context.Background(), req); err != nil {
				t.Errorf("Before(%s): %v", tx, err)
				return
			}
			if _, err := hFast.Check(context.Background(), tnr.StepCheck{TxID: tx, StepK: 0}); err != nil {
				t.Errorf("Check(%s): %v", tx, err)
			}
			hFast.Forget(tx)
		}(g)
	}
	wg.Wait()
}

type tnrFakeExecutor struct {
	h      *K8sHealth
	cs     *fake.Clientset
	pod    *corev1.Pod
	calls  []tnr.ExecRequest
	mu     sync.Mutex
	curRep int32
}

func (e *tnrFakeExecutor) Execute(ctx context.Context, req tnr.ExecRequest) (tnr.Envelope, error) {
	if !req.Compensation {
		if err := e.h.Before(ctx, req); err != nil {
			return tnr.Envelope{}, err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, req)
	pre := map[string]any{"replicas": int(e.curRep)}
	if reps, ok := req.Args["replicas"].(float64); ok {
		e.curRep = int32(reps)
	}
	if req.StepK == 1 && !req.Compensation {
		// Trigger CrashLoopBackOff on step 1 forward mutation.
		e.pod.Status.ContainerStatuses[0].State = corev1.ContainerState{
			Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: "back-off"},
		}
		_, _ = e.cs.CoreV1().Pods("prod").Update(ctx, e.pod, metav1.UpdateOptions{})
	}
	if req.StepK == 1 && req.Compensation {
		e.pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
		_, _ = e.cs.CoreV1().Pods("prod").Update(ctx, e.pod, metav1.UpdateOptions{})
	}
	return tnr.Envelope{PreState: pre, Input: req.Args, Output: map[string]any{"replicas": int(e.curRep)}}, nil
}

func TestK8sHealth_TNREngineIntegration(t *testing.T) {
	ctx := context.Background()
	st, err := localstore.Open(ctx, filepath.Join(t.TempDir(), "vtcp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	lbl := map[string]string{"app": "api"}
	pod := makeReadyPod("prod", "api-0", "p0", "n1", lbl)
	cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 2, 2, lbl), pod)
	h, err := NewK8sHealth(K8sHealthConfig{
		Client: cs,
		Sleep:  func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	reg, err := tnr.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(ooc.ToolReversibility{
		ToolName:           "k8s_scale",
		Version:            "v1.0.0",
		ReversibilityClass: ooc.ReversibilityCompensable,
		RiskTier:           ooc.RiskMedium,
		InverseTool:        "k8s_scale",
		ParamMapping:       []ooc.ParamMapping{{TargetPath: "replicas", SourceJSONPath: "$.pre_state.replicas"}},
	}); err != nil {
		t.Fatal(err)
	}
	exec := &tnrFakeExecutor{h: h, cs: cs, pod: pod, curRep: 2}
	eng, err := tnr.NewEngine(tnr.Config{
		Registry: reg,
		Executor: exec,
		Locks:    st,
		WAL:      st,
		Audit:    st,
		Oracle:   h,
	})
	if err != nil {
		t.Fatal(err)
	}

	id, err := auth.FromVerifiedIdentity("spiffe://vtcp.local/ns/default/sa/agent", "spiffe://vtcp.local/ns/vtcp/sa/gateway", []string{"spiffe://vtcp.local/ns/default/sa/agent"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.Execute(ctx, tnr.Chain{
		TxID:     "tx-tnr-1",
		Identity: id,
		Calls: []tnr.ToolCall{
			{Tool: "k8s_scale", ResourceKey: "k8s/prod/deployments/api", Args: map[string]any{"replicas": float64(4)}},
			{Tool: "k8s_scale", ResourceKey: "k8s/prod/deployments/api", Args: map[string]any{"replicas": float64(6)}},
		},
	})
	if !errors.Is(err, tnr.ErrRegression) || res.State != graphstore.TxCompensated {
		t.Fatalf("expected ErrRegression + compensated, got state=%s err=%v", res.State, err)
	}
	for _, rec := range res.Records {
		if !finiteNonNeg(rec.PreMu) || !finiteNonNeg(rec.PostMu) {
			t.Fatalf("non-finite/negative audit mu: %+v", rec)
		}
	}
	h.Forget("tx-tnr-1")
}
