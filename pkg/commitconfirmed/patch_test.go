package commitconfirmed

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/kubernetes/fake"
)

func int32Ptr(v int32) *int32 { return &v }
func strPtr(s string) *string  { return &s }

func sampleDeploy() *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api",
			Namespace: "demo",
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(2),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "web",
						Image: "app:v1",
						Env: []corev1.EnvVar{
							{Name: "MODE", Value: "prod"},
							{Name: "DB_PASS", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "db"}}}},
						},
					}},
				},
			},
		},
		Status: appsv1.DeploymentStatus{Replicas: 2, ReadyReplicas: 2},
	}
}

func TestBuildSetImagePlanAndDigest(t *testing.T) {
	d := sampleDeploy()
	p, err := BuildSetImagePlan(d, "web", "app:v2")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ForwardPatch) != 3 || len(p.RollbackPatch) != 3 {
		t.Fatalf("unexpected patch lengths: fwd=%d rb=%d", len(p.ForwardPatch), len(p.RollbackPatch))
	}
	if p.ForwardPatch[1].Op != "test" || p.ForwardPatch[1].Value != "app:v1" {
		t.Fatalf("expected test precondition on old image, got %+v", p.ForwardPatch[1])
	}
	if p.RollbackPatch[1].Op != "test" || p.RollbackPatch[1].Value != "app:v2" {
		t.Fatalf("expected test precondition on new image, got %+v", p.RollbackPatch[1])
	}
	if len(p.Digest) != 64 {
		t.Fatalf("expected sha256 digest, got %q", p.Digest)
	}

	// Missing container errors.
	if _, err := BuildSetImagePlan(d, "nope", "app:v2"); !errors.Is(err, ErrInvalidArgs) {
		t.Fatalf("expected ErrInvalidArgs, got %v", err)
	}

	// Ambiguous duplicate container errors.
	d2 := sampleDeploy()
	d2.Spec.Template.Spec.Containers = append(d2.Spec.Template.Spec.Containers, corev1.Container{Name: "web", Image: "app:x"})
	if _, err := BuildSetImagePlan(d2, "web", "app:v2"); !errors.Is(err, ErrInvalidArgs) {
		t.Fatalf("expected ErrInvalidArgs for duplicate container, got %v", err)
	}
}

func TestBuildPatchEnvPlan(t *testing.T) {
	d := sampleDeploy()

	// Reject valueFrom/SecretKeyRef.
	if _, err := BuildPatchEnvPlan(d, "web", "DB_PASS", strPtr("x")); !errors.Is(err, ErrUnsafeEnvSource) {
		t.Fatalf("expected ErrUnsafeEnvSource, got %v", err)
	}

	// Replace existing literal env.
	p, err := BuildPatchEnvPlan(d, "web", "MODE", strPtr("canary"))
	if err != nil {
		t.Fatal(err)
	}
	if p.ForwardPatch[2].Value != "prod" || p.ForwardPatch[3].Value != "canary" {
		t.Fatalf("unexpected forward env patch: %+v", p.ForwardPatch)
	}
	if p.RollbackPatch[2].Value != "canary" || p.RollbackPatch[3].Value != "prod" {
		t.Fatalf("unexpected rollback env patch: %+v", p.RollbackPatch)
	}

	// Add new env to non-empty slice.
	p2, err := BuildPatchEnvPlan(d, "web", "FEATURE_X", strPtr("1"))
	if err != nil {
		t.Fatal(err)
	}
	if p2.ForwardPatch[1].Op != "add" || p2.ForwardPatch[1].Path != "/spec/template/spec/containers/0/env/2" {
		t.Fatalf("unexpected add env patch: %+v", p2.ForwardPatch)
	}
	if p2.RollbackPatch[3].Op != "remove" || p2.RollbackPatch[3].Path != "/spec/template/spec/containers/0/env/2" {
		t.Fatalf("unexpected remove rollback env patch: %+v", p2.RollbackPatch)
	}

	// Add first env when slice is empty.
	dEmpty := sampleDeploy()
	dEmpty.Spec.Template.Spec.Containers[0].Env = nil
	p3, err := BuildPatchEnvPlan(dEmpty, "web", "FIRST", strPtr("ok"))
	if err != nil {
		t.Fatal(err)
	}
	if p3.ForwardPatch[1].Path != "/spec/template/spec/containers/0/env" {
		t.Fatalf("expected slice creation patch, got %+v", p3.ForwardPatch)
	}

	// Remove existing literal env.
	p4, err := BuildPatchEnvPlan(d, "web", "MODE", nil)
	if err != nil {
		t.Fatal(err)
	}
	if p4.ForwardPatch[3].Op != "remove" || p4.RollbackPatch[1].Op != "add" {
		t.Fatalf("unexpected remove/re-add patch: fwd=%+v rb=%+v", p4.ForwardPatch, p4.RollbackPatch)
	}
}

func TestBuildScalePlanAndWithSagaAnnotation(t *testing.T) {
	d := sampleDeploy()
	p, err := BuildScalePlan(d, 4, 10)
	if err != nil {
		t.Fatal(err)
	}
	if p.PreReplicas != 2 || p.TargetReplicas != 4 {
		t.Fatalf("unexpected replicas: %+v", p)
	}
	if _, err := BuildScalePlan(d, 11, 10); !errors.Is(err, ErrInvalidArgs) {
		t.Fatalf("expected ErrInvalidArgs above maxReplicas, got %v", err)
	}

	ops := WithSagaAnnotation(d, p.ForwardPatch, "s1")
	raw, _ := json.Marshal(ops[len(ops)-1])
	if string(raw) != `{"op":"add","path":"/metadata/annotations","value":{"vtcp.io/saga":"s1"}}` {
		t.Fatalf("unexpected annotation op for empty annotations: %s", raw)
	}
	d.Annotations = map[string]string{"existing": "1"}
	ops2 := WithSagaAnnotation(d, p.ForwardPatch, "s1")
	if ops2[len(ops2)-1].Path != "/metadata/annotations/vtcp.io~1saga" {
		t.Fatalf("expected escaped RFC 6901 pointer, got %+v", ops2[len(ops2)-1])
	}
}

func TestDetectHazards(t *testing.T) {
	d := sampleDeploy()
	d.Annotations = map[string]string{
		"argocd.argoproj.io/tracking-id": "app:apps/Deployment:demo/api",
		"meta.helm.sh/release-name":      "api-chart",
	}
	d.Spec.Template.Spec.InitContainers = []corev1.Container{{Name: "migrate", Image: "migrate:v1"}}
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Name: "api-hpa", Namespace: "demo"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "api"},
			MaxReplicas:    10,
		},
	}
	cs := fake.NewSimpleClientset(d, hpa)
	haz, err := DetectHazards(context.Background(), cs, d)
	if err != nil {
		t.Fatal(err)
	}
	if !haz.HPAManaged || haz.HPAName != "api-hpa" || haz.GitOpsTool != "argocd" || haz.HelmRelease != "api-chart" || !haz.HasInitCont {
		t.Fatalf("unexpected hazards: %+v", haz)
	}
	if len(haz.Warnings) < 4 {
		t.Fatalf("expected warnings for all hazards, got %+v", haz.Warnings)
	}
}

func TestIsRollbackConflictDistinguishesTestVsValidation422(t *testing.T) {
	gk := schema.GroupKind{Group: "apps", Kind: "Deployment"}
	testErr := apierrors.NewInvalid(gk, "api", field.ErrorList{
		field.Invalid(field.NewPath("patch"), "test", "the server rejected our request: test operation failed: values do not match"),
	})
	if !IsRollbackConflict(testErr) {
		t.Fatalf("expected RFC 6902 test failure 422 to be rollback conflict: %v", testErr)
	}
	missingPathErr := apierrors.NewInvalid(gk, "api", field.ErrorList{
		field.Invalid(field.NewPath("patch"), "test", "doc is missing path: /spec/replicas"),
	})
	if !IsRollbackConflict(missingPathErr) {
		t.Fatalf("expected missing path 422 to be rollback conflict: %v", missingPathErr)
	}
	realApiserverErr := &apierrors.StatusError{
		ErrStatus: metav1.Status{
			Status:  metav1.StatusFailure,
			Code:    422,
			Reason:  metav1.StatusReasonInvalid,
			Message: "the server rejected our request due to an error in our request",
		},
	}
	if !IsRollbackConflict(realApiserverErr) {
		t.Fatalf("expected real kube-apiserver RFC 6902 test 422 to be rollback conflict: %v", realApiserverErr)
	}
	validationErr := apierrors.NewInvalid(gk, "api", field.ErrorList{
		field.Invalid(field.NewPath("spec", "replicas"), -1, "must be greater than or equal to 0"),
	})
	if IsRollbackConflict(validationErr) {
		t.Fatalf("non-test validation 422 MUST NOT be classified as rollback conflict: %v", validationErr)
	}
	if IsRollbackConflict(errors.New("network timeout")) {
		t.Fatal("network error must not be rollback conflict")
	}
}
