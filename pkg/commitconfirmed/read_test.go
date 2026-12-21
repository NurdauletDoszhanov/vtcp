package commitconfirmed

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestReaderRedactsEnvAndBlocksSecrets(t *testing.T) {
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "demo"},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(2),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "web",
						Image: "app:v1",
						Env:   []corev1.EnvVar{{Name: "API_SECRET", Value: "super-secret-value-123"}},
					}},
				},
			},
		},
	}
	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "ev1", Namespace: "demo"},
		InvolvedObject: corev1.ObjectReference{Kind: "Deployment", Name: "api"},
		Type:           corev1.EventTypeWarning,
		Reason:         "Failed",
		Message:        "auth failed with Bearer abcdefghijkl12345 and password=mysecretpass",
	}
	cs := fake.NewSimpleClientset(dep, ev)
	r := NewReader(cs, []string{"demo"})
	ctx := context.Background()

	// Secrets forbidden on List and Get.
	if _, err := r.List(ctx, "secrets", "demo"); !errors.Is(err, ErrInvalidArgs) {
		t.Fatalf("expected ErrInvalidArgs for secrets list, got %v", err)
	}
	if _, err := r.Get(ctx, "secret", "demo", "db"); !errors.Is(err, ErrInvalidArgs) {
		t.Fatalf("expected ErrInvalidArgs for secret get, got %v", err)
	}
	// Namespace isolation.
	if _, err := r.List(ctx, "deployments", "kube-system"); !errors.Is(err, ErrNamespaceDenied) {
		t.Fatalf("expected ErrNamespaceDenied, got %v", err)
	}

	got, err := r.Describe(ctx, "deployments", "demo", "api")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(got)
	text := string(raw)
	for _, leaked := range []string{"super-secret-value-123", "abcdefghijkl12345", "mysecretpass"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("secret leaked in describe output: %s", leaked)
		}
	}
	if !strings.Contains(text, "API_SECRET") || !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("expected env name and [REDACTED] marker in %s", text)
	}
}

func TestRedactSecrets(t *testing.T) {
	in := "Authorization: Bearer tok_1234567890 api_key=sk-live-secret -----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
	out := RedactSecrets(in)
	for _, leaked := range []string{"tok_1234567890", "sk-live-secret", "abc\n"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("expected %q redacted in %q", leaked, out)
		}
	}
}
