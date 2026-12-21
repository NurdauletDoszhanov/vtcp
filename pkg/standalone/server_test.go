package standalone

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/santhosh-tekuri/jsonschema/v6"
	appsv1 "k8s.io/api/apps/v1"
	authnv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracles"
)

func int32Ptr(v int32) *int32 { return &v }

func TestConfigFailClosedWithoutAuth(t *testing.T) {
	cfg := Config{
		Mode:              ModeHTTP,
		AllowedNamespaces: []string{"demo"},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected HTTP mode without AuthMode to fail closed")
	}
	cfg.AuthMode = AuthBearer
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected bearer mode without token hashes to fail")
	}
	cfg.BearerTokenHashes = map[string]Principal{HashBearerToken("tok"): {User: "alice"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
	cfgWild := cfg
	cfgWild.AllowedNamespaces = []string{"*"}
	if err := cfgWild.Validate(); err == nil {
		t.Fatal("expected wildcard namespace rejected")
	}
}

func TestToolSchemasAreValidJSONSchema(t *testing.T) {
	for _, s := range ToolSpecs() {
		raw, err := json.Marshal(s.InputSchema)
		if err != nil {
			t.Fatalf("%s: marshal: %v", s.Name, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		c := jsonschema.NewCompiler()
		c.DefaultDraft(jsonschema.Draft2020)
		if err := c.AddResource("tool.json", doc); err != nil {
			t.Fatalf("%s: add: %v", s.Name, err)
		}
		if _, err := c.Compile("tool.json"); err != nil {
			t.Fatalf("%s: compile: %v\n%s", s.Name, err, raw)
		}
	}
}

func testRuntime(t *testing.T) (*Runtime, *fake.Clientset) {
	t.Helper()
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "demo", UID: types.UID("u1")},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(1),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "app:v1"}}},
			},
		},
		Status: appsv1.DeploymentStatus{Replicas: 1, ReadyReplicas: 1},
	}
	cs := fake.NewSimpleClientset(dep)
	kh, err := oracles.NewK8sHealth(oracles.K8sHealthConfig{
		Client: cs, SettleDelay: 0, Interval: time.Millisecond, Samples: 2, Consecutive: 2,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	zero := time.Duration(0)
	samples := 2
	eng, err := commitconfirmed.NewEngine(commitconfirmed.Config{
		Client:            cs,
		StateNamespace:    "vtcp-state",
		AllowedNamespaces: []string{"demo"},
		K8sOracle:         kh,
		OverrideSettle:    &zero,
		OverrideInterval:  &zero,
		OverrideSamples:   &samples,
		SkipDryRun:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Runtime{Client: cs, Engine: eng, Reader: commitconfirmed.NewReader(cs, []string{"demo"})}, cs
}

func TestHTTPAuthMCPAndRemoteProxy(t *testing.T) {
	rt, _ := testRuntime(t)
	tok := "secret-bearer-token-123"
	cfg := Config{
		Mode:              ModeHTTP,
		AllowedNamespaces: []string{"demo"},
		AuthMode:          AuthBearer,
		BearerTokenHashes: map[string]Principal{HashBearerToken(tok): {User: "alice", Groups: []string{"sre"}}},
	}
	srv, err := NewHTTPServer(cfg, rt, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Unauthenticated /healthz -> 200.
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Unauthenticated /v1/sagas -> 401.
	resp, err = http.Get(ts.URL + "/v1/sagas")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %v err=%v", resp, err)
	}
	resp.Body.Close()

	// Remote proxy client (used by --stdio --controller-url).
	rc, err := NewRemoteClient(ts.URL, tok)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := rc.Plan(context.Background(), commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "demo", Deployment: "api",
		Args: map[string]any{"container": "web", "image": "app:v2"},
	})
	if err != nil || pl.Digest == "" {
		t.Fatalf("remote plan failed: pl=%+v err=%v", pl, err)
	}
	sg, err := rc.Apply(context.Background(), commitconfirmed.MutateRequest{
		Tool: commitconfirmed.ToolSetImage, Namespace: "demo", Deployment: "api",
		Args:           map[string]any{"container": "web", "image": "app:v2"},
		ExpectedDigest: pl.Digest,
	})
	if err != nil || sg.Phase != commitconfirmed.PhaseApplied {
		t.Fatalf("remote apply failed: sg=%+v err=%v", sg, err)
	}
	st, err := rc.Status(context.Background(), sg.ID)
	if err != nil || st.ID != sg.ID || st.Actor != "alice" {
		t.Fatalf("remote status unexpected: st=%+v err=%v", st, err)
	}

	// MCP Streamable HTTP end-to-end call.
	hc := &http.Client{Transport: bearerRT{base: http.DefaultTransport, tok: tok}}
	cl := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "v0"}, nil)
	cs, err := cl.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", HTTPClient: hc, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      commitconfirmed.ToolStatus,
		Arguments: map[string]any{"saga_id": sg.ID},
	})
	if err != nil || res.IsError {
		t.Fatalf("mcp status call failed: err=%v res=%+v", err, res)
	}
}

type bearerRT struct {
	base http.RoundTripper
	tok  string
}

func (b bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.tok)
	return b.base.RoundTrip(r)
}

func TestTokenReviewAuthAndImpersonationFactory(t *testing.T) {
	rt, cs := testRuntime(t)
	cs.PrependReactor("create", "tokenreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		tr := action.(k8stesting.CreateAction).GetObject().(*authnv1.TokenReview)
		if tr.Spec.Token == "good-k8s-tok" {
			tr.Status.Authenticated = true
			tr.Status.User = authnv1.UserInfo{Username: "system:serviceaccount:agents:sre", Groups: []string{"system:authenticated"}}
		}
		return true, tr, nil
	})
	cfg := Config{
		Mode:              ModeHTTP,
		AllowedNamespaces: []string{"demo"},
		AuthMode:          AuthTokenReview,
		Impersonate:       true,
	}
	srv, err := NewHTTPServer(cfg, rt, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	reqGood, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/sagas", nil)
	reqGood.Header.Set("Authorization", "Bearer good-k8s-tok")
	resp, err := http.DefaultClient.Do(reqGood)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid tokenreview, got %v err=%v", resp, err)
	}
	resp.Body.Close()

	reqBad, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/sagas", nil)
	reqBad.Header.Set("Authorization", "Bearer bad-tok")
	resp, err = http.DefaultClient.Do(reqBad)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for rejected tokenreview, got %v err=%v", resp, err)
	}
	resp.Body.Close()

	// Verify ClientFactory sends Impersonate-User / Impersonate-Group and User-Agent headers.
	var gotUA, gotImpUser, gotImpGroup string
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotImpUser = r.Header.Get("Impersonate-User")
		gotImpGroup = r.Header.Get("Impersonate-Group")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"DeploymentList","apiVersion":"apps/v1","items":[]}`))
	}))
	defer probeSrv.Close()

	factory := NewClientFactory(&rest.Config{Host: probeSrv.URL}, true)
	kcs, err := factory("vtcp-saga/abc123", "alice", []string{"sre"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = kcs.AppsV1().Deployments("demo").List(context.Background(), metav1.ListOptions{})
	if !strings.HasPrefix(gotUA, "vtcp-saga/abc123") || gotImpUser != "alice" || gotImpGroup != "sre" {
		t.Fatalf("unexpected headers: ua=%q user=%q group=%q", gotUA, gotImpUser, gotImpGroup)
	}
}
