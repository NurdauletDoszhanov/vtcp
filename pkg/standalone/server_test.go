package standalone

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	appsv1 "k8s.io/api/apps/v1"
	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracles"
)

func int32Ptr(v int32) *int32 { return &v }

func TestConfigFailClosedWithoutAuthAndValidatesModes(t *testing.T) {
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
	if cfg.ConfirmMode != commitconfirmed.ConfirmModeRequired {
		t.Fatalf("expected default confirm-mode %q, got %q", commitconfirmed.ConfirmModeRequired, cfg.ConfirmMode)
	}
	cfgBadMode := cfg
	cfgBadMode.ConfirmMode = "yolo"
	if err := cfgBadMode.Validate(); err == nil {
		t.Fatal("expected invalid confirm mode rejected")
	}
	cfgTR := Config{
		Mode:              ModeHTTP,
		AllowedNamespaces: []string{"demo"},
		AuthMode:          AuthTokenReview,
	}
	if err := cfgTR.Validate(); err != nil {
		t.Fatalf("expected valid tokenreview config, got %v", err)
	}
	if cfgTR.TokenAudience != DefaultTokenAudience {
		t.Fatalf("expected default token audience %q, got %q", DefaultTokenAudience, cfgTR.TokenAudience)
	}
	cfgWild := cfg
	cfgWild.AllowedNamespaces = []string{"*"}
	if err := cfgWild.Validate(); err == nil {
		t.Fatal("expected wildcard namespace rejected")
	}
}

func TestToolSchemasAreWellFormed(t *testing.T) {
	seenConfirm := false
	for _, s := range ToolSpecs() {
		if s.Name == commitconfirmed.ToolConfirm {
			seenConfirm = true
		}
		if s.InputSchema["type"] != "object" || s.InputSchema["additionalProperties"] != false {
			t.Fatalf("%s: expected closed object schema, got %+v", s.Name, s.InputSchema)
		}
		props, ok := s.InputSchema["properties"].(map[string]any)
		if !ok || len(props) == 0 {
			t.Fatalf("%s: expected non-empty properties", s.Name)
		}
		if reqs, ok := s.InputSchema["required"].([]string); ok {
			for _, r := range reqs {
				if _, exists := props[r]; !exists {
					t.Fatalf("%s: required field %q missing from properties", s.Name, r)
				}
			}
		}
	}
	if !seenConfirm {
		t.Fatal("expected vtcp_confirm tool in ToolSpecs")
	}
}

func testRuntime(t *testing.T, namespaces ...string) (*Runtime, *fake.Clientset) {
	t.Helper()
	if len(namespaces) == 0 {
		namespaces = []string{"demo"}
	}
	var objs []runtime.Object
	for _, ns := range namespaces {
		objs = append(objs, &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: ns, UID: types.UID("u-" + ns)},
			Spec: appsv1.DeploymentSpec{
				Replicas: int32Ptr(1),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api"}},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "app:v1"}}},
				},
			},
			Status: appsv1.DeploymentStatus{Replicas: 1, ReadyReplicas: 1},
		})
	}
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
		AllowedNamespaces: namespaces,
		K8sOracle:         kh,
		OverrideSettle:    &zero,
		OverrideInterval:  &zero,
		OverrideSamples:   &samples,
		SkipDryRun:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Runtime{
		Client:    cs,
		Engine:    eng,
		Reader:    commitconfirmed.NewReader(cs, namespaces),
		Approvals: commitconfirmed.NewConfigMapApprovalStore(cs, "vtcp-state"),
	}, cs
}

func TestHTTPAuthMCPAndConfirmProxy(t *testing.T) {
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

	// Remote proxy client.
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

	// MCP Streamable HTTP end-to-end status + confirm calls.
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
	cres, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      commitconfirmed.ToolConfirm,
		Arguments: map[string]any{"saga_id": sg.ID},
	})
	if err != nil || cres.IsError {
		t.Fatalf("mcp confirm call failed: err=%v res=%+v", err, cres)
	}
	st, err = rc.Status(context.Background(), sg.ID)
	if err != nil || st.Phase != commitconfirmed.PhaseVerified || st.ConfirmedBy != "alice" {
		t.Fatalf("expected verified confirmed by alice, got %+v err=%v", st, err)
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

func TestTokenReviewAudienceSARAndActorSpoofingBlocked(t *testing.T) {
	rt, cs := testRuntime(t, "demo", "other")

	var gotAudiences [][]string
	cs.PrependReactor("create", "tokenreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		tr := action.(k8stesting.CreateAction).GetObject().(*authnv1.TokenReview)
		gotAudiences = append(gotAudiences, append([]string(nil), tr.Spec.Audiences...))
		// Reject tokens unless audience "vtcp" was requested and token matches.
		if !slices.Contains(tr.Spec.Audiences, "vtcp") {
			tr.Status.Authenticated = false
			return true, tr, nil
		}
		switch tr.Spec.Token {
		case "agent-tok":
			tr.Status.Authenticated = true
			tr.Status.User = authnv1.UserInfo{
				Username: "system:serviceaccount:agents:sre-bot",
				Groups:   []string{"system:serviceaccounts"},
				Extra:    map[string]authnv1.ExtraValue{"authentication.kubernetes.io/pod-name": {"sre-bot-0"}},
			}
		case "unauth-tok":
			tr.Status.Authenticated = true
			tr.Status.User = authnv1.UserInfo{Username: "system:serviceaccount:random:pod", Groups: []string{"system:serviceaccounts"}}
		case "approver-tok":
			tr.Status.Authenticated = true
			tr.Status.User = authnv1.UserInfo{Username: "human:lead-sre", Groups: []string{"sre-leads"}}
		}
		return true, tr, nil
	})

	cs.PrependReactor("create", "subjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		sar := action.(k8stesting.CreateAction).GetObject().(*authzv1.SubjectAccessReview)
		ra := sar.Spec.ResourceAttributes
		if ra == nil || ra.Group != "vtcp.io" {
			sar.Status.Allowed = false
			return true, sar, nil
		}
		switch sar.Spec.User {
		case "system:serviceaccount:agents:sre-bot":
			// Allowed ONLY vtcp.io/sagas in namespace "demo"; NOT "other", NOT "approvals".
			sar.Status.Allowed = ra.Resource == "sagas" && ra.Namespace == "demo"
		case "human:lead-sre":
			sar.Status.Allowed = ra.Resource == "approvals" && ra.Namespace == "demo"
		default:
			sar.Status.Allowed = false
		}
		return true, sar, nil
	})

	cfg := Config{
		Mode:              ModeHTTP,
		AllowedNamespaces: []string{"demo", "other"},
		AuthMode:          AuthTokenReview,
		TokenAudience:     "vtcp",
	}
	srv, err := NewHTTPServer(cfg, rt, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path, tok, body string) *http.Response {
		var rdr *bytes.Buffer
		if body != "" {
			rdr = bytes.NewBufferString(body)
		} else {
			rdr = &bytes.Buffer{}
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return resp
	}

	// 1. Default pod token without TokenReview acceptance -> 401; verify audience="vtcp" sent.
	resp := doReq(http.MethodPost, "/v1/plan", "wrong-aud-tok", `{"tool":"k8s_set_image","namespace":"demo","deployment":"api","args":{"container":"web","image":"app:v2"}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong-audience token, got %d", resp.StatusCode)
	}
	if len(gotAudiences) == 0 || !slices.Equal(gotAudiences[0], []string{"vtcp"}) {
		t.Fatalf("TokenReview MUST bind audience=vtcp, got %v", gotAudiences)
	}

	// 2. Confused deputy: authenticated pod WITHOUT vtcp.io/sagas SAR -> 403.
	resp = doReq(http.MethodPost, "/v1/apply", "unauth-tok", `{"tool":"k8s_set_image","namespace":"demo","deployment":"api","args":{"container":"web","image":"app:v2"}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for pod lacking vtcp.io/sagas SAR, got %d", resp.StatusCode)
	}

	// 3. Cross-namespace denied: sre-bot cannot mutate "other".
	resp = doReq(http.MethodPost, "/v1/plan", "agent-tok", `{"tool":"k8s_set_image","namespace":"other","deployment":"api","args":{"container":"web","image":"app:v2"}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized namespace, got %d", resp.StatusCode)
	}

	// 4. REST Actor/Group spoofing attempt is completely ignored and overwritten with authenticated principal.
	spoofBody := `{"actor":"spoofed-admin","impersonate_groups":["system:masters"],"tool":"k8s_set_image","namespace":"demo","deployment":"api","args":{"container":"web","image":"app:v2"}}`
	resp = doReq(http.MethodPost, "/v1/apply", "agent-tok", spoofBody)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for authorized apply, got %d", resp.StatusCode)
	}
	var sg commitconfirmed.Saga
	if err := json.NewDecoder(resp.Body).Decode(&sg); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sg.Actor != "system:serviceaccount:agents:sre-bot" {
		t.Fatalf("ACTOR SPOOFING VULNERABILITY: got %q, want system:serviceaccount:agents:sre-bot", sg.Actor)
	}

	// Seed a saga in unauthorized namespace "other" and verify ListSagas filters it out and GET returns 403.
	otherSaga := &commitconfirmed.Saga{
		ID:         "other-saga",
		Tool:       commitconfirmed.ToolSetImage,
		Namespace:  "other",
		Deployment: "api",
		Phase:      commitconfirmed.PhaseApplied,
		CreatedAt:  time.Now().UTC(),
		ExpiresAt:  time.Now().Add(time.Minute).UTC(),
	}
	if err := commitconfirmed.NewConfigMapStore(cs, "vtcp-state").Create(context.Background(), otherSaga); err != nil {
		t.Fatal(err)
	}
	resp = doReq(http.MethodGet, "/v1/sagas/other-saga", "agent-tok", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for GET /v1/sagas/other-saga, got %d", resp.StatusCode)
	}
	resp = doReq(http.MethodGet, "/v1/sagas", "agent-tok", "")
	var listResp struct {
		Sagas []*commitconfirmed.Saga `json:"sagas"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&listResp)
	resp.Body.Close()
	for _, s := range listResp.Sagas {
		if s.Namespace == "other" {
			t.Fatalf("GET /v1/sagas leaked unauthorized namespace saga %+v", s)
		}
	}

	// 5. Approval RBAC separation: agent gets 403 on POST /v1/approvals; approver succeeds with Operator stamped server-side.
	approvalBody := `{"operator":"spoofed-boss","namespace":"demo","deployment":"api","op_digest":"abc","state":"approved"}`
	resp = doReq(http.MethodPost, "/v1/approvals", "agent-tok", approvalBody)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent creating approval, got %d", resp.StatusCode)
	}
	resp = doReq(http.MethodPost, "/v1/approvals", "approver-tok", approvalBody)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for approver creating approval, got %d", resp.StatusCode)
	}
	var rec commitconfirmed.ApprovalRecord
	_ = json.NewDecoder(resp.Body).Decode(&rec)
	resp.Body.Close()
	if rec.Operator != "human:lead-sre" {
		t.Fatalf("expected Operator stamped from principal, got %q", rec.Operator)
	}

	// 6. ClientFactory stamps User-Agent WITHOUT impersonation headers.
	var gotUA, gotImp string
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotImp = r.Header.Get("Impersonate-User")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"DeploymentList","apiVersion":"apps/v1","items":[]}`))
	}))
	defer probeSrv.Close()
	factory := NewClientFactory(&rest.Config{Host: probeSrv.URL})
	kcs, err := factory("vtcp-saga/abc123")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = kcs.AppsV1().Deployments("demo").List(context.Background(), metav1.ListOptions{})
	if !strings.HasPrefix(gotUA, "vtcp-saga/abc123") || gotImp != "" {
		t.Fatalf("unexpected headers: ua=%q impersonate=%q", gotUA, gotImp)
	}
}
