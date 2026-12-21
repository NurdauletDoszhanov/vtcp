package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/standalone"
)

func runCLI(args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	code := run(args, Streams{Out: &out, Err: &errs, Getenv: func(string) string { return "" }})
	return code, out.String(), errs.String()
}

func TestVersionAndHelp(t *testing.T) {
	code, out, errs := runCLI("version")
	if code != 0 || !strings.HasPrefix(out, "vtcp ") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out, errs)
	}
	code, out, _ = runCLI("--help")
	if code != 0 || !strings.Contains(out, "confirm SAGA_ID") || strings.Contains(out, "sqlite") {
		t.Fatalf("unexpected help output: code=%d out=%q", code, out)
	}
}

func TestStatusConfirmSagasApprovalsAndUsage(t *testing.T) {
	sg := &commitconfirmed.Saga{
		ID:          "abc123",
		Tool:        commitconfirmed.ToolSetImage,
		Namespace:   "demo",
		Deployment:  "api",
		Phase:       commitconfirmed.PhaseRolledBack,
		Mode:        "change",
		ConfirmMode: commitconfirmed.ConfirmModeRequired,
		Reason:      "5xx regression",
		ExpiresAt:   time.Now().Add(time.Minute).UTC(),
	}
	var gotApproval standalone.ApprovalRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sagas/abc123":
			_ = json.NewEncoder(w).Encode(sg)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sagas/abc123/confirm":
			confirmed := *sg
			confirmed.Phase = commitconfirmed.PhaseVerified
			confirmed.ConfirmedBy = "alice"
			_ = json.NewEncoder(w).Encode(&confirmed)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sagas":
			_ = json.NewEncoder(w).Encode(map[string]any{"sagas": []*commitconfirmed.Saga{sg}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/approvals":
			_ = json.NewDecoder(r.Body).Decode(&gotApproval)
			_ = json.NewEncoder(w).Encode(&commitconfirmed.ApprovalRecord{
				ID:        "app-1",
				Namespace: gotApproval.Namespace,
				OpDigest:  gotApproval.OpDigest,
				State:     gotApproval.State,
				Operator:  "alice",
				ExpiresAt: gotApproval.ExpiresAt,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/approvals":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"approvals": []*commitconfirmed.ApprovalRecord{{
					ID:        "app-1",
					Namespace: "demo",
					OpDigest:  "deadbeef",
					State:     commitconfirmed.ApprovalApproved,
					Operator:  "alice",
					ExpiresAt: time.Now().Add(time.Minute).UTC(),
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	code, out, errs := runCLI("status", "abc123", "--controller-url", srv.URL)
	if code != 0 || !strings.Contains(out, "rolled_back") {
		t.Fatalf("status failed: code=%d out=%s err=%s", code, out, errs)
	}
	code, out, errs = runCLI("confirm", "abc123", "--controller-url", srv.URL)
	if code != 0 || !strings.Contains(out, "verified") || !strings.Contains(out, "alice") {
		t.Fatalf("confirm failed: code=%d out=%s err=%s", code, out, errs)
	}
	code, out, errs = runCLI("sagas", "list", "--controller-url", srv.URL)
	if code != 0 || !strings.Contains(out, "abc123") || !strings.Contains(out, "demo/api") {
		t.Fatalf("sagas list failed: code=%d out=%s err=%s", code, out, errs)
	}
	code, out, errs = runCLI("approve", "--namespace", "demo", "--digest", "deadbeef", "--controller-url", srv.URL)
	if code != 0 || gotApproval.State != commitconfirmed.ApprovalApproved || !strings.Contains(out, "app-1") {
		t.Fatalf("approve failed: code=%d got=%+v out=%s err=%s", code, gotApproval, out, errs)
	}
	code, out, errs = runCLI("deny", "--namespace", "demo", "--digest", "deadbeef", "--controller-url", srv.URL)
	if code != 0 || gotApproval.State != commitconfirmed.ApprovalDenied {
		t.Fatalf("deny failed: code=%d got=%+v out=%s err=%s", code, gotApproval, out, errs)
	}
	code, out, errs = runCLI("approvals", "list", "--controller-url", srv.URL)
	if code != 0 || !strings.Contains(out, "app-1") || !strings.Contains(out, "deadbeef") {
		t.Fatalf("approvals list failed: code=%d out=%s err=%s", code, out, errs)
	}

	for _, bad := range [][]string{
		{},
		{"serve"},
		{"serve", "--stdio", "--http"},
		{"status"},
		{"confirm"},
		{"sagas"},
		{"approvals"},
		{"approve"},
		{"deny"},
		{"doctor", "extra"},
		{"audit", "log"},
		{"init"},
	} {
		if code, _, _ := runCLI(bad...); code != 2 {
			t.Fatalf("%v: expected exit 2, got %d", bad, code)
		}
	}
}
