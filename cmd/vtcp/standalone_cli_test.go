package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/localstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

func TestInitAndSQLiteAuditCommands(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vtcp-home")
	code, out, errs := runCLI("init", "--dir", dir)
	if code != 0 || !strings.Contains(out, "state.db") || !strings.Contains(out, "mcpServers") {
		t.Fatalf("init failed: code=%d out=%s err=%s", code, out, errs)
	}
	for _, rel := range []string{"state.db", "config.yaml", "pki"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Fatalf("expected %s created: %v", rel, err)
		}
	}

	dbPath := filepath.Join(dir, "state.db")
	st, err := localstore.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Append(context.Background(), ooc.AuditRecord{
		TxID:               "tx-1",
		StepK:              0,
		SpiffeID:           "spiffe://local.vtcp/ns/default/sa/vtcp",
		ActorChain:         []string{"spiffe://local.vtcp/ns/default/sa/vtcp"},
		Audience:           "spiffe://local.vtcp/ns/default/sa/vtcp",
		ToolName:           "k8s_set_image",
		ReversibilityClass: ooc.ReversibilityCompensable,
		Outcome:            ooc.OutcomeCommitted,
	})
	_ = st.Close()
	if err != nil {
		t.Fatal(err)
	}

	code, out, errs = runCLI("audit", "log", "--state", "sqlite://"+dbPath)
	if code != 0 || !strings.Contains(out, "k8s_set_image") || !strings.Contains(out, "tx-1") {
		t.Fatalf("audit log failed: code=%d out=%s err=%s", code, out, errs)
	}

	exportPath := filepath.Join(dir, "export.json")
	code, out, errs = runCLI("audit", "export", "--state", "sqlite://"+dbPath, "--out", exportPath)
	if code != 0 || !strings.Contains(out, "exported 1 record(s)") {
		t.Fatalf("audit export sqlite failed: code=%d out=%s err=%s", code, out, errs)
	}
}

func TestStatusSagasAndDenyUsage(t *testing.T) {
	sg := &commitconfirmed.Saga{
		ID:         "abc123",
		Tool:       commitconfirmed.ToolSetImage,
		Namespace:  "demo",
		Deployment: "api",
		Phase:      commitconfirmed.PhaseRolledBack,
		Mode:       "change",
		Reason:     "5xx regression",
		ExpiresAt:  time.Now().Add(time.Minute).UTC(),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sagas/abc123":
			_ = json.NewEncoder(w).Encode(sg)
		case "/v1/sagas":
			_ = json.NewEncoder(w).Encode(map[string]any{"sagas": []*commitconfirmed.Saga{sg}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	code, out, errs := runCLI("status", "abc123", "--controller-url", srv.URL)
	if code != 0 || !strings.Contains(out, "rolled_back") {
		t.Fatalf("status failed: code=%d out=%s err=%s", code, out, errs)
	}
	code, out, errs = runCLI("sagas", "list", "--controller-url", srv.URL)
	if code != 0 || !strings.Contains(out, "abc123") || !strings.Contains(out, "demo/api") {
		t.Fatalf("sagas list failed: code=%d out=%s err=%s", code, out, errs)
	}

	// Usage validation.
	for _, bad := range [][]string{
		{"serve"},
		{"serve", "--stdio", "--http"},
		{"status"},
		{"sagas"},
		{"deny"},
		{"doctor", "extra"},
	} {
		if code, _, _ := runCLI(bad...); code != 2 {
			t.Fatalf("%v: expected exit 2, got %d", bad, code)
		}
	}
}
