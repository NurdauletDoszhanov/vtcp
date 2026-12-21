package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
)

func TestWebhookNotifier(t *testing.T) {
	if _, err := NewWebhookNotifier("ftp://example.com", "", nil); err == nil {
		t.Fatal("expected invalid scheme error")
	}

	var gotAuth atomic.Value
	var gotEv atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		var ev commitconfirmed.Notification
		_ = json.NewDecoder(r.Body).Decode(&ev)
		gotEv.Store(ev)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	n, err := NewWebhookNotifier(srv.URL, "secret-tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	n.Notify(context.Background(), commitconfirmed.Notification{
		Type:      "saga.rolled_back",
		SagaID:    "s123",
		Phase:     commitconfirmed.PhaseRolledBack,
		Timestamp: time.Now().UTC(),
	})
	n.Wait()

	if auth, _ := gotAuth.Load().(string); auth != "Bearer secret-tok" {
		t.Fatalf("unexpected auth header: %q", auth)
	}
	ev, _ := gotEv.Load().(commitconfirmed.Notification)
	if ev.SagaID != "s123" || ev.Phase != commitconfirmed.PhaseRolledBack {
		t.Fatalf("unexpected notification payload: %+v", ev)
	}

	// Non-2xx returns error synchronously.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSrv.Close()
	n2, err := NewWebhookNotifier(badSrv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := n2.Send(context.Background(), commitconfirmed.Notification{SagaID: "s2"}); err == nil {
		t.Fatal("expected error on HTTP 500")
	}
}
