// Package notify provides non-blocking webhook notification delivery for
// commit-confirmed approval requests and terminal saga incidents.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
)

const defaultTimeout = 5 * time.Second

// WebhookNotifier delivers commitconfirmed.Notification events via HTTP POST.
type WebhookNotifier struct {
	URL    string
	Token  string
	Client *http.Client
	Log    *slog.Logger

	wg sync.WaitGroup
}

var _ commitconfirmed.Notifier = (*WebhookNotifier)(nil)

// NewWebhookNotifier validates rawURL and constructs a WebhookNotifier.
func NewWebhookNotifier(rawURL, token string, log *slog.Logger) (*WebhookNotifier, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("notify: invalid webhook URL %q (must be http/https)", rawURL)
	}
	if log == nil {
		log = slog.Default()
	}
	return &WebhookNotifier{
		URL:    u.String(),
		Token:  strings.TrimSpace(token),
		Client: &http.Client{Timeout: defaultTimeout},
		Log:    log,
	}, nil
}

// Send posts ev synchronously using a bounded 5s timeout.
func (w *WebhookNotifier) Send(ctx context.Context, ev commitconfirmed.Notification) error {
	if w == nil {
		return nil
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("notify: marshal event: %w", err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("notify: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if w.Token != "" {
		req.Header.Set("Authorization", "Bearer "+w.Token)
	}
	resp, err := w.Client.Do(req)
	if err != nil {
		return fmt.Errorf("notify: webhook POST failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("notify: webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Notify dispatches ev asynchronously without blocking reconciliation.
func (w *WebhookNotifier) Notify(_ context.Context, ev commitconfirmed.Notification) {
	if w == nil {
		return
	}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		if err := w.Send(context.Background(), ev); err != nil {
			w.Log.Warn("webhook notification failed", "saga", ev.SagaID, "phase", ev.Phase, "err", err)
		}
	}()
}

// Wait blocks until all in-flight async notifications complete.
func (w *WebhookNotifier) Wait() {
	if w == nil {
		return
	}
	w.wg.Wait()
}
