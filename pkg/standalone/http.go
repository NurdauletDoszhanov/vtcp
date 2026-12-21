package standalone

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
)

// ApprovalRequest describes an L3 approval or denial sent to POST /v1/approvals.
// Operator is never deserialized from wire JSON; it is stamped server-side from
// the authenticated Principal.
type ApprovalRequest struct {
	ID         string    `json:"id,omitempty"`
	Namespace  string    `json:"namespace"`
	Deployment string    `json:"deployment,omitempty"`
	OpDigest   string    `json:"op_digest,omitempty"`
	State      string    `json:"state"` // "approved" | "denied"
	Reason     string    `json:"reason,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
}

// SARAuthorizer enforces Kubernetes SubjectAccessReview checks against the
// virtual API group "vtcp.io" (resources: "sagas", "approvals").
type SARAuthorizer struct {
	Client kubernetes.Interface
}

// Authorize submits a SubjectAccessReview for p against vtcp.io/<resource>.
func (a *SARAuthorizer) Authorize(ctx context.Context, p Principal, namespace, resource, verb string) error {
	if a == nil || a.Client == nil {
		return fmt.Errorf("%w: authorizer uninitialized", ErrForbidden)
	}
	var extra map[string]authzv1.ExtraValue
	if len(p.Extra) > 0 {
		extra = make(map[string]authzv1.ExtraValue, len(p.Extra))
		for k, v := range p.Extra {
			extra[k] = authzv1.ExtraValue(append([]string(nil), v...))
		}
	}
	sar, err := a.Client.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authzv1.SubjectAccessReview{
		Spec: authzv1.SubjectAccessReviewSpec{
			User:   p.User,
			Groups: append([]string(nil), p.Groups...),
			Extra:  extra,
			ResourceAttributes: &authzv1.ResourceAttributes{
				Namespace: namespace,
				Group:     "vtcp.io",
				Resource:  resource,
				Verb:      verb,
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("%w: subjectaccessreview failed: %v", ErrForbidden, err)
	}
	if !sar.Status.Allowed {
		reason := sar.Status.Reason
		if reason == "" {
			reason = fmt.Sprintf("missing vtcp.io/%s %s in namespace %q", resource, verb, namespace)
		}
		return fmt.Errorf("%w: %s", ErrForbidden, reason)
	}
	return nil
}

// Server serves /healthz, /metrics, authenticated+authorized /v1/* REST
// endpoints, and optionally Streamable HTTP /mcp.
type Server struct {
	cfg          Config
	rt           *Runtime
	log          *slog.Logger
	backend      *AuthorizedBackend
	authz        Authorizer
	enableMCP    bool
	bearerHashes map[string]Principal

	reg          *prometheus.Registry
	sagasTotal   *prometheus.CounterVec
	rollbacks    *prometheus.CounterVec
	authFailures prometheus.Counter
}

// NewHTTPServer constructs an HTTP/controller server from validated cfg and rt.
func NewHTTPServer(cfg Config, rt *Runtime, enableMCP bool, log *slog.Logger) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if rt == nil || rt.Engine == nil || rt.Reader == nil {
		return nil, errors.New("standalone: runtime with engine and reader is required")
	}
	if log == nil {
		log = slog.Default()
	}

	var authz Authorizer
	if cfg.AuthMode == AuthTokenReview {
		if rt.Client == nil {
			return nil, errors.New("standalone: k8s-tokenreview auth requires a kubernetes client")
		}
		authz = &SARAuthorizer{Client: rt.Client}
	}

	s := &Server{
		cfg:          cfg,
		rt:           rt,
		log:          log,
		backend:      &AuthorizedBackend{Inner: &DirectBackend{Engine: rt.Engine, Reader: rt.Reader}, Authz: authz},
		authz:        authz,
		enableMCP:    enableMCP,
		bearerHashes: make(map[string]Principal),
		reg:          prometheus.NewRegistry(),
	}
	s.sagasTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vtcp_sagas_total",
		Help: "Total commit-confirmed sagas handled by phase.",
	}, []string{"phase"})
	s.rollbacks = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vtcp_rollbacks_total",
		Help: "Total rollback outcomes.",
	}, []string{"outcome"})
	s.authFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "vtcp_auth_failures_total",
		Help: "Rejected HTTP/MCP authentication attempts.",
	})
	s.reg.MustRegister(s.sagasTotal, s.rollbacks, s.authFailures)

	if cfg.AuthMode == AuthBearer {
		for k, v := range cfg.BearerTokenHashes {
			s.bearerHashes[strings.ToLower(strings.TrimSpace(k))] = v
		}
		if strings.TrimSpace(cfg.BearerTokensFile) != "" {
			loaded, err := LoadBearerTokenHashes(cfg.BearerTokensFile)
			if err != nil {
				return nil, err
			}
			for k, v := range loaded {
				s.bearerHashes[k] = v
			}
		}
		if len(s.bearerHashes) == 0 {
			return nil, errors.New("standalone: bearer auth configured with zero token hashes")
		}
	}
	return s, nil
}

// Handler returns the HTTP handler wiring /healthz, /metrics, /v1/*, and optional /mcp.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.reg, promhttp.HandlerOpts{}))

	authed := http.NewServeMux()
	authed.HandleFunc("POST /v1/plan", s.handlePlan)
	authed.HandleFunc("POST /v1/apply", s.handleApply)
	authed.HandleFunc("GET /v1/sagas", s.handleListSagas)
	authed.HandleFunc("GET /v1/sagas/{id}", s.handleGetSaga)
	authed.HandleFunc("POST /v1/sagas/{id}/confirm", s.handleConfirmSaga)
	authed.HandleFunc("POST /v1/readonly/{tool}", s.handleReadonly)
	authed.HandleFunc("GET /v1/approvals", s.handleListApprovals)
	authed.HandleFunc("POST /v1/approvals", s.handleCreateApproval)

	if s.enableMCP {
		mcpSrv := NewMCPServer(s.backend)
		streamHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpSrv }, nil)
		sdkAuth := mcpauth.RequireBearerToken(func(ctx context.Context, _ string, _ *http.Request) (*mcpauth.TokenInfo, error) {
			p, ok := PrincipalFromContext(ctx)
			if !ok {
				return nil, mcpauth.ErrInvalidToken
			}
			return &mcpauth.TokenInfo{
				UserID:     p.User,
				Expiration: time.Now().Add(time.Hour),
				Extra:      map[string]any{"groups": p.Groups},
			}, nil
		}, nil)
		authed.Handle("/mcp", sdkAuth(streamHandler))
	}

	mux.Handle("/v1/", s.authMiddleware(authed))
	if s.enableMCP {
		mux.Handle("/mcp", s.authMiddleware(authed))
	}
	return mux
}

func (s *Server) authenticate(r *http.Request) (Principal, int, error) {
	switch s.cfg.AuthMode {
	case AuthBearer:
		tok := extractBearer(r)
		if tok == "" {
			return Principal{}, http.StatusUnauthorized, errors.New("missing bearer token")
		}
		got := []byte(HashBearerToken(tok))
		for expectedHex, p := range s.bearerHashes {
			if subtle.ConstantTimeCompare(got, []byte(expectedHex)) == 1 {
				return p, 0, nil
			}
		}
		return Principal{}, http.StatusUnauthorized, errors.New("invalid bearer token")

	case AuthTokenReview:
		aud := strings.TrimSpace(s.cfg.TokenAudience)
		if aud == "" {
			return Principal{}, http.StatusUnauthorized, errors.New("token audience is not configured")
		}
		tok := extractBearer(r)
		if tok == "" {
			return Principal{}, http.StatusUnauthorized, errors.New("missing bearer token")
		}
		tr, err := s.rt.Client.AuthenticationV1().TokenReviews().Create(r.Context(), &authnv1.TokenReview{
			Spec: authnv1.TokenReviewSpec{
				Token:     tok,
				Audiences: []string{aud},
			},
		}, metav1.CreateOptions{})
		if err != nil {
			return Principal{}, http.StatusServiceUnavailable, fmt.Errorf("tokenreview failed: %w", err)
		}
		if !tr.Status.Authenticated || tr.Status.User.Username == "" {
			return Principal{}, http.StatusUnauthorized, errors.New("token rejected by tokenreview")
		}
		var extra map[string][]string
		if len(tr.Status.User.Extra) > 0 {
			extra = make(map[string][]string, len(tr.Status.User.Extra))
			for k, v := range tr.Status.User.Extra {
				extra[k] = append([]string(nil), v...)
			}
		}
		return Principal{
			User:   tr.Status.User.Username,
			Groups: append([]string(nil), tr.Status.User.Groups...),
			Extra:  extra,
		}, 0, nil

	default:
		return Principal{}, http.StatusUnauthorized, errors.New("unsupported auth mode")
	}
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, code, err := s.authenticate(r)
		if err != nil {
			s.authFailures.Inc()
			s.log.Warn("auth rejected", "mode", s.cfg.AuthMode, "remote", r.RemoteAddr, "err", err)
			writeJSON(w, code, map[string]any{"error": "unauthorized"})
			return
		}
		r = r.WithContext(WithPrincipal(r.Context(), p))
		next.ServeHTTP(w, r)
	})
}

func extractBearer(r *http.Request) string {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 7 || !strings.EqualFold(hdr[:7], "bearer ") {
		return ""
	}
	return strings.TrimSpace(hdr[7:])
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	var req commitconfirmed.MutateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	// Never trust caller-supplied actor even if JSON tags are bypassed.
	req.Actor = ""
	pl, err := s.backend.Plan(r.Context(), req)
	if err != nil {
		writeJSON(w, statusForErr(err), map[string]any{"error": err.Error(), "plan": pl})
		return
	}
	writeJSON(w, http.StatusOK, pl)
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	var req commitconfirmed.MutateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	req.Actor = ""
	sg, err := s.backend.Apply(r.Context(), req)
	if err != nil {
		writeJSON(w, statusForErr(err), map[string]any{"error": err.Error(), "saga": sg})
		return
	}
	s.sagasTotal.WithLabelValues(string(sg.Phase)).Inc()
	writeJSON(w, http.StatusAccepted, sg)
}

func (s *Server) handleListSagas(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	list, err := s.backend.ListSagas(r.Context(), limit)
	if err != nil {
		writeJSON(w, statusForErr(err), map[string]any{"error": err.Error()})
		return
	}
	if list == nil {
		list = []*commitconfirmed.Saga{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sagas": list})
}

func (s *Server) handleGetSaga(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sg, err := s.backend.Status(r.Context(), id)
	if err != nil {
		writeJSON(w, statusForErr(err), map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sg)
}

func (s *Server) handleConfirmSaga(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sg, err := s.backend.Confirm(r.Context(), id)
	if err != nil {
		writeJSON(w, statusForErr(err), map[string]any{"error": err.Error(), "saga": sg})
		return
	}
	s.sagasTotal.WithLabelValues(string(sg.Phase)).Inc()
	writeJSON(w, http.StatusOK, sg)
}

func (s *Server) handleReadonly(w http.ResponseWriter, r *http.Request) {
	tool := r.PathValue("tool")
	var args map[string]any
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&args); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := s.backend.Read(r.Context(), tool, args)
	if err != nil {
		writeJSON(w, statusForErr(err), map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok || strings.TrimSpace(p.User) == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if s.rt.Approvals == nil {
		writeJSON(w, http.StatusOK, map[string]any{"approvals": []*commitconfirmed.ApprovalRecord{}})
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	all, err := s.rt.Approvals.List(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if s.authz == nil {
		writeJSON(w, http.StatusOK, map[string]any{"approvals": all})
		return
	}
	cache := make(map[string]bool)
	out := make([]*commitconfirmed.ApprovalRecord, 0, len(all))
	for _, rec := range all {
		allowed, seen := cache[rec.Namespace]
		if !seen {
			allowed = s.authz.Authorize(r.Context(), p, rec.Namespace, "approvals", "list") == nil
			cache[rec.Namespace] = allowed
		}
		if allowed {
			out = append(out, rec)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": out})
}

func (s *Server) handleCreateApproval(w http.ResponseWriter, r *http.Request) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok || strings.TrimSpace(p.User) == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if s.rt.Approvals == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "approval store not configured"})
		return
	}
	var req ApprovalRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if s.authz != nil {
		if err := s.authz.Authorize(r.Context(), p, req.Namespace, "approvals", "create"); err != nil {
			writeJSON(w, statusForErr(err), map[string]any{"error": err.Error()})
			return
		}
	}
	rec, err := s.rt.Approvals.Record(r.Context(), commitconfirmed.ApprovalRecord{
		ID:         req.ID,
		Namespace:  req.Namespace,
		Deployment: req.Deployment,
		OpDigest:   req.OpDigest,
		State:      req.State,
		Operator:   p.User,
		Reason:     req.Reason,
		ExpiresAt:  req.ExpiresAt,
	})
	if err != nil {
		writeJSON(w, statusForErr(err), map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func statusForErr(err error) int {
	switch {
	case errors.Is(err, ErrUnauthorized):
		return http.StatusUnauthorized
	case errors.Is(err, ErrForbidden), errors.Is(err, commitconfirmed.ErrNamespaceDenied), errors.Is(err, commitconfirmed.ErrApprovalRequired):
		return http.StatusForbidden
	case errors.Is(err, commitconfirmed.ErrSagaNotFound), errors.Is(err, commitconfirmed.ErrApprovalNotFound):
		return http.StatusNotFound
	case errors.Is(err, commitconfirmed.ErrHPAManaged), errors.Is(err, commitconfirmed.ErrCooldownActive),
		errors.Is(err, commitconfirmed.ErrLockHeld), errors.Is(err, commitconfirmed.ErrGitOpsManaged),
		errors.Is(err, commitconfirmed.ErrPlanDigestMismatch), errors.Is(err, commitconfirmed.ErrRollbackConflict),
		errors.Is(err, commitconfirmed.ErrSagaConflict), errors.Is(err, commitconfirmed.ErrSagaTerminal),
		errors.Is(err, commitconfirmed.ErrFenceStale):
		return http.StatusConflict
	case errors.Is(err, commitconfirmed.ErrInvalidArgs), errors.Is(err, commitconfirmed.ErrUnknownTool),
		errors.Is(err, commitconfirmed.ErrUnsafeEnvSource):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func leaderIdentity() string {
	if pod := strings.TrimSpace(os.Getenv("POD_NAME")); pod != "" {
		return pod
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "vtcp"
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return host + "-" + hex.EncodeToString(b[:])
}

// ServeHTTP runs the HTTP MCP server + background reconciler until ctx is cancelled.
func ServeHTTP(ctx context.Context, cfg Config, log *slog.Logger) error {
	cfg.Mode = ModeHTTP
	return serve(ctx, cfg, true, log)
}

// ServeController runs the background reconciler + REST API (without /mcp) until ctx is cancelled.
func ServeController(ctx context.Context, cfg Config, log *slog.Logger) error {
	cfg.Mode = ModeController
	return serve(ctx, cfg, false, log)
}

func serve(ctx context.Context, cfg Config, enableMCP bool, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	rt, err := BuildRuntime(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer rt.Close()

	srv, err := NewHTTPServer(cfg, rt, enableMCP, log)
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	recCtx, cancelRec := context.WithCancel(ctx)
	defer cancelRec()
	recDone := make(chan struct{})
	go func() {
		defer close(recDone)
		if cfg.LeaderElection {
			id := leaderIdentity()
			log.Info("starting reconciler with leader election", "identity", id, "lease", commitconfirmed.LeaderLeaseName, "namespace", cfg.StateNamespace)
			_ = commitconfirmed.RunWithLeaderElection(recCtx, rt.Client, cfg.StateNamespace, id, func(leadCtx context.Context) {
				log.Info("acquired leadership; starting saga reconciler", "identity", id)
				_ = rt.Engine.RunReconciler(leadCtx, cfg.PollInterval)
			})
			return
		}
		_ = rt.Engine.RunReconciler(recCtx, cfg.PollInterval)
	}()

	errCh := make(chan error, 1)
	go func() {
		log.Info("serving standalone HTTP", "addr", cfg.Listen, "auth", cfg.AuthMode, "audience", cfg.TokenAudience, "confirm_mode", cfg.ConfirmMode, "leader_election", cfg.LeaderElection, "mcp", enableMCP)
		errCh <- httpSrv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shCtx)
		cancelRec()
		<-recDone
		return nil
	case err := <-errCh:
		cancelRec()
		<-recDone
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
