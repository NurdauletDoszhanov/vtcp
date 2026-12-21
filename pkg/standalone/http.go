package standalone

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	authnv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auditcp"
	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
)

// Server serves /healthz, /metrics, authenticated /v1/* REST endpoints, and
// optionally authenticated Streamable HTTP /mcp.
type Server struct {
	cfg          Config
	rt           *Runtime
	log          *slog.Logger
	backend      *DirectBackend
	enableMCP    bool
	bearerHashes map[string]Principal
	svidVerifier *auth.SVIDVerifier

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

	s := &Server{
		cfg:          cfg,
		rt:           rt,
		log:          log,
		backend:      &DirectBackend{Engine: rt.Engine, Reader: rt.Reader},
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
	if cfg.AuthMode == AuthSPIFFE {
		raw, err := os.ReadFile(cfg.SPIFFEBundleFile)
		if err != nil {
			return nil, fmt.Errorf("standalone: read spiffe bundle: %w", err)
		}
		roots, err := auditcp.ParseTrustBundle(raw)
		if err != nil {
			return nil, err
		}
		domain := strings.TrimPrefix(cfg.SPIFFEAudience, "spiffe://")
		if i := strings.IndexByte(domain, '/'); i > 0 {
			domain = domain[:i]
		}
		s.svidVerifier = auth.NewSVIDVerifier(roots, domain)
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
	authed.HandleFunc("POST /v1/readonly/{tool}", s.handleReadonly)
	authed.HandleFunc("GET /v1/approvals", s.handleListApprovals)
	authed.HandleFunc("POST /v1/approvals/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		s.handleDecideApproval(w, r, true)
	})
	authed.HandleFunc("POST /v1/approvals/{id}/deny", func(w http.ResponseWriter, r *http.Request) {
		s.handleDecideApproval(w, r, false)
	})

	if s.enableMCP {
		mcpSrv := NewMCPServer(s.backend)
		streamHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpSrv }, nil)
		// Wrap with go-sdk bearer hook using the already-verified Principal so sessions stay bound to caller identity.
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
		tok := extractBearer(r)
		if tok == "" {
			return Principal{}, http.StatusUnauthorized, errors.New("missing bearer token")
		}
		tr, err := s.rt.Client.AuthenticationV1().TokenReviews().Create(r.Context(), &authnv1.TokenReview{
			Spec: authnv1.TokenReviewSpec{Token: tok},
		}, metav1.CreateOptions{})
		if err != nil {
			return Principal{}, http.StatusServiceUnavailable, fmt.Errorf("tokenreview failed: %w", err)
		}
		if !tr.Status.Authenticated || tr.Status.User.Username == "" {
			return Principal{}, http.StatusUnauthorized, errors.New("token rejected by tokenreview")
		}
		return Principal{User: tr.Status.User.Username, Groups: tr.Status.User.Groups}, 0, nil

	case AuthSPIFFE:
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			return Principal{}, http.StatusUnauthorized, errors.New("client certificate required")
		}
		id, err := auth.FromPeer(*r.TLS, s.svidVerifier, auth.RoleClient, s.cfg.SPIFFEAudience)
		if err != nil {
			return Principal{}, http.StatusUnauthorized, err
		}
		if !slices.Contains(s.cfg.SPIFFEAllowed, id.SpiffeID()) {
			return Principal{}, http.StatusForbidden, fmt.Errorf("%s not allowed", id.SpiffeID())
		}
		return Principal{User: id.SpiffeID()}, 0, nil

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
		if r.Header.Get("Authorization") == "" {
			// Ensure go-sdk RequireBearerToken finds a header in mTLS mode (identity already verified above).
			r.Header.Set("Authorization", "Bearer verified-mtls")
		}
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
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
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
	if s.rt.Approvals == nil {
		writeJSON(w, http.StatusOK, map[string]any{"approvals": []any{}})
		return
	}
	list, err := s.rt.Approvals.ListPending(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request, approve bool) {
	if s.rt.Approvals == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "approval store not configured"})
		return
	}
	id := r.PathValue("id")
	p, _ := PrincipalFromContext(r.Context())
	operator := p.User
	if operator == "" {
		operator = "operator"
	}
	dec, err := s.rt.Approvals.Decide(r.Context(), id, approve, operator)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "decision": dec})
		return
	}
	writeJSON(w, http.StatusOK, dec)
}

func statusForErr(err error) int {
	switch {
	case errors.Is(err, commitconfirmed.ErrSagaNotFound):
		return http.StatusNotFound
	case errors.Is(err, commitconfirmed.ErrNamespaceDenied), errors.Is(err, commitconfirmed.ErrApprovalRequired):
		return http.StatusForbidden
	case errors.Is(err, commitconfirmed.ErrHPAManaged), errors.Is(err, commitconfirmed.ErrCooldownActive),
		errors.Is(err, commitconfirmed.ErrLockHeld), errors.Is(err, commitconfirmed.ErrGitOpsManaged),
		errors.Is(err, commitconfirmed.ErrPlanDigestMismatch), errors.Is(err, commitconfirmed.ErrRollbackConflict):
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
	if cfg.AuthMode == AuthSPIFFE {
		httpSrv.TLSConfig = &tls.Config{
			ClientAuth: tls.RequireAnyClientCert,
			MinVersion: tls.VersionTLS12,
		}
	}

	recCtx, cancelRec := context.WithCancel(ctx)
	defer cancelRec()
	recDone := make(chan struct{})
	go func() {
		defer close(recDone)
		_ = rt.Engine.RunReconciler(recCtx, cfg.PollInterval)
	}()

	errCh := make(chan error, 1)
	go func() {
		log.Info("serving standalone HTTP", "addr", cfg.Listen, "auth", cfg.AuthMode, "mcp", enableMCP, "impersonate", cfg.Impersonate)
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
