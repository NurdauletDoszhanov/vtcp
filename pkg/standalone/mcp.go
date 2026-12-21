package standalone

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
)

// Authz sentinel errors mapped to HTTP 401/403.
var (
	ErrUnauthorized = errors.New("standalone: unauthorized")
	ErrForbidden    = errors.New("standalone: forbidden")
)

type principalCtxKey struct{}

// WithPrincipal attaches an authenticated Principal to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PrincipalFromContext extracts the authenticated Principal from ctx.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

// Backend abstracts direct Engine/Reader execution and remote HTTP proxy execution.
type Backend interface {
	Read(ctx context.Context, tool string, args map[string]any) (map[string]any, error)
	Plan(ctx context.Context, req commitconfirmed.MutateRequest) (commitconfirmed.Plan, error)
	Apply(ctx context.Context, req commitconfirmed.MutateRequest) (*commitconfirmed.Saga, error)
	Confirm(ctx context.Context, sagaID string) (*commitconfirmed.Saga, error)
	Status(ctx context.Context, sagaID string) (*commitconfirmed.Saga, error)
	ListSagas(ctx context.Context, limit int) ([]*commitconfirmed.Saga, error)
}

// DirectBackend executes MCP tools directly against an in-process Engine and Reader.
// When a Principal is present in ctx, Actor is ALWAYS overwritten from it.
type DirectBackend struct {
	Engine *commitconfirmed.Engine
	Reader *commitconfirmed.Reader
}

func (b *DirectBackend) Read(ctx context.Context, tool string, args map[string]any) (map[string]any, error) {
	switch tool {
	case commitconfirmed.ToolList:
		kind, _ := args["kind"].(string)
		ns, _ := args["namespace"].(string)
		return b.Reader.List(ctx, kind, ns)
	case commitconfirmed.ToolGet:
		kind, _ := args["kind"].(string)
		ns, _ := args["namespace"].(string)
		name, _ := args["name"].(string)
		return b.Reader.Get(ctx, kind, ns, name)
	case commitconfirmed.ToolDescribe:
		kind, _ := args["kind"].(string)
		ns, _ := args["namespace"].(string)
		name, _ := args["name"].(string)
		return b.Reader.Describe(ctx, kind, ns, name)
	case commitconfirmed.ToolEvents:
		ns, _ := args["namespace"].(string)
		name, _ := args["name"].(string)
		return b.Reader.Events(ctx, ns, name)
	case commitconfirmed.ToolLogs:
		ns, _ := args["namespace"].(string)
		pod, _ := args["pod"].(string)
		container, _ := args["container"].(string)
		var tail int64
		if f, ok := args["tail_lines"].(float64); ok {
			tail = int64(f)
		}
		return b.Reader.Logs(ctx, ns, pod, container, tail)
	default:
		return nil, fmt.Errorf("%w: unknown readonly tool %q", commitconfirmed.ErrUnknownTool, tool)
	}
}

func (b *DirectBackend) Plan(ctx context.Context, req commitconfirmed.MutateRequest) (commitconfirmed.Plan, error) {
	req.Actor = ""
	if p, ok := PrincipalFromContext(ctx); ok {
		req.Actor = p.User
	}
	return b.Engine.Plan(ctx, req)
}

func (b *DirectBackend) Apply(ctx context.Context, req commitconfirmed.MutateRequest) (*commitconfirmed.Saga, error) {
	req.Actor = ""
	if p, ok := PrincipalFromContext(ctx); ok {
		req.Actor = p.User
	}
	return b.Engine.Apply(ctx, req)
}

func (b *DirectBackend) Confirm(ctx context.Context, sagaID string) (*commitconfirmed.Saga, error) {
	actor := "stdio-local"
	if p, ok := PrincipalFromContext(ctx); ok && p.User != "" {
		actor = p.User
	}
	return b.Engine.Confirm(ctx, sagaID, actor)
}

func (b *DirectBackend) Status(ctx context.Context, sagaID string) (*commitconfirmed.Saga, error) {
	return b.Engine.Status(ctx, sagaID)
}

func (b *DirectBackend) ListSagas(ctx context.Context, limit int) ([]*commitconfirmed.Saga, error) {
	return b.Engine.ListSagas(ctx, limit)
}

// Authorizer checks whether an authenticated Principal may perform verb on a
// virtual vtcp.io resource inside namespace.
type Authorizer interface {
	Authorize(ctx context.Context, p Principal, namespace, resource, verb string) error
}

// AuthorizedBackend wraps a Backend, failing closed without a Principal and
// enforcing SubjectAccessReview checks on every REST and MCP operation.
type AuthorizedBackend struct {
	Inner Backend
	Authz Authorizer // nil allows any authenticated principal (e.g. static bearer mode)
}

func (a *AuthorizedBackend) requirePrincipal(ctx context.Context) (Principal, error) {
	p, ok := PrincipalFromContext(ctx)
	if !ok || strings.TrimSpace(p.User) == "" {
		return Principal{}, ErrUnauthorized
	}
	return p, nil
}

func (a *AuthorizedBackend) authorize(ctx context.Context, p Principal, ns, resource, verb string) error {
	if a.Authz == nil {
		return nil
	}
	if strings.TrimSpace(ns) == "" {
		return fmt.Errorf("%w: namespace is required", ErrForbidden)
	}
	return a.Authz.Authorize(ctx, p, ns, resource, verb)
}

func (a *AuthorizedBackend) Read(ctx context.Context, tool string, args map[string]any) (map[string]any, error) {
	p, err := a.requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	ns, _ := args["namespace"].(string)
	if err := a.authorize(ctx, p, ns, "sagas", "get"); err != nil {
		return nil, err
	}
	return a.Inner.Read(ctx, tool, args)
}

func (a *AuthorizedBackend) Plan(ctx context.Context, req commitconfirmed.MutateRequest) (commitconfirmed.Plan, error) {
	p, err := a.requirePrincipal(ctx)
	if err != nil {
		return commitconfirmed.Plan{}, err
	}
	if err := a.authorize(ctx, p, req.Namespace, "sagas", "create"); err != nil {
		return commitconfirmed.Plan{}, err
	}
	req.Actor = p.User
	return a.Inner.Plan(ctx, req)
}

func (a *AuthorizedBackend) Apply(ctx context.Context, req commitconfirmed.MutateRequest) (*commitconfirmed.Saga, error) {
	p, err := a.requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.authorize(ctx, p, req.Namespace, "sagas", "create"); err != nil {
		return nil, err
	}
	req.Actor = p.User
	return a.Inner.Apply(ctx, req)
}

func (a *AuthorizedBackend) Confirm(ctx context.Context, sagaID string) (*commitconfirmed.Saga, error) {
	p, err := a.requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	sg, err := a.Inner.Status(ctx, sagaID)
	if err != nil {
		return nil, err
	}
	if err := a.authorize(ctx, p, sg.Namespace, "sagas", "create"); err != nil {
		return nil, err
	}
	return a.Inner.Confirm(ctx, sagaID)
}

func (a *AuthorizedBackend) Status(ctx context.Context, sagaID string) (*commitconfirmed.Saga, error) {
	p, err := a.requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	sg, err := a.Inner.Status(ctx, sagaID)
	if err != nil {
		return nil, err
	}
	if err := a.authorize(ctx, p, sg.Namespace, "sagas", "get"); err != nil {
		return nil, err
	}
	return sg, nil
}

func (a *AuthorizedBackend) ListSagas(ctx context.Context, limit int) ([]*commitconfirmed.Saga, error) {
	p, err := a.requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	all, err := a.Inner.ListSagas(ctx, limit)
	if err != nil {
		return nil, err
	}
	if a.Authz == nil {
		return all, nil
	}
	cache := make(map[string]bool)
	out := make([]*commitconfirmed.Saga, 0, len(all))
	for _, sg := range all {
		allowed, seen := cache[sg.Namespace]
		if !seen {
			allowed = a.authorize(ctx, p, sg.Namespace, "sagas", "list") == nil
			cache[sg.Namespace] = allowed
		}
		if allowed {
			out = append(out, sg)
		}
	}
	return out, nil
}

// RemoteClient implements Backend by proxying calls to an in-cluster VTCP HTTP controller.
type RemoteClient struct {
	BaseURL string
	Token   string
	Client  *http.Client
}

// NewRemoteClient validates baseURL and constructs a RemoteClient.
func NewRemoteClient(baseURL, token string) (*RemoteClient, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("standalone: invalid controller URL %q", baseURL)
	}
	return &RemoteClient{
		BaseURL: strings.TrimRight(u.String(), "/"),
		Token:   strings.TrimSpace(token),
		Client:  &http.Client{Timeout: 60 * time.Second},
	}, nil
}

func (c *RemoteClient) doJSON(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var er struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &er) == nil && er.Error != "" {
			return fmt.Errorf("controller HTTP %d: %s", resp.StatusCode, er.Error)
		}
		return fmt.Errorf("controller HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *RemoteClient) Read(ctx context.Context, tool string, args map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodPost, "/v1/readonly/"+url.PathEscape(tool), args, &out)
	return out, err
}

func (c *RemoteClient) Plan(ctx context.Context, req commitconfirmed.MutateRequest) (commitconfirmed.Plan, error) {
	var out commitconfirmed.Plan
	err := c.doJSON(ctx, http.MethodPost, "/v1/plan", req, &out)
	return out, err
}

func (c *RemoteClient) Apply(ctx context.Context, req commitconfirmed.MutateRequest) (*commitconfirmed.Saga, error) {
	var out commitconfirmed.Saga
	err := c.doJSON(ctx, http.MethodPost, "/v1/apply", req, &out)
	return &out, err
}

func (c *RemoteClient) Confirm(ctx context.Context, sagaID string) (*commitconfirmed.Saga, error) {
	var out commitconfirmed.Saga
	err := c.doJSON(ctx, http.MethodPost, "/v1/sagas/"+url.PathEscape(sagaID)+"/confirm", nil, &out)
	return &out, err
}

func (c *RemoteClient) Status(ctx context.Context, sagaID string) (*commitconfirmed.Saga, error) {
	var out commitconfirmed.Saga
	err := c.doJSON(ctx, http.MethodGet, "/v1/sagas/"+url.PathEscape(sagaID), nil, &out)
	return &out, err
}

func (c *RemoteClient) ListSagas(ctx context.Context, limit int) ([]*commitconfirmed.Saga, error) {
	var out struct {
		Sagas []*commitconfirmed.Saga `json:"sagas"`
	}
	path := "/v1/sagas"
	if limit > 0 {
		path = fmt.Sprintf("/v1/sagas?limit=%d", limit)
	}
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out.Sagas, err
}

// CreateApproval records an L3 approval or denial on the controller.
func (c *RemoteClient) CreateApproval(ctx context.Context, req ApprovalRequest) (*commitconfirmed.ApprovalRecord, error) {
	var out commitconfirmed.ApprovalRecord
	err := c.doJSON(ctx, http.MethodPost, "/v1/approvals", req, &out)
	return &out, err
}

// ListApprovals fetches approval records visible to the caller.
func (c *RemoteClient) ListApprovals(ctx context.Context, limit int) ([]*commitconfirmed.ApprovalRecord, error) {
	var out struct {
		Approvals []*commitconfirmed.ApprovalRecord `json:"approvals"`
	}
	path := "/v1/approvals"
	if limit > 0 {
		path = fmt.Sprintf("/v1/approvals?limit=%d", limit)
	}
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out.Approvals, err
}

// ToolSpec describes one MCP tool exposed by the standalone commit-confirmed server.
type ToolSpec struct {
	Name        string
	Description string
	Readonly    bool
	InputSchema map[string]any
}

func schemaObj(required []string, props map[string]any) map[string]any {
	m := map[string]any{"type": "object", "additionalProperties": false, "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func schemaStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// ToolSpecs returns the v0.1 standalone MCP tool catalog.
func ToolSpecs() []ToolSpec {
	return []ToolSpec{
		{
			Name: commitconfirmed.ToolList, Readonly: true,
			Description: "List pods, deployments, statefulsets, services, hpas, or events in an allowed namespace (secrets forbidden; env values redacted).",
			InputSchema: schemaObj([]string{"kind", "namespace"}, map[string]any{
				"kind":      schemaStr("deployments|pods|statefulsets|services|hpas|events"),
				"namespace": schemaStr("target namespace"),
			}),
		},
		{
			Name: commitconfirmed.ToolGet, Readonly: true,
			Description: "Get a deployment, pod, statefulset, or service summary (secrets forbidden; env values redacted).",
			InputSchema: schemaObj([]string{"kind", "namespace", "name"}, map[string]any{
				"kind":      schemaStr("deployments|pods|statefulsets|services"),
				"namespace": schemaStr("target namespace"),
				"name":      schemaStr("object name"),
			}),
		},
		{
			Name: commitconfirmed.ToolDescribe, Readonly: true,
			Description: "Get object summary plus recent redacted events (secrets forbidden; env values redacted).",
			InputSchema: schemaObj([]string{"kind", "namespace", "name"}, map[string]any{
				"kind":      schemaStr("deployments|pods|statefulsets|services"),
				"namespace": schemaStr("target namespace"),
				"name":      schemaStr("object name"),
			}),
		},
		{
			Name: commitconfirmed.ToolLogs, Readonly: true,
			Description: "Read bounded pod logs with bearer tokens, passwords, API keys, and PEM keys redacted.",
			InputSchema: schemaObj([]string{"namespace", "pod"}, map[string]any{
				"namespace":  schemaStr("target namespace"),
				"pod":        schemaStr("pod name"),
				"container":  schemaStr("optional container name"),
				"tail_lines": map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			}),
		},
		{
			Name: commitconfirmed.ToolEvents, Readonly: true,
			Description: "List recent namespace or object events with secret patterns redacted.",
			InputSchema: schemaObj([]string{"namespace"}, map[string]any{
				"namespace": schemaStr("target namespace"),
				"name":      schemaStr("optional involved object name"),
			}),
		},
		{
			Name: commitconfirmed.ToolPlan, Readonly: true,
			Description: "Dry-run a commit-confirmed Deployment mutation: returns RFC 6902 forward/rollback patches, SHA-256 plan digest, HPA/GitOps/Helm/initContainer hazards, and verification window.",
			InputSchema: schemaObj([]string{"tool", "namespace", "deployment", "args"}, map[string]any{
				"tool":       schemaStr("k8s_set_image|k8s_patch_env|k8s_scale"),
				"namespace":  schemaStr("target namespace"),
				"deployment": schemaStr("target Deployment name"),
				"args":       map[string]any{"type": "object"},
			}),
		},
		{
			Name: commitconfirmed.ToolStatus, Readonly: true,
			Description: "Fetch current phase, verdict, evidence, and expiry of a commit-confirmed saga by ID.",
			InputSchema: schemaObj([]string{"saga_id"}, map[string]any{
				"saga_id": schemaStr("saga ID returned by a mutating tool"),
			}),
		},
		{
			Name: commitconfirmed.ToolConfirm, Readonly: false,
			Description: "Explicitly confirm a non-terminal saga in confirm-required (JunOS commit confirmed) mode, preventing automatic rollback on inconclusive telemetry or deadline expiry.",
			InputSchema: schemaObj([]string{"saga_id"}, map[string]any{
				"saga_id": schemaStr("saga ID to confirm"),
			}),
		},
		{
			Name: commitconfirmed.ToolSetImage, Readonly: false,
			Description: "Commit-confirmed Deployment container image update. Returns immediately with saga_id (phase=applied); in-cluster controller verifies health/metrics and rolls back via RFC 6902 test patch on regression or unconfirmed deadline.",
			InputSchema: schemaObj([]string{"namespace", "deployment", "image"}, map[string]any{
				"namespace":       schemaStr("target namespace"),
				"deployment":      schemaStr("target Deployment name"),
				"container":       schemaStr("container name (optional when Deployment has 1 container)"),
				"image":           schemaStr("new container image reference"),
				"expected_digest": schemaStr("optional plan digest from vtcp_plan to close TOCTOU"),
				"approval_ref":    schemaStr("optional out-of-band approval ID for L2 mode"),
			}),
		},
		{
			Name: commitconfirmed.ToolPatchEnv, Readonly: false,
			Description: "Commit-confirmed literal env var set/update/remove on a Deployment container (refuses valueFrom/secretKeyRef). Returns immediately with saga_id.",
			InputSchema: schemaObj([]string{"namespace", "deployment", "name"}, map[string]any{
				"namespace":       schemaStr("target namespace"),
				"deployment":      schemaStr("target Deployment name"),
				"container":       schemaStr("container name (optional when Deployment has 1 container)"),
				"name":            schemaStr("env var name"),
				"value":           map[string]any{"type": []string{"string", "null"}, "description": "literal value, or null to remove"},
				"expected_digest": schemaStr("optional plan digest from vtcp_plan to close TOCTOU"),
				"approval_ref":    schemaStr("optional out-of-band approval ID for L2 mode"),
			}),
		},
		{
			Name: commitconfirmed.ToolScale, Readonly: false,
			Description: "Commit-confirmed Deployment scale (blocked when managed by an HPA). Returns immediately with saga_id.",
			InputSchema: schemaObj([]string{"namespace", "deployment", "replicas"}, map[string]any{
				"namespace":       schemaStr("target namespace"),
				"deployment":      schemaStr("target Deployment name"),
				"replicas":        map[string]any{"type": "integer", "minimum": 0},
				"expected_digest": schemaStr("optional plan digest from vtcp_plan to close TOCTOU"),
				"approval_ref":    schemaStr("optional out-of-band approval ID for L2 mode"),
			}),
		},
	}
}

func jsonResult(v any, isErr bool) *mcp.CallToolResult {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(fmt.Sprintf(`{"error":%q}`, err.Error()))
		v = map[string]any{"error": err.Error()}
		isErr = true
	}
	return &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
		StructuredContent: v,
		IsError:           isErr,
	}
}

func decodeArgs(req *mcp.CallToolRequest) (map[string]any, error) {
	out := map[string]any{}
	if req == nil || req.Params == nil || len(req.Params.Arguments) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(req.Params.Arguments, &out); err != nil {
		return nil, fmt.Errorf("%w: %v", commitconfirmed.ErrInvalidArgs, err)
	}
	return out, nil
}

// NewMCPServer registers the v0.1 standalone commit-confirmed tools on an MCP server.
func NewMCPServer(backend Backend) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "vtcp", Version: "v0.1.0"}, nil)
	for _, spec := range ToolSpecs() {
		s := spec
		srv.AddTool(&mcp.Tool{
			Name:        s.Name,
			Description: s.Description,
			InputSchema: s.InputSchema,
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: s.Readonly},
		}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args, err := decodeArgs(req)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()}, true), nil
			}
			switch s.Name {
			case commitconfirmed.ToolList, commitconfirmed.ToolGet, commitconfirmed.ToolDescribe, commitconfirmed.ToolLogs, commitconfirmed.ToolEvents:
				res, rerr := backend.Read(ctx, s.Name, args)
				if rerr != nil {
					return jsonResult(map[string]any{"error": rerr.Error()}, true), nil
				}
				return jsonResult(res, false), nil
			case commitconfirmed.ToolStatus:
				id, _ := args["saga_id"].(string)
				sg, serr := backend.Status(ctx, id)
				if serr != nil {
					return jsonResult(map[string]any{"error": serr.Error()}, true), nil
				}
				return jsonResult(sg, false), nil
			case commitconfirmed.ToolConfirm:
				id, _ := args["saga_id"].(string)
				sg, cerr := backend.Confirm(ctx, id)
				if cerr != nil {
					return jsonResult(map[string]any{"error": cerr.Error(), "saga": sg}, true), nil
				}
				return jsonResult(sg, false), nil
			case commitconfirmed.ToolPlan:
				tool, _ := args["tool"].(string)
				ns, _ := args["namespace"].(string)
				dep, _ := args["deployment"].(string)
				inner, _ := args["args"].(map[string]any)
				if inner == nil {
					inner = map[string]any{}
				}
				pl, perr := backend.Plan(ctx, commitconfirmed.MutateRequest{
					Tool: tool, Namespace: ns, Deployment: dep, Args: inner,
				})
				if perr != nil {
					return jsonResult(map[string]any{"error": perr.Error(), "plan": pl}, true), nil
				}
				return jsonResult(pl, false), nil
			case commitconfirmed.ToolSetImage, commitconfirmed.ToolPatchEnv, commitconfirmed.ToolScale:
				ns, _ := args["namespace"].(string)
				dep, _ := args["deployment"].(string)
				digest, _ := args["expected_digest"].(string)
				approvalRef, _ := args["approval_ref"].(string)
				inner := map[string]any{}
				for k, v := range args {
					switch k {
					case "namespace", "deployment", "expected_digest", "approval_ref":
					default:
						inner[k] = v
					}
				}
				sg, aerr := backend.Apply(ctx, commitconfirmed.MutateRequest{
					Tool:           s.Name,
					Namespace:      ns,
					Deployment:     dep,
					Args:           inner,
					ExpectedDigest: digest,
					ApprovalRef:    approvalRef,
				})
				if aerr != nil {
					return jsonResult(map[string]any{"error": aerr.Error(), "saga": sg}, true), nil
				}
				return jsonResult(map[string]any{
					"saga_id":         sg.ID,
					"phase":           sg.Phase,
					"mode":            sg.Mode,
					"confirm_mode":    sg.ConfirmMode,
					"digest":          sg.Digest,
					"verify_window_s": sg.VerifyWindowS,
					"expires_at":      sg.ExpiresAt,
					"poll_tool":       commitconfirmed.ToolStatus,
					"confirm_tool":    commitconfirmed.ToolConfirm,
				}, false), nil
			default:
				return jsonResult(map[string]any{"error": "unknown tool: " + s.Name}, true), nil
			}
		})
	}
	return srv
}

// ServeStdio serves MCP on stdin/stdout. If cfg.ControllerURL is set, it runs
// as a thin proxy to the durable in-cluster controller. Otherwise it runs in
// explicitly-warned best-effort local mode with a hard TTL.
func ServeStdio(ctx context.Context, cfg Config, stderr io.Writer) error {
	cfg.Mode = ModeStdio
	if err := cfg.Validate(); err != nil {
		return err
	}
	if stderr == nil {
		stderr = io.Discard
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))

	if strings.TrimSpace(cfg.ControllerURL) != "" {
		rc, err := NewRemoteClient(cfg.ControllerURL, cfg.ControllerToken)
		if err != nil {
			return err
		}
		log.Info("serving MCP stdio proxy", "controller_url", cfg.ControllerURL)
		return NewMCPServer(rc).Run(ctx, &mcp.StdioTransport{})
	}

	fmt.Fprintln(stderr, "WARNING: standalone stdio mode without --controller-url is BEST-EFFORT with hard TTL; if this client exits before verification, the change will not be rolled back after disconnect. Deploy the in-cluster controller (Helm) and pass --controller-url for durable commit-confirmed guarantees.")
	rt, err := BuildRuntime(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer rt.Close()

	recCtx, cancelRec := context.WithCancel(ctx)
	defer cancelRec()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = rt.Engine.RunReconciler(recCtx, cfg.PollInterval)
	}()

	err = NewMCPServer(&DirectBackend{Engine: rt.Engine, Reader: rt.Reader}).Run(ctx, &mcp.StdioTransport{})
	cancelRec()
	<-done
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
