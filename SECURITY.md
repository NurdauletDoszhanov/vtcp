# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

**Do not open public GitHub issues for security vulnerabilities or exploit proofs-of-concept.**

Please report vulnerabilities privately via **GitHub Security Advisories** (`Security` tab → `Report a vulnerability`). Include:
- Affected version / commit SHA
- Component (`pkg/commitconfirmed`, `pkg/standalone`, `pkg/oracles`, `deploy/helm/vtcp`, etc.)
- Minimal reproduction steps and impact assessment

We aim to acknowledge reports within **72 hours** and share a remediation plan or fix timeline as quickly as possible.

---

## Security Boundary & Threat Model

VTCP is designed around explicit, honest credential boundaries:

1. **In-Cluster Controller vs. Local `--stdio` Mode**
   - AI coding agents (Claude Code, Cursor, Codex) typically have shell access. If an agent holds a writable `kubeconfig` locally, it can invoke `kubectl` directly and bypass VTCP.
   - The real security boundary is **credentials**: give the agent **no write kubeconfig**, mount a projected `ServiceAccount` token scoped to `audience: vtcp` (rejected directly by the Kubernetes API server), run VTCP as an in-cluster controller (`deploy/helm/vtcp`), and connect through `vtcp serve --stdio --controller-url ...` or authenticated Streamable HTTP (`/mcp`).
   - Standalone local `--stdio` mode (without `--controller-url`) is explicitly **best-effort** and defends only against honest agent mistakes, not prompt-injected shell bypass.

2. **Authentication, Authorization & Zero Impersonation**
   - HTTP and controller modes fail closed without an explicit valid `--auth` mode (`k8s-tokenreview` or `bearer`).
   - In `k8s-tokenreview` mode, VTCP validates tokens strictly with `Audiences: ["vtcp"]` (`--token-audience`), preventing arbitrary pod ServiceAccount tokens from authenticating as a confused deputy.
   - Every REST and MCP call is authorized via Kubernetes `SubjectAccessReview` against virtual resources in the `vtcp.io` API group:
     - `vtcp.io/sagas` (`get`, `list`, `create`) for agents (see `examples/agent-rbac.yaml`).
     - `vtcp.io/approvals` (`get`, `list`, `create`) for human approvers only.
   - VTCP never requests cluster-wide `impersonate` permissions on `users` or `groups`.

3. **Least-Privilege RBAC & Network Isolation**
   - The Helm chart (`deploy/helm/vtcp`) creates namespace-scoped `Role`/`RoleBinding` objects with **zero `secrets` access** and **zero wildcard (`*`) resources or verbs**.
   - `NetworkPolicy` is enabled by default, restricting ingress to the controller HTTP port and allowing only DNS/API/Prometheus egress.
   - `vtcp doctor` actively warns if the active identity is allowed to read `secrets`.

4. **Server-Side Attribution & Audit Correlation**
   - `MutateRequest.Actor` (`json:"-"`) and approval `Operator` are never deserialized from untrusted JSON bodies; both are stamped server-side from the authenticated principal.
   - Bearer token verification uses constant-time SHA-256 hex digest comparison.
   - Every mutation and rollback carries `User-Agent: vtcp-saga/<id>` and Deployment annotation `vtcp.io/saga=<id>` so native Kubernetes apiserver audit logs correlate every write to the VTCP saga.

5. **Secret & Env Redaction**
   - Read-only tools (`k8s_list`, `k8s_get`, `k8s_describe`, `k8s_logs`, `k8s_events`) refuse `Secret` objects entirely and redact container `env` values (exposing only sorted variable names + `[REDACTED]`).
   - Log and event outputs scrub bearer tokens, key/value secrets (`password`, `token`, `api_key`, `secret`, etc.), and PEM private key blocks.
   - `k8s_patch_env` rejects any env var backed by `valueFrom` (`SecretKeyRef`, `ConfigMapKeyRef`, `FieldRef`, etc.) with `ErrUnsafeEnvSource`.

6. **Out-of-Band Approvals**
   - In `L2` mode, approvals are strictly out-of-band (`vtcp approve` / `POST /v1/approvals` gated by `vtcp.io/approvals: create`) stored as `ConfigMap` records (`vtcp-approval-<id>`) bound to the SHA-256 plan digest—never via in-session MCP elicitation controlled by the agent.
