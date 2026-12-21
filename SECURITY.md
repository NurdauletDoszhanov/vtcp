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
   - The real security boundary is **credentials**: grant the agent **no write kubeconfig**, run VTCP as an in-cluster controller (`deploy/helm/vtcp`) with its own `ServiceAccount`, and connect the agent through `vtcp serve --stdio --controller-url ...` or authenticated Streamable HTTP (`/mcp`).
   - Standalone local `--stdio` mode (without `--controller-url`) is explicitly **best-effort** with a hard TTL (`outcome_unknown` on early client exit) and defends only against honest agent mistakes, not prompt-injected shell bypass.

2. **Least-Privilege RBAC**
   - The standalone Helm chart (`deploy/helm/vtcp`) creates namespace-scoped `Role`/`RoleBinding` objects for target namespaces with **zero `secrets` access** and **zero wildcard (`*`) resources or verbs**.
   - `tokenreviews` `ClusterRole` is created only when `auth.mode=k8s-tokenreview`; impersonation (`users`/`groups` `impersonate`) is **disabled by default** and enabled only via explicit `impersonate: true`.
   - `vtcp doctor` actively warns if the active identity is allowed to read `secrets`.

3. **Secret & Env Redaction**
   - Read-only tools (`k8s_list`, `k8s_get`, `k8s_describe`, `k8s_logs`, `k8s_events`) refuse `Secret` objects entirely and redact container `env` values (exposing only sorted variable names + `[REDACTED]`).
   - Log and event outputs scrub bearer tokens, key/value secrets (`password`, `token`, `api_key`, `secret`, etc.), and PEM private key blocks.
   - `k8s_patch_env` rejects any env var backed by `valueFrom` (`SecretKeyRef`, `ConfigMapKeyRef`, `FieldRef`, etc.) with `ErrUnsafeEnvSource`.

4. **Fail-Closed Auth & Audit Correlation**
   - HTTP and controller modes refuse to start without an explicit valid `--auth` mode (`bearer`, `k8s-tokenreview`, or `spiffe`).
   - Bearer token verification uses constant-time SHA-256 hex digest comparison.
   - When `--impersonate` is enabled, VTCP sets `Impersonate-User` / `Impersonate-Group`, `User-Agent: vtcp-saga/<id>`, and Deployment annotation `vtcp.io/saga=<id>` so the native Kubernetes apiserver audit log correlates every mutation and rollback to the caller.

5. **Out-of-Band Approvals**
   - In `L2` mode, approvals are strictly out-of-band (CLI / `/v1/approvals`) bound to the SHA-256 plan digest—never via in-session MCP elicitation controlled by the agent.
