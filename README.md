# VTCP — `commit confirmed` for Kubernetes AI Agents

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Kubernetes 1.30+](https://img.shields.io/badge/Kubernetes-1.30+-326CE5?logo=kubernetes&logoColor=white)](deploy/helm/vtcp)
[![External DB: None](https://img.shields.io/badge/External_DB-None_(Lease_%2B_ConfigMap)-2ea44f)](pkg/commitconfirmed)
[![Chaos Tests: 5/5 Scenarios](https://img.shields.io/badge/Chaos_Tests-5%2F5_Scenarios_Verified-success)](tests/chaos/failure_modes_test.go)

**Every mutating action an AI agent takes in Kubernetes works like JunOS `commit confirmed`. If health checks or Prometheus metrics don't confirm the change, VTCP rolls it back deterministically — with zero LLM calls on the rollback path.**

VTCP is an open-source, single-binary Go controller and MCP server (`--stdio` proxy or Streamable HTTP) with **zero external database dependencies** (state lives in Kubernetes `ConfigMap` sagas and `coordination.k8s.io/v1` `Lease` locks) and **K8s + Prometheus** health oracles.

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent (Claude Code / Cursor / Codex / kagent)"]
    Proxy["vtcp serve --stdio --controller-url ..."]
    Ctrl["VTCP In-Cluster Controller (1 Pod, non-root, no Secrets RBAC)"]
    Plan["Pre-flight Plan (RFC 6902 patch, SHA-256 digest, dryRun=All, hazards)"]
    State["Lease locks + ConfigMap sagas (vtcp-saga-id, hard TTL)"]
    Oracle["Oracle Window (K8sHealth new-RS + Prometheus)"]
    Rollback["Zero-LLM RFC 6902 test Rollback + VerifyRecovery"]

    Agent --> Proxy
    Proxy -->|"Streamable HTTP /mcp or REST /v1/*"| Ctrl
    Agent -.->|"Authenticated HTTP /mcp"| Ctrl
    Ctrl --> Plan
    Ctrl --> State
    Ctrl --> Oracle
    Oracle -->|"verified"| State
    Oracle -->|"inconclusive (zero traffic)"| State
    Oracle -->|"regressed"| Rollback
    Rollback -->|"HTTP 422 -> rollback_conflict"| State
    Rollback -->|"recovered -> rolled_back"| State
```

Mutations return immediately with `{saga_id, phase: "applied", digest, verify_window_s, expires_at}`. Agents poll `vtcp_status` instead of holding long-lived tool calls open. If the editor or stdio client disconnects mid-window, the **in-cluster controller finishes verification and rollback independently**.

---

## Relay Protection (РЗА) Trade-Offs

In power-system relay protection, four requirements pull against each other. VTCP frames its Oracle design explicitly around the same trade-offs:

| Principle | Meaning for K8s AI Agents | VTCP Design Decision |
|---|---|---|
| **Selectivity** | Roll back only the guilty change, not a traffic spike or neighbor deploy. | Baseline captured before mutation; `pod-template-hash` attributes failures to the new ReplicaSet; remediation mode compares against degraded baseline instead of assuming healthy. |
| **Sensitivity** | Detect degradation even at low traffic without crying wolf. | `AnalysisTemplate`-style consecutive failure limits + hard container/restart cutoffs; zero traffic yields `inconclusive` (never `verified`). |
| **Speed** | Cut off a bad rollout quickly. | `DynamicWindow` derives settle/interval/samples from `replicas`, `maxSurge`, `minReadySeconds`, and Prometheus scrape interval; K8s hard errors abort immediately. |
| **Reliability** | Never false-trip into a second incident and never clobber concurrent edits. | RFC 6902 JSON Patch `test` rejects rollback with `rollback_conflict` (HTTP 422) if another human/HPA/GitOps actor modified the field; hard TTL emits `outcome_unknown` instead of blind replay. |

---

## Failure-Mode Proof Table (5 Chaos Scenarios)

Every claim below is backed by automated Go chaos tests ([failure_modes_test.go](tests/chaos/failure_modes_test.go)) and live Kubernetes verification on `kind-vtcp` ([live_kind_chaos.sh](tests/chaos/live_kind_chaos.sh)):

| # | Scenario | Expected Behavior | Terminal Phase | Automated Test |
|---|---|---|---|---|
| 1 | Client killed mid-window after `set_image` | Controller survives disconnect, detects broken image on new ReplicaSet, applies RFC 6902 rollback, runs `VerifyRecovery` | `rolled_back` | `TestFailure1_ClientKilledMidWindow` + live `kind-vtcp` |
| 2 | HPA manages Deployment / concurrent replica change | `k8s_scale` refused before write (`ErrHPAManaged`); concurrent replica shift fails rollback `test` (HTTP 422) | Denied / `rollback_conflict` | `TestFailure2_HPABlocksScaleAndConcurrentHPAConflicts` + live `kind-vtcp` |
| 3 | Healthy pods but zero traffic in Prometheus | Missing/empty traffic is never silently treated as healthy; no blind rollback | `inconclusive` | `TestFailure3_NoTrafficIsInconclusive` |
| 4 | Concurrent human deploy (`v2 → v3`) during window | Rollback `test image == v2` returns HTTP 422 from apiserver; `v3` is preserved untouched | `rollback_conflict` | `TestFailure4_ConcurrentDeployTriggersRollbackConflict` + live `kind-vtcp` |
| 5 | Rollback recovery fails OR controller wakes past TTL | Unhealthy pods after rollback trigger alert (`rollback_failed`); expired TTL never blindly reverts (`outcome_unknown`) | `rollback_failed` / `outcome_unknown` | `TestFailure5_RollbackRecoveryFailsAndTTLExpiry` |

Additional invariants covered in `tests/chaos/failure_modes_test.go`:
- **Retry-loop suppression**: `TestCooldownBlocksRetryLoop` verifies post-rollback cooldown rejects immediate retries (`ErrCooldownActive`).
- **Secret & env redaction**: `TestSecretAndEnvRedaction` verifies `secrets` are refused, `env` values are redacted in `get`/`list`/`describe`, logs scrub tokens/passwords/PEM keys, and `k8s_patch_env` refuses `valueFrom`/`secretKeyRef` (`ErrUnsafeEnvSource`).

---

## v1.0 Reversibility Surface (Deployment Only)

VTCP only claims auto-reversibility for operations that can be deterministically inverted with a single RFC 6901 JSON Pointer and an RFC 6902 `test` guard:

| Tool | Reversible in v1.0? | Notes |
|---|---|---|
| `k8s_set_image` | Yes (Deployment) | Single container resolved strictly; forward & rollback patches include `test` on container name and image. |
| `k8s_patch_env` | Yes (literal env only) | Refuses `valueFrom`/`secretKeyRef` (`ErrUnsafeEnvSource`); rejects duplicate env keys. |
| `k8s_scale` | Yes (no HPA) | Queries `autoscaling/v2` HPAs first and blocks with `ErrHPAManaged` if targeted. |
| `k8s_list` / `k8s_get` / `k8s_describe` / `k8s_logs` / `k8s_events` | Read-only | Refuses `secrets`; omits container `env` values; bounds and scrubs logs. |
| `vtcp_plan` / `vtcp_status` | Read-only | Dry-run with server-side `dryRun=All`, hazard scan, SHA-256 digest, and saga status polling. |
| `patch_configmap`, `resize_pod`, `rollout_restart` | **Excluded** | ConfigMap propagation is delayed/non-atomic (`subPath` never updates); in-place memory shrink is best-effort; restart undo is just another restart. |

---

## What VTCP Does NOT Catch

Be explicit about limits before trusting any guardrail:
- **Green probes, wrong behavior**: A wrong database URL or bad feature flag that passes readiness probes with low traffic will look `verified` or `inconclusive` to the Oracle.
- **Irreversible side effects**: `set_image` looks reversible on the Deployment object, but if an `initContainer` runs a destructive DB migration, rolling back the image runs old code against the new schema. `vtcp_plan` and `vtcp doctor` warn on `initContainers`.
- **Agent shell `kubectl` bypass**: If Claude Code/Cursor/Codex holds a writable kubeconfig in its shell, it can bypass VTCP via `kubectl`. The real security boundary is credentials: give the agent **no write kubeconfig**, run VTCP in-cluster with its own `ServiceAccount`, and enable `--impersonate` so apiserver audit logs record the caller identity (`User-Agent: vtcp-saga/<id>` + `vtcp.io/saga=<id>`).
- **Operational footprint**: The standalone controller uses typed on-demand `client-go` reads rather than cluster-wide informer caches. That avoids large watch memory overhead on big clusters, at the cost of a small number of API requests per verification sample. Measure on your own cluster rather than trusting generic RAM claims.

---

## Quickstart

### 1. Build `vtcp` (Static, Zero CGO)

```bash
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/vtcp ./cmd/vtcp
./bin/vtcp init
./bin/vtcp doctor --namespace default --prometheus-url http://prometheus:9090
```

### 2. Deploy In-Cluster Controller (Helm + Prometheus, Recommended)

```bash
helm upgrade --install vtcp deploy/helm/vtcp \
  --namespace vtcp-system --create-namespace \
  --set targetNamespaces[0]=default \
  --set auth.mode=k8s-tokenreview \
  --set prometheus.url=http://prometheus-kube-prometheus-prometheus.monitoring.svc:9090
```

Connect your MCP client as a thin stdio proxy (closing the editor will **not** cancel active sagas):

```json
{
  "mcpServers": {
    "vtcp": {
      "command": "vtcp",
      "args": [
        "serve", "--stdio",
        "--controller-url", "http://vtcp.vtcp-system.svc:8080"
      ]
    }
  }
}
```

### 3. Best-Effort Local `--stdio` Mode (No Controller)

```bash
vtcp serve --stdio --namespaces default --state sqlite://$HOME/.vtcp/state.db
```

This mode prints an explicit `BEST-EFFORT` warning to `stderr`: every saga carries a hard TTL, and if the client exits before verification completes, the saga becomes `outcome_unknown` rather than blindly reverting later.

### 4. Inspect Sagas & Audit

```bash
vtcp sagas list --state-namespace vtcp-system
vtcp status <saga-id> --state-namespace vtcp-system
vtcp audit log --state sqlite://$HOME/.vtcp/state.db
```

Workload-specific PromQL overrides can be set via Deployment annotations (see [examples/deployment-promql-annotations.yaml](examples/deployment-promql-annotations.yaml)):
- `vtcp.io/promql-error-rate`
- `vtcp.io/promql-traffic`
- `vtcp.io/promql-freshness`

Ready-to-use configs live in [examples/](examples/):
- [claude-code-mcp.json](examples/claude-code-mcp.json) — Claude Code stdio proxy snippet
- [cursor-mcp.json](examples/cursor-mcp.json) — Cursor stdio proxy snippet
- [values-prometheus.yaml](examples/values-prometheus.yaml) — Helm values with Prometheus and impersonation enabled
- [deployment-promql-annotations.yaml](examples/deployment-promql-annotations.yaml) — custom PromQL annotations example

---

## Prior Art & Positioning

- **Kubernetes-MCP-Guard**: Binds approvals to plan/snapshot digests *before* execution, but does not verify outcomes or roll back afterward.
- **MCP Guardrail Gateway**: Snapshots, verifies, restores, and flags `rollback_failed`, but targets network devices (Cisco ISE/FMC/Meraki) without Kubernetes rollout/Prometheus metrics.
- **Argo Rollouts / Flagger**: Excellent metric analysis (`AnalysisTemplate`), but only for declarative releases rather than imperative agent/SRE changes.
- **STRATUS (NeurIPS 2025)**: Explores transactional no-regression remediation with an LLM undo agent; VTCP removes the LLM from the rollback path completely via deterministic RFC 6902 `test` patches.
- **kubemend / Azure SRE Agent / Komodor**: GitOps-only PR workflows (`kubemend`) or vendor-coupled platform agents; VTCP is an open-source, agent-neutral `commit confirmed` layer for live Kubernetes changes over your own Prometheus.

---

## Repository Structure

```text
cmd/vtcp/             # Unified vtcp CLI (init, doctor, serve, controller, status, sagas, audit, approve/deny)
pkg/commitconfirmed/  # RFC 6902 test planner, LeaseLocker, ConfigMapStore, secret-redacting Reader, Engine
pkg/oracles/          # K8sHealth (new-RS attribution), PromOracle, Composite structured verdicts
pkg/oracle/           # Core non-regression math, watermark & guard primitives
pkg/notify/           # Non-blocking webhook notifier
pkg/standalone/       # Fail-closed HTTP/controller & stdio proxy MCP server (+ impersonation)
pkg/localstore/       # Optional embedded pure-Go SQLite store (audit chain + out-of-band approvals)
pkg/localpki/         # Local Ed25519 CA + SPIFFE URI SAN leaf generator
pkg/auditcp/          # Signed audit checkpoints & offline tamper verifier
pkg/auth/             # Identity, SVID & approval primitives
pkg/ooc/              # Open Operational Contract Draft 2020-12 validator
spec/ooc/v1alpha1/    # Embedded JSON Schemas
deploy/helm/vtcp/     # Single-pod least-privilege Helm chart (zero secrets RBAC)
examples/             # Claude Code / Cursor MCP snippets, Helm values, PromQL annotations
tests/chaos/          # 5-scenario chaos tests & live kind proof script
tests/helm/           # Pure-Go Helm lint, RBAC, securityContext & schema tests
```

## Roadmap

- **v0.1.0 (shipped)**: In-cluster `commit confirmed` controller (`Lease` + `ConfigMap`), RFC 6902 `test` rollback, K8s + Prometheus oracles, `vtcp` CLI, 1-Pod Helm chart (`deploy/helm/vtcp`), 5-scenario chaos proof & live `kind` verification.
- **v0.2.0 (planned)**: Reproducible live Prometheus HTTP-500 rollback demo on `kind`, Argo CD PR/revert workflow for GitOps-managed apps, Slack/PagerDuty webhook payload templates, and optional canary pause/resume on standard Deployments.

## Verification

```bash
go vet ./...
go test -race -v ./tests/chaos/...
make verify
```

## Contributing, Security & License

- Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Report security issues privately — see [SECURITY.md](SECURITY.md).
- Release history — see [CHANGELOG.md](CHANGELOG.md).
- Licensed under the [Apache License 2.0](LICENSE).
