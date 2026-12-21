# VTCP — `commit confirmed` for Kubernetes AI Agents

[![CI](https://github.com/NurdauletDoszhanov/vtcp/actions/workflows/ci.yml/badge.svg)](https://github.com/NurdauletDoszhanov/vtcp/actions/workflows/ci.yml)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Every mutating action an AI agent takes in Kubernetes works like JunOS `commit confirmed`. If health checks or Prometheus metrics don't confirm the change — or if nobody calls `vtcp_confirm` before the deadline — VTCP rolls it back deterministically with zero LLM calls on the rollback path.**

VTCP is an open-source, single-binary Go controller and MCP server (`--stdio` proxy or Streamable HTTP) with **zero external database dependencies** (state lives in Kubernetes `ConfigMap` sagas/approvals and `coordination.k8s.io/v1` `Lease` locks) and **K8s + Prometheus** health oracles.

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent (projected SA token, audience=vtcp)"]
    Proxy["vtcp serve --stdio --controller-url ..."]
    Ctrl["VTCP Controller (1 Pod, Recreate + Leader Election)"]
    Auth["TokenReview(aud=vtcp) + SAR(vtcp.io/sagas)"]
    Plan["Pre-flight Plan (RFC 6902 patch, SHA-256 digest, dryRun=All, hazards)"]
    State["Lease locks (fenced) + ConfigMap sagas (RV CAS) & approvals"]
    Oracle["Oracle Window (K8sHealth new-RS + Prometheus s0 persisted)"]
    Rollback["Zero-LLM RFC 6902 test Rollback + VerifyRecovery"]

    Agent --> Proxy
    Proxy -->|"Streamable HTTP /mcp or REST /v1/*"| Auth
    Agent -.->|"Authenticated HTTP /mcp"| Auth
    Auth --> Ctrl
    Ctrl --> Plan
    Ctrl --> State
    Ctrl --> Oracle
    Oracle -->|"verified"| State
    Oracle -->|"inconclusive -> awaiting_confirm"| State
    State -->|"vtcp_confirm"| State
    State -->|"deadline expired (confirm-required)"| Rollback
    Oracle -->|"regressed"| Rollback
    Rollback -->|"HTTP 422 test -> rollback_conflict"| State
    Rollback -->|"recovered -> rolled_back"| State
```

Mutations return immediately with `{saga_id, phase: "applied", confirm_mode, digest, verify_window_s, expires_at}`. Agents poll `vtcp_status` (and call `vtcp_confirm` when telemetry is inconclusive) instead of holding long-lived tool calls open. If the editor or stdio client disconnects mid-window — or even if the controller Pod restarts mid-window — the **in-cluster controller restores both `K8sHealth` and Prometheus `s0` baselines from the saga ConfigMap and finishes verification and rollback independently**.

### Confirmation Modes (`--confirm-mode`)

- **`confirm-required` (default — true JunOS `commit confirmed`)**:
  - `VerdictVerified` → transitions to `verified` automatically.
  - `VerdictRegressed` → deterministic RFC 6902 `test`-guarded rollback (`rolled_back`, `rollback_conflict`, or `rollback_failed`).
  - `VerdictInconclusive` (e.g., zero traffic) → enters `awaiting_confirm` and keeps the fenced Lease active until either an operator/agent calls `vtcp_confirm` (`verified`) or the confirmation deadline expires (automatic RFC 6902 `test`-guarded rollback).
- **`auto-rollback` (opt-in)**:
  - Rolls back on detected regressions, while `inconclusive` and expired TTLs fail open to terminal `inconclusive` / `outcome_unknown` without reverting.

---

## Power-System Relay Protection Trade-Offs

In power-system relay protection, four requirements pull against each other. VTCP frames its Oracle design explicitly around the same trade-offs:

| Principle | Meaning for K8s AI Agents | VTCP Design Decision |
|---|---|---|
| **Selectivity** | Roll back only the guilty change, not a traffic spike or neighbor deploy. | Baseline `s0` captured before mutation and persisted in the saga ConfigMap; `pod-template-hash` attributes failures to the new ReplicaSet; remediation mode compares against degraded baseline instead of assuming healthy. |
| **Sensitivity** | Detect degradation even at low traffic without crying wolf. | `AnalysisTemplate`-style consecutive failure limits + hard container/restart cutoffs; zero traffic yields `inconclusive` (never `verified`). |
| **Speed** | Cut off a bad rollout quickly. | `DynamicWindow` derives settle/interval/samples from `replicas`, `maxSurge` (handling percentage values like `"25%"`), `minReadySeconds`, and Prometheus scrape interval; K8s hard errors abort immediately. |
| **Reliability** | Never false-trip into a second incident and never clobber concurrent edits. | RFC 6902 JSON Patch `test` rejects rollback with `rollback_conflict` (HTTP 422 test failure; non-test validation 422s become `rollback_failed`); `Lease` fencing tokens and `ConfigMap` `ResourceVersion` CAS prevent stale or duplicate reconcilers from overwriting terminal phases. |

---

## Failure-Mode Proof Table (Chaos & Regression Scenarios)

Every claim below is backed by automated Go chaos tests ([failure_modes_test.go](tests/chaos/failure_modes_test.go)), controller/security unit tests (`pkg/commitconfirmed`, `pkg/standalone`), and live Kubernetes verification on `kind-vtcp` ([live_kind_chaos.sh](tests/chaos/live_kind_chaos.sh) — recorded asciicast: [live-kind-chaos.cast](docs/demo/live-kind-chaos.cast)):

| # | Scenario | Expected Behavior | Terminal Phase | Automated Test |
|---|---|---|---|---|
| 1 | Client killed mid-window after `set_image` | Controller survives disconnect, detects broken image on new ReplicaSet, applies RFC 6902 rollback, runs `VerifyRecovery` | `rolled_back` | `TestFailure1_ClientKilledMidWindow` + live `kind-vtcp` |
| 2 | HPA manages Deployment / concurrent replica change | `k8s_scale` refused before write (`ErrHPAManaged`); concurrent replica shift fails rollback `test` (HTTP 422) | Denied / `rollback_conflict` | `TestFailure2_HPABlocksScaleAndConcurrentHPAConflicts` + live `kind-vtcp` |
| 3 | Healthy pods but zero traffic in Prometheus | Never silently treated as healthy: `confirm-required` awaits `vtcp_confirm` then rolls back on deadline; `auto-rollback` ends `inconclusive` | `awaiting_confirm` → `rolled_back` / `verified` (or `inconclusive`) | `TestFailure3_NoTrafficIsInconclusive` + `TestConfirmRequiredLifecycleAndMaxSurgePercent` |
| 4 | Concurrent human deploy (`v2 → v3`) during window | Rollback `test image == v2` returns HTTP 422 from apiserver; `v3` is preserved untouched | `rollback_conflict` | `TestFailure4_ConcurrentDeployTriggersRollbackConflict` + live `kind-vtcp` |
| 5 | Rollback recovery fails OR unconfirmed/expired deadline | Unhealthy pods after rollback trigger alert (`rollback_failed`); `confirm-required` rolls back on deadline; `auto-rollback` marks `outcome_unknown` | `rollback_failed` / `rolled_back` / `outcome_unknown` | `TestFailure5_RollbackRecoveryFailsAndTTLExpiry` |
| 6 | Controller Pod restarts mid-window | Restores Prometheus `s0` baseline and `PhaseAccepted` patch state (via `vtcp.io/saga` annotation); enforces `Lease` fencing token & `ConfigMap` RV CAS | `rolled_back` / `denied` / `rollback_conflict` | `TestPromBaselinePersistedAcrossControllerRestart`, `TestPhaseAcceptedCrashRecovery`, `TestConfigMapCASAndTerminalImmutability` |

Additional invariants covered:
- **Retry-loop suppression**: `TestCooldownBlocksRetryLoop` verifies post-rollback cooldown rejects immediate retries (`ErrCooldownActive`).
- **Secret & env redaction**: `TestSecretAndEnvRedaction` verifies `secrets` are refused, `env` values are redacted in `get`/`list`/`describe`, logs scrub tokens/passwords/PEM keys, and `k8s_patch_env` refuses `valueFrom`/`secretKeyRef` (`ErrUnsafeEnvSource`).
- **Auth/authz regression**: `TestTokenReviewAudienceSARAndActorSpoofingBlocked` proves `TokenReview` binds `audience=vtcp`, missing `vtcp.io/sagas` SAR returns `403`, cross-namespace access is denied, REST `actor`/`impersonate_groups` spoofing is ignored, and agents cannot call `POST /v1/approvals`.

---

## v0.1 Reversibility Surface (Deployment Only)

VTCP only claims auto-reversibility for operations that can be deterministically inverted with a single RFC 6901 JSON Pointer and an RFC 6902 `test` guard:

| Tool | Reversible in v0.1? | Notes |
|---|---|---|
| `k8s_set_image` | Yes (Deployment) | Single container resolved strictly; forward & rollback patches include `test` on container name and image. |
| `k8s_patch_env` | Yes (literal env only) | Refuses `valueFrom`/`secretKeyRef` (`ErrUnsafeEnvSource`); rejects duplicate env keys. |
| `k8s_scale` | Yes (no HPA) | Queries `autoscaling/v2` HPAs first and blocks with `ErrHPAManaged` if targeted. |
| `vtcp_confirm` | Confirmation | Explicitly confirms a non-terminal saga (`verified`) and releases its resource `Lease`. |
| `k8s_list` / `k8s_get` / `k8s_describe` / `k8s_logs` / `k8s_events` | Read-only | Refuses `secrets`; omits container `env` values; bounds and scrubs logs. |
| `vtcp_plan` / `vtcp_status` | Read-only | Dry-run with server-side `dryRun=All`, hazard scan, SHA-256 digest, and saga status polling. |
| `patch_configmap`, `resize_pod`, `rollout_restart` | **Excluded** | ConfigMap propagation is delayed/non-atomic (`subPath` never updates); in-place memory shrink is best-effort; restart undo is just another restart. |

---

## Security Architecture

- **No cluster-wide `impersonate`**: VTCP never requests `impersonate` on `users` or `groups`.
- **Audience-bound `TokenReview` + `SubjectAccessReview`**: In `k8s-tokenreview` mode (default), VTCP validates tokens strictly with `Audiences: ["vtcp"]` (configurable via `--token-audience`) and authorizes every REST and MCP request via `SubjectAccessReview` against virtual resources:
  - `vtcp.io/sagas` (`get`, `list`, `create`) for agents — see [examples/agent-rbac.yaml](examples/agent-rbac.yaml).
  - `vtcp.io/approvals` (`get`, `list`, `create`) for human L2 approvers only.
- **Projected token prevents `kubectl` bypass**: Because the Kubernetes API server rejects tokens scoped to `audience: vtcp`, an agent holding no writable kubeconfig cannot bypass VTCP via shell `kubectl`.
- **Server-side actor attribution**: `MutateRequest.Actor` and approval `Operator` are never decoded from wire JSON; they are always stamped from the verified `TokenReview`/bearer principal into sagas, approvals, Kubernetes Events, and `User-Agent: vtcp-saga/<id>`.
- **NetworkPolicy & Pod hardening**: The Helm chart enables `NetworkPolicy` by default, sets `strategy.type: Recreate` with Kubernetes `Lease` leader election (`vtcp-controller-leader`), runs non-root (`65532:65532`) with `readOnlyRootFilesystem: true`, drops all capabilities, and requests zero `secrets` RBAC.

---

## What VTCP Does NOT Catch

Be explicit about limits before trusting any guardrail:
- **Green probes, wrong behavior**: A wrong database URL or bad feature flag that passes readiness probes with low traffic will look `verified` or `inconclusive` to the Oracle.
- **Irreversible side effects**: `set_image` looks reversible on the Deployment object, but if an `initContainer` runs a destructive DB migration, rolling back the image runs old code against the new schema. `vtcp_plan` and `vtcp doctor` warn on `initContainers`.
- **Local `--stdio` without controller**: If a developer gives Claude Code/Cursor/Codex a writable local kubeconfig and runs `--stdio` without `--controller-url`, the agent can invoke `kubectl` directly and early client exit ends rollback supervision. Use the in-cluster controller + projected token (`audience: vtcp`) for real enforcement.
- **Operational footprint**: The standalone controller uses typed on-demand `client-go` reads rather than cluster-wide informer caches. That avoids large watch memory overhead on big clusters, at the cost of a small number of API requests per verification sample. Measure on your own cluster rather than trusting generic RAM claims.

---

## Quickstart

### 1. Build `vtcp` (Static, Zero CGO)

```bash
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/vtcp ./cmd/vtcp
./bin/vtcp doctor --namespace default --prometheus-url http://prometheus:9090
```

### 2. Deploy In-Cluster Controller (Helm + Prometheus, Recommended)

```bash
helm upgrade --install vtcp deploy/helm/vtcp \
  --namespace vtcp-system --create-namespace \
  --set targetNamespaces[0]=default \
  --set auth.mode=k8s-tokenreview \
  --set auth.audience=vtcp \
  --set confirmMode=confirm-required \
  --set prometheus.url=http://prometheus-kube-prometheus-prometheus.monitoring.svc:9090
```

Apply least-privilege agent RBAC from [examples/agent-rbac.yaml](examples/agent-rbac.yaml) and connect your MCP client as a thin stdio proxy (closing the editor will **not** cancel active sagas):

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

### 3. Manage Sagas & L2 Approvals

```bash
vtcp sagas list --state-namespace vtcp-system
vtcp status <saga-id> --state-namespace vtcp-system
vtcp confirm <saga-id> --state-namespace vtcp-system

vtcp approve --namespace default --deployment api --digest <sha256> --state-namespace vtcp-system
vtcp deny    --namespace default --deployment api --digest <sha256> --state-namespace vtcp-system
vtcp approvals list --state-namespace vtcp-system
```

### 4. Best-Effort Local `--stdio` Mode (No Controller)

```bash
vtcp serve --stdio --namespaces default
```

This mode prints an explicit `BEST-EFFORT` warning to `stderr`: if the client exits before verification completes, rollback supervision stops with it.

Workload-specific PromQL overrides can be set via Deployment annotations (see [examples/deployment-promql-annotations.yaml](examples/deployment-promql-annotations.yaml)):
- `vtcp.io/promql-error-rate`
- `vtcp.io/promql-traffic`
- `vtcp.io/promql-freshness`

Ready-to-use configs live in [examples/](examples/):
- [agent-rbac.yaml](examples/agent-rbac.yaml) — least-privilege `vtcp.io/sagas` Role + projected token snippet
- [claude-code-mcp.json](examples/claude-code-mcp.json) — Claude Code stdio proxy snippet
- [cursor-mcp.json](examples/cursor-mcp.json) — Cursor stdio proxy snippet
- [values-prometheus.yaml](examples/values-prometheus.yaml) — Helm values with Prometheus enabled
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
cmd/vtcp/             # Unified vtcp CLI (doctor, serve, controller, status, confirm, sagas, approvals, approve/deny)
pkg/commitconfirmed/  # RFC 6902 test planner, LeaseLocker (fenced), ConfigMapStore (CAS), ConfigMap approvals, leader election, Reader, Engine
pkg/oracles/          # K8sHealth (new-RS attribution), PromOracle (persisted s0 baseline), Composite structured verdicts
pkg/oracle/           # Core non-regression math, watermark & guard primitives
pkg/notify/           # Non-blocking webhook notifier
pkg/standalone/       # Fail-closed HTTP/controller & stdio proxy MCP server (TokenReview aud + SAR)
deploy/helm/vtcp/     # Single-pod least-privilege Helm chart (Recreate, NetworkPolicy, zero secrets/impersonate)
docs/demo/            # Recorded live kind-vtcp asciinema demo (live-kind-chaos.cast)
examples/             # Agent RBAC, Claude Code / Cursor MCP snippets, Helm values, PromQL annotations
tests/chaos/          # Failure-mode chaos tests & live kind proof script
tests/helm/           # Pure-Go Helm lint, RBAC, NetworkPolicy, securityContext & schema tests
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
go test -race -tags integration -count=1 ./...
make verify
```

## Contributing, Security & License

- Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Report security issues privately — see [SECURITY.md](SECURITY.md).
- Release history — see [CHANGELOG.md](CHANGELOG.md).
- Licensed under the [Apache License 2.0](LICENSE).
