# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-21

### Added
- **Structured Health Oracles (`pkg/oracles`)**:
  - `K8sHealth` and `PromOracle` (Prometheus/VictoriaMetrics/Thanos) with structured `verified`, `inconclusive`, and `regressed` verdicts (zero traffic or missing telemetry never returns `verified`).
  - Persisted Prometheus baseline snapshots (`PromBaselineSnapshot` via `ExportBaseline`/`SeedBaseline`) stored in the saga `ConfigMap` so controller restarts retain `s0`.
  - `change` vs. `remediation` evaluation modes, new-`ReplicaSet` (`pod-template-hash`) attribution, `DynamicWindow` timing derivation (using `intstr.GetScaledValueFromIntOrPercent` for percentage `maxSurge`), post-rollback `VerifyRecovery`, and `SeedDeploymentSnapshot`.
  - Per-workload PromQL override annotations (`vtcp.io/promql-error-rate`, `vtcp.io/promql-traffic`, `vtcp.io/promql-freshness`).
- **JunOS `commit confirmed` Engine (`pkg/commitconfirmed`)**:
  - Deterministic RFC 6902 JSON Patch planner with `test` preconditions for Deployment `k8s_set_image`, `k8s_patch_env` (literal env only), and `k8s_scale`.
  - True `commit confirmed` mode (`confirm-required` default) with `awaiting_confirm` phase, `vtcp_confirm` / `Engine.Confirm`, and automatic RFC 6902 `test`-guarded rollback on unconfirmed deadline expiry; opt-in `auto-rollback` mode preserves `inconclusive` / `outcome_unknown`.
  - Kubernetes `Lease` leader election (`vtcp-controller-leader`), fenced resource locking (`ValidateFenceHolder` checked before forward and rollback patches), and `ConfigMap` saga optimistic concurrency (`ResourceVersion` CAS + terminal-phase immutability).
  - `PhaseAccepted` crash recovery via the `vtcp.io/saga` Deployment annotation.
  - Native `ConfigMap`-backed L2 approval store (`vtcp-approval-<id>`) bound to SHA-256 plan digests.
  - Pre-flight `DetectHazards` for HPA, Argo CD, Flux, Helm releases, and `initContainers`; blocks `k8s_scale` with `ErrHPAManaged` when targeted by an HPA.
  - Safe namespace-scoped `Reader` (`k8s_list`, `k8s_get`, `k8s_describe`, `k8s_logs`, `k8s_events`).
- **Notifications & Standalone MCP Server (`pkg/notify`, `pkg/standalone`)**:
  - Non-blocking JSON webhook notifier for terminal saga incidents (5s timeout).
  - Unified MCP server supporting `--http` / `controller` modes and `--stdio` (durable controller proxy or explicitly warned best-effort local mode) with `vtcp_confirm` and `/v1/sagas/{id}/confirm` + `/v1/approvals`.
- **Unified CLI, Container & Helm Chart (`cmd/vtcp`, `Dockerfile`, `deploy/helm/vtcp`)**:
  - Commands: `version`, `doctor`, `serve`, `controller`, `status`, `confirm`, `sagas list`, `approvals list`, `approve`, `deny`.
  - Multi-stage static `FROM scratch` `Dockerfile` (`65532:65532`).
  - Single-pod Helm chart with `strategy: Recreate`, leader election, `NetworkPolicy`, least-privilege namespace RBAC, JSON Schema rejecting `:latest` and `*` namespaces, and pure-Go chart tests (`tests/helm/chart_test.go`).
- **Chaos Suite & Live Proof (`tests/chaos`)**:
  - Automated Go chaos tests (`tests/chaos/failure_modes_test.go`) covering client disconnect rollback, HPA guard/conflict, zero-traffic `awaiting_confirm`/`inconclusive`, concurrent deploy `rollback_conflict`, recovery failure/`outcome_unknown`, cooldown retry-loop blocking, and secret/env redaction.
  - Live `kind-vtcp` verification script (`tests/chaos/live_kind_chaos.sh`).
- **Open-Source Community & CI/CD Scaffolding**:
  - Apache-2.0 `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub Actions CI & tag release workflows, Dependabot, YAML issue forms, PR template, and `examples/` (including `examples/agent-rbac.yaml`).

### Security
- Fail-closed HTTP/controller startup requiring explicit `--auth` (`k8s-tokenreview` or `bearer`).
- Audience-bound `TokenReview` (`--token-audience`, default `vtcp`) paired with `SubjectAccessReview` on virtual resources `vtcp.io/sagas` and `vtcp.io/approvals` (no cluster-wide `impersonate` ClusterRole).
- `MutateRequest.Actor` and approval `Operator` excluded from wire JSON (`json:"-"`) and always stamped server-side from the verified principal, correlated via `User-Agent: vtcp-saga/<id>` and `vtcp.io/saga=<id>`.
- Narrowed `IsRollbackConflict` so only HTTP 422 RFC 6902 `test`-failure errors classify as `rollback_conflict`; non-test validation 422s classify as `rollback_failed`.
- Complete exclusion of `secrets` RBAC in `deploy/helm/vtcp`, redaction of container `env` values and log credentials, and refusal of `valueFrom`/`SecretKeyRef` mutations (`ErrUnsafeEnvSource`).
