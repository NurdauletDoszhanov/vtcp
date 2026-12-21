# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-21

### Added
- **Structured Health Oracles (`pkg/oracles`)**:
  - `K8sHealth` and `PromOracle` (Prometheus/VictoriaMetrics/Thanos) with structured `verified`, `inconclusive`, and `regressed` verdicts (zero traffic or missing telemetry never returns `verified`).
  - `change` vs. `remediation` evaluation modes, new-`ReplicaSet` (`pod-template-hash`) attribution, `DynamicWindow` timing derivation, post-rollback `VerifyRecovery`, and `SeedDeploymentSnapshot` for controller restarts.
  - Per-workload PromQL override annotations (`vtcp.io/promql-error-rate`, `vtcp.io/promql-traffic`, `vtcp.io/promql-freshness`).
- **JunOS `commit confirmed` Engine (`pkg/commitconfirmed`)**:
  - Deterministic RFC 6902 JSON Patch planner with `test` preconditions for Deployment `k8s_set_image`, `k8s_patch_env` (literal env only), and `k8s_scale`.
  - Pre-flight `DetectHazards` for HPA, Argo CD, Flux, Helm releases, and `initContainers`; blocks `k8s_scale` with `ErrHPAManaged` when targeted by an HPA.
  - Native Kubernetes `coordination.k8s.io/v1` `Lease` locking, fencing transitions, and post-rollback cooldown (`ErrCooldownActive`) plus `ConfigMap` saga persistence (`vtcp-saga-<id>`) with hard TTL (`outcome_unknown`).
  - Safe namespace-scoped `Reader` (`k8s_list`, `k8s_get`, `k8s_describe`, `k8s_logs`, `k8s_events`).
- **Notifications & Standalone MCP Server (`pkg/notify`, `pkg/standalone`)**:
  - Non-blocking JSON webhook notifier for terminal saga incidents (5s timeout).
  - Unified MCP server supporting `--http` / `controller` modes and `--stdio` (durable controller proxy or explicitly warned best-effort local mode with TTL).
- **Unified CLI, Container & Helm Chart (`cmd/vtcp`, `Dockerfile`, `deploy/helm/vtcp`)**:
  - Commands: `init`, `doctor`, `serve`, `controller`, `status`, `sagas list`, `audit log`, `audit export`, `audit verify`, `approvals list`, `approve`, `deny`, `plan`, `version` (with SQLite `--state` support alongside `--pg-dsn`).
  - Multi-stage static `FROM scratch` `Dockerfile` (`65532:65532`).
  - Single-pod Helm chart with least-privilege namespace RBAC, JSON Schema rejecting `:latest` and `*` namespaces, and offline render tests (`tests/infra/test_standalone_helm_render.py`).
- **5-Scenario Chaos Suite & Live Proof (`tests/chaos`)**:
  - Automated Go chaos tests (`tests/chaos/failure_modes_test.go`) covering client disconnect rollback, HPA guard/conflict, zero-traffic `inconclusive`, concurrent deploy `rollback_conflict`, recovery failure/`outcome_unknown`, cooldown retry-loop blocking, and secret/env redaction.
  - Live `kind-vtcp` (`Kubernetes v1.37.0`) verification script (`tests/chaos/live_kind_chaos.sh`).
- **Open-Source Community & CI/CD Scaffolding**:
  - Apache-2.0 `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub Actions CI & tag release workflows, Dependabot, YAML issue forms, PR template, and copy-paste `examples/`.

### Security
- Fail-closed HTTP/controller startup requiring explicit `--auth` (`bearer`, `k8s-tokenreview`, or `spiffe`).
- Constant-time SHA-256 comparison for bearer tokens and optional Kubernetes `Impersonate-User`/`Impersonate-Group` propagation with `User-Agent: vtcp-saga/<id>`.
- Complete exclusion of `secrets` RBAC in `deploy/helm/vtcp`, redaction of container `env` values and log credentials, and refusal of `valueFrom`/`SecretKeyRef` mutations (`ErrUnsafeEnvSource`).
