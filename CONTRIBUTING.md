# Contributing to VTCP

Thank you for contributing to VTCP! Every change should keep the `commit confirmed` core small, deterministic, well-tested, and honest about its boundaries.

## Prerequisites

- **Go** `1.26` (see `go.mod`)
- **Helm** `3.x`

- Optional: **kind** + **Docker** for live chaos verification

## Local Verification Commands

Run from the repository root:

```bash
go vet ./...
go test -race ./...
go test -race -v ./tests/chaos/...
helm lint deploy/helm/vtcp
go test -race -v ./tests/helm/...
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/vtcp ./cmd/vtcp && ./bin/vtcp version
```

Optional full verification suite (when all local tools are installed):

```bash
make verify
```

## Non-Negotiable Architectural Invariants

Please preserve these invariants in every PR:

1. **Zero-LLM Rollback Path**: Rollback in `pkg/commitconfirmed` must stay 100% deterministic via static RFC 6902 JSON Patch operations with `test` preconditions. Never invoke an LLM on the rollback path.
2. **Fail-Closed Unknown Reversibility**: Unknown tools or unsupported mutation types must be denied rather than allowed blindly.
3. **Single RFC 6901 JSON Pointer**: Mutations and rollbacks must resolve unambiguously to a single JSON Pointer (reject duplicate containers or duplicate env keys).
4. **Honest `inconclusive` Verdict**: Missing Prometheus telemetry, stale watermarks, or zero traffic must yield `inconclusive`—never silently `verified`.
5. **Least-Privilege RBAC**: Standalone Helm manifests must never grant `secrets` read access or wildcard (`*`) resources/verbs.
6. **Typed `client-go` Only**: Zero shell/subprocess interpolation (`os/exec`) in Kubernetes tool handlers.
7. **Keep Legacy & Standalone Side-by-Side**: Do not break existing packages under `internal/k8sops`, `cmd/vtcp-gateway`, `cmd/vtcp-graph`, `cmd/vtcp-operator`, or `deploy/helm/vtcp`.

## Adding a Failure Scenario to `tests/chaos/`

1. Add a focused test function in `tests/chaos/failure_modes_test.go` using `newRFC6902FakeClient` (which enforces real RFC 6902 `"op":"test"` semantics returning HTTP 422 on mismatch).
2. If the scenario can be reproduced cleanly on a real Kubernetes apiserver without external SaaS dependencies, add a live check to `tests/chaos/live_kind_chaos.sh`.
3. Update the **Failure-Mode Proof Table** in `README.md` with the new test name and terminal saga phase.

## Commit Format & PR Checklist

Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat`, `fix`, `docs`, `test`, `chore`, `refactor`, `build`).

Before opening a pull request, confirm:
- [ ] `go vet ./...` passes
- [ ] `go test -race ./...` passes
- [ ] Relevant chaos or Helm render tests pass
- [ ] Documentation / `README.md` honestly reflects any new limits or behavior changes
- [ ] No secrets, kubeconfigs, or binaries are committed
