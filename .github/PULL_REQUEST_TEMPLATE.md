## Summary

Describe what changed and why.

## Related Issue

Closes #

## Invariant & Verification Checklist

- [ ] Rollback path remains **100% deterministic / zero-LLM** (RFC 6902 JSON Patch with `test` preconditions)
- [ ] Unknown reversibility continues to **fail closed**
- [ ] Zero telemetry / zero traffic returns **`inconclusive`** (never `verified`)
- [ ] Standalone Helm chart grants **zero `secrets` access** and **zero wildcard (`*`) RBAC**
- [ ] `go vet ./...` passes
- [ ] `go test -race ./...` passes
- [ ] `go test -race -v ./tests/chaos/...` passes (if engine/oracle/server changed)
- [ ] `helm lint deploy/helm/vtcp` and `go test -race -v ./tests/helm/...` pass (if chart/values changed)
- [ ] No secrets, kubeconfigs, or compiled binaries are committed
