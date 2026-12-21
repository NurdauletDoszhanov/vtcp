GO ?= go
HELM ?= $(shell if [ -x /usr/local/bin/helm ]; then echo /usr/local/bin/helm; else echo helm; fi)

.PHONY: build test chaos-test helm-lint verify clean

build: ## Build static zero-CGO vtcp binary
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags='-s -w' -o bin/vtcp ./cmd/vtcp

test: ## Run Go vet and unit tests with race detector
	$(GO) vet ./...
	$(GO) test -race ./...

chaos-test: ## Run 5-scenario commit-confirmed chaos suite
	$(GO) test -race -v ./tests/chaos/...

helm-lint: ## Lint and render the Helm chart offline
	$(HELM) lint deploy/helm/vtcp
	$(HELM) template vtcp deploy/helm/vtcp -n vtcp-system -f examples/values-prometheus.yaml >/dev/null

verify: test helm-lint build ## Run full local verification gate

clean: ## Remove build artifacts
	rm -rf bin dist
