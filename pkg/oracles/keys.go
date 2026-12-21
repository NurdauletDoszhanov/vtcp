// Package oracles provides real-world Kubernetes health, Prometheus telemetry,
// and composite non-regression outcome oracles implementing pkg/tnr.Oracle.
package oracles

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
	"github.com/NurdauletDoszhanov/vtcp/pkg/tnr"
)

// Lifecycle is optionally implemented by oracles that capture pre-mutation
// state before a step executes and release per-transaction state when finished.
type Lifecycle interface {
	Before(ctx context.Context, req tnr.ExecRequest) error
	Forget(txID string)
}

// Target identifies a parsed canonical Kubernetes resource key (k8s/<ns>/<kind>/<name>).
type Target struct {
	Namespace string
	Kind      string
	Name      string
}

var (
	// safeLabelValRE permits only safe identifier characters for PromQL label
	// matchers and K8s names, strictly rejecting quotes, backslashes, braces,
	// brackets, regex metacharacters, whitespace, and control characters.
	safeLabelValRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$`)
	safeDurationRE = regexp.MustCompile(`^[1-9][0-9]*[smhdwy]$`)
)

// ValidateSafeLabel validates a Prometheus/Kubernetes label value against a
// strict allow-list, preventing PromQL injection and path traversal.
func ValidateSafeLabel(val string) error {
	if !safeLabelValRE.MatchString(val) || strings.Contains(val, "..") {
		return fmt.Errorf("%w: unsafe label value %q", oracle.ErrInvalidInput, val)
	}
	return nil
}

// ValidateDNS1123 validates that val is a valid Kubernetes DNS-1123 subdomain
// (and safe label).
func ValidateDNS1123(val string) error {
	if err := ValidateSafeLabel(val); err != nil {
		return err
	}
	if errs := validation.IsDNS1123Subdomain(val); len(errs) > 0 {
		return fmt.Errorf("%w: invalid DNS-1123 name %q: %s", oracle.ErrInvalidInput, val, strings.Join(errs, "; "))
	}
	return nil
}

// ParseResourceKey parses a canonical k8s/<namespace>/<kind>/<name> key,
// normalizes known singular/plural resource kinds, and validates DNS-1123 names.
func ParseResourceKey(key string) (Target, error) {
	parts := strings.Split(key, "/")
	if len(parts) != 4 || parts[0] != "k8s" {
		return Target{}, fmt.Errorf("%w: resource key %q must have format k8s/<namespace>/<kind>/<name>", oracle.ErrInvalidInput, key)
	}
	ns, rawKind, name := parts[1], parts[2], parts[3]
	if err := ValidateSafeLabel(ns); err != nil {
		return Target{}, fmt.Errorf("invalid namespace in resource key: %w", err)
	}
	if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
		return Target{}, fmt.Errorf("%w: invalid namespace %q: %s", oracle.ErrInvalidInput, ns, strings.Join(errs, "; "))
	}
	if err := ValidateDNS1123(name); err != nil {
		return Target{}, fmt.Errorf("invalid name in resource key: %w", err)
	}
	kind, err := normalizeKind(rawKind)
	if err != nil {
		return Target{}, err
	}
	return Target{Namespace: ns, Kind: kind, Name: name}, nil
}

func normalizeKind(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pod", "pods":
		return "pods", nil
	case "deployment", "deployments":
		return "deployments", nil
	case "statefulset", "statefulsets":
		return "statefulsets", nil
	case "daemonset", "daemonsets":
		return "daemonsets", nil
	case "replicaset", "replicasets":
		return "replicasets", nil
	case "service", "services":
		return "services", nil
	default:
		return "", fmt.Errorf("%w: unsupported resource kind %q", oracle.ErrInvalidInput, raw)
	}
}

func finiteNonNeg(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func realSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func defaultIsReadonly(tool string) bool {
	switch tool {
	case "k8s_get", "k8s_describe", "k8s_list", "k8s_logs", "k8s_events", "vtcp_plan", "vtcp_status":
		return true
	default:
		return false
	}
}
