// Package standalone provides the commit-confirmed MCP server (--stdio proxy
// or best-effort local, and --http / controller modes) with fail-closed auth
// and optional Kubernetes Impersonation.
package standalone

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
)

// ErrKubeconfigRefused is returned when VTCP_DEV_KIND_GUARD=1 refuses an unsafe kubeconfig.
var ErrKubeconfigRefused = errors.New("standalone: kubeconfig refused by host-isolation guard")

// LoadRESTConfig loads a Kubernetes REST config. When VTCP_DEV_KIND_GUARD=1 is
// set (used by repo tests and live kind verification), it enforces strict host
// isolation: never ~/.kube/config, kind-* context only, loopback API, port != 6443.
func LoadRESTConfig(kubeconfig, contextName string) (*rest.Config, error) {
	if os.Getenv("VTCP_DEV_KIND_GUARD") == "1" {
		return loadGuardedRESTConfig(kubeconfig, contextName)
	}
	if kubeconfig == "" && os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return rest.InClusterConfig()
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{}
	if contextName != "" {
		overrides.CurrentContext = contextName
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("standalone: load kubeconfig: %w", err)
	}
	return cfg, nil
}

func loadGuardedRESTConfig(kubeconfig, ctxName string) (*rest.Config, error) {
	if kubeconfig == "" {
		if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
			return rest.InClusterConfig()
		}
		return nil, fmt.Errorf("%w: not in a cluster and no explicit kubeconfig given", ErrKubeconfigRefused)
	}
	if home, err := os.UserHomeDir(); err == nil {
		hostCfg := filepath.Join(home, ".kube", "config")
		if samePath(kubeconfig, hostCfg) {
			return nil, fmt.Errorf("%w: refusing to use host kubeconfig %s", ErrKubeconfigRefused, hostCfg)
		}
	}
	raw, err := clientcmd.LoadFromFile(kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot parse %s: %v", ErrKubeconfigRefused, kubeconfig, err)
	}
	if ctxName == "" {
		ctxName = raw.CurrentContext
	}
	if !strings.HasPrefix(ctxName, "kind-") {
		return nil, fmt.Errorf("%w: context %q is not a kind-* context", ErrKubeconfigRefused, ctxName)
	}
	c, ok := raw.Contexts[ctxName]
	if !ok || c == nil {
		return nil, fmt.Errorf("%w: context %q not found in %s", ErrKubeconfigRefused, ctxName, kubeconfig)
	}
	cl, ok := raw.Clusters[c.Cluster]
	if !ok || cl == nil {
		return nil, fmt.Errorf("%w: cluster %q of context %q not found", ErrKubeconfigRefused, c.Cluster, ctxName)
	}
	u, err := url.Parse(cl.Server)
	if err != nil || u.Scheme != "https" {
		return nil, fmt.Errorf("%w: server %q is not a valid https URL", ErrKubeconfigRefused, cl.Server)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, fmt.Errorf("%w: server %q is not a loopback endpoint", ErrKubeconfigRefused, cl.Server)
	}
	port := 443
	if ps := u.Port(); ps != "" {
		n, perr := strconv.Atoi(ps)
		if perr != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("%w: server %q has an invalid port", ErrKubeconfigRefused, cl.Server)
		}
		port = n
	}
	if port == 6443 {
		return nil, fmt.Errorf("%w: server %q uses host port 6443", ErrKubeconfigRefused, cl.Server)
	}
	return clientcmd.NewNonInteractiveClientConfig(*raw, ctxName, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
}

func samePath(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	if err1 != nil || err2 != nil {
		return false
	}
	ra, _ = filepath.Abs(ra)
	rb, _ = filepath.Abs(rb)
	if ra == rb {
		return true
	}
	ia, e1 := os.Stat(ra)
	ib, e2 := os.Stat(rb)
	return e1 == nil && e2 == nil && os.SameFile(ia, ib)
}

// NewClientFactory returns a ClientFactory cloning base, stamping UserAgent,
// and optionally configuring Kubernetes Impersonate-User / Impersonate-Group.
func NewClientFactory(base *rest.Config, allowImpersonate bool) commitconfirmed.ClientFactory {
	return func(userAgent, impersonateUser string, impersonateGroups []string) (kubernetes.Interface, error) {
		if base == nil {
			return nil, fmt.Errorf("standalone: nil base rest config")
		}
		cfg := rest.CopyConfig(base)
		if userAgent != "" {
			cfg.UserAgent = userAgent
		}
		if allowImpersonate && impersonateUser != "" {
			cfg.Impersonate = rest.ImpersonationConfig{
				UserName: impersonateUser,
				Groups:   append([]string(nil), impersonateGroups...),
			}
		}
		return kubernetes.NewForConfig(cfg)
	}
}
