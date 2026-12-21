package standalone

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/notify"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracles"
)

// Runtime bundles the live Kubernetes components backing HTTP, controller, or local stdio mode.
type Runtime struct {
	Client    kubernetes.Interface
	Engine    *commitconfirmed.Engine
	Reader    *commitconfirmed.Reader
	Approvals *commitconfirmed.ConfigMapApprovalStore
	Notifier  *notify.WebhookNotifier
}

// Close releases optional background resources.
func (r *Runtime) Close() {
	if r == nil {
		return
	}
	if r.Notifier != nil {
		r.Notifier.Wait()
	}
}

// BuildRuntime builds the live Kubernetes client, oracles, notifier,
// ConfigMap approval store, Engine, and Reader from cfg.
func BuildRuntime(ctx context.Context, cfg Config, log *slog.Logger) (*Runtime, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	rc, err := LoadRESTConfig(cfg.Kubeconfig, cfg.Context)
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, fmt.Errorf("standalone: kubernetes client: %w", err)
	}

	rt := &Runtime{
		Client:    cs,
		Approvals: commitconfirmed.NewConfigMapApprovalStore(cs, cfg.StateNamespace),
	}
	if strings.TrimSpace(cfg.WebhookURL) != "" {
		n, err := notify.NewWebhookNotifier(cfg.WebhookURL, cfg.WebhookToken, log)
		if err != nil {
			rt.Close()
			return nil, err
		}
		rt.Notifier = n
	}

	settle := 10 * time.Second
	if cfg.OverrideSettle != nil {
		settle = *cfg.OverrideSettle
	}
	interval := 5 * time.Second
	if cfg.OverrideInterval != nil {
		interval = *cfg.OverrideInterval
	}
	samples := 2
	if cfg.OverrideSamples != nil && *cfg.OverrideSamples > 0 {
		samples = *cfg.OverrideSamples
	}

	kh, err := oracles.NewK8sHealth(oracles.K8sHealthConfig{
		Client:      cs,
		SettleDelay: settle,
		Interval:    interval,
		Samples:     samples,
		Consecutive: 2,
	})
	if err != nil {
		rt.Close()
		return nil, err
	}

	var tel *oracles.PromOracle
	if strings.TrimSpace(cfg.PrometheusURL) != "" {
		po, err := oracles.NewPromOracle(oracles.PromConfig{
			Endpoint:                  cfg.PrometheusURL,
			Preset:                    oracles.PromPreset(cfg.PrometheusPreset),
			BearerTokenFile:           cfg.PrometheusBearerTokenFile,
			Samples:                   samples,
			SampleInterval:            interval,
			CheckerConfig:             oracle.DefaultConfig(),
			QueryOverrides:            oracles.DeploymentAnnotationQueryOverrides(cs),
			AllowInconclusiveBaseline: true,
		})
		if err != nil {
			rt.Close()
			return nil, err
		}
		tel = po
	}
	var comp *oracles.Composite
	if tel != nil {
		comp, err = oracles.NewComposite(kh, tel)
	} else {
		comp, err = oracles.NewComposite(kh, nil)
	}
	if err != nil {
		rt.Close()
		return nil, err
	}

	eng, err := commitconfirmed.NewEngine(commitconfirmed.Config{
		Client:            cs,
		ClientFactory:     NewClientFactory(rc),
		StateNamespace:    cfg.StateNamespace,
		AllowedNamespaces: cfg.AllowedNamespaces,
		K8sOracle:         kh,
		Oracle:            comp,
		Notifier:          rt.Notifier,
		Approvals:         rt.Approvals,
		Log:               log,
		Autonomy:          cfg.Autonomy,
		ConfirmMode:       cfg.ConfirmMode,
		FailClosedGitOps:  cfg.FailClosedGitOps,
		MaxReplicas:       cfg.MaxReplicas,
		DefaultTTL:        cfg.TTL,
		RollbackCooldown:  cfg.Cooldown,
		ScrapeInterval:    cfg.ScrapeInterval,
		OverrideSettle:    cfg.OverrideSettle,
		OverrideInterval:  cfg.OverrideInterval,
		OverrideSamples:   cfg.OverrideSamples,
	})
	if err != nil {
		rt.Close()
		return nil, err
	}
	rt.Engine = eng
	rt.Reader = commitconfirmed.NewReader(cs, cfg.AllowedNamespaces)
	return rt, nil
}
