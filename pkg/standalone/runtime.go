package standalone

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/localstore"
	"github.com/NurdauletDoszhanov/vtcp/pkg/notify"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
	"github.com/NurdauletDoszhanov/vtcp/pkg/oracles"
)

// Runtime bundles the live components backing HTTP, controller, or local stdio mode.
type Runtime struct {
	Client    kubernetes.Interface
	Engine    *commitconfirmed.Engine
	Reader    *commitconfirmed.Reader
	Store     *localstore.Store
	Approvals *localstore.ApprovalGate
	Notifier  *notify.WebhookNotifier
}

// Close releases optional local resources.
func (r *Runtime) Close() {
	if r == nil {
		return
	}
	if r.Notifier != nil {
		r.Notifier.Wait()
	}
	if r.Store != nil {
		_ = r.Store.Close()
	}
}

type sqlAuditRecorder struct {
	store *localstore.Store
}

func (a sqlAuditRecorder) RecordSaga(ctx context.Context, saga *commitconfirmed.Saga) {
	if a.store == nil || saga == nil {
		return
	}
	outcome := ooc.OutcomeCommitted
	switch saga.Phase {
	case commitconfirmed.PhaseRolledBack:
		outcome = ooc.OutcomeAborted
	case commitconfirmed.PhaseDenied:
		outcome = ooc.OutcomeDenied
	case commitconfirmed.PhaseRollbackConflict, commitconfirmed.PhaseRollbackFailed, commitconfirmed.PhaseOutcomeUnknown, commitconfirmed.PhaseInconclusive:
		outcome = ooc.OutcomeEscalated
	}
	actor := saga.Actor
	if actor == "" {
		actor = "vtcp-standalone"
	}
	spiffe := actor
	if !strings.HasPrefix(spiffe, "spiffe://") {
		spiffe = "spiffe://local.vtcp/actor/" + strings.ReplaceAll(actor, " ", "-")
	}
	_, _ = a.store.Append(ctx, ooc.AuditRecord{
		TxID:               saga.ID,
		StepK:              0,
		SpiffeID:           spiffe,
		ActorChain:         []string{spiffe},
		Audience:           "spiffe://local.vtcp/ns/" + saga.Namespace + "/sa/vtcp",
		ToolName:           saga.Tool,
		ReversibilityClass: ooc.ReversibilityCompensable,
		Outcome:            outcome,
		ApprovalRef:        saga.ApprovalRef,
	})
}

type sqlApprovalChecker struct {
	gate *localstore.ApprovalGate
}

func (c sqlApprovalChecker) VerifyApproval(ctx context.Context, approvalRef, expectedDigest string) error {
	if c.gate == nil {
		return fmt.Errorf("no approval store configured")
	}
	a, err := c.gate.GetApproval(ctx, approvalRef)
	if err != nil {
		return err
	}
	if a.State != auth.ApprovalApproved {
		return fmt.Errorf("approval %s is in state %s", approvalRef, a.State)
	}
	if expectedDigest != "" && a.OpDigest != expectedDigest {
		return fmt.Errorf("approval %s digest mismatch", approvalRef)
	}
	return nil
}

// BuildRuntime builds the live Kubernetes client, oracles, notifier, optional
// SQLite store, Engine, and Reader from cfg.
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

	rt := &Runtime{Client: cs}
	if strings.TrimSpace(cfg.StateSQLitePath) != "" {
		st, err := localstore.Open(ctx, cfg.StateSQLitePath)
		if err != nil {
			return nil, fmt.Errorf("standalone: open sqlite: %w", err)
		}
		rt.Store = st
		rt.Approvals = localstore.NewApprovalGate(st)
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

	var auditRec commitconfirmed.AuditRecorder
	var appChk commitconfirmed.ApprovalChecker
	if rt.Store != nil {
		auditRec = sqlAuditRecorder{store: rt.Store}
		appChk = sqlApprovalChecker{gate: rt.Approvals}
	}

	eng, err := commitconfirmed.NewEngine(commitconfirmed.Config{
		Client:            cs,
		ClientFactory:     NewClientFactory(rc, cfg.Impersonate),
		StateNamespace:    cfg.StateNamespace,
		AllowedNamespaces: cfg.AllowedNamespaces,
		K8sOracle:         kh,
		Oracle:            comp,
		Notifier:          rt.Notifier,
		Audit:             auditRec,
		Approvals:         appChk,
		Log:               log,
		Autonomy:          cfg.Autonomy,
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
