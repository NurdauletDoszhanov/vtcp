package main

import (
	"context"
	"flag"
	"log/slog"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/standalone"
)

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func bindCommonServeFlags(fs *flag.FlagSet, s Streams, cfg *standalone.Config, nsRaw *string, settle, interval *time.Duration, samples *int) {
	fs.StringVar(&cfg.Kubeconfig, "kubeconfig", s.Getenv("VTCP_KUBECONFIG"), "kubeconfig path (empty = in-cluster or default)")
	fs.StringVar(&cfg.Context, "context", s.Getenv("VTCP_KUBE_CONTEXT"), "kubeconfig context")
	fs.StringVar(nsRaw, "namespaces", envOr(s, "VTCP_TARGET_NAMESPACES", ""), "comma-separated allowed target namespaces")
	fs.StringVar(&cfg.StateNamespace, "state-namespace", s.Getenv("VTCP_STATE_NAMESPACE"), "namespace for Lease locks and ConfigMap sagas/approvals")
	fs.StringVar(&cfg.Autonomy, "autonomy", envOr(s, "VTCP_AUTONOMY", "L3"), "autonomy level: L0|L2|L3")
	fs.StringVar(&cfg.ConfirmMode, "confirm-mode", envOr(s, "VTCP_CONFIRM_MODE", commitconfirmed.ConfirmModeRequired), "commit-confirmed mode: confirm-required|auto-rollback")
	fs.BoolVar(&cfg.FailClosedGitOps, "fail-closed-gitops", false, "deny imperative mutations on Argo CD / Flux managed deployments")
	fs.StringVar(&cfg.PrometheusURL, "prometheus-url", s.Getenv("VTCP_PROMETHEUS_URL"), "optional Prometheus/VictoriaMetrics/Thanos endpoint URL")
	fs.StringVar(&cfg.PrometheusPreset, "prometheus-preset", envOr(s, "VTCP_PROMETHEUS_PRESET", "http"), "PromQL preset: http|istio|nginx|envoy")
	fs.StringVar(&cfg.PrometheusBearerTokenFile, "prometheus-token-file", s.Getenv("VTCP_PROMETHEUS_TOKEN_FILE"), "optional bearer token file for Prometheus")
	fs.DurationVar(&cfg.TTL, "ttl", 15*time.Minute, "saga confirmation deadline / hard TTL")
	fs.DurationVar(&cfg.Cooldown, "cooldown", 5*time.Minute, "post-rollback cooldown blocking retries")
	fs.DurationVar(&cfg.ScrapeInterval, "scrape-interval", 30*time.Second, "expected Prometheus scrape interval for dynamic window sizing")
	fs.DurationVar(settle, "settle", -1, "optional override settle delay (e.g. 3s)")
	fs.DurationVar(interval, "interval", -1, "optional override sample interval (e.g. 2s)")
	fs.IntVar(samples, "samples", 0, "optional override sample count")
	fs.DurationVar(&cfg.PollInterval, "poll-interval", 2*time.Second, "reconciler polling interval")
	fs.StringVar(&cfg.WebhookURL, "webhook-url", s.Getenv("VTCP_WEBHOOK_URL"), "optional webhook URL for terminal incidents")
	fs.StringVar(&cfg.WebhookToken, "webhook-token", s.Getenv("VTCP_WEBHOOK_TOKEN"), "optional bearer token for webhook")
}

func applyCommonServeFlags(cfg *standalone.Config, nsRaw string, settle, interval time.Duration, samples int) {
	cfg.AllowedNamespaces = splitCSV(nsRaw)
	if settle >= 0 {
		v := settle
		cfg.OverrideSettle = &v
	}
	if interval >= 0 {
		v := interval
		cfg.OverrideInterval = &v
	}
	if samples > 0 {
		v := samples
		cfg.OverrideSamples = &v
	}
}

func bindAuthFlags(fs *flag.FlagSet, s Streams, cfg *standalone.Config, defaultLeader bool) {
	fs.StringVar(&cfg.Listen, "listen", envOr(s, "VTCP_LISTEN", ":8080"), "HTTP listen address")
	fs.StringVar(&cfg.AuthMode, "auth", s.Getenv("VTCP_AUTH_MODE"), "HTTP auth mode (required): bearer|k8s-tokenreview")
	fs.StringVar(&cfg.TokenAudience, "token-audience", envOr(s, "VTCP_TOKEN_AUDIENCE", standalone.DefaultTokenAudience), "expected TokenReview audience for k8s-tokenreview auth")
	fs.StringVar(&cfg.BearerTokensFile, "bearer-tokens-file", s.Getenv("VTCP_BEARER_TOKENS_FILE"), "file with SHA-256 bearer token hashes")
	fs.BoolVar(&cfg.LeaderElection, "leader-election", defaultLeader, "enable Kubernetes Lease leader election for reconciler")
}

func cmdServe(args []string, s Streams) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	stdio := fs.Bool("stdio", false, "serve MCP over stdin/stdout")
	httpMode := fs.Bool("http", false, "serve MCP over Streamable HTTP + reconciler")
	var cfg standalone.Config
	var nsRaw string
	var settle, interval time.Duration
	var samples int
	bindCommonServeFlags(fs, s, &cfg, &nsRaw, &settle, &interval, &samples)
	bindAuthFlags(fs, s, &cfg, true)
	fs.StringVar(&cfg.ControllerURL, "controller-url", s.Getenv("VTCP_CONTROLLER_URL"), "in-cluster controller URL for --stdio proxy mode")
	fs.StringVar(&cfg.ControllerToken, "controller-token", s.Getenv("VTCP_CONTROLLER_TOKEN"), "bearer token for --controller-url")

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || (*stdio == *httpMode) {
		return usageError{"serve requires exactly one of --stdio or --http"}
	}
	applyCommonServeFlags(&cfg, nsRaw, settle, interval, samples)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *stdio {
		cfg.LeaderElection = false
		return standalone.ServeStdio(ctx, cfg, s.Err)
	}
	cfg.Mode = standalone.ModeHTTP
	log := slog.New(slog.NewJSONHandler(s.Err, nil))
	if err := cfg.Validate(); err != nil {
		return err
	}
	return standalone.ServeHTTP(ctx, cfg, log)
}

func cmdController(args []string, s Streams) error {
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	var cfg standalone.Config
	var nsRaw string
	var settle, interval time.Duration
	var samples int
	bindCommonServeFlags(fs, s, &cfg, &nsRaw, &settle, &interval, &samples)
	bindAuthFlags(fs, s, &cfg, true)

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"controller takes no positional arguments"}
	}
	applyCommonServeFlags(&cfg, nsRaw, settle, interval, samples)
	cfg.Mode = standalone.ModeController

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(s.Err, nil))
	if err := cfg.Validate(); err != nil {
		return err
	}
	return standalone.ServeController(ctx, cfg, log)
}
