package oracles

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
)

// Deployment annotations for per-workload PromQL overrides.
const (
	AnnotationPromQLErrorRate = "vtcp.io/promql-error-rate"
	AnnotationPromQLTraffic   = "vtcp.io/promql-traffic"
	AnnotationPromQLFreshness = "vtcp.io/promql-freshness"
)

var (
	_ Oracle = (*PromOracle)(nil)
	_ Lifecycle  = (*PromOracle)(nil)
)

// ErrNoTelemetry indicates Prometheus returned no samples for the target workload.
var ErrNoTelemetry = errors.New("oracles: no prometheus telemetry for target")

const maxPromBodyBytes = 4 << 20 // 4 MiB

// PromPreset selects a built-in PromQL metric preset or custom operator queries.
type PromPreset string

const (
	PresetHTTP   PromPreset = "http"
	PresetIstio  PromPreset = "istio"
	PresetNginx  PromPreset = "nginx"
	PresetEnvoy  PromPreset = "envoy"
	PresetCustom PromPreset = "custom"
)

// BasicAuth configures HTTP Basic authentication for Prometheus.
type BasicAuth struct {
	Username string
	Password string
}

// PromCustomQueries defines operator-configured PromQL templates used when
// Preset == PresetCustom. Only validated placeholders {{.Namespace}},
// {{.Service}}, {{.Workload}}, {{.Pod}}, and {{.Window}} are expanded.
type PromCustomQueries struct {
	TrafficExpr   string // optional; if set, value <= 0 fails closed
	ErrorRateExpr string // required; 0..1 error fraction
	LatencyExpr   string // optional; latency seconds folded into Mu
	FreshnessExpr string // required; e.g. max(timestamp(metric{...}))
}

// PromTarget holds validated Kubernetes/service label values for PromQL binding.
type PromTarget struct {
	Namespace string `json:"namespace"`
	Service   string `json:"service"`
	Workload  string `json:"workload"`
	Pod       string `json:"pod"`
}

// PromBaselineSnapshot is the JSON-serializable pre-mutation Prometheus baseline
// persisted in the saga ConfigMap so controller restarts retain s0.
type PromBaselineSnapshot struct {
	Target      PromTarget             `json:"target"`
	ResourceKey string                 `json:"resource_key"`
	Scores      []oracle.SeverityScore `json:"scores,omitempty"`
	NoTelemetry bool                   `json:"no_telemetry,omitempty"`
	StartedAt   time.Time              `json:"started_at"`
	CompletedAt time.Time              `json:"completed_at,omitzero"`
}

// PromQueries holds rendered PromQL expressions for one target.
type PromQueries struct {
	Traffic   string
	ErrorRate string
	Latency   string
	Freshness string
}

// PromConfig configures a PromOracle.
type PromConfig struct {
	Endpoint string
	Preset   PromPreset
	Custom   PromCustomQueries

	BearerToken     string
	BearerTokenFile string
	BasicAuth       *BasicAuth
	HTTPClient      *http.Client
	Timeout         time.Duration
	TLSConfig       *tls.Config

	CheckerConfig oracle.Config
	Guard         *oracle.Guard
	Clock         oracle.Clock
	Now           func() time.Time
	Sleep         func(ctx context.Context, d time.Duration) error

	RateWindow      time.Duration // default 1m
	Samples         int           // default max(2, CheckerConfig.Consecutive)
	SampleInterval  time.Duration // default 10s
	BaselineBuckets int           // default 5
	BaselineStep    time.Duration // default 1m
	LatencyWeight   float64       // weight on latency seconds in Mu (0 disables latency query for built-in presets)

	IsReadonly                func(tool string) bool
	TargetResolver            func(ctx context.Context, resourceKey string) (PromTarget, error)
	QueryOverrides            func(ctx context.Context, resourceKey string) (*PromCustomQueries, error)
	AllowInconclusiveBaseline bool
}

type promBaseline struct {
	target      PromTarget
	resourceKey string
	scores      []oracle.SeverityScore
	noTelemetry bool
	startedAt   time.Time
	completedAt time.Time
}

// PromOracle queries Prometheus/VictoriaMetrics/Thanos `/api/v1/query` and
// evaluates non-regression via pkg/oracle.Checker.
type PromOracle struct {
	cfg        PromConfig
	checkerCfg oracle.Config
	checker    *oracle.Checker
	client     *http.Client
	queryURL   string

	mu        sync.Mutex
	baselines map[string]map[int]promBaseline
}

// NewPromOracle validates cfg and constructs a PromOracle.
func NewPromOracle(cfg PromConfig) (*PromOracle, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: invalid prometheus endpoint %q", oracle.ErrInvalidInput, cfg.Endpoint)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: endpoint URL must not embed credentials; use BasicAuth or BearerToken", oracle.ErrInvalidInput)
	}
	queryURL := strings.TrimRight(u.String(), "/") + "/api/v1/query"

	hasBearer := strings.TrimSpace(cfg.BearerToken) != ""
	hasBearerFile := strings.TrimSpace(cfg.BearerTokenFile) != ""
	hasBasic := cfg.BasicAuth != nil
	if (hasBearer || hasBearerFile) && hasBasic {
		return nil, fmt.Errorf("%w: BearerToken/BearerTokenFile and BasicAuth are mutually exclusive", oracle.ErrInvalidInput)
	}
	if hasBearer && hasBearerFile {
		return nil, fmt.Errorf("%w: BearerToken and BearerTokenFile are mutually exclusive", oracle.ErrInvalidInput)
	}
	if hasBasic && strings.TrimSpace(cfg.BasicAuth.Username) == "" {
		return nil, fmt.Errorf("%w: BasicAuth username must be non-empty", oracle.ErrInvalidInput)
	}

	if cfg.Preset == "" {
		cfg.Preset = PresetHTTP
	}
	switch cfg.Preset {
	case PresetHTTP, PresetIstio, PresetNginx, PresetEnvoy:
	case PresetCustom:
		if strings.TrimSpace(cfg.Custom.ErrorRateExpr) == "" || strings.TrimSpace(cfg.Custom.FreshnessExpr) == "" {
			return nil, fmt.Errorf("%w: custom preset requires non-empty ErrorRateExpr and FreshnessExpr", oracle.ErrInvalidInput)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported prometheus preset %q", oracle.ErrInvalidInput, cfg.Preset)
	}

	if cfg.Timeout < 0 {
		return nil, fmt.Errorf("%w: timeout must be >= 0", oracle.ErrInvalidInput)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.RateWindow < 0 {
		return nil, fmt.Errorf("%w: rate window must be > 0", oracle.ErrInvalidInput)
	}
	if cfg.RateWindow == 0 {
		cfg.RateWindow = time.Minute
	}
	if int(cfg.RateWindow.Seconds()) < 1 {
		return nil, fmt.Errorf("%w: rate window must be >= 1s", oracle.ErrInvalidInput)
	}
	if cfg.SampleInterval < 0 {
		return nil, fmt.Errorf("%w: sample interval must be >= 0", oracle.ErrInvalidInput)
	}
	if cfg.SampleInterval == 0 {
		cfg.SampleInterval = 10 * time.Second
	}
	if cfg.BaselineBuckets < 0 {
		return nil, fmt.Errorf("%w: baseline buckets must be >= 1", oracle.ErrInvalidInput)
	}
	if cfg.BaselineBuckets == 0 {
		cfg.BaselineBuckets = 5
	}
	if cfg.BaselineStep < 0 {
		return nil, fmt.Errorf("%w: baseline step must be >= 0", oracle.ErrInvalidInput)
	}
	if cfg.BaselineStep == 0 {
		cfg.BaselineStep = time.Minute
	}
	if !finiteNonNeg(cfg.LatencyWeight) {
		return nil, fmt.Errorf("%w: latency weight must be finite >= 0", oracle.ErrInvalidInput)
	}

	def := oracle.DefaultConfig()
	cc := cfg.CheckerConfig
	if cc.EpsilonSigmas == 0 {
		cc.EpsilonSigmas = def.EpsilonSigmas
	}
	if cc.Consecutive <= 0 {
		cc.Consecutive = def.Consecutive
	}
	if cc.PipelineLag == 0 {
		cc.PipelineLag = def.PipelineLag
	}
	if cc.Max5xxRate == 0 {
		cc.Max5xxRate = def.Max5xxRate
	}
	if cc.Epsilon != nil && (!finiteNonNeg(*cc.Epsilon)) {
		return nil, fmt.Errorf("%w: checker epsilon must be finite >= 0", oracle.ErrInvalidInput)
	}
	if !finiteNonNeg(cc.EpsilonSigmas) || !finiteNonNeg(cc.Max5xxRate) || cc.Max5xxRate > 1 ||
		!finiteNonNeg(cc.MaxMemFullStall) || cc.MaxMemFullStall > 1 ||
		!finiteNonNeg(cc.MaxIOFullStall) || cc.MaxIOFullStall > 1 || cc.PipelineLag < 0 {
		return nil, fmt.Errorf("%w: invalid checker config", oracle.ErrInvalidInput)
	}

	minSamples := max(2, cc.Consecutive)
	if cfg.Samples == 0 {
		cfg.Samples = minSamples
	}
	if cfg.Samples < minSamples {
		return nil, fmt.Errorf("%w: samples (%d) must be >= max(2, consecutive=%d)", oracle.ErrInvalidInput, cfg.Samples, cc.Consecutive)
	}

	client := cfg.HTTPClient
	if client == nil {
		var tlsCfg *tls.Config
		if cfg.TLSConfig != nil {
			tlsCfg = cfg.TLSConfig.Clone()
		} else {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		client = &http.Client{
			Timeout: cfg.Timeout,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	}

	return &PromOracle{
		cfg:        cfg,
		checkerCfg: cc,
		checker:    oracle.NewChecker(cc),
		client:     client,
		queryURL:   queryURL,
		baselines:  make(map[string]map[int]promBaseline),
	}, nil
}

func (p *PromOracle) now() time.Time {
	if p.cfg.Now != nil {
		return p.cfg.Now()
	}
	if p.cfg.Clock != nil {
		return p.cfg.Clock.Now()
	}
	return time.Now()
}

func (p *PromOracle) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	if p.cfg.Sleep != nil {
		return p.cfg.Sleep(ctx, d)
	}
	return realSleep(ctx, d)
}

func (p *PromOracle) isReadonly(tool string) bool {
	if p.cfg.IsReadonly != nil {
		return p.cfg.IsReadonly(tool)
	}
	return defaultIsReadonly(tool)
}

// BuildQueries validates tgt labels and renders PromQL expressions for the configured preset.
func (p *PromOracle) BuildQueries(tgt PromTarget) (PromQueries, error) {
	if err := validatePromTarget(tgt); err != nil {
		return PromQueries{}, err
	}
	win := fmt.Sprintf("%ds", int(p.cfg.RateWindow.Seconds()))
	if !safeDurationRE.MatchString(win) {
		return PromQueries{}, fmt.Errorf("%w: invalid rate window %q", oracle.ErrInvalidInput, win)
	}

	switch p.cfg.Preset {
	case PresetHTTP:
		svc := tgt.Service
		if svc == "" {
			svc = tgt.Workload
		}
		if tgt.Namespace == "" || svc == "" {
			return PromQueries{}, fmt.Errorf("%w: http preset requires namespace and service", oracle.ErrInvalidInput)
		}
		return PromQueries{
			Traffic:   fmt.Sprintf(`sum(rate(http_server_requests_total{namespace="%s",service="%s"}[%s]))`, tgt.Namespace, svc, win),
			ErrorRate: fmt.Sprintf(`(sum(rate(http_server_requests_total{namespace="%s",service="%s",status=~"5.."}[%s])) or vector(0)) / sum(rate(http_server_requests_total{namespace="%s",service="%s"}[%s]))`, tgt.Namespace, svc, win, tgt.Namespace, svc, win),
			Latency:   fmt.Sprintf(`histogram_quantile(0.99, sum by (le) (rate(http_server_request_duration_seconds_bucket{namespace="%s",service="%s"}[%s])))`, tgt.Namespace, svc, win),
			Freshness: fmt.Sprintf(`max(timestamp(http_server_requests_total{namespace="%s",service="%s"}))`, tgt.Namespace, svc),
		}, nil
	case PresetIstio:
		wkld := tgt.Workload
		if wkld == "" {
			wkld = tgt.Service
		}
		if tgt.Namespace == "" || wkld == "" {
			return PromQueries{}, fmt.Errorf("%w: istio preset requires namespace and workload", oracle.ErrInvalidInput)
		}
		return PromQueries{
			Traffic:   fmt.Sprintf(`sum(rate(istio_requests_total{reporter="destination",destination_workload_namespace="%s",destination_workload="%s"}[%s]))`, tgt.Namespace, wkld, win),
			ErrorRate: fmt.Sprintf(`(sum(rate(istio_requests_total{reporter="destination",destination_workload_namespace="%s",destination_workload="%s",response_code=~"5.."}[%s])) or vector(0)) / sum(rate(istio_requests_total{reporter="destination",destination_workload_namespace="%s",destination_workload="%s"}[%s]))`, tgt.Namespace, wkld, win, tgt.Namespace, wkld, win),
			Latency:   fmt.Sprintf(`histogram_quantile(0.99, sum by (le) (rate(istio_request_duration_milliseconds_bucket{reporter="destination",destination_workload_namespace="%s",destination_workload="%s"}[%s]))) / 1000`, tgt.Namespace, wkld, win),
			Freshness: fmt.Sprintf(`max(timestamp(istio_requests_total{reporter="destination",destination_workload_namespace="%s",destination_workload="%s"}))`, tgt.Namespace, wkld),
		}, nil
	case PresetNginx:
		svc := tgt.Service
		if svc == "" {
			svc = tgt.Workload
		}
		if tgt.Namespace == "" || svc == "" {
			return PromQueries{}, fmt.Errorf("%w: nginx preset requires namespace and service", oracle.ErrInvalidInput)
		}
		return PromQueries{
			Traffic:   fmt.Sprintf(`sum(rate(nginx_ingress_controller_requests{exported_namespace="%s",service="%s"}[%s]))`, tgt.Namespace, svc, win),
			ErrorRate: fmt.Sprintf(`(sum(rate(nginx_ingress_controller_requests{exported_namespace="%s",service="%s",status=~"5.."}[%s])) or vector(0)) / sum(rate(nginx_ingress_controller_requests{exported_namespace="%s",service="%s"}[%s]))`, tgt.Namespace, svc, win, tgt.Namespace, svc, win),
			Latency:   fmt.Sprintf(`histogram_quantile(0.99, sum by (le) (rate(nginx_ingress_controller_request_duration_seconds_bucket{exported_namespace="%s",service="%s"}[%s])))`, tgt.Namespace, svc, win),
			Freshness: fmt.Sprintf(`max(timestamp(nginx_ingress_controller_requests{exported_namespace="%s",service="%s"}))`, tgt.Namespace, svc),
		}, nil
	case PresetEnvoy:
		svc := tgt.Service
		if svc == "" {
			svc = tgt.Workload
		}
		if tgt.Namespace == "" || svc == "" {
			return PromQueries{}, fmt.Errorf("%w: envoy preset requires namespace and service", oracle.ErrInvalidInput)
		}
		return PromQueries{
			Traffic:   fmt.Sprintf(`sum(rate(envoy_cluster_upstream_rq_total{namespace="%s",cluster_name="%s"}[%s]))`, tgt.Namespace, svc, win),
			ErrorRate: fmt.Sprintf(`(sum(rate(envoy_cluster_upstream_rq_xx{namespace="%s",cluster_name="%s",envoy_response_code_class="5"}[%s])) or vector(0)) / sum(rate(envoy_cluster_upstream_rq_total{namespace="%s",cluster_name="%s"}[%s]))`, tgt.Namespace, svc, win, tgt.Namespace, svc, win),
			Latency:   fmt.Sprintf(`histogram_quantile(0.99, sum by (le) (rate(envoy_cluster_upstream_rq_time_bucket{namespace="%s",cluster_name="%s"}[%s]))) / 1000`, tgt.Namespace, svc, win),
			Freshness: fmt.Sprintf(`max(timestamp(envoy_cluster_upstream_rq_total{namespace="%s",cluster_name="%s"}))`, tgt.Namespace, svc),
		}, nil
	case PresetCustom:
		repl := strings.NewReplacer(
			"{{.Namespace}}", tgt.Namespace,
			"{{.Service}}", tgt.Service,
			"{{.Workload}}", tgt.Workload,
			"{{.Pod}}", tgt.Pod,
			"{{.Window}}", win,
		)
		return PromQueries{
			Traffic:   repl.Replace(p.cfg.Custom.TrafficExpr),
			ErrorRate: repl.Replace(p.cfg.Custom.ErrorRateExpr),
			Latency:   repl.Replace(p.cfg.Custom.LatencyExpr),
			Freshness: repl.Replace(p.cfg.Custom.FreshnessExpr),
		}, nil
	default:
		return PromQueries{}, fmt.Errorf("%w: unsupported preset %q", oracle.ErrInvalidInput, p.cfg.Preset)
	}
}

func validatePromTarget(tgt PromTarget) error {
	for _, field := range []string{tgt.Namespace, tgt.Service, tgt.Workload, tgt.Pod} {
		if field == "" {
			continue
		}
		if err := ValidateSafeLabel(field); err != nil {
			return err
		}
	}
	if tgt.Namespace == "" && tgt.Service == "" && tgt.Workload == "" && tgt.Pod == "" {
		return fmt.Errorf("%w: empty prometheus target", oracle.ErrInvalidInput)
	}
	return nil
}

func (p *PromOracle) resolveTarget(ctx context.Context, resourceKey string) (PromTarget, error) {
	if p.cfg.TargetResolver != nil {
		tgt, err := p.cfg.TargetResolver(ctx, resourceKey)
		if err != nil {
			return PromTarget{}, err
		}
		if err := validatePromTarget(tgt); err != nil {
			return PromTarget{}, err
		}
		return tgt, nil
	}
	parsed, err := ParseResourceKey(resourceKey)
	if err != nil {
		return PromTarget{}, err
	}
	tgt := PromTarget{
		Namespace: parsed.Namespace,
		Service:   parsed.Name,
		Workload:  parsed.Name,
	}
	if parsed.Kind == "pods" {
		tgt.Pod = parsed.Name
	}
	return tgt, nil
}

// DeploymentAnnotationQueryOverrides returns a QueryOverrides hook that reads
// vtcp.io/promql-error-rate, vtcp.io/promql-traffic, and
// vtcp.io/promql-freshness annotations from target Deployments.
func DeploymentAnnotationQueryOverrides(cs kubernetes.Interface) func(context.Context, string) (*PromCustomQueries, error) {
	return func(ctx context.Context, resourceKey string) (*PromCustomQueries, error) {
		if cs == nil {
			return nil, nil
		}
		target, err := ParseResourceKey(resourceKey)
		if err != nil || target.Kind != "deployments" {
			return nil, nil
		}
		d, err := cs.AppsV1().Deployments(target.Namespace).Get(ctx, target.Name, metav1.GetOptions{})
		if err != nil {
			return nil, fmt.Errorf("prometheus annotation lookup %s/%s: %w", target.Namespace, target.Name, err)
		}
		if d.Annotations == nil {
			return nil, nil
		}
		errRate := strings.TrimSpace(d.Annotations[AnnotationPromQLErrorRate])
		if errRate == "" {
			return nil, nil
		}
		return &PromCustomQueries{
			ErrorRateExpr: errRate,
			TrafficExpr:   strings.TrimSpace(d.Annotations[AnnotationPromQLTraffic]),
			FreshnessExpr: strings.TrimSpace(d.Annotations[AnnotationPromQLFreshness]),
		}, nil
	}
}

func (p *PromOracle) buildQueriesFor(ctx context.Context, resourceKey string, tgt PromTarget) (PromQueries, error) {
	q, err := p.BuildQueries(tgt)
	if err != nil {
		return PromQueries{}, err
	}
	if p.cfg.QueryOverrides == nil || strings.TrimSpace(resourceKey) == "" {
		return q, nil
	}
	ov, err := p.cfg.QueryOverrides(ctx, resourceKey)
	if err != nil {
		return PromQueries{}, err
	}
	if ov == nil || strings.TrimSpace(ov.ErrorRateExpr) == "" {
		return q, nil
	}
	win := fmt.Sprintf("%ds", int(p.cfg.RateWindow.Seconds()))
	repl := strings.NewReplacer(
		"{{.Namespace}}", tgt.Namespace,
		"{{.Service}}", tgt.Service,
		"{{.Workload}}", tgt.Workload,
		"{{.Pod}}", tgt.Pod,
		"{{.Window}}", win,
	)
	q.ErrorRate = repl.Replace(strings.TrimSpace(ov.ErrorRateExpr))
	if expr := strings.TrimSpace(ov.TrafficExpr); expr != "" {
		q.Traffic = repl.Replace(expr)
	}
	if expr := strings.TrimSpace(ov.FreshnessExpr); expr != "" {
		q.Freshness = repl.Replace(expr)
	}
	if expr := strings.TrimSpace(ov.LatencyExpr); expr != "" {
		q.Latency = repl.Replace(expr)
	}
	return q, nil
}

// Before captures the pre-mutation baseline severity scores (s0) for req.
func (p *PromOracle) Before(ctx context.Context, req ExecRequest) error {
	if p == nil || p.client == nil {
		return fmt.Errorf("%w: uninitialized PromOracle", oracle.ErrInvalidInput)
	}
	if req.Compensation || p.isReadonly(req.Tool) {
		return nil
	}
	if strings.TrimSpace(req.TxID) == "" {
		return fmt.Errorf("%w: empty tx_id", oracle.ErrInvalidInput)
	}
	if strings.TrimSpace(req.ResourceKey) == "" {
		return fmt.Errorf("%w: empty resource key for mutating tool %q", oracle.ErrInvalidInput, req.Tool)
	}

	tgt, err := p.resolveTarget(ctx, req.ResourceKey)
	if err != nil {
		return err
	}
	queries, err := p.buildQueriesFor(ctx, req.ResourceKey, tgt)
	if err != nil {
		return err
	}

	startedAt := p.now()
	baseline := make([]oracle.SeverityScore, 0, p.cfg.BaselineBuckets)
	for i := p.cfg.BaselineBuckets - 1; i >= 0; i-- {
		ts := startedAt.Add(-time.Duration(i) * p.cfg.BaselineStep)
		score, err := p.collectPoint(ctx, queries, ts, false, time.Time{})
		if err != nil {
			if p.cfg.AllowInconclusiveBaseline && errors.Is(err, ErrNoTelemetry) {
				p.mu.Lock()
				if p.baselines[req.TxID] == nil {
					p.baselines[req.TxID] = make(map[int]promBaseline)
				}
				p.baselines[req.TxID][req.StepK] = promBaseline{
					target:      tgt,
					resourceKey: req.ResourceKey,
					noTelemetry: true,
					startedAt:   startedAt,
				}
				p.mu.Unlock()
				return nil
			}
			return fmt.Errorf("prometheus baseline bucket %d: %w", i, err)
		}
		baseline = append(baseline, score)
	}

	p.mu.Lock()
	if p.baselines[req.TxID] == nil {
		p.baselines[req.TxID] = make(map[int]promBaseline)
	}
	p.baselines[req.TxID][req.StepK] = promBaseline{
		target:      tgt,
		resourceKey: req.ResourceKey,
		scores:      baseline,
		startedAt:   startedAt,
	}
	p.mu.Unlock()
	return nil
}

// After optionally records the exact mutation completion timestamp for (txID, stepK).
func (p *PromOracle) After(txID string, stepK int, completedAt time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if steps := p.baselines[txID]; steps != nil {
		if b, ok := steps[stepK]; ok {
			b.completedAt = completedAt
			steps[stepK] = b
		}
	}
	p.mu.Unlock()
}

// Forget removes all baseline snapshots associated with txID.
func (p *PromOracle) Forget(txID string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	delete(p.baselines, txID)
	p.mu.Unlock()
}

// ExportBaseline returns a copy of the pre-mutation baseline snapshot for (txID, stepK).
func (p *PromOracle) ExportBaseline(txID string, stepK int) (PromBaselineSnapshot, bool) {
	if p == nil {
		return PromBaselineSnapshot{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	steps := p.baselines[txID]
	if steps == nil {
		return PromBaselineSnapshot{}, false
	}
	b, ok := steps[stepK]
	if !ok {
		return PromBaselineSnapshot{}, false
	}
	return PromBaselineSnapshot{
		Target:      b.target,
		ResourceKey: b.resourceKey,
		Scores:      append([]oracle.SeverityScore(nil), b.scores...),
		NoTelemetry: b.noTelemetry,
		StartedAt:   b.startedAt,
		CompletedAt: b.completedAt,
	}, true
}

// SeedBaseline restores a previously persisted baseline snapshot for (txID, stepK).
func (p *PromOracle) SeedBaseline(txID string, stepK int, snap PromBaselineSnapshot) {
	if p == nil || strings.TrimSpace(txID) == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.baselines[txID] == nil {
		p.baselines[txID] = make(map[int]promBaseline)
	}
	p.baselines[txID][stepK] = promBaseline{
		target:      snap.Target,
		resourceKey: snap.ResourceKey,
		scores:      append([]oracle.SeverityScore(nil), snap.Scores...),
		noTelemetry: snap.NoTelemetry,
		startedAt:   snap.StartedAt,
		completedAt: snap.CompletedAt,
	}
}

// HasBaseline reports whether an in-memory baseline exists for (txID, stepK).
func (p *PromOracle) HasBaseline(txID string, stepK int) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	steps := p.baselines[txID]
	if steps == nil {
		return false
	}
	_, ok := steps[stepK]
	return ok
}

func (p *PromOracle) forgetStep(txID string, stepK int) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if steps := p.baselines[txID]; steps != nil {
		delete(steps, stepK)
		if len(steps) == 0 {
			delete(p.baselines, txID)
		}
	}
	p.mu.Unlock()
}

// Sample implements Sampler, collecting post-mutation Prometheus samples
// paired with the baseline captured by Before.
func (p *PromOracle) Sample(ctx context.Context, step StepCheck) ([]oracle.SeverityScore, []oracle.SeverityScore, error) {
	if p == nil || p.client == nil {
		return nil, nil, fmt.Errorf("%w: uninitialized PromOracle", oracle.ErrInvalidInput)
	}

	p.mu.Lock()
	steps := p.baselines[step.TxID]
	var entry promBaseline
	var ok bool
	if steps != nil {
		entry, ok = steps[step.StepK]
	}
	p.mu.Unlock()
	if !ok || len(entry.scores) == 0 {
		return nil, nil, fmt.Errorf("%w: missing baseline s0 for tx=%q step=%d", ErrNoTelemetry, step.TxID, step.StepK)
	}

	baseline := make([]oracle.SeverityScore, len(entry.scores))
	copy(baseline, entry.scores)

	queries, err := p.buildQueriesFor(ctx, entry.resourceKey, entry.target)
	if err != nil {
		return nil, nil, err
	}

	mutationCompletedAt := entry.completedAt
	if mutationCompletedAt.IsZero() {
		mutationCompletedAt = p.now()
	}

	if wait := mutationCompletedAt.Add(p.checkerCfg.PipelineLag).Sub(p.now()); wait > 0 {
		if err := p.sleep(ctx, wait); err != nil {
			return nil, nil, err
		}
	}

	samples := make([]oracle.SeverityScore, 0, p.cfg.Samples)
	for i := 0; i < p.cfg.Samples; i++ {
		if i > 0 && p.cfg.SampleInterval > 0 {
			if err := p.sleep(ctx, p.cfg.SampleInterval); err != nil {
				return nil, nil, err
			}
		}
		evalTS := p.now()
		score, err := p.collectPoint(ctx, queries, evalTS, true, mutationCompletedAt)
		if err != nil {
			return nil, nil, fmt.Errorf("prometheus sample %d: %w", i, err)
		}
		samples = append(samples, score)
	}
	return baseline, samples, nil
}

// Evaluate queries Prometheus with baseline comparison and returns a structured
// Verdict. Zero traffic, missing telemetry, or stale watermarks always yield
// VerdictInconclusive and are never silently treated as VerdictVerified.
func (p *PromOracle) Evaluate(ctx context.Context, step StepCheck, opts EvalOptions) (Verdict, error) {
	if p == nil || p.client == nil || p.checker == nil {
		return Verdict{}, fmt.Errorf("%w: uninitialized PromOracle", oracle.ErrInvalidInput)
	}
	mode := opts.Mode
	if mode == "" {
		mode = ModeChange
	}

	p.mu.Lock()
	var entry promBaseline
	var ok bool
	if steps := p.baselines[step.TxID]; steps != nil {
		entry, ok = steps[step.StepK]
	}
	p.mu.Unlock()
	if !ok || entry.noTelemetry || len(entry.scores) == 0 {
		msg := "no baseline telemetry (zero traffic or missing metrics)"
		return Verdict{
			Status:   VerdictInconclusive,
			Mode:     mode,
			Reason:   msg,
			Evidence: []string{"prometheus: " + msg},
		}, nil
	}

	baseline := make([]oracle.SeverityScore, len(entry.scores))
	copy(baseline, entry.scores)

	queries, err := p.buildQueriesFor(ctx, entry.resourceKey, entry.target)
	if err != nil {
		return Verdict{Mode: mode}, err
	}

	mutationCompletedAt := entry.completedAt
	if mutationCompletedAt.IsZero() {
		mutationCompletedAt = p.now()
	}

	if opts.OverrideSettle != nil {
		if *opts.OverrideSettle > 0 {
			if err := p.sleep(ctx, *opts.OverrideSettle); err != nil {
				return Verdict{Mode: mode}, err
			}
		}
	} else if wait := mutationCompletedAt.Add(p.checkerCfg.PipelineLag).Sub(p.now()); wait > 0 {
		if err := p.sleep(ctx, wait); err != nil {
			return Verdict{Mode: mode}, err
		}
	}

	interval := p.cfg.SampleInterval
	if opts.OverrideInterval != nil {
		interval = *opts.OverrideInterval
	}
	sampleCount := p.cfg.Samples
	if opts.OverrideSamples != nil && *opts.OverrideSamples > 0 {
		sampleCount = *opts.OverrideSamples
	}

	samples := make([]oracle.SeverityScore, 0, sampleCount)
	for i := 0; i < sampleCount; i++ {
		if i > 0 && interval > 0 {
			if err := p.sleep(ctx, interval); err != nil {
				return Verdict{Mode: mode}, err
			}
		}
		evalTS := p.now()
		score, err := p.collectPoint(ctx, queries, evalTS, true, mutationCompletedAt)
		if err != nil {
			if errors.Is(err, ErrNoTelemetry) || errors.Is(err, oracle.ErrStaleTelemetry) {
				msg := err.Error()
				return Verdict{
					Status:   VerdictInconclusive,
					Mode:     mode,
					PreMu:    meanMu(baseline),
					Reason:   msg,
					Evidence: []string{msg},
				}, nil
			}
			return Verdict{Mode: mode}, fmt.Errorf("prometheus sample %d: %w", i, err)
		}
		samples = append(samples, score)
	}

	preMean := meanMu(baseline)
	postMean := meanMu(samples)
	cerr := p.checker.CheckNonRegression(baseline, samples)
	switch {
	case errors.Is(cerr, oracle.ErrStaleTelemetry):
		return Verdict{
			Status:   VerdictInconclusive,
			Mode:     mode,
			PreMu:    preMean,
			PostMu:   postMean,
			Reason:   cerr.Error(),
			Evidence: []string{cerr.Error()},
		}, nil
	case errors.Is(cerr, oracle.ErrRegression), errors.Is(cerr, oracle.ErrHardViolation):
		return Verdict{
			Status:   VerdictRegressed,
			Mode:     mode,
			PreMu:    preMean,
			PostMu:   postMean,
			Reason:   cerr.Error(),
			Evidence: []string{fmt.Sprintf("prometheus pre_mu=%.4f post_mu=%.4f: %v", preMean, postMean, cerr)},
		}, nil
	case cerr != nil:
		return Verdict{Mode: mode, PreMu: preMean, PostMu: postMean}, cerr
	}

	if mode == ModeRemediation {
		if postMean < preMean {
			msg := fmt.Sprintf("prometheus remediation improved mu %.4f -> %.4f", preMean, postMean)
			return Verdict{Status: VerdictVerified, Mode: mode, PreMu: preMean, PostMu: postMean, Reason: msg, Evidence: []string{msg}}, nil
		}
		msg := fmt.Sprintf("prometheus remediation did not improve mu (pre=%.4f post=%.4f)", preMean, postMean)
		return Verdict{Status: VerdictInconclusive, Mode: mode, PreMu: preMean, PostMu: postMean, Reason: msg, Evidence: []string{msg}}, nil
	}

	msg := fmt.Sprintf("prometheus verified non-regression (pre_mu=%.4f post_mu=%.4f)", preMean, postMean)
	return Verdict{Status: VerdictVerified, Mode: mode, PreMu: preMean, PostMu: postMean, Reason: msg, Evidence: []string{msg}}, nil
}

func meanMu(scores []oracle.SeverityScore) float64 {
	if len(scores) == 0 {
		return 0
	}
	var sum float64
	for _, s := range scores {
		sum += s.Mu
	}
	return sum / float64(len(scores))
}

// Check implements Oracle using oracle.Checker and Sample.
func (p *PromOracle) Check(ctx context.Context, step StepCheck) (OracleReading, error) {
	if p == nil || p.checker == nil {
		return OracleReading{}, fmt.Errorf("%w: uninitialized PromOracle", oracle.ErrInvalidInput)
	}
	reading, err := (CheckerOracle{
		Checker: p.checker,
		Sample:  p.Sample,
	}).Check(ctx, step)
	if err != nil {
		return OracleReading{}, err
	}
	if !finiteNonNeg(reading.PreMu) || !finiteNonNeg(reading.PostMu) {
		return OracleReading{}, fmt.Errorf("%w: non-finite severity reading (%v, %v)", oracle.ErrInvalidInput, reading.PreMu, reading.PostMu)
	}
	return reading, nil
}

func (p *PromOracle) collectPoint(ctx context.Context, q PromQueries, evalTS time.Time, post bool, mutationCompletedAt time.Time) (oracle.SeverityScore, error) {
	var telemetryTS time.Time
	if post {
		wmSec, err := p.queryScalar(ctx, q.Freshness, evalTS)
		if err != nil {
			return oracle.SeverityScore{}, fmt.Errorf("freshness query: %w", err)
		}
		if wmSec <= 0 {
			return oracle.SeverityScore{}, fmt.Errorf("%w: invalid scrape timestamp %v", ErrNoTelemetry, wmSec)
		}
		telemetryTS = unixFloatToTime(wmSec)
	} else {
		telemetryTS = evalTS
	}

	if strings.TrimSpace(q.Traffic) != "" {
		traffic, err := p.queryScalar(ctx, q.Traffic, evalTS)
		if err != nil {
			return oracle.SeverityScore{}, fmt.Errorf("traffic query: %w", err)
		}
		if traffic <= 0 {
			return oracle.SeverityScore{}, fmt.Errorf("%w: zero target traffic (%v)", ErrNoTelemetry, traffic)
		}
	}

	errRate, err := p.queryScalar(ctx, q.ErrorRate, evalTS)
	if err != nil {
		return oracle.SeverityScore{}, fmt.Errorf("error rate query: %w", err)
	}
	if errRate < 0 || errRate > 1 {
		return oracle.SeverityScore{}, fmt.Errorf("%w: error rate %v out of [0, 1]", oracle.ErrInvalidInput, errRate)
	}

	var latSec float64
	latWeight := p.cfg.LatencyWeight
	if strings.TrimSpace(q.Latency) != "" && (latWeight > 0 || p.cfg.Preset == PresetCustom) {
		if latWeight == 0 {
			latWeight = 1.0
		}
		latSec, err = p.queryScalar(ctx, q.Latency, evalTS)
		if err != nil {
			return oracle.SeverityScore{}, fmt.Errorf("latency query: %w", err)
		}
		if latSec < 0 {
			return oracle.SeverityScore{}, fmt.Errorf("%w: negative latency %v", oracle.ErrInvalidInput, latSec)
		}
	}

	mu := 10.0*errRate + latWeight*latSec
	if !finiteNonNeg(mu) {
		return oracle.SeverityScore{}, fmt.Errorf("%w: non-finite severity mu %v", oracle.ErrInvalidInput, mu)
	}

	return oracle.SeverityScore{
		Mu:                  mu,
		Error5xxRate:        errRate,
		TelemetryTS:         telemetryTS,
		MutationCompletedAt: mutationCompletedAt,
	}, nil
}

type promAPIResponse struct {
	Status    string          `json:"status"`
	ErrorType string          `json:"errorType,omitempty"`
	Error     string          `json:"error,omitempty"`
	Data      json.RawMessage `json:"data"`
}

type promData struct {
	ResultType string          `json:"resultType"`
	Result     json.RawMessage `json:"result"`
}

type promSample struct {
	Metric map[string]string `json:"metric"`
	Value  [2]any            `json:"value"`
}

func (p *PromOracle) queryScalar(ctx context.Context, promQL string, evalTS time.Time) (float64, error) {
	if p.cfg.Guard != nil {
		if err := p.cfg.Guard.Admit(); err != nil {
			return 0, err
		}
	}
	val, err := p.doQuery(ctx, promQL, evalTS)
	if p.cfg.Guard != nil && p.cfg.Guard.Breaker != nil {
		if err != nil {
			p.cfg.Guard.Breaker.RecordFailure()
		} else {
			p.cfg.Guard.Breaker.RecordSuccess()
		}
	}
	return val, err
}

func (p *PromOracle) doQuery(ctx context.Context, promQL string, evalTS time.Time) (float64, error) {
	form := url.Values{}
	form.Set("query", promQL)
	if !evalTS.IsZero() {
		form.Set("time", strconv.FormatFloat(float64(evalTS.UnixNano())/1e9, 'f', 6, 64))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.queryURL, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, fmt.Errorf("prometheus build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if err := p.applyAuth(req); err != nil {
		return 0, err
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("prometheus request failed: %w", sanitizeURLError(err))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPromBodyBytes+1))
	if err != nil {
		return 0, fmt.Errorf("prometheus read response: %w", err)
	}
	if len(body) > maxPromBodyBytes {
		return 0, fmt.Errorf("%w: prometheus response exceeded %d bytes", oracle.ErrInvalidInput, maxPromBodyBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("prometheus HTTP status %d", resp.StatusCode)
	}

	var apiResp promAPIResponse
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return 0, fmt.Errorf("prometheus decode response: %w", err)
	}
	if apiResp.Status != "success" {
		return 0, fmt.Errorf("prometheus api error (%s): %s", apiResp.ErrorType, apiResp.Error)
	}

	var data promData
	if err := json.Unmarshal(apiResp.Data, &data); err != nil {
		return 0, fmt.Errorf("prometheus decode data: %w", err)
	}

	switch data.ResultType {
	case "vector":
		var vec []promSample
		if err := json.Unmarshal(data.Result, &vec); err != nil {
			return 0, fmt.Errorf("prometheus decode vector: %w", err)
		}
		if len(vec) == 0 {
			return 0, ErrNoTelemetry
		}
		if len(vec) > 1 {
			return 0, fmt.Errorf("%w: ambiguous prometheus vector (%d series, expected 1)", oracle.ErrInvalidInput, len(vec))
		}
		return parsePromValue(vec[0].Value)
	case "scalar":
		var sc [2]any
		if err := json.Unmarshal(data.Result, &sc); err != nil {
			return 0, fmt.Errorf("prometheus decode scalar: %w", err)
		}
		return parsePromValue(sc)
	default:
		return 0, fmt.Errorf("%w: unsupported prometheus resultType %q", oracle.ErrInvalidInput, data.ResultType)
	}
}

func (p *PromOracle) applyAuth(req *http.Request) error {
	if tok := strings.TrimSpace(p.cfg.BearerToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
		return nil
	}
	if path := strings.TrimSpace(p.cfg.BearerTokenFile); path != "" {
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("prometheus read bearer token file: %w", err)
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
		if err != nil {
			return fmt.Errorf("prometheus read bearer token file: %w", err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return fmt.Errorf("%w: empty bearer token file", oracle.ErrInvalidInput)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		return nil
	}
	if p.cfg.BasicAuth != nil {
		req.SetBasicAuth(p.cfg.BasicAuth.Username, p.cfg.BasicAuth.Password)
	}
	return nil
}

func parsePromValue(pair [2]any) (float64, error) {
	tsRaw, ok := pair[0].(float64)
	if !ok || math.IsNaN(tsRaw) || math.IsInf(tsRaw, 0) || tsRaw <= 0 {
		return 0, fmt.Errorf("%w: invalid prometheus sample timestamp %v", oracle.ErrInvalidInput, pair[0])
	}
	valStr, ok := pair[1].(string)
	if !ok {
		return 0, fmt.Errorf("%w: prometheus sample value must be string, got %T", oracle.ErrInvalidInput, pair[1])
	}
	v, err := strconv.ParseFloat(valStr, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("%w: non-finite prometheus value %q", oracle.ErrInvalidInput, valStr)
	}
	if v < 0 {
		return 0, fmt.Errorf("%w: negative prometheus value %v", oracle.ErrInvalidInput, v)
	}
	return v, nil
}

func unixFloatToTime(secFloat float64) time.Time {
	sec, frac := math.Modf(secFloat)
	ns := int64(math.Round(frac * 1e9))
	return time.Unix(int64(sec), ns).UTC()
}

func sanitizeURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}
