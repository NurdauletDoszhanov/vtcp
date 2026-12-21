package oracles

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/oracle"
)

func promVectorJSON(ts float64, val string) string {
	return fmt.Sprintf(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%f,%q]}]}}`, ts, val)
}

func TestNewPromOracle_ConfigAndDefaults(t *testing.T) {
	cases := []struct {
		name string
		cfg  PromConfig
	}{
		{"empty endpoint", PromConfig{}},
		{"ftp endpoint", PromConfig{Endpoint: "ftp://prom.local"}},
		{"userinfo in url", PromConfig{Endpoint: "http://user:pass@prom.local"}},
		{"bearer and basic", PromConfig{Endpoint: "http://prom.local", BearerToken: "tok", BasicAuth: &BasicAuth{Username: "u", Password: "p"}}},
		{"bearer file and basic", PromConfig{Endpoint: "http://prom.local", BearerTokenFile: "/tmp/t", BasicAuth: &BasicAuth{Username: "u", Password: "p"}}},
		{"bearer and bearer file", PromConfig{Endpoint: "http://prom.local", BearerToken: "a", BearerTokenFile: "/tmp/t"}},
		{"empty basic username", PromConfig{Endpoint: "http://prom.local", BasicAuth: &BasicAuth{Password: "p"}}},
		{"unknown preset", PromConfig{Endpoint: "http://prom.local", Preset: "unknown"}},
		{"custom missing exprs", PromConfig{Endpoint: "http://prom.local", Preset: PresetCustom}},
		{"samples < 2", PromConfig{Endpoint: "http://prom.local", Samples: 1}},
		{"samples < consecutive", PromConfig{Endpoint: "http://prom.local", Samples: 2, CheckerConfig: oracle.Config{Consecutive: 3}}},
		{"negative latency weight", PromConfig{Endpoint: "http://prom.local", LatencyWeight: -1}},
		{"bad max5xx", PromConfig{Endpoint: "http://prom.local", CheckerConfig: oracle.Config{Max5xxRate: 1.5}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewPromOracle(tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	p, err := NewPromOracle(PromConfig{Endpoint: "http://prom.local"})
	if err != nil {
		t.Fatal(err)
	}
	def := oracle.DefaultConfig()
	if p.checkerCfg.EpsilonSigmas != def.EpsilonSigmas ||
		p.checkerCfg.Consecutive != def.Consecutive ||
		p.checkerCfg.PipelineLag != def.PipelineLag ||
		p.checkerCfg.Max5xxRate != def.Max5xxRate {
		t.Fatalf("expected DefaultConfig preserved, got %+v", p.checkerCfg)
	}
	tr, ok := p.client.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("expected TLS 1.2+ minimum version on default transport")
	}
}

func TestPromOracle_PresetsAndInjectionRejection(t *testing.T) {
	pHTTP, _ := NewPromOracle(PromConfig{Endpoint: "http://prom.local", Preset: PresetHTTP})
	pIstio, _ := NewPromOracle(PromConfig{Endpoint: "http://prom.local", Preset: PresetIstio})
	pNginx, _ := NewPromOracle(PromConfig{Endpoint: "http://prom.local", Preset: PresetNginx})
	pEnvoy, _ := NewPromOracle(PromConfig{Endpoint: "http://prom.local", Preset: PresetEnvoy})
	pCustom, _ := NewPromOracle(PromConfig{
		Endpoint: "http://prom.local",
		Preset:   PresetCustom,
		Custom: PromCustomQueries{
			TrafficExpr:   `sum(rate(my_req{ns="{{.Namespace}}",svc="{{.Service}}"}[{{.Window}}]))`,
			ErrorRateExpr: `sum(rate(my_err{ns="{{.Namespace}}",svc="{{.Service}}"}[{{.Window}}]))`,
			LatencyExpr:   `my_lat{pod="{{.Pod}}"}`,
			FreshnessExpr: `max(timestamp(my_req{ns="{{.Namespace}}",wkld="{{.Workload}}"}))`,
		},
	})

	tgt := PromTarget{Namespace: "prod", Service: "checkout", Workload: "checkout-v1", Pod: "checkout-0"}

	checks := []struct {
		p    *PromOracle
		want string
	}{
		{pHTTP, `http_server_requests_total{namespace="prod",service="checkout"}`},
		{pIstio, `istio_requests_total{reporter="destination",destination_workload_namespace="prod",destination_workload="checkout-v1"}`},
		{pNginx, `nginx_ingress_controller_requests{exported_namespace="prod",service="checkout"}`},
		{pEnvoy, `envoy_cluster_upstream_rq_total{namespace="prod",cluster_name="checkout"}`},
		{pCustom, `my_req{ns="prod",svc="checkout"}`},
	}
	for _, c := range checks {
		q, err := c.p.BuildQueries(tgt)
		if err != nil {
			t.Fatalf("BuildQueries(%s): %v", c.p.cfg.Preset, err)
		}
		if !strings.Contains(q.Traffic, c.want) {
			t.Fatalf("preset %s traffic query %q missing %q", c.p.cfg.Preset, q.Traffic, c.want)
		}
		if strings.Contains(q.Traffic, `namespace=~"prod`) {
			t.Fatalf("target label must use exact = matcher, got %q", q.Traffic)
		}
	}

	// Injection attempts must fail before any HTTP call is made.
	httpHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pInj, _ := NewPromOracle(PromConfig{
		Endpoint: srv.URL,
		Preset:   PresetHTTP,
		TargetResolver: func(_ context.Context, key string) (PromTarget, error) {
			return PromTarget{Namespace: key, Service: "svc"}, nil
		},
	})
	badInputs := []string{
		`prod",evil="1`,
		`prod\n`,
		`prod{foo="bar"}`,
		`prod.*`,
		`../etc`,
		`prod;drop`,
		`prod `,
	}
	for _, bad := range badInputs {
		if _, err := pHTTP.BuildQueries(PromTarget{Namespace: bad, Service: "svc"}); !errors.Is(err, oracle.ErrInvalidInput) {
			t.Fatalf("BuildQueries(%q) should fail with ErrInvalidInput, got %v", bad, err)
		}
		if err := pInj.Before(context.Background(), ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: bad}); err == nil {
			t.Fatalf("Before(%q) should fail closed", bad)
		}
	}
	if httpHits != 0 {
		t.Fatalf("expected 0 HTTP hits on injection rejection, got %d", httpHits)
	}
}

func TestPromOracle_AuthHeadersAndSecretRedaction(t *testing.T) {
	const secretTok = "super-secret-bearer-token-xyz"
	const secretPass = "super-secret-basic-pass-999"

	t.Run("bearer_token_and_redaction_on_401", func(t *testing.T) {
		var gotAuth string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
		defer srv.Close()

		p, _ := NewPromOracle(PromConfig{
			Endpoint:    srv.URL,
			BearerToken: secretTok,
		})
		err := p.Before(context.Background(), ExecRequest{
			TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api",
		})
		if err == nil {
			t.Fatal("expected 401 error")
		}
		if gotAuth != "Bearer "+secretTok {
			t.Fatalf("got auth %q", gotAuth)
		}
		if strings.Contains(err.Error(), secretTok) {
			t.Fatalf("error leaked bearer token: %v", err)
		}
	})

	t.Run("bearer_token_file_and_basic_auth", func(t *testing.T) {
		tokPath := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(tokPath, []byte(secretTok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var gotHeaders []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotHeaders = append(gotHeaders, r.Header.Get("Authorization"))
			_, _ = w.Write([]byte(promVectorJSON(1700000000, "10")))
		}))
		defer srv.Close()

		pFile, _ := NewPromOracle(PromConfig{
			Endpoint:        srv.URL,
			BearerTokenFile: tokPath,
			BaselineBuckets: 1,
		})
		if err := pFile.Before(context.Background(), ExecRequest{
			TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api",
		}); err == nil {
			// Traffic=10 passes, ErrorRate=10 > 1 fails [0,1] range, which still exercised auth header!
		}
		if len(gotHeaders) == 0 || gotHeaders[0] != "Bearer "+secretTok {
			t.Fatalf("expected BearerTokenFile header, got %v", gotHeaders)
		}

		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotHeaders = append(gotHeaders, r.Header.Get("Authorization"))
			http.Error(w, "denied", http.StatusForbidden)
		}))
		defer srv2.Close()
		pBasic, _ := NewPromOracle(PromConfig{
			Endpoint:  srv2.URL,
			BasicAuth: &BasicAuth{Username: "vtcp", Password: secretPass},
		})
		err := pBasic.Before(context.Background(), ExecRequest{
			TxID: "t2", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api",
		})
		if err == nil || strings.Contains(err.Error(), secretPass) {
			t.Fatalf("expected 403 without secret leak, got %v", err)
		}
		wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("vtcp:"+secretPass))
		if gotHeaders[len(gotHeaders)-1] != wantBasic {
			t.Fatalf("expected Basic auth header, got %q", gotHeaders[len(gotHeaders)-1])
		}
	})
}

func TestPromOracle_EndToEndEvaluation(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	type promHandlerState struct {
		mu          sync.Mutex
		freshTS     time.Time
		traffic     string
		errRates    []string
		latencies   []string
		errIdx      int
		latIdx      int
		rawOverride string
		statusCode  int
	}

	newServer := func(st *promHandlerState) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			_ = r.ParseForm()
			q := r.FormValue("query")
			st.mu.Lock()
			defer st.mu.Unlock()
			if st.statusCode != 0 && st.statusCode != http.StatusOK {
				http.Error(w, "upstream error", st.statusCode)
				return
			}
			if st.rawOverride != "" {
				_, _ = w.Write([]byte(st.rawOverride))
				return
			}
			nowSec := float64(t0.Unix())
			switch {
			case strings.Contains(q, "timestamp("):
				_, _ = w.Write([]byte(promVectorJSON(nowSec, fmt.Sprintf("%.3f", float64(st.freshTS.UnixNano())/1e9))))
			case strings.Contains(q, "vector(0)"):
				val := "0.01"
				if len(st.errRates) > 0 {
					idx := min(st.errIdx, len(st.errRates)-1)
					val = st.errRates[idx]
					st.errIdx++
				}
				_, _ = w.Write([]byte(promVectorJSON(nowSec, val)))
			case strings.Contains(q, "histogram_quantile"):
				val := "0.05"
				if len(st.latencies) > 0 {
					idx := min(st.latIdx, len(st.latencies)-1)
					val = st.latencies[idx]
					st.latIdx++
				}
				_, _ = w.Write([]byte(promVectorJSON(nowSec, val)))
			default:
				tr := st.traffic
				if tr == "" {
					tr = "100"
				}
				_, _ = w.Write([]byte(promVectorJSON(nowSec, tr)))
			}
		}))
	}

	t.Run("healthy_fresh_passes_all_presets", func(t *testing.T) {
		for _, preset := range []PromPreset{PresetHTTP, PresetIstio, PresetNginx, PresetEnvoy} {
			clk := oracle.NewFakeClock(t0)
			st := &promHandlerState{
				freshTS:   t0.Add(35 * time.Second),
				errRates:  []string{"0.01", "0.01", "0.01", "0.01", "0.01"},
				latencies: []string{"0.05", "0.06", "0.05", "0.05", "0.05"},
			}
			srv := newServer(st)
			p, err := NewPromOracle(PromConfig{
				Endpoint:        srv.URL,
				Preset:          preset,
				BaselineBuckets: 3,
				Samples:         2,
				LatencyWeight:   1.0,
				Clock:           clk,
				Sleep:           func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil },
			})
			if err != nil {
				srv.Close()
				t.Fatal(err)
			}
			ctx := context.Background()
			// Readonly skipped.
			if err := p.Before(ctx, ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_get"}); err != nil {
				srv.Close()
				t.Fatal(err)
			}
			if err := p.Before(ctx, ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}); err != nil {
				srv.Close()
				t.Fatal(err)
			}
			p.After("tx", 0, t0)
			reading, err := p.Check(ctx, StepCheck{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
			srv.Close()
			if err != nil {
				t.Fatalf("preset %s failed: %v", preset, err)
			}
			if !finiteNonNeg(reading.PreMu) || !finiteNonNeg(reading.PostMu) {
				t.Fatalf("invalid reading: %+v", reading)
			}
		}
	})

	t.Run("stale_telemetry_returns_ErrStaleTelemetry", func(t *testing.T) {
		clk := oracle.NewFakeClock(t0)
		st := &promHandlerState{
			freshTS:  t0.Add(10 * time.Second), // < t0 + 30s PipelineLag
			errRates: []string{"0.01", "0.01", "0.01", "0.01"},
		}
		srv := newServer(st)
		defer srv.Close()

		p, _ := NewPromOracle(PromConfig{
			Endpoint:        srv.URL,
			BaselineBuckets: 2,
			Samples:         2,
			Clock:           clk,
			Sleep:           func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil },
		})
		_ = p.Before(context.Background(), ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
		p.After("tx", 0, t0)
		_, err := p.Check(context.Background(), StepCheck{TxID: "tx", StepK: 0})
		if !errors.Is(err, oracle.ErrStaleTelemetry) {
			t.Fatalf("expected ErrStaleTelemetry, got %v", err)
		}
	})

	t.Run("5xx_hard_violation_returns_ErrHardViolation", func(t *testing.T) {
		clk := oracle.NewFakeClock(t0)
		st := &promHandlerState{
			freshTS:  t0.Add(40 * time.Second),
			errRates: []string{"0.01", "0.01", "0.08", "0.01"}, // 0.08 > Default Max5xxRate (0.05)
		}
		srv := newServer(st)
		defer srv.Close()

		p, _ := NewPromOracle(PromConfig{
			Endpoint:        srv.URL,
			BaselineBuckets: 2,
			Samples:         2,
			Clock:           clk,
			Sleep:           func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil },
		})
		_ = p.Before(context.Background(), ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
		p.After("tx", 0, t0)
		_, err := p.Check(context.Background(), StepCheck{TxID: "tx", StepK: 0})
		if !errors.Is(err, oracle.ErrHardViolation) {
			t.Fatalf("expected ErrHardViolation, got %v", err)
		}
	})

	t.Run("two_consecutive_sigma_regressions_return_ErrRegression", func(t *testing.T) {
		clk := oracle.NewFakeClock(t0)
		// Baseline errors: 0.005, 0.010, 0.005, 0.010 (mean=0.0075 -> mu=0.075, sigma=0.025, 2.5*sigma=0.0625, limit=0.1375).
		// Post errors: 0.030 (mu=0.30 > 0.1375), 0.030 (mu=0.30 > 0.1375) -> both < Max5xxRate 0.05, 2 consecutive > 2.5sigma!
		st := &promHandlerState{
			freshTS:  t0.Add(40 * time.Second),
			errRates: []string{"0.005", "0.010", "0.005", "0.010", "0.030", "0.030"},
		}
		srv := newServer(st)
		defer srv.Close()

		p, _ := NewPromOracle(PromConfig{
			Endpoint:        srv.URL,
			BaselineBuckets: 4,
			Samples:         2,
			Clock:           clk,
			Sleep:           func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil },
		})
		_ = p.Before(context.Background(), ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
		p.After("tx", 0, t0)
		_, err := p.Check(context.Background(), StepCheck{TxID: "tx", StepK: 0})
		if !errors.Is(err, oracle.ErrRegression) {
			t.Fatalf("expected ErrRegression, got %v", err)
		}
	})

	t.Run("single_spike_then_recovery_and_custom_preset_pass", func(t *testing.T) {
		clk := oracle.NewFakeClock(t0)
		st := &promHandlerState{
			freshTS:   t0.Add(40 * time.Second),
			errRates:  []string{"0.005", "0.010", "0.005", "0.010", "0.030", "0.008"}, // single spike then recovery
			latencies: []string{"0.05", "0.05", "0.05", "0.05", "0.05", "0.05"},
		}
		srv := newServer(st)
		defer srv.Close()

		p, err := NewPromOracle(PromConfig{
			Endpoint: srv.URL,
			Preset:   PresetCustom,
			Custom: PromCustomQueries{
				TrafficExpr:   `sum(rate(custom_req{ns="{{.Namespace}}",svc="{{.Service}}"}[{{.Window}}]))`,
				ErrorRateExpr: `(sum(rate(custom_err{ns="{{.Namespace}}",svc="{{.Service}}"}[{{.Window}}])) or vector(0)) / sum(rate(custom_req{ns="{{.Namespace}}",svc="{{.Service}}"}[{{.Window}}]))`,
				LatencyExpr:   `histogram_quantile(0.99, sum by (le) (rate(custom_dur_bucket{ns="{{.Namespace}}",svc="{{.Service}}"}[{{.Window}}])))`,
				FreshnessExpr: `max(timestamp(custom_req{ns="{{.Namespace}}",svc="{{.Service}}"}))`,
			},
			BaselineBuckets: 4,
			Samples:         2,
			Clock:           clk,
			Sleep:           func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = p.Before(context.Background(), ExecRequest{TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
		p.After("tx", 0, t0)
		if _, err := p.Check(context.Background(), StepCheck{TxID: "tx", StepK: 0}); err != nil {
			t.Fatalf("expected single spike + recovery with custom preset to pass, got %v", err)
		}
	})

	t.Run("bad_prometheus_responses_fail_closed", func(t *testing.T) {
		badCases := []struct {
			name   string
			status int
			raw    string
		}{
			{"http 500", http.StatusInternalServerError, ""},
			{"status error", http.StatusOK, `{"status":"error","errorType":"bad_data","error":"parse error"}`},
			{"empty vector", http.StatusOK, `{"status":"success","data":{"resultType":"vector","result":[]}}`},
			{"multi-series vector", http.StatusOK, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"1"]},{"metric":{},"value":[1700000000,"2"]}]}}`},
			{"NaN", http.StatusOK, promVectorJSON(1700000000, "NaN")},
			{"+Inf", http.StatusOK, promVectorJSON(1700000000, "+Inf")},
			{"-Inf", http.StatusOK, promVectorJSON(1700000000, "-Inf")},
			{"negative", http.StatusOK, promVectorJSON(1700000000, "-0.5")},
			{"matrix resultType", http.StatusOK, `{"status":"success","data":{"resultType":"matrix","result":[]}}`},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				st := &promHandlerState{statusCode: tc.status, rawOverride: tc.raw}
				srv := newServer(st)
				defer srv.Close()
				p, _ := NewPromOracle(PromConfig{Endpoint: srv.URL, BaselineBuckets: 1})
				if err := p.Before(context.Background(), ExecRequest{
					TxID: "tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api",
				}); err == nil {
					t.Fatalf("%s: expected fail-closed error", tc.name)
				}
			})
		}
	})

	t.Run("tls_custom_client_and_missing_baseline", func(t *testing.T) {
		clk := oracle.NewFakeClock(t0)
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			q := r.FormValue("query")
			nowSec := float64(t0.Unix())
			switch {
			case strings.Contains(q, "timestamp("):
				_, _ = w.Write([]byte(promVectorJSON(nowSec, fmt.Sprintf("%d", t0.Add(40*time.Second).Unix()))))
			case strings.Contains(q, "vector(0)"):
				_, _ = w.Write([]byte(promVectorJSON(nowSec, "0.01")))
			default:
				_, _ = w.Write([]byte(promVectorJSON(nowSec, "50")))
			}
		}))
		defer tlsSrv.Close()

		p, _ := NewPromOracle(PromConfig{
			Endpoint:        tlsSrv.URL,
			HTTPClient:      tlsSrv.Client(),
			BaselineBuckets: 2,
			Samples:         2,
			Clock:           clk,
			Sleep:           func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil },
		})
		if _, err := p.Check(context.Background(), StepCheck{TxID: "missing", StepK: 0}); !errors.Is(err, ErrNoTelemetry) {
			t.Fatalf("expected ErrNoTelemetry on missing baseline, got %v", err)
		}
		if err := p.Before(context.Background(), ExecRequest{
			TxID: "tls-tx", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api",
		}); err != nil {
			t.Fatal(err)
		}
		p.After("tls-tx", 0, t0)
		if _, err := p.Check(context.Background(), StepCheck{TxID: "tls-tx", StepK: 0}); err != nil {
			t.Fatalf("TLS Check failed: %v", err)
		}
		p.Forget("tls-tx")
		if _, err := p.Check(context.Background(), StepCheck{TxID: "tls-tx", StepK: 0}); err == nil {
			t.Fatal("expected failure after Forget")
		}
	})
}

func TestPromOracle_ConcurrencyRace(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		nowSec := float64(t0.Unix())
		var body string
		switch {
		case strings.Contains(q, "timestamp("):
			body = promVectorJSON(nowSec, fmt.Sprintf("%d", t0.Add(40*time.Second).Unix()))
		case strings.Contains(q, "vector(0)"):
			body = promVectorJSON(nowSec, "0.01")
		default:
			body = promVectorJSON(nowSec, "25")
		}
		_ = json.NewDecoder(strings.NewReader(body))
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	p, err := NewPromOracle(PromConfig{
		Endpoint:        srv.URL,
		BaselineBuckets: 2,
		Samples:         2,
		Now:             func() time.Time { return t0 },
		Sleep:           func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tx := fmt.Sprintf("tx-%d", id)
			req := ExecRequest{TxID: tx, StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}
			if err := p.Before(context.Background(), req); err != nil {
				t.Errorf("Before(%s): %v", tx, err)
				return
			}
			p.After(tx, 0, t0)
			if _, err := p.Check(context.Background(), StepCheck{TxID: tx, StepK: 0}); err != nil {
				t.Errorf("Check(%s): %v", tx, err)
			}
			p.Forget(tx)
		}(i)
	}
	wg.Wait()
}

func TestPromOracle_ExportSeedBaselineRoundTrip(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	var errRate float64 = 0.0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "timestamp("):
			fmt.Fprint(w, promVectorJSON(float64(now.Unix()), fmt.Sprintf("%d", now.Unix())))
		case strings.Contains(q, "5.."):
			fmt.Fprint(w, promVectorJSON(float64(now.Unix()), fmt.Sprintf("%f", errRate)))
		default:
			fmt.Fprint(w, promVectorJSON(float64(now.Unix()), "10"))
		}
	}))
	defer srv.Close()

	makeOracle := func(curNow func() time.Time) *PromOracle {
		p, err := NewPromOracle(PromConfig{
			Endpoint:        srv.URL,
			Preset:          PresetHTTP,
			Now:             curNow,
			Sleep:           func(context.Context, time.Duration) error { return nil },
			BaselineBuckets: 3,
			BaselineStep:    time.Minute,
			Samples:         2,
			SampleInterval:  time.Second,
			CheckerConfig: oracle.Config{
				EpsilonSigmas: 2.5,
				Max5xxRate:    0.05,
				PipelineLag:   0,
				Consecutive:   2,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	p1 := makeOracle(func() time.Time { return now })
	if err := p1.Before(context.Background(), ExecRequest{
		TxID:        "saga-restart",
		StepK:       0,
		Tool:        "k8s_set_image",
		ResourceKey: "k8s/demo/deployments/api",
	}); err != nil {
		t.Fatalf("Before: %v", err)
	}
	p1.After("saga-restart", 0, now)

	snap, ok := p1.ExportBaseline("saga-restart", 0)
	if !ok {
		t.Fatal("expected ExportBaseline to return true")
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var decoded PromBaselineSnapshot
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}

	// Simulate controller restart with brand-new empty PromOracle and 5xx spike.
	errRate = 0.25
	now = now.Add(time.Minute)
	p2 := makeOracle(func() time.Time { return now })
	if p2.HasBaseline("saga-restart", 0) {
		t.Fatal("fresh PromOracle should not have baseline yet")
	}
	p2.SeedBaseline("saga-restart", 0, decoded)
	if !p2.HasBaseline("saga-restart", 0) {
		t.Fatal("expected HasBaseline after SeedBaseline")
	}

	v, err := p2.Evaluate(context.Background(), StepCheck{
		TxID:        "saga-restart",
		StepK:       0,
		Tool:        "k8s_set_image",
		ResourceKey: "k8s/demo/deployments/api",
	}, EvalOptions{})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if v.Status != VerdictRegressed {
		t.Fatalf("expected VerdictRegressed after restart baseline restore, got %s (%s)", v.Status, v.Reason)
	}
}
