package oracle

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

// fixture is a trimmed real kubelet 1.37 Summary API response (kind-vtcp).
func fixture(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/kubelet_summary.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func dig(m any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m = m.(map[string]any)[k]
		case int:
			m = m.([]any)[k]
		}
	}
	return m
}

// withTotals returns fixture JSON with node psi totals overridden:
// order cpu some/full, mem some/full, io some/full; podCPUFull for pods[0].
func withTotals(t *testing.T, v [6]uint64, podCPUFull uint64) string {
	m := fixture(t)
	for i, res := range []string{"cpu", "memory", "io"} {
		psi := dig(m, "node", res, "psi").(map[string]any)
		psi["some"].(map[string]any)["total"] = v[2*i]
		psi["full"].(map[string]any)["total"] = v[2*i+1]
		delete(psi["some"].(map[string]any), "avg10") // exercise the total-delta path
		delete(psi["full"].(map[string]any), "avg10")
	}
	dig(m, "pods", 0, "cpu", "psi", "full").(map[string]any)["total"] = podCPUFull
	for _, k := range []string{"some", "full"} {
		delete(dig(m, "pods", 0, "cpu", "psi", k).(map[string]any), "avg10")
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func mk(t *testing.T, cpuS, cpuF, memS, memF, ioS, ioF uint64, podCPUFull uint64) string {
	return withTotals(t, [6]uint64{cpuS, cpuF, memS, memF, ioS, ioF}, podCPUFull)
}

type fakeKubelet struct {
	mu     sync.Mutex
	bodies []string
	status int
	paths  []string
	auths  []string
}

func (f *fakeKubelet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, r.URL.Path)
	f.auths = append(f.auths, r.Header.Get("Authorization"))
	if f.status != 0 {
		http.Error(w, "boom", f.status)
		return
	}
	b := f.bodies[0]
	if len(f.bodies) > 1 {
		f.bodies = f.bodies[1:]
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(b))
}

func newSource(t *testing.T, f *fakeKubelet) (*KubeletPSISource, *FakeClock) {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	clk := NewFakeClock(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	src, err := NewKubeletPSISourceOpts(&rest.Config{Host: "https://unused.invalid"}, KubeletOptions{
		HostPort:   func(context.Context, string) (string, error) { return srv.Listener.Addr().String(), nil },
		HTTPClient: srv.Client(),
		Token:      func() (string, error) { return "sa-token", nil },
	}, clk)
	if err != nil {
		t.Fatal(err)
	}
	return src, clk
}

func TestKubeletRatesNode(t *testing.T) {
	f := &fakeKubelet{bodies: []string{
		mk(t, 1_000_000, 0, 2_000_000, 500_000, 0, 0, 0),
		mk(t, 1_500_000, 0, 2_000_000, 1_000_000, 100_000, 0, 0),
	}}
	src, clk := newSource(t, f)
	ctx := context.Background()
	tgt := PSITarget{Node: "vtcp-worker"}
	if _, err := src.Rates(ctx, tgt); !errors.Is(err, ErrNoPriorSample) {
		t.Fatalf("first: %v", err)
	}
	clk.Advance(2 * time.Second)
	r, err := src.Rates(ctx, tgt)
	if err != nil {
		t.Fatal(err)
	}
	// 500ms stall over 2s = 0.25; mem full 500ms/2s = 0.25; io some 100ms/2s = 0.05
	if r.CPUSome != 0.25 || r.MemFull != 0.25 || r.IOSome != 0.05 || r.MemSome != 0 || r.CPUFull != 0 || r.MaxFull() != 0.25 {
		t.Fatalf("%+v", r)
	}
	// Direct kubelet call: never the API-server node proxy (get nodes/proxy is a node superuser).
	if got := f.paths[0]; got != "/stats/summary" {
		t.Fatalf("path %q", got)
	}
	if f.auths[0] != "Bearer sa-token" {
		t.Fatalf("auth %q", f.auths[0])
	}
}

func TestKubeletRatesPod(t *testing.T) {
	f := &fakeKubelet{bodies: []string{mk(t, 0, 0, 0, 0, 0, 0, 0), mk(t, 9, 9, 9, 9, 9, 9, 3_000_000)}}
	src, clk := newSource(t, f)
	ctx := context.Background()
	tgt := PSITarget{Node: "vtcp-worker", PodNamespace: "vtcp-telemetry", PodName: "clickhouse-0"}
	_, _ = src.Rates(ctx, tgt)
	clk.Advance(10 * time.Second)
	r, err := src.Rates(ctx, tgt)
	if err != nil || r.CPUFull != 0.3 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := src.Rates(ctx, PSITarget{Node: "vtcp-worker", PodNamespace: "demo", PodName: "nope"}); err == nil {
		t.Fatal("unknown pod must error")
	}
	if _, err := src.Rates(ctx, PSITarget{Node: "vtcp-worker", PodName: "x"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("half pod ref: %v", err)
	}
	if _, err := src.Rates(ctx, PSITarget{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty node: %v", err)
	}
}

func TestKubeletNonMonotonicTotalIsErrorNotNegativeRate(t *testing.T) {
	f := &fakeKubelet{bodies: []string{
		mk(t, 5_000_000, 0, 0, 0, 0, 0, 0),
		mk(t, 1_000_000, 0, 0, 0, 0, 0, 0), // counter went backwards (kubelet/node restart)
		mk(t, 5_500_000, 0, 0, 0, 0, 0, 0),
	}}
	src, clk := newSource(t, f)
	ctx := context.Background()
	tgt := PSITarget{Node: "vtcp-worker"}
	_, _ = src.Rates(ctx, tgt)
	clk.Advance(time.Second)
	r, err := src.Rates(ctx, tgt)
	if !errors.Is(err, ErrNonMonotonicPSI) || r != (PSIRates{}) {
		t.Fatalf("%+v %v", r, err)
	}
	// the suspect sample did not become the new base: next valid reading is vs the original
	clk.Advance(time.Second)
	r, err = src.Rates(ctx, tgt)
	if err != nil || r.CPUSome != 0.25 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestKubeletFailuresFailClosed(t *testing.T) {
	cases := map[string]*fakeKubelet{
		"http 500":       {status: 500},
		"http 403":       {status: 403},
		"not json":       {bodies: []string{"<html>"}},
		"empty object":   {bodies: []string{"{}"}},
		"psi missing":    {bodies: []string{`{"node":{"cpu":{"usageNanoCores":1},"memory":{},"io":{}}}`}},
		"full missing":   {bodies: []string{dropNodeFull(t)}},
		"null total":     {bodies: []string{`{"node":{"cpu":{"psi":{"some":{"total":null},"full":{"total":1}}},"memory":{},"io":{}}}`}},
		"negative total": {bodies: []string{negTotal(t)}},
	}
	for name, f := range cases {
		src, _ := newSource(t, f)
		_, err := src.Rates(context.Background(), PSITarget{Node: "vtcp-worker"})
		if err == nil || errors.Is(err, ErrNoPriorSample) {
			t.Errorf("%s: want hard error, got %v", name, err)
		}
	}
}

func TestKubeletNonPositiveInterval(t *testing.T) {
	f := &fakeKubelet{bodies: []string{mk(t, 1, 0, 0, 0, 0, 0, 0), mk(t, 2, 0, 0, 0, 0, 0, 0)}}
	src, clk := newSource(t, f)
	_, _ = src.Rates(context.Background(), PSITarget{Node: "vtcp-worker"})
	clk.Advance(-time.Second)
	if _, err := src.Rates(context.Background(), PSITarget{Node: "vtcp-worker"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("got %v", err)
	}
}

func TestKubeletConcurrent(t *testing.T) {
	f := &fakeKubelet{bodies: []string{mk(t, 1, 0, 0, 0, 0, 0, 0)}}
	src, clk := newSource(t, f)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			clk.Advance(time.Millisecond)
			_, _ = src.Rates(context.Background(), PSITarget{Node: "vtcp-worker"})
		}()
	}
	wg.Wait()
}

func TestNilConfig(t *testing.T) {
	if _, err := NewKubeletPSISource(nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatal(err)
	}
}

func dropNodeFull(t *testing.T) string {
	m := fixture(t)
	delete(dig(m, "node", "memory", "psi").(map[string]any), "full")
	b, _ := json.Marshal(m)
	return string(b)
}

func negTotal(t *testing.T) string {
	m := fixture(t)
	dig(m, "node", "io", "psi", "some").(map[string]any)["total"] = -1
	b, _ := json.Marshal(m)
	return string(b)
}

// The real fixture has permanently non-zero CPU full (shared-kernel node).
// Feeding it through the helper and a Checker must not trip the hard cutoff.
func TestRealFixtureCPUFullNotHardCutoff(t *testing.T) {
	m := fixture(t)
	if dig(m, "node", "cpu", "psi", "full", "avg10").(float64) <= 0 {
		t.Fatal("fixture expected to have non-zero cpu full")
	}
	b1, _ := json.Marshal(m)
	// second sample: cpu full +400ms and cpu some +500ms over 2s; mem/io unchanged
	dig(m, "node", "cpu", "psi", "full").(map[string]any)["total"] = dig(m, "node", "cpu", "psi", "full", "total").(float64) + 400_000
	dig(m, "node", "cpu", "psi", "some").(map[string]any)["total"] = dig(m, "node", "cpu", "psi", "some", "total").(float64) + 500_000
	b2, _ := json.Marshal(m)
	f := &fakeKubelet{bodies: []string{string(b1), string(b2)}}
	src, clk := newSource(t, f)
	ctx := context.Background()
	tgt := PSITarget{Node: "vtcp-worker"}
	s1, err := src.Snapshot(ctx, tgt)
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(2 * time.Second)
	s2, err := src.Snapshot(ctx, tgt)
	if err != nil {
		t.Fatal(err)
	}
	r, err := StallFractions(s1, s2)
	if err != nil {
		t.Fatal(err)
	}
	if r.CPUFull != 0.2 || r.CPUSome != 0.25 || r.MemFull != 0 || r.IOFull != 0 {
		t.Fatalf("%+v", r)
	}
	score := r.ApplyTo(SeverityScore{Mu: 2, TelemetryTS: t0.Add(time.Minute), MutationCompletedAt: t0})
	if score.CPUSomeStall != 0.25 {
		t.Fatalf("%+v", score)
	}
	if err := NewChecker(DefaultConfig()).CheckNonRegression(base(), []SeverityScore{score, score}); err != nil {
		t.Fatalf("cpu pressure must not hard-fail: %v", err)
	}
	// memory full stall > 0 does trip it
	r.MemFull = 0.01
	score = r.ApplyTo(score)
	if err := NewChecker(DefaultConfig()).CheckNonRegression(base(), []SeverityScore{score}); !errors.Is(err, ErrHardViolation) {
		t.Fatalf("got %v", err)
	}
	// reversed snapshots: non-monotonic
	if _, err := StallFractions(s2, s1); err == nil {
		t.Fatal("reversed snapshots must error")
	}
}

func TestKubeletCAFileInvalid(t *testing.T) {
	_, err := NewKubeletPSISourceOpts(&rest.Config{}, KubeletOptions{CAFile: "testdata/kubelet_summary.json", HostPort: func(context.Context, string) (string, error) { return "", nil }}, nil)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("%v", err)
	}
}

// Default verifies the kubelet certificate: a self-signed server is rejected unless explicitly skipped.
func TestKubeletVerifiesByDefault(t *testing.T) {
	srv := httptest.NewTLSServer(&fakeKubelet{bodies: []string{mk(t, 0, 0, 0, 0, 0, 0, 0)}})
	defer srv.Close()
	hp := func(context.Context, string) (string, error) { return srv.Listener.Addr().String(), nil }
	src, err := NewKubeletPSISourceOpts(&rest.Config{BearerToken: "t"}, KubeletOptions{HostPort: hp}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Snapshot(context.Background(), PSITarget{Node: "n"}); err == nil {
		t.Fatal("self-signed kubelet cert must be rejected by default")
	}
	src, _ = NewKubeletPSISourceOpts(&rest.Config{BearerToken: "t"}, KubeletOptions{HostPort: hp, InsecureSkipVerify: true}, nil)
	if _, err := src.Snapshot(context.Background(), PSITarget{Node: "n"}); err != nil {
		t.Fatal(err)
	}
}

// avg10 present (real fixture): used as the main signal, unit-independent, no prior sample needed.
func TestKubeletPrefersAvg10(t *testing.T) {
	b, _ := json.Marshal(fixture(t))
	src, _ := newSource(t, &fakeKubelet{bodies: []string{string(b)}})
	r, err := src.Rates(context.Background(), PSITarget{Node: "vtcp-worker"})
	if err != nil {
		t.Fatal(err)
	}
	if r.CPUFull != 0.0087 || r.CPUSome != 0.0095 || r.MemFull != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestKubeletAvg10OutOfRangeFailsClosed(t *testing.T) {
	m := fixture(t)
	dig(m, "node", "memory", "psi", "full").(map[string]any)["avg10"] = 250.0
	b, _ := json.Marshal(m)
	src, _ := newSource(t, &fakeKubelet{bodies: []string{string(b)}})
	if _, err := src.Rates(context.Background(), PSITarget{Node: "vtcp-worker"}); !errors.Is(err, ErrAmbiguousPSIUnit) {
		t.Fatalf("%v", err)
	}
}

// No avg10: microsecond totals work (see TestKubeletRatesNode); a nanosecond counter is rejected, not read 1000x high.
func TestKubeletNanosecondTotalsFailClosed(t *testing.T) {
	// 500 ms of memory full stall over 1 s, reported in ns: 500_000_000 -> fraction 500 under the micro assumption.
	f := &fakeKubelet{bodies: []string{mk(t, 0, 0, 0, 0, 0, 0, 0), mk(t, 0, 0, 0, 500_000_000, 0, 0, 0)}}
	src, clk := newSource(t, f)
	tgt := PSITarget{Node: "vtcp-worker"}
	_, _ = src.Rates(context.Background(), tgt)
	clk.Advance(time.Second)
	if _, err := src.Rates(context.Background(), tgt); !errors.Is(err, ErrAmbiguousPSIUnit) {
		t.Fatalf("%v", err)
	}
}
