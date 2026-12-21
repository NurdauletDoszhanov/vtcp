package oracle

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// summary models only the PSI portion of the kubelet Summary API
// (KubeletPSI, GA): node.{cpu,memory,io}.psi and pods[].{cpu,memory,io}.psi,
// each psi being {some,full}.{avg10,avg60,avg300,total(us)}.
type summary struct {
	Node summaryEntity `json:"node"`
	Pods []struct {
		PodRef struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"podRef"`
		summaryEntity
	} `json:"pods"`
}

type summaryEntity struct {
	CPU    *summaryRes `json:"cpu"`
	Memory *summaryRes `json:"memory"`
	IO     *summaryRes `json:"io"`
}

type summaryRes struct {
	PSI *struct {
		Some *summaryPSIData `json:"some"`
		Full *summaryPSIData `json:"full"`
	} `json:"psi"`
}

type summaryPSIData struct {
	Total *uint64  `json:"total"`
	Avg10 *float64 `json:"avg10"`
}

// totals holds the six series (cpu some/full, mem some/full, io some/full): cumulative stall counters and, when the
// kubelet reports all six, avg10 (percent 0..100).
type totals struct {
	v      [6]uint64
	avg    [6]float64
	hasAvg bool
}

func (e summaryEntity) totals() (totals, error) {
	var t totals
	t.hasAvg = true
	for i, r := range []*summaryRes{e.CPU, e.Memory, e.IO} {
		if r == nil || r.PSI == nil || r.PSI.Some == nil || r.PSI.Some.Total == nil || r.PSI.Full == nil || r.PSI.Full.Total == nil {
			return t, fmt.Errorf("%w: PSI missing from Summary API (KubeletPSI disabled or OS without PSI)", ErrBadPSI)
		}
		t.v[2*i], t.v[2*i+1] = *r.PSI.Some.Total, *r.PSI.Full.Total
		if r.PSI.Some.Avg10 == nil || r.PSI.Full.Avg10 == nil {
			t.hasAvg = false
			continue
		}
		t.avg[2*i], t.avg[2*i+1] = *r.PSI.Some.Avg10, *r.PSI.Full.Avg10
	}
	return t, nil
}

// ErrAmbiguousPSIUnit is returned when a total delta implies a stall fraction above 1 (the counter unit is probably
// nanoseconds, not microseconds) or avg10 is outside 0..100. Fail closed: never feed a possibly 1000x value to the
// hard cutoff.
var ErrAmbiguousPSIUnit = errors.New("oracle: PSI unit ambiguous (total delta implies stall fraction > 1)")

// PSISnapshot is one PSI reading (cumulative stall counters, plus avg10 when reported) with its
// capture time from the injectable clock.
type PSISnapshot struct {
	At time.Time
	t  totals
}

// Unit choice. The kubelet API documents PSI `total` as nanoseconds, but cAdvisor's default path reports the kernel's
// microseconds and the CRI-stats path reports nanoseconds (kubernetes#142599, fix PR #143926 still open), so the unit
// of `total` is not reliable. Rates therefore prefers `avg10` (a percentage 0..100, unit-independent; a 10 s kernel
// moving average) whenever all six series carry it, and only otherwise falls back to the total delta, assumed to be
// microseconds, failing closed with ErrAmbiguousPSIUnit when that yields a fraction above 1 (so a nanosecond counter
// is rejected once it is more than ~0.1% stalled; below that a 1000x over-estimate is conservative, never hidden).
//
// StallFractions turns two snapshots of the same target into stall fractions
// (delta total / delta wall time). A decreasing total is ErrNonMonotonicPSI,
// never a negative rate; a non-positive interval is ErrInvalidInput.
func StallFractions(prev, cur PSISnapshot) (PSIRates, error) {
	dt := cur.At.Sub(prev.At)
	if dt <= 0 || dt.Microseconds() <= 0 {
		return PSIRates{}, fmt.Errorf("%w: non-positive interval %s", ErrInvalidInput, dt)
	}
	var r [6]float64
	for i := range r {
		if cur.t.v[i] < prev.t.v[i] {
			return PSIRates{}, fmt.Errorf("%w: series %d went %d -> %d", ErrNonMonotonicPSI, i, prev.t.v[i], cur.t.v[i])
		}
		r[i] = float64(cur.t.v[i]-prev.t.v[i]) / float64(dt.Microseconds())
		if r[i] > 1.1 { // 10% slack for clock jitter between kernel and wall time
			return PSIRates{}, fmt.Errorf("%w: series %d fraction %.2f", ErrAmbiguousPSIUnit, i, r[i])
		}
	}
	return PSIRates{CPUSome: r[0], CPUFull: r[1], MemSome: r[2], MemFull: r[3], IOSome: r[4], IOFull: r[5]}, nil
}

// ApplyTo copies the stall fractions into a score: memory/io full feed the
// hard cutoff, CPU some is informational input for mu (CPU full is not used).
func (r PSIRates) ApplyTo(s SeverityScore) SeverityScore {
	s.MemFullStall, s.IOFullStall, s.CPUSomeStall = r.MemFull, r.IOFull, r.CPUSome
	return s
}

// KubeletOptions configures the direct kubelet call.
//
// The Summary API is read straight from the kubelet (https://<node InternalIP>:10250/stats/summary) with the
// caller's service-account token, never through the API server node proxy: `get nodes/proxy` is a node superuser
// (exec through the kubelet). With KubeletFineGrainedAuthz (GA since 1.36) the kubelet authorizes /stats/* as
// nodes/stats, so the ServiceAccount only needs `get nodes/stats` (+ `get,list nodes` to find the address).
//
// TLS: the kubelet serving certificate is signed by the cluster CA only with serverTLSBootstrap. kubeadm and kind
// issue a self-signed one, so verification against the in-cluster CA fails there. Default is VERIFY; set CAFile
// (the kubelet serving CA) or, for such clusters only, InsecureSkipVerify (VTCP_KUBELET_INSECURE_SKIP_VERIFY=true).
type KubeletOptions struct {
	Port               int // default 10250
	CAFile             string
	InsecureSkipVerify bool
	// HostPort overrides address resolution (tests); default: Node InternalIP via the API server + Port.
	HostPort func(ctx context.Context, node string) (string, error)
	// HTTPClient overrides the TLS client (tests).
	HTTPClient *http.Client
	// Token overrides the bearer token source; default: cfg.BearerToken / cfg.BearerTokenFile (re-read each call).
	Token func() (string, error)
}

// KubeletOptionsFromEnv reads VTCP_KUBELET_PORT, VTCP_KUBELET_CA_FILE and VTCP_KUBELET_INSECURE_SKIP_VERIFY.
func KubeletOptionsFromEnv() KubeletOptions {
	o := KubeletOptions{CAFile: os.Getenv("VTCP_KUBELET_CA_FILE"), InsecureSkipVerify: os.Getenv("VTCP_KUBELET_INSECURE_SKIP_VERIFY") == "true"}
	if v, err := strconv.Atoi(os.Getenv("VTCP_KUBELET_PORT")); err == nil && v > 0 {
		o.Port = v
	}
	return o
}

// KubeletPSISource reads PSI from the kubelet Summary API (see KubeletOptions).
type KubeletPSISource struct {
	fetch func(ctx context.Context, node string) ([]byte, error)
	clock Clock

	mu   sync.Mutex
	prev map[PSITarget]PSISnapshot
}

// NewKubeletPSISource builds a source from a rest.Config (never mutated) with options from the environment.
// The caller owns host selection: this package never reads ~/.kube/config.
func NewKubeletPSISource(cfg *rest.Config, clock Clock) (*KubeletPSISource, error) {
	return NewKubeletPSISourceOpts(cfg, KubeletOptionsFromEnv(), clock)
}

// NewKubeletPSISourceOpts is NewKubeletPSISource with explicit options.
func NewKubeletPSISourceOpts(cfg *rest.Config, o KubeletOptions, clock Clock) (*KubeletPSISource, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: nil rest config", ErrInvalidInput)
	}
	if o.Port == 0 {
		o.Port = 10250
	}
	if o.HostPort == nil {
		cs, err := kubernetes.NewForConfig(rest.CopyConfig(cfg))
		if err != nil {
			return nil, fmt.Errorf("oracle: build kubernetes client: %w", err)
		}
		o.HostPort = func(ctx context.Context, node string) (string, error) {
			n, err := cs.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
			if err != nil {
				return "", fmt.Errorf("get node %q: %w", node, err)
			}
			for _, a := range n.Status.Addresses {
				if a.Type == corev1.NodeInternalIP && a.Address != "" {
					return net.JoinHostPort(a.Address, strconv.Itoa(o.Port)), nil
				}
			}
			return "", fmt.Errorf("node %q has no InternalIP", node)
		}
	}
	if o.Token == nil {
		tok, tokFile := cfg.BearerToken, cfg.BearerTokenFile
		o.Token = func() (string, error) {
			if tokFile != "" {
				b, err := os.ReadFile(tokFile)
				return strings.TrimSpace(string(b)), err
			}
			return tok, nil
		}
	}
	if o.HTTPClient == nil {
		tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: o.InsecureSkipVerify} //nolint:gosec // explicit opt-in flag, default verifies
		if !o.InsecureSkipVerify && o.CAFile != "" {
			pem, err := os.ReadFile(o.CAFile)
			if err != nil {
				return nil, fmt.Errorf("oracle: read kubelet CA: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("%w: kubelet CA %s has no certificates", ErrInvalidInput, o.CAFile)
			}
			tc.RootCAs = pool
		}
		o.HTTPClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
	}
	fetch := func(ctx context.Context, node string) ([]byte, error) {
		hp, err := o.HostPort(ctx, node)
		if err != nil {
			return nil, err
		}
		tok, err := o.Token()
		if err != nil {
			return nil, fmt.Errorf("read token: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+hp+"/stats/summary", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := o.HTTPClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("kubelet %s: HTTP %d", hp, resp.StatusCode)
		}
		return body, nil
	}
	return &KubeletPSISource{fetch: fetch, clock: orReal(clock), prev: map[PSITarget]PSISnapshot{}}, nil
}

// Snapshot fetches the Summary API once and extracts cumulative totals.
func (s *KubeletPSISource) Snapshot(ctx context.Context, tgt PSITarget) (PSISnapshot, error) {
	if tgt.Node == "" || (tgt.PodName == "") != (tgt.PodNamespace == "") {
		return PSISnapshot{}, fmt.Errorf("%w: invalid target %+v", ErrInvalidInput, tgt)
	}
	raw, err := s.fetch(ctx, tgt.Node)
	if err != nil {
		return PSISnapshot{}, fmt.Errorf("oracle: kubelet summary for node %q: %w", tgt.Node, err)
	}
	now := s.clock.Now()
	var sum summary
	if err := json.Unmarshal(raw, &sum); err != nil {
		return PSISnapshot{}, fmt.Errorf("oracle: decode summary: %w", err)
	}
	ent := sum.Node
	if tgt.PodName != "" {
		found := false
		for _, p := range sum.Pods {
			if p.PodRef.Name == tgt.PodName && p.PodRef.Namespace == tgt.PodNamespace {
				ent, found = p.summaryEntity, true
				break
			}
		}
		if !found {
			return PSISnapshot{}, fmt.Errorf("oracle: pod %s/%s not in summary of node %q", tgt.PodNamespace, tgt.PodName, tgt.Node)
		}
	}
	cur, err := ent.totals()
	if err != nil {
		return PSISnapshot{}, err
	}
	return PSISnapshot{At: now, t: cur}, nil
}

// Rates implements PSISource using the last snapshot per target. The first
// call returns ErrNoPriorSample. A failed (non-monotonic) reading does not
// replace the stored base.
func (s *KubeletPSISource) Rates(ctx context.Context, tgt PSITarget) (PSIRates, error) {
	cur, err := s.Snapshot(ctx, tgt)
	if err != nil {
		return PSIRates{}, err
	}
	if cur.t.hasAvg {
		var r [6]float64
		for i, a := range cur.t.avg {
			if a < 0 || a > 100 || math.IsNaN(a) {
				return PSIRates{}, fmt.Errorf("%w: avg10 series %d = %v", ErrAmbiguousPSIUnit, i, a)
			}
			r[i] = a / 100
		}
		return PSIRates{CPUSome: r[0], CPUFull: r[1], MemSome: r[2], MemFull: r[3], IOSome: r[4], IOFull: r[5]}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.prev[tgt]
	if !ok {
		s.prev[tgt] = cur
		return PSIRates{}, ErrNoPriorSample
	}
	r, err := StallFractions(prev, cur)
	if err != nil {
		return PSIRates{}, err
	}
	s.prev[tgt] = cur
	return r, nil
}

var _ PSISource = (*KubeletPSISource)(nil)
