package oracles

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/NurdauletDoszhanov/vtcp/pkg/tnr"
)

type stubLifecycleOracle struct {
	beforeErr func(req tnr.ExecRequest) error
	checkFn   func(step tnr.StepCheck) (tnr.OracleReading, error)
	mu        sync.Mutex
	forgotten []string
}

func (s *stubLifecycleOracle) Before(_ context.Context, req tnr.ExecRequest) error {
	if s.beforeErr != nil {
		return s.beforeErr(req)
	}
	return nil
}

func (s *stubLifecycleOracle) Forget(txID string) {
	s.mu.Lock()
	s.forgotten = append(s.forgotten, txID)
	s.mu.Unlock()
}

func (s *stubLifecycleOracle) Check(_ context.Context, step tnr.StepCheck) (tnr.OracleReading, error) {
	return s.checkFn(step)
}

func newTestK8sAndClientset() (*K8sHealth, *fake.Clientset, *corev1.Pod) {
	lbl := map[string]string{"app": "api"}
	pod := makeReadyPod("prod", "api-0", "p0", "n1", lbl)
	cs := fake.NewClientset(makeDeployment("prod", "api", "d0", 1, 1, lbl), pod)
	h, err := NewK8sHealth(K8sHealthConfig{
		Client: cs,
		Sleep:  func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		panic(err)
	}
	return h, cs, pod
}

func TestNewComposite_Validation(t *testing.T) {
	if _, err := NewComposite(nil, nil); err == nil {
		t.Fatal("expected error on nil K8sHealth")
	}
	h, _, _ := newTestK8sAndClientset()
	var typedNil *PromOracle
	c, err := NewComposite(h, typedNil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Telemetry != nil {
		t.Fatal("expected typed-nil Telemetry to normalize to nil")
	}
}

func TestComposite_BothPassAndNilTelemetry(t *testing.T) {
	ctx := context.Background()
	h, _, _ := newTestK8sAndClientset()
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		nowSec := float64(t0.Unix())
		switch {
		case strings.Contains(q, "timestamp("):
			_, _ = w.Write([]byte(promVectorJSON(nowSec, fmt.Sprintf("%d", t0.Add(40*time.Second).Unix()))))
		case strings.Contains(q, "vector(0)"):
			_, _ = w.Write([]byte(promVectorJSON(nowSec, "0.01")))
		default:
			_, _ = w.Write([]byte(promVectorJSON(nowSec, "40")))
		}
	}))
	defer srv.Close()

	prom, err := NewPromOracle(PromConfig{
		Endpoint:        srv.URL,
		BaselineBuckets: 2,
		Samples:         2,
		Now:             func() time.Time { return t0 },
		Sleep:           func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	comp, err := NewComposite(h, prom)
	if err != nil {
		t.Fatal(err)
	}
	req := tnr.ExecRequest{TxID: "tx-ok", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}
	if err := comp.Before(ctx, req); err != nil {
		t.Fatal(err)
	}
	comp.After("tx-ok", 0, t0)
	reading, err := comp.Check(ctx, tnr.StepCheck{TxID: "tx-ok", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
	if err != nil {
		t.Fatalf("composite Check failed: %v", err)
	}
	if !finiteNonNeg(reading.PreMu) || !finiteNonNeg(reading.PostMu) || reading.PostMu <= 0 {
		t.Fatalf("expected valid combined reading, got %+v", reading)
	}
	comp.Forget("tx-ok")
	if _, err := comp.Check(ctx, tnr.StepCheck{TxID: "tx-ok", StepK: 0}); err == nil {
		t.Fatal("expected failure after Forget")
	}

	// K8sHealth-only (Telemetry == nil).
	k8sOnly, err := NewComposite(h, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := k8sOnly.Before(ctx, req); err != nil {
		t.Fatal(err)
	}
	r2, err := k8sOnly.Check(ctx, tnr.StepCheck{TxID: "tx-ok", StepK: 0})
	if err != nil || r2.PreMu != 0 || r2.PostMu != 0 {
		t.Fatalf("k8sOnly Check = %+v, err=%v", r2, err)
	}
	k8sOnly.Forget("tx-ok")
}

func TestComposite_FailuresAndInvalidReading(t *testing.T) {
	ctx := context.Background()

	t.Run("k8s_fails_telemetry_passes", func(t *testing.T) {
		h, cs, pod := newTestK8sAndClientset()
		tel := &stubLifecycleOracle{checkFn: func(tnr.StepCheck) (tnr.OracleReading, error) {
			return tnr.OracleReading{PreMu: 0.1, PostMu: 0.1}, nil
		}}
		comp, _ := NewComposite(h, tel)
		_ = comp.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
		pod.Status.ContainerStatuses[0].State = corev1.ContainerState{
			Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
		}
		_, _ = cs.CoreV1().Pods("prod").Update(ctx, pod, metav1.UpdateOptions{})
		if _, err := comp.Check(ctx, tnr.StepCheck{TxID: "t1", StepK: 0}); err == nil {
			t.Fatal("expected failure when K8sHealth fails")
		}
	})

	t.Run("k8s_passes_telemetry_fails", func(t *testing.T) {
		h, _, _ := newTestK8sAndClientset()
		telErr := errors.New("telemetry boom")
		tel := &stubLifecycleOracle{checkFn: func(tnr.StepCheck) (tnr.OracleReading, error) {
			return tnr.OracleReading{PreMu: 0.1, PostMu: 2.0}, telErr
		}}
		comp, _ := NewComposite(h, tel)
		_ = comp.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
		if _, err := comp.Check(ctx, tnr.StepCheck{TxID: "t1", StepK: 0}); !errors.Is(err, telErr) {
			t.Fatalf("expected telErr, got %v", err)
		}
	})

	t.Run("invalid_telemetry_reading_rejected", func(t *testing.T) {
		for _, bad := range []tnr.OracleReading{
			{PreMu: math.NaN(), PostMu: 0},
			{PreMu: 0, PostMu: math.Inf(1)},
			{PreMu: -0.1, PostMu: 0},
			{PreMu: 0, PostMu: -1},
		} {
			h, _, _ := newTestK8sAndClientset()
			comp, _ := NewComposite(h, tnr.OracleFunc(func(context.Context, tnr.StepCheck) (tnr.OracleReading, error) {
				return bad, nil
			}))
			_ = comp.Before(ctx, tnr.ExecRequest{TxID: "t1", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"})
			if _, err := comp.Check(ctx, tnr.StepCheck{TxID: "t1", StepK: 0}); err == nil {
				t.Fatalf("expected error on invalid reading %+v", bad)
			}
		}
	})

	t.Run("telemetry_before_failure_rolls_back_only_that_step", func(t *testing.T) {
		h, _, _ := newTestK8sAndClientset()
		tel := &stubLifecycleOracle{
			beforeErr: func(req tnr.ExecRequest) error {
				if req.StepK == 1 {
					return errors.New("prom down")
				}
				return nil
			},
			checkFn: func(tnr.StepCheck) (tnr.OracleReading, error) {
				return tnr.OracleReading{PreMu: 0, PostMu: 0}, nil
			},
		}
		comp, _ := NewComposite(h, tel)

		// Step 0 succeeds.
		if err := comp.Before(ctx, tnr.ExecRequest{TxID: "tx-multi", StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}); err != nil {
			t.Fatal(err)
		}
		// Step 1 fails in telemetry.Before.
		if err := comp.Before(ctx, tnr.ExecRequest{TxID: "tx-multi", StepK: 1, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}); err == nil {
			t.Fatal("expected Step 1 Before to fail")
		}
		// Step 1's K8s snapshot must be rolled back.
		if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx-multi", StepK: 1}); err == nil {
			t.Fatal("expected Step 1 K8s snapshot to be rolled back")
		}
		// Step 0's K8s snapshot in the same txID MUST remain intact!
		if _, err := h.Check(ctx, tnr.StepCheck{TxID: "tx-multi", StepK: 0}); err != nil {
			t.Fatalf("expected Step 0 K8s snapshot to remain intact, got %v", err)
		}

		comp.Forget("tx-multi")
		if len(tel.forgotten) != 1 || tel.forgotten[0] != "tx-multi" {
			t.Fatalf("expected Forget delegated to telemetry, got %v", tel.forgotten)
		}
	})
}

func TestComposite_ConcurrencyRace(t *testing.T) {
	h, _, _ := newTestK8sAndClientset()
	tel := &stubLifecycleOracle{
		checkFn: func(tnr.StepCheck) (tnr.OracleReading, error) {
			return tnr.OracleReading{PreMu: 0.1, PostMu: 0.2}, nil
		},
	}
	comp, err := NewComposite(h, tel)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tx := fmt.Sprintf("tx-%d", id)
			req := tnr.ExecRequest{TxID: tx, StepK: 0, Tool: "k8s_restart", ResourceKey: "k8s/prod/deployments/api"}
			if err := comp.Before(context.Background(), req); err != nil {
				t.Errorf("Before(%s): %v", tx, err)
				return
			}
			if _, err := comp.Check(context.Background(), tnr.StepCheck{TxID: tx, StepK: 0}); err != nil {
				t.Errorf("Check(%s): %v", tx, err)
			}
			comp.Forget(tx)
		}(i)
	}
	wg.Wait()
}
