package commitconfirmed

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestRunWithLeaderElectionAcquiresAndReleases(t *testing.T) {
	cs := fake.NewSimpleClientset()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	leading := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- RunWithLeaderElection(ctx, cs, "vtcp-state", "pod-1", func(leadCtx context.Context) {
			leading <- struct{}{}
			<-leadCtx.Done()
		})
	}()

	select {
	case <-leading:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for leader election acquisition")
	}

	lease, err := cs.CoordinationV1().Leases("vtcp-state").Get(context.Background(), LeaderLeaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected leader lease %s: %v", LeaderLeaseName, err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != "pod-1" {
		t.Fatalf("unexpected leader holder: %+v", lease.Spec.HolderIdentity)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWithLeaderElection returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for leader election shutdown")
	}
}
