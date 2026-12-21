package commitconfirmed

import (
	"context"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

// LeaderLeaseName is the coordination.k8s.io/v1 Lease name used to ensure
// only a single controller instance actively reconciles sagas at a time.
const LeaderLeaseName = "vtcp-controller-leader"

// RunWithLeaderElection acquires the vtcp-controller-leader Lease in stateNS
// and invokes onLeading(leadCtx) while leadership is held. It returns when ctx
// is cancelled or when leadership is lost (after leadCtx finishes).
func RunWithLeaderElection(ctx context.Context, cs kubernetes.Interface, stateNS, identity string, onLeading func(context.Context)) error {
	if cs == nil {
		return fmt.Errorf("%w: kubernetes client is required for leader election", ErrInvalidArgs)
	}
	if stateNS == "" {
		return fmt.Errorf("%w: state namespace is required for leader election", ErrInvalidArgs)
	}
	if identity == "" {
		return fmt.Errorf("%w: leader election identity is required", ErrInvalidArgs)
	}
	if onLeading == nil {
		return fmt.Errorf("%w: onLeading callback is required", ErrInvalidArgs)
	}

	lock := &resourcelock.LeaseLock{
		LeaseMeta: metav1.ObjectMeta{
			Name:      LeaderLeaseName,
			Namespace: stateNS,
			Labels:    map[string]string{LabelManagedBy: ManagedByValue},
		},
		Client: cs.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{
			Identity: identity,
		},
	}

	le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:            lock,
		LeaseDuration:   15 * time.Second,
		RenewDeadline:   10 * time.Second,
		RetryPeriod:     2 * time.Second,
		ReleaseOnCancel: true,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: onLeading,
			OnStoppedLeading: func() {},
		},
	})
	if err != nil {
		return fmt.Errorf("commitconfirmed: create leader elector: %w", err)
	}
	le.Run(ctx)
	return nil
}
