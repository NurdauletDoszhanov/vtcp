package commitconfirmed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// LeaseLocker coordinates per-resource mutual exclusion and post-rollback
// cooldowns using native Kubernetes coordination.k8s.io/v1 Leases.
type LeaseLocker struct {
	Client         kubernetes.Interface
	StateNamespace string
	Now            func() time.Time
}

// NewLeaseLocker constructs a LeaseLocker storing Leases in stateNamespace.
func NewLeaseLocker(cs kubernetes.Interface, stateNamespace string) *LeaseLocker {
	return &LeaseLocker{
		Client:         cs,
		StateNamespace: stateNamespace,
		Now:            time.Now,
	}
}

func (l *LeaseLocker) now() time.Time {
	if l != nil && l.Now != nil {
		return l.Now().UTC()
	}
	return time.Now().UTC()
}

// LeaseName returns the deterministic DNS-safe Lease name for resourceKey.
func LeaseName(resourceKey string) string {
	sum := sha256.Sum256([]byte(resourceKey))
	return "vtcp-lock-" + hex.EncodeToString(sum[:8])
}

func (l *LeaseLocker) parseCooldown(lease *coordinationv1.Lease) (time.Time, bool) {
	if lease == nil || lease.Annotations == nil {
		return time.Time{}, false
	}
	raw := lease.Annotations[AnnotationCooldownUntil]
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, false
	}
	return t, t.After(l.now())
}

// CheckCooldown reports whether resourceKey is currently inside a post-rollback cooldown window.
func (l *LeaseLocker) CheckCooldown(ctx context.Context, resourceKey string) (time.Time, bool, error) {
	lease, err := l.Client.CoordinationV1().Leases(l.StateNamespace).Get(ctx, LeaseName(resourceKey), metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, fmt.Errorf("commitconfirmed: get lease for cooldown: %w", err)
	}
	until, active := l.parseCooldown(lease)
	return until, active, nil
}

// Acquire atomically acquires the resource Lease for sagaID using ResourceVersion CAS
// and returns the incremented LeaseTransitions counter as a fencing token.
func (l *LeaseLocker) Acquire(ctx context.Context, resourceKey, sagaID string, ttl time.Duration) (int64, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	name := LeaseName(resourceKey)
	now := l.now()
	ttlSec := int32(ttl.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	renew := metav1.NewMicroTime(now)
	leases := l.Client.CoordinationV1().Leases(l.StateNamespace)

	existing, err := leases.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return 0, fmt.Errorf("commitconfirmed: get lease %s: %w", name, err)
		}
		trans := int32(1)
		holder := sagaID
		created, cerr := leases.Create(ctx, &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Namespace:   l.StateNamespace,
				Labels:      map[string]string{LabelManagedBy: ManagedByValue},
				Annotations: map[string]string{AnnotationResourceKey: resourceKey},
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &holder,
				LeaseDurationSeconds: &ttlSec,
				AcquireTime:          &renew,
				RenewTime:            &renew,
				LeaseTransitions:     &trans,
			},
		}, metav1.CreateOptions{})
		if cerr != nil {
			if apierrors.IsAlreadyExists(cerr) {
				return 0, fmt.Errorf("%w: concurrent acquire on %s", ErrLockHeld, resourceKey)
			}
			return 0, fmt.Errorf("commitconfirmed: create lease %s: %w", name, cerr)
		}
		if created.Spec.LeaseTransitions != nil {
			return int64(*created.Spec.LeaseTransitions), nil
		}
		return 1, nil
	}

	if until, active := l.parseCooldown(existing); active {
		return 0, fmt.Errorf("%w: %s until %s", ErrCooldownActive, resourceKey, until.Format(time.RFC3339))
	}

	holder := ""
	if existing.Spec.HolderIdentity != nil {
		holder = *existing.Spec.HolderIdentity
	}
	if holder != "" && holder != sagaID && !leaseExpired(existing, now) {
		return 0, fmt.Errorf("%w: %s held by %s", ErrLockHeld, resourceKey, holder)
	}

	var nextTrans int32 = 1
	if existing.Spec.LeaseTransitions != nil {
		nextTrans = *existing.Spec.LeaseTransitions + 1
	}
	newHolder := sagaID
	existing.Spec.HolderIdentity = &newHolder
	existing.Spec.LeaseDurationSeconds = &ttlSec
	existing.Spec.AcquireTime = &renew
	existing.Spec.RenewTime = &renew
	existing.Spec.LeaseTransitions = &nextTrans
	if existing.Annotations == nil {
		existing.Annotations = map[string]string{}
	}
	existing.Annotations[AnnotationResourceKey] = resourceKey
	delete(existing.Annotations, AnnotationCooldownUntil)

	updated, uerr := leases.Update(ctx, existing, metav1.UpdateOptions{})
	if uerr != nil {
		if apierrors.IsConflict(uerr) {
			return 0, fmt.Errorf("%w: CAS conflict on %s", ErrLockHeld, resourceKey)
		}
		return 0, fmt.Errorf("commitconfirmed: update lease %s: %w", name, uerr)
	}
	if updated.Spec.LeaseTransitions != nil {
		return int64(*updated.Spec.LeaseTransitions), nil
	}
	return int64(nextTrans), nil
}

// Renew extends the Lease held by sagaID.
func (l *LeaseLocker) Renew(ctx context.Context, resourceKey, sagaID string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	leases := l.Client.CoordinationV1().Leases(l.StateNamespace)
	existing, err := leases.Get(ctx, LeaseName(resourceKey), metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("commitconfirmed: renew get lease: %w", err)
	}
	if existing.Spec.HolderIdentity == nil || *existing.Spec.HolderIdentity != sagaID {
		return fmt.Errorf("%w: lease for %s no longer held by %s", ErrLockHeld, resourceKey, sagaID)
	}
	ttlSec := int32(ttl.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	renew := metav1.NewMicroTime(l.now())
	existing.Spec.LeaseDurationSeconds = &ttlSec
	existing.Spec.RenewTime = &renew
	if _, err := leases.Update(ctx, existing, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("commitconfirmed: renew update lease: %w", err)
	}
	return nil
}

// Release clears the holder on the Lease if owned by sagaID (idempotent if
// already released) and records vtcp.io/cooldown-until when cooldown > 0.
func (l *LeaseLocker) Release(ctx context.Context, resourceKey, sagaID string, cooldown time.Duration) error {
	leases := l.Client.CoordinationV1().Leases(l.StateNamespace)
	existing, err := leases.Get(ctx, LeaseName(resourceKey), metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("commitconfirmed: release get lease: %w", err)
	}
	holder := ""
	if existing.Spec.HolderIdentity != nil {
		holder = *existing.Spec.HolderIdentity
	}
	if holder != "" && holder != sagaID {
		return nil // another saga took over after expiry; never clobber it
	}
	empty := ""
	existing.Spec.HolderIdentity = &empty
	if existing.Annotations == nil {
		existing.Annotations = map[string]string{}
	}
	existing.Annotations[AnnotationResourceKey] = resourceKey
	if cooldown > 0 {
		existing.Annotations[AnnotationCooldownUntil] = l.now().Add(cooldown).Format(time.RFC3339Nano)
	} else {
		delete(existing.Annotations, AnnotationCooldownUntil)
	}
	if _, err := leases.Update(ctx, existing, metav1.UpdateOptions{}); err != nil {
		if apierrors.IsConflict(err) {
			return nil
		}
		return fmt.Errorf("commitconfirmed: release update lease: %w", err)
	}
	return nil
}

// ValidateFence reports whether token matches the Lease's current
// LeaseTransitions and the Lease is currently held (non-empty HolderIdentity).
func (l *LeaseLocker) ValidateFence(ctx context.Context, resourceKey string, token int64) (bool, error) {
	if token <= 0 {
		return false, nil
	}
	existing, err := l.Client.CoordinationV1().Leases(l.StateNamespace).Get(ctx, LeaseName(resourceKey), metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if existing.Spec.HolderIdentity == nil || *existing.Spec.HolderIdentity == "" {
		return false, nil
	}
	if existing.Spec.LeaseTransitions == nil {
		return false, nil
	}
	return int64(*existing.Spec.LeaseTransitions) == token, nil
}

// ValidateFenceHolder reports whether the Lease is currently held by sagaID
// with the exact fencing token.
func (l *LeaseLocker) ValidateFenceHolder(ctx context.Context, resourceKey, sagaID string, token int64) (bool, error) {
	if sagaID == "" || token <= 0 {
		return false, nil
	}
	existing, err := l.Client.CoordinationV1().Leases(l.StateNamespace).Get(ctx, LeaseName(resourceKey), metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if existing.Spec.HolderIdentity == nil || *existing.Spec.HolderIdentity != sagaID {
		return false, nil
	}
	if existing.Spec.LeaseTransitions == nil {
		return false, nil
	}
	return int64(*existing.Spec.LeaseTransitions) == token, nil
}

func leaseExpired(lease *coordinationv1.Lease, now time.Time) bool {
	var ref time.Time
	if lease.Spec.RenewTime != nil && !lease.Spec.RenewTime.IsZero() {
		ref = lease.Spec.RenewTime.Time
	} else if lease.Spec.AcquireTime != nil && !lease.Spec.AcquireTime.IsZero() {
		ref = lease.Spec.AcquireTime.Time
	} else {
		return true
	}
	dur := 300 * time.Second
	if lease.Spec.LeaseDurationSeconds != nil && *lease.Spec.LeaseDurationSeconds > 0 {
		dur = time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second
	}
	return now.After(ref.Add(dur))
}
