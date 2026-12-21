package commitconfirmed

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// SagaStore persists commit-confirmed sagas across process restarts using
// optimistic concurrency (ResourceVersion CAS) and terminal-phase immutability.
type SagaStore interface {
	Create(ctx context.Context, s *Saga) error
	Get(ctx context.Context, sagaID string) (*Saga, error)
	Update(ctx context.Context, s *Saga) error
	ListActive(ctx context.Context) ([]*Saga, error)
	ListRecent(ctx context.Context, limit int) ([]*Saga, error)
}

// ConfigMapStore stores each saga as a Kubernetes ConfigMap named
// vtcp-saga-<id> inside StateNamespace. Zero external DB required.
type ConfigMapStore struct {
	Client         kubernetes.Interface
	StateNamespace string
}

// NewConfigMapStore constructs a ConfigMapStore.
func NewConfigMapStore(cs kubernetes.Interface, stateNamespace string) *ConfigMapStore {
	return &ConfigMapStore{Client: cs, StateNamespace: stateNamespace}
}

func sagaConfigMapName(sagaID string) string {
	return "vtcp-saga-" + sagaID
}

// Create stores a new saga ConfigMap and records its ResourceVersion and LoadedPhase.
func (s *ConfigMapStore) Create(ctx context.Context, saga *Saga) error {
	raw, err := json.Marshal(saga)
	if err != nil {
		return fmt.Errorf("commitconfirmed: marshal saga %s: %w", saga.ID, err)
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      sagaConfigMapName(saga.ID),
			Namespace: s.StateNamespace,
			Labels: map[string]string{
				LabelManagedBy: ManagedByValue,
				LabelSaga:      saga.ID,
				LabelSagaPhase: string(saga.Phase),
			},
		},
		Data: map[string]string{"saga.json": string(raw)},
	}
	created, err := s.Client.CoreV1().ConfigMaps(s.StateNamespace).Create(ctx, cm, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("commitconfirmed: create saga configmap %s: %w", saga.ID, err)
	}
	saga.ResourceVersion = created.ResourceVersion
	saga.LoadedPhase = saga.Phase
	return nil
}

// Get loads a saga by ID from its ConfigMap.
func (s *ConfigMapStore) Get(ctx context.Context, sagaID string) (*Saga, error) {
	cm, err := s.Client.CoreV1().ConfigMaps(s.StateNamespace).Get(ctx, sagaConfigMapName(sagaID), metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: %s", ErrSagaNotFound, sagaID)
		}
		return nil, fmt.Errorf("commitconfirmed: get saga configmap %s: %w", sagaID, err)
	}
	return decodeSagaCM(cm)
}

// Update replaces the persisted saga JSON and phase label using the
// ResourceVersion captured at load/create time (true CAS across the entire
// read-modify-write cycle). Transitions out of a terminal phase are refused.
func (s *ConfigMapStore) Update(ctx context.Context, saga *Saga) error {
	if saga.LoadedPhase.IsTerminal() {
		return fmt.Errorf("%w: saga %s already in %s", ErrSagaTerminal, saga.ID, saga.LoadedPhase)
	}
	if saga.ResourceVersion == "" {
		return fmt.Errorf("%w: saga %s missing ResourceVersion", ErrSagaConflict, saga.ID)
	}
	raw, err := json.Marshal(saga)
	if err != nil {
		return fmt.Errorf("commitconfirmed: marshal saga %s: %w", saga.ID, err)
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:            sagaConfigMapName(saga.ID),
			Namespace:       s.StateNamespace,
			ResourceVersion: saga.ResourceVersion,
			Labels: map[string]string{
				LabelManagedBy: ManagedByValue,
				LabelSaga:      saga.ID,
				LabelSagaPhase: string(saga.Phase),
			},
		},
		Data: map[string]string{"saga.json": string(raw)},
	}
	updated, err := s.Client.CoreV1().ConfigMaps(s.StateNamespace).Update(ctx, cm, metav1.UpdateOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: %s", ErrSagaNotFound, saga.ID)
		}
		if apierrors.IsConflict(err) {
			return fmt.Errorf("%w: saga %s: %v", ErrSagaConflict, saga.ID, err)
		}
		return fmt.Errorf("commitconfirmed: update saga configmap %s: %w", saga.ID, err)
	}
	saga.ResourceVersion = updated.ResourceVersion
	saga.LoadedPhase = saga.Phase
	return nil
}

// ListActive returns all non-terminal sagas sorted oldest first.
func (s *ConfigMapStore) ListActive(ctx context.Context) ([]*Saga, error) {
	all, err := s.listAll(ctx)
	if err != nil {
		return nil, err
	}
	var out []*Saga
	for _, sg := range all {
		if !sg.Phase.IsTerminal() {
			out = append(out, sg)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// ListRecent returns up to limit sagas sorted newest first.
func (s *ConfigMapStore) ListRecent(ctx context.Context, limit int) ([]*Saga, error) {
	all, err := s.listAll(ctx)
	if err != nil {
		return nil, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].CreatedAt.After(all[j].CreatedAt) })
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

func (s *ConfigMapStore) listAll(ctx context.Context) ([]*Saga, error) {
	list, err := s.Client.CoreV1().ConfigMaps(s.StateNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: LabelManagedBy + "=" + ManagedByValue + "," + LabelSaga,
	})
	if err != nil {
		return nil, fmt.Errorf("commitconfirmed: list saga configmaps: %w", err)
	}
	out := make([]*Saga, 0, len(list.Items))
	for i := range list.Items {
		cm := &list.Items[i]
		if cm.Data == nil || cm.Data["saga.json"] == "" {
			continue
		}
		sg, err := decodeSagaCM(cm)
		if err != nil {
			continue
		}
		out = append(out, sg)
	}
	return out, nil
}

func decodeSagaCM(cm *corev1.ConfigMap) (*Saga, error) {
	raw, ok := cm.Data["saga.json"]
	if !ok || raw == "" {
		return nil, fmt.Errorf("commitconfirmed: configmap %s missing saga.json", cm.Name)
	}
	var sg Saga
	if err := json.Unmarshal([]byte(raw), &sg); err != nil {
		return nil, fmt.Errorf("commitconfirmed: decode saga configmap %s: %w", cm.Name, err)
	}
	sg.ResourceVersion = cm.ResourceVersion
	sg.LoadedPhase = sg.Phase
	return &sg, nil
}
