package commitconfirmed

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Approval states recorded in ConfigMap-backed L3 approval records.
const (
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
)

// ApprovalRecord stores an out-of-band human L3 approval or denial decision as
// a Kubernetes ConfigMap (vtcp-approval-<id>) inside StateNamespace.
type ApprovalRecord struct {
	ID         string    `json:"id"`
	Namespace  string    `json:"namespace"`
	Deployment string    `json:"deployment,omitempty"`
	OpDigest   string    `json:"op_digest,omitempty"`
	State      string    `json:"state"` // "approved" | "denied"
	Operator   string    `json:"operator"`
	Reason     string    `json:"reason,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
}

// ConfigMapApprovalStore stores L3 approvals as Kubernetes ConfigMaps with zero
// external database dependency.
type ConfigMapApprovalStore struct {
	Client         kubernetes.Interface
	StateNamespace string
	Now            func() time.Time
}

// NewConfigMapApprovalStore constructs a ConfigMapApprovalStore.
func NewConfigMapApprovalStore(cs kubernetes.Interface, stateNamespace string) *ConfigMapApprovalStore {
	return &ConfigMapApprovalStore{
		Client:         cs,
		StateNamespace: stateNamespace,
		Now:            time.Now,
	}
}

func (s *ConfigMapApprovalStore) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func approvalConfigMapName(id string) string {
	return "vtcp-approval-" + id
}

func newApprovalID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Record creates or updates an approval ConfigMap. If rec.ID is empty, a
// random ID is assigned.
func (s *ConfigMapApprovalStore) Record(ctx context.Context, rec ApprovalRecord) (*ApprovalRecord, error) {
	if rec.State != ApprovalApproved && rec.State != ApprovalDenied {
		return nil, fmt.Errorf("%w: invalid approval state %q", ErrInvalidArgs, rec.State)
	}
	if strings.TrimSpace(rec.Operator) == "" {
		return nil, fmt.Errorf("%w: approval operator is required", ErrInvalidArgs)
	}
	if strings.TrimSpace(rec.Namespace) == "" {
		return nil, fmt.Errorf("%w: approval namespace is required", ErrInvalidArgs)
	}
	if strings.TrimSpace(rec.ID) == "" {
		id, err := newApprovalID()
		if err != nil {
			return nil, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now()
	}
	if rec.ExpiresAt.IsZero() {
		rec.ExpiresAt = rec.CreatedAt.Add(30 * time.Minute)
	}
	raw, err := json.Marshal(&rec)
	if err != nil {
		return nil, fmt.Errorf("commitconfirmed: marshal approval %s: %w", rec.ID, err)
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      approvalConfigMapName(rec.ID),
			Namespace: s.StateNamespace,
			Labels: map[string]string{
				LabelManagedBy: ManagedByValue,
				LabelApproval:  rec.ID,
			},
		},
		Data: map[string]string{"approval.json": string(raw)},
	}
	cms := s.Client.CoreV1().ConfigMaps(s.StateNamespace)
	if _, err := cms.Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return nil, fmt.Errorf("commitconfirmed: create approval configmap %s: %w", rec.ID, err)
		}
		existing, gerr := cms.Get(ctx, approvalConfigMapName(rec.ID), metav1.GetOptions{})
		if gerr != nil {
			return nil, fmt.Errorf("commitconfirmed: get existing approval %s: %w", rec.ID, gerr)
		}
		cm.ResourceVersion = existing.ResourceVersion
		if _, uerr := cms.Update(ctx, cm, metav1.UpdateOptions{}); uerr != nil {
			return nil, fmt.Errorf("commitconfirmed: update approval configmap %s: %w", rec.ID, uerr)
		}
	}
	return &rec, nil
}

// Get fetches an approval record by ID.
func (s *ConfigMapApprovalStore) Get(ctx context.Context, id string) (*ApprovalRecord, error) {
	cm, err := s.Client.CoreV1().ConfigMaps(s.StateNamespace).Get(ctx, approvalConfigMapName(id), metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: %s", ErrApprovalNotFound, id)
		}
		return nil, fmt.Errorf("commitconfirmed: get approval configmap %s: %w", id, err)
	}
	return decodeApprovalCM(cm)
}

// List returns up to limit approval records sorted newest first.
func (s *ConfigMapApprovalStore) List(ctx context.Context, limit int) ([]*ApprovalRecord, error) {
	list, err := s.Client.CoreV1().ConfigMaps(s.StateNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: LabelManagedBy + "=" + ManagedByValue + "," + LabelApproval,
	})
	if err != nil {
		return nil, fmt.Errorf("commitconfirmed: list approval configmaps: %w", err)
	}
	out := make([]*ApprovalRecord, 0, len(list.Items))
	for i := range list.Items {
		rec, err := decodeApprovalCM(&list.Items[i])
		if err != nil {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// VerifyApproval implements ApprovalChecker, verifying that approvalRef exists,
// is in state "approved", has not expired, and matches expectedDigest when set.
func (s *ConfigMapApprovalStore) VerifyApproval(ctx context.Context, approvalRef, expectedDigest string) error {
	rec, err := s.Get(ctx, approvalRef)
	if err != nil {
		return err
	}
	if rec.State != ApprovalApproved {
		return fmt.Errorf("approval %s is in state %s", approvalRef, rec.State)
	}
	if !rec.ExpiresAt.IsZero() && s.now().After(rec.ExpiresAt) {
		return fmt.Errorf("approval %s expired at %s", approvalRef, rec.ExpiresAt.Format(time.RFC3339))
	}
	if expectedDigest != "" && rec.OpDigest != "" && rec.OpDigest != expectedDigest {
		return fmt.Errorf("approval %s digest mismatch (got %s want %s)", approvalRef, rec.OpDigest, expectedDigest)
	}
	if expectedDigest != "" && rec.OpDigest == "" {
		return fmt.Errorf("approval %s is not bound to plan digest %s", approvalRef, expectedDigest)
	}
	return nil
}

func decodeApprovalCM(cm *corev1.ConfigMap) (*ApprovalRecord, error) {
	if cm.Data == nil || cm.Data["approval.json"] == "" {
		return nil, fmt.Errorf("commitconfirmed: configmap %s missing approval.json", cm.Name)
	}
	var rec ApprovalRecord
	if err := json.Unmarshal([]byte(cm.Data["approval.json"]), &rec); err != nil {
		return nil, fmt.Errorf("commitconfirmed: decode approval configmap %s: %w", cm.Name, err)
	}
	return &rec, nil
}
