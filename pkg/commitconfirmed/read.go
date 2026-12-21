package commitconfirmed

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	defaultMaxLogLines = 200
	defaultMaxLogBytes = 32768
	maxListEvents      = 50
)

var (
	secretBearerRE = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{8,}`)
	secretKVRE     = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)\s*[:=]\s*["']?)[^\s"',;}{]+`)
	pemBlockRE     = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// RedactSecrets scrubs bearer tokens, key/value secrets, and PEM private keys
// from unstructured output such as pod logs or event messages.
func RedactSecrets(s string) string {
	s = pemBlockRE.ReplaceAllString(s, "[REDACTED-PRIVATE-KEY]")
	s = secretBearerRE.ReplaceAllString(s, "${1}[REDACTED]")
	s = secretKVRE.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

// Reader provides safe, namespace-scoped read-only Kubernetes operations that
// refuse Secrets and redact container env values and log credentials.
type Reader struct {
	Client            kubernetes.Interface
	AllowedNamespaces map[string]bool
}

// NewReader constructs a Reader restricted to allowedNamespaces.
func NewReader(cs kubernetes.Interface, allowedNamespaces []string) *Reader {
	allowed := make(map[string]bool, len(allowedNamespaces))
	for _, ns := range allowedNamespaces {
		allowed[ns] = true
	}
	return &Reader{Client: cs, AllowedNamespaces: allowed}
}

func (r *Reader) checkNamespace(ns string) error {
	if !r.AllowedNamespaces[ns] {
		return fmt.Errorf("%w: %q", ErrNamespaceDenied, ns)
	}
	return nil
}

func normalizeReadKind(kind string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "secret", "secrets":
		return "", fmt.Errorf("%w: reading secrets is forbidden", ErrInvalidArgs)
	case "deployment", "deployments":
		return "deployments", nil
	case "pod", "pods":
		return "pods", nil
	case "statefulset", "statefulsets":
		return "statefulsets", nil
	case "service", "services":
		return "services", nil
	case "event", "events":
		return "events", nil
	case "hpa", "hpas", "horizontalpodautoscaler", "horizontalpodautoscalers":
		return "hpas", nil
	default:
		return "", fmt.Errorf("%w: unsupported kind %q", ErrInvalidArgs, kind)
	}
}

func redactContainers(cs []corev1.Container) []map[string]any {
	out := make([]map[string]any, 0, len(cs))
	for _, c := range cs {
		envNames := make([]string, 0, len(c.Env))
		for _, e := range c.Env {
			envNames = append(envNames, e.Name)
		}
		sort.Strings(envNames)
		out = append(out, map[string]any{
			"name":          c.Name,
			"image":         c.Image,
			"env_names":     envNames,
			"env_values":    "[REDACTED]",
			"env_from_refs": len(c.EnvFrom),
		})
	}
	return out
}

func summaryMeta(m metav1.ObjectMeta) map[string]any {
	return map[string]any{
		"name":             m.Name,
		"namespace":        m.Namespace,
		"resource_version": m.ResourceVersion,
		"generation":       m.Generation,
		"labels":           m.Labels,
		"annotations":      m.Annotations,
	}
}

// List lists safe summaries of objects in namespace for kind (never Secrets).
func (r *Reader) List(ctx context.Context, kind, namespace string) (map[string]any, error) {
	if err := r.checkNamespace(namespace); err != nil {
		return nil, err
	}
	k, err := normalizeReadKind(kind)
	if err != nil {
		return nil, err
	}
	var items []map[string]any
	switch k {
	case "deployments":
		list, err := r.Client.AppsV1().Deployments(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		for _, d := range list.Items {
			reps := int32(1)
			if d.Spec.Replicas != nil {
				reps = *d.Spec.Replicas
			}
			items = append(items, map[string]any{
				"name":           d.Name,
				"namespace":      d.Namespace,
				"replicas":       reps,
				"ready_replicas": d.Status.ReadyReplicas,
				"containers":     redactContainers(d.Spec.Template.Spec.Containers),
			})
		}
	case "pods":
		list, err := r.Client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		for _, p := range list.Items {
			items = append(items, map[string]any{
				"name":       p.Name,
				"namespace":  p.Namespace,
				"phase":      string(p.Status.Phase),
				"node_name":  p.Spec.NodeName,
				"containers": redactContainers(p.Spec.Containers),
			})
		}
	case "statefulsets":
		list, err := r.Client.AppsV1().StatefulSets(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		for _, s := range list.Items {
			reps := int32(1)
			if s.Spec.Replicas != nil {
				reps = *s.Spec.Replicas
			}
			items = append(items, map[string]any{
				"name":           s.Name,
				"namespace":      s.Namespace,
				"replicas":       reps,
				"ready_replicas": s.Status.ReadyReplicas,
				"containers":     redactContainers(s.Spec.Template.Spec.Containers),
			})
		}
	case "services":
		list, err := r.Client.CoreV1().Services(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		for _, s := range list.Items {
			items = append(items, map[string]any{
				"name":       s.Name,
				"namespace":  s.Namespace,
				"type":       string(s.Spec.Type),
				"cluster_ip": s.Spec.ClusterIP,
			})
		}
	case "hpas":
		list, err := r.Client.AutoscalingV2().HorizontalPodAutoscalers(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		for _, h := range list.Items {
			items = append(items, map[string]any{
				"name":         h.Name,
				"namespace":    h.Namespace,
				"target_kind":  h.Spec.ScaleTargetRef.Kind,
				"target_name":  h.Spec.ScaleTargetRef.Name,
				"min_replicas": h.Spec.MinReplicas,
				"max_replicas": h.Spec.MaxReplicas,
			})
		}
	case "events":
		return r.Events(ctx, namespace, "")
	}
	if items == nil {
		items = []map[string]any{}
	}
	return map[string]any{"kind": k, "namespace": namespace, "items": items}, nil
}

// Get returns a safe summary of one object with container env values redacted.
func (r *Reader) Get(ctx context.Context, kind, namespace, name string) (map[string]any, error) {
	if err := r.checkNamespace(namespace); err != nil {
		return nil, err
	}
	k, err := normalizeReadKind(kind)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("%w: name is required", ErrInvalidArgs)
	}
	switch k {
	case "deployments":
		d, err := r.Client.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		reps := int32(1)
		if d.Spec.Replicas != nil {
			reps = *d.Spec.Replicas
		}
		return map[string]any{
			"kind":       k,
			"metadata":   summaryMeta(d.ObjectMeta),
			"replicas":   reps,
			"containers": redactContainers(d.Spec.Template.Spec.Containers),
			"status": map[string]any{
				"replicas":            d.Status.Replicas,
				"ready_replicas":      d.Status.ReadyReplicas,
				"available_replicas":  d.Status.AvailableReplicas,
				"observed_generation": d.Status.ObservedGeneration,
			},
		}, nil
	case "pods":
		p, err := r.Client.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"kind":       k,
			"metadata":   summaryMeta(p.ObjectMeta),
			"node_name":  p.Spec.NodeName,
			"phase":      string(p.Status.Phase),
			"containers": redactContainers(p.Spec.Containers),
		}, nil
	case "statefulsets":
		s, err := r.Client.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		reps := int32(1)
		if s.Spec.Replicas != nil {
			reps = *s.Spec.Replicas
		}
		return map[string]any{
			"kind":       k,
			"metadata":   summaryMeta(s.ObjectMeta),
			"replicas":   reps,
			"containers": redactContainers(s.Spec.Template.Spec.Containers),
			"status": map[string]any{
				"replicas":           s.Status.Replicas,
				"ready_replicas":     s.Status.ReadyReplicas,
				"available_replicas": s.Status.AvailableReplicas,
			},
		}, nil
	case "services":
		s, err := r.Client.CoreV1().Services(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"kind":       k,
			"metadata":   summaryMeta(s.ObjectMeta),
			"type":       string(s.Spec.Type),
			"cluster_ip": s.Spec.ClusterIP,
			"ports":      s.Spec.Ports,
			"selector":   s.Spec.Selector,
		}, nil
	default:
		return nil, fmt.Errorf("%w: get does not support kind %q", ErrInvalidArgs, k)
	}
}

// Describe returns Get plus recent redacted events for the object.
func (r *Reader) Describe(ctx context.Context, kind, namespace, name string) (map[string]any, error) {
	summary, err := r.Get(ctx, kind, namespace, name)
	if err != nil {
		return nil, err
	}
	evs, err := r.Events(ctx, namespace, name)
	if err != nil {
		return nil, err
	}
	summary["events"] = evs["events"]
	return summary, nil
}

// Events lists up to 50 newest events in namespace (optionally filtered by involved object name)
// with secret patterns redacted from messages.
func (r *Reader) Events(ctx context.Context, namespace, involvedName string) (map[string]any, error) {
	if err := r.checkNamespace(namespace); err != nil {
		return nil, err
	}
	opts := metav1.ListOptions{}
	if involvedName != "" {
		opts.FieldSelector = "involvedObject.name=" + involvedName
	}
	list, err := r.Client.CoreV1().Events(namespace).List(ctx, opts)
	if err != nil {
		return nil, err
	}
	var filtered []corev1.Event
	for _, ev := range list.Items {
		if involvedName != "" && ev.InvolvedObject.Name != involvedName {
			continue
		}
		filtered = append(filtered, ev)
	}
	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].LastTimestamp.After(filtered[j].LastTimestamp.Time)
	})
	if len(filtered) > maxListEvents {
		filtered = filtered[:maxListEvents]
	}
	out := make([]map[string]any, 0, len(filtered))
	for _, ev := range filtered {
		out = append(out, map[string]any{
			"type":            ev.Type,
			"reason":          ev.Reason,
			"involved_kind":   ev.InvolvedObject.Kind,
			"involved_name":   ev.InvolvedObject.Name,
			"message":         RedactSecrets(ev.Message),
			"count":           ev.Count,
			"last_timestamp":  ev.LastTimestamp.Time,
		})
	}
	return map[string]any{"namespace": namespace, "events": out}, nil
}

// Logs reads bounded pod logs and scrubs secrets/tokens.
func (r *Reader) Logs(ctx context.Context, namespace, podName, container string, tailLines int64) (map[string]any, error) {
	if err := r.checkNamespace(namespace); err != nil {
		return nil, err
	}
	if strings.TrimSpace(podName) == "" {
		return nil, fmt.Errorf("%w: pod name is required", ErrInvalidArgs)
	}
	if tailLines <= 0 || tailLines > defaultMaxLogLines {
		tailLines = defaultMaxLogLines
	}
	opts := &corev1.PodLogOptions{
		Container: container,
		TailLines: &tailLines,
	}
	limit := int64(defaultMaxLogBytes)
	opts.LimitBytes = &limit

	stream, err := r.Client.CoreV1().Pods(namespace).GetLogs(podName, opts).Stream(ctx)
	if err != nil {
		return nil, fmt.Errorf("commitconfirmed: stream logs %s/%s: %w", namespace, podName, err)
	}
	defer stream.Close()
	raw, err := io.ReadAll(io.LimitReader(stream, defaultMaxLogBytes))
	if err != nil {
		return nil, fmt.Errorf("commitconfirmed: read logs %s/%s: %w", namespace, podName, err)
	}
	return map[string]any{
		"namespace": namespace,
		"pod":       podName,
		"container": container,
		"lines":     tailLines,
		"logs":      RedactSecrets(string(raw)),
	}, nil
}
