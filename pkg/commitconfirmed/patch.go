package commitconfirmed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

func escapeJSONPointer(seg string) string {
	seg = strings.ReplaceAll(seg, "~", "~0")
	seg = strings.ReplaceAll(seg, "/", "~1")
	return seg
}

func resolveContainerIndex(d *appsv1.Deployment, container string) (int, error) {
	if d == nil {
		return -1, fmt.Errorf("%w: nil deployment", ErrInvalidArgs)
	}
	if strings.TrimSpace(container) == "" {
		if len(d.Spec.Template.Spec.Containers) == 1 {
			return 0, nil
		}
		return -1, fmt.Errorf("%w: container name is required when deployment has %d containers", ErrInvalidArgs, len(d.Spec.Template.Spec.Containers))
	}
	matches := make([]int, 0, 1)
	for i, c := range d.Spec.Template.Spec.Containers {
		if c.Name == container {
			matches = append(matches, i)
		}
	}
	if len(matches) == 0 {
		return -1, fmt.Errorf("%w: deployment %s/%s has no container %q", ErrInvalidArgs, d.Namespace, d.Name, container)
	}
	if len(matches) > 1 {
		return -1, fmt.Errorf("%w: deployment %s/%s has ambiguous duplicate container %q", ErrInvalidArgs, d.Namespace, d.Name, container)
	}
	return matches[0], nil
}

// DetectHazards inspects HPA ownership, GitOps/Helm management labels, and
// initContainers on a Deployment.
func DetectHazards(ctx context.Context, cs kubernetes.Interface, d *appsv1.Deployment) (HazardReport, error) {
	var r HazardReport
	if d == nil {
		return r, fmt.Errorf("%w: nil deployment", ErrInvalidArgs)
	}

	if d.Annotations["argocd.argoproj.io/tracking-id"] != "" || d.Labels["argocd.argoproj.io/instance"] != "" {
		r.GitOpsTool = "argocd"
		r.Warnings = append(r.Warnings, "deployment is tracked by Argo CD; imperative changes may be reverted by self-heal")
	} else if d.Labels["kustomize.toolkit.fluxcd.io/name"] != "" || d.Labels["helm.toolkit.fluxcd.io/name"] != "" {
		r.GitOpsTool = "flux"
		r.Warnings = append(r.Warnings, "deployment is tracked by Flux; imperative changes may be reconciled away")
	}

	if d.Labels["app.kubernetes.io/managed-by"] == "Helm" || d.Annotations["meta.helm.sh/release-name"] != "" {
		r.HelmRelease = d.Annotations["meta.helm.sh/release-name"]
		if r.HelmRelease == "" {
			r.HelmRelease = "unknown"
		}
		r.Warnings = append(r.Warnings, fmt.Sprintf("deployment is managed by Helm release %q; next helm upgrade will overwrite imperative edits", r.HelmRelease))
	}

	if len(d.Spec.Template.Spec.InitContainers) > 0 {
		r.HasInitCont = true
		for _, ic := range d.Spec.Template.Spec.InitContainers {
			r.InitContainers = append(r.InitContainers, ic.Name)
		}
		r.Warnings = append(r.Warnings, "deployment has initContainers; verify they do not run irreversible DB migrations before auto-rollback")
	}

	if cs != nil {
		hpas, err := cs.AutoscalingV2().HorizontalPodAutoscalers(d.Namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			// If cluster denies HPA list or lacks autoscaling/v2, surface a warning rather than crashing reads.
			if !apierrors.IsNotFound(err) && !apierrors.IsForbidden(err) {
				return r, fmt.Errorf("commitconfirmed: list HPAs in %s: %w", d.Namespace, err)
			}
			if apierrors.IsForbidden(err) {
				r.Warnings = append(r.Warnings, "HPA lookup forbidden by RBAC; scale guard could not confirm absence of HPA")
			}
		} else {
			for _, hpa := range hpas.Items {
				ref := hpa.Spec.ScaleTargetRef
				if strings.EqualFold(ref.Kind, "Deployment") && ref.Name == d.Name {
					r.HPAManaged = true
					r.HPAName = hpa.Name
					r.Warnings = append(r.Warnings, fmt.Sprintf("deployment is targeted by HPA %q; k8s_scale is blocked to prevent fighting the autoscaler", hpa.Name))
					break
				}
			}
		}
	}
	return r, nil
}

// BuildSetImagePlan builds an atomic RFC 6902 forward and rollback patch plan
// for changing a single container's image on a Deployment.
func BuildSetImagePlan(d *appsv1.Deployment, container, newImage string) (Plan, error) {
	if strings.TrimSpace(newImage) == "" {
		return Plan{}, fmt.Errorf("%w: image must be non-empty", ErrInvalidArgs)
	}
	ci, err := resolveContainerIndex(d, container)
	if err != nil {
		return Plan{}, err
	}
	c := d.Spec.Template.Spec.Containers[ci]
	oldImage := c.Image
	namePath := "/spec/template/spec/containers/" + strconv.Itoa(ci) + "/name"
	imgPath := "/spec/template/spec/containers/" + strconv.Itoa(ci) + "/image"
	reps := int32(1)
	if d.Spec.Replicas != nil {
		reps = *d.Spec.Replicas
	}

	p := Plan{
		Tool:             ToolSetImage,
		Namespace:        d.Namespace,
		Deployment:       d.Name,
		ResourceKey:      resourceKey(d.Namespace, d.Name),
		PreState:         map[string]any{"container": c.Name, "image": oldImage},
		PreReplicas:      reps,
		TargetReplicas:   reps,
		PreReadyReplicas: d.Status.ReadyReplicas,
		PreImage:         oldImage,
		TargetImage:      newImage,
		ForwardPatch: []JSONPatchOp{
			{Op: "test", Path: namePath, Value: c.Name},
			{Op: "test", Path: imgPath, Value: oldImage},
			{Op: "replace", Path: imgPath, Value: newImage},
		},
		RollbackPatch: []JSONPatchOp{
			{Op: "test", Path: namePath, Value: c.Name},
			{Op: "test", Path: imgPath, Value: newImage},
			{Op: "replace", Path: imgPath, Value: oldImage},
		},
	}
	dig, err := ComputePlanDigest(p)
	if err != nil {
		return Plan{}, err
	}
	p.Digest = dig
	return p, nil
}

// BuildPatchEnvPlan builds an atomic RFC 6902 forward and rollback patch plan
// for setting, updating, or removing a literal env var on a single container.
// Entries backed by ValueFrom (SecretKeyRef, ConfigMapKeyRef, FieldRef, etc.)
// are refused with ErrUnsafeEnvSource.
func BuildPatchEnvPlan(d *appsv1.Deployment, container, envName string, envValue *string) (Plan, error) {
	if strings.TrimSpace(envName) == "" {
		return Plan{}, fmt.Errorf("%w: env name must be non-empty", ErrInvalidArgs)
	}
	ci, err := resolveContainerIndex(d, container)
	if err != nil {
		return Plan{}, err
	}
	c := d.Spec.Template.Spec.Containers[ci]
	namePath := "/spec/template/spec/containers/" + strconv.Itoa(ci) + "/name"
	envBase := "/spec/template/spec/containers/" + strconv.Itoa(ci) + "/env"

	matches := make([]int, 0, 1)
	for i, e := range c.Env {
		if e.Name == envName {
			matches = append(matches, i)
		}
	}
	if len(matches) > 1 {
		return Plan{}, fmt.Errorf("%w: container %q has duplicate env %q; refusing ambiguous JSON Pointer", ErrInvalidArgs, c.Name, envName)
	}

	reps := int32(1)
	if d.Spec.Replicas != nil {
		reps = *d.Spec.Replicas
	}

	var preVal any
	var fwd, rb []JSONPatchOp
	if len(matches) == 1 {
		ei := matches[0]
		cur := c.Env[ei]
		if cur.ValueFrom != nil {
			return Plan{}, fmt.Errorf("%w: env %q on container %q uses valueFrom", ErrUnsafeEnvSource, envName, c.Name)
		}
		preVal = cur.Value
		itemPath := envBase + "/" + strconv.Itoa(ei)
		itemNamePath := itemPath + "/name"
		itemValPath := itemPath + "/value"
		if envValue == nil {
			fwd = []JSONPatchOp{
				{Op: "test", Path: namePath, Value: c.Name},
				{Op: "test", Path: itemNamePath, Value: envName},
				{Op: "test", Path: itemValPath, Value: cur.Value},
				{Op: "remove", Path: itemPath},
			}
			rb = []JSONPatchOp{
				{Op: "test", Path: namePath, Value: c.Name},
				{Op: "add", Path: itemPath, Value: map[string]string{"name": envName, "value": cur.Value}},
			}
		} else {
			fwd = []JSONPatchOp{
				{Op: "test", Path: namePath, Value: c.Name},
				{Op: "test", Path: itemNamePath, Value: envName},
				{Op: "test", Path: itemValPath, Value: cur.Value},
				{Op: "replace", Path: itemValPath, Value: *envValue},
			}
			rb = []JSONPatchOp{
				{Op: "test", Path: namePath, Value: c.Name},
				{Op: "test", Path: itemNamePath, Value: envName},
				{Op: "test", Path: itemValPath, Value: *envValue},
				{Op: "replace", Path: itemValPath, Value: cur.Value},
			}
		}
	} else {
		if envValue == nil {
			return Plan{}, fmt.Errorf("%w: env %q does not exist on container %q", ErrInvalidArgs, envName, c.Name)
		}
		if len(c.Env) == 0 {
			itemPath := envBase + "/0"
			fwd = []JSONPatchOp{
				{Op: "test", Path: namePath, Value: c.Name},
				{Op: "add", Path: envBase, Value: []map[string]string{{"name": envName, "value": *envValue}}},
			}
			rb = []JSONPatchOp{
				{Op: "test", Path: namePath, Value: c.Name},
				{Op: "test", Path: itemPath + "/name", Value: envName},
				{Op: "test", Path: itemPath + "/value", Value: *envValue},
				{Op: "remove", Path: itemPath},
			}
		} else {
			idx := len(c.Env)
			itemPath := envBase + "/" + strconv.Itoa(idx)
			fwd = []JSONPatchOp{
				{Op: "test", Path: namePath, Value: c.Name},
				{Op: "add", Path: itemPath, Value: map[string]string{"name": envName, "value": *envValue}},
			}
			rb = []JSONPatchOp{
				{Op: "test", Path: namePath, Value: c.Name},
				{Op: "test", Path: itemPath + "/name", Value: envName},
				{Op: "test", Path: itemPath + "/value", Value: *envValue},
				{Op: "remove", Path: itemPath},
			}
		}
	}

	p := Plan{
		Tool:             ToolPatchEnv,
		Namespace:        d.Namespace,
		Deployment:       d.Name,
		ResourceKey:      resourceKey(d.Namespace, d.Name),
		PreState:         map[string]any{"container": c.Name, "env": envName, "value": preVal},
		PreReplicas:      reps,
		TargetReplicas:   reps,
		PreReadyReplicas: d.Status.ReadyReplicas,
		PreImage:         c.Image,
		TargetImage:      c.Image,
		ForwardPatch:     fwd,
		RollbackPatch:    rb,
	}
	dig, err := ComputePlanDigest(p)
	if err != nil {
		return Plan{}, err
	}
	p.Digest = dig
	return p, nil
}

// BuildScalePlan builds an atomic RFC 6902 forward and rollback patch plan for
// changing spec.replicas on a Deployment.
func BuildScalePlan(d *appsv1.Deployment, newReplicas, maxReplicas int32) (Plan, error) {
	if d == nil {
		return Plan{}, fmt.Errorf("%w: nil deployment", ErrInvalidArgs)
	}
	if maxReplicas <= 0 {
		maxReplicas = 50
	}
	if newReplicas < 0 || newReplicas > maxReplicas {
		return Plan{}, fmt.Errorf("%w: replicas %d must be in 0..%d", ErrInvalidArgs, newReplicas, maxReplicas)
	}
	oldReplicas := int32(1)
	var fwd []JSONPatchOp
	if d.Spec.Replicas != nil {
		oldReplicas = *d.Spec.Replicas
		fwd = []JSONPatchOp{
			{Op: "test", Path: "/spec/replicas", Value: oldReplicas},
			{Op: "replace", Path: "/spec/replicas", Value: newReplicas},
		}
	} else {
		fwd = []JSONPatchOp{
			{Op: "add", Path: "/spec/replicas", Value: newReplicas},
		}
	}
	rb := []JSONPatchOp{
		{Op: "test", Path: "/spec/replicas", Value: newReplicas},
		{Op: "replace", Path: "/spec/replicas", Value: oldReplicas},
	}

	var preImage string
	if len(d.Spec.Template.Spec.Containers) > 0 {
		preImage = d.Spec.Template.Spec.Containers[0].Image
	}
	p := Plan{
		Tool:             ToolScale,
		Namespace:        d.Namespace,
		Deployment:       d.Name,
		ResourceKey:      resourceKey(d.Namespace, d.Name),
		PreState:         map[string]any{"replicas": oldReplicas},
		PreReplicas:      oldReplicas,
		TargetReplicas:   newReplicas,
		PreReadyReplicas: d.Status.ReadyReplicas,
		PreImage:         preImage,
		TargetImage:      preImage,
		ForwardPatch:     fwd,
		RollbackPatch:    rb,
	}
	dig, err := ComputePlanDigest(p)
	if err != nil {
		return Plan{}, err
	}
	p.Digest = dig
	return p, nil
}

// WithSagaAnnotation appends RFC 6902 ops setting vtcp.io/saga=<sagaID> on
// metadata.annotations without mutating ops or the precomputed Plan.Digest.
func WithSagaAnnotation(d *appsv1.Deployment, ops []JSONPatchOp, sagaID string) []JSONPatchOp {
	out := make([]JSONPatchOp, len(ops), len(ops)+1)
	copy(out, ops)
	if d == nil || len(d.Annotations) == 0 {
		out = append(out, JSONPatchOp{
			Op:    "add",
			Path:  "/metadata/annotations",
			Value: map[string]string{AnnotationSaga: sagaID},
		})
		return out
	}
	out = append(out, JSONPatchOp{
		Op:    "add",
		Path:  "/metadata/annotations/" + escapeJSONPointer(AnnotationSaga),
		Value: sagaID,
	})
	return out
}

// ComputePlanDigest computes the SHA-256 hex digest covering tool,
// resource_key, pre_state, forward_patch, and rollback_patch.
func ComputePlanDigest(p Plan) (string, error) {
	payload := struct {
		Tool          string         `json:"tool"`
		ResourceKey   string         `json:"resource_key"`
		PreState      map[string]any `json:"pre_state"`
		ForwardPatch  []JSONPatchOp  `json:"forward_patch"`
		RollbackPatch []JSONPatchOp  `json:"rollback_patch"`
	}{
		Tool:          p.Tool,
		ResourceKey:   p.ResourceKey,
		PreState:      p.PreState,
		ForwardPatch:  p.ForwardPatch,
		RollbackPatch: p.RollbackPatch,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("commitconfirmed: marshal digest payload: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// IsRollbackConflict reports whether err indicates an RFC 6902 "test"
// precondition failure (HTTP 422 Unprocessable Entity with a test-failure
// message). Arbitrary validation/admission 422 errors return false so they are
// classified as rollback_failed rather than rollback_conflict.
func IsRollbackConflict(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrRollbackConflict) {
		return true
	}
	is422 := apierrors.IsInvalid(err)
	var se *apierrors.StatusError
	if errors.As(err, &se) && se.ErrStatus.Code == http.StatusUnprocessableEntity {
		is422 = true
	}
	if !is422 {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "test operation") ||
		strings.Contains(msg, "does not match") ||
		strings.Contains(msg, "failed to test") ||
		strings.Contains(msg, "testing value") ||
		strings.Contains(msg, "doc is missing path") {
		return true
	}
	// Real kube-apiserver rejects failed RFC 6902 "test" ops with HTTP 422 and
	// this exact generic StatusError message (with no field validation Causes).
	hasCauses := se != nil && se.ErrStatus.Details != nil && len(se.ErrStatus.Details.Causes) > 0
	return !hasCauses && strings.Contains(msg, "the server rejected our request due to an error in our request")
}

func resourceKey(namespace, deployment string) string {
	return "k8s/" + namespace + "/deployments/" + deployment
}
