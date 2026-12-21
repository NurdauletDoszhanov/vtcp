package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"strings"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/standalone"
)

type rbacCheck struct {
	group    string
	resource string
	verb     string
	ns       string
	required bool
	forbid   bool
}

func cmdDoctor(args []string, s Streams) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	kubeconfig := fs.String("kubeconfig", s.Getenv("VTCP_KUBECONFIG"), "kubeconfig path (empty = in-cluster or default)")
	kctx := fs.String("context", s.Getenv("VTCP_KUBE_CONTEXT"), "kubeconfig context")
	ns := fs.String("namespace", envOr(s, "VTCP_TARGET_NAMESPACE", "default"), "target namespace to inspect")
	stateNS := fs.String("state-namespace", s.Getenv("VTCP_STATE_NAMESPACE"), "state namespace for Leases/ConfigMaps (defaults to --namespace)")
	promURL := fs.String("prometheus-url", s.Getenv("VTCP_PROMETHEUS_URL"), "optional Prometheus URL to probe")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"doctor takes no positional arguments"}
	}
	if *stateNS == "" {
		*stateNS = *ns
	}

	rc, err := standalone.LoadRESTConfig(*kubeconfig, *kctx)
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sv, err := cs.Discovery().ServerVersion()
	if err != nil {
		return fmt.Errorf("kubernetes API unreachable: %w", err)
	}
	fmt.Fprintf(s.Out, "OK kubernetes: %s\n", sv.GitVersion)

	checks := []rbacCheck{
		{"apps", "deployments", "get", *ns, true, false},
		{"apps", "deployments", "list", *ns, true, false},
		{"apps", "deployments", "patch", *ns, true, false},
		{"apps", "replicasets", "list", *ns, true, false},
		{"", "pods", "list", *ns, true, false},
		{"", "events", "create", *ns, true, false},
		{"autoscaling", "horizontalpodautoscalers", "list", *ns, true, false},
		{"coordination.k8s.io", "leases", "create", *stateNS, true, false},
		{"coordination.k8s.io", "leases", "get", *stateNS, true, false},
		{"coordination.k8s.io", "leases", "update", *stateNS, true, false},
		{"", "configmaps", "create", *stateNS, true, false},
		{"", "configmaps", "get", *stateNS, true, false},
		{"", "configmaps", "update", *stateNS, true, false},
		{"", "configmaps", "list", *stateNS, true, false},
		{"", "secrets", "get", *ns, false, true},
		{"", "secrets", "list", *ns, false, true},
	}

	failures := 0
	for _, c := range checks {
		ssar, rerr := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authzv1.SelfSubjectAccessReview{
			Spec: authzv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: c.ns,
					Group:     c.group,
					Resource:  c.resource,
					Verb:      c.verb,
				},
			},
		}, metav1.CreateOptions{})
		if rerr != nil {
			fmt.Fprintf(s.Out, "WARN rbac check %s %s.%s in %s failed: %v\n", c.verb, c.resource, c.group, c.ns, rerr)
			continue
		}
		if c.forbid {
			if ssar.Status.Allowed {
				fmt.Fprintf(s.Out, "WARN least-privilege: %s %s in %s is ALLOWED (recommend denying secrets read)\n", c.verb, c.resource, c.ns)
			} else {
				fmt.Fprintf(s.Out, "OK least-privilege: %s %s in %s denied\n", c.verb, c.resource, c.ns)
			}
			continue
		}
		if ssar.Status.Allowed {
			fmt.Fprintf(s.Out, "OK rbac: %s %s in %s\n", c.verb, c.resource, c.ns)
		} else {
			fmt.Fprintf(s.Out, "FAIL rbac: missing %s %s in %s\n", c.verb, c.resource, c.ns)
			failures++
		}
	}

	if *promURL != "" {
		probeURL := strings.TrimRight(*promURL, "/") + "/-/ready"
		client := &http.Client{Timeout: 5 * time.Second}
		resp, perr := client.Get(probeURL)
		if perr != nil {
			fmt.Fprintf(s.Out, "FAIL prometheus: %s unreachable: %v\n", probeURL, perr)
			failures++
		} else {
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				fmt.Fprintf(s.Out, "OK prometheus: %s (%d)\n", probeURL, resp.StatusCode)
			} else {
				fmt.Fprintf(s.Out, "FAIL prometheus: %s returned HTTP %d\n", probeURL, resp.StatusCode)
				failures++
			}
		}
	} else {
		fmt.Fprintln(s.Out, "INFO prometheus: not configured (K8sHealth oracle only)")
	}

	deps, derr := cs.AppsV1().Deployments(*ns).List(ctx, metav1.ListOptions{})
	if derr != nil {
		fmt.Fprintf(s.Out, "WARN deployments scan failed in %s: %v\n", *ns, derr)
	} else {
		fmt.Fprintf(s.Out, "OK deployments scanned in %s: %d\n", *ns, len(deps.Items))
		for i := range deps.Items {
			d := &deps.Items[i]
			haz, herr := commitconfirmed.DetectHazards(ctx, cs, d)
			if herr != nil {
				fmt.Fprintf(s.Out, "  WARN %s: hazard scan error: %v\n", d.Name, herr)
				continue
			}
			if len(haz.Warnings) == 0 {
				fmt.Fprintf(s.Out, "  OK %s: no HPA/GitOps/Helm/initContainer hazards\n", d.Name)
			} else {
				for _, w := range haz.Warnings {
					fmt.Fprintf(s.Out, "  HAZARD %s: %s\n", d.Name, w)
				}
			}
		}
	}

	if failures > 0 {
		return fmt.Errorf("doctor found %d blocking issue(s)", failures)
	}
	return nil
}
