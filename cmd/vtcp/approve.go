package main

import (
	"context"
	"flag"
	"fmt"
	"text/tabwriter"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/standalone"
)

func cmdApprovalsList(args []string, s Streams) error {
	fs := flag.NewFlagSet("approvals list", flag.ContinueOnError)
	controllerURL := fs.String("controller-url", s.Getenv("VTCP_CONTROLLER_URL"), "optional controller HTTP URL")
	token := fs.String("token", s.Getenv("VTCP_CONTROLLER_TOKEN"), "bearer token for --controller-url")
	kubeconfig := fs.String("kubeconfig", s.Getenv("VTCP_KUBECONFIG"), "kubeconfig path (direct ConfigMap read)")
	kctx := fs.String("context", s.Getenv("VTCP_KUBE_CONTEXT"), "kubeconfig context")
	stateNS := fs.String("state-namespace", envOr(s, "VTCP_STATE_NAMESPACE", "default"), "state namespace holding vtcp-approval-* ConfigMaps")
	limit := fs.Int("limit", 25, "maximum approvals to show")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"approvals list takes no positional arguments"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var list []*commitconfirmed.ApprovalRecord
	if *controllerURL != "" {
		rc, err := standalone.NewRemoteClient(*controllerURL, *token)
		if err != nil {
			return err
		}
		list, err = rc.ListApprovals(ctx, *limit)
		if err != nil {
			return err
		}
	} else {
		rc, err := standalone.LoadRESTConfig(*kubeconfig, *kctx)
		if err != nil {
			return err
		}
		cs, err := kubernetes.NewForConfig(rc)
		if err != nil {
			return err
		}
		list, err = commitconfirmed.NewConfigMapApprovalStore(cs, *stateNS).List(ctx, *limit)
		if err != nil {
			return err
		}
	}
	tw := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tNAMESPACE\tDEPLOYMENT\tDIGEST\tOPERATOR\tEXPIRES")
	for _, a := range list {
		exp := ""
		if !a.ExpiresAt.IsZero() {
			exp = a.ExpiresAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", a.ID, a.State, a.Namespace, a.Deployment, a.OpDigest, a.Operator, exp)
	}
	return tw.Flush()
}

func cmdDeny(args []string, s Streams) error {
	return cmdApprove(append([]string{"--deny"}, args...), s)
}

func cmdApprove(args []string, s Streams) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	controllerURL := fs.String("controller-url", s.Getenv("VTCP_CONTROLLER_URL"), "optional controller HTTP URL")
	token := fs.String("token", s.Getenv("VTCP_CONTROLLER_TOKEN"), "bearer token for --controller-url")
	kubeconfig := fs.String("kubeconfig", s.Getenv("VTCP_KUBECONFIG"), "kubeconfig path (direct ConfigMap write)")
	kctx := fs.String("context", s.Getenv("VTCP_KUBE_CONTEXT"), "kubeconfig context")
	stateNS := fs.String("state-namespace", envOr(s, "VTCP_STATE_NAMESPACE", "default"), "state namespace holding vtcp-approval-* ConfigMaps")
	ns := fs.String("namespace", envOr(s, "VTCP_TARGET_NAMESPACE", ""), "target namespace (required)")
	dep := fs.String("deployment", "", "optional target Deployment name")
	digest := fs.String("digest", "", "plan SHA-256 digest from vtcp_plan (required)")
	operator := fs.String("operator", envOr(s, "VTCP_OPERATOR", s.Getenv("USER")), "operator identity (used in direct kubeconfig mode)")
	reason := fs.String("reason", "", "optional approval/denial reason")
	ttl := fs.Duration("ttl", 30*time.Minute, "approval validity duration")
	deny := fs.Bool("deny", false, "record denial instead of approval")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usageError{"approve accepts at most one positional ID"}
	}
	if *ns == "" || *digest == "" {
		return usageError{"approve requires --namespace NS and --digest HEX"}
	}
	id := ""
	if len(pos) == 1 {
		id = pos[0]
	}
	state := commitconfirmed.ApprovalApproved
	if *deny {
		state = commitconfirmed.ApprovalDenied
	}
	expiresAt := time.Now().UTC().Add(*ttl)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var rec *commitconfirmed.ApprovalRecord
	if *controllerURL != "" {
		rc, err := standalone.NewRemoteClient(*controllerURL, *token)
		if err != nil {
			return err
		}
		rec, err = rc.CreateApproval(ctx, standalone.ApprovalRequest{
			ID:         id,
			Namespace:  *ns,
			Deployment: *dep,
			OpDigest:   *digest,
			State:      state,
			Reason:     *reason,
			ExpiresAt:  expiresAt,
		})
		if err != nil {
			return err
		}
	} else {
		if *operator == "" {
			return usageError{"approve requires --operator NAME when using direct kubeconfig mode"}
		}
		rc, err := standalone.LoadRESTConfig(*kubeconfig, *kctx)
		if err != nil {
			return err
		}
		cs, err := kubernetes.NewForConfig(rc)
		if err != nil {
			return err
		}
		rec, err = commitconfirmed.NewConfigMapApprovalStore(cs, *stateNS).Record(ctx, commitconfirmed.ApprovalRecord{
			ID:         id,
			Namespace:  *ns,
			Deployment: *dep,
			OpDigest:   *digest,
			State:      state,
			Operator:   *operator,
			Reason:     *reason,
			ExpiresAt:  expiresAt,
		})
		if err != nil {
			return err
		}
	}
	fmt.Fprintf(s.Out, "approval %s: %s by %s (digest=%s, expires=%s)\n", rec.ID, rec.State, rec.Operator, rec.OpDigest, rec.ExpiresAt.UTC().Format(time.RFC3339))
	return nil
}
