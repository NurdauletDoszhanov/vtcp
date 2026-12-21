package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"text/tabwriter"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
	"github.com/NurdauletDoszhanov/vtcp/pkg/standalone"
)

func cmdStatus(args []string, s Streams) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	controllerURL := fs.String("controller-url", s.Getenv("VTCP_CONTROLLER_URL"), "optional controller HTTP URL")
	token := fs.String("token", s.Getenv("VTCP_CONTROLLER_TOKEN"), "bearer token for --controller-url")
	kubeconfig := fs.String("kubeconfig", s.Getenv("VTCP_KUBECONFIG"), "kubeconfig path (direct ConfigMap read)")
	kctx := fs.String("context", s.Getenv("VTCP_KUBE_CONTEXT"), "kubeconfig context")
	stateNS := fs.String("state-namespace", envOr(s, "VTCP_STATE_NAMESPACE", "default"), "state namespace holding vtcp-saga-* ConfigMaps")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"status requires exactly one SAGA_ID"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var sg *commitconfirmed.Saga
	if *controllerURL != "" {
		rc, err := standalone.NewRemoteClient(*controllerURL, *token)
		if err != nil {
			return err
		}
		sg, err = rc.Status(ctx, pos[0])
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
		sg, err = commitconfirmed.NewConfigMapStore(cs, *stateNS).Get(ctx, pos[0])
		if err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(sg, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(s.Out, string(raw))
	return nil
}

func cmdConfirm(args []string, s Streams) error {
	fs := flag.NewFlagSet("confirm", flag.ContinueOnError)
	controllerURL := fs.String("controller-url", s.Getenv("VTCP_CONTROLLER_URL"), "optional controller HTTP URL")
	token := fs.String("token", s.Getenv("VTCP_CONTROLLER_TOKEN"), "bearer token for --controller-url")
	kubeconfig := fs.String("kubeconfig", s.Getenv("VTCP_KUBECONFIG"), "kubeconfig path (direct ConfigMap update)")
	kctx := fs.String("context", s.Getenv("VTCP_KUBE_CONTEXT"), "kubeconfig context")
	stateNS := fs.String("state-namespace", envOr(s, "VTCP_STATE_NAMESPACE", "default"), "state namespace holding vtcp-saga-* ConfigMaps")
	actor := fs.String("actor", envOr(s, "USER", "cli"), "operator identity recorded when confirming directly via kubeconfig")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"confirm requires exactly one SAGA_ID"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var sg *commitconfirmed.Saga
	if *controllerURL != "" {
		rc, err := standalone.NewRemoteClient(*controllerURL, *token)
		if err != nil {
			return err
		}
		sg, err = rc.Confirm(ctx, pos[0])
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
		store := commitconfirmed.NewConfigMapStore(cs, *stateNS)
		loaded, err := store.Get(ctx, pos[0])
		if err != nil {
			return err
		}
		eng, err := commitconfirmed.NewEngine(commitconfirmed.Config{
			Client:            cs,
			StateNamespace:    *stateNS,
			AllowedNamespaces: []string{loaded.Namespace},
			Store:             store,
		})
		if err != nil {
			return err
		}
		sg, err = eng.Confirm(ctx, pos[0], *actor)
		if err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(sg, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(s.Out, string(raw))
	return nil
}

func cmdSagasList(args []string, s Streams) error {
	fs := flag.NewFlagSet("sagas list", flag.ContinueOnError)
	controllerURL := fs.String("controller-url", s.Getenv("VTCP_CONTROLLER_URL"), "optional controller HTTP URL")
	token := fs.String("token", s.Getenv("VTCP_CONTROLLER_TOKEN"), "bearer token for --controller-url")
	kubeconfig := fs.String("kubeconfig", s.Getenv("VTCP_KUBECONFIG"), "kubeconfig path (direct ConfigMap read)")
	kctx := fs.String("context", s.Getenv("VTCP_KUBE_CONTEXT"), "kubeconfig context")
	stateNS := fs.String("state-namespace", envOr(s, "VTCP_STATE_NAMESPACE", "default"), "state namespace holding vtcp-saga-* ConfigMaps")
	limit := fs.Int("limit", 25, "maximum sagas to show")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"sagas list takes no positional arguments"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var list []*commitconfirmed.Saga
	if *controllerURL != "" {
		rc, err := standalone.NewRemoteClient(*controllerURL, *token)
		if err != nil {
			return err
		}
		list, err = rc.ListSagas(ctx, *limit)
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
		list, err = commitconfirmed.NewConfigMapStore(cs, *stateNS).ListRecent(ctx, *limit)
		if err != nil {
			return err
		}
	}
	tw := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tPHASE\tTOOL\tTARGET\tMODE\tEXPIRES\tREASON")
	for _, sg := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s/%s\t%s\t%s\t%s\n",
			sg.ID, sg.Phase, sg.Tool, sg.Namespace, sg.Deployment, sg.Mode,
			sg.ExpiresAt.UTC().Format(time.RFC3339), sg.Reason)
	}
	return tw.Flush()
}
