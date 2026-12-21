package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/localstore"
)

func openGate(ctx context.Context, state string) (*localstore.ApprovalGate, func(), error) {
	dbPath, err := resolveSQLitePath(state)
	if err != nil {
		return nil, nil, err
	}
	st, err := localstore.Open(ctx, dbPath)
	if err != nil {
		return nil, nil, fmt.Errorf("sqlite: %w", err)
	}
	return localstore.NewApprovalGate(st), func() { _ = st.Close() }, nil
}

func cmdApprovalsList(args []string, s Streams) error {
	fs := flag.NewFlagSet("approvals list", flag.ContinueOnError)
	state := fs.String("state", s.Getenv("VTCP_STATE"), "local state URI (sqlite:///path/to/state.db; default ~/.vtcp/state.db)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"approvals list takes no positional arguments"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	g, closeFn, err := openGate(ctx, *state)
	if err != nil {
		return err
	}
	defer closeFn()
	list, err := g.ListPending(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTX\tSTEP\tTOOL\tRESOURCE\tREQUESTED_BY\tEXPIRES")
	for _, a := range list {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%s\n", a.ID, a.TxID, a.StepK, a.ToolName, a.ResourceKey, a.RequestedBy, a.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return tw.Flush()
}

func cmdDeny(args []string, s Streams) error {
	return cmdApprove(append([]string{"--deny"}, args...), s)
}

func cmdApprove(args []string, s Streams) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	state := fs.String("state", s.Getenv("VTCP_STATE"), "local state URI (sqlite:///path/to/state.db; default ~/.vtcp/state.db)")
	operator := fs.String("operator", s.Getenv("VTCP_OPERATOR"), "operator identity (required; must differ from the requester)")
	deny := fs.Bool("deny", false, "deny instead of approve")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *operator == "" {
		return usageError{"approve needs ID and --operator NAME"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	g, closeFn, err := openGate(ctx, *state)
	if err != nil {
		return err
	}
	defer closeFn()
	d, err := g.Decide(ctx, pos[0], !*deny, *operator)
	switch {
	case errors.Is(err, auth.ErrSelfApproval):
		return fmt.Errorf("operator %q requested this approval and cannot decide it", *operator)
	case errors.Is(err, auth.ErrAlreadyDecided):
		return fmt.Errorf("approval %s was already decided (%s)", pos[0], d.State)
	case errors.Is(err, auth.ErrApprovalExpired):
		return fmt.Errorf("approval %s expired", pos[0])
	case errors.Is(err, auth.ErrApprovalNotFound):
		return fmt.Errorf("approval %s not found", pos[0])
	case err != nil:
		return err
	}
	fmt.Fprintf(s.Out, "approval %s: %s by %s\n", d.ID, d.State, *operator)
	return nil
}
