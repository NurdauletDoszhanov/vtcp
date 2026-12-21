package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auditcp"
	"github.com/NurdauletDoszhanov/vtcp/pkg/localstore"
)

func parseSQLiteState(state string) (string, bool) {
	if strings.HasPrefix(state, "sqlite://") {
		return strings.TrimPrefix(state, "sqlite://"), true
	}
	return "", false
}

func resolveSQLitePath(state string) (string, error) {
	if state == "" {
		state = defaultStateURI()
	}
	path, ok := parseSQLiteState(state)
	if !ok || strings.TrimSpace(path) == "" {
		return "", usageError{"--state must use sqlite:///path/to/state.db"}
	}
	return path, nil
}

func cmdExport(args []string, s Streams) error {
	fs := flag.NewFlagSet("audit export", flag.ContinueOnError)
	state := fs.String("state", s.Getenv("VTCP_STATE"), "local state URI (sqlite:///path/to/state.db; default ~/.vtcp/state.db)")
	out := fs.String("out", "", "output file (required)")
	bundle := fs.String("trust-bundle", "", "PEM trust bundle to embed for reference (never trusted by verify)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *out == "" {
		return usageError{"audit export needs --out FILE and no positional arguments"}
	}
	dbPath, err := resolveSQLitePath(*state)
	if err != nil {
		return err
	}
	var bundlePEM string
	if *bundle != "" {
		raw, err := os.ReadFile(*bundle)
		if err != nil {
			return err
		}
		if _, err := auditcp.ParseTrustBundle(raw); err != nil {
			return err
		}
		bundlePEM = string(raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, err := localstore.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	cps, err := st.List(ctx)
	if err != nil {
		return err
	}
	recs, err := st.ListFrom(ctx, 0)
	if err != nil {
		return err
	}
	e := &auditcp.Export{ExportedAt: time.Now().UTC().Format(time.RFC3339), Records: recs, Checkpoints: cps, TrustBundlePEM: bundlePEM}
	raw, err := e.Marshal()
	if err != nil {
		return err
	}
	if err := writeFileAtomic(*out, raw); err != nil {
		return err
	}
	fmt.Fprintf(s.Out, "exported %d record(s), %d checkpoint(s) to %s\n", len(recs), len(cps), *out)
	return nil
}

func cmdAuditLog(args []string, s Streams) error {
	fs := flag.NewFlagSet("audit log", flag.ContinueOnError)
	state := fs.String("state", s.Getenv("VTCP_STATE"), "local state URI (sqlite:///path/to/state.db; default ~/.vtcp/state.db)")
	limit := fs.Int("limit", 50, "maximum records to print")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"audit log takes no positional arguments"}
	}
	dbPath, err := resolveSQLitePath(*state)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := localstore.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	recs, err := st.ListFrom(ctx, 0)
	if err != nil {
		return err
	}
	if *limit > 0 && len(recs) > *limit {
		recs = recs[len(recs)-*limit:]
	}
	tw := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tTIME\tTX\tTOOL\tCLASS\tOUTCOME\tACTOR")
	for _, r := range recs {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Seq, r.Timestamp, r.TxID, r.ToolName, r.ReversibilityClass, r.Outcome, r.SpiffeID)
	}
	return tw.Flush()
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vtcp-export-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func cmdVerify(args []string, s Streams) error {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	bundle := fs.String("trust-bundle", "", "PEM trust bundle file: the only source of trust (required)")
	id := fs.String("expect-spiffe-id", "", "exact SPIFFE ID of the gateway that signs checkpoints (required)")
	tail := fs.Bool("require-signed-tail", false, "fail if records exist after the last checkpoint")
	minSeq := fs.Int64("min-seq", -1, "rollback pin: the last checkpoint's seq must be >= N")
	expectCP := fs.String("expect-checkpoint", "", "rollback pin SEQ:HEAD_HASH: that checkpoint must be present and match")
	minAt := fs.String("min-created-at", "", "rollback pin RFC3339: the last checkpoint must be dated at or after this")
	anchorIn := fs.String("anchor-in", "", "anchor file from an earlier run (--anchor-out), kept OUTSIDE the cluster: pins min-seq, checkpoint and time")
	anchorOut := fs.String("anchor-out", "", "write the last checkpoint as an anchor JSON file (after a successful verification)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *bundle == "" || *id == "" {
		return usageError{"audit verify needs FILE, --trust-bundle FILE and --expect-spiffe-id ID"}
	}
	if _, err := auditcp.ParseExpectedID(*id); err != nil {
		return usageError{"--expect-spiffe-id: " + err.Error()}
	}
	opts := auditcp.Options{ExpectedID: *id, RequireSignedTail: *tail}
	if *minSeq == 0 {
		return usageError{"--min-seq 0: meaningless pin (every export satisfies it); use a seq >= 1 or --anchor-in"}
	}
	if *minSeq < -1 {
		return usageError{"--min-seq must be >= 1"}
	}
	if *minSeq > 0 {
		v := uint64(*minSeq)
		opts.MinSeq = &v
	}
	if *expectCP != "" {
		p, err := auditcp.ParseCheckpointPin(*expectCP)
		if err != nil {
			return usageError{"--expect-checkpoint: " + err.Error()}
		}
		opts.ExpectCheckpoint = &p
	}
	if *minAt != "" {
		t, err := time.Parse(time.RFC3339Nano, *minAt)
		if err != nil {
			return usageError{"--min-created-at must be RFC3339: " + err.Error()}
		}
		opts.MinCreatedAt = t
	}
	if *anchorIn != "" {
		f, err := os.Open(*anchorIn)
		if err != nil {
			return err
		}
		a, err := auditcp.ReadAnchor(f)
		f.Close()
		if err != nil {
			return err
		}
		if a.SpiffeID != *id {
			return fmt.Errorf("anchor was taken for %s, not %s", a.SpiffeID, *id)
		}
		at, _ := time.Parse(auditcp.TimeFormat, a.CreatedAt)
		if a.Seq > 0 && (opts.MinSeq == nil || *opts.MinSeq < a.Seq) {
			v := a.Seq
			opts.MinSeq = &v
		}
		if opts.MinCreatedAt.Before(at) {
			opts.MinCreatedAt = at
		}
		if opts.ExpectCheckpoint != nil {
			return usageError{"--expect-checkpoint conflicts with --anchor-in; pass only one of them"}
		}
		opts.ExpectCheckpoint = &auditcp.CheckpointPin{Seq: a.Seq, HeadHash: a.HeadHash, CreatedAt: a.CreatedAt, SpiffeID: a.SpiffeID}
	}
	rawBundle, err := os.ReadFile(*bundle)
	if err != nil {
		return err
	}
	roots, err := auditcp.ParseTrustBundle(rawBundle)
	if err != nil {
		return err
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	e, err := auditcp.ReadExport(f)
	if err != nil {
		return err
	}
	if e.TrustBundlePEM != "" && e.TrustBundlePEM != string(rawBundle) {
		fmt.Fprintln(s.Err, "note: the trust bundle embedded in the export differs from --trust-bundle; only the file is used")
	}
	opts.Roots = roots
	res, err := auditcp.Verify(e, opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(s.Out, "OK chain: %d record(s), hash chain valid from genesis\n", res.Records)
	if res.Checkpoints == 0 {
		fmt.Fprintln(s.Out, "WARNING no checkpoints: nothing is signed")
	} else {
		fmt.Fprintf(s.Out, "OK checkpoints: %d signed by %s, last at seq %d (%s)\n", res.Checkpoints, *id, res.LastCheckpointSeq, res.LastCheckpointAt.Format(time.RFC3339))
	}
	if res.UnsignedTail > 0 {
		fmt.Fprintf(s.Out, "WARNING unsigned tail: %d record(s) from seq %d are covered only by the hash chain, not by a signature\n", res.UnsignedTail, res.UnsignedTailFrom)
	} else {
		fmt.Fprintln(s.Out, "OK signed tail: the last record is covered by a checkpoint")
	}
	if res.Anchor != nil {
		fmt.Fprintln(s.Out, res.Anchor.Line())
	} else {
		fmt.Fprintln(s.Out, "anchor none")
	}
	if res.Pinned {
		fmt.Fprintln(s.Out, "OK anchored: export is not older than the pinned state")
	} else {
		fmt.Fprintln(s.Out, "WARNING no anchor: rollback not detectable (deleting the newest checkpoints and records yields a valid shorter export); store the anchor line outside the cluster and pass --anchor-in next time")
	}
	if *anchorOut != "" {
		if res.Anchor == nil {
			return errors.New("--anchor-out: the export has no checkpoint to anchor")
		}
		raw, err := json.MarshalIndent(res.Anchor, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFileAtomic(*anchorOut, append(raw, '\n')); err != nil {
			return err
		}
		fmt.Fprintf(s.Out, "anchor written to %s\n", *anchorOut)
	}
	return nil
}
