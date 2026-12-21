package auditcp

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// v2Env: 12 records, v2 checkpoints chained at seq 3, 7, 10 (record 11 is the unsigned tail).
func v2Env(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	recs := buildRecords(t, 12, e.base)
	var cps []Checkpoint
	prev := ZeroDigest
	for _, seq := range []int{3, 7, 10} {
		cp, err := SignV2(e.signer.key, e.signer.chain, uint64(seq), recs[seq].Hash, e.base.Add(time.Duration(seq)*time.Second+time.Millisecond), prev)
		if err != nil {
			t.Fatal(err)
		}
		if prev, err = Digest(cp); err != nil {
			t.Fatal(err)
		}
		cps = append(cps, cp)
	}
	e.exp = &Export{Format: ExportFormat, Records: recs, Checkpoints: cps}
	return e
}

func u64(n uint64) *uint64 { return &n }

func TestV2ChainValid(t *testing.T) {
	e := v2Env(t)
	res, err := Verify(e.exp, e.opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Pinned || res.Anchor == nil || res.Anchor.Seq != 10 || res.UnsignedTail != 1 {
		t.Fatalf("%+v", res)
	}
	if got := res.Anchor.Line(); !strings.HasPrefix(got, "anchor seq=10 head_hash="+e.exp.Records[10].Hash+" created_at=") {
		t.Fatal(got)
	}
}

func TestV1ThenV2MixedAllowedOnlyInThatOrder(t *testing.T) {
	e := newEnv(t) // v1 checkpoints at 3 and 7
	recs := buildRecords(t, 12, e.base)
	e.exp.Records = recs
	for i, seq := range []int{3, 7} { // re-sign v1 over the longer chain
		cp, _ := Sign(e.signer.key, e.signer.chain, uint64(seq), recs[seq].Hash, e.base.Add(time.Duration(seq)*time.Second+time.Millisecond))
		e.exp.Checkpoints[i] = cp
	}
	d, _ := Digest(e.exp.Checkpoints[1])
	v2, err := SignV2(e.signer.key, e.signer.chain, 10, recs[10].Hash, e.base.Add(10*time.Second+time.Millisecond), d)
	if err != nil {
		t.Fatal(err)
	}
	e.exp.Checkpoints = append(e.exp.Checkpoints, v2)
	if _, err := Verify(e.exp, e.opts); err != nil {
		t.Fatalf("v1 -> v2 must verify: %v", err)
	}
	// v2 whose prev digest is zeros although v1 checkpoints precede it
	z, _ := SignV2(e.signer.key, e.signer.chain, 10, recs[10].Hash, e.base.Add(10*time.Second+time.Millisecond), ZeroDigest)
	e.exp.Checkpoints[2] = z
	if _, err := Verify(e.exp, e.opts); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("zero prev after v1 checkpoints: %v", err)
	}
	// v1 after v2
	v2a, _ := SignV2(e.signer.key, e.signer.chain, 3, recs[3].Hash, e.base.Add(3*time.Second+time.Millisecond), ZeroDigest)
	da, _ := Digest(v2a)
	_ = da
	v1late, _ := Sign(e.signer.key, e.signer.chain, 10, recs[10].Hash, e.base.Add(10*time.Second+time.Millisecond))
	e.exp.Checkpoints = []Checkpoint{v2a, v1late}
	if _, err := Verify(e.exp, e.opts); err == nil || !strings.Contains(err.Error(), "after a version 2") {
		t.Fatalf("v1 after v2: %v", err)
	}
}

func TestV2ChainAttacks(t *testing.T) {
	cases := map[string]func(*env){
		"gap: middle checkpoint removed":  func(e *env) { e.exp.Checkpoints = []Checkpoint{e.exp.Checkpoints[0], e.exp.Checkpoints[2]} },
		"first checkpoint removed":        func(e *env) { e.exp.Checkpoints = e.exp.Checkpoints[1:] },
		"swapped checkpoints":             func(e *env) { e.exp.Checkpoints[1], e.exp.Checkpoints[2] = e.exp.Checkpoints[2], e.exp.Checkpoints[1] },
		"v1 downgrade of a v2 checkpoint": func(e *env) { e.exp.Checkpoints[1].Version, e.exp.Checkpoints[1].PrevCheckpointDigest = 1, "" },
		"v1 with a prev digest":           func(e *env) { e.exp.Checkpoints[0].Version = 1 },
		"v2 without prev digest":          func(e *env) { e.exp.Checkpoints[1].PrevCheckpointDigest = "" },
		"v2 with altered prev digest":     func(e *env) { e.exp.Checkpoints[1].PrevCheckpointDigest = strings.Repeat("a", 64) },
		"uppercase prev digest": func(e *env) {
			e.exp.Checkpoints[1].PrevCheckpointDigest = strings.ToUpper(e.exp.Checkpoints[1].PrevCheckpointDigest)
		},
		"first v2 with a non-zero prev digest": func(e *env) { e.exp.Checkpoints = e.exp.Checkpoints[1:] },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			e := v2Env(t)
			mut(e)
			if _, err := Verify(e.exp, e.opts); !errors.Is(err, ErrCheckpoint) {
				t.Fatalf("want ErrCheckpoint, got %v", err)
			}
		})
	}
}

// The documented limit: deleting the newest checkpoint(s) together with every later record leaves a
// consistent shorter export. Without a pin this verifies (the caller is told no anchor was used);
// with a pin from state remembered outside the cluster it fails.
func TestRollbackAttack(t *testing.T) {
	roll := func(e *env) { // delete the last checkpoint and every record after the previous one
		e.exp.Checkpoints = e.exp.Checkpoints[:2]
		e.exp.Records = e.exp.Records[:8]
	}
	lastHash := func(e *env) (uint64, string, time.Time) {
		cp := e.exp.Checkpoints[2]
		at, _ := time.Parse(TimeFormat, cp.CreatedAt)
		return cp.Seq, cp.HeadHash, at
	}
	t.Run("without a pin: passes, and says rollback is not detectable", func(t *testing.T) {
		e := v2Env(t)
		roll(e)
		res, err := Verify(e.exp, e.opts)
		if err != nil {
			t.Fatalf("an unanchored rollback to a consistent prefix is accepted by design: %v", err)
		}
		if res.Pinned {
			t.Fatal("Pinned must be false so the CLI prints `no anchor: rollback not detectable`")
		}
		e.opts.RequireSignedTail = true
		if _, err := Verify(e.exp, e.opts); err != nil {
			t.Fatalf("even --require-signed-tail passes after a rollback to a checkpointed prefix: %v", err)
		}
	})
	pins := map[string]func(e *env, o *Options){
		"min-seq": func(e *env, o *Options) { s, _, _ := lastHash(e); o.MinSeq = u64(s) },
		"expect-checkpoint": func(e *env, o *Options) {
			s, h, _ := lastHash(e)
			o.ExpectCheckpoint = &CheckpointPin{Seq: s, HeadHash: h}
		},
		"min-created-at": func(e *env, o *Options) { _, _, at := lastHash(e); o.MinCreatedAt = at },
	}
	for name, pin := range pins {
		t.Run("with pin "+name+": fails", func(t *testing.T) {
			e := v2Env(t)
			var o Options = e.opts
			pin(e, &o) // pin taken from the genuine, un-rolled-back export
			if _, err := Verify(e.exp, o); err != nil {
				t.Fatalf("genuine export must satisfy its own pin: %v", err)
			}
			roll(e)
			if _, err := Verify(e.exp, o); !errors.Is(err, ErrRollback) {
				t.Fatalf("want ErrRollback, got %v", err)
			}
		})
	}
	t.Run("pin with the wrong head hash", func(t *testing.T) {
		e := v2Env(t)
		e.opts.ExpectCheckpoint = &CheckpointPin{Seq: 7, HeadHash: strings.Repeat("b", 64)}
		if _, err := Verify(e.exp, e.opts); !errors.Is(err, ErrRollback) {
			t.Fatal(err)
		}
	})
	t.Run("pins on an export without checkpoints fail", func(t *testing.T) {
		e := v2Env(t)
		e.exp.Checkpoints = nil
		e.opts.MinSeq = u64(1)
		if _, err := Verify(e.exp, e.opts); !errors.Is(err, ErrRollback) {
			t.Fatal(err)
		}
	})
	t.Run("a satisfied pin is reported as pinned", func(t *testing.T) {
		e := v2Env(t)
		e.opts.MinSeq = u64(7)
		res, err := Verify(e.exp, e.opts)
		if err != nil || !res.Pinned {
			t.Fatalf("%v %+v", err, res)
		}
	})
}

func TestCheckpointCountCapBeforeX509(t *testing.T) {
	e := v2Env(t)
	// more checkpoints than records: refused before any certificate is parsed (garbage PEM would otherwise error differently)
	junk := Checkpoint{Version: 2}
	for len(e.exp.Checkpoints) <= len(e.exp.Records) {
		e.exp.Checkpoints = append(e.exp.Checkpoints, junk)
	}
	_, err := Verify(e.exp, e.opts)
	if !errors.Is(err, ErrTooMany) {
		t.Fatalf("want ErrTooMany, got %v", err)
	}
}

func TestParseExpectedID(t *testing.T) {
	ok := []string{gwID, "spiffe://vtcp.local/a"}
	bad := []string{"", "spiffe://vtcp.local", "spiffe://vtcp.local/", gwID + "/", "spiffe://vtcp.local/ns/../sa/x", "spiffe://vtcp.local/./x",
		"spiffe://vtcp.local//x", gwID + "?x=1", gwID + "#frag", "spiffe://VTCP.local/ns/x", "spiffe://u@vtcp.local/x", "spiffe://vtcp.local:80/x",
		"https://vtcp.local/x", gwID + "\n", " " + gwID, "spiffe://vtcp.local/%2e%2e/x", "spiffe://vtcp.local/..", "spiffe://vtcp.local/."}
	for _, s := range ok {
		if _, err := ParseExpectedID(s); err != nil {
			t.Errorf("%q rejected: %v", s, err)
		}
	}
	for _, s := range bad {
		if _, err := ParseExpectedID(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	e := v2Env(t)
	e.opts.ExpectedID = gwID + "/"
	if _, err := Verify(e.exp, e.opts); err == nil {
		t.Fatal("Verify accepted a non-normalized expected ID")
	}
}

func TestAnchorRoundTrip(t *testing.T) {
	e := v2Env(t)
	res, _ := Verify(e.exp, e.opts)
	raw := `{"format":"` + AnchorFormat + `","seq":10,"head_hash":"` + res.Anchor.HeadHash + `","created_at":"` + res.Anchor.CreatedAt + `","spiffe_id":"` + gwID + `"}`
	a, err := ReadAnchor(strings.NewReader(raw))
	if err != nil || *a != *res.Anchor {
		t.Fatalf("%v %+v", err, a)
	}
	for _, bad := range []string{strings.Replace(raw, `"seq":10,`, `"seq":10,"seq":9,`, 1), strings.Replace(raw, `"format"`, `"x":1,"format"`, 1),
		strings.Replace(raw, AnchorFormat, "other", 1), strings.Replace(raw, res.Anchor.HeadHash, "zz", 1), raw + "{}", `{}`} {
		if _, err := ReadAnchor(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestMinSeqZeroIsNotAPin(t *testing.T) {
	e := v2Env(t)
	e.opts.MinSeq = u64(0)
	res, err := Verify(e.exp, e.opts)
	if err != nil || res.Pinned {
		t.Fatalf("min-seq 0 must not count as a pin: %v %+v", err, res)
	}
	e.exp.Checkpoints = nil // a zero pin must not even complain about missing checkpoints
	if _, err := Verify(e.exp, e.opts); err != nil {
		t.Fatal(err)
	}
}

func TestExtendedCheckpointPin(t *testing.T) {
	e := v2Env(t)
	cp := e.exp.Checkpoints[1]
	full := func(seq uint64, hash, at, id string) string {
		s := strconvU(seq) + ":" + hash
		if at != "" || id != "" {
			s += ":" + at
		}
		if id != "" {
			s += ":" + id
		}
		return s
	}
	ok := []string{full(cp.Seq, cp.HeadHash, "", ""), full(cp.Seq, cp.HeadHash, cp.CreatedAt, ""), full(cp.Seq, cp.HeadHash, cp.CreatedAt, gwID), full(cp.Seq, cp.HeadHash, "", gwID)}
	for _, s := range ok {
		p, err := ParseCheckpointPin(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		e.opts.ExpectCheckpoint = &p
		if res, err := Verify(e.exp, e.opts); err != nil || !res.Pinned {
			t.Fatalf("%s: %v", s, err)
		}
	}
	other := time.Now().UTC().Format(TimeFormat)
	mismatch := []string{full(cp.Seq, cp.HeadHash, other, ""), full(cp.Seq, cp.HeadHash, cp.CreatedAt, "spiffe://vtcp.local/ns/x/sa/y"), full(cp.Seq, cp.HeadHash, "", "spiffe://vtcp.local/ns/x/sa/y")}
	for _, s := range mismatch {
		p, err := ParseCheckpointPin(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		e.opts.ExpectCheckpoint = &p
		if _, err := Verify(e.exp, e.opts); !errors.Is(err, ErrRollback) {
			t.Fatalf("%s: want ErrRollback, got %v", s, err)
		}
	}
	for _, s := range []string{"", "x", "7", "7:abc", "7:" + cp.HeadHash + ":", "7:" + cp.HeadHash + "x", "7:" + cp.HeadHash + ":2026-01-01",
		"7:" + cp.HeadHash + ":" + cp.CreatedAt + "x", "07:" + cp.HeadHash, "7:" + cp.HeadHash + ":" + cp.CreatedAt + ":" + gwID + "/",
		"7:" + cp.HeadHash + "::", "7:" + strings.ToUpper(cp.HeadHash)} {
		if _, err := ParseCheckpointPin(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func strconvU(n uint64) string { return strings.TrimSpace(fmtU(n)) }

func fmtU(n uint64) string { return fmt.Sprintf("%d", n) }
