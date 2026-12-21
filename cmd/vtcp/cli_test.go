package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auditcp"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

const gwID = "spiffe://vtcp.local/ns/vtcp-system/sa/vtcp-gateway"

type pki struct {
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
}

func newPKI(t *testing.T, name string) *pki {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-48 * time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &pki{ca: c, caKey: k}
}

func (p *pki) bundle() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw}))
}

func (p *pki) leaf(t *testing.T, id string, nb, na time.Time) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(id)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: nb, NotAfter: na, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, URIs: []*url.URL{u}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.ca, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return k, c
}

func records(t *testing.T, n int) []ooc.AuditRecord {
	t.Helper()
	var out []ooc.AuditRecord
	prev := ooc.GenesisPrevHash
	base := time.Now().Add(-10 * time.Minute)
	for i := 0; i < n; i++ {
		r := ooc.AuditRecord{Seq: i, Timestamp: base.Add(time.Duration(i) * time.Second).UTC().Format(time.RFC3339Nano), PrevHash: prev, TxID: "t", StepK: i,
			SpiffeID: "spiffe://vtcp.local/ns/a/sa/b", ActorChain: []string{"spiffe://vtcp.local/ns/a/sa/b"}, Audience: gwID, ToolName: "k8s_scale",
			ReversibilityClass: ooc.ReversibilityCompensable, Outcome: ooc.OutcomeCommitted}
		r.Hash, _ = ooc.ComputeAuditHash(r)
		prev = r.Hash
		out = append(out, r)
	}
	return out
}

type fixture struct {
	dir, export, bundle string
	p                   *pki
}

func setup(t *testing.T, mutate func(*auditcp.Export)) fixture {
	t.Helper()
	p := newPKI(t, "root")
	k, c := p.leaf(t, gwID, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	recs := records(t, 6)
	cp, err := auditcp.Sign(k, []*x509.Certificate{c}, 3, recs[3].Hash, time.Now().Add(-5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	e := &auditcp.Export{Records: recs, Checkpoints: []auditcp.Checkpoint{cp}, TrustBundlePEM: p.bundle()}
	if mutate != nil {
		mutate(e)
	}
	raw, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	f := fixture{dir: dir, export: filepath.Join(dir, "export.json"), bundle: filepath.Join(dir, "bundle.pem"), p: p}
	if err := os.WriteFile(f.export, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.bundle, []byte(p.bundle()), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, Streams{Out: &out, Err: &errb, Getenv: func(string) string { return "" }})
	return code, out.String(), errb.String()
}

func TestVersionAndUsage(t *testing.T) {
	if code, out, _ := runCLI("version"); code != 0 || !strings.HasPrefix(out, "vtcp ") {
		t.Fatalf("version: %d %q", code, out)
	}
	for _, args := range [][]string{{}, {"nope"}, {"audit"}, {"audit", "nope"}, {"approvals"}, {"approve"}, {"approve", "id"},
		{"audit", "verify"}, {"audit", "verify", "f.json"}, {"audit", "export"}, {"audit", "verify", "--bogus"}} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Fatalf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestAuditVerifyCLI(t *testing.T) {
	f := setup(t, nil)
	base := func(extra ...string) []string {
		return append([]string{"audit", "verify", f.export, "--trust-bundle", f.bundle, "--expect-spiffe-id", gwID}, extra...)
	}
	code, out, errs := runCLI(base()...)
	if code != 0 || !strings.Contains(out, "OK chain: 6") || !strings.Contains(out, "unsigned tail: 2 record(s) from seq 4") {
		t.Fatalf("valid export: %d\n%s\n%s", code, out, errs)
	}
	if code, _, errs := runCLI(base("--require-signed-tail")...); code != 1 || !strings.Contains(errs, "FAIL") || !strings.Contains(errs, "unsigned tail") {
		t.Fatalf("require-signed-tail: %d %s", code, errs)
	}
	// flags after the positional file work too
	if code, _, _ := runCLI("audit", "verify", "--trust-bundle", f.bundle, "--expect-spiffe-id", gwID, f.export); code != 0 {
		t.Fatalf("flags before file: %d", code)
	}
	if code, _, errs := runCLI("audit", "verify", f.export, "--trust-bundle", f.bundle, "--expect-spiffe-id", "spiffe://vtcp.local/ns/x/sa/y"); code != 1 || !strings.Contains(errs, "expected gateway identity") {
		t.Fatalf("wrong id: %d %s", code, errs)
	}
	// foreign trust bundle
	other := filepath.Join(f.dir, "other.pem")
	if err := os.WriteFile(other, []byte(newPKI(t, "evil").bundle()), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI("audit", "verify", f.export, "--trust-bundle", other, "--expect-spiffe-id", gwID); code != 1 || !strings.Contains(errs, "trust bundle") {
		t.Fatalf("foreign bundle: %d %s", code, errs)
	}
	// missing or garbage bundle / export
	if code, _, _ := runCLI("audit", "verify", f.export, "--trust-bundle", filepath.Join(f.dir, "none"), "--expect-spiffe-id", gwID); code != 1 {
		t.Fatalf("missing bundle: %d", code)
	}
	if code, _, _ := runCLI("audit", "verify", filepath.Join(f.dir, "none"), "--trust-bundle", f.bundle, "--expect-spiffe-id", gwID); code != 1 {
		t.Fatalf("missing export: %d", code)
	}
}

func TestAuditVerifyCLITampered(t *testing.T) {
	cases := map[string]func(*auditcp.Export){
		"one modified record":   func(e *auditcp.Export) { e.Records[1].ToolName = "k8s_delete" },
		"reordered records":     func(e *auditcp.Export) { e.Records[1], e.Records[2] = e.Records[2], e.Records[1] },
		"deleted record":        func(e *auditcp.Export) { e.Records = append(e.Records[:2:2], e.Records[3:]...) },
		"truncated before cp":   func(e *auditcp.Export) { e.Records = e.Records[:3] },
		"forged checkpoint sig": func(e *auditcp.Export) { e.Checkpoints[0].Sig[0] ^= 1 },
		"embedded foreign CA is not trusted": func(e *auditcp.Export) {
			// attacker re-signs with its own CA and embeds that CA as "trust bundle": verify must still use the file
			p := newPKI(t, "attacker")
			k, c := p.leaf(t, gwID, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
			cp, err := auditcp.Sign(k, []*x509.Certificate{c}, 3, e.Records[3].Hash, time.Now().Add(-5*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			e.Checkpoints, e.TrustBundlePEM = []auditcp.Checkpoint{cp}, p.bundle()
		},
		"expired signer": func(e *auditcp.Export) {}, // replaced below by a really expired leaf under the fixture CA
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := setup(t, mut)
			if name == "expired signer" { // rebuild with a really expired leaf under the fixture's CA
				k, c := f.p.leaf(t, gwID, time.Now().Add(-3*time.Hour), time.Now().Add(-2*time.Hour))
				raw, _ := os.ReadFile(f.export)
				e, err := auditcp.ReadExport(bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				e.Checkpoints[0], err = auditcp.Sign(k, []*x509.Certificate{c}, 3, e.Records[3].Hash, time.Now().Add(-time.Minute))
				if err != nil {
					t.Fatal(err)
				}
				raw, _ = e.Marshal()
				_ = os.WriteFile(f.export, raw, 0o600)
			}
			code, _, errs := runCLI("audit", "verify", f.export, "--trust-bundle", f.bundle, "--expect-spiffe-id", gwID)
			if code != 1 || !strings.Contains(errs, "FAIL:") {
				t.Fatalf("exit %d, stderr %q", code, errs)
			}
		})
	}
	t.Run("one flipped byte in the file", func(t *testing.T) {
		f := setup(t, nil)
		raw, _ := os.ReadFile(f.export)
		i := bytes.Index(raw, []byte(`"k8s_scale"`))
		raw[i+5] ^= 0x01
		_ = os.WriteFile(f.export, raw, 0o600)
		if code, _, errs := runCLI("audit", "verify", f.export, "--trust-bundle", f.bundle, "--expect-spiffe-id", gwID); code != 1 {
			t.Fatalf("exit %d %s", code, errs)
		}
	})
	t.Run("duplicate key in file", func(t *testing.T) {
		f := setup(t, nil)
		raw, _ := os.ReadFile(f.export)
		raw = bytes.Replace(raw, []byte(`"seq": 0,`), []byte(`"seq": 0, "seq": 0,`), 1)
		_ = os.WriteFile(f.export, raw, 0o600)
		if code, _, errs := runCLI("audit", "verify", f.export, "--trust-bundle", f.bundle, "--expect-spiffe-id", gwID); code != 1 || !strings.Contains(errs, "duplicate") {
			t.Fatalf("exit %d %s", code, errs)
		}
	})
}

type signerFix struct {
	p *pki
	k *ecdsa.PrivateKey
	c *x509.Certificate
}

func newSignerFix(t *testing.T) signerFix {
	p := newPKI(t, "root")
	k, c := p.leaf(t, gwID, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	return signerFix{p, k, c}
}

func (sf signerFix) export(t *testing.T, rollBack bool) fixture {
	t.Helper()
	p, k, c := sf.p, sf.k, sf.c
	recs := records(t, 9)
	var cps []auditcp.Checkpoint
	prev := auditcp.ZeroDigest
	for i, seq := range []int{2, 5} {
		cp, err := auditcp.SignV2(k, []*x509.Certificate{c}, uint64(seq), recs[seq].Hash, time.Now().Add(-time.Duration(8-i)*time.Minute), prev)
		if err != nil {
			t.Fatal(err)
		}
		prev, _ = auditcp.Digest(cp)
		cps = append(cps, cp)
	}
	if rollBack {
		cps, recs = cps[:1], recs[:3]
	}
	raw, _ := (&auditcp.Export{Records: recs, Checkpoints: cps}).Marshal()
	dir := t.TempDir()
	f := fixture{dir: dir, export: filepath.Join(dir, "e.json"), bundle: filepath.Join(dir, "b.pem"), p: p}
	_ = os.WriteFile(f.export, raw, 0o600)
	_ = os.WriteFile(f.bundle, []byte(p.bundle()), 0o600)
	return f
}

func TestAnchorAndRollbackPinsCLI(t *testing.T) {
	sf := newSignerFix(t)
	good := sf.export(t, false)
	anchor := filepath.Join(good.dir, "anchor.json")
	args := func(f fixture, extra ...string) []string {
		return append([]string{"audit", "verify", f.export, "--trust-bundle", f.bundle, "--expect-spiffe-id", gwID}, extra...)
	}
	code, out, errs := runCLI(args(good, "--anchor-out", anchor)...)
	if code != 0 || !strings.Contains(out, "anchor seq=5 head_hash=") || !strings.Contains(out, "WARNING no anchor: rollback not detectable") || !strings.Contains(out, "anchor written") {
		t.Fatalf("first run: %d\n%s\n%s", code, out, errs)
	}
	if code, out, errs = runCLI(args(good, "--anchor-in", anchor)...); code != 0 || !strings.Contains(out, "OK anchored") || strings.Contains(out, "WARNING no anchor") {
		t.Fatalf("anchored run: %d\n%s\n%s", code, out, errs)
	}
	// the rolled-back export (same CA, same key) is a valid shorter chain
	rolled := sf.export(t, true)
	if code, out, _ = runCLI(args(rolled)...); code != 0 || !strings.Contains(out, "WARNING no anchor: rollback not detectable") {
		t.Fatalf("unpinned rollback passes with a warning: %d %s", code, out)
	}
	// pins taken from the genuine export are checked against the rolled-back one
	for _, pin := range [][]string{{"--min-seq", "5"}, {"--min-created-at", time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)}} {
		if code, _, errs := runCLI(args(rolled, pin...)...); code != 1 || !strings.Contains(errs, "rollback") {
			t.Fatalf("pin %v: %d %s", pin, code, errs)
		}
	}
	if code, _, errs := runCLI(args(rolled, "--expect-checkpoint", "5:"+strings.Repeat("c", 64))...); code != 1 || !strings.Contains(errs, "rollback") {
		t.Fatalf("expect-checkpoint: %d %s", code, errs)
	}
	// anchor from another identity / garbage anchor / bad pins
	bad := filepath.Join(good.dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"format":"x"}`), 0o600)
	if code, _, _ := runCLI(args(good, "--anchor-in", bad)...); code != 1 {
		t.Fatalf("bad anchor: %d", code)
	}
	for _, extra := range [][]string{{"--expect-checkpoint", "nope"}, {"--min-created-at", "yesterday"}, {"--min-seq", "-5"}, {"--min-seq", "0"}, {"--expect-checkpoint", "5:" + strings.Repeat("a", 64) + ":bad"}} {
		if code, _, _ := runCLI(args(good, extra...)...); code != 2 {
			t.Fatalf("%v: %d", extra, code)
		}
	}
	// the rolled-back export must not satisfy the anchor taken from the genuine one
	rb := sf.export(t, true)
	if code, _, errs := runCLI(args(rb, "--anchor-in", anchor)...); code != 1 {
		t.Fatalf("anchor-in vs rolled back: %d %s", code, errs)
	}
}

func TestExpectedIDNormalizationCLI(t *testing.T) {
	f := setup(t, nil)
	for _, id := range []string{gwID + "/", "spiffe://vtcp.local/ns/../x", gwID + "?a=b", gwID + "#f", "spiffe://vtcp.local/./x"} {
		if code, _, _ := runCLI("audit", "verify", f.export, "--trust-bundle", f.bundle, "--expect-spiffe-id", id); code != 2 {
			t.Fatalf("%q: exit %d", id, code)
		}
	}
}

func TestMinSeqZeroMessageAndExtendedPinCLI(t *testing.T) {
	sf := newSignerFix(t)
	f := sf.export(t, false)
	base := []string{"audit", "verify", f.export, "--trust-bundle", f.bundle, "--expect-spiffe-id", gwID}
	if code, _, errs := runCLI(append(base, "--min-seq", "0")...); code != 2 || !strings.Contains(errs, "meaningless pin") {
		t.Fatalf("min-seq 0: %d %s", code, errs)
	}
	_, out, _ := runCLI(base...)
	var seq, hash, at string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "anchor seq=") {
			fs := strings.Fields(l)
			seq, hash, at = strings.TrimPrefix(fs[1], "seq="), strings.TrimPrefix(fs[2], "head_hash="), strings.TrimPrefix(fs[3], "created_at=")
		}
	}
	if seq == "" {
		t.Fatalf("no anchor line in %s", out)
	}
	for _, pin := range []string{seq + ":" + hash, seq + ":" + hash + ":" + at, seq + ":" + hash + ":" + at + ":" + gwID} {
		if code, o, errs := runCLI(append(base, "--expect-checkpoint", pin)...); code != 0 || !strings.Contains(o, "OK anchored") {
			t.Fatalf("%s: %d %s %s", pin, code, o, errs)
		}
	}
	for _, pin := range []string{seq + ":" + hash + ":2020-01-01T00:00:00.000000Z", seq + ":" + hash + ":" + at + ":spiffe://vtcp.local/ns/x/sa/y"} {
		if code, _, errs := runCLI(append(base, "--expect-checkpoint", pin)...); code != 1 || !strings.Contains(errs, "rollback") {
			t.Fatalf("%s: %d %s", pin, code, errs)
		}
	}
}
