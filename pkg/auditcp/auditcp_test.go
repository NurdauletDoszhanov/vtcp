package auditcp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

const gwID = "spiffe://vtcp.local/ns/vtcp-system/sa/vtcp-gateway"

// ---- real PKI (no mocks): a CA, optional intermediate CA, and SVID-like leaves ----

type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newCA(t *testing.T, parent *ca, name string, notBefore, notAfter time.Time) *ca {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: notBefore, NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	signer, signKey := tpl, crypto.Signer(key)
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{cert: c, key: key}
}

func (c *ca) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

type leaf struct {
	key   crypto.Signer
	chain []*x509.Certificate
}

func genKey(t *testing.T, kind string) (crypto.Signer, crypto.PublicKey) {
	t.Helper()
	switch kind {
	case "p384":
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		return k, &k.PublicKey
	case "ed25519":
		pub, k, _ := ed25519.GenerateKey(rand.Reader)
		return k, pub
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k, &k.PublicKey
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return k, &k.PublicKey
}

type leafOpts struct {
	id        string
	kind      string
	nb, na    time.Time
	isCA      bool
	noDigSig  bool
	extraDNS  string
	issuerCAs []*ca // intermediates between the signing CA and the leaf are appended to chain
}

func (c *ca) leaf(t *testing.T, o leafOpts) leaf {
	t.Helper()
	key, pub := genKey(t, o.kind)
	u, _ := url.Parse(o.id)
	ku := x509.KeyUsageDigitalSignature
	if o.noDigSig {
		ku = x509.KeyUsageKeyEncipherment
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: o.nb, NotAfter: o.na, KeyUsage: ku,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, URIs: []*url.URL{u}, IsCA: o.isCA, BasicConstraintsValid: true}
	if o.extraDNS != "" {
		tpl.DNSNames = []string{o.extraDNS}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, pub, c.key)
	if err != nil {
		t.Fatal(err)
	}
	lc, _ := x509.ParseCertificate(der)
	return leaf{key: key, chain: []*x509.Certificate{lc}}
}

func okLeaf(id string) leafOpts {
	return leafOpts{id: id, nb: time.Now().Add(-time.Hour), na: time.Now().Add(time.Hour)}
}

// ---- chain + export builder ----

func buildRecords(t *testing.T, n int, base time.Time) []ooc.AuditRecord {
	t.Helper()
	recs := make([]ooc.AuditRecord, 0, n)
	prev := ooc.GenesisPrevHash
	for i := 0; i < n; i++ {
		r := ooc.AuditRecord{Seq: i, Timestamp: base.Add(time.Duration(i) * time.Second).UTC().Format(time.RFC3339Nano), PrevHash: prev,
			TxID: "tx-1", StepK: i, SpiffeID: "spiffe://vtcp.local/ns/vtcp/sa/agent", ActorChain: []string{"spiffe://vtcp.local/ns/vtcp/sa/agent"},
			Audience: gwID, ToolName: "k8s_scale", ReversibilityClass: ooc.ReversibilityCompensable, PreMu: 0.5, PostMu: 0.4, Outcome: ooc.OutcomeCommitted}
		h, err := ooc.ComputeAuditHash(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Hash, prev = h, h
		recs = append(recs, r)
	}
	return recs
}

func rehash(t *testing.T, recs []ooc.AuditRecord) {
	t.Helper()
	prev := ooc.GenesisPrevHash
	for i := range recs {
		recs[i].Seq, recs[i].PrevHash = i, prev
		h, err := ooc.ComputeAuditHash(recs[i])
		if err != nil {
			t.Fatal(err)
		}
		recs[i].Hash, prev = h, h
	}
}

type env struct {
	ca     *ca
	signer leaf
	exp    *Export
	opts   Options
	base   time.Time
}

// newEnv: 10 records, checkpoints at seq 3 and 7 (tail = records 8,9).
func newEnv(t *testing.T) *env {
	t.Helper()
	root := newCA(t, nil, "root", time.Now().Add(-24*time.Hour), time.Now().Add(24*time.Hour))
	l := root.leaf(t, okLeaf(gwID))
	base := time.Now().Add(-30 * time.Minute)
	recs := buildRecords(t, 10, base)
	e := &env{ca: root, signer: l, base: base}
	var cps []Checkpoint
	for _, seq := range []int{3, 7} {
		cp, err := Sign(l.key, l.chain, uint64(seq), recs[seq].Hash, base.Add(time.Duration(seq)*time.Second+time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		cps = append(cps, cp)
	}
	e.exp = &Export{Format: ExportFormat, Records: recs, Checkpoints: cps}
	e.opts = Options{Roots: root.pool(), ExpectedID: gwID}
	return e
}

func clone(t *testing.T, e *Export) *Export {
	t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var out Export
	if err := DecodeStrict(raw, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestVerifyValid(t *testing.T) {
	e := newEnv(t)
	res, err := Verify(e.exp, e.opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 10 || res.Checkpoints != 2 || res.LastCheckpointSeq != 7 || res.UnsignedTail != 2 || res.UnsignedTailFrom != 8 {
		t.Fatalf("result %+v", res)
	}
}

func TestVerifyKeyTypesAndIntermediate(t *testing.T) {
	root := newCA(t, nil, "root", time.Now().Add(-24*time.Hour), time.Now().Add(24*time.Hour))
	recs := buildRecords(t, 3, time.Now().Add(-time.Minute))
	for _, kind := range []string{"p256", "p384", "ed25519", "rsa"} {
		t.Run(kind, func(t *testing.T) {
			o := okLeaf(gwID)
			o.kind = kind
			l := root.leaf(t, o)
			cp, err := Sign(l.key, l.chain, 2, recs[2].Hash, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(&Export{Format: ExportFormat, Records: recs, Checkpoints: []Checkpoint{cp}}, Options{Roots: root.pool(), ExpectedID: gwID, RequireSignedTail: true}); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("intermediate", func(t *testing.T) {
		inter := newCA(t, root, "inter", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		l := inter.leaf(t, okLeaf(gwID))
		cp, err := Sign(l.key, append(l.chain, inter.cert), 2, recs[2].Hash, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		exp := &Export{Format: ExportFormat, Records: recs, Checkpoints: []Checkpoint{cp}}
		if _, err := Verify(exp, Options{Roots: root.pool(), ExpectedID: gwID}); err != nil {
			t.Fatal(err)
		}
		// the same chain without the intermediate must not verify (and the root is never taken from the export)
		cp.IntermediatesPEM = ""
		if _, err := Verify(&Export{Format: ExportFormat, Records: recs, Checkpoints: []Checkpoint{cp}}, Options{Roots: root.pool(), ExpectedID: gwID}); !errors.Is(err, ErrCheckpoint) {
			t.Fatalf("missing intermediate: %v", err)
		}
	})
}

func TestVerifyTamper(t *testing.T) {
	type tc struct {
		name   string
		want   error // sentinel, nil = ok
		mut    func(t *testing.T, e *env)
		needIn string // substring of the reason
	}
	other := newCA(t, nil, "attacker-root", time.Now().Add(-24*time.Hour), time.Now().Add(24*time.Hour))
	cases := []tc{
		{name: "modified record field", want: ErrChain, mut: func(t *testing.T, e *env) { e.exp.Records[4].ToolName = "k8s_delete" }},
		{name: "modified record hash recomputed for that record only", want: ErrChain, mut: func(t *testing.T, e *env) {
			e.exp.Records[4].ToolName = "k8s_delete"
			e.exp.Records[4].Hash, _ = ooc.ComputeAuditHash(e.exp.Records[4])
		}},
		{name: "whole chain rewritten consistently (checkpoint head differs)", want: ErrCheckpoint, needIn: "head_hash", mut: func(t *testing.T, e *env) {
			e.exp.Records[2].Outcome = ooc.OutcomeAborted
			rehash(t, e.exp.Records)
		}},
		{name: "rewritten only in the unsigned tail is not hidden but flagged", want: nil, mut: func(t *testing.T, e *env) {
			e.exp.Records[9].Outcome = ooc.OutcomeAborted
			e.exp.Records[9].Hash, _ = ooc.ComputeAuditHash(e.exp.Records[9])
		}},
		{name: "deleted record", want: ErrChain, mut: func(t *testing.T, e *env) {
			e.exp.Records = append(e.exp.Records[:5:5], e.exp.Records[6:]...)
		}},
		{name: "reordered records", want: ErrChain, mut: func(t *testing.T, e *env) {
			e.exp.Records[4], e.exp.Records[5] = e.exp.Records[5], e.exp.Records[4]
		}},
		{name: "inserted record (rehashed forgery)", want: ErrChain, mut: func(t *testing.T, e *env) {
			forged := e.exp.Records[4]
			forged.ToolName = "k8s_evil"
			e.exp.Records = append(e.exp.Records[:5:5], append([]ooc.AuditRecord{forged}, e.exp.Records[5:]...)...)
		}},
		{name: "inserted record with consistent rewritten chain", want: ErrCheckpoint, mut: func(t *testing.T, e *env) {
			forged := e.exp.Records[4]
			forged.ToolName = "k8s_evil"
			e.exp.Records = append(e.exp.Records[:5:5], append([]ooc.AuditRecord{forged}, e.exp.Records[5:]...)...)
			rehash(t, e.exp.Records)
		}},
		{name: "truncated below the last checkpoint", want: ErrCheckpoint, needIn: "truncated", mut: func(t *testing.T, e *env) { e.exp.Records = e.exp.Records[:6] }},
		{name: "forged checkpoint signed by attacker CA", want: ErrCheckpoint, needIn: "trust bundle", mut: func(t *testing.T, e *env) {
			l := other.leaf(t, okLeaf(gwID))
			cp, err := Sign(l.key, l.chain, 9, e.exp.Records[9].Hash, e.base.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "forged checkpoint: seq changed after signing", want: ErrCheckpoint, needIn: "signature", mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints[1].Seq = 8
			e.exp.Checkpoints[1].HeadHash = e.exp.Records[8].Hash
		}},
		{name: "forged checkpoint: created_at changed", want: ErrCheckpoint, needIn: "signature", mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints[1].CreatedAt = e.base.Add(10 * time.Minute).UTC().Format(TimeFormat)
		}},
		{name: "forged checkpoint: garbage signature", want: ErrCheckpoint, needIn: "signature", mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints[1].Sig[3] ^= 0xff
		}},
		{name: "forged checkpoint: version changed", want: ErrCheckpoint, needIn: "version", mut: func(t *testing.T, e *env) { e.exp.Checkpoints[1].Version = 2 }},
		{name: "forged checkpoint: alg downgrade", want: ErrCheckpoint, needIn: "alg", mut: func(t *testing.T, e *env) { e.exp.Checkpoints[1].Alg = AlgEd25519 }},
		{name: "forged checkpoint: signer field points at someone else", want: ErrCheckpoint, needIn: "expected gateway", mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints[1].SpiffeID = "spiffe://vtcp.local/ns/x/sa/y"
		}},
		{name: "forged checkpoint: head_hash of another record, resigned by real key is impossible; wrong hash fails", want: ErrCheckpoint, mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints[1].HeadHash = e.exp.Records[6].Hash
		}},
		{name: "checkpoint properly signed over a hash not in the chain", want: ErrCheckpoint, needIn: "head_hash", mut: func(t *testing.T, e *env) {
			cp, err := Sign(e.signer.key, e.signer.chain, 9, strings.Repeat("a", 64), e.base.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "replayed checkpoint (duplicate)", want: ErrCheckpoint, needIn: "replayed", mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints = append(e.exp.Checkpoints, e.exp.Checkpoints[1])
		}},
		{name: "checkpoints reordered", want: ErrCheckpoint, needIn: "replayed or reordered", mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints[0], e.exp.Checkpoints[1] = e.exp.Checkpoints[1], e.exp.Checkpoints[0]
		}},
		{name: "old checkpoint replayed after a newer one", want: ErrCheckpoint, needIn: "replayed", mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints = append(e.exp.Checkpoints, e.exp.Checkpoints[0])
		}},
		{name: "wrong trust domain: other identity signs", want: ErrCheckpoint, needIn: "expected gateway", mut: func(t *testing.T, e *env) {
			l := e.ca.leaf(t, okLeaf("spiffe://evil.example/ns/vtcp-system/sa/vtcp-gateway"))
			cp, err := Sign(l.key, l.chain, 9, e.exp.Records[9].Hash, e.base.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "wrong trust domain: verifier expects another domain", want: ErrCheckpoint, needIn: "expected gateway", mut: func(t *testing.T, e *env) {
			e.opts.ExpectedID = "spiffe://other.local/ns/vtcp-system/sa/vtcp-gateway"
		}},
		{name: "foreign trust bundle", want: ErrCheckpoint, needIn: "trust bundle", mut: func(t *testing.T, e *env) { e.opts.Roots = other.pool() }},
		{name: "cert expired at created_at", want: ErrCheckpoint, needIn: "trust bundle", mut: func(t *testing.T, e *env) {
			o := okLeaf(gwID)
			o.nb, o.na = time.Now().Add(-3*time.Hour), time.Now().Add(-2*time.Hour)
			l := e.ca.leaf(t, o)
			cp, err := Sign(l.key, l.chain, 9, e.exp.Records[9].Hash, time.Now().Add(-time.Minute)) // signed after expiry
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "cert not yet valid at created_at", want: ErrCheckpoint, needIn: "trust bundle", mut: func(t *testing.T, e *env) {
			o := okLeaf(gwID)
			o.nb, o.na = time.Now().Add(30*time.Minute), time.Now().Add(2*time.Hour)
			l := e.ca.leaf(t, o)
			cp, err := Sign(l.key, l.chain, 9, e.exp.Records[9].Hash, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "cert rotated since: expired now but valid at created_at is accepted", want: nil, mut: func(t *testing.T, e *env) {
			o := okLeaf(gwID)
			o.nb, o.na = time.Now().Add(-3*time.Hour), time.Now().Add(-2*time.Hour)
			l := e.ca.leaf(t, o)
			// replace both checkpoints by ones signed inside that old validity; records dated then
			recs := buildRecords(t, 10, time.Now().Add(-170*time.Minute))
			cp, err := Sign(l.key, l.chain, 7, recs[7].Hash, time.Now().Add(-165*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Records, e.exp.Checkpoints = recs, []Checkpoint{cp}
		}},
		{name: "future dated checkpoint", want: ErrCheckpoint, needIn: "future", mut: func(t *testing.T, e *env) {
			cp, err := Sign(e.signer.key, e.signer.chain, 9, e.exp.Records[9].Hash, time.Now().Add(30*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "checkpoint dated before the record it covers", want: ErrCheckpoint, needIn: "before the record", mut: func(t *testing.T, e *env) {
			cp, err := Sign(e.signer.key, e.signer.chain, 9, e.exp.Records[9].Hash, e.base) // record 9 is base+9s
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "CA certificate used as signer", want: ErrCheckpoint, mut: func(t *testing.T, e *env) {
			o := okLeaf(gwID)
			o.isCA = true
			l := e.ca.leaf(t, o)
			cp, err := Sign(l.key, l.chain, 9, e.exp.Records[9].Hash, e.base.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "signer cert without digitalSignature", want: ErrCheckpoint, mut: func(t *testing.T, e *env) {
			o := okLeaf(gwID)
			o.noDigSig = true
			l := e.ca.leaf(t, o)
			cp, err := Sign(l.key, l.chain, 9, e.exp.Records[9].Hash, e.base.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "signer cert with extra DNS SAN", want: ErrCheckpoint, needIn: "URI SAN", mut: func(t *testing.T, e *env) {
			o := okLeaf(gwID)
			o.extraDNS = "evil.example"
			l := e.ca.leaf(t, o)
			cp, err := Sign(l.key, l.chain, 9, e.exp.Records[9].Hash, e.base.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			e.exp.Checkpoints = append(e.exp.Checkpoints, cp)
		}},
		{name: "leaf swapped for another valid SVID (key mismatch)", want: ErrCheckpoint, needIn: "signature", mut: func(t *testing.T, e *env) {
			l2 := e.ca.leaf(t, okLeaf(gwID))
			e.exp.Checkpoints[1].LeafCertPEM = certPEM(l2.chain[0])
		}},
		{name: "non-canonical created_at", want: ErrCheckpoint, needIn: "canonical", mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints[1].CreatedAt = strings.Replace(e.exp.Checkpoints[1].CreatedAt, "Z", "+00:00", 1)
		}},
		{name: "unsigned tail is reported, not an error", want: nil, mut: func(t *testing.T, e *env) {}},
		{name: "no checkpoints at all: whole chain is unsigned tail", want: nil, mut: func(t *testing.T, e *env) { e.exp.Checkpoints = nil }},
		{name: "require-signed-tail with tail", want: ErrUnsignedTail, mut: func(t *testing.T, e *env) { e.opts.RequireSignedTail = true }},
		{name: "require-signed-tail with no checkpoints", want: ErrUnsignedTail, mut: func(t *testing.T, e *env) {
			e.exp.Checkpoints, e.opts.RequireSignedTail = nil, true
		}},
		{name: "require-signed-tail satisfied when last record is checkpointed", want: nil, mut: func(t *testing.T, e *env) {
			e.exp.Records = e.exp.Records[:8]
			e.opts.RequireSignedTail = true
		}},
		{name: "empty export", want: ErrChain, mut: func(t *testing.T, e *env) { e.exp.Records, e.exp.Checkpoints = nil, nil }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.exp = clone(t, e.exp)
			c.mut(t, e)
			_, err := Verify(e.exp, e.opts)
			switch {
			case c.want == nil && err != nil:
				t.Fatalf("expected success, got %v", err)
			case c.want != nil && !errors.Is(err, c.want):
				t.Fatalf("want %v, got %v", c.want, err)
			case err != nil && c.needIn != "" && !strings.Contains(err.Error(), c.needIn):
				t.Fatalf("reason %q lacks %q", err, c.needIn)
			}
		})
	}
}

func TestUnsignedTailRewriteIsNotDetectedButRequireSignedTailRejects(t *testing.T) {
	e := newEnv(t)
	e.exp.Records[9].Outcome = ooc.OutcomeAborted
	e.exp.Records[9].Hash, _ = ooc.ComputeAuditHash(e.exp.Records[9])
	res, err := Verify(e.exp, e.opts)
	if err != nil || res.UnsignedTail != 2 {
		t.Fatalf("tail rewrite is by-design undetectable without a later checkpoint: %v %+v", err, res)
	}
	e.opts.RequireSignedTail = true
	if _, err := Verify(e.exp, e.opts); !errors.Is(err, ErrUnsignedTail) {
		t.Fatalf("got %v", err)
	}
}

func TestSignRejectsMismatchedKey(t *testing.T) {
	e := newEnv(t)
	wrong, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := Sign(wrong, e.signer.chain, 1, strings.Repeat("0", 64), time.Now()); err == nil {
		t.Fatal("signing with a key that does not match the certificate must fail")
	}
	if _, err := Canonical(1, 1, "XYZ", time.Now(), gwID); err == nil {
		t.Fatal("bad hash accepted")
	}
	if _, err := Canonical(1, 1, strings.Repeat("0", 64), time.Now(), "spiffe://a/b\nseq=9"); err == nil {
		t.Fatal("newline in spiffe id accepted")
	}
}

func TestCanonicalBytesAreStable(t *testing.T) {
	at := time.Date(2026, 12, 19, 10, 11, 12, 123456789, time.UTC)
	got, err := Canonical(1, 42, strings.Repeat("ab", 32), at, gwID)
	if err != nil {
		t.Fatal(err)
	}
	want := "vtcp-audit-checkpoint/v1\nseq=42\nhead_hash=" + strings.Repeat("ab", 32) + "\ncreated_at=2026-12-19T10:11:12.123456Z\nspiffe_id=" + gwID + "\n"
	if string(got) != want {
		t.Fatalf("canonical form changed:\n%q\nwant\n%q", got, want)
	}
}

func TestReadExportStrict(t *testing.T) {
	e := newEnv(t)
	good, err := e.exp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadExport(strings.NewReader(string(good))); err != nil {
		t.Fatalf("good export rejected: %v", err)
	}
	s := string(good)
	bad := map[string]string{
		"unknown top-level field": strings.Replace(s, `"records"`, `"extra": 1, "records"`, 1),
		"duplicate key":           strings.Replace(s, `"format": "vtcp-audit-export/v1"`, `"format": "vtcp-audit-export/v1", "format": "vtcp-audit-export/v1"`, 1),
		"duplicate key case-fold": strings.Replace(s, `"records"`, `"Records": [], "records"`, 1),
		"duplicate in record":     strings.Replace(s, `"seq": 0,`, `"seq": 0, "seq": 5,`, 1),
		"unknown record field":    strings.Replace(s, `"seq": 0,`, `"seq": 0, "admin": true,`, 1),
		"trailing data":           s + "{}",
		"wrong format":            strings.Replace(s, ExportFormat, "vtcp-audit-export/v9", 1),
		"not json":                "nope",
		"empty":                   "",
	}
	for name, doc := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadExport(strings.NewReader(doc)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestParseTrustBundle(t *testing.T) {
	root := newCA(t, nil, "r", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if _, err := ParseTrustBundle([]byte(certPEM(root.cert))); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "garbage", certPEM(root.cert) + "trailing", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"} {
		if _, err := ParseTrustBundle([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
