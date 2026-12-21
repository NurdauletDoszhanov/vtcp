package auditcp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

const otherID = "spiffe://vtcp.local/ns/vtcp/sa/agent"

func mustFail(t *testing.T, e *Export, o Options, want error) {
	t.Helper()
	_, err := Verify(e, o)
	if err == nil {
		t.Fatalf("ATTACK SUCCEEDED: verify passed")
	}
	if want != nil && !errors.Is(err, want) {
		t.Fatalf("wrong class: %v", err)
	}
}

// signRaw signs arbitrary canonical fields with an ECDSA P256 key (attacker holding a legit key).
func signRaw(t *testing.T, l leaf, seq uint64, head string, at time.Time, id string) Checkpoint {
	t.Helper()
	msg, err := Canonical(1, seq, head, at, id)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(msg)
	sig, err := l.key.Sign(rand.Reader, d[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return Checkpoint{Version: 1, Seq: seq, HeadHash: head, CreatedAt: at.UTC().Format(TimeFormat), SpiffeID: id, Alg: AlgES256, Sig: sig,
		LeafCertPEM: certPEM(l.chain[0])}
}

func TestChallengerRewriteAndMoveCheckpoint(t *testing.T) {
	t.Run("rewrite+rehash everything", func(t *testing.T) {
		e := newEnv(t)
		e.exp.Records[0].Outcome = ooc.OutcomeAborted
		rehash(t, e.exp.Records)
		mustFail(t, e.exp, e.opts, ErrCheckpoint)
	})
	t.Run("rewrite+rehash only the tail after last checkpoint is flagged under RequireSignedTail", func(t *testing.T) {
		e := newEnv(t)
		e.exp.Records[8].Outcome = ooc.OutcomeAborted
		rehash(t, e.exp.Records)
		o := e.opts
		o.RequireSignedTail = true
		mustFail(t, e.exp, o, ErrUnsignedTail)
	})
	t.Run("checkpoint moved to other seq", func(t *testing.T) {
		e := newEnv(t)
		e.exp.Checkpoints[0].Seq = 4
		mustFail(t, e.exp, e.opts, ErrCheckpoint)
	})
	t.Run("head_hash swapped to other record, sig kept", func(t *testing.T) {
		e := newEnv(t)
		e.exp.Checkpoints[0].HeadHash = e.exp.Records[4].Hash
		mustFail(t, e.exp, e.opts, ErrCheckpoint)
	})
	t.Run("duplicate checkpoint (replay)", func(t *testing.T) {
		e := newEnv(t)
		e.exp.Checkpoints = append(e.exp.Checkpoints, e.exp.Checkpoints[1])
		mustFail(t, e.exp, e.opts, ErrCheckpoint)
	})
	t.Run("reordered", func(t *testing.T) {
		e := newEnv(t)
		c := e.exp.Checkpoints
		c[0], c[1] = c[1], c[0]
		mustFail(t, e.exp, e.opts, ErrCheckpoint)
	})
	t.Run("checkpoint beyond truncated chain", func(t *testing.T) {
		e := newEnv(t)
		e.exp.Records = e.exp.Records[:6]
		mustFail(t, e.exp, e.opts, ErrCheckpoint)
	})
	t.Run("signed checkpoint dated before its record", func(t *testing.T) {
		e := newEnv(t)
		cp := signRaw(t, e.signer, 5, e.exp.Records[5].Hash, e.base.Add(-time.Minute), gwID)
		e.exp.Checkpoints = []Checkpoint{cp}
		mustFail(t, e.exp, e.opts, ErrCheckpoint)
	})
}

func TestChallengerIdentityAndCertAttacks(t *testing.T) {
	e := newEnv(t)
	root := e.ca
	rec := e.exp.Records
	now := time.Now()
	try := func(name string, cps ...Checkpoint) {
		t.Run(name, func(t *testing.T) {
			mustFail(t, &Export{Format: ExportFormat, Records: rec, Checkpoints: cps}, e.opts, ErrCheckpoint)
		})
	}
	// other valid SVID in same trust domain
	oth := root.leaf(t, okLeaf(otherID))
	try("other svid signs under own id", signRaw(t, oth, 5, rec[5].Hash, now, otherID))
	try("other svid claims gateway id in field", signRaw(t, oth, 5, rec[5].Hash, now, gwID))
	// CA:true leaf
	o := okLeaf(gwID)
	o.isCA = true
	try("leaf CA:true", signRaw(t, root.leaf(t, o), 5, rec[5].Hash, now, gwID))
	// no digitalSignature
	o = okLeaf(gwID)
	o.noDigSig = true
	try("no digitalSignature", signRaw(t, root.leaf(t, o), 5, rec[5].Hash, now, gwID))
	// extra DNS SAN
	o = okLeaf(gwID)
	o.extraDNS = "evil.example"
	try("extra DNS SAN", signRaw(t, root.leaf(t, o), 5, rec[5].Hash, now, gwID))
	// expired before created_at / not yet valid at created_at
	o = okLeaf(gwID)
	o.nb, o.na = now.Add(-3*time.Hour), now.Add(-2*time.Hour)
	try("cert expired before created_at", signRaw(t, root.leaf(t, o), 5, rec[5].Hash, now, gwID))
	o = okLeaf(gwID)
	o.nb, o.na = now.Add(2*time.Hour), now.Add(3*time.Hour)
	try("cert not yet valid at created_at", signRaw(t, root.leaf(t, o), 5, rec[5].Hash, now, gwID))
	// future created_at with a long-lived cert
	o = okLeaf(gwID)
	o.na = now.Add(10 * time.Hour)
	try("created_at in future", signRaw(t, root.leaf(t, o), 5, rec[5].Hash, now.Add(3*time.Hour), gwID))
	// foreign CA
	evil := newCA(t, nil, "evil", now.Add(-time.Hour), now.Add(time.Hour))
	try("foreign CA", signRaw(t, evil.leaf(t, okLeaf(gwID)), 5, rec[5].Hash, now, gwID))
	// SVID (non-CA leaf) used as intermediate to mint a gateway-id cert
	mid := &ca{cert: oth.chain[0], key: oth.key}
	forged := mid.leaf(t, okLeaf(gwID))
	cp := signRaw(t, forged, 5, rec[5].Hash, now, gwID)
	cp.IntermediatesPEM = certPEM(oth.chain[0])
	try("leaf used as intermediate", cp)
	// intermediate present in export but real root not in bundle: attacker CA in bundle position of export
	inter := newCA(t, root, "inter", now.Add(-time.Hour), now.Add(time.Hour))
	l := inter.leaf(t, okLeaf(gwID))
	cp = signRaw(t, l, 5, rec[5].Hash, now, gwID) // no intermediates supplied
	try("intermediate omitted", cp)
	// trust_bundle_pem inside export must not matter
	t.Run("export trust_bundle_pem not trusted", func(t *testing.T) {
		f := signRaw(t, evil.leaf(t, okLeaf(gwID)), 5, rec[5].Hash, now, gwID)
		ex := &Export{Format: ExportFormat, Records: rec, Checkpoints: []Checkpoint{f}, TrustBundlePEM: certPEM(evil.cert)}
		mustFail(t, ex, e.opts, ErrCheckpoint)
	})
	// too many intermediates / garbage PEM / empty checkpoint struct must not panic
	t.Run("zero checkpoint no panic", func(t *testing.T) {
		mustFail(t, &Export{Format: ExportFormat, Records: rec, Checkpoints: []Checkpoint{{}}}, e.opts, ErrCheckpoint)
	})
	t.Run("trailing garbage after leaf PEM", func(t *testing.T) {
		f := signRaw(t, e.signer, 5, rec[5].Hash, now, gwID)
		f.LeafCertPEM += "junk"
		mustFail(t, &Export{Format: ExportFormat, Records: rec, Checkpoints: []Checkpoint{f}}, e.opts, ErrCheckpoint)
	})
}

func TestChallengerAlgConfusion(t *testing.T) {
	e := newEnv(t)
	root := e.ca
	rec := e.exp.Records
	o := okLeaf(gwID)
	o.kind = "ed25519"
	l := root.leaf(t, o)
	msg, _ := Canonical(1, 5, rec[5].Hash, time.Now().UTC(), gwID)
	cp := Checkpoint{Version: 1, Seq: 5, HeadHash: rec[5].Hash, CreatedAt: time.Now().UTC().Format(TimeFormat), SpiffeID: gwID, LeafCertPEM: certPEM(l.chain[0])}
	_ = msg
	// signature over a different time than claimed is simply invalid; test alg lies using a valid ed25519 checkpoint
	good, err := Sign(l.key, l.chain, 5, rec[5].Hash, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(&Export{Format: ExportFormat, Records: rec, Checkpoints: []Checkpoint{good}}, e.opts); err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{AlgES256, AlgES384, AlgPS256, "none", "", "ED25519"} {
		c := good
		c.Alg = alg
		t.Run("alg="+alg, func(t *testing.T) {
			mustFail(t, &Export{Format: ExportFormat, Records: rec, Checkpoints: []Checkpoint{c}}, e.opts, ErrCheckpoint)
		})
	}
	t.Run("empty/short/long sig", func(t *testing.T) {
		for _, s := range [][]byte{nil, {0}, append(append([]byte{}, good.Sig...), 0), good.Sig[:63]} {
			c := good
			c.Sig = s
			mustFail(t, &Export{Format: ExportFormat, Records: rec, Checkpoints: []Checkpoint{c}}, e.opts, ErrCheckpoint)
		}
	})
	_ = cp
	_ = ed25519.PublicKey{}
	_ = ecdsa.PublicKey{}
}

func TestChallengerWeakRSA(t *testing.T) {
	e := newEnv(t)
	k, _ := genKeyRSA(t, 1024)
	// Sign must refuse (cert building for RSA1024 via helper)
	o := okLeaf(gwID)
	l := leafWithKey(t, e.ca, o, k)
	if _, err := Sign(l.key, l.chain, 5, e.exp.Records[5].Hash, time.Now()); err == nil {
		t.Fatal("Sign accepted RSA-1024")
	}
	// Verify side: hand-craft PSS signature
	msg, _ := Canonical(1, 5, e.exp.Records[5].Hash, time.Now().UTC().Truncate(time.Microsecond), gwID)
	cp := signPSS(t, l, msg, 5, e.exp.Records[5].Hash)
	mustFail(t, &Export{Format: ExportFormat, Records: e.exp.Records, Checkpoints: []Checkpoint{cp}}, e.opts, ErrCheckpoint)
}

func TestChallengerCanonicalInjection(t *testing.T) {
	e := newEnv(t)
	h := e.exp.Records[3].Hash
	now := time.Now()
	for _, id := range []string{gwID + "\n", gwID + "\nseq=9", gwID + "\x00", "spiffe://vtcp.local/ns/a\nb", " " + gwID, gwID + " "} {
		if _, err := Canonical(1, 3, h, now, id); err == nil {
			t.Errorf("Canonical accepted spiffe_id %q", id)
		}
	}
	for _, hh := range []string{h + "\n", strings.ToUpper(h), h[:63], h + "a"} {
		if _, err := Canonical(1, 3, hh, now, gwID); err == nil {
			t.Errorf("Canonical accepted head_hash %q", hh)
		}
	}
	// Verify side: cp spiffe_id with trailing newline
	c := e.exp.Checkpoints[0]
	c.SpiffeID += "\n"
	mustFail(t, &Export{Format: ExportFormat, Records: e.exp.Records, Checkpoints: []Checkpoint{c}}, e.opts, ErrCheckpoint)
}

func TestChallengerNonCanonicalTimestamps(t *testing.T) {
	e := newEnv(t)
	cp := e.exp.Checkpoints[0]
	at, _ := time.Parse(TimeFormat, cp.CreatedAt)
	variants := []string{
		at.Format("2006-01-02T15:04:05.0000000Z"),
		at.Format("2006-01-02T15:04:05.00000Z"),
		at.Format("2006-01-02T15:04:05Z"),
		at.In(time.FixedZone("x", 3600)).Format("2006-01-02T15:04:05.000000-07:00"),
		strings.Replace(cp.CreatedAt, "T", "t", 1),
		" " + cp.CreatedAt,
		cp.CreatedAt + "\n",
		"+" + cp.CreatedAt,
	}
	for _, v := range variants {
		c := cp
		c.CreatedAt = v
		t.Run(v, func(t *testing.T) {
			mustFail(t, &Export{Format: ExportFormat, Records: e.exp.Records, Checkpoints: []Checkpoint{c}}, e.opts, ErrCheckpoint)
		})
	}
	t.Run("record timestamp in other zone rewritten", func(t *testing.T) {
		e := newEnv(t)
		ts, _ := time.Parse(time.RFC3339Nano, e.exp.Records[2].Timestamp)
		e.exp.Records[2].Timestamp = ts.In(time.FixedZone("x", 7200)).Format(time.RFC3339Nano)
		mustFail(t, e.exp, e.opts, ErrChain)
	})
}

func TestChallengerStructuralAndJSON(t *testing.T) {
	e := newEnv(t)
	good, _ := json.Marshal(e.exp)
	mustReject := func(name string, raw string) {
		t.Run(name, func(t *testing.T) {
			var x Export
			if err := DecodeStrict([]byte(raw), &x); err == nil {
				// parsed: must still fail verification or format check
				if _, err := ReadExport(strings.NewReader(raw)); err == nil {
					if _, err := Verify(&x, e.opts); err == nil {
						t.Fatalf("ATTACK SUCCEEDED: %.80s", raw)
					}
				}
			}
		})
	}
	g := string(good)
	mustReject("trailing garbage", g+"x")
	mustReject("second doc", g+g)
	mustReject("dup key case", strings.Replace(g, `"format"`, `"FORMAT":"vtcp-audit-export/v1","format"`, 1))
	mustReject("unknown field", strings.Replace(g, `{"format"`, `{"extra":1,"format"`, 1))
	mustReject("huge seq", strings.Replace(g, `"seq":3,"head`, `"seq":99999999999999999999999,"head`, 1))
	mustReject("negative seq", strings.Replace(g, `"seq":3,"head`, `"seq":-3,"head`, 1))
	mustReject("float seq", strings.Replace(g, `"seq":3,"head`, `"seq":3.0,"head`, 1))
	mustReject("null records", `{"format":"vtcp-audit-export/v1","records":null,"checkpoints":null}`)
	mustReject("empty", ``)
	mustReject("deep nesting", `{"format":"vtcp-audit-export/v1","x":`+strings.Repeat("[", 100000))
	t.Run("checkpoints without records", func(t *testing.T) {
		mustFail(t, &Export{Format: ExportFormat, Checkpoints: e.exp.Checkpoints}, e.opts, nil)
	})
	t.Run("records without checkpoints + RequireSignedTail", func(t *testing.T) {
		o := e.opts
		o.RequireSignedTail = true
		mustFail(t, &Export{Format: ExportFormat, Records: e.exp.Records}, o, ErrUnsignedTail)
	})
	t.Run("genesis gap: records start at seq 1", func(t *testing.T) {
		x := clone(t, e.exp)
		x.Records = x.Records[1:]
		mustFail(t, x, e.opts, nil)
	})
	t.Run("genesis with forged prev_hash rehashed", func(t *testing.T) {
		x := clone(t, e.exp)
		x.Records[0].PrevHash = strings.Repeat("a", 64)
		rehash2 := x.Records
		prev := x.Records[0].PrevHash
		for i := range rehash2 {
			rehash2[i].PrevHash = prev
			rehash2[i].Hash, _ = ooc.ComputeAuditHash(rehash2[i])
			prev = rehash2[i].Hash
		}
		mustFail(t, x, e.opts, nil)
	})
	t.Run("negative record seq", func(t *testing.T) {
		x := clone(t, e.exp)
		x.Records[0].Seq = -1
		mustFail(t, x, e.opts, nil)
	})
	t.Run("nil verify inputs", func(t *testing.T) {
		if _, err := Verify(nil, e.opts); err == nil {
			t.Fatal("nil export accepted")
		}
		if _, err := Verify(e.exp, Options{ExpectedID: gwID}); err == nil {
			t.Fatal("nil roots accepted")
		}
		if _, err := Verify(e.exp, Options{Roots: e.opts.Roots, ExpectedID: "spiffe://vtcp.local/ns/x/../../y"}); err == nil {
			t.Log("note: path-traversal expected id accepted by spiffeid? ")
		}
		if _, err := Verify(e.exp, Options{Roots: x509.NewCertPool(), ExpectedID: gwID}); err == nil {
			t.Fatal("empty roots accepted")
		}
	})
}

func genKeyRSA(t *testing.T, bits int) (*rsa.PrivateKey, crypto.PublicKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k, &k.PublicKey
}

func leafWithKey(t *testing.T, c *ca, o leafOpts, k *rsa.PrivateKey) leaf {
	t.Helper()
	u, _ := url.Parse(o.id)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: o.nb, NotAfter: o.na, KeyUsage: x509.KeyUsageDigitalSignature,
		URIs: []*url.URL{u}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &k.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	lc, _ := x509.ParseCertificate(der)
	return leaf{key: k, chain: []*x509.Certificate{lc}}
}

func signPSS(t *testing.T, l leaf, msg []byte, seq uint64, head string) Checkpoint {
	t.Helper()
	d := sha256.Sum256(msg)
	sig, err := l.key.Sign(rand.Reader, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	at := strings.TrimPrefix(strings.Split(string(msg), "created_at=")[1], "")
	at = strings.Split(at, "\n")[0]
	return Checkpoint{Version: 1, Seq: seq, HeadHash: head, CreatedAt: at, SpiffeID: gwID, Alg: AlgPS256, Sig: sig, LeafCertPEM: certPEM(l.chain[0])}
}
