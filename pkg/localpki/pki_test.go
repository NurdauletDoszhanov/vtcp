package localpki_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auditcp"
	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/localpki"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

func TestOpenCreatesEd25519PKIWithStrictPermsAndConstraints(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	p, err := localpki.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if p.SPIFFEID() != localpki.DefaultSPIFFEID {
		t.Fatalf("SPIFFEID = %q, want %q", p.SPIFFEID(), localpki.DefaultSPIFFEID)
	}
	if p.TrustDomain() != localpki.DefaultTrustDomain {
		t.Fatalf("TrustDomain = %q, want %q", p.TrustDomain(), localpki.DefaultTrustDomain)
	}

	for _, name := range []string{"ca.key", "leaf.pem", "leaf.key"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", name, mode)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.pem")); err != nil {
		t.Fatalf("stat ca.pem: %v", err)
	}

	key, chain, err := p.SVIDSource()()
	if err != nil {
		t.Fatalf("SVIDSource: %v", err)
	}
	if _, ok := key.(ed25519.PrivateKey); !ok {
		t.Fatalf("leaf key type = %T, want ed25519.PrivateKey", key)
	}
	if len(chain) != 1 {
		t.Fatalf("chain len = %d, want 1", len(chain))
	}
	leaf := chain[0]
	if leaf.IsCA || !leaf.BasicConstraintsValid {
		t.Fatalf("leaf IsCA=%v BasicConstraintsValid=%v", leaf.IsCA, leaf.BasicConstraintsValid)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("leaf KeyUsage = %v, want KeyUsageDigitalSignature", leaf.KeyUsage)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != localpki.DefaultSPIFFEID {
		t.Fatalf("leaf URIs = %v, want [%s]", leaf.URIs, localpki.DefaultSPIFFEID)
	}
	if len(leaf.DNSNames)+len(leaf.EmailAddresses)+len(leaf.IPAddresses) != 0 {
		t.Fatalf("leaf must have zero non-URI SANs, got dns=%v email=%v ip=%v",
			leaf.DNSNames, leaf.EmailAddresses, leaf.IPAddresses)
	}

	// Verify against auth.SVIDVerifier for both RoleClient and RoleServer.
	verifier := auth.NewSVIDVerifier(p.CAPool(), localpki.DefaultTrustDomain)
	for _, role := range []auth.Role{auth.RoleClient, auth.RoleServer} {
		id, err := verifier.VerifyLeaf(leaf, nil, role)
		if err != nil {
			t.Fatalf("VerifyLeaf(role=%v): %v", role, err)
		}
		if id != localpki.DefaultSPIFFEID {
			t.Fatalf("VerifyLeaf ID = %q, want %q", id, localpki.DefaultSPIFFEID)
		}
	}

	// Verify offline auditcp.SignV2 + auditcp.Verify roundtrip.
	bundlePool, err := auditcp.ParseTrustBundle(p.TrustBundlePEM())
	if err != nil {
		t.Fatalf("ParseTrustBundle: %v", err)
	}
	now := time.Now().UTC()
	rec := ooc.AuditRecord{
		Seq:                0,
		Timestamp:          now.Add(-time.Second).Format(time.RFC3339Nano),
		PrevHash:           ooc.GenesisPrevHash,
		TxID:               "tx-localpki",
		StepK:              0,
		SpiffeID:           p.SPIFFEID(),
		ActorChain:         []string{p.SPIFFEID()},
		Audience:           p.SPIFFEID(),
		ToolName:           "k8s_get",
		ReversibilityClass: ooc.ReversibilityReadonly,
		Outcome:            ooc.OutcomeCommitted,
	}
	rec.Hash, err = ooc.ComputeAuditHash(rec)
	if err != nil {
		t.Fatalf("ComputeAuditHash: %v", err)
	}
	cp, err := auditcp.SignV2(key, chain, 0, rec.Hash, now, auditcp.ZeroDigest)
	if err != nil {
		t.Fatalf("SignV2: %v", err)
	}
	if cp.Alg != auditcp.AlgEd25519 {
		t.Fatalf("cp.Alg = %q, want %q", cp.Alg, auditcp.AlgEd25519)
	}
	exp := &auditcp.Export{
		Format:      auditcp.ExportFormat,
		Records:     []ooc.AuditRecord{rec},
		Checkpoints: []auditcp.Checkpoint{cp},
	}
	res, err := auditcp.Verify(exp, auditcp.Options{
		Roots:             bundlePool,
		ExpectedID:        p.SPIFFEID(),
		RequireSignedTail: true,
	})
	if err != nil {
		t.Fatalf("auditcp.Verify: %v", err)
	}
	if res.Checkpoints != 1 || res.UnsignedTail != 0 {
		t.Fatalf("unexpected verify result: %+v", res)
	}
}

func TestReloadPersistenceAndAutoRenewal(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := base
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	setClock := func(ts time.Time) {
		mu.Lock()
		now = ts
		mu.Unlock()
	}

	p1, err := localpki.Open(dir, localpki.WithNow(clock))
	if err != nil {
		t.Fatalf("Open #1: %v", err)
	}
	serial1 := p1.LeafCert().SerialNumber.String()
	caSerial1 := p1.TrustBundlePEM()

	// Advance by 10 days (80 days remaining >= 30d): reload must keep the exact same leaf.
	setClock(base.Add(10 * 24 * time.Hour))
	p2, err := localpki.Open(dir, localpki.WithNow(clock))
	if err != nil {
		t.Fatalf("Open #2: %v", err)
	}
	if string(p2.TrustBundlePEM()) != string(caSerial1) {
		t.Fatal("CA changed on reload")
	}
	if got := p2.LeafCert().SerialNumber.String(); got != serial1 {
		t.Fatalf("leaf rotated too early: %s != %s", got, serial1)
	}

	// Advance by 61 days (29 days remaining < 30d): SVIDSource() must auto-renew and persist.
	setClock(base.Add(61 * 24 * time.Hour))
	src := p2.SVIDSource()
	var wg sync.WaitGroup
	serials := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, chain, err := src()
			if err != nil {
				t.Errorf("SVIDSource: %v", err)
				return
			}
			serials <- chain[0].SerialNumber.String()
		}()
	}
	wg.Wait()
	close(serials)
	var renewedSerial string
	for s := range serials {
		if s == serial1 {
			t.Fatal("leaf was not auto-renewed when <30d remained")
		}
		if renewedSerial == "" {
			renewedSerial = s
		} else if s != renewedSerial {
			t.Fatalf("concurrent SVIDSource calls returned differing serials: %s vs %s", s, renewedSerial)
		}
	}

	// Re-open at +61 days: must load the persisted renewed leaf.
	p3, err := localpki.Open(dir, localpki.WithNow(clock))
	if err != nil {
		t.Fatalf("Open #3: %v", err)
	}
	if got := p3.LeafCert().SerialNumber.String(); got != renewedSerial {
		t.Fatalf("renewed leaf not persisted on disk: got %s, want %s", got, renewedSerial)
	}

	// Re-open at +125 days (<30d remaining on the renewed leaf, wait 61+61=122 => 90-61=29 remaining):
	// Advance to 61+61 = 122d -> Open() itself must auto-renew on startup.
	setClock(base.Add(122 * 24 * time.Hour))
	p4, err := localpki.Open(dir, localpki.WithNow(clock))
	if err != nil {
		t.Fatalf("Open #4: %v", err)
	}
	if got := p4.LeafCert().SerialNumber.String(); got == renewedSerial {
		t.Fatal("Open did not auto-renew leaf with <30d remaining")
	}

	// Confirm the repo working directory remained clean of any PEM/key files.
	if _, err := os.Stat("leaf.pem"); !os.IsNotExist(err) {
		t.Fatalf("unexpected leaf.pem in package dir: %v", err)
	}
	if !strings.HasPrefix(p4.SPIFFEID(), "spiffe://") {
		t.Fatalf("unexpected SPIFFE ID %q", p4.SPIFFEID())
	}
}

func TestReloadRejectsLeafWithUnexpectedEKU(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	p1, err := localpki.Open(dir, localpki.WithNow(clock))
	if err != nil {
		t.Fatalf("Open #1: %v", err)
	}

	caCertBytes, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	caKeyBytes, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	leafKeyBytes, err := os.ReadFile(filepath.Join(dir, "leaf.key"))
	if err != nil {
		t.Fatal(err)
	}

	caBlk, _ := pem.Decode(caCertBytes)
	caCert, err := x509.ParseCertificate(caBlk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKeyBlk, _ := pem.Decode(caKeyBytes)
	caKeyRaw, err := x509.ParsePKCS8PrivateKey(caKeyBlk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyBlk, _ := pem.Decode(leafKeyBytes)
	leafKeyRaw, err := x509.ParsePKCS8PrivateKey(leafKeyBlk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := leafKeyRaw.(ed25519.PrivateKey)

	u, err := url.Parse(p1.SPIFFEID())
	if err != nil {
		t.Fatal(err)
	}
	extraSerial := big.NewInt(987654321)
	tpl := &x509.Certificate{
		SerialNumber:          extraSerial,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(localpki.DefaultLeafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning},
		URIs:                  []*url.URL{u},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, leafKey.Public(), caKeyRaw.(ed25519.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	extraPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "leaf.pem"), extraPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	p2, err := localpki.Open(dir, localpki.WithNow(clock))
	if err != nil {
		t.Fatalf("Open #2: %v", err)
	}
	reissued := p2.LeafCert()
	if reissued.SerialNumber.Cmp(extraSerial) == 0 {
		t.Fatal("Open did not re-issue leaf carrying unexpected ExtKeyUsageCodeSigning")
	}
	if len(reissued.ExtKeyUsage) != 2 ||
		reissued.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		reissued.ExtKeyUsage[1] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("re-issued ExtKeyUsage = %v, want [ClientAuth, ServerAuth]", reissued.ExtKeyUsage)
	}
}
