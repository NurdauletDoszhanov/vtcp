package localpki

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auditcp"
)

const (
	// DefaultTrustDomain is the SPIFFE trust domain for local standalone PKI.
	DefaultTrustDomain = "local.vtcp"
	// DefaultSPIFFEID is the default workload SPIFFE ID issued by localpki.
	DefaultSPIFFEID = "spiffe://local.vtcp/ns/local/sa/vtcp"
	// DefaultRenewBefore triggers automatic leaf renewal when less than 30 days remain.
	DefaultRenewBefore = 30 * 24 * time.Hour
	// DefaultLeafValidity is the lifetime of each issued Ed25519 leaf SVID.
	DefaultLeafValidity = 90 * 24 * time.Hour
	// DefaultCAValidity is the lifetime of the local self-signed Ed25519 Root CA.
	DefaultCAValidity = 10 * 365 * 24 * time.Hour
)

// Option configures Open.
type Option func(*PKI) error

// WithNow overrides the clock used for certificate issuance and renewal checks.
func WithNow(fn func() time.Time) Option {
	return func(p *PKI) error {
		if fn == nil {
			return errors.New("localpki: WithNow requires a non-nil clock")
		}
		p.Now = fn
		return nil
	}
}

// WithSPIFFEID overrides the leaf SPIFFE ID (defaults to DefaultSPIFFEID).
func WithSPIFFEID(id string) Option {
	return func(p *PKI) error {
		validated, err := auditcp.ParseExpectedID(id)
		if err != nil {
			return fmt.Errorf("localpki: %w", err)
		}
		u, err := url.Parse(validated)
		if err != nil {
			return fmt.Errorf("localpki: %w", err)
		}
		p.spiffeID = validated
		p.trustDomain = u.Host
		return nil
	}
}

// WithRenewBefore overrides the remaining-validity threshold that triggers renewal.
func WithRenewBefore(d time.Duration) Option {
	return func(p *PKI) error {
		if d <= 0 {
			return errors.New("localpki: renew window must be positive")
		}
		p.renewBefore = d
		return nil
	}
}

// WithLeafValidity overrides the validity duration for newly issued leaf certificates.
func WithLeafValidity(d time.Duration) Option {
	return func(p *PKI) error {
		if d <= 0 {
			return errors.New("localpki: leaf validity must be positive")
		}
		p.leafValidity = d
		return nil
	}
}

// PKI manages a self-signed Ed25519 Root CA and an auto-renewing Ed25519 SVID leaf on disk.
type PKI struct {
	dir          string
	spiffeID     string
	trustDomain  string
	renewBefore  time.Duration
	leafValidity time.Duration

	// Now returns the current time; defaults to time.Now.
	Now func() time.Time

	mu       sync.RWMutex
	caCert   *x509.Certificate
	caKey    ed25519.PrivateKey
	caPEM    []byte
	leafCert *x509.Certificate
	leafKey  ed25519.PrivateKey
}

// Open loads or initializes a local Ed25519 CA and leaf SVID inside dir.
// It auto-renews the leaf if missing, invalid, or within RenewBefore (default 30d) of expiry.
func Open(dir string, opts ...Option) (*PKI, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("localpki: directory path is required")
	}
	p := &PKI{
		dir:          dir,
		spiffeID:     DefaultSPIFFEID,
		trustDomain:  DefaultTrustDomain,
		renewBefore:  DefaultRenewBefore,
		leafValidity: DefaultLeafValidity,
		Now:          time.Now,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(p); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("localpki: mkdir %q: %w", dir, err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.nowLocked()
	if err := p.loadOrCreateCALocked(now); err != nil {
		return nil, err
	}
	if err := p.loadOrIssueLeafLocked(now); err != nil {
		return nil, err
	}
	return p, nil
}

// SetNow updates the clock safely for concurrent use.
func (p *PKI) SetNow(fn func() time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if fn == nil {
		p.Now = time.Now
		return
	}
	p.Now = fn
}

func (p *PKI) nowLocked() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

// Dir returns the directory holding CA and leaf PEM/key files.
func (p *PKI) Dir() string { return p.dir }

// SPIFFEID returns the leaf certificate's SPIFFE ID.
func (p *PKI) SPIFFEID() string { return p.spiffeID }

// TrustDomain returns the SPIFFE trust domain of the PKI.
func (p *PKI) TrustDomain() string { return p.trustDomain }

// CAPool returns a CertPool containing the local Root CA.
func (p *PKI) CAPool() *x509.CertPool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	pool := x509.NewCertPool()
	if p.caCert != nil {
		pool.AddCert(p.caCert)
	}
	return pool
}

// TrustBundlePEM returns a copy of the Root CA PEM bytes (compatible with auditcp.ParseTrustBundle).
func (p *PKI) TrustBundlePEM() []byte {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]byte, len(p.caPEM))
	copy(out, p.caPEM)
	return out
}

// LeafCert returns the current leaf certificate snapshot.
func (p *PKI) LeafCert() *x509.Certificate {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.leafCert
}

// SVIDSource returns an auditcp.SVIDSource that checks leaf validity on every call
// and automatically renews the leaf when less than 30 days remain before NotAfter.
func (p *PKI) SVIDSource() auditcp.SVIDSource {
	return func() (crypto.Signer, []*x509.Certificate, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		now := p.nowLocked()
		if p.needsRenewalLocked(now) {
			if err := p.issueLeafLocked(now); err != nil {
				return nil, nil, err
			}
		}
		return p.leafKey, []*x509.Certificate{p.leafCert}, nil
	}
}

func (p *PKI) caPaths() (certPath, keyPath string) {
	return filepath.Join(p.dir, "ca.pem"), filepath.Join(p.dir, "ca.key")
}

func (p *PKI) leafPaths() (certPath, keyPath string) {
	return filepath.Join(p.dir, "leaf.pem"), filepath.Join(p.dir, "leaf.key")
}

func (p *PKI) loadOrCreateCALocked(now time.Time) error {
	caCertPath, caKeyPath := p.caPaths()
	certBytes, certErr := os.ReadFile(caCertPath)
	keyBytes, keyErr := os.ReadFile(caKeyPath)

	switch {
	case errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
		return p.createCALocked(now)
	case certErr != nil:
		return fmt.Errorf("localpki: read ca.pem: %w", certErr)
	case keyErr != nil:
		return fmt.Errorf("localpki: read ca.key: %w", keyErr)
	}

	cert, err := parseSingleCert(certBytes)
	if err != nil {
		return fmt.Errorf("localpki: parse ca.pem: %w", err)
	}
	key, err := parseEd25519Key(keyBytes)
	if err != nil {
		return fmt.Errorf("localpki: parse ca.key: %w", err)
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || !pub.Equal(cert.PublicKey) {
		return errors.New("localpki: ca.key does not match ca.pem public key")
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("localpki: ca.pem is not a valid signing CA")
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return errors.New("localpki: ca.pem is expired or not yet valid")
	}
	p.caCert = cert
	p.caKey = key
	p.caPEM = certBytes
	return nil
}

func (p *PKI) createCALocked(now time.Time) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("localpki: generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return fmt.Errorf("localpki: ca serial: %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "vtcp-local-ca"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(DefaultCAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		return fmt.Errorf("localpki: sign ca cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("localpki: parse generated ca cert: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("localpki: marshal ca key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	caCertPath, caKeyPath := p.caPaths()
	if err := writeFileAtomic(caKeyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("localpki: write ca.key: %w", err)
	}
	if err := writeFileAtomic(caCertPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("localpki: write ca.pem: %w", err)
	}
	p.caCert = cert
	p.caKey = priv
	p.caPEM = certPEM
	return nil
}

func (p *PKI) loadOrIssueLeafLocked(now time.Time) error {
	leafCertPath, leafKeyPath := p.leafPaths()
	certBytes, certErr := os.ReadFile(leafCertPath)
	keyBytes, keyErr := os.ReadFile(leafKeyPath)

	if errors.Is(certErr, os.ErrNotExist) || errors.Is(keyErr, os.ErrNotExist) {
		return p.issueLeafLocked(now)
	}
	if certErr != nil {
		return fmt.Errorf("localpki: read leaf.pem: %w", certErr)
	}
	if keyErr != nil {
		return fmt.Errorf("localpki: read leaf.key: %w", keyErr)
	}

	cert, err := parseSingleCert(certBytes)
	if err != nil {
		return p.issueLeafLocked(now)
	}
	key, err := parseEd25519Key(keyBytes)
	if err != nil {
		return p.issueLeafLocked(now)
	}
	p.leafCert = cert
	p.leafKey = key
	if p.needsRenewalLocked(now) {
		return p.issueLeafLocked(now)
	}
	return nil
}

func (p *PKI) needsRenewalLocked(now time.Time) bool {
	if p.leafCert == nil || p.leafKey == nil || p.caCert == nil {
		return true
	}
	pub, ok := p.leafKey.Public().(ed25519.PublicKey)
	if !ok || !pub.Equal(p.leafCert.PublicKey) {
		return true
	}
	if p.leafCert.IsCA || !p.leafCert.BasicConstraintsValid {
		return true
	}
	if p.leafCert.KeyUsage != x509.KeyUsageDigitalSignature {
		return true
	}
	if !hasExactLeafEKUs(p.leafCert.ExtKeyUsage) {
		return true
	}
	if len(p.leafCert.URIs) != 1 || p.leafCert.URIs[0].String() != p.spiffeID {
		return true
	}
	if len(p.leafCert.DNSNames)+len(p.leafCert.EmailAddresses)+len(p.leafCert.IPAddresses) != 0 {
		return true
	}
	if now.Before(p.leafCert.NotBefore) || p.leafCert.NotAfter.Sub(now) < p.renewBefore {
		return true
	}
	pool := x509.NewCertPool()
	pool.AddCert(p.caCert)
	if _, err := p.leafCert.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return true
	}
	return false
}

func hasExactLeafEKUs(ekus []x509.ExtKeyUsage) bool {
	if len(ekus) != 2 {
		return false
	}
	var hasClient, hasServer bool
	for _, u := range ekus {
		switch u {
		case x509.ExtKeyUsageAny:
			return false
		case x509.ExtKeyUsageClientAuth:
			hasClient = true
		case x509.ExtKeyUsageServerAuth:
			hasServer = true
		default:
			return false
		}
	}
	return hasClient && hasServer
}

func (p *PKI) issueLeafLocked(now time.Time) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("localpki: generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return fmt.Errorf("localpki: leaf serial: %w", err)
	}
	u, err := url.Parse(p.spiffeID)
	if err != nil {
		return fmt.Errorf("localpki: parse spiffe id: %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(p.leafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		URIs:                  []*url.URL{u},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.caCert, pub, p.caKey)
	if err != nil {
		return fmt.Errorf("localpki: sign leaf cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("localpki: parse leaf cert: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("localpki: marshal leaf key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	leafCertPath, leafKeyPath := p.leafPaths()
	if err := writeFileAtomic(leafKeyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("localpki: write leaf.key: %w", err)
	}
	if err := writeFileAtomic(leafCertPath, certPEM, 0o600); err != nil {
		return fmt.Errorf("localpki: write leaf.pem: %w", err)
	}
	p.leafCert = cert
	p.leafKey = priv
	return nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

func parseSingleCert(data []byte) (*x509.Certificate, error) {
	blk, rest := pem.Decode(data)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("expected CERTIFICATE PEM block")
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("unexpected trailing data after CERTIFICATE block")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func parseEd25519Key(data []byte) (ed25519.PrivateKey, error) {
	blk, rest := pem.Decode(data)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("expected PRIVATE KEY PEM block")
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("unexpected trailing data after PRIVATE KEY block")
	}
	raw, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	k, ok := raw.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected ed25519 private key, got %T", raw)
	}
	return k, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
