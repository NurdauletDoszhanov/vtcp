// Package authtest builds throw-away SPIFFE CAs and SVIDs so tests can obtain
// auth.Identity values through the real verification path (auth.FromPeer).
package authtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
)

// CA is a self-signed test certificate authority.
type CA struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// NewCA creates a CA valid for 24h.
func NewCA(t testing.TB) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "vtcp-test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &CA{Cert: c, key: key}
}

// Pool returns the trust bundle.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// Verifier returns an SVIDVerifier for the default trust domain.
func (ca *CA) Verifier() *auth.SVIDVerifier { return auth.NewSVIDVerifier(ca.Pool(), "") }

// Leaf issues a client+server SVID for spiffeID.
func (ca *CA) Leaf(t testing.TB, spiffeID string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(spiffeID)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{u}, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// Identity issues an SVID for spiffeID and verifies it as a client through
// auth.FromPeer, returning the resulting verified identity.
func (ca *CA) Identity(t testing.TB, spiffeID, audience string) auth.Identity {
	t.Helper()
	id, err := auth.FromPeer(tls.ConnectionState{PeerCertificates: []*x509.Certificate{ca.Leaf(t, spiffeID)}},
		ca.Verifier(), auth.RoleClient, audience)
	if err != nil {
		t.Fatalf("authtest identity: %v", err)
	}
	return id
}
