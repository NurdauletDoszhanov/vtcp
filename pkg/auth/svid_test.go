package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64

func newCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: key}
}

func (ca *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

type leafOpts struct {
	uris      []string
	notBefore time.Time
	notAfter  time.Time
	isCA      bool
	ekus      []x509.ExtKeyUsage
	noEKU     bool
}

func (ca *testCA) leaf(t *testing.T, o leafOpts) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Minute)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(time.Hour)
	}
	if o.ekus == nil && !o.noEKU {
		o.ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}
	var uris []*url.URL
	for _, s := range o.uris {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		uris = append(uris, u)
	}
	serial++
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: o.notBefore, NotAfter: o.notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, URIs: uris,
		ExtKeyUsage: o.ekus,
		IsCA:        o.isCA, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func state(cs ...*x509.Certificate) tls.ConnectionState {
	return tls.ConnectionState{PeerCertificates: cs}
}

func TestPeerSVID(t *testing.T) {
	ca := newCA(t, "vtcp-ca")
	other := newCA(t, "evil-ca")
	good := "spiffe://vtcp.local/ns/vtcp/sa/gateway"
	cases := []struct {
		name    string
		cs      tls.ConnectionState
		want    string
		wantErr bool
	}{
		{"valid", state(ca.leaf(t, leafOpts{uris: []string{good}})), good, false},
		{"no peer cert", tls.ConnectionState{}, "", true},
		{"two URI SANs", state(ca.leaf(t, leafOpts{uris: []string{good, "spiffe://vtcp.local/ns/x/sa/y"}})), "", true},
		{"zero URI SANs", state(ca.leaf(t, leafOpts{})), "", true},
		{"wrong trust domain", state(ca.leaf(t, leafOpts{uris: []string{"spiffe://evil.example/ns/a/sa/b"}})), "", true},
		{"https scheme", state(ca.leaf(t, leafOpts{uris: []string{"https://vtcp.local/ns/a/sa/b"}})), "", true},
		{"no path", state(ca.leaf(t, leafOpts{uris: []string{"spiffe://vtcp.local"}})), "", true},
		{"dot-dot segment", state(ca.leaf(t, leafOpts{uris: []string{"spiffe://vtcp.local/ns/../sa/b"}})), "", true},
		{"trailing slash", state(ca.leaf(t, leafOpts{uris: []string{"spiffe://vtcp.local/ns/a/"}})), "", true},
		{"port in id", state(ca.leaf(t, leafOpts{uris: []string{"spiffe://vtcp.local:8080/ns/a"}})), "", true},
		{"query in id", state(ca.leaf(t, leafOpts{uris: []string{"spiffe://vtcp.local/ns/a?x=1"}})), "", true},
		{"expired", state(ca.leaf(t, leafOpts{uris: []string{good}, notBefore: time.Now().Add(-2 * time.Hour), notAfter: time.Now().Add(-time.Hour)})), "", true},
		{"not yet valid", state(ca.leaf(t, leafOpts{uris: []string{good}, notBefore: time.Now().Add(time.Hour), notAfter: time.Now().Add(2 * time.Hour)})), "", true},
		{"unknown CA", state(other.leaf(t, leafOpts{uris: []string{good}})), "", true},
		{"CA leaf", state(ca.leaf(t, leafOpts{uris: []string{good}, isCA: true})), "", true},
	}
	v := NewSVIDVerifier(ca.pool(), "")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := v.PeerSVID(tc.cs, RoleClient)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidSVID) {
					t.Fatalf("want ErrInvalidSVID, got %v (id %q)", err, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestPeerSVIDNoBundleFailsClosed(t *testing.T) {
	ca := newCA(t, "ca")
	leaf := ca.leaf(t, leafOpts{uris: []string{"spiffe://vtcp.local/ns/a/sa/b"}})
	if _, err := NewSVIDVerifier(nil, "").PeerSVID(state(leaf), RoleClient); !errors.Is(err, ErrInvalidSVID) {
		t.Fatalf("nil bundle must be rejected, got %v", err)
	}
}

func TestPeerSVIDIntermediateChainAndClock(t *testing.T) {
	root := newCA(t, "root")
	// Intermediate CA signed by root.
	ikey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	itpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "inter"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(12 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	ider, err := x509.CreateCertificate(rand.Reader, itpl, root.cert, &ikey.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	icert, _ := x509.ParseCertificate(ider)
	inter := &testCA{cert: icert, key: ikey}
	id := "spiffe://vtcp.local/ns/vtcp/sa/graph"
	leaf := inter.leaf(t, leafOpts{uris: []string{id}})

	v := NewSVIDVerifier(root.pool(), "vtcp.local")
	if got, err := v.PeerSVID(state(leaf, icert), RoleClient); err != nil || got != id {
		t.Fatalf("with intermediate: %q, %v", got, err)
	}
	if _, err := v.PeerSVID(state(leaf), RoleClient); !errors.Is(err, ErrInvalidSVID) {
		t.Fatalf("missing intermediate must fail, got %v", err)
	}
	v.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if _, err := v.PeerSVID(state(leaf, icert), RoleClient); !errors.Is(err, ErrInvalidSVID) {
		t.Fatalf("future clock past expiry must fail, got %v", err)
	}
}

func TestPeerSVIDRoleSelectsExtendedKeyUsage(t *testing.T) {
	ca := newCA(t, "ca")
	id := "spiffe://vtcp.local/ns/a/sa/b"
	serverOnly := ca.leaf(t, leafOpts{uris: []string{id}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	clientOnly := ca.leaf(t, leafOpts{uris: []string{id}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	both := ca.leaf(t, leafOpts{uris: []string{id}})
	v := NewSVIDVerifier(ca.pool(), "")
	check := func(name string, c *x509.Certificate, role Role, ok bool) {
		got, err := v.PeerSVID(state(c), role)
		if ok && (err != nil || got != id) {
			t.Fatalf("%s: %q %v", name, got, err)
		}
		if !ok && !errors.Is(err, ErrInvalidSVID) {
			t.Fatalf("%s: must be rejected, got %v", name, err)
		}
	}
	check("server-only as client", serverOnly, RoleClient, false)
	check("client-only as server", clientOnly, RoleServer, false)
	check("server-only as server", serverOnly, RoleServer, true)
	check("client-only as client", clientOnly, RoleClient, true)
	check("both as client", both, RoleClient, true)
	check("both as server", both, RoleServer, true)
	check("unknown role", both, Role(0), false)
	noEKU := ca.leaf(t, leafOpts{uris: []string{id}, noEKU: true})
	anyEKU := ca.leaf(t, leafOpts{uris: []string{id}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	anyPlus := ca.leaf(t, leafOpts{uris: []string{id}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageAny, x509.ExtKeyUsageClientAuth}})
	for _, role := range []Role{RoleClient, RoleServer} {
		check("no EKU", noEKU, role, false)
		check("any EKU", anyEKU, role, false)
		check("any+client EKU", anyPlus, role, false)
	}
}
