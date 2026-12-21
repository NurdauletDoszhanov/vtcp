package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// DefaultTrustDomain is the only trust domain accepted unless overridden.
const DefaultTrustDomain = "vtcp.local"

// ErrInvalidSVID is wrapped by every PeerSVID rejection (fail closed).
var ErrInvalidSVID = errors.New("auth: invalid X.509-SVID")

var spiffePathSegment = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// SVIDVerifier validates peer X.509-SVIDs against a trust bundle.
type SVIDVerifier struct {
	TrustDomain string
	Roots       *x509.CertPool
	// Now overrides the verification clock (tests); nil means time.Now.
	Now func() time.Time
}

// NewSVIDVerifier returns a verifier for trustDomain (empty means DefaultTrustDomain).
func NewSVIDVerifier(roots *x509.CertPool, trustDomain string) *SVIDVerifier {
	if trustDomain == "" {
		trustDomain = DefaultTrustDomain
	}
	return &SVIDVerifier{TrustDomain: trustDomain, Roots: roots}
}

// Role is the TLS role the peer certificate must be valid for. Only the matching
// extended key usage is requested, so a server-only certificate cannot
// authenticate a client and vice versa.
type Role int

const (
	// RoleClient: the peer connected to us and must hold clientAuth.
	RoleClient Role = iota + 1
	// RoleServer: we connected to the peer and it must hold serverAuth.
	RoleServer
)

func (r Role) eku() (x509.ExtKeyUsage, error) {
	switch r {
	case RoleClient:
		return x509.ExtKeyUsageClientAuth, nil
	case RoleServer:
		return x509.ExtKeyUsageServerAuth, nil
	}
	return 0, fmt.Errorf("%w: unknown role %d", ErrInvalidSVID, r)
}

// PeerSVID verifies the TLS peer leaf chain against the bundle and returns its
// SPIFFE ID. It rejects: no peer certificate, a nil bundle, CA leaves, a leaf
// without exactly one URI SAN, a non-spiffe scheme, a foreign trust domain,
// empty or dot-segment paths, user-info/port/query/fragment components, and any
// chain that does not verify at the current time.
func (v *SVIDVerifier) PeerSVID(cs tls.ConnectionState, role Role) (string, error) {
	if len(cs.PeerCertificates) == 0 {
		return "", fmt.Errorf("%w: no peer certificate", ErrInvalidSVID)
	}
	return v.VerifyLeaf(cs.PeerCertificates[0], cs.PeerCertificates[1:], role)
}

// VerifyLeaf is PeerSVID for an already extracted certificate chain.
func (v *SVIDVerifier) VerifyLeaf(leaf *x509.Certificate, intermediates []*x509.Certificate, role Role) (string, error) {
	eku, err := role.eku()
	if err != nil {
		return "", err
	}
	if v == nil || v.Roots == nil {
		return "", fmt.Errorf("%w: no trust bundle configured", ErrInvalidSVID)
	}
	if leaf == nil {
		return "", fmt.Errorf("%w: nil leaf", ErrInvalidSVID)
	}
	if leaf.IsCA {
		return "", fmt.Errorf("%w: leaf must not be a CA", ErrInvalidSVID)
	}
	if len(leaf.URIs) != 1 {
		return "", fmt.Errorf("%w: expected exactly 1 URI SAN, got %d", ErrInvalidSVID, len(leaf.URIs))
	}
	id, err := v.parseSPIFFEID(leaf.URIs[0])
	if err != nil {
		return "", err
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	// x509.Verify treats a leaf without any EKU (or with anyExtendedKeyUsage) as
	// valid for every usage; an SVID must explicitly carry the role's EKU.
	hasEKU := false
	for _, u := range leaf.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageAny:
			return "", fmt.Errorf("%w: anyExtendedKeyUsage is not allowed", ErrInvalidSVID)
		case eku:
			hasEKU = true
		}
	}
	if !hasEKU {
		return "", fmt.Errorf("%w: leaf lacks the required extended key usage", ErrInvalidSVID)
	}
	pool := x509.NewCertPool()
	for _, c := range intermediates {
		pool.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: v.Roots, Intermediates: pool, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{eku},
	}); err != nil {
		return "", fmt.Errorf("%w: chain verification: %v", ErrInvalidSVID, err)
	}
	return id, nil
}

func (v *SVIDVerifier) parseSPIFFEID(u *url.URL) (string, error) {
	if u.Scheme != "spiffe" {
		return "", fmt.Errorf("%w: URI SAN scheme %q is not spiffe", ErrInvalidSVID, u.Scheme)
	}
	if u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("%w: SPIFFE ID has forbidden components", ErrInvalidSVID)
	}
	if u.Host != v.TrustDomain {
		return "", fmt.Errorf("%w: trust domain %q is not %q", ErrInvalidSVID, u.Host, v.TrustDomain)
	}
	segs := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if u.Path == "" || !strings.HasPrefix(u.Path, "/") {
		return "", fmt.Errorf("%w: SPIFFE ID has no path", ErrInvalidSVID)
	}
	for _, s := range segs {
		if s == "." || s == ".." || !spiffePathSegment.MatchString(s) {
			return "", fmt.Errorf("%w: bad SPIFFE path segment %q", ErrInvalidSVID, s)
		}
	}
	return "spiffe://" + u.Host + u.Path, nil
}
