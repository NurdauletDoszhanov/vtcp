package auditcp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Version1 is the legacy canonical form (no checkpoint chaining); it is still readable and verifiable.
// Version is the canonical form written from now on (v2 adds prev_checkpoint_digest).
const (
	Version1 = 1
	Version  = 2
)

// ZeroDigest is prev_checkpoint_digest of the first checkpoint in a v2 chain.
const ZeroDigest = "0000000000000000000000000000000000000000000000000000000000000000"

// TimeFormat is the fixed created_at layout (UTC, microseconds: PostgreSQL's
// timestamptz precision, so a stored checkpoint re-serializes identically).
const TimeFormat = "2006-01-02T15:04:05.000000Z"

const (
	canonicalHeader   = "vtcp-audit-checkpoint/v1"
	canonicalHeaderV2 = "vtcp-audit-checkpoint/v2"
)

// Signature algorithm names.
const (
	AlgES256   = "ecdsa-p256-sha256"
	AlgES384   = "ecdsa-p384-sha384"
	AlgEd25519 = "ed25519"
	AlgPS256   = "rsa-pss-sha256"
)

var hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Checkpoint is one signed statement about the audit chain head.
type Checkpoint struct {
	Version int `json:"version"`
	// PrevCheckpointDigest (v2 only) is the hex sha256 of the previous checkpoint's canonical bytes.
	PrevCheckpointDigest string `json:"prev_checkpoint_digest,omitempty"`
	Seq                  uint64 `json:"seq"`
	HeadHash             string `json:"head_hash"`
	CreatedAt            string `json:"created_at"`
	SpiffeID             string `json:"spiffe_id"`
	Alg                  string `json:"alg"`
	Sig                  []byte `json:"sig"` // base64 in JSON
	LeafCertPEM          string `json:"leaf_cert_pem"`
	IntermediatesPEM     string `json:"intermediates_pem,omitempty"`
}

// Canonical returns the bytes that are signed (see the package documentation).
func Canonical(version int, seq uint64, headHash string, createdAt time.Time, spiffeID string) ([]byte, error) {
	if version != Version1 {
		return nil, fmt.Errorf("auditcp: Canonical builds v1 only (got %d); use CanonicalV2", version)
	}
	return canonicalBody(canonicalHeader, seq, headHash, createdAt, spiffeID)
}

// CanonicalV2 returns the v2 signed bytes: the v1 lines under the v2 header plus prev_checkpoint_digest.
func CanonicalV2(seq uint64, headHash string, createdAt time.Time, spiffeID, prevDigest string) ([]byte, error) {
	if !hashRe.MatchString(prevDigest) {
		return nil, errors.New("auditcp: prev_checkpoint_digest must be 64 lowercase hex characters")
	}
	b, err := canonicalBody(canonicalHeaderV2, seq, headHash, createdAt, spiffeID)
	if err != nil {
		return nil, err
	}
	return append(b, []byte("prev_checkpoint_digest="+prevDigest+"\n")...), nil
}

// CanonicalOf returns the canonical bytes of an existing checkpoint (any supported version).
func CanonicalOf(cp Checkpoint) ([]byte, error) {
	at, err := time.Parse(TimeFormat, cp.CreatedAt)
	if err != nil || at.Format(TimeFormat) != cp.CreatedAt {
		return nil, errors.New("created_at is not in the canonical format")
	}
	switch cp.Version {
	case Version1:
		if cp.PrevCheckpointDigest != "" {
			return nil, errors.New("version 1 checkpoint must not carry prev_checkpoint_digest")
		}
		return Canonical(Version1, cp.Seq, cp.HeadHash, at, cp.SpiffeID)
	case Version:
		return CanonicalV2(cp.Seq, cp.HeadHash, at, cp.SpiffeID, cp.PrevCheckpointDigest)
	}
	return nil, fmt.Errorf("unsupported version %d (version 1 and 2 only)", cp.Version)
}

// Digest is the hex sha256 of cp's canonical bytes (the next checkpoint's prev_checkpoint_digest).
func Digest(cp Checkpoint) (string, error) {
	b, err := CanonicalOf(cp)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:]), nil
}

func canonicalBody(header string, seq uint64, headHash string, createdAt time.Time, spiffeID string) ([]byte, error) {
	if !hashRe.MatchString(headHash) {
		return nil, errors.New("auditcp: head_hash must be 64 lowercase hex characters")
	}
	if _, err := spiffeid.FromString(spiffeID); err != nil {
		return nil, fmt.Errorf("auditcp: spiffe_id: %w", err)
	}
	var b strings.Builder
	b.WriteString(header + "\n")
	b.WriteString("seq=" + strconv.FormatUint(seq, 10) + "\n")
	b.WriteString("head_hash=" + headHash + "\n")
	b.WriteString("created_at=" + createdAt.UTC().Format(TimeFormat) + "\n")
	b.WriteString("spiffe_id=" + spiffeID + "\n")
	return []byte(b.String()), nil
}

// algFor derives the signature algorithm from a public key.
func algFor(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return AlgES256, nil
		case elliptic.P384():
			return AlgES384, nil
		}
	case ed25519.PublicKey:
		return AlgEd25519, nil
	case *rsa.PublicKey:
		if k.N.BitLen() >= 2048 {
			return AlgPS256, nil
		}
		return "", errors.New("auditcp: RSA key shorter than 2048 bits")
	}
	return "", fmt.Errorf("auditcp: unsupported public key type %T", pub)
}

// Sign creates a LEGACY v1 checkpoint (no chaining). New checkpoints use SignV2; Sign remains for compatibility tests.
func Sign(key crypto.Signer, chain []*x509.Certificate, seq uint64, headHash string, createdAt time.Time) (Checkpoint, error) {
	return signAny(key, chain, Version1, seq, headHash, createdAt, "")
}

// SignV2 creates a v2 checkpoint chained to the previous one (ZeroDigest for the very first).
func SignV2(key crypto.Signer, chain []*x509.Certificate, seq uint64, headHash string, createdAt time.Time, prevDigest string) (Checkpoint, error) {
	return signAny(key, chain, Version, seq, headHash, createdAt, prevDigest)
}

func signAny(key crypto.Signer, chain []*x509.Certificate, version int, seq uint64, headHash string, createdAt time.Time, prev string) (Checkpoint, error) {
	if len(chain) == 0 {
		return Checkpoint{}, errors.New("auditcp: empty certificate chain")
	}
	leaf := chain[0]
	if len(leaf.URIs) != 1 {
		return Checkpoint{}, errors.New("auditcp: SVID must have exactly one URI SAN")
	}
	id := leaf.URIs[0].String()
	createdAt = createdAt.UTC().Truncate(time.Microsecond)
	cp := Checkpoint{Version: version, PrevCheckpointDigest: prev, Seq: seq, HeadHash: headHash, CreatedAt: createdAt.Format(TimeFormat), SpiffeID: id}
	msg, err := CanonicalOf(cp)
	if err != nil {
		return Checkpoint{}, err
	}
	alg, err := algFor(leaf.PublicKey)
	if err != nil {
		return Checkpoint{}, err
	}
	var sig []byte
	switch alg {
	case AlgES256:
		d := sha256.Sum256(msg)
		sig, err = key.Sign(rand.Reader, d[:], crypto.SHA256)
	case AlgES384:
		d := sha512.Sum384(msg)
		sig, err = key.Sign(rand.Reader, d[:], crypto.SHA384)
	case AlgEd25519:
		sig, err = key.Sign(rand.Reader, msg, crypto.Hash(0))
	case AlgPS256:
		d := sha256.Sum256(msg)
		sig, err = key.Sign(rand.Reader, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	}
	if err != nil {
		return Checkpoint{}, fmt.Errorf("auditcp: sign: %w", err)
	}
	cp.Alg, cp.Sig, cp.LeafCertPEM = alg, sig, certPEM(leaf)
	for _, c := range chain[1:] {
		cp.IntermediatesPEM += certPEM(c)
	}
	// Self-check: the signing key must match the certificate.
	if err := verifySig(cp, leaf.PublicKey, msg); err != nil {
		return Checkpoint{}, fmt.Errorf("auditcp: signing key does not match the SVID certificate: %w", err)
	}
	return cp, nil
}

func certPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func verifySig(cp Checkpoint, pub crypto.PublicKey, msg []byte) error {
	alg, err := algFor(pub)
	if err != nil {
		return err
	}
	if cp.Alg != alg {
		return fmt.Errorf("alg %q does not match the certificate key (%s)", cp.Alg, alg)
	}
	ok := false
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var d []byte
		if alg == AlgES256 {
			s := sha256.Sum256(msg)
			d = s[:]
		} else {
			s := sha512.Sum384(msg)
			d = s[:]
		}
		ok = ecdsa.VerifyASN1(k, d, cp.Sig)
	case ed25519.PublicKey:
		ok = ed25519.Verify(k, msg, cp.Sig)
	case *rsa.PublicKey:
		d := sha256.Sum256(msg)
		ok = rsa.VerifyPSS(k, crypto.SHA256, d[:], cp.Sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	}
	if !ok {
		return errors.New("signature invalid")
	}
	return nil
}

// parseCerts decodes every PEM block, which must all be CERTIFICATE; trailing garbage is an error.
func parseCerts(p string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(p)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("trailing data after PEM certificates")
	}
	return out, nil
}
