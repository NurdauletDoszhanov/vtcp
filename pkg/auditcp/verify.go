package auditcp

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

// ExportFormat identifies the export file layout.
const ExportFormat = "vtcp-audit-export/v1"

// Export is the offline audit bundle written by `vtcp audit export`.
// TrustBundlePEM is informational only: Verify never trusts it.
type Export struct {
	Format         string            `json:"format"`
	ExportedAt     string            `json:"exported_at"`
	TrustDomain    string            `json:"trust_domain,omitempty"`
	Records        []ooc.AuditRecord `json:"records"`
	Checkpoints    []Checkpoint      `json:"checkpoints"`
	TrustBundlePEM string            `json:"trust_bundle_pem,omitempty"`
}

// Failure classes (wrapped with %w; the message names the offending item).
var (
	ErrChain        = errors.New("audit chain invalid")
	ErrCheckpoint   = errors.New("audit checkpoint invalid")
	ErrUnsignedTail = errors.New("unsigned tail present")
	// ErrRollback: the export is older or shorter than a pinned, previously seen state.
	ErrRollback = errors.New("audit export is older than the pinned anchor (rollback)")
	// ErrTooMany: more checkpoints than records or than MaxCheckpoints (DoS bound, checked before any x509 work).
	ErrTooMany = errors.New("too many checkpoints")
)

// ReadExport parses an export strictly (size bound, no unknown/duplicate keys).
func ReadExport(r io.Reader) (*Export, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxExportBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxExportBytes {
		return nil, fmt.Errorf("export larger than %d bytes", MaxExportBytes)
	}
	var e Export
	if err := DecodeStrict(raw, &e); err != nil {
		return nil, fmt.Errorf("export: %w", err)
	}
	if e.Format != ExportFormat {
		return nil, fmt.Errorf("export: unsupported format %q (want %q)", e.Format, ExportFormat)
	}
	return &e, nil
}

// Marshal serializes an export (indented, stable field order).
func (e *Export) Marshal() ([]byte, error) {
	e.Format = ExportFormat
	return json.MarshalIndent(e, "", "  ")
}

// ParseTrustBundle reads PEM CA certificates (the output of
// `spire-server bundle show -format pem`) into a pool. At least one is required.
func ParseTrustBundle(pemData []byte) (*x509.CertPool, error) {
	certs, err := parseCerts(string(pemData))
	if err != nil {
		return nil, fmt.Errorf("trust bundle: %w", err)
	}
	if len(certs) == 0 {
		return nil, errors.New("trust bundle: no certificates")
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}

// MaxCheckpoints is the absolute bound on checkpoints in one export.
const MaxCheckpoints = 1_000_000

// CheckpointPin names a checkpoint that must be present in the export.
type CheckpointPin struct {
	Seq      uint64
	HeadHash string
	// Optional extra pins; empty = not checked.
	CreatedAt string // TimeFormat
	SpiffeID  string
}

// Anchor is the compact "last known-good state" an operator stores OUTSIDE the
// cluster and feeds into the next verification (vtcp audit verify --anchor-in).
type Anchor struct {
	Format    string `json:"format"`
	Seq       uint64 `json:"seq"`
	HeadHash  string `json:"head_hash"`
	CreatedAt string `json:"created_at"`
	SpiffeID  string `json:"spiffe_id"`
}

// AnchorFormat identifies the anchor file layout.
const AnchorFormat = "vtcp-audit-anchor/v1"

// Line is the stable one-line rendering printed by verify.
func (a Anchor) Line() string {
	return fmt.Sprintf("anchor seq=%d head_hash=%s created_at=%s spiffe_id=%s", a.Seq, a.HeadHash, a.CreatedAt, a.SpiffeID)
}

// ReadAnchor parses an anchor file strictly.
func ReadAnchor(r io.Reader) (*Anchor, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 1<<16+1))
	if err != nil || len(raw) > 1<<16 {
		return nil, errors.New("anchor: unreadable or too large")
	}
	var a Anchor
	if err := DecodeStrict(raw, &a); err != nil {
		return nil, fmt.Errorf("anchor: %w", err)
	}
	if a.Format != AnchorFormat || !hashRe.MatchString(a.HeadHash) {
		return nil, errors.New("anchor: bad format or head_hash")
	}
	if t, err := time.Parse(TimeFormat, a.CreatedAt); err != nil || t.Format(TimeFormat) != a.CreatedAt {
		return nil, errors.New("anchor: created_at is not in the canonical format")
	}
	if _, err := ParseExpectedID(a.SpiffeID); err != nil {
		return nil, fmt.Errorf("anchor: %w", err)
	}
	return &a, nil
}

// ParseExpectedID validates a SPIFFE ID given on the command line and returns it unchanged.
// It rejects empty/"."/".." path segments, a trailing slash, query, fragment, user info and ports.
func ParseExpectedID(s string) (string, error) {
	if strings.ContainsAny(s, "?#@ \t\r\n\\%") || strings.HasSuffix(s, "/") {
		return "", fmt.Errorf("invalid SPIFFE ID %q: query, fragment, trailing slash and escapes are not allowed", s)
	}
	id, err := spiffeid.FromString(s)
	if err != nil {
		return "", fmt.Errorf("invalid SPIFFE ID %q: %w", s, err)
	}
	for _, seg := range strings.Split(strings.TrimPrefix(id.Path(), "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid SPIFFE ID %q: empty or dot path segment", s)
		}
	}
	if id.String() != s {
		return "", fmt.Errorf("invalid SPIFFE ID %q: not in canonical form (%q)", s, id.String())
	}
	return s, nil
}

// Options configure Verify.
type Options struct {
	// Roots is the trust bundle (required). Nothing in the export is trusted without chaining to it.
	Roots *x509.CertPool
	// ExpectedID is the exact SPIFFE ID of the gateway that signs checkpoints (required).
	ExpectedID string
	// RequireSignedTail turns records after the last checkpoint into an error.
	RequireSignedTail bool
	// Rollback pins (all optional; any one makes the verification "anchored"). They come from state the
	// operator remembered outside the exported data: without them a rollback is not detectable.
	MinSeq           *uint64        // the last checkpoint's seq must be >= MinSeq (0 is meaningless and is not a pin)
	ExpectCheckpoint *CheckpointPin // a checkpoint with exactly this seq and head_hash must be present
	MinCreatedAt     time.Time      // the last checkpoint must be dated at or after this
	// Now is the verification clock for the future-dating check (zero = time.Now).
	Now time.Time
}

// Result summarizes a successful verification.
type Result struct {
	Records           int
	Checkpoints       int
	LastCheckpointSeq uint64
	LastCheckpointAt  time.Time
	UnsignedTail      int     // records after the last checkpoint
	UnsignedTailFrom  uint64  // seq of the first unsigned record (valid if UnsignedTail > 0)
	Anchor            *Anchor // last checkpoint as an anchor (nil if there is no checkpoint)
	Pinned            bool    // at least one rollback pin was given and satisfied; false = rollback NOT detectable
}

const clockSkew = 5 * time.Minute

// Verify checks the export offline. It returns an error wrapping ErrChain,
// ErrCheckpoint or (with RequireSignedTail) ErrUnsignedTail on the first problem.
func Verify(e *Export, o Options) (Result, error) {
	var res Result
	if e == nil || o.Roots == nil {
		return res, errors.New("auditcp: export and trust bundle are required")
	}
	expected, err := ParseExpectedID(o.ExpectedID)
	if err != nil {
		return res, fmt.Errorf("auditcp: expected SPIFFE ID: %w", err)
	}
	if len(e.Checkpoints) > MaxCheckpoints || len(e.Checkpoints) > len(e.Records) {
		// strictly increasing seq means at most one checkpoint per record; refuse before any parsing
		return res, fmt.Errorf("%w: %d checkpoints for %d records", ErrTooMany, len(e.Checkpoints), len(e.Records))
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	if len(e.Records) == 0 {
		return res, fmt.Errorf("%w: no records", ErrChain)
	}
	v, err := ooc.NewValidator()
	if err != nil {
		return res, err
	}
	if err := v.VerifyAuditChain(e.Records); err != nil {
		return res, fmt.Errorf("%w: %v", ErrChain, err)
	}
	res.Records = len(e.Records)

	var prevSeq uint64
	var prevAt time.Time
	for i, cp := range e.Checkpoints {
		at, err := verifyCheckpoint(cp, o.Roots, expected, now)
		if err != nil {
			return res, fmt.Errorf("%w: checkpoint[%d] seq %d: %v", ErrCheckpoint, i, cp.Seq, err)
		}
		if cp.Seq >= uint64(len(e.Records)) { // records are contiguous from 0, so seq == index
			return res, fmt.Errorf("%w: checkpoint[%d] seq %d is beyond the chain (%d records: chain truncated)", ErrCheckpoint, i, cp.Seq, len(e.Records))
		}
		rec := e.Records[cp.Seq]
		if rec.Hash != cp.HeadHash {
			return res, fmt.Errorf("%w: checkpoint[%d] head_hash does not match the record at seq %d", ErrCheckpoint, i, cp.Seq)
		}
		rts, err := time.Parse(time.RFC3339Nano, rec.Timestamp)
		if err != nil {
			return res, fmt.Errorf("%w: record %d timestamp: %v", ErrChain, cp.Seq, err)
		}
		if at.Before(rts.UTC().Truncate(time.Microsecond)) {
			return res, fmt.Errorf("%w: checkpoint[%d] is dated before the record it covers", ErrCheckpoint, i)
		}
		if i > 0 && (cp.Seq <= prevSeq || at.Before(prevAt)) {
			return res, fmt.Errorf("%w: checkpoint[%d] seq %d / %s is not after checkpoint[%d] (replayed or reordered)", ErrCheckpoint, i, cp.Seq, cp.CreatedAt, i-1)
		}
		if err := checkChain(e.Checkpoints, i); err != nil {
			return res, fmt.Errorf("%w: checkpoint[%d] seq %d: %v", ErrCheckpoint, i, cp.Seq, err)
		}
		prevSeq, prevAt = cp.Seq, at
	}
	res.Checkpoints = len(e.Checkpoints)
	if n := len(e.Checkpoints); n > 0 {
		res.LastCheckpointSeq, res.LastCheckpointAt = prevSeq, prevAt
		res.UnsignedTail = len(e.Records) - 1 - int(prevSeq)
		res.UnsignedTailFrom = prevSeq + 1
	} else {
		res.UnsignedTail = len(e.Records)
	}
	if n := len(e.Checkpoints); n > 0 {
		last := e.Checkpoints[n-1]
		res.Anchor = &Anchor{Format: AnchorFormat, Seq: last.Seq, HeadHash: last.HeadHash, CreatedAt: last.CreatedAt, SpiffeID: last.SpiffeID}
	}
	if err := checkPins(e, o, res); err != nil {
		return res, err
	}
	res.Pinned = pinned(o)
	if res.UnsignedTail > 0 && o.RequireSignedTail {
		return res, fmt.Errorf("%w: %d record(s) after the last checkpoint", ErrUnsignedTail, res.UnsignedTail)
	}
	return res, nil
}

// checkChain enforces version ordering (v1* then v2*) and the prev_checkpoint_digest links of v2.
func checkChain(cps []Checkpoint, i int) error {
	cp := cps[i]
	if cp.Version == Version1 {
		if i > 0 && cps[i-1].Version == Version {
			return errors.New("version 1 checkpoint after a version 2 checkpoint")
		}
		return nil
	}
	want := ZeroDigest
	if i > 0 {
		d, err := Digest(cps[i-1])
		if err != nil {
			return err
		}
		want = d
	}
	if cp.PrevCheckpointDigest != want {
		return errors.New("prev_checkpoint_digest does not match the previous checkpoint (gap, swap or insertion)")
	}
	return nil
}

// pinned reports whether any pin that can actually reject something is set (MinSeq 0 never can).
func pinned(o Options) bool {
	return (o.MinSeq != nil && *o.MinSeq > 0) || o.ExpectCheckpoint != nil || !o.MinCreatedAt.IsZero()
}

func checkPins(e *Export, o Options, res Result) error {
	if !pinned(o) {
		return nil
	}
	if res.Anchor == nil {
		return fmt.Errorf("%w: pins given but the export holds no checkpoint", ErrRollback)
	}
	if o.MinSeq != nil && *o.MinSeq > 0 && res.LastCheckpointSeq < *o.MinSeq {
		return fmt.Errorf("%w: last checkpoint seq %d < pinned min-seq %d", ErrRollback, res.LastCheckpointSeq, *o.MinSeq)
	}
	if !o.MinCreatedAt.IsZero() && res.LastCheckpointAt.Before(o.MinCreatedAt.UTC().Truncate(time.Microsecond)) {
		return fmt.Errorf("%w: last checkpoint is dated %s, before pinned min-created-at %s", ErrRollback,
			res.LastCheckpointAt.Format(TimeFormat), o.MinCreatedAt.UTC().Format(TimeFormat))
	}
	if p := o.ExpectCheckpoint; p != nil {
		found := false
		for _, cp := range e.Checkpoints {
			if cp.Seq == p.Seq {
				if cp.HeadHash != p.HeadHash {
					return fmt.Errorf("%w: checkpoint seq %d has a different head_hash than pinned", ErrRollback, p.Seq)
				}
				if p.CreatedAt != "" && cp.CreatedAt != p.CreatedAt {
					return fmt.Errorf("%w: checkpoint seq %d has created_at %s, pinned %s", ErrRollback, p.Seq, cp.CreatedAt, p.CreatedAt)
				}
				if p.SpiffeID != "" && cp.SpiffeID != p.SpiffeID {
					return fmt.Errorf("%w: checkpoint seq %d is signed by %s, pinned %s", ErrRollback, p.Seq, cp.SpiffeID, p.SpiffeID)
				}
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%w: pinned checkpoint seq %d is missing", ErrRollback, p.Seq)
		}
	}
	return nil
}

// verifyCheckpoint checks everything about one checkpoint that does not need the chain.
func verifyCheckpoint(cp Checkpoint, roots *x509.CertPool, wantID string, now time.Time) (time.Time, error) {
	if cp.Version != Version1 && cp.Version != Version {
		return time.Time{}, fmt.Errorf("unsupported version %d", cp.Version)
	}
	if cp.Version == Version1 && cp.PrevCheckpointDigest != "" {
		return time.Time{}, errors.New("version 1 checkpoint must not carry prev_checkpoint_digest")
	}
	if cp.Version == Version && !hashRe.MatchString(cp.PrevCheckpointDigest) {
		return time.Time{}, errors.New("version 2 checkpoint requires a valid prev_checkpoint_digest")
	}
	at, err := time.Parse(TimeFormat, cp.CreatedAt)
	if err != nil || at.Format(TimeFormat) != cp.CreatedAt {
		return time.Time{}, errors.New("created_at is not in the canonical format")
	}
	if at.After(now.Add(clockSkew)) {
		return time.Time{}, errors.New("created_at is in the future")
	}
	if cp.SpiffeID != wantID {
		return time.Time{}, fmt.Errorf("signer %q is not the expected gateway identity %q", cp.SpiffeID, wantID)
	}
	leaves, err := parseCerts(cp.LeafCertPEM)
	if err != nil || len(leaves) != 1 {
		return time.Time{}, fmt.Errorf("leaf_cert_pem must hold exactly one certificate (%v)", err)
	}
	inter, err := parseCerts(cp.IntermediatesPEM)
	if err != nil || len(inter) > 4 {
		return time.Time{}, fmt.Errorf("bad intermediates (%v)", err)
	}
	leaf := leaves[0]
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return time.Time{}, errors.New("signer certificate is a CA or lacks digitalSignature")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != wantID || len(leaf.DNSNames)+len(leaf.EmailAddresses)+len(leaf.IPAddresses) != 0 {
		return time.Time{}, errors.New("signer certificate must carry exactly one URI SAN equal to the expected SPIFFE ID")
	}
	ip := x509.NewCertPool()
	for _, c := range inter {
		ip.AddCert(c)
	}
	// Valid AT created_at: SVIDs rotate, so the certificate may be expired now.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: ip, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return time.Time{}, fmt.Errorf("signer certificate does not chain to the trust bundle at %s: %v", cp.CreatedAt, err)
	}
	msg, err := CanonicalOf(cp)
	if err != nil {
		return time.Time{}, err
	}
	if err := verifySig(cp, leaf.PublicKey, msg); err != nil {
		return time.Time{}, err
	}
	return at, nil
}

// ParseCheckpointPin parses SEQ:HEAD_HASH[:CREATED_AT[:SPIFFE_ID]]. CREATED_AT has the fixed TimeFormat
// (it contains colons, so it is taken by length); it may be empty ("SEQ:HASH::ID") to pin only the signer.
func ParseCheckpointPin(s string) (CheckpointPin, error) {
	bad := func(why string) (CheckpointPin, error) {
		return CheckpointPin{}, fmt.Errorf("checkpoint pin must be SEQ:HEAD_HASH[:CREATED_AT[:SPIFFE_ID]]: %s", why)
	}
	seqS, rest, ok := strings.Cut(s, ":")
	n, err := strconv.ParseUint(seqS, 10, 64)
	if !ok || err != nil || seqS != strconv.FormatUint(n, 10) {
		return bad("bad seq")
	}
	if len(rest) < 64 || !hashRe.MatchString(rest[:64]) {
		return bad("bad head_hash")
	}
	p := CheckpointPin{Seq: n, HeadHash: rest[:64]}
	rest = rest[64:]
	if rest == "" {
		return p, nil
	}
	if rest[0] != ':' {
		return bad("expected ':' after head_hash")
	}
	rest = rest[1:]
	if rest == "" {
		return bad("trailing ':'")
	}
	if rest[0] != ':' { // CREATED_AT present
		if len(rest) < len(TimeFormat) {
			return bad("bad created_at")
		}
		at, err := time.Parse(TimeFormat, rest[:len(TimeFormat)])
		if err != nil || at.Format(TimeFormat) != rest[:len(TimeFormat)] {
			return bad("created_at must be " + TimeFormat)
		}
		p.CreatedAt, rest = rest[:len(TimeFormat)], rest[len(TimeFormat):]
		if rest == "" {
			return p, nil
		}
	}
	if rest[0] != ':' {
		return bad("expected ':' before spiffe_id")
	}
	if _, err := ParseExpectedID(rest[1:]); err != nil {
		return bad(err.Error())
	}
	p.SpiffeID = rest[1:]
	return p, nil
}
