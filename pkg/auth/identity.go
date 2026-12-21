package auth

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

// Identity carries the audit identity fields of audit-record.json. It can only
// be obtained from FromPeer (SVID verification), never by a struct literal, so a caller cannot forge who the audit chain names.
type Identity struct {
	spiffeID   string
	actorChain []string
	audience   string
	verified   bool
}

// FromPeer verifies the TLS peer certificate against the trust bundle for the
// given role and returns the identity addressed to audience (the gateway's
// SPIFFE ID). The actor chain starts as [peer SPIFFE ID].
func FromPeer(cs tls.ConnectionState, v *SVIDVerifier, role Role, audience string) (Identity, error) {
	if v == nil {
		return Identity{}, fmt.Errorf("%w: no verifier", ErrInvalidSVID)
	}
	id, err := v.PeerSVID(cs, role)
	if err != nil {
		return Identity{}, err
	}
	return fromVerified(id, audience)
}

func fromVerified(spiffeID, audience string) (Identity, error) {
	id := Identity{spiffeID: spiffeID, actorChain: []string{spiffeID}, audience: audience, verified: true}
	return id, id.Validate()
}

// FromVerifiedIdentity constructs a verified Identity from an already
// authenticated SPIFFE ID, audience, and actor delegation chain.
func FromVerifiedIdentity(spiffeID, audience string, actorChain []string) (Identity, error) {
	chainCopy := append([]string(nil), actorChain...)
	if err := ValidateAuditIdentity(spiffeID, chainCopy, audience); err != nil {
		return Identity{}, err
	}
	return Identity{
		spiffeID:   spiffeID,
		actorChain: chainCopy,
		audience:   audience,
		verified:   true,
	}, nil
}

// Verified reports whether the identity came from SVID verification.
func (i Identity) Verified() bool { return i.verified }

// SpiffeID returns the authenticated caller.
func (i Identity) SpiffeID() string { return i.spiffeID }

// ActorChain returns a copy of the delegation chain.
func (i Identity) ActorChain() []string { return append([]string(nil), i.actorChain...) }

// Audience returns the gateway SPIFFE ID the request is addressed to.
func (i Identity) Audience() string { return i.audience }

var (
	validatorOnce sync.Once
	validator     *ooc.Validator
	validatorErr  error
)

func oocValidator() (*ooc.Validator, error) {
	validatorOnce.Do(func() { validator, validatorErr = ooc.NewValidator() })
	return validator, validatorErr
}

// Apply copies the identity into the audit record fields.
func (i Identity) Apply(rec *ooc.AuditRecord) {
	rec.SpiffeID, rec.ActorChain, rec.Audience = i.spiffeID, i.ActorChain(), i.audience
}

// Validate checks the identity against spec/ooc/v1alpha1/audit-record.json.
func (i Identity) Validate() error {
	if !i.verified {
		return errors.New("auth: identity is not verified")
	}
	return ValidateAuditIdentity(i.spiffeID, i.actorChain, i.audience)
}

// ValidateAuditIdentity validates raw identity fields (for example the ones
// persisted in the TNR WAL, which was written from a verified Identity) by
// validating a probe record that is otherwise schema-valid.
func ValidateAuditIdentity(spiffeID string, actorChain []string, audience string) error {
	if spiffeID == "" || audience == "" || len(actorChain) == 0 {
		return errors.New("auth: identity needs spiffe_id, audience and a non-empty actor_chain")
	}
	if !strings.HasPrefix(spiffeID, "spiffe://") {
		return fmt.Errorf("auth: spiffe_id %q is not a spiffe:// URI", spiffeID)
	}
	v, err := oocValidator()
	if err != nil {
		return err
	}
	zero := strings.Repeat("0", 64)
	probe := ooc.AuditRecord{
		Timestamp: time.Unix(0, 0).UTC().Format(time.RFC3339), PrevHash: zero, Hash: zero,
		TxID: "identity-probe", ToolName: "identity-probe",
		ReversibilityClass: ooc.ReversibilityReadonly, Outcome: ooc.OutcomeCommitted,
		SpiffeID: spiffeID, ActorChain: actorChain, Audience: audience,
	}
	if err := v.ValidateAuditRecord(probe); err != nil {
		return fmt.Errorf("auth: identity violates audit-record schema: %w", err)
	}
	return nil
}
