package auth_test

import (
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/NurdauletDoszhanov/vtcp/pkg/auth"
	"github.com/NurdauletDoszhanov/vtcp/pkg/auth/authtest"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

const (
	callerID  = "spiffe://vtcp.local/ns/vtcp/sa/finops"
	gatewayID = "spiffe://vtcp.local/ns/vtcp/sa/gateway"
)

func TestFromPeerBuildsVerifiedIdentityAndApplies(t *testing.T) {
	ca := authtest.NewCA(t)
	id := ca.Identity(t, callerID, gatewayID)
	if !id.Verified() || id.SpiffeID() != callerID || id.Audience() != gatewayID {
		t.Fatalf("identity %+v", id)
	}
	if c := id.ActorChain(); len(c) != 1 || c[0] != callerID {
		t.Fatalf("chain %v", c)
	}
	var rec ooc.AuditRecord
	id.Apply(&rec)
	if rec.SpiffeID != callerID || rec.Audience != gatewayID || len(rec.ActorChain) != 1 {
		t.Fatalf("apply: %+v", rec)
	}
	rec.ActorChain[0] = "mutated"
	if id.ActorChain()[0] != callerID {
		t.Fatal("Apply and ActorChain must copy")
	}
}

func TestZeroIdentityIsUnverified(t *testing.T) {
	var zero auth.Identity
	if zero.Verified() || zero.Validate() == nil {
		t.Fatal("zero identity must be rejected")
	}
}

func TestFromPeerRejectsUnverifiedPeersAndBadAudience(t *testing.T) {
	ca, evil := authtest.NewCA(t), authtest.NewCA(t)
	leaf := func(c *authtest.CA, id string) tls.ConnectionState {
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{c.Leaf(t, id)}}
	}
	v := ca.Verifier()
	cases := map[string]func() error{
		"unknown CA": func() error { _, err := auth.FromPeer(leaf(evil, callerID), v, auth.RoleClient, gatewayID); return err },
		"no peer": func() error {
			_, err := auth.FromPeer(tls.ConnectionState{}, v, auth.RoleClient, gatewayID)
			return err
		},
		"nil verif": func() error { _, err := auth.FromPeer(leaf(ca, callerID), nil, auth.RoleClient, gatewayID); return err },
		"empty aud": func() error { _, err := auth.FromPeer(leaf(ca, callerID), v, auth.RoleClient, ""); return err },
		"aud spaces": func() error {
			_, err := auth.FromPeer(leaf(ca, callerID), v, auth.RoleClient, "spiffe://x/a b")
			return err
		},
	}
	for name, f := range cases {
		if f() == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestValidateAuditIdentity(t *testing.T) {
	bad := [][3]any{
		{"https://x.example/a", []string{"a"}, gatewayID},
		{"spiffe://vtcp.local/ns/../x", []string{"a"}, gatewayID},
		{callerID, []string{""}, gatewayID},
		{callerID, []string{}, gatewayID},
		{callerID, []string{"a"}, ""},
	}
	for i, b := range bad {
		if auth.ValidateAuditIdentity(b[0].(string), b[1].([]string), b[2].(string)) == nil {
			t.Fatalf("case %d must be rejected", i)
		}
	}
	if err := auth.ValidateAuditIdentity(callerID, []string{callerID, "operator:alice"}, gatewayID); err != nil {
		t.Fatal(err)
	}
}

func TestFromVerifiedIdentity(t *testing.T) {
	chain := []string{callerID, "operator:alice"}
	id, err := auth.FromVerifiedIdentity(callerID, gatewayID, chain)
	if err != nil {
		t.Fatalf("FromVerifiedIdentity: %v", err)
	}
	if !id.Verified() || id.SpiffeID() != callerID || id.Audience() != gatewayID {
		t.Fatalf("unexpected identity: %+v", id)
	}
	if err := id.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	// Mutating caller slice must not mutate Identity.
	chain[0] = "mutated-input"
	chain[1] = "mutated-op"
	got := id.ActorChain()
	if len(got) != 2 || got[0] != callerID || got[1] != "operator:alice" {
		t.Fatalf("ActorChain mutated via input slice: %v", got)
	}
	// Mutating returned ActorChain must not mutate Identity.
	got[0] = "mutated-output"
	if id.ActorChain()[0] != callerID {
		t.Fatal("ActorChain must return a defensive copy")
	}
	var rec ooc.AuditRecord
	id.Apply(&rec)
	if rec.SpiffeID != callerID || rec.Audience != gatewayID || len(rec.ActorChain) != 2 {
		t.Fatalf("Apply: %+v", rec)
	}
}

func TestFromVerifiedIdentityRejectsInvalidAndStaysUnverified(t *testing.T) {
	cases := map[string]struct {
		spiffeID string
		audience string
		chain    []string
	}{
		"empty spiffeID":      {"", gatewayID, []string{callerID}},
		"non-spiffe scheme":   {"https://vtcp.local/ns/a/sa/b", gatewayID, []string{callerID}},
		"dot segment":         {"spiffe://vtcp.local/ns/../sa/b", gatewayID, []string{callerID}},
		"empty audience":      {callerID, "", []string{callerID}},
		"non-URI audience":    {callerID, "gateway", []string{callerID}},
		"audience whitespace": {callerID, "spiffe://vtcp.local/a b", []string{callerID}},
		"nil actorChain":      {callerID, gatewayID, nil},
		"empty actorChain":    {callerID, gatewayID, []string{}},
		"empty chain element": {callerID, gatewayID, []string{callerID, ""}},
	}
	for name, tc := range cases {
		id, err := auth.FromVerifiedIdentity(tc.spiffeID, tc.audience, tc.chain)
		if err == nil {
			t.Fatalf("%s: expected error, got nil", name)
		}
		if id.Verified() {
			t.Fatalf("%s: invalid identity must have Verified()==false", name)
		}
		if id.SpiffeID() != "" || id.Audience() != "" || len(id.ActorChain()) != 0 {
			t.Fatalf("%s: invalid identity must be zero value, got %+v", name, id)
		}
	}
}

func TestOperationDigestBindsEveryField(t *testing.T) {
	base, err := auth.OperationDigest(callerID, "k8s_scale", "ns/a", "tx", 1, []byte(`{"b":2,"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	same, _ := auth.OperationDigest(callerID, "k8s_scale", "ns/a", "tx", 1, []byte(`{ "a": 1, "b": 2 }`))
	if same != base {
		t.Fatal("formatting/key order must not change the digest")
	}
	for name, f := range map[string]func() (string, error){
		"requester": func() (string, error) {
			return auth.OperationDigest(gatewayID, "k8s_scale", "ns/a", "tx", 1, []byte(`{"a":1,"b":2}`))
		},
		"tool": func() (string, error) {
			return auth.OperationDigest(callerID, "other", "ns/a", "tx", 1, []byte(`{"a":1,"b":2}`))
		},
		"resource": func() (string, error) {
			return auth.OperationDigest(callerID, "k8s_scale", "ns/b", "tx", 1, []byte(`{"a":1,"b":2}`))
		},
		"tx": func() (string, error) {
			return auth.OperationDigest(callerID, "k8s_scale", "ns/a", "tx2", 1, []byte(`{"a":1,"b":2}`))
		},
		"step": func() (string, error) {
			return auth.OperationDigest(callerID, "k8s_scale", "ns/a", "tx", 2, []byte(`{"a":1,"b":2}`))
		},
		"args": func() (string, error) {
			return auth.OperationDigest(callerID, "k8s_scale", "ns/a", "tx", 1, []byte(`{"a":1,"b":3}`))
		},
	} {
		d, err := f()
		if err != nil || d == base {
			t.Fatalf("%s must change the digest (%v)", name, err)
		}
	}
	if _, err := auth.OperationDigest(callerID, "t", "r", "tx", 0, []byte(`{nope`)); err == nil {
		t.Fatal("invalid args JSON must error")
	}
}
