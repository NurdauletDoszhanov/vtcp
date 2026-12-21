package auth

import "context"

// TokenClaims are the verified claims a TokenVerifier extracts from an access
// token (RFC 8693 token exchange result, RFC 8705 certificate binding).
type TokenClaims struct {
	Subject    string
	Audience   string
	ActorChain []string // nested "act" claims, outermost first
	// CNFX5tS256 is the cnf.x5t#S256 certificate thumbprint the token is bound to.
	CNFX5tS256 string
}

// TokenVerifier is the Keycloak seam (Post-MVP, ADR-005 Lean-MVP). There is
// deliberately no implementation in this repository yet: the gateway MVP
// authenticates callers by SVID only. A future implementation must verify the
// signature and require claims.CNFX5tS256 to equal the peer SVID thumbprint.
type TokenVerifier interface {
	Verify(ctx context.Context, rawToken, peerSPIFFEID string) (TokenClaims, error)
}
