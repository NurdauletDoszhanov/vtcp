// Package auth implements workload identity and approval primitives for the
// VTCP gateway: SPIFFE X.509-SVID peer verification (exactly one URI SAN in the
// vtcp.local trust domain, chain verified against a bundle), the audit identity
// fields (spiffe_id, actor_chain, audience), the TokenVerifier seam for the
// Post-MVP Keycloak/RFC 8693 integration (no implementation here, ADR-005
// Lean-MVP) and the ApprovalGate contract implemented by
// graphstore.PGApprovalGate.
package auth
