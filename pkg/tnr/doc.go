// Package tnr implements Transactional No-Regret (TNR) execution: ChronoMCP
// reversibility gating (unknown fails closed, irreversible needs a human
// approval), fenced Resource-Scoped A-Locks, a WAL-backed saga, an oracle
// non-regression hook after every mutation, and a Zero-LLM LIFO compensation
// whose parameters come exclusively from static RFC 9535 JSONPath lookups into
// the step envelope {pre_state, input, output}. Every step and compensation is
// appended to the SHA-256 audit chain.
//
// Fencing: every mutating Executor call carries ExecRequest.FencingToken, the
// Kleppmann token of the step's A-Lock. The engine checks it with
// LockStore.ValidateFence before each mutation, but that check is point-in-time
// (the lease can expire right after it). The Executor is therefore part of the
// protocol: M3b's vtcp-mcp-k8s must enforce the token on the resource itself,
// for example with a resourceVersion compare-and-swap, and reject stale tokens.
//
// Identities are not constructible by callers: Chain.Identity must come from
// auth.FromPeer (SVID verification). Approvers are appended to actor_chain as
// "operator:<decided_by>", taken from the approval row only.
package tnr
