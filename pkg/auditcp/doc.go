// Package auditcp implements signed audit checkpoints for the VTCP audit hash
// chain (ADR-005) and their offline verification.
//
// # What this does and does not protect
//
// The chain in PostgreSQL (pkg/ooc.ComputeAuditHash) is tamper-evident only to
// someone who already knows the head: whoever can write the database can rewrite
// the whole chain consistently. A checkpoint is the gateway's signature over the
// chain head, made with its X.509-SVID private key. Verification needs the
// export file and a SPIFFE trust bundle file, nothing else (no database, no
// network). Trust comes only from the trust bundle file: certificates in the
// export are never trusted unless they chain to it.
//
// Detected from the export and the trust bundle alone:
//   - a modified, deleted, inserted or reordered record, and a chain rewritten
//     consistently up to a checkpoint (the checkpoint's head_hash no longer matches);
//   - truncation of the chain below the last checkpoint it still contains;
//   - a forged, altered, swapped, duplicated or re-ordered checkpoint, a
//     checkpoint from the wrong identity or trust domain, or one signed with a
//     certificate not valid at created_at;
//   - a gap or swap in the v2 checkpoint chain (prev_checkpoint_digest), except
//     that removing the NEWEST checkpoints leaves a valid chain (see below).
//
// NOT detected without an external anchor (rollback):
//   - an attacker with database write access who deletes the newest checkpoint(s)
//     together with every record after the previous one produces a shorter,
//     internally consistent export that verifies, even with RequireSignedTail.
//     Nothing inside the export can say that more existed. Defence: remember the
//     last verified state OUTSIDE the cluster (the "anchor": last checkpoint
//     seq, head_hash, created_at) and pass it back as pins (Options.MinSeq,
//     ExpectCheckpoint, MinCreatedAt; CLI --min-seq, --expect-checkpoint,
//     --min-created-at, --anchor-in). Result.Pinned is false when no pin was
//     given, and the CLI then prints "no anchor: rollback not detectable".
//   - records after the last checkpoint (the "unsigned tail") can be rewritten
//     or dropped undetected; they are only reported, and RequireSignedTail fails
//     on them. Checkpoint cadence bounds how long that tail can be.
//   - a holder of an SVID private key (even of an expired one) can sign
//     checkpoints dated anywhere inside that certificate's validity window, i.e.
//     backdate. Monotonic checkpoint order, "not before the record it covers" and
//     "not in the future" narrow this, they do not remove it. Short SVID
//     lifetimes and the anchor are the mitigations.
//
// # Canonical bytes
//
// Version 2 (written since M5a1 round 2) signs exactly these six lines, each
// terminated by "\n", ASCII, nothing else:
//
//	vtcp-audit-checkpoint/v2
//	seq=<decimal, no leading zeros>
//	head_hash=<64 lowercase hex: the hash of the audit record with that seq>
//	created_at=<UTC, "2006-01-02T15:04:05.000000Z", fixed 6 fractional digits>
//	spiffe_id=<signer SPIFFE ID, a valid spiffe:// URI>
//	prev_checkpoint_digest=<64 lowercase hex>
//
// prev_checkpoint_digest is the sha256 of the previous checkpoint's canonical
// bytes (its own version's form), or 64 zeros for the first checkpoint ever.
// Version 1 omits the last line and uses the header "vtcp-audit-checkpoint/v1";
// it is still readable and verifiable, but never written. A chain may be
// v1,...,v1,v2,...,v2 and never the other way round. The first line carries the
// version, so layouts cannot be confused; no field can contain "\n" (hash is
// hex, the time has a fixed format, the SPIFFE ID is validated), so the
// encoding is injective.
//
// # Signature algorithms
//
// Chosen by the signer's SVID public key type and re-derived by the verifier
// from the certificate (the "alg" field must agree, it is never trusted):
// ecdsa-p256-sha256 (SPIRE default, ASN.1 DER over SHA-256 of the message),
// ecdsa-p384-sha384, ed25519 (over the message), rsa-pss-sha256 (>= 2048 bit,
// salt length = hash length).
//
// # Verification rules (Verify)
//
//   - the export is parsed strictly: no unknown fields, no duplicate keys
//     (case-insensitive), no trailing data, bounded size; more checkpoints than
//     records (or MaxCheckpoints) is refused before any certificate is parsed;
//   - the expected SPIFFE ID must be canonical (no dot segments, trailing slash,
//     query, fragment, escapes);
//   - the hash chain is recomputed from genesis (ooc.Validator.VerifyAuditChain);
//   - every checkpoint: version 1 or 2, canonical created_at, signer certificate
//     chains to the trust bundle at created_at (so rotated SVIDs verify), is a
//     non-CA leaf with digitalSignature and exactly one URI SAN equal to the
//     expected SPIFFE ID (exact match), the signature verifies, head_hash equals
//     the hash of the record at seq, created_at is not before that record's
//     timestamp and not in the future;
//   - checkpoints are strictly increasing in seq and non-decreasing in
//     created_at, and v2 digests link each checkpoint to its predecessor.
//
// # Concurrency
//
// Checkpointer.Tick reads the head and the last checkpoint, signs and inserts in
// one transaction holding audit_chain_head FOR UPDATE (the lock appenders take),
// so two gateway replicas cannot write duplicate seqs or fork the digest chain.
package auditcp
