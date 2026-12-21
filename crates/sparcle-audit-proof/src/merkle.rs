//! Canonical Merkle algorithm — Phase parity-Wave3.F2.
//!
//! Cross-product byte-compatibility for `AuditSink::seal_range`
//! depends on every impl using **identical**:
//!
//! 1. **Canonical event hash** — same JSON field ordering, same
//!    timestamp format (RFC 3339 with nanosecond precision, UTC `Z`),
//!    same Option encoding (`null` for None, NOT omitted), same
//!    `serde_json::to_vec` byte sequence.
//! 2. **Tree fold** — RFC 6962-style: leaves and interior nodes are
//!    hashed under distinct domain-separation prefixes (`0x00` /
//!    `0x01`), and an odd node is promoted unchanged rather than
//!    duplicated. See [`merkle_root_from_leaves`] for why the earlier
//!    Bitcoin-style duplicate-last-leaf fold was forgeable.
//!
//! ## Reference contract: matches `aeira-audit-pg`
//!
//! This module's encoding is the canonical contract, byte-identical
//! to `aeira-audit-pg::canonical_event_hash` (the regulator-facing
//! reference impl). Specifically:
//!
//! - Fields emitted in lex order: `action, at, decision, principal,
//!   reason, resource, tenant_id, trace_id`.
//! - `at` formatted via `to_rfc3339_opts(SecondsFormat::Nanos, true)`
//!   → e.g. `2026-05-11T12:00:00.000000000Z`.
//! - `reason: None` and `trace_id: None` emit `"reason": null`.
//! - Hash output is raw 32-byte SHA-256 (caller hex-encodes for
//!   display).
//!
//! ## Pre-launch alignment (2026-05-11)
//!
//! `bolt-api/src/security/audit/sink.rs::BoltAuditSink::hash_event`
//! now delegates directly to this module's
//! `canonical_event_hash_bytes`, so Bolt and Aeira produce
//! byte-identical leaf hashes by construction. The historical
//! `CanonicalEvent` newtype with `at_micros` was removed before
//! any production audit chain shipped (zero customers).
//! Ratchet test: `bolt_canonical_hash_matches_conformance` in
//! `bolt-api/src/security/audit/sink.rs`.
//!
//! Why the algorithm lives in conformance:
//! - Anchors the contract in a place neither product owns
//!   exclusively.
//! - Lets regulators run independent verification using only
//!   `aeira-traits-conformance` + the raw event list.
//! - Encourages impls to call into this code path for production
//!   sealing once the wire-up lands.

use sha2::{Digest, Sha256};

use crate::event::AuditEvent;

/// Audit hash-domain version. Selects **which fields** the canonical
/// event hash covers. The version is signed into the Merkle root (see
/// `aeira-audit-pg::signing_payload`) and recorded on the sealed
/// [`AuditProofRoot`], so a bundle carries the domain it was sealed
/// under and verification recomputes under the *matching* one.
///
/// This is the single source of truth for the domain: seal, verify, the
/// live-table recompute, and the regulator-facing conformance surface
/// all route through [`canonical_json_versioned`]. There is no second
/// copy of the field allowlist anywhere.
///
/// Dual-domain, NOT re-seal: every root sealed before this type existed
/// is [`HashVersion::V1`] and MUST keep verifying byte-for-byte, so V1's
/// encoding is frozen forever. New seals use [`HashVersion::CURRENT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashVersion {
    /// Legacy domain (pre-2026-08). Eight fields; **omits** the GDPR
    /// record-of-processing columns `lawful_basis` + `purpose`. Frozen.
    V1,
    /// Corrected domain. Adds `lawful_basis` + `purpose` in lex position
    /// so those GDPR fields are attested — under V1 they were stored but
    /// unhashed, hence forgeable on the live table with DB write access.
    V2,
    /// Adds `serving_region` + `policy_version` in lex position.
    ///
    /// `serving_region` turns data residency from a configuration claim into
    /// signed evidence; `policy_version` makes a sealed decision
    /// *reproducible* rather than merely tamper-evident. Both are attested
    /// rather than merely stored for the same reason V2 exists: a field that
    /// can be edited on the live table without breaking the chain is a false
    /// proof, which is worse than an absent one.
    V3,
}

impl HashVersion {
    /// The domain new seals use. Bumping this is how a corrected domain
    /// becomes the default while every prior version keeps verifying.
    pub const CURRENT: HashVersion = HashVersion::V3;

    /// Every version this build knows, oldest first.
    ///
    /// # Why this exists
    ///
    /// So a guard can enumerate the hash domains instead of restating them.
    /// `aeira-audit-pg` had a test asserting that its SELECT list fetched
    /// every hash-covered column, written as a literal list of V1's eight
    /// plus V2's two. V3 added `serving_region` and `policy_version` and the
    /// literal was not updated, so the test kept passing while the live-table
    /// verify path could no longer reproduce a V3 hash for any row that
    /// carried either column. Measured on a 1,565,844-row table where both
    /// columns were set on every row: every honest row read as tampered and
    /// the chain could not seal at all.
    ///
    /// A `match` on `HashVersion` is exhaustive, but a hardcoded list of
    /// strings is not, so adding a variant must also extend this constant.
    /// `all_variants_are_listed` fails if it does not.
    pub const ALL: &'static [HashVersion] =
        &[HashVersion::V1, HashVersion::V2, HashVersion::V3];

    /// Wire/DB integer tag. Stored in `audit_merkle_roots.hash_version`
    /// and on [`AuditProofRoot`].
    #[must_use]
    pub fn as_u32(self) -> u32 {
        match self {
            HashVersion::V1 => 1,
            HashVersion::V2 => 2,
            HashVersion::V3 => 3,
        }
    }

    /// Parse the integer tag back to a domain. Returns `None` for an
    /// unknown version so verification can fail closed rather than
    /// silently recompute under the wrong (or a default) domain.
    #[must_use]
    pub fn from_u32(v: u32) -> Option<HashVersion> {
        match v {
            1 => Some(HashVersion::V1),
            2 => Some(HashVersion::V2),
            3 => Some(HashVersion::V3),
            _ => None,
        }
    }
}

/// Canonical JSON encoding of an `AuditEvent` under a given
/// [`HashVersion`], byte-identical to
/// `aeira-audit-pg::canonical_event_hash`.
///
/// Common to both versions:
/// - Fields emitted in **lex order** of key.
/// - `at` formatted as RFC 3339 with **nanosecond** precision and `Z`
///   suffix: e.g. `2026-05-11T12:00:00.000000000Z`.
/// - `None` emits `null` (NOT omitted).
/// - Output produced via `serde_json::to_vec` so the byte sequence
///   matches what aeira-audit-pg hashes over.
///
/// Per version:
/// - [`HashVersion::V1`] — `action, at, decision, principal, reason,
///   resource, tenant_id, trace_id` (8 fields). **Frozen.**
/// - [`HashVersion::V2`] — the same plus `lawful_basis` (after
///   `decision`) and `purpose` (after `principal`), in lex position
///   (10 fields).
/// - [`HashVersion::V3`] — the same plus `policy_version` (after
///   `lawful_basis`) and `serving_region` (after `resource`), in lex
///   position (12 fields).
///
/// Changing an existing version's encoding is a breaking change to the
/// audit contract and invalidates every root sealed under it. A new
/// domain is added as a new `HashVersion` arm, never by editing an
/// existing one.
pub fn canonical_json_versioned(event: &AuditEvent, version: HashVersion) -> Vec<u8> {
    let at = event
        .at
        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    // serde_json::to_vec preserves the insertion order below
    // (serde_json uses a key-ordered map internally for json!{}).
    let v = match version {
        HashVersion::V1 => serde_json::json!({
            "action":    event.action,
            "at":        at,
            "decision":  event.decision,
            "principal": event.principal,
            "reason":    event.reason,
            "resource":  event.resource,
            "tenant_id": event.tenant_id,
            "trace_id":  event.trace_id,
        }),
        HashVersion::V2 => serde_json::json!({
            "action":       event.action,
            "at":           at,
            "decision":     event.decision,
            "lawful_basis": event.lawful_basis,
            "principal":    event.principal,
            "purpose":      event.purpose,
            "reason":       event.reason,
            "resource":     event.resource,
            "tenant_id":    event.tenant_id,
            "trace_id":     event.trace_id,
        }),
        // Twelve fields, in lex order like every domain before it:
        // `policy_version` falls between `lawful_basis` and `principal`
        // ("po" < "pr"), `serving_region` between `resource` and `tenant_id`.
        HashVersion::V3 => serde_json::json!({
            "action":         event.action,
            "at":             at,
            "decision":       event.decision,
            "lawful_basis":   event.lawful_basis,
            "policy_version": event.policy_version,
            "principal":      event.principal,
            "purpose":        event.purpose,
            "reason":         event.reason,
            "resource":       event.resource,
            "serving_region": event.serving_region,
            "tenant_id":      event.tenant_id,
            "trace_id":       event.trace_id,
        }),
    };
    serde_json::to_vec(&v).expect("canonical JSON serialization is total")
}

/// Canonical JSON under the **legacy** [`HashVersion::V1`] domain.
/// Retained as the byte-frozen back-compat entry point; equivalent to
/// `canonical_json_versioned(event, HashVersion::V1)`.
pub fn canonical_json(event: &AuditEvent) -> Vec<u8> {
    canonical_json_versioned(event, HashVersion::V1)
}

/// Canonical event hash under `version`: raw 32-byte SHA-256 of
/// [`canonical_json_versioned`]. Matches aeira-audit-pg's
/// `canonical_event_hash` byte-for-byte.
pub fn canonical_event_hash_bytes_versioned(
    event: &AuditEvent,
    version: HashVersion,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(canonical_json_versioned(event, version));
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// Canonical event hash under the **legacy** [`HashVersion::V1`] domain.
/// Byte-frozen back-compat entry point.
pub fn canonical_event_hash_bytes(event: &AuditEvent) -> [u8; 32] {
    canonical_event_hash_bytes_versioned(event, HashVersion::V1)
}

/// Canonical event hash: hex-encoded form of `canonical_event_hash_bytes`.
/// Convenience for callers that compare strings / log roots.
pub fn canonical_event_hash(event: &AuditEvent) -> String {
    hex_encode(&canonical_event_hash_bytes(event))
}

/// Domain-separation prefixes (RFC 6962 §2.1). Hashing a leaf and
/// hashing an interior node under different prefixes is what stops an
/// attacker from presenting an interior node as if it were a leaf.
const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Hash one leaf: `SHA-256(0x00 ‖ leaf)`.
fn leaf_hash(leaf: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([LEAF_PREFIX]);
    h.update(leaf);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// Hash an interior node: `SHA-256(0x01 ‖ left ‖ right)`.
fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([NODE_PREFIX]);
    h.update(left);
    h.update(right);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// **The** canonical Merkle fold — the single chokepoint every audit
/// implementation calls (`aeira-audit-pg` at seal time,
/// `aeira-audit-verify` at verify time). Takes pre-computed 32-byte
/// leaves so both hash-of-event and hash-of-row callers share one tree.
///
/// # Construction (audit chain v2, RFC 6962-style)
///
/// - leaf:  `SHA-256(0x00 ‖ leaf_bytes)`
/// - node:  `SHA-256(0x01 ‖ left ‖ right)`
/// - an odd node at any layer is **promoted unchanged** to the next
///   layer; it is never duplicated.
/// - empty input returns 32 zero bytes (callers should guard; a root
///   over no events is meaningless).
///
/// # Why not the previous Bitcoin-style fold
///
/// v1 duplicated the last node on an odd layer and used no domain
/// separation. That made the tree shape ambiguous: the leaf list
/// `[a, b, c]` and the *different* list `[a, b, c, c]` folded to the
/// **same root**, so a forged event stream could collide with a
/// legitimately sealed root (the CVE-2012-2459 class). Promotion plus
/// leaf/node domain separation removes both degrees of freedom: every
/// distinct leaf sequence yields a distinct root.
///
/// Changing this fold is a breaking change to the audit contract and
/// invalidates every root sealed under v1 — which is intentional here,
/// because those roots were produced by a defeatable construction.
pub fn merkle_root_from_leaves(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut layer: Vec<[u8; 32]> = leaves.iter().map(leaf_hash).collect();
    while layer.len() > 1 {
        let mut next: Vec<[u8; 32]> = Vec::with_capacity(layer.len().div_ceil(2));
        let mut chunks = layer.chunks_exact(2);
        for pair in &mut chunks {
            next.push(node_hash(&pair[0], &pair[1]));
        }
        // Odd node out: promote, never duplicate.
        if let Some(&last) = chunks.remainder().first() {
            next.push(last);
        }
        layer = next;
    }
    layer[0]
}

/// Canonical Merkle root in raw bytes over a list of events. Thin
/// wrapper that hashes each event canonically and delegates the fold
/// to [`merkle_root_from_leaves`], so events-in and leaves-in callers
/// can never diverge.
pub fn canonical_merkle_root_bytes(events: &[AuditEvent]) -> [u8; 32] {
    if events.is_empty() {
        return [0u8; 32];
    }
    let leaves: Vec<[u8; 32]> = events.iter().map(canonical_event_hash_bytes).collect();
    merkle_root_from_leaves(&leaves)
}

/// Canonical Merkle root: hex-encoded form of
/// `canonical_merkle_root_bytes`. Empty input returns the sentinel
/// string `"empty"` for callers that want explicit signalling.
pub fn canonical_merkle_root(events: &[AuditEvent]) -> String {
    if events.is_empty() {
        return "empty".to_string();
    }
    hex_encode(&canonical_merkle_root_bytes(events))
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

