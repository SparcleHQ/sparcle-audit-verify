//! Portable audit-proof bundle — offline, KMS-free, DB-free verification.
//!
//! The audit chain (`sink.rs`) is tamper-evident: events are SHA-256
//! hashed, sealed into a Merkle tree, and the root is KMS-signed
//! (`audit_merkle_roots`). The `verify_range` path re-derives the root
//! and verifies the signature, but it needs **live database access**
//! (to read the raw events) and **live KMS access** (to verify the
//! signature). That makes it an operator tool, not an auditor tool.
//!
//! This module produces a self-contained **proof bundle** that an
//! external auditor can verify entirely offline — no Bolt, no database,
//! no KMS. The bundle carries every event in canonical form alongside
//! the signed Merkle roots that cover them, so the verifier can prove
//! the full chain:
//!
//! ```text
//!   events (human-readable)
//!     └─ re-hash each event canonically ──────────────┐
//!   Merkle tree over those hashes                      │  events → root
//!     └─ re-derive the root, compare to root_hex ──────┘
//!   KMS signature over (root ‖ start ‖ end)
//!     └─ verify with the platform public key ──────────  root → platform
//! ```
//!
//! ## Trust model: the public key is supplied out of band
//!
//! The bundle deliberately does **not** embed the platform public key.
//! A signature is only meaningful against a key the verifier already
//! trusts; a key shipped inside the artifact being verified proves
//! nothing (a tamperer rewrites both). So the auditor obtains the
//! platform verifying key once, from a trusted channel (the operator
//! exports it from their KMS: LocalKms `platform_verifying_key`, AWS KMS
//! `GetPublicKey`, or Vault transit key read), and passes it to the
//! verifier. This is the standard signed-release model, and it makes the
//! verifier backend-agnostic: the same offline check works whether the
//! signer was LocalKms, AWS, or Vault.
//!
//! The hash-and-Merkle portion (events → root) verifies with no key at
//! all. Without a public key the verifier still proves the events are
//! the ones that were sealed; it just reports the signature as
//! `NotChecked`.
//!
//! ## Signature scheme
//!
//! Legacy roots sign `root_bytes ‖ start_micros_be ‖ end_micros_be` (48
//! bytes). Chained roots (those carrying `seal_seq`) sign
//! [`ROOT_PAYLOAD_LABEL_V1`] ‖ root ‖ start ‖ end ‖ prev_root ‖ seal_seq, so
//! each root is bound to the one before it and a deleted root breaks the
//! chain. Both payloads are built only by [`root_sign_payload`]. The default platform signer
//! (`LocalKms`) uses Ed25519, so the offline verifier checks Ed25519
//! signatures. Note this payload differs from Aeira's text-format
//! signing payload: the **event hash and Merkle root** are
//! byte-compatible across the two products (shared conformance crate),
//! but the **signature payload** is product-specific.

pub mod event;
pub mod merkle;
pub mod principal;

pub use crate::event::AuditEvent;
pub use crate::principal::Principal;
// Re-exported so a caller building a `ProofEvent` names the same domain type
// the verifier recomputes with, rather than passing a bare integer that two
// sides could interpret differently.
pub use crate::merkle::HashVersion;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Bundle format version. Bump on any breaking shape change.
pub const PROOF_BUNDLE_VERSION: u32 = 1;

/// Identifies how the signed payload is constructed, so a verifier can
/// refuse a bundle it does not understand.
pub const SIGN_PAYLOAD_SCHEME: &str = "bolt/v1-binary48";

/// The scheme a bundle declares when it carries chained (v1) roots. Distinct
/// so a verifier that predates chaining refuses the bundle as unreadable
/// instead of rebuilding the 48-byte payload and reporting a forged signature
/// on a healthy log. Legacy roots inside such a bundle still verify under the
/// legacy payload.
pub const SIGN_PAYLOAD_SCHEME_CHAINED: &str = "bolt/v1-binary48+chain-v1";

/// The scheme a bundle carrying `roots` must declare.
#[must_use]
pub fn sign_payload_scheme_for(roots: &[SealedRootRef]) -> &'static str {
    if roots.iter().any(|r| r.seal_seq.is_some()) {
        SIGN_PAYLOAD_SCHEME_CHAINED
    } else {
        SIGN_PAYLOAD_SCHEME
    }
}

/// Fixed label that opens every chained (v1) root payload. Domain-separates
/// it from the legacy 48-byte payload so one can never verify as the other.
pub const ROOT_PAYLOAD_LABEL_V1: &[u8] = b"bolt-audit-root/v1";


/// The chain link a v1 root signs: the previous root's 32 Merkle-root bytes
/// (all zero for the first root of a fresh chain) and a gap-free sequence
/// number starting at 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootLink {
    pub prev_root: [u8; 32],
    pub seal_seq: u64,
}

/// THE signed payload for a sealed root. `None` is the legacy
/// `root ‖ start ‖ end` payload, kept so roots sealed before chaining keep
/// verifying; `Some` is the chained v1 payload every new seal writes. The
/// sealer and both verifiers call this one function.
#[must_use]
pub fn root_sign_payload(
    root: &[u8],
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    link: Option<&RootLink>,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(ROOT_PAYLOAD_LABEL_V1.len() + root.len() + 56);
    if link.is_some() {
        payload.extend_from_slice(ROOT_PAYLOAD_LABEL_V1);
    }
    payload.extend_from_slice(root);
    payload.extend_from_slice(&start.timestamp_micros().to_be_bytes());
    payload.extend_from_slice(&end.timestamp_micros().to_be_bytes());
    if let Some(l) = link {
        payload.extend_from_slice(&l.prev_root);
        payload.extend_from_slice(&l.seal_seq.to_be_bytes());
    }
    payload
}

/// The canonical fields fed to the event hash under the LEGACY
/// [`HashVersion::V1`] domain, in the lex-sorted order the conformance
/// encoder uses. Frozen: it describes roots sealed before the domain was
/// corrected, and those roots must keep re-deriving byte for byte.
///
/// Do not read this as "the fields the hash binds" any more. Which fields a
/// given event is bound by depends on the domain that event was hashed under,
/// which the event itself declares in [`ProofEvent::hash_version`]. Ask
/// [`canonical_event_fields`] for a version.
pub const CANONICAL_EVENT_FIELDS: &[&str] = &[
    "action", "at", "decision", "principal", "reason", "resource", "tenant_id", "trace_id",
];

/// The fields bound by the hash under `version`, in the encoder's lex order.
///
/// Surfaced in the bundle so an auditor can see exactly which fields are
/// attested and which are merely carried. The distinction is the point: a
/// field that is stored but not hashed can be edited on the live table
/// without breaking the chain, which is a FALSE proof rather than a missing
/// one, and that is what V2 exists to correct for `lawful_basis` / `purpose`.
#[must_use]
pub fn canonical_event_fields(version: HashVersion) -> &'static [&'static str] {
    match version {
        HashVersion::V1 => CANONICAL_EVENT_FIELDS,
        HashVersion::V2 => &[
            "action", "at", "decision", "lawful_basis", "principal", "purpose", "reason",
            "resource", "tenant_id", "trace_id",
        ],
        HashVersion::V3 => &[
            "action", "at", "decision", "lawful_basis", "policy_version", "principal",
            "purpose", "reason", "resource", "serving_region", "tenant_id", "trace_id",
        ],
    }
}

/// The hash domain a bundle event is assumed to have been sealed under when it
/// does not say. A bundle produced before `hash_version` existed carries only
/// V1 leaves by construction, so this default is a fact about those bundles,
/// not a permissive fallback.
pub const LEGACY_HASH_VERSION: u32 = 1;

fn legacy_hash_version() -> u32 {
    LEGACY_HASH_VERSION
}

/// The leaf substituted for an event whose declared hash domain this verifier
/// does not implement. All-ones cannot be a SHA-256 this crate produced, so a
/// root containing such an event can never accidentally re-derive; the
/// [`ProofVerdict::UnsupportedHashDomain`] verdict is what names the reason.
const UNRECOMPUTABLE_LEAF: [u8; 32] = [0xFF; 32];

/// The time range the bundle was generated for (the requested window,
/// which may be wider than the sealed roots inside it).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofRange {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
}

/// A signed Merkle root covering `[start, end)`, copied from
/// `audit_merkle_roots`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedRootRef {
    /// Stable root id (`audit_merkle_roots.id`). Events are bound to their
    /// root by this id, not by time-window — the binding that survives
    /// overlapping seals and backfills. `#[serde(default)]` so pre-membership
    /// bundles still parse (their events carry no `merkle_root_id`, so they
    /// verify as `Truncated`/`Incomplete` rather than false-tampering).
    #[serde(default)]
    pub id: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    /// Hex of the 32-byte Merkle root.
    pub root_hex: String,
    /// Signing key id (e.g. `platform/v1`).
    pub kid: String,
    /// Hex of the detached signature over `root ‖ start_micros ‖ end_micros`.
    pub signature_hex: String,
    /// Number of events sealed into this root (as recorded at seal time).
    pub event_count: i64,
    /// Chain position (`audit_merkle_roots.seal_seq`). `None` on a legacy
    /// root, which signed the 48-byte payload and is accepted only before
    /// the chain starts. Covered by the v1 signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_seq: Option<i64>,
    /// Hex of the previous root's Merkle root (`audit_merkle_roots.
    /// prev_root_hex`). Present exactly when `seal_seq` is. Covered by the v1
    /// signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_root_hex: Option<String>,
}

impl SealedRootRef {
    /// The chain link this root claims, or `None` for a legacy root. A
    /// half-present or malformed link is `Err`: it can be neither legacy nor
    /// chained, and guessing either would hide the defect.
    fn link(&self) -> Result<Option<RootLink>, String> {
        match (self.seal_seq, self.prev_root_hex.as_deref()) {
            (None, None) => Ok(None),
            (Some(seq), Some(prev)) => {
                let seal_seq = u64::try_from(seq)
                    .ok()
                    .filter(|s| *s >= 1)
                    .ok_or_else(|| format!("seal_seq {seq} is not a positive sequence number"))?;
                let prev_root: [u8; 32] = hex::decode(prev)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| "prev_root_hex is not 32 bytes of hex".to_string())?;
                Ok(Some(RootLink { prev_root, seal_seq }))
            }
            _ => Err("seal_seq and prev_root_hex must be both present or both absent".into()),
        }
    }
}

/// A structural defect in how the bundle's roots and events hang together.
/// Each one fails the bundle; every one is named, none is a boolean.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChainFinding {
    /// An event names a `merkle_root_id` that no root in the bundle has: its
    /// root row was deleted or withheld.
    OrphanEvent { index: usize, merkle_root_id: String },
    /// An event with no root sits inside a sealed root's window: it is in a
    /// sealed range but attested by nothing.
    UnsealedInSealedRange { index: usize, at: DateTime<Utc> },
    /// An event with no root sits outside every sealed root's window when the
    /// bundle carries at least one sealed root: it is attested by nothing.
    UnsealedOutsideSealedRange { index: usize, at: DateTime<Utc> },
    /// A sealed root's `start` or `end` carries non-zero sub-microsecond
    /// nanoseconds, which are not bound by the root signature (microseconds only).
    SubMicrosecondRootWindow { root_id: String, field: String, nanos: u32 },
    /// A root's chain fields are malformed or half-present.
    MalformedLink { root_id: String, detail: String },
    /// Chained roots skip a sequence number: a root was removed.
    SeqGap { expected: u64, found: u64 },
    /// Two chained roots claim the same sequence number.
    DuplicateSeq { seal_seq: u64 },
    /// A chained root's `prev_root_hex` is not the root before it.
    PrevRootMismatch { seal_seq: u64 },
    /// A chained root starts after every earlier root ended: the time between
    /// is covered by no root. The sealer pulls each window back to the last
    /// sealed end, so a gap means something was removed or never sealed.
    WindowGap { seal_seq: u64, gap_start: DateTime<Utc>, gap_end: DateTime<Utc> },
    /// A chained root starts before an earlier chained root ended: the two
    /// windows overlap. The sealer starts every window at the latest sealed
    /// end, so an overlap means a root reached back into sealed time, where
    /// it could absorb a row backdated into an already sealed window.
    WindowOverlap { seal_seq: u64, overlap_start: DateTime<Utc>, overlap_end: DateTime<Utc> },
    /// A legacy (unchained) root ends after the chain started: legacy roots
    /// are accepted only before the first chained root.
    LegacyRootAfterChain { root_id: String },
    /// Two roots in the bundle share the same non-empty `id`.
    DuplicateRootId { root_id: String },
    /// The bundle's declared `range` extends outside the time window covered
    /// by the carried sealed roots (prefix or suffix root(s) omitted).
    RangeUncovered {
        range_from: DateTime<Utc>,
        range_to: DateTime<Utc>,
        covered_from: DateTime<Utc>,
        covered_to: DateTime<Utc>,
    },
}

impl ChainFinding {
    /// Whether this finding alleges the log or its roots were altered.
    /// Only an unattested event is not: a late or backdated insert lands in a
    /// sealed window without anyone deleting anything.
    #[must_use]
    pub fn alleges_tampering(&self) -> bool {
        !matches!(
            self,
            Self::UnsealedInSealedRange { .. } | Self::UnsealedOutsideSealedRange { .. }
        )
    }
}

/// One audit event in canonical form, plus the hash that was (or would
/// be) sealed for it. The verifier re-derives the hash from the fields
/// and does not trust `event_hash_hex` for the Merkle re-derivation; the
/// stored hash is carried only for cross-check and bundle-digest
/// purposes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofEvent {
    pub at: DateTime<Utc>,
    pub tenant_id: String,
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub decision: String,
    pub reason: Option<String>,
    pub trace_id: Option<String>,
    /// Lawful basis under GDPR Article 6, as recorded on the row.
    ///
    /// Carried because it is ATTESTED from [`HashVersion::V2`] on. Under V1 it
    /// was stored but not hashed, so anyone with database write access could
    /// change it and every Merkle proof still verified. `#[serde(default)]` so
    /// a pre-V2 bundle, which has no such field, still parses and still
    /// re-derives under V1 unchanged.
    #[serde(default)]
    pub lawful_basis: Option<String>,
    /// Processing purpose under GDPR Article 5(1)(b). Attested from
    /// [`HashVersion::V2`] on, for the same reason as `lawful_basis`.
    #[serde(default)]
    pub purpose: Option<String>,
    /// Hex of the stored (or, for never-sealed rows, freshly computed)
    /// SHA-256 canonical event hash.
    pub event_hash_hex: String,
    /// Whether the source row was Merkle-sealed at export time.
    pub sealed: bool,
    /// The root this event was sealed into (`audit_logs.merkle_root_id`),
    /// or `None` if never sealed. The verifier groups events into roots by
    /// THIS, not by timestamp window. `#[serde(default)]` for back-compat
    /// with pre-membership bundles.
    #[serde(default)]
    pub merkle_root_id: Option<String>,
    /// The hash domain THIS leaf was sealed under
    /// (`audit_logs.hash_version`).
    ///
    /// Per-leaf and not per-root on purpose. The domain is a property of the
    /// bytes that were hashed, and the flip from one domain to the next
    /// happens at emit time, so the one seal window that straddles the flip
    /// contains leaves of both domains. A single per-root version would be
    /// wrong for half of them and that root would never re-derive again.
    ///
    /// `#[serde(default)]` to [`LEGACY_HASH_VERSION`]: a bundle exported
    /// before this field existed carries only V1 leaves.
    #[serde(default = "legacy_hash_version")]
    pub hash_version: u32,
    /// Serving region attested under [`HashVersion::V3`]. `#[serde(default)]`
    /// so pre-V3 bundles still parse and serialize unchanged when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serving_region: Option<String>,
    /// Policy version attested under [`HashVersion::V3`]. `#[serde(default)]`
    /// so pre-V3 bundles still parse and serialize unchanged when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
}

impl ProofEvent {
    /// Reconstruct the `AuditEvent` whose canonical encoding is hashed.
    ///
    /// `lawful_basis` / `purpose` are CARRIED from [`HashVersion::V2`] on,
    /// and `serving_region` / `policy_version` are CARRIED from
    /// [`HashVersion::V3`] on, so mutating any attested field in a bundle
    /// invalidates the recomputed hash.
    ///
    /// `actor` is `None` because no domain hashes it.
    fn to_audit_event(&self) -> AuditEvent {
        AuditEvent {
            at: self.at,
            tenant_id: self.tenant_id.clone(),
            principal: self.principal.clone(),
            action: self.action.clone(),
            resource: self.resource.clone(),
            decision: self.decision.clone(),
            reason: self.reason.clone(),
            trace_id: self.trace_id.clone(),
            lawful_basis: self.lawful_basis.clone(),
            purpose: self.purpose.clone(),
            actor: None,
            serving_region: self.serving_region.clone(),
            policy_version: self.policy_version.clone(),
        }
    }

    /// The hash domain this leaf declares, or `None` when the verifier does
    /// not implement it.
    ///
    /// `None` is fail-closed and has no default: recomputing an unknown domain
    /// under a guessed one produces a hash that is wrong for a reason nobody
    /// can see, which is exactly how a verifier ends up reporting "tampered"
    /// about a bundle it simply could not read.
    fn domain(&self) -> Option<HashVersion> {
        HashVersion::from_u32(self.hash_version)
    }
}

/// A self-contained audit-proof bundle. Serialize to JSON and hand to an
/// auditor; verify with [`verify_bundle`] plus the platform public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditProofBundle {
    pub version: u32,
    /// Producing product, e.g. `bolt-api`.
    pub product: String,
    /// The requested export window.
    pub range: ProofRange,
    /// How the signed payload is built. A verifier must understand this.
    pub sign_payload_scheme: String,
    /// The canonical hash field list (informational).
    pub canonical_event_fields: Vec<String>,
    pub n_events: u64,
    /// Hex SHA-256 over the concatenation of every event hash, in order.
    /// A cheap integrity check on the event list (detects truncation or
    /// reordering of the carried list).
    pub sha256_of_event_hashes: String,
    /// Signed roots overlapping the window. Empty if the window has not
    /// been sealed yet.
    pub roots: Vec<SealedRootRef>,
    /// Every event in the window, in seal order (`created_at ASC, id ASC`).
    pub events: Vec<ProofEvent>,
}

/// Outcome of verifying one sealed root's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "detail", rename_all = "snake_case")]
pub enum SignatureCheck {
    /// No public key was supplied, so the signature was not verified.
    NotChecked,
    /// Signature verified against the supplied public key.
    Valid,
    /// Signature did not verify (string is the verifier error).
    Invalid(String),
    /// Could not attempt: bad key length, bad signature length, or an
    /// unknown signing scheme.
    Unsupported(String),
}

/// Whether this export actually carried every event the root committed
/// to — the difference between "the log was altered" and "you were
/// handed a partial export".
///
/// A Merkle root commits to the events in its window. If the bundle
/// carries only *some* of them, re-derivation cannot possibly match the
/// signed root — but that says nothing about the log's integrity, only
/// about the export. Conflating the two is the failure mode this type
/// exists to prevent: an audit verifier that cries "tampering" at a
/// truncated export trains operators to ignore it, and a verifier that
/// is ignored is worse than none.
///
/// The comparison is against `SealedRootRef::event_count`, recorded at
/// seal time. **`event_count` is not covered by the KMS signature**, so
/// it is an untrusted hint: it can classify an honest partial export,
/// but it must never be able to turn a real integrity failure into a
/// pass. It cannot — every non-`Complete` coverage still withholds
/// `all_ok`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RootCoverage {
    /// The bundle carries exactly as many in-window events as the root
    /// claims. A Merkle mismatch here is a genuine integrity failure.
    Complete,
    /// Fewer in-window events than the root claims: this export did not
    /// cover the root's full window. A Merkle mismatch is *expected* and
    /// proves nothing either way — the correct action is to re-export
    /// over the root's full window, not to allege tampering.
    Truncated { claimed: u64, present: u64 },
    /// More in-window events than the root claims. Not explainable by a
    /// narrow export window, so this is treated as conclusive: either
    /// events were injected or `event_count` was edited.
    Excess { claimed: u64, present: u64 },
    /// The root predates `event_count` being recorded, so coverage
    /// cannot be established. Merkle result is treated as conclusive
    /// (the pre-existing behaviour) rather than silently excused.
    Unknown,
}

impl RootCoverage {
    /// Whether a Merkle mismatch on this root supports a tampering
    /// conclusion. Only `Truncated` is inconclusive — every other state
    /// means the bundle held the events the root claims to cover.
    #[must_use]
    pub fn merkle_result_is_conclusive(&self) -> bool {
        !matches!(self, Self::Truncated { .. })
    }
}

/// Per-root verification result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootResult {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub root_hex: String,
    /// True iff the Merkle root re-derived from the in-window events
    /// (re-hashed from their canonical fields) equals `root_hex`.
    ///
    /// Read this together with `coverage`: when `coverage` is
    /// `Truncated`, a `false` here is explained by the missing events
    /// and is **not** evidence of tampering.
    pub merkle_ok: bool,
    /// Number of bundle events that fell in `[start, end)`.
    pub leaves_used: u64,
    /// Events the root claims to cover, per `event_count` at seal time.
    pub event_count_claimed: u64,
    /// Whether the export carried the root's full event set.
    pub coverage: RootCoverage,
    pub signature: SignatureCheck,
    /// Members of this root whose `at` is BEFORE the root's signed `start`:
    /// events that were recorded after their day was already sealed and were
    /// sealed by this later root. Disclosed, never a failure: `at` is inside
    /// the leaf hash and `start` is inside the signature, so neither can be
    /// edited without breaking the root, and the count is computed here from
    /// the bundle, not carried in it.
    #[serde(default)]
    pub late_arrivals: u64,
}

/// A bundle event whose carried hash did not match the hash re-derived
/// from its fields. Informational: the Merkle re-derivation uses the
/// re-derived hash, so this flags a stale or altered `event_hash_hex`
/// column rather than a broken proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventHashMismatch {
    pub index: usize,
    pub at: DateTime<Utc>,
    pub action: String,
    pub carried_hex: String,
    pub recomputed_hex: String,
}

/// The single answer an auditor acts on. Deliberately separates "this
/// export did not cover the window" from "someone altered the log" —
/// the two demand completely different responses (re-export vs incident
/// response), and only `Verified` is a pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofVerdict {
    /// Events re-derive to every root and every signature verified.
    Verified,
    /// Events re-derive to every root, but no public key was supplied,
    /// so the platform binding is unproven.
    VerifiedUnsigned,
    /// The export did not carry every event some root commits to, so the
    /// chain could not be checked. **Not** an integrity failure: re-export
    /// over the roots' full windows and verify again.
    Incomplete,
    /// At least one root's events do not re-derive to its signed root,
    /// with full coverage — the log does not match what was sealed.
    IntegrityFailed,
    /// Events re-derive correctly but at least one signature did not
    /// verify against the supplied key.
    SignatureFailed,
    /// No sealed roots in the window — nothing to prove yet.
    Unsealed,
    /// Every root re-derives and verifies, but some events sit unsealed in a
    /// legacy window (left behind by legacy sealing). Not a failure: the CLI
    /// exits 11, a documented code distinct from 0 AND from every failure code,
    /// so a script can choose to accept it; `unattested_tolerated` carries the
    /// count and `all_ok` stays false.
    VerifiedWithUnattested,
    /// Every root re-derives and verifies, but some events in LEGACY roots
    /// carry hashes taken over a nanosecond timestamp the row no longer keeps
    /// (a pre-fix emit precision loss, proven per event by reproducing the
    /// hash from the same fields). Not a tampering finding. The CLI exits 12,
    /// a documented code distinct from 0 and from every failure code.
    LegacyPrecisionMismatch,
    /// A FAILURE, not a tampering finding: the bundle holds more legacy rows
    /// with pre-fix nanosecond hashes than the precision check covers
    /// (`--max-precision-checks`, default 200,000), so the roots holding the
    /// rest could not be judged. Nothing unproven is trusted. Export a narrower
    /// window or raise the limit. The CLI exits 14.
    Inconclusive,
    /// The roots do not form an unbroken chain, or an event points at a root
    /// the bundle does not hold. A deleted root or a dropped day lands here.
    /// See `chain_findings`.
    ChainBroken,
    /// The carried event list does not match `sha256_of_event_hashes`: the
    /// list was reordered, truncated or extended after export.
    BundleDigestMismatch,
    /// An event inside a sealed window is attested by no root (a late or
    /// backdated insert). Not a tampering allegation, but not a pass.
    UnattestedEvents,
    /// At least one event declares a hash domain this verifier does not
    /// implement, so its leaf cannot be recomputed and NOTHING about the
    /// chain can be concluded.
    ///
    /// Deliberately its own verdict and NOT `IntegrityFailed`: a verifier that
    /// cannot recompute a leaf has no standing to allege the log was altered,
    /// and reporting one as the other sends an auditor into incident response
    /// over a version skew. The remedy is a newer verifier.
    UnsupportedHashDomain,
}

impl ProofVerdict {
    /// Whether this verdict alleges the log was altered. `Incomplete`
    /// deliberately does not.
    #[must_use]
    pub fn alleges_tampering(&self) -> bool {
        matches!(self, Self::IntegrityFailed | Self::ChainBroken)
    }
}

/// Full offline verification result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofVerification {
    pub events_total: u64,
    /// Events whose carried hash differs from the re-derived hash.
    pub event_hash_mismatches: Vec<EventHashMismatch>,
    /// Every distinct hash-domain version the bundle declared that this
    /// verifier does not implement, ascending. Non-empty means the bundle is
    /// unverifiable HERE, not that the bundle is bad.
    pub unsupported_hash_versions: Vec<u32>,
    /// True iff `sha256_of_event_hashes` matches the carried hashes.
    pub bundle_digest_ok: bool,
    pub roots_total: u64,
    pub root_results: Vec<RootResult>,
    /// True iff every root whose Merkle result is **conclusive**
    /// re-derived correctly. Roots the export truncated are excluded:
    /// they cannot re-derive by construction, and counting them here is
    /// exactly the false "tampering" report this field must not make.
    /// Read with `coverage_ok` — `integrity_ok && coverage_ok` is the
    /// real "these events are the sealed ones" guarantee.
    pub integrity_ok: bool,
    /// True iff every root's full event set was present in the bundle.
    /// When false the export is partial and the chain is unproven.
    pub coverage_ok: bool,
    /// True iff a key was supplied AND every root signature verified.
    /// `false` when no key was supplied (signatures `NotChecked`).
    pub signatures_ok: bool,
    /// Every structural chain defect found. Empty is the only pass.
    #[serde(default)]
    pub chain_findings: Vec<ChainFinding>,
    /// Unsealed events inside a LEGACY window. Not a failure, never hidden:
    /// non-zero keeps `all_ok` false and the verdict says
    /// [`ProofVerdict::VerifiedWithUnattested`].
    #[serde(default)]
    pub unattested_tolerated: u64,
    /// Events in LEGACY roots whose carried hash differs from the one
    /// re-derived from the row ONLY by the pre-fix nanosecond precision loss
    /// (their fields reproduce it exactly). Not tampering; non-zero keeps
    /// `all_ok` false and the verdict says [`ProofVerdict::LegacyPrecisionMismatch`].
    #[serde(default)]
    pub legacy_precision_mismatches: u64,
    /// Mismatched legacy events past the precision-check cap, left unproven.
    /// Their roots are [`ProofVerdict::Inconclusive`].
    #[serde(default)]
    pub legacy_precision_unchecked: u64,
    /// `integrity_ok && coverage_ok && signatures_ok && bundle_digest_ok`
    /// and no chain findings: full proof.
    pub all_ok: bool,
    /// The one answer to act on. Distinguishes a partial export from a
    /// tampered log.
    pub verdict: ProofVerdict,
    /// Human-readable one-line summary.
    pub summary: String,
}

/// Most mismatched legacy events the verifier will test for the pre-fix
/// precision loss by default. Only events whose re-derived hash FAILS are
/// tested, each at up to 999 hashes. Past the cap, the roots holding the rest
/// are [`ProofVerdict::Inconclusive`] (fail closed); raise it with
/// [`verify_bundle_with_precision_cap`] / `--max-precision-checks`.
pub const MAX_PRECISION_CHECKS: usize = 200_000;

fn in_legacy_root(bundle: &AuditProofBundle, e: &ProofEvent) -> bool {
    let Some(id) = e.merkle_root_id.as_deref() else { return false };
    bundle.roots.iter().any(|r| r.id == id && r.seal_seq.is_none())
}

/// The carried hash, when the event's own fields reproduce it with `at`
/// shifted by 1 to 999 nanoseconds (the precision emit used to hash at but the
/// row does not keep). `None` when no such shift reproduces it.
#[cfg(test)]
thread_local! {
    static PRECISION_CHECKS_RUN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn precision_explains(e: &ProofEvent, domain: HashVersion) -> Option<[u8; 32]> {
    #[cfg(test)]
    PRECISION_CHECKS_RUN.with(|c| c.set(c.get() + 1));
    let carried: [u8; 32] = hex::decode(&e.event_hash_hex).ok()?.try_into().ok()?;
    let mut ev = e.to_audit_event();
    let base = e.at;
    for k in 1..1000 {
        ev.at = base + chrono::Duration::nanoseconds(k);
        if crate::merkle::canonical_event_hash_bytes_versioned(&ev, domain) == carried {
            return Some(carried);
        }
    }
    None
}

/// Options controlling offline audit-proof verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Limit on legacy nanosecond precision checks before returning `Inconclusive`.
    pub max_precision_checks: usize,
    /// When `true`, reject chained bundles that do not start at `seal_seq == 1`.
    pub require_genesis: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            max_precision_checks: MAX_PRECISION_CHECKS,
            require_genesis: false,
        }
    }
}

/// Verify a proof bundle entirely offline.
///
/// `public_key` is the platform Ed25519 verifying key (32 raw bytes),
/// obtained out of band. Pass `None` to verify only the hash-and-Merkle
/// chain (events → root) without checking signatures.
#[must_use]
pub fn verify_bundle(bundle: &AuditProofBundle, public_key: Option<&[u8]>) -> ProofVerification {
    verify_bundle_with_options(bundle, public_key, VerifyOptions::default())
}

/// [`verify_bundle`] with an explicit cap on how many mismatched legacy rows
/// get the pre-fix precision check (default [`MAX_PRECISION_CHECKS`]).
#[must_use]
pub fn verify_bundle_with_precision_cap(
    bundle: &AuditProofBundle,
    public_key: Option<&[u8]>,
    precision_cap: usize,
) -> ProofVerification {
    verify_bundle_with_options(
        bundle,
        public_key,
        VerifyOptions {
            max_precision_checks: precision_cap,
            require_genesis: false,
        },
    )
}

/// [`verify_bundle`] with explicit [`VerifyOptions`].
#[must_use]
pub fn verify_bundle_with_options(
    bundle: &AuditProofBundle,
    public_key: Option<&[u8]>,
    opts: VerifyOptions,
) -> ProofVerification {
    let precision_cap = opts.max_precision_checks;
    // ── Step 1: re-hash every event from its canonical fields. ───────
    // These re-derived hashes are what the Merkle re-derivation uses, so
    // the events→root binding never trusts the carried hash column.
    //
    // Each leaf is recomputed under the domain THAT LEAF declares, never under
    // one domain for the whole bundle. The domain changes at emit time, so the
    // single seal window that straddles a change holds leaves of both, and
    // hashing them all one way would leave that root unable to re-derive for
    // as long as it is retained.
    let mut recomputed: Vec<[u8; 32]> = Vec::with_capacity(bundle.events.len());
    let mut precision_explained: u64 = 0;
    // Exposed for tests: how many precision checks ran.
    #[cfg(test)]
    PRECISION_CHECKS_RUN.with(|c| c.set(0));
    // The precision-check budget is PER ROOT, a fair share of the cap with a
    // floor, so one huge legacy root cannot starve later roots into unchecked.
    let legacy_roots = bundle.roots.iter().filter(|r| r.seal_seq.is_none()).count().max(1);
    // The floor applies only while it fits the total; with many roots each
    // gets its plain share (at least one), and the total cap still binds.
    let floor = precision_cap.min(1000);
    let per_root_cap = if legacy_roots.saturating_mul(floor) > precision_cap {
        (precision_cap / legacy_roots).max(1)
    } else {
        (precision_cap / legacy_roots).max(floor)
    };
    let mut checks_used: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    // The per-root floor must never let many tiny roots exceed the total cap.
    let mut total_checks: usize = 0;
    let mut checked_failure_roots: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut precision_unchecked: u64 = 0;
    let mut unexplained_event_hash_mismatches: u64 = 0;
    let mut unchecked_roots: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut inconclusive = false;
    let mut mismatches = Vec::new();
    let mut unsupported_hash_versions: Vec<u32> = Vec::new();
    for (i, e) in bundle.events.iter().enumerate() {
        let Some(domain) = e.domain() else {
            // Fail closed. There is deliberately no "hash it under V1 and see"
            // arm: a guessed domain yields a wrong hash that is
            // indistinguishable from a tampered one.
            if !unsupported_hash_versions.contains(&e.hash_version) {
                unsupported_hash_versions.push(e.hash_version);
            }
            recomputed.push(UNRECOMPUTABLE_LEAF);
            mismatches.push(EventHashMismatch {
                index: i,
                at: e.at,
                action: e.action.clone(),
                carried_hex: e.event_hash_hex.clone(),
                recomputed_hex: format!("<unsupported hash domain {}>", e.hash_version),
            });
            continue;
        };
        let h = crate::merkle::canonical_event_hash_bytes_versioned(
            &e.to_audit_event(),
            domain,
        );
        let recomputed_hex = hex::encode(h);
        let mut leaf = h;
        if recomputed_hex != e.event_hash_hex {
            // Known, non-tampering cause, checked ONLY for events sealed into
            // a LEGACY root: before the fix, emit hashed `at` to the
            // nanosecond while the row keeps microseconds. The carried hash is
            // then reproduced by the SAME fields with some sub-microsecond
            // offset of `at`; a changed field is reproduced by none.
            if in_legacy_root(bundle, e) {
                let root_id = e.merkle_root_id.clone().unwrap_or_default();
                let used = checks_used.entry(root_id.clone()).or_insert(0usize);
                if *used < per_root_cap && total_checks < precision_cap {
                    *used += 1;
                    total_checks += 1;
                    if let Some(carried) = precision_explains(e, domain) {
                        leaf = carried;
                        precision_explained += 1;
                    } else {
                        // Checked, and NOT the precision loss: a conclusive
                        // mismatch in this root, whatever else is unchecked.
                        checked_failure_roots.insert(root_id);
                        unexplained_event_hash_mismatches += 1;
                    }
                } else {
                    // Past the cap: FAIL CLOSED. The re-derived hash stays the
                    // leaf (a carried hash is never trusted unproven), so this
                    // root cannot re-derive; it is reported Inconclusive, not
                    // tampering and never a pass.
                    precision_unchecked += 1;
                    if let Some(id) = &e.merkle_root_id {
                        unchecked_roots.insert(id.clone());
                    }
                }
            } else {
                unexplained_event_hash_mismatches += 1;
            }
            mismatches.push(EventHashMismatch {
                index: i,
                at: e.at,
                action: e.action.clone(),
                carried_hex: e.event_hash_hex.clone(),
                recomputed_hex,
            });
        }
        recomputed.push(leaf);
    }
    unsupported_hash_versions.sort_unstable();

    // ── Step 2: bundle digest over the carried hashes (integrity of
    //    the event list against truncation / reordering). ─────────────
    let mut digest = Sha256::new();
    let mut all_hashes_valid_hex = true;
    for e in &bundle.events {
        match hex::decode(&e.event_hash_hex) {
            Ok(bytes) if bytes.len() == 32 => digest.update(&bytes),
            _ => all_hashes_valid_hex = false,
        }
    }
    let bundle_digest_ok =
        all_hashes_valid_hex && hex::encode(digest.finalize()) == bundle.sha256_of_event_hashes;

    // ── Step 3: per-root Merkle re-derivation + signature. ───────────
    // A legacy-scheme bundle may hold only legacy roots; a chained-scheme
    // bundle may hold both.
    let chained_scheme = bundle.sign_payload_scheme == SIGN_PAYLOAD_SCHEME_CHAINED;
    let scheme_ok = chained_scheme || bundle.sign_payload_scheme == SIGN_PAYLOAD_SCHEME;
    let mut root_results = Vec::with_capacity(bundle.roots.len());
    let has_named_roots = !bundle.roots.is_empty() && bundle.roots.iter().all(|r| !r.id.is_empty());
    let events_sealed_consistent = bundle.events.iter().all(|e| {
        if e.merkle_root_id.is_some() && !e.sealed {
            return false;
        }
        if e.sealed && e.merkle_root_id.is_none() && has_named_roots {
            return false;
        }
        true
    });
    let envelope_ok = bundle.version == PROOF_BUNDLE_VERSION
        && bundle.n_events == bundle.events.len() as u64
        && events_sealed_consistent;
    let mut integrity_ok = bundle.range.from <= bundle.range.to;
    let mut coverage_ok = true;
    let mut signatures_ok = public_key.is_some() && !bundle.roots.is_empty();
    let mut conclusive_signature_failed = false;

    for root in &bundle.roots {
        if root.start > root.end {
            integrity_ok = false;
        }
        // Events sealed into THIS root, by explicit membership
        // (`merkle_root_id`), in bundle order (which is seal order). Grouping
        // by root id — not by timestamp window — is what makes re-derivation
        // correct: overlapping seal windows and later backfills make a
        // window's contents ambiguous, but the id is exact and immutable.
        //
        // The leaves come from `recomputed`, which is index-aligned with
        // `bundle.events` and was hashed under EACH event's own declared
        // domain. Re-hashing the subset here would re-introduce a second
        // encoder for the same fact, and the second one is always the one that
        // pins the wrong version.
        let subset: Vec<[u8; 32]> = bundle
            .events
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.merkle_root_id.as_deref() == Some(root.id.as_str()) && !root.id.is_empty()
            })
            .map(|(i, _)| recomputed[i])
            .collect();
        let leaves_used = subset.len() as u64;
        let late_arrivals = bundle
            .events
            .iter()
            .filter(|e| {
                e.merkle_root_id.as_deref() == Some(root.id.as_str())
                    && !root.id.is_empty()
                    && e.at < root.start
            })
            .count() as u64;
        // Empty folds to 32 zero bytes, exactly as `canonical_merkle_root_bytes`
        // did, so a root with no carried leaves still reports a mismatch rather
        // than matching by accident.
        let derived = crate::merkle::merkle_root_from_leaves(&subset);
        let merkle_ok = hex::encode(derived) == root.root_hex;

        // Did this export actually carry the root's whole event set?
        // `event_count` is negative/zero only on roots written before it
        // was recorded; a zero-count root is never produced now (an empty
        // window is refused rather than sealed).
        let coverage = if root.event_count <= 0 {
            RootCoverage::Unknown
        } else {
            let claimed = root.event_count as u64;
            match leaves_used.cmp(&claimed) {
                std::cmp::Ordering::Equal => RootCoverage::Complete,
                std::cmp::Ordering::Less => RootCoverage::Truncated {
                    claimed,
                    present: leaves_used,
                },
                std::cmp::Ordering::Greater => RootCoverage::Excess {
                    claimed,
                    present: leaves_used,
                },
            }
        };
        if coverage != RootCoverage::Complete {
            coverage_ok = false;
        }

        // A truncated export cannot re-derive the root no matter how
        // intact the log is, so its mismatch is not evidence of
        // tampering and must not set `integrity_ok = false`. Every other
        // coverage state carried the events the root claims, so a
        // mismatch there IS conclusive — the true-positive path is
        // untouched.
        // A root holding legacy rows past the precision-check cap cannot be
        // judged either way: Inconclusive (a failure), not tampering.
        // Only the part of a mismatch the unchecked rows could explain is
        // inconclusive: a root with a CHECKED row that is not the precision
        // loss fails conclusively regardless.
        let unchecked_root = unchecked_roots.contains(&root.id)
            && !checked_failure_roots.contains(&root.id);
        if !merkle_ok && coverage.merkle_result_is_conclusive() {
            if unchecked_root {
                inconclusive = true;
            } else {
                integrity_ok = false;
            }
        }

        let carried_root: Option<[u8; 32]> = hex::decode(&root.root_hex)
            .ok()
            .and_then(|b| b.try_into().ok());
        if carried_root.is_none() {
            integrity_ok = false;
        }

        let signature = match public_key {
            None => SignatureCheck::NotChecked,
            Some(_) if !scheme_ok => SignatureCheck::Unsupported(format!(
                "unknown sign_payload_scheme {:?}; this verifier understands {SIGN_PAYLOAD_SCHEME:?} and {SIGN_PAYLOAD_SCHEME_CHAINED:?}",
                bundle.sign_payload_scheme
            )),
            Some(_) if root.seal_seq.is_some() && !chained_scheme => SignatureCheck::Unsupported(
                "a chained root in a bundle that declares the legacy scheme".into(),
            ),
            // Require non-empty `kid` on the modern chained scheme; keep empty
            // `kid` accepted for legacy unchained bundles exported before `kid`
            // was always populated.
            Some(_) if chained_scheme && root.kid.trim().is_empty() => {
                SignatureCheck::Unsupported("root is missing signing key id (kid)".into())
            }
            Some(pk) => match root.link() {
                // Malformed links are reported as a chain finding below; the
                // signature cannot be checked against a payload that has no
                // well-defined bytes.
                Err(e) => SignatureCheck::Unsupported(e),
                Ok(link) => match carried_root {
                    // Always verify the signature over the root's CARRIED
                    // `root_hex`, independent of leaf re-derivation and
                    // unsigned `event_count` coverage, so bumping `event_count`
                    // cannot downgrade a forged root from `SignatureFailed` to
                    // `Incomplete`.
                    Some(root_bytes) => verify_root_signature(
                        pk,
                        &root_sign_payload(&root_bytes, root.start, root.end, link.as_ref()),
                        &root.signature_hex,
                    ),
                    None => SignatureCheck::Unsupported("root_hex is not 32 bytes of hex".into()),
                },
            },
        };
        if signature != SignatureCheck::Valid {
            signatures_ok = false;
            // The signature is verified over the carried `root_hex`
            // independently of leaf coverage (unsigned `event_count`), so any
            // non-valid signature under a supplied public key is conclusive.
            if public_key.is_some() {
                conclusive_signature_failed = true;
            }
        }
        root_results.push(RootResult {
            start: root.start,
            end: root.end,
            root_hex: root.root_hex.clone(),
            merkle_ok,
            leaves_used,
            event_count_claimed: root.event_count.max(0) as u64,
            coverage,
            signature,
            late_arrivals,
        });
    }

    let (chain_findings, unattested_tolerated) =
        chain_findings_with_options(bundle, opts.require_genesis);
    let chain_tampered = chain_findings.iter().any(ChainFinding::alleges_tampering);
    let events_total = bundle.events.len() as u64;
    let attested_event_count = bundle
        .events
        .iter()
        .filter(|e| {
            e.merkle_root_id
                .as_deref()
                .is_some_and(|id| !id.is_empty() && bundle.roots.iter().any(|r| r.id == id))
        })
        .count() as u64;
    let has_unattested_leaves = !bundle.roots.is_empty() && attested_event_count < events_total;

    let all_ok = integrity_ok
        && coverage_ok
        && signatures_ok
        && bundle_digest_ok
        && envelope_ok
        && unexplained_event_hash_mismatches == 0
        && chain_findings.is_empty()
        && unattested_tolerated == 0
        && !has_unattested_leaves
        && precision_explained == 0
        && precision_unchecked == 0
        && unsupported_hash_versions.is_empty();
    let verdict = if !unsupported_hash_versions.is_empty() {
        // Checked FIRST, above even `Unsealed`: everything below is a claim
        // about leaves this verifier could not compute, so none of it is a
        // finding. Saying `IntegrityFailed` here would report a version skew
        // as an allegation that the log was altered.
        ProofVerdict::UnsupportedHashDomain
    } else if !integrity_ok {
        // Conclusive mismatch outranks everything: a partial export does
        // not excuse a root that failed with full coverage.
        ProofVerdict::IntegrityFailed
    } else if chain_tampered {
        ProofVerdict::ChainBroken
    } else if conclusive_signature_failed {
        // Above Inconclusive, Incomplete and every unattested verdict: neither
        // a truncated nor an unjudgeable root may mask a forged root.
        ProofVerdict::SignatureFailed
    } else if !bundle_digest_ok {
        ProofVerdict::BundleDigestMismatch
    } else if !envelope_ok || unexplained_event_hash_mismatches > 0 {
        // Checked above Unsealed, Inconclusive, and Incomplete so bumping
        // unsigned event_count or stripping roots cannot mask envelope drift
        // or bogus carried event_hash_hex values. Kept below BundleDigestMismatch
        // so carried_hash_mismatch keeps integrity_ok=true when digest fails.
        ProofVerdict::IntegrityFailed
    } else if bundle.roots.is_empty() {
        // No roots and no event pointing at a missing one: nothing sealed yet.
        ProofVerdict::Unsealed
    } else if inconclusive {
        // Only when nothing conclusive was found anywhere in the bundle.
        ProofVerdict::Inconclusive
    } else if !coverage_ok {
        // A truncated export cannot re-derive its roots, so their signatures
        // cannot check either; the export is the finding, not the signer.
        ProofVerdict::Incomplete
    } else if public_key.is_some() && !signatures_ok {
        ProofVerdict::SignatureFailed
    } else if !chain_findings.is_empty() {
        ProofVerdict::UnattestedEvents
    } else if public_key.is_none() {
        ProofVerdict::VerifiedUnsigned
    } else if precision_explained > 0 {
        ProofVerdict::LegacyPrecisionMismatch
    } else if unattested_tolerated > 0 {
        ProofVerdict::VerifiedWithUnattested
    } else if has_unattested_leaves {
        ProofVerdict::UnattestedEvents
    } else {
        ProofVerdict::Verified
    };
    let summary = build_summary(
        bundle.events.len() as u64,
        bundle.roots.len() as u64,
        attested_event_count,
        &mismatches,
        bundle_digest_ok,
        integrity_ok,
        envelope_ok,
        unexplained_event_hash_mismatches,
        &verdict,
        &root_results,
        &unsupported_hash_versions,
        &chain_findings,
    );
    let integrity_ok = integrity_ok && !matches!(verdict, ProofVerdict::IntegrityFailed);

    ProofVerification {
        events_total: bundle.events.len() as u64,
        event_hash_mismatches: mismatches,
        unsupported_hash_versions,
        bundle_digest_ok,
        roots_total: bundle.roots.len() as u64,
        root_results,
        integrity_ok,
        coverage_ok,
        signatures_ok,
        chain_findings,
        unattested_tolerated,
        legacy_precision_mismatches: precision_explained,
        legacy_precision_unchecked: precision_unchecked,
        all_ok,
        verdict,
        summary,
    }
}

/// Every structural defect in how the bundle's roots and events hang
/// together. Independent of signatures and Merkle re-derivation, which are
/// checked per root above.
///
/// Rules:
/// * Every event's `merkle_root_id` names a root in the bundle.
/// * No root-less event sits inside a chained root's window (legacy windows
///   are exempt: the legacy sealer could leave one behind legitimately).
/// * Chained roots, in `seal_seq` order, have no gaps or duplicates, each
///   links (`prev_root_hex`) to the root before it, and each starts no later
///   than the latest end of the roots before it (no uncovered time) and no
///   earlier than the latest end of the chained roots before it (no overlap). The
///   first chained root links to the zero hash or to a legacy root.
/// * Legacy roots are accepted only before the chain: none may end after the
///   legacy root the chain's first link names, or, when that anchor is not in
///   the bundle, after the first chained root starts.
fn chain_findings_with_options(
    bundle: &AuditProofBundle,
    require_genesis: bool,
) -> (Vec<ChainFinding>, u64) {
    let mut out = Vec::new();
    let mut tolerated = 0u64;

    // Every root must carry a unique non-empty id; duplicate ids across legacy
    // or chained roots would inflate roots_total / leaves_used.
    let mut seen_root_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for r in &bundle.roots {
        if !r.id.is_empty() && !seen_root_ids.insert(r.id.as_str()) {
            out.push(ChainFinding::DuplicateRootId { root_id: r.id.clone() });
        }
    }

    // Events vs roots.
    for (index, e) in bundle.events.iter().enumerate() {
        match e.merkle_root_id.as_deref() {
            Some(id) if !bundle.roots.iter().any(|r| !r.id.is_empty() && r.id == id) => {
                out.push(ChainFinding::OrphanEvent { index, merkle_root_id: id.to_string() });
            }
            Some(_) => {}
            None => {
                // An unsealed event inside a sealed window is attested by
                // nothing. Inside a CHAINED window it is a hard finding: the
                // chained sealer ends every window a commit lag in the past and
                // hashes every row in it, so nothing legitimate lands there
                // afterwards. Inside a LEGACY window it is tolerated but
                // counted (`VerifiedWithUnattested`): legacy sealing left such
                // events behind on healthy installs.
                let mut tolerate = false;
                let mut finding = false;
                let mut in_any_window = false;
                for r in bundle.roots.iter().filter(|r| e.at >= r.start && e.at < r.end) {
                    in_any_window = true;
                    if r.seal_seq.is_none() {
                        tolerate = true;
                    } else {
                        finding = true;
                    }
                }
                if finding {
                    out.push(ChainFinding::UnsealedInSealedRange { index, at: e.at });
                } else if tolerate {
                    tolerated += 1;
                } else if !bundle.roots.is_empty() && !in_any_window {
                    out.push(ChainFinding::UnsealedOutsideSealedRange { index, at: e.at });
                }
            }
        }
    }

    // Root window edges must stay microsecond-aligned because root signatures
    // bind `timestamp_micros()` only.
    for r in &bundle.roots {
        let start_ns = r.start.timestamp_subsec_nanos();
        if start_ns % 1_000 != 0 {
            out.push(ChainFinding::SubMicrosecondRootWindow {
                root_id: r.id.clone(),
                field: "start".to_string(),
                nanos: start_ns,
            });
        }
        let end_ns = r.end.timestamp_subsec_nanos();
        if end_ns % 1_000 != 0 {
            out.push(ChainFinding::SubMicrosecondRootWindow {
                root_id: r.id.clone(),
                field: "end".to_string(),
                nanos: end_ns,
            });
        }
    }

    // The carried sealed roots must contiguously cover the bundle's declared
    // range. Checked BEFORE the `chained.is_empty()` early return so
    // legacy-only bundles (and legacy+chained bundles stripped of their chained
    // roots) cannot silently drop boundary or interior roots while keeping the
    // wider range. Guarded on every root having `start <= end` so an inverted
    // root is reported via `integrity_ok = false` rather than a bogus window.
    if !bundle.roots.is_empty()
        && bundle.range.from <= bundle.range.to
        && bundle.roots.iter().all(|r| r.start <= r.end)
    {
        let mut windows: Vec<(DateTime<Utc>, DateTime<Utc>)> =
            bundle.roots.iter().map(|r| (r.start, r.end)).collect();
        windows.sort_unstable_by_key(|&(start, end)| (start, end));
        let (covered_from, mut covered_end) = windows[0];
        let mut has_gap = false;
        for &(start, end) in &windows[1..] {
            if start > covered_end {
                has_gap = true;
                break;
            }
            if end > covered_end {
                covered_end = end;
            }
        }
        if has_gap || covered_from > bundle.range.from || covered_end < bundle.range.to {
            out.push(ChainFinding::RangeUncovered {
                range_from: bundle.range.from,
                range_to: bundle.range.to,
                covered_from,
                covered_to: covered_end,
            });
        }
    }

    // Split roots into legacy and chained.
    let mut legacy: Vec<&SealedRootRef> = Vec::new();
    let mut chained: Vec<(&SealedRootRef, RootLink)> = Vec::new();
    for r in &bundle.roots {
        match r.link() {
            Ok(None) => legacy.push(r),
            Ok(Some(l)) => chained.push((r, l)),
            Err(detail) => out.push(ChainFinding::MalformedLink { root_id: r.id.clone(), detail }),
        }
    }
    if chained.is_empty() {
        return (out, tolerated);
    }
    chained.sort_by_key(|(_, l)| l.seal_seq);

    let root_bytes = |r: &SealedRootRef| -> Option<[u8; 32]> {
        hex::decode(&r.root_hex).ok().and_then(|b| b.try_into().ok())
    };

    // The legacy root the chain's first link names, if both are carried.
    let (first, first_link) = chained[0];
    let anchor = (first_link.seal_seq == 1 && first_link.prev_root != [0u8; 32])
        .then(|| legacy.iter().copied().find(|r| root_bytes(*r) == Some(first_link.prev_root)))
        .flatten();
    let legacy_cutoff = anchor.map_or(first.start, |a| a.end);
    for r in &legacy {
        if r.end > legacy_cutoff {
            out.push(ChainFinding::LegacyRootAfterChain { root_id: r.id.clone() });
        }
    }

    // With legacy roots in the bundle (or when the caller requires genesis),
    // the chain's start must be seq 1. Independently, any seq 1 root with a
    // non-zero prev_root must carry its matching legacy anchor root in the
    // bundle; otherwise dropping the anchor would pass unchecked.
    if (!legacy.is_empty() || require_genesis) && first_link.seal_seq != 1 {
        out.push(ChainFinding::SeqGap { expected: 1, found: first_link.seal_seq });
    } else if first_link.seal_seq == 1
        && first_link.prev_root != [0u8; 32]
        && anchor.is_none()
    {
        out.push(ChainFinding::PrevRootMismatch { seal_seq: 1 });
    }

    // Windows must leave no uncovered time: the sealer pulls each window back
    // to the latest sealed end. Coverage starts from the anchor, or else from
    // the latest legacy end, so the stretch between legacy and chain counts.
    let mut covered_to: Option<DateTime<Utc>> =
        anchor.map(|a| a.end).or_else(|| legacy.iter().map(|r| r.end).max());
    let mut prev: Option<(&SealedRootRef, RootLink)> = None;
    let mut chained_to: Option<DateTime<Utc>> = None;
    for &(r, l) in &chained {
        if let Some(to) = chained_to {
            if r.start < to {
                out.push(ChainFinding::WindowOverlap {
                    seal_seq: l.seal_seq,
                    overlap_start: r.start,
                    overlap_end: to,
                });
            }
        }
        chained_to = Some(chained_to.map_or(r.end, |to| to.max(r.end)));
        if let Some((p, pl)) = prev {
            if l.seal_seq == pl.seal_seq {
                out.push(ChainFinding::DuplicateSeq { seal_seq: l.seal_seq });
            } else if l.seal_seq != pl.seal_seq + 1 {
                out.push(ChainFinding::SeqGap { expected: pl.seal_seq + 1, found: l.seal_seq });
            } else if root_bytes(p) != Some(l.prev_root) {
                out.push(ChainFinding::PrevRootMismatch { seal_seq: l.seal_seq });
            }
        }
        if let Some(to) = covered_to {
            if r.start > to {
                out.push(ChainFinding::WindowGap { seal_seq: l.seal_seq, gap_start: to, gap_end: r.start });
            }
        }
        covered_to = Some(covered_to.map_or(r.end, |to| to.max(r.end)));
        prev = Some((r, l));
    }
    (out, tolerated)
}

fn check_rfc3339_fraction_precision(field: &str, value: &str) -> Result<(), String> {
    if let Some((_, tail)) = value.split_once('.') {
        let frac_len = tail.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len > 9 {
            return Err(format!(
                "{field} timestamp {value:?} has {frac_len} fractional-second digits (max 9 for nanoseconds)"
            ));
        }
    }
    Ok(())
}

/// Validate raw timestamp strings in a proof-bundle JSON before deserialization
/// into `DateTime<Utc>`, rejecting >9 fractional-second digits that parsers
/// would otherwise silently truncate or round.
pub fn validate_bundle_json_timestamps(bundle_json: &str) -> Result<(), String> {
    let raw: serde_json::Value =
        serde_json::from_str(bundle_json).map_err(|e| format!("invalid JSON: {e}"))?;
    if let Some(range) = raw.get("range").and_then(|v| v.as_object()) {
        for key in ["from", "to"] {
            if let Some(s) = range.get(key).and_then(|v| v.as_str()) {
                check_rfc3339_fraction_precision(&format!("range.{key}"), s)?;
            }
        }
    }
    if let Some(roots) = raw.get("roots").and_then(|v| v.as_array()) {
        for (i, root) in roots.iter().enumerate() {
            if let Some(obj) = root.as_object() {
                for key in ["start", "end"] {
                    if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                        check_rfc3339_fraction_precision(&format!("roots[{i}].{key}"), s)?;
                    }
                }
            }
        }
    }
    if let Some(events) = raw.get("events").and_then(|v| v.as_array()) {
        for (i, ev) in events.iter().enumerate() {
            if let Some(s) = ev.get("at").and_then(|v| v.as_str()) {
                check_rfc3339_fraction_precision(&format!("events[{i}].at"), s)?;
            }
        }
    }
    Ok(())
}

/// Parse an audit-proof bundle JSON after rejecting >9 fractional-second digits
/// in raw timestamp strings.
pub fn parse_bundle_json(bundle_json: &str) -> anyhow::Result<AuditProofBundle> {
    validate_bundle_json_timestamps(bundle_json).map_err(anyhow::Error::msg)?;
    Ok(serde_json::from_str(bundle_json)?)
}

/// Convenience wrapper for CLI / auditor use: parse a JSON bundle and an
/// optional hex public key, then verify.
pub fn verify_bundle_json(
    bundle_json: &str,
    public_key_hex: Option<&str>,
) -> anyhow::Result<ProofVerification> {
    let bundle = parse_bundle_json(bundle_json)?;
    let pk_bytes = match public_key_hex {
        Some(h) => Some(hex::decode(h.trim())?),
        None => None,
    };
    Ok(verify_bundle(&bundle, pk_bytes.as_deref()))
}

/// Verify a single root signature over `payload` (from [`root_sign_payload`]).
fn verify_root_signature(public_key: &[u8], payload: &[u8], signature_hex: &str) -> SignatureCheck {
    let pk_arr: [u8; 32] = match public_key.try_into() {
        Ok(a) => a,
        Err(_) => {
            return SignatureCheck::Unsupported(format!(
                "public key must be 32 bytes (Ed25519), got {}",
                public_key.len()
            ))
        }
    };
    let vk = match VerifyingKey::from_bytes(&pk_arr) {
        Ok(k) => k,
        Err(e) => return SignatureCheck::Unsupported(format!("not a valid Ed25519 key: {e}")),
    };
    if vk.is_weak() {
        return SignatureCheck::Unsupported("Ed25519 verifying key is weak".into());
    }
    let sig_bytes = match hex::decode(signature_hex) {
        Ok(b) => b,
        Err(e) => return SignatureCheck::Unsupported(format!("signature is not hex: {e}")),
    };
    let sig_arr: [u8; 64] = match sig_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => {
            return SignatureCheck::Unsupported(format!(
                "signature must be 64 bytes (Ed25519), got {}",
                sig_bytes.len()
            ))
        }
    };
    let signature = Signature::from_bytes(&sig_arr);

    match vk.verify_strict(payload, &signature) {
        Ok(()) => SignatureCheck::Valid,
        Err(e) => SignatureCheck::Invalid(e.to_string()),
    }
}

fn build_summary(
    n_events: u64,
    n_roots: u64,
    attested_event_count: u64,
    mismatches: &[EventHashMismatch],
    bundle_digest_ok: bool,
    merkle_integrity_ok: bool,
    envelope_ok: bool,
    unexplained_event_hash_mismatches: u64,
    verdict: &ProofVerdict,
    root_results: &[RootResult],
    unsupported_hash_versions: &[u32],
    chain_findings: &[ChainFinding],
) -> String {
    // Ahead of the no-roots early return: a bundle this verifier cannot read
    // must say so rather than report on how many roots it appeared to have.
    if !unsupported_hash_versions.is_empty() {
        let versions: Vec<String> = unsupported_hash_versions
            .iter()
            .map(u32::to_string)
            .collect();
        return format!(
            "{n_events} events: this bundle declares audit hash domain version(s) {} that this verifier does not implement, so no leaf could be recomputed and NOTHING is concluded about the chain. This is a version skew, not a tampering finding. Verify with a newer build of bolt-audit-verify.",
            versions.join(", ")
        );
    }
    if n_roots == 0 && *verdict == ProofVerdict::Unsealed {
        return format!(
            "{n_events} events, 0 sealed roots: this window has not been sealed, so there is no signed proof yet. Seal the range first."
        );
    }
    let header = if attested_event_count < n_events {
        format!(
            "{n_events} events ({attested_event_count} attested across {n_roots} sealed root(s), {} unattested)",
            n_events - attested_event_count
        )
    } else {
        format!("{n_events} events across {n_roots} sealed root(s)")
    };
    let mut parts = vec![header];
    match verdict {
        // Unreachable (the n_roots == 0 branch above returns), but an
        // offline verifier must never panic on a hostile bundle.
        ProofVerdict::Unsealed => parts.push("no sealed roots".to_string()),
        // Unreachable (the early return above fires), but an offline verifier
        // must never panic, and must never fall through to a friendlier arm.
        ProofVerdict::UnsupportedHashDomain => {
            parts.push("unsupported audit hash domain; nothing concluded".to_string());
        }
        ProofVerdict::Verified => {
            parts.push("events re-derive to every sealed Merkle root and every signature verified against the supplied key (VERIFIED)".to_string());
        }
        ProofVerdict::Inconclusive => {
            parts.push("INCONCLUSIVE: the export is too large for the legacy precision check (more pre-fix nanosecond rows than --max-precision-checks), so some roots could not be judged. Narrow the export or re-run with a larger --max-precision-checks N. Not a tampering finding, and not a pass".to_string());
        }
        ProofVerdict::LegacyPrecisionMismatch => {
            parts.push("legacy precision mismatch: each affected event's non-timestamp fields and microsecond timestamp are unchanged and its attested nanosecond hash reproduces the sealed Merkle root (not a tampering finding), though the displayed timestamp is truncated to microseconds while the attested hash covers sub-microsecond nanoseconds (001-999 ns) not retained on the row".to_string());
        }
        ProofVerdict::VerifiedWithUnattested => {
            parts.push("events re-derive to every sealed Merkle root and every signature verified (VERIFIED), but some events sit unsealed in a legacy window and are attested by nothing".to_string());
        }
        ProofVerdict::VerifiedUnsigned => {
            parts.push("events re-derive to every sealed Merkle root (integrity OK)".to_string());
            parts.push("signatures NOT checked (no public key supplied)".to_string());
        }
        ProofVerdict::SignatureFailed => {
            if root_results.iter().all(|r| r.merkle_ok) {
                parts.push("events re-derive to every sealed Merkle root (integrity OK)".to_string());
                parts.push("but at least one signature did NOT verify".to_string());
            } else {
                parts.push(
                    "at least one sealed root signature did NOT verify over its carried root hash"
                        .to_string(),
                );
            }
        }
        ProofVerdict::ChainBroken => {
            parts.push("the sealed roots do NOT form an unbroken chain covering the declared range: a root is missing, out of sequence, or an event points at a root that is not there (CHAIN BROKEN)".to_string());
        }
        ProofVerdict::BundleDigestMismatch => {
            parts.push("the carried event list does not match its recorded digest; the bundle was altered after export".to_string());
        }
        ProofVerdict::UnattestedEvents => {
            let has_outside = chain_findings
                .iter()
                .any(|f| matches!(f, ChainFinding::UnsealedOutsideSealedRange { .. }));
            let has_inside = chain_findings
                .iter()
                .any(|f| matches!(f, ChainFinding::UnsealedInSealedRange { .. }));
            let msg = match (has_inside, has_outside) {
                (true, true) => "events inside and outside sealed windows are attested by no root; not a tampering finding, but not a pass",
                (false, true) => "events outside every sealed window are attested by no root; not a tampering finding, but not a pass",
                _ => "events inside a sealed window are attested by no root (late or backdated inserts); not a tampering finding, but not a pass",
            };
            parts.push(msg.to_string());
        }
        ProofVerdict::IntegrityFailed => {
            if !merkle_integrity_ok {
                parts.push("Merkle re-derivation FAILED for a fully-covered root: the events do not match what was sealed (INTEGRITY FAILURE)".to_string());
            } else if !envelope_ok {
                parts.push("bundle envelope or event sealed-flag metadata is inconsistent with the carried events/roots (INTEGRITY FAILURE)".to_string());
            } else if unexplained_event_hash_mismatches > 0 {
                parts.push(format!(
                    "{unexplained_event_hash_mismatches} carried event_hash_hex value(s) do not match the recomputed canonical event hash (INTEGRITY FAILURE)"
                ));
            } else {
                parts.push("integrity check FAILED (INTEGRITY FAILURE)".to_string());
            }
        }
        ProofVerdict::Incomplete => {
            // Name the shortfall precisely — the operator's next action
            // is a wider re-export, not an incident.
            let short: Vec<String> = root_results
                .iter()
                .filter_map(|r| match &r.coverage {
                    RootCoverage::Truncated { claimed, present } => {
                        Some(format!("{}..{}: {present}/{claimed}", r.start, r.end))
                    }
                    _ => None,
                })
                .collect();
            let excess: Vec<String> = root_results
                .iter()
                .filter_map(|r| match &r.coverage {
                    RootCoverage::Excess { claimed, present } => {
                        Some(format!("{}..{}: {present}/{claimed}", r.start, r.end))
                    }
                    _ => None,
                })
                .collect();
            if !short.is_empty() {
                parts.push(format!(
                    "INCOMPLETE EXPORT, not a tampering finding: this bundle does not carry every event {} root(s) commit to ({}). Re-export over each root's full window, then verify again",
                    short.len(),
                    short.join(", ")
                ));
            }
            if !excess.is_empty() {
                parts.push(format!(
                    "{} root(s) carry MORE in-window events than sealed ({}) - investigate",
                    excess.len(),
                    excess.join(", ")
                ));
            }
        }
    }
    let late_total: u64 = root_results.iter().map(|r| r.late_arrivals).sum();
    if late_total > 0 {
        parts.push(format!(
            "{late_total} late arrival(s): event(s) recorded before their root's window began and sealed by a later root (disclosed, not a failure)"
        ));
    }
    if !bundle_digest_ok {
        parts.push("WARNING: event-list digest mismatch".to_string());
    }
    if !chain_findings.is_empty() {
        parts.push(format!("{} chain finding(s): {chain_findings:?}", chain_findings.len()));
    }
    if !mismatches.is_empty() {
        parts.push(format!(
            "WARNING: {} carried hash(es) differ from re-derived",
            mismatches.len()
        ));
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use ed25519_dalek::{Signer, SigningKey};

    fn ev(at_secs: i64, action: &str, resource: &str) -> AuditEvent {
        AuditEvent {
            at: Utc.timestamp_opt(at_secs, 0).unwrap(),
            tenant_id: "acme".into(),
            principal: "user:alice".into(),
            action: action.into(),
            resource: resource.into(),
            decision: "allow".into(),
            reason: None,
            trace_id: None,
            lawful_basis: None,
            purpose: None,
            actor: None,
            serving_region: None,
            policy_version: None,
        }
    }

    /// Stable id for the single root the fixtures seal into.
    const TEST_ROOT_ID: &str = "00000000-0000-0000-0000-000000000001";

    fn proof_event(e: &AuditEvent, sealed: bool) -> ProofEvent {
        proof_event_under(e, sealed, HashVersion::V1)
    }

    /// A bundle event carrying the hash it would have been sealed with under
    /// `version`, and declaring that version, exactly as the export path does.
    fn proof_event_under(e: &AuditEvent, sealed: bool, version: HashVersion) -> ProofEvent {
        let h = crate::merkle::canonical_event_hash_bytes_versioned(e, version);
        ProofEvent {
            at: e.at,
            tenant_id: e.tenant_id.clone(),
            principal: e.principal.clone(),
            action: e.action.clone(),
            resource: e.resource.clone(),
            decision: e.decision.clone(),
            reason: e.reason.clone(),
            trace_id: e.trace_id.clone(),
            lawful_basis: e.lawful_basis.clone(),
            purpose: e.purpose.clone(),
            event_hash_hex: hex::encode(h),
            sealed,
            merkle_root_id: None,
            hash_version: version.as_u32(),
            serving_region: e.serving_region.clone(),
            policy_version: e.policy_version.clone(),
        }
    }

    /// Build a signed bundle the same way the export endpoint + sealer do.
    fn build_signed_bundle(
        events: &[AuditEvent],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        signer: &SigningKey,
    ) -> AuditProofBundle {
        let versions = vec![HashVersion::V1; events.len()];
        build_signed_bundle_under(events, &versions, start, end, signer)
    }

    /// The same bundle, sealed with each event hashed under ITS OWN domain.
    /// A per-event list rather than one version for the bundle, because the
    /// seal window that straddles a domain change really does hold both.
    fn build_signed_bundle_under(
        events: &[AuditEvent],
        versions: &[HashVersion],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        signer: &SigningKey,
    ) -> AuditProofBundle {
        assert_eq!(events.len(), versions.len(), "one domain per event");
        let leaves: Vec<[u8; 32]> = events
            .iter()
            .zip(versions)
            .map(|(e, v)| {
                crate::merkle::canonical_event_hash_bytes_versioned(e, *v)
            })
            .collect();
        let root = crate::merkle::merkle_root_from_leaves(&leaves);

        // The legacy payload, exactly as roots sealed before chaining signed.
        let mut payload = Vec::with_capacity(48);
        payload.extend_from_slice(&root);
        payload.extend_from_slice(&start.timestamp_micros().to_be_bytes());
        payload.extend_from_slice(&end.timestamp_micros().to_be_bytes());
        let sig = signer.sign(&payload);

        // Bundle digest over the carried hashes.
        let mut digest = Sha256::new();
        for l in &leaves {
            digest.update(l);
        }

        AuditProofBundle {
            version: PROOF_BUNDLE_VERSION,
            product: "bolt-api".into(),
            range: ProofRange { from: start, to: end },
            sign_payload_scheme: SIGN_PAYLOAD_SCHEME.into(),
            canonical_event_fields: CANONICAL_EVENT_FIELDS.iter().map(|s| s.to_string()).collect(),
            n_events: events.len() as u64,
            sha256_of_event_hashes: hex::encode(digest.finalize()),
            roots: vec![SealedRootRef {
                id: TEST_ROOT_ID.into(),
                start,
                end,
                root_hex: hex::encode(root),
                kid: "platform/v1".into(),
                signature_hex: hex::encode(sig.to_bytes()),
                event_count: events.len() as i64,
                seal_seq: None,
                prev_root_hex: None,
            }],
            // Every fixture event is sealed into the single test root — the
            // verifier groups by this id, not by window.
            events: events
                .iter()
                .zip(versions)
                .map(|(e, v)| {
                    let mut pe = proof_event_under(e, true, *v);
                    pe.merkle_root_id = Some(TEST_ROOT_ID.into());
                    pe
                })
                .collect(),
        }
    }

    fn fixtures() -> (Vec<AuditEvent>, DateTime<Utc>, DateTime<Utc>) {
        let events = vec![
            ev(1_700_000_000, "ingest.upsert", "doc:1"),
            ev(1_700_000_100, "tool.invoke", "gmail"),
            ev(1_700_000_200, "pii.pseudonymize", "doc:2"),
        ];
        let start = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let end = Utc.timestamp_opt(1_700_000_300, 0).unwrap();
        (events, start, end)
    }

    /// A root sealed AFTER some of its members' `at` (the late-arrival case:
    /// the sealer seals by membership, so a root's signed `start` can be later
    /// than a member's `at`) still verifies under the unchanged scheme and
    /// bundle version, and the verifier DISCLOSES the count. Tampering with a
    /// late member's `at` is still an integrity failure, because `at` is
    /// inside the leaf hash. Control: a root whose window covers all members
    /// reports zero.
    #[test]
    fn late_arrivals_are_disclosed_verified_and_tamper_evident() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = hex::encode(signer.verifying_key().to_bytes());
        let (events, _, end) = fixtures();

        // Control: window starts at the first event, nothing is late.
        let start0 = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let b0 = build_signed_bundle(&events, start0, end, &signer);
        let v0 = verify_bundle(&b0, Some(&hex::decode(&pk_hex).unwrap()));
        assert_eq!(v0.verdict, ProofVerdict::Verified);
        assert_eq!(v0.root_results[0].late_arrivals, 0);
        assert!(!v0.summary.contains("late arrival"), "{}", v0.summary);

        // Window starts between event 1 and event 2: events 0 and 1 are late.
        let start = Utc.timestamp_opt(1_700_000_150, 0).unwrap();
        let b = build_signed_bundle(&events, start, end, &signer);
        assert_eq!(b.version, PROOF_BUNDLE_VERSION);
        assert_eq!(b.sign_payload_scheme, SIGN_PAYLOAD_SCHEME);
        let v = verify_bundle(&b, Some(&hex::decode(&pk_hex).unwrap()));
        assert_eq!(v.verdict, ProofVerdict::Verified, "{}", v.summary);
        assert_eq!(v.root_results[0].coverage, RootCoverage::Complete);
        assert_eq!(v.root_results[0].late_arrivals, 2);
        assert!(v.summary.contains("2 late arrival"), "{}", v.summary);

        // Tamper: re-dating a late member breaks its leaf hash.
        let mut t = b.clone();
        t.events[0].at = Utc.timestamp_opt(1_700_000_500, 0).unwrap();
        let vt = verify_bundle(&t, Some(&hex::decode(&pk_hex).unwrap()));
        assert_eq!(vt.verdict, ProofVerdict::IntegrityFailed, "{}", vt.summary);
    }

    /// Old-chain control. `testdata/golden_main_bundle.json` was exported by
    /// the sealer and `build_proof_bundle` on `main` BEFORE late rows were
    /// sealed (two roots, three events, signed by a throwaway local key whose
    /// public half is beside it). The verifier that understands late arrivals
    /// must verify it exactly as before: Verified, Complete, zero late. Fails
    /// if the verifier's treatment of an existing bundle changes at all.
    #[test]
    fn a_bundle_exported_by_main_before_this_change_verifies_unchanged() {
        let json = include_str!("../testdata/golden_main_bundle.json");
        let pk = include_str!("../testdata/golden_main_bundle.pubkey");
        let b: AuditProofBundle = serde_json::from_str(json).unwrap();
        assert_eq!(b.version, PROOF_BUNDLE_VERSION);
        assert_eq!(b.sign_payload_scheme, SIGN_PAYLOAD_SCHEME);
        let v = verify_bundle_json(json, Some(pk)).unwrap();
        assert_eq!(v.verdict, ProofVerdict::Verified, "{}", v.summary);
        assert!(v.coverage_ok && v.integrity_ok && v.signatures_ok && v.bundle_digest_ok);
        assert_eq!(v.roots_total, 2);
        assert!(v.root_results.iter().all(|r| r.late_arrivals == 0 && r.coverage == RootCoverage::Complete));
        assert!(!v.summary.contains("late arrival"), "{}", v.summary);
    }

    /// An unsealed gap between legacy roots fails closed as `RangeUncovered`.
    ///
    /// Legacy roots carry no `seal_seq` or `prev_root_hex`, so an offline
    /// verifier cannot distinguish a disabled-auditing period from a deleted
    /// interior legacy root without out-of-band proof. Consequently, contiguous
    /// coverage enforcement reports `ProofVerdict::ChainBroken` with
    /// `ChainFinding::RangeUncovered` while keeping `integrity_ok`,
    /// `coverage_ok`, and `signatures_ok` true.
    ///
    /// Operational note: legacy exports that span a period where `audit.enabled`
    /// was turned off must be narrowed to the active sealed sub-ranges or
    /// accompanied by out-of-band operator attestation covering the gap.
    #[test]
    fn a_disabled_period_gap_fails_closed_as_range_uncovered() {
        let signer = SigningKey::from_bytes(&[9u8; 32]);

        // Before: auditing on.
        let before = vec![
            ev(1_700_000_000, "ai_turn", "session:1"),
            ev(1_700_000_100, "tool_invocation", "gmail"),
        ];
        let (b_start, b_end) = (
            Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
            Utc.timestamp_opt(1_700_000_200, 0).unwrap(),
        );
        // ...auditing switched off here; the window in between seals nothing...
        // After: auditing back on, a full day later.
        let after = vec![ev(1_700_090_000, "retrieval_access", "/v1/search")];
        let (a_start, a_end) = (
            Utc.timestamp_opt(1_700_090_000, 0).unwrap(),
            Utc.timestamp_opt(1_700_090_100, 0).unwrap(),
        );

        let first = build_signed_bundle(&before, b_start, b_end, &signer);
        let second = build_signed_bundle(&after, a_start, a_end, &signer);

        // One bundle spanning both, with nothing in between — what an export
        // over the whole period produces. Two DISTINCT roots; each event is
        // sealed into its own root by id (membership, not window).
        let mut root1 = first.roots[0].clone();
        root1.id = "00000000-0000-0000-0000-000000000011".into();
        let mut root2 = second.roots[0].clone();
        root2.id = "00000000-0000-0000-0000-000000000012".into();

        let mut events_pe: Vec<ProofEvent> = before
            .iter()
            .map(|e| {
                let mut pe = proof_event(e, true);
                pe.merkle_root_id = Some(root1.id.clone());
                pe
            })
            .collect();
        events_pe.extend(after.iter().map(|e| {
            let mut pe = proof_event(e, true);
            pe.merkle_root_id = Some(root2.id.clone());
            pe
        }));

        let mut digest = Sha256::new();
        for pe in &events_pe {
            digest.update(hex::decode(&pe.event_hash_hex).unwrap());
        }
        let spanning = AuditProofBundle {
            range: ProofRange { from: b_start, to: a_end },
            n_events: events_pe.len() as u64,
            sha256_of_event_hashes: hex::encode(digest.finalize()),
            roots: vec![root1, root2],
            events: events_pe,
            ..first
        };

        let pk = signer.verifying_key().to_bytes();
        let v = verify_bundle(&spanning, Some(&pk));

        assert!(v.integrity_ok, "gap broke event integrity: {}", v.summary);
        assert!(
            v.coverage_ok,
            "a quiet/disabled period must not read as truncation: {}",
            v.summary
        );
        assert!(v.signatures_ok, "gap broke signatures: {}", v.summary);
        // Offline verification cannot distinguish an unsealed disabled period
        // from a deleted interior legacy root without out-of-band proof, so
        // contiguous coverage enforcement fails closed as `RangeUncovered`.
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(!v.all_ok);
        assert!(v
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::RangeUncovered { .. })));
    }

    #[test]
    fn valid_bundle_verifies_offline_with_key() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = build_signed_bundle(&events, start, end, &signer);

        let pk = signer.verifying_key().to_bytes();
        let v = verify_bundle(&bundle, Some(&pk));

        assert!(v.integrity_ok, "events must re-derive to the root");
        assert!(v.bundle_digest_ok);
        assert!(v.signatures_ok, "signature must verify: {}", v.summary);
        assert!(v.all_ok);
        assert_eq!(v.event_hash_mismatches.len(), 0);
        assert_eq!(v.root_results.len(), 1);
        assert_eq!(v.root_results[0].signature, SignatureCheck::Valid);
        assert_eq!(v.root_results[0].leaves_used, 3);
    }

    #[test]
    fn integrity_verifies_without_key_but_signature_not_checked() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = build_signed_bundle(&events, start, end, &signer);

        let v = verify_bundle(&bundle, None);
        assert!(v.integrity_ok, "hash+merkle proof needs no key");
        assert!(!v.signatures_ok, "no key → signatures not satisfied");
        assert!(!v.all_ok);
        assert_eq!(v.root_results[0].signature, SignatureCheck::NotChecked);
    }

    #[test]
    fn tampering_an_event_breaks_merkle_integrity() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);

        // Alter a displayed event's content. Its re-derived hash now
        // differs, so the re-derived Merkle root no longer matches the
        // signed root_hex.
        bundle.events[1].resource = "attacker-swapped-resource".into();

        let pk = signer.verifying_key().to_bytes();
        let v = verify_bundle(&bundle, Some(&pk));
        assert!(!v.integrity_ok, "tampered event must break the root");
        assert!(!v.all_ok);
        assert!(!v.root_results[0].merkle_ok);
    }

    #[test]
    fn wrong_public_key_fails_signature_but_not_integrity() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = build_signed_bundle(&events, start, end, &signer);

        let wrong = SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes();
        let v = verify_bundle(&bundle, Some(&wrong));
        assert!(v.integrity_ok, "events still re-derive to the root");
        assert!(!v.signatures_ok);
        assert!(matches!(v.root_results[0].signature, SignatureCheck::Invalid(_)));
    }

    #[test]
    fn carried_hash_mismatch_is_flagged_but_uses_rederived_for_merkle() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);

        // Corrupt only the carried hash column of one event. The
        // re-derived hash is unaffected, so the Merkle root still
        // matches; we expect a flagged mismatch + a digest warning, but
        // integrity stays OK.
        bundle.events[0].event_hash_hex = "00".repeat(32);

        let pk = signer.verifying_key().to_bytes();
        let v = verify_bundle(&bundle, Some(&pk));
        assert_eq!(v.event_hash_mismatches.len(), 1);
        assert!(!v.bundle_digest_ok, "digest is over carried hashes");
        assert!(v.integrity_ok, "merkle uses re-derived hashes");
        assert!(v.root_results[0].merkle_ok);
    }

    #[test]
    fn unknown_scheme_is_unsupported() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);
        bundle.sign_payload_scheme = "aeira-audit/v1".into();

        let pk = signer.verifying_key().to_bytes();
        let v = verify_bundle(&bundle, Some(&pk));
        assert!(matches!(
            v.root_results[0].signature,
            SignatureCheck::Unsupported(_)
        ));
        assert!(!v.signatures_ok);
        // Integrity (events→root) is scheme-independent and still holds.
        assert!(v.integrity_ok);
    }

    #[test]
    fn json_round_trip_then_verify() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = build_signed_bundle(&events, start, end, &signer);

        let json = serde_json::to_string_pretty(&bundle).unwrap();
        let pk_hex = hex::encode(signer.verifying_key().to_bytes());
        let v = verify_bundle_json(&json, Some(&pk_hex)).unwrap();
        assert!(v.all_ok, "{}", v.summary);
    }

    /// A partial export must report INCOMPLETE, never tampering.
    ///
    /// This is the `/admin/audit/export` case: the endpoint includes
    /// roots that only partially overlap the requested window, so the
    /// bundle carries a truncated slice of a root's events. Before this
    /// change the missing events made the Merkle re-derivation fail and
    /// the verifier reported an integrity failure on a chain that is
    /// completely intact.
    #[test]
    fn truncated_export_reports_incomplete_not_tampering() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);

        // The export window clipped the last event out of the bundle,
        // but the root still claims all 3. Nothing was altered.
        bundle.events.pop();
        let mut digest = Sha256::new();
        for e in &bundle.events {
            digest.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        bundle.sha256_of_event_hashes = hex::encode(digest.finalize());
        bundle.n_events = bundle.events.len() as u64;

        let pk = signer.verifying_key().to_bytes();
        let v = verify_bundle(&bundle, Some(&pk));

        assert_eq!(v.verdict, ProofVerdict::Incomplete);
        assert!(
            !v.verdict.alleges_tampering(),
            "a partial export must never be reported as tampering: {}",
            v.summary
        );
        assert!(
            v.integrity_ok,
            "no fully-covered root failed, so integrity must not be marked broken"
        );
        assert!(!v.coverage_ok);
        assert!(!v.all_ok, "an incomplete export is still not a pass");
        assert_eq!(
            v.root_results[0].coverage,
            RootCoverage::Truncated { claimed: 3, present: 2 }
        );
        assert!(v.summary.contains("INCOMPLETE EXPORT"));
        assert!(v.summary.contains("Re-export"));
    }

    /// The true-positive path must survive the fix: a genuinely altered
    /// event with FULL coverage is still an integrity failure.
    #[test]
    fn tampering_with_full_coverage_still_reports_integrity_failure() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);

        // All 3 events present (coverage Complete), one altered.
        bundle.events[1].resource = "attacker-swapped-resource".into();

        let pk = signer.verifying_key().to_bytes();
        let v = verify_bundle(&bundle, Some(&pk));

        assert_eq!(v.verdict, ProofVerdict::IntegrityFailed);
        assert!(v.verdict.alleges_tampering());
        assert!(!v.integrity_ok);
        assert!(v.coverage_ok, "coverage is complete; only the content changed");
        assert!(!v.all_ok);
        assert_eq!(v.root_results[0].coverage, RootCoverage::Complete);
    }

    /// Deleting an event AND lowering `event_count` to match keeps
    /// coverage Complete, so the mismatch stays conclusive. Truncation
    /// handling must not become a way to launder a removal.
    #[test]
    fn deleting_an_event_and_faking_event_count_still_fails_integrity() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);

        bundle.events.remove(1);
        bundle.roots[0].event_count = bundle.events.len() as i64;

        let pk = signer.verifying_key().to_bytes();
        let v = verify_bundle(&bundle, Some(&pk));

        assert_eq!(v.verdict, ProofVerdict::IntegrityFailed);
        assert!(!v.integrity_ok);
        assert_eq!(v.root_results[0].coverage, RootCoverage::Complete);
    }

    /// A conclusive integrity failure on one root outranks a truncated
    /// sibling: the auditor must still be told the log does not match.
    #[test]
    fn integrity_failure_outranks_incomplete_coverage() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);

        // Root A: full coverage, tampered. Root B: truncated.
        bundle.events[0].resource = "swapped".into();
        bundle.roots[0].event_count = 3;
        let later_start = Utc.timestamp_opt(1_700_000_300, 0).unwrap();
        let later_end = Utc.timestamp_opt(1_700_000_600, 0).unwrap();
        bundle.roots.push(SealedRootRef {
            id: "00000000-0000-0000-0000-000000000002".into(),
            start: later_start,
            end: later_end,
            root_hex: "ab".repeat(32),
            kid: "platform/v1".into(),
            signature_hex: hex::encode([0u8; 64]),
            event_count: 5,
            seal_seq: None,
            prev_root_hex: None,
        });

        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::IntegrityFailed);
        assert!(!v.coverage_ok);
        assert!(!v.integrity_ok);
    }

    /// More events in a window than the root sealed is not explainable
    /// by a narrow export, so it stays conclusive (injection attempt).
    #[test]
    fn excess_events_are_conclusive_not_excused() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);

        // Injected into the root's membership (same merkle_root_id) — an
        // attacker adding a leaf the root never sealed. present(4) > claimed(3).
        let injected = ev(1_700_000_150, "attacker.injected", "doc:evil");
        let mut inj = proof_event(&injected, true);
        inj.merkle_root_id = Some(TEST_ROOT_ID.into());
        bundle.events.push(inj);

        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::IntegrityFailed);
        assert!(!v.integrity_ok, "injection must remain a conclusive failure");
        assert_eq!(
            v.root_results[0].coverage,
            RootCoverage::Excess { claimed: 3, present: 4 }
        );
    }

    /// Legacy roots with no recorded `event_count` keep the old
    /// conclusive behaviour rather than being silently excused.
    #[test]
    fn unknown_coverage_keeps_merkle_result_conclusive() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);

        bundle.roots[0].event_count = 0;
        bundle.events.pop();

        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.root_results[0].coverage, RootCoverage::Unknown);
        assert_eq!(v.verdict, ProofVerdict::IntegrityFailed);
        assert!(!v.integrity_ok);
    }

    /// A clean, fully-covered bundle is VERIFIED end to end.
    #[test]
    fn complete_bundle_verdict_is_verified() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = build_signed_bundle(&events, start, end, &signer);

        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::Verified);
        assert!(v.coverage_ok && v.integrity_ok && v.signatures_ok && v.all_ok);
        assert_eq!(v.root_results[0].coverage, RootCoverage::Complete);
        assert_eq!(v.root_results[0].event_count_claimed, 3);

        let v_nokey = verify_bundle(&bundle, None);
        assert_eq!(v_nokey.verdict, ProofVerdict::VerifiedUnsigned);
        assert!(v_nokey.coverage_ok && v_nokey.integrity_ok && !v_nokey.all_ok);
    }

    // ── Chained (v1) roots ───────────────────────────────────────────────

    /// Seal `events` into one root over `[start, end)`, the way the sealer
    /// does: chained when `link` is given, legacy otherwise.
    fn seal_root(
        id: &str,
        events: &[AuditEvent],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        link: Option<RootLink>,
        signer: &SigningKey,
    ) -> (SealedRootRef, Vec<ProofEvent>) {
        let leaves: Vec<[u8; 32]> = events
            .iter()
            .map(|e| crate::merkle::canonical_event_hash_bytes_versioned(e, HashVersion::V1))
            .collect();
        let root = crate::merkle::merkle_root_from_leaves(&leaves);
        let sig = signer.sign(&root_sign_payload(&root, start, end, link.as_ref()));
        let r = SealedRootRef {
            id: id.into(),
            start,
            end,
            root_hex: hex::encode(root),
            kid: "platform/v1".into(),
            signature_hex: hex::encode(sig.to_bytes()),
            event_count: events.len() as i64,
            seal_seq: link.map(|l| l.seal_seq as i64),
            prev_root_hex: link.map(|l| hex::encode(l.prev_root)),
        };
        let pes = events
            .iter()
            .map(|e| {
                let mut pe = proof_event(e, true);
                pe.merkle_root_id = Some(id.into());
                pe
            })
            .collect();
        (r, pes)
    }

    fn assemble(parts: Vec<(SealedRootRef, Vec<ProofEvent>)>) -> AuditProofBundle {
        let roots: Vec<SealedRootRef> = parts.iter().map(|(r, _)| r.clone()).collect();
        let events: Vec<ProofEvent> = parts.into_iter().flat_map(|(_, e)| e).collect();
        let mut digest = Sha256::new();
        for e in &events {
            digest.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        AuditProofBundle {
            version: PROOF_BUNDLE_VERSION,
            product: "bolt-api".into(),
            range: ProofRange { from: roots[0].start, to: roots[roots.len() - 1].end },
            sign_payload_scheme: sign_payload_scheme_for(&roots).into(),
            canonical_event_fields: CANONICAL_EVENT_FIELDS.iter().map(|s| s.to_string()).collect(),
            n_events: events.len() as u64,
            sha256_of_event_hashes: hex::encode(digest.finalize()),
            roots,
            events,
        }
    }

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
    }

    fn root_arr(r: &SealedRootRef) -> [u8; 32] {
        hex::decode(&r.root_hex).unwrap().try_into().unwrap()
    }

    /// Three legacy-anchored chained days: one legacy root, then seq 1..3,
    /// contiguous windows.
    fn legacy_then_chain(signer: &SigningKey) -> Vec<(SealedRootRef, Vec<ProofEvent>)> {
        let legacy = seal_root("root-legacy", &[ev(1_700_000_010, "a", "x")], t(0), t(100), None, signer);
        let mut parts = vec![legacy];
        for i in 0..3i64 {
            let prev = root_arr(&parts.last().unwrap().0);
            let (s, e) = (t(100 + i * 100), t(200 + i * 100));
            let evs = [ev(1_700_000_000 + 110 + i * 100, "b", "y"), ev(1_700_000_000 + 150 + i * 100, "c", "z")];
            parts.push(seal_root(
                &format!("root-v1-{i}"),
                &evs,
                s,
                e,
                Some(RootLink { prev_root: prev, seal_seq: (i + 1) as u64 }),
                signer,
            ));
        }
        parts
    }

    #[test]
    fn contiguous_v1_chain_verifies() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let bundle = assemble(legacy_then_chain(&signer));
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert!(v.chain_findings.is_empty(), "{:?}", v.chain_findings);
        assert_eq!(v.verdict, ProofVerdict::Verified, "{}", v.summary);
        assert!(v.all_ok);
    }

    #[test]
    fn legacy_bundle_still_verifies() {
        // Roots sealed before chaining sign the 48-byte payload and carry no
        // seal_seq; they must keep verifying exactly as before.
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = build_signed_bundle(&events, start, end, &signer);
        let json = serde_json::to_string(&bundle).unwrap();
        assert!(!json.contains("seal_seq"), "a legacy bundle serializes unchanged");
        let v = verify_bundle_json(&json, Some(&hex::encode(signer.verifying_key().to_bytes()))).unwrap();
        assert_eq!(v.verdict, ProofVerdict::Verified, "{}", v.summary);
        assert!(v.all_ok);
    }

    #[test]
    fn delete_a_root_bundle_fails() {
        // Control: before chaining, dropping a whole root (row deleted, its
        // events withheld) left every remaining root valid, so the bundle
        // still read VERIFIED.
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let mut parts = legacy_then_chain(&signer);
        parts.remove(2); // seq 2, with its events
        let bundle = assemble(parts);
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v.verdict.alleges_tampering());
        assert!(v.chain_findings.contains(&ChainFinding::SeqGap { expected: 2, found: 3 }));
        assert!(!v.all_ok);
    }

    /// A chain whose seq 2 root names the wrong previous root. Every root is
    /// individually valid and correctly signed (the forger holds the key, or a
    /// buggy sealer signed what it read), and seq numbers and windows are
    /// contiguous, so only the prev_root comparison can see it.
    fn chain_with_forged_prev_root(signer: &SigningKey) -> Vec<(SealedRootRef, Vec<ProofEvent>)> {
        let mut parts = legacy_then_chain(signer);
        parts.truncate(2); // legacy + seq 1
        let prev_of_seq1 = root_arr(&parts[1].0);
        let mut forged = prev_of_seq1;
        forged[0] ^= 0xff;
        let evs = [ev(1_700_000_000 + 210, "b", "y"), ev(1_700_000_000 + 250, "c", "z")];
        parts.push(seal_root(
            "root-v1-1",
            &evs,
            t(200),
            t(300),
            Some(RootLink { prev_root: forged, seal_seq: 2 }),
            signer,
        ));
        let prev = root_arr(&parts[2].0);
        let evs = [ev(1_700_000_000 + 310, "b", "y"), ev(1_700_000_000 + 350, "c", "z")];
        parts.push(seal_root(
            "root-v1-2",
            &evs,
            t(300),
            t(400),
            Some(RootLink { prev_root: prev, seal_seq: 3 }),
            signer,
        ));
        parts
    }

    #[test]
    fn a_forged_prev_root_is_a_prev_root_mismatch() {
        // Control for the prev_root comparison: with that push removed, a
        // chain whose links name the wrong root verified clean.
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let bundle = assemble(chain_with_forged_prev_root(&signer));
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.chain_findings, vec![ChainFinding::PrevRootMismatch { seal_seq: 2 }]);
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v.verdict.alleges_tampering());
        assert!(!v.all_ok);
    }

    #[test]
    fn seq1_with_non_matching_legacy_anchor_reports_prev_root_mismatch() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let legacy = seal_root("root-legacy", &[ev(1_700_000_010, "a", "x")], t(0), t(100), None, &signer);
        let mut wrong_prev = root_arr(&legacy.0);
        wrong_prev[0] ^= 0xff;
        let seq1 = seal_root(
            "root-v1-0",
            &[ev(1_700_000_110, "b", "y")],
            t(100),
            t(200),
            Some(RootLink { prev_root: wrong_prev, seal_seq: 1 }),
            &signer,
        );
        let bundle = assemble(vec![legacy, seq1]);
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert!(
            v.chain_findings.contains(&ChainFinding::PrevRootMismatch { seal_seq: 1 }),
            "expected PrevRootMismatch{{seal_seq: 1}}, got {:?}",
            v.chain_findings
        );
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v.verdict.alleges_tampering());
        assert!(!v.all_ok);
    }

    #[test]
    fn deleting_the_first_chained_root_after_legacy_roots_fails() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let mut parts = legacy_then_chain(&signer);
        parts.remove(1); // seq 1, with its events
        let v = verify_bundle(&assemble(parts), Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v.chain_findings.contains(&ChainFinding::SeqGap { expected: 1, found: 2 }));
    }

    #[test]
    fn deleted_root_row_with_events_kept_fails_as_orphan() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let parts = legacy_then_chain(&signer);
        let mut bundle = assemble(parts);
        // Root row gone, its events still exported.
        bundle.roots.retain(|r| r.id != "root-v1-1");
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::OrphanEvent { merkle_root_id, .. } if merkle_root_id == "root-v1-1")));
    }

    #[test]
    fn event_pointing_at_a_missing_legacy_root_fails() {
        // Legacy path too: an event pointing at a missing root fails.
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);
        let extra = seal_root("root-gone", &[ev(1_700_000_400, "d", "w")], t(400), t(500), None, &signer);
        bundle.events.extend(extra.1);
        let mut digest = Sha256::new();
        for e in &bundle.events {
            digest.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        bundle.sha256_of_event_hashes = hex::encode(digest.finalize());
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
    }

    #[test]
    fn a_time_gap_between_chained_roots_is_a_window_gap() {
        // The sealer pulls every window back to the last sealed end, so time
        // covered by no root means rows were never sealed or a root was cut.
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let a = seal_root("r1", &[ev(1_700_000_010, "a", "x")], t(0), t(100), Some(RootLink { prev_root: [0; 32], seal_seq: 1 }), &signer);
        let prev = root_arr(&a.0);
        let b = seal_root("r2", &[ev(1_700_090_010, "b", "y")], t(90_000), t(90_100), Some(RootLink { prev_root: prev, seal_seq: 2 }), &signer);
        let v = verify_bundle(&assemble(vec![a, b]), Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v.chain_findings.iter().any(|f| matches!(f, ChainFinding::WindowGap { seal_seq: 2, .. })));
    }

    #[test]
    fn a_chained_root_reaching_back_into_sealed_time_is_a_window_overlap() {
        // The sealer starts every window at the latest sealed end, so a root
        // whose window starts inside an earlier chained window reached back
        // into sealed time, where it could absorb a backdated row. Control: a
        // root starting exactly at the previous end is no finding.
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let a = seal_root("r1", &[ev(1_700_000_010, "a", "x")], t(0), t(100), Some(RootLink { prev_root: [0; 32], seal_seq: 1 }), &signer);
        let prev = root_arr(&a.0);
        let ok = seal_root("r2", &[ev(1_700_000_110, "b", "y")], t(100), t(200), Some(RootLink { prev_root: prev, seal_seq: 2 }), &signer);
        let v = verify_bundle(&assemble(vec![a.clone(), ok]), Some(&signer.verifying_key().to_bytes()));
        assert!(!v.chain_findings.iter().any(|f| matches!(f, ChainFinding::WindowOverlap { .. })), "{}", v.summary);

        let back = seal_root("r2", &[ev(1_700_000_050, "b", "y")], t(40), t(200), Some(RootLink { prev_root: prev, seal_seq: 2 }), &signer);
        let v = verify_bundle(&assemble(vec![a, back]), Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v.chain_findings.iter().any(|f| matches!(f, ChainFinding::WindowOverlap { seal_seq: 2, .. })));
    }

    #[test]
    fn a_truncated_root_does_not_mask_a_forged_root() {
        // Control: Incomplete was ranked above SignatureFailed, so one routinely
        // truncated root hid a forged signature on a fully covered root.
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let mut bundle = assemble(legacy_then_chain(&signer));
        // Truncate seq 1 (drop one of its events), forge seq 3's signature.
        let drop_id = bundle.roots[1].id.clone();
        let pos = bundle.events.iter().position(|e| e.merkle_root_id.as_deref() == Some(drop_id.as_str())).unwrap();
        bundle.events.remove(pos);
        let forger = SigningKey::from_bytes(&[6u8; 32]);
        bundle.roots[3].signature_hex = hex::encode(forger.sign(b"forged").to_bytes());
        let mut digest = Sha256::new();
        for e in &bundle.events {
            digest.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        bundle.sha256_of_event_hashes = hex::encode(digest.finalize());
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert!(!v.coverage_ok, "seq 1 is truncated");
        assert_eq!(v.verdict, ProofVerdict::SignatureFailed, "{}", v.summary);
    }

    #[test]
    fn events_pointing_at_missing_roots_with_no_roots_left_are_a_broken_chain() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let mut bundle = assemble(legacy_then_chain(&signer));
        bundle.roots.clear();
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
    }

    fn with_event(mut bundle: AuditProofBundle, pe: ProofEvent) -> AuditProofBundle {
        bundle.events.push(pe);
        let mut digest = Sha256::new();
        for e in &bundle.events {
            digest.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        bundle.sha256_of_event_hashes = hex::encode(digest.finalize());
        bundle.n_events = bundle.events.len() as u64;
        bundle
    }

    #[test]
    fn unsealed_event_inside_a_chained_window_is_not_a_pass() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        // t(210) is inside chained root seq 2's window [200, 300), before the race grace.
        let bundle = with_event(
            assemble(legacy_then_chain(&signer)),
            proof_event(&ev(1_700_000_210, "late", "doc:9"), false),
        );
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::UnattestedEvents, "{}", v.summary);
        assert!(!v.verdict.alleges_tampering());
        assert!(!v.all_ok);
    }

    #[test]
    fn unsealed_event_inside_a_legacy_window_still_verifies() {
        // Control: legacy sealing force-sealed [at, at+2s) and the next seal
        // began at its end, so an event written in those 2 s stayed unsealed
        // inside a sealed window on ordinary installs.
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = with_event(
            build_signed_bundle(&events, start, end, &signer),
            proof_event(&ev(1_700_000_050, "late", "doc:9"), false),
        );
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::VerifiedWithUnattested, "{}", v.summary);
        assert_eq!(v.unattested_tolerated, 1);
        assert!(!v.all_ok, "an unattested event is never a plain pass");
        assert!(!v.verdict.alleges_tampering());
    }

    #[test]
    fn a_chained_bundle_declares_its_own_scheme() {
        // An old verifier only knows the legacy scheme, so it refuses this
        // bundle as unreadable instead of calling a healthy log forged.
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let mut bundle = assemble(legacy_then_chain(&signer));
        assert_eq!(bundle.sign_payload_scheme, SIGN_PAYLOAD_SCHEME_CHAINED);
        bundle.sign_payload_scheme = SIGN_PAYLOAD_SCHEME.into();
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert!(v
            .root_results
            .iter()
            .any(|r| matches!(r.signature, SignatureCheck::Unsupported(_))));
        assert!(!v.all_ok);
    }

    #[test]
    fn forged_root_plus_unsealed_event_reports_the_signature_failure() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let mut bundle = with_event(
            assemble(legacy_then_chain(&signer)),
            proof_event(&ev(1_700_000_250, "late", "doc:9"), false),
        );
        let forger = SigningKey::from_bytes(&[6u8; 32]);
        bundle.roots[2].signature_hex = hex::encode(forger.sign(b"not the payload").to_bytes());
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::SignatureFailed, "{}", v.summary);
    }

    #[test]
    fn bundle_digest_mismatch_fails_the_verdict() {
        // Control: bundle_digest_ok used to be computed and then ignored.
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);
        bundle.sha256_of_event_hashes = "00".repeat(32);
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert!(!v.bundle_digest_ok);
        assert_eq!(v.verdict, ProofVerdict::BundleDigestMismatch);
        assert!(!v.all_ok);
    }

    #[test]
    fn stripping_the_link_from_a_v1_root_breaks_its_signature() {
        // Downgrade attempt: present a chained root as legacy.
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let mut bundle = assemble(legacy_then_chain(&signer));
        bundle.roots[2].seal_seq = None;
        bundle.roots[2].prev_root_hex = None;
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_ne!(v.verdict, ProofVerdict::Verified);
        assert!(!v.signatures_ok);
        assert!(!v.all_ok);
    }

    #[test]
    fn legacy_root_after_chain_start_fails() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let mut parts = legacy_then_chain(&signer);
        parts.push(seal_root("late-legacy", &[ev(1_700_000_410, "z", "z")], t(400), t(500), None, &signer));
        let v = verify_bundle(&assemble(parts), Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken);
        assert!(v
            .chain_findings
            .contains(&ChainFinding::LegacyRootAfterChain { root_id: "late-legacy".into() }));
    }

    /// A legacy root sealed over hashes taken at NANOSECOND precision, as
    /// emit did before the fix; the bundle carries the row's microseconds.
    fn nanosecond_legacy_bundle(signer: &SigningKey) -> AuditProofBundle {
        let nanos = [123u32, 456, 789];
        let events: Vec<AuditEvent> = nanos
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let mut e = ev(1_700_000_000 + 10 * i as i64, "act", "doc:1");
                e.at = e.at + chrono::Duration::microseconds(7) + chrono::Duration::nanoseconds(i64::from(*n));
                e
            })
            .collect();
        let mut bundle = build_signed_bundle(&events, t(0), t(100), signer);
        for pe in &mut bundle.events {
            pe.at = chrono::SubsecRound::trunc_subsecs(pe.at, 6);
        }
        bundle
    }

    #[test]
    fn a_pre_fix_nanosecond_hash_in_a_legacy_root_is_not_tampering() {
        // Control: these rows re-derive to a different hash, which read as
        // IntegrityFailed (exit 2, "tampering") on a healthy legacy chain.
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let bundle = nanosecond_legacy_bundle(&signer);
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::LegacyPrecisionMismatch, "{}", v.summary);
        assert_eq!(v.legacy_precision_mismatches, 3);
        assert!(!v.verdict.alleges_tampering());
        assert!(!v.all_ok);
    }

    /// A legacy root over three pre-fix nanosecond rows, as one bundle part.
    fn nano_legacy_part(id: &str, base: i64, signer: &SigningKey, tamper_first: bool) -> (SealedRootRef, Vec<ProofEvent>) {
        let events: Vec<AuditEvent> = [123i64, 456, 789]
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let mut e = ev(1_700_000_000 + base + 10 * i as i64, "act", "doc:1");
                e.at = e.at + chrono::Duration::microseconds(7) + chrono::Duration::nanoseconds(*n);
                e
            })
            .collect();
        let (root, mut pes) = seal_root(id, &events, t(base), t(base + 100), None, signer);
        for (pe, e) in pes.iter_mut().zip(&events) {
            // The bundle carries the nanosecond hash; the row keeps micros.
            pe.event_hash_hex = hex::encode(
                crate::merkle::canonical_event_hash_bytes_versioned(e, HashVersion::V1),
            );
            pe.at = chrono::SubsecRound::trunc_subsecs(pe.at, 6);
        }
        if tamper_first {
            pes[0].resource = "doc:EVIL".into();
        }
        (root, pes)
    }

    #[test]
    fn a_forged_root_is_caught_even_beside_an_unjudgeable_root() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let a = nano_legacy_part("A", 0, &signer, false);
        let (mut b_root, b_events) =
            seal_root("B", &[ev(1_700_000_150, "b", "x")], t(100), t(200), None, &signer);
        b_root.signature_hex = hex::encode(SigningKey::from_bytes(&[8u8; 32]).sign(b"forged").to_bytes());
        let bundle = assemble(vec![a, (b_root, b_events)]);
        let v = verify_bundle_with_precision_cap(&bundle, Some(&signer.verifying_key().to_bytes()), 1);
        assert_eq!(v.verdict, ProofVerdict::SignatureFailed, "{}", v.summary);
    }

    #[test]
    fn a_small_tampered_root_after_a_huge_one_is_still_caught() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let bundle = assemble(vec![
            nano_legacy_part("A", 0, &signer, false),
            nano_legacy_part("B", 100, &signer, true),
        ]);
        // Cap 2 over two roots: one check each. A runs out (unjudgeable), but
        // B's checked row is not the precision loss: conclusive.
        let v = verify_bundle_with_precision_cap(&bundle, Some(&signer.verifying_key().to_bytes()), 2);
        assert_eq!(v.verdict, ProofVerdict::IntegrityFailed, "{}", v.summary);
    }

    #[test]
    fn many_tiny_legacy_roots_cannot_exceed_the_total_check_cap() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let parts: Vec<_> = (0..5000)
            .map(|i| nano_legacy_part(&format!("R{i}"), i * 100, &signer, false))
            .collect();
        let bundle = assemble(parts);
        let cap = 2000;
        let v = verify_bundle_with_precision_cap(&bundle, None, cap);
        let ran = PRECISION_CHECKS_RUN.with(|c| c.get());
        assert!(ran <= cap, "{ran} precision checks ran, cap {cap}");
        assert_eq!(v.verdict, ProofVerdict::Inconclusive, "{}", v.summary);
    }

    #[test]
    fn past_the_precision_cap_the_export_is_inconclusive_never_a_pass() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let pk = signer.verifying_key().to_bytes();
        // Clean legacy rows, cap too small: a failure, not a pass, not tampering.
        let bundle = nanosecond_legacy_bundle(&signer);
        let v = verify_bundle_with_precision_cap(&bundle, Some(&pk), 1);
        assert_eq!(v.verdict, ProofVerdict::Inconclusive, "{}", v.summary);
        assert!(!v.verdict.alleges_tampering());
        assert!(!v.all_ok);
        // A tampered legacy row past the cap is never 0/11/12 either.
        let mut tampered = nanosecond_legacy_bundle(&signer);
        tampered.events[2].resource = "doc:EVIL".into();
        let v = verify_bundle_with_precision_cap(&tampered, Some(&pk), 1);
        assert!(
            !matches!(
                v.verdict,
                ProofVerdict::Verified | ProofVerdict::VerifiedWithUnattested | ProofVerdict::LegacyPrecisionMismatch
            ),
            "{:?}",
            v.verdict
        );
        // Raising the cap checks every row: clean legacy export, exit-12 verdict.
        let v = verify_bundle_with_precision_cap(&bundle, Some(&pk), 10);
        assert_eq!(v.verdict, ProofVerdict::LegacyPrecisionMismatch, "{}", v.summary);
    }

    #[test]
    fn a_changed_field_is_still_tampering_even_with_nanosecond_hashes() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let mut bundle = nanosecond_legacy_bundle(&signer);
        bundle.events[1].resource = "doc:EVIL".into();
        let v = verify_bundle(&bundle, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::IntegrityFailed, "{}", v.summary);
    }

    #[test]
    fn empty_window_reports_no_roots() {
        let bundle = AuditProofBundle {
            version: PROOF_BUNDLE_VERSION,
            product: "bolt-api".into(),
            range: ProofRange {
                from: Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
                to: Utc.timestamp_opt(1_700_000_300, 0).unwrap(),
            },
            sign_payload_scheme: SIGN_PAYLOAD_SCHEME.into(),
            canonical_event_fields: CANONICAL_EVENT_FIELDS.iter().map(|s| s.to_string()).collect(),
            n_events: 0,
            sha256_of_event_hashes: hex::encode(Sha256::digest(b"")),
            roots: vec![],
            events: vec![],
        };
        let v = verify_bundle(&bundle, None);
        assert_eq!(v.roots_total, 0);
        assert!(!v.all_ok);
        assert!(v.summary.contains("not been sealed"));
    }

    // -----------------------------------------------------------------
    // Hash domain V2: the GDPR compliance fields are ATTESTED, not merely
    // stored.
    //
    // Under V1 `lawful_basis` and `purpose` were written to the row and left
    // out of the leaf hash, so anyone with database write access could change
    // the legal basis a processing decision was recorded under and every
    // Merkle proof still verified. A field that can be edited without breaking
    // the chain is a FALSE proof, not a missing one, which is worse: the
    // regulator is shown evidence that attests less than it appears to.
    // -----------------------------------------------------------------

    /// An event carrying both V2 fields. Kept separate from `ev` so the
    /// existing V1 fixtures stay byte-frozen.
    fn ev_gdpr(at_secs: i64, action: &str, basis: &str, purpose: &str) -> AuditEvent {
        let mut e = ev(at_secs, action, "doc:gdpr");
        e.lawful_basis = Some(basis.to_string());
        e.purpose = Some(purpose.to_string());
        e
    }

    fn gdpr_fixtures() -> (Vec<AuditEvent>, DateTime<Utc>, DateTime<Utc>) {
        let events = vec![
            ev_gdpr(1_700_000_000, "pii.mask", "consent", "pii_masking"),
            ev_gdpr(1_700_000_100, "search.retrieve", "legitimate_interests", "retrieval"),
            ev_gdpr(1_700_000_200, "gdpr.dsar.delete", "consent_withdrawn", "dpo_dsar_request"),
        ];
        let start = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let end = Utc.timestamp_opt(1_700_000_300, 0).unwrap();
        (events, start, end)
    }

    /// THE test this change exists for.
    ///
    /// Seal three events under V2, then rewrite one row's `lawful_basis` the
    /// way an operator with database write access would, and re-export. The
    /// chain must now REFUSE the bundle. Watched RED before the verifier was
    /// version-aware: it recomputed every leaf under V1, which does not hash
    /// `lawful_basis`, so the forged bundle verified clean.
    #[test]
    fn rewriting_lawful_basis_breaks_a_v2_sealed_root() {
        let signer = SigningKey::from_bytes(&[9u8; 32]);
        let (events, start, end) = gdpr_fixtures();
        let versions = vec![HashVersion::V2; events.len()];
        let mut bundle = build_signed_bundle_under(&events, &versions, start, end, &signer);

        // Non-vacuity: untouched, this exact bundle verifies.
        let clean = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(
            clean.verdict,
            ProofVerdict::Verified,
            "a V2 bundle must verify before it is tampered with: {}",
            clean.summary
        );

        // The forgery: "we processed this under consent" becomes "under a
        // legal obligation". Nothing else about the row changes, and the
        // carried event_hash is left alone the way a live-table edit leaves it.
        assert_eq!(bundle.events[2].lawful_basis.as_deref(), Some("consent_withdrawn"));
        bundle.events[2].lawful_basis = Some("legal_obligation".to_string());

        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert!(
            v.verdict.alleges_tampering(),
            "rewriting lawful_basis on a V2-sealed row must break the chain, got {:?}: {}",
            v.verdict,
            v.summary
        );
        assert!(!v.integrity_ok, "the root must not re-derive after the edit");
        assert!(
            v.event_hash_mismatches.iter().any(|m| m.index == 2),
            "the altered event must be named, not just the root"
        );
    }

    /// Same forgery, same code path, on `purpose`. A separate arm because
    /// V2 attests two fields and a fix that covered only one would pass the
    /// test above.
    #[test]
    fn rewriting_purpose_breaks_a_v2_sealed_root() {
        let signer = SigningKey::from_bytes(&[9u8; 32]);
        let (events, start, end) = gdpr_fixtures();
        let versions = vec![HashVersion::V2; events.len()];
        let mut bundle = build_signed_bundle_under(&events, &versions, start, end, &signer);

        // Non-vacuity, and it is load-bearing: without it this arm passes for
        // the wrong reason under a verifier that recomputes everything under
        // V1, because then EVERY leaf mismatches and the root fails whether or
        // not the field was touched.
        let clean = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(clean.verdict, ProofVerdict::Verified, "{}", clean.summary);

        bundle.events[0].purpose = Some("marketing".to_string());
        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert!(
            v.verdict.alleges_tampering(),
            "rewriting purpose on a V2-sealed row must break the chain, got {:?}: {}",
            v.verdict,
            v.summary
        );
    }

    /// The defect, stated as the frozen property of V1 it actually is.
    ///
    /// V1's encoding can never change: every root sealed under it must keep
    /// re-deriving byte for byte. So this asserts the exact hole V2 closes,
    /// and it is what makes the two tests above meaningful rather than
    /// tautological. If this ever goes red, V1 has been edited and every
    /// historical root is invalid.
    #[test]
    fn v1_is_blind_to_lawful_basis_which_is_why_v2_exists() {
        let signer = SigningKey::from_bytes(&[9u8; 32]);
        let (events, start, end) = gdpr_fixtures();
        let versions = vec![HashVersion::V1; events.len()];
        let mut bundle = build_signed_bundle_under(&events, &versions, start, end, &signer);

        bundle.events[2].lawful_basis = Some("legal_obligation".to_string());
        bundle.events[1].purpose = Some("marketing".to_string());

        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(
            v.verdict,
            ProofVerdict::Verified,
            "V1 is frozen and does not hash these fields; a V1 root must still verify"
        );
    }

    /// Old roots keep verifying. A bundle whose events declare V1 re-derives
    /// under V1 even though new seals use V2. Dual domain, never a re-seal:
    /// re-sealing history would destroy the evidence it claims to protect.
    #[test]
    fn a_v1_sealed_root_still_verifies_after_the_move_to_v2() {
        let signer = SigningKey::from_bytes(&[4u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = build_signed_bundle(&events, start, end, &signer);
        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(v.verdict, ProofVerdict::Verified, "{}", v.summary);
        assert!(bundle.events.iter().all(|e| e.hash_version == 1));
    }

    /// A bundle exported before `hash_version` existed carries no such field.
    /// It must parse and verify as V1 rather than fail to deserialize or
    /// default to whatever the current domain happens to be.
    #[test]
    fn a_bundle_without_hash_version_is_read_as_v1() {
        let signer = SigningKey::from_bytes(&[4u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = build_signed_bundle(&events, start, end, &signer);
        let mut json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&bundle).unwrap()).unwrap();
        for e in json["events"].as_array_mut().unwrap() {
            let obj = e.as_object_mut().unwrap();
            assert!(obj.remove("hash_version").is_some(), "the field must have been there to remove");
            obj.remove("lawful_basis");
            obj.remove("purpose");
        }
        let older: AuditProofBundle = serde_json::from_value(json).unwrap();
        assert!(older.events.iter().all(|e| e.hash_version == LEGACY_HASH_VERSION));
        let v = verify_bundle(&older, Some(signer.verifying_key().as_bytes()));
        assert_eq!(v.verdict, ProofVerdict::Verified, "{}", v.summary);
    }

    /// The migration window itself: ONE root whose leaves span the domain
    /// change. This is the case a single per-root version gets wrong, and it
    /// is the reason the version is carried per leaf.
    #[test]
    fn one_root_may_hold_leaves_of_both_domains() {
        let signer = SigningKey::from_bytes(&[11u8; 32]);
        let (mut events, start, end) = gdpr_fixtures();
        // The first two were emitted before the flip, so they carry no GDPR
        // annotations and were hashed under V1; the third was emitted after.
        events[0].lawful_basis = None;
        events[0].purpose = None;
        events[1].lawful_basis = None;
        events[1].purpose = None;
        let versions = vec![HashVersion::V1, HashVersion::V1, HashVersion::V2];
        let bundle = build_signed_bundle_under(&events, &versions, start, end, &signer);

        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(
            v.verdict,
            ProofVerdict::Verified,
            "a seal window straddling the domain change must still re-derive: {}",
            v.summary
        );

        // And the V2 leaf inside that mixed root is still bound to its basis.
        let mut forged = bundle;
        forged.events[2].lawful_basis = Some("public_task".to_string());
        let v2 = verify_bundle(&forged, Some(signer.verifying_key().as_bytes()));
        assert!(
            v2.verdict.alleges_tampering(),
            "the V2 leaf in a mixed root must still be tamper-evident, got {:?}",
            v2.verdict
        );
    }

    /// A domain this verifier does not implement is a version skew, and must
    /// be reported as one. Calling it tampering sends an auditor into incident
    /// response over an out-of-date binary.
    #[test]
    fn an_unknown_hash_domain_is_not_a_tampering_finding() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);
        bundle.events[1].hash_version = 99;

        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(v.verdict, ProofVerdict::UnsupportedHashDomain);
        assert!(!v.verdict.alleges_tampering(), "a skew is not an allegation");
        assert_eq!(v.unsupported_hash_versions, vec![99]);
        assert!(!v.all_ok);
        assert!(
            v.summary.contains("does not implement"),
            "the summary must say what to do, got: {}",
            v.summary
        );
    }

    /// The bundle's field list is the auditor-facing statement of what the
    /// hash binds. It must widen with the domain, or the export keeps telling
    /// an auditor that `lawful_basis` is unattested after it is.
    #[test]
    fn canonical_event_fields_widen_with_the_domain() {
        let v1 = canonical_event_fields(HashVersion::V1);
        let v2 = canonical_event_fields(HashVersion::V2);
        assert!(!v1.contains(&"lawful_basis") && !v1.contains(&"purpose"));
        assert!(v2.contains(&"lawful_basis") && v2.contains(&"purpose"));
        assert_eq!(v1.len(), 8);
        assert_eq!(v2.len(), 10);
        assert_eq!(canonical_event_fields(HashVersion::V3).len(), 12);
        // Lex order is the encoder's contract, not a nicety: the JSON is
        // emitted in this order and hashed as bytes.
        for fields in [v1, v2, canonical_event_fields(HashVersion::V3)] {
            let mut sorted = fields.to_vec();
            sorted.sort_unstable();
            assert_eq!(sorted.as_slice(), fields, "field list must be lex-sorted");
        }
    }

    #[test]
    fn empty_kid_inverted_range_and_weak_key_are_rejected() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();

        // 1. Empty kid is rejected on chained bundles while legacy bundles
        // exported without a kid still verify for backward compatibility.
        let mut legacy_empty_kid = build_signed_bundle(&events, start, end, &signer);
        legacy_empty_kid.roots[0].kid = String::new();
        let v_legacy_kid = verify_bundle(&legacy_empty_kid, Some(signer.verifying_key().as_bytes()));
        assert!(v_legacy_kid.signatures_ok);
        assert!(v_legacy_kid.all_ok);

        let mut chained_empty_kid = build_signed_bundle(&events, start, end, &signer);
        chained_empty_kid.sign_payload_scheme = SIGN_PAYLOAD_SCHEME_CHAINED.to_string();
        chained_empty_kid.roots[0].kid = "   ".to_string();
        let v_kid = verify_bundle(&chained_empty_kid, Some(signer.verifying_key().as_bytes()));
        assert!(!v_kid.signatures_ok);
        assert!(!v_kid.all_ok);

        // 2. Inverted bundle range (from > to) must fail integrity check.
        let mut bad_range = build_signed_bundle(&events, start, end, &signer);
        bad_range.range = ProofRange {
            from: end,
            to: start,
        };
        let v_range = verify_bundle(&bad_range, Some(signer.verifying_key().as_bytes()));
        assert!(!v_range.integrity_ok);
        assert!(!v_range.all_ok);

        // 3. Inverted root range (start > end) must fail integrity check.
        let mut bad_root_range = build_signed_bundle(&events, start, end, &signer);
        bad_root_range.roots[0].start = end;
        bad_root_range.roots[0].end = start;
        let v_root_range = verify_bundle(&bad_root_range, Some(signer.verifying_key().as_bytes()));
        assert!(!v_root_range.integrity_ok);
        assert!(!v_root_range.all_ok);

        // 4. Small-order / weak Ed25519 key (all-zero identity point) is rejected.
        let bundle = build_signed_bundle(&events, start, end, &signer);
        let weak_pk = [0u8; 32];
        let v_weak = verify_bundle(&bundle, Some(&weak_pk));
        assert!(!v_weak.signatures_ok);
        assert!(!v_weak.all_ok);
    }

    #[test]
    fn unsealed_event_outside_every_window_is_unattested_not_verified() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        // Timestamp strictly after the sealed root's end window.
        let bundle = with_event(
            build_signed_bundle(&events, start, end, &signer),
            proof_event(&ev(1_700_000_999, "outside", "doc:99"), false),
        );
        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(v.verdict, ProofVerdict::UnattestedEvents, "{}", v.summary);
        assert!(!v.all_ok);
        assert!(!v.verdict.alleges_tampering());
        assert!(v.chain_findings.iter().any(|f| matches!(
            f,
            ChainFinding::UnsealedOutsideSealedRange { .. }
        )));
        assert!(
            v.summary.contains("unattested"),
            "summary should disclose unattested count: {}",
            v.summary
        );
    }

    #[test]
    fn sub_microsecond_root_window_edges_are_flagged_chain_broken() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);
        bundle.roots[0].end = end + chrono::Duration::nanoseconds(42);
        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(!v.all_ok);
        assert!(v.chain_findings.iter().any(|f| matches!(
            f,
            ChainFinding::SubMicrosecondRootWindow { ref field, nanos, .. }
                if field == "end" && nanos % 1_000 == 42
        )));
    }

    #[test]
    fn raw_timestamps_with_more_than_9_fractional_digits_are_rejected() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let bundle = build_signed_bundle(&events, start, end, &signer);
        let mut value = serde_json::to_value(&bundle).unwrap();
        value["events"][0]["at"] = serde_json::json!("2026-10-26T13:14:50.1234567891Z");
        let err = parse_bundle_json(&value.to_string()).unwrap_err();
        assert!(err.to_string().contains("fractional-second digits"), "{err}");
    }

    #[test]
    fn legacy_precision_mismatch_summary_distinguishes_attested_vs_displayed() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let bundle = nanosecond_legacy_bundle(&signer);
        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(v.verdict, ProofVerdict::LegacyPrecisionMismatch);
        assert!(v.summary.contains("attested nanosecond hash"), "{}", v.summary);
        assert!(v.summary.contains("displayed timestamp"), "{}", v.summary);
        assert!(!v.summary.contains("(VERIFIED)"), "{}", v.summary);
    }

    #[test]
    fn dropping_legacy_anchor_fails_with_original_and_rewritten_range() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let full = assemble(legacy_then_chain(&signer));

        // 1. Drop legacy anchor and its events, keeping the original declared range.
        let mut dropped = full.clone();
        let legacy_id = dropped.roots[0].id.clone();
        dropped.roots.remove(0);
        dropped
            .events
            .retain(|e| e.merkle_root_id.as_deref() != Some(legacy_id.as_str()));
        dropped.n_events = dropped.events.len() as u64;
        let mut digest = Sha256::new();
        for e in &dropped.events {
            digest.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        dropped.sha256_of_event_hashes = hex::encode(digest.finalize());
        let v = verify_bundle(&dropped, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v.verdict.alleges_tampering());
        assert!(!v.all_ok);
        assert!(v
            .chain_findings
            .contains(&ChainFinding::PrevRootMismatch { seal_seq: 1 }));
        assert!(v
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::RangeUncovered { .. })));

        // 2. Even if range.from is rewritten to seq 1's start, non-zero prev_root still fails.
        dropped.range.from = dropped.roots[0].start;
        let v2 = verify_bundle(&dropped, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(v2.verdict, ProofVerdict::ChainBroken, "{}", v2.summary);
        assert!(v2
            .chain_findings
            .contains(&ChainFinding::PrevRootMismatch { seal_seq: 1 }));
        assert!(!v2
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::RangeUncovered { .. })));
    }

    #[test]
    fn dropping_prefix_or_suffix_roots_with_original_range_fails_range_uncovered() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let full = assemble(legacy_then_chain(&signer));

        // Drop legacy + seq 1 while keeping original range.
        let mut prefix_dropped = full.clone();
        let drop_ids = [
            prefix_dropped.roots[0].id.clone(),
            prefix_dropped.roots[1].id.clone(),
        ];
        prefix_dropped.roots.drain(0..2);
        prefix_dropped
            .events
            .retain(|e| !drop_ids.iter().any(|id| e.merkle_root_id.as_deref() == Some(id.as_str())));
        prefix_dropped.n_events = prefix_dropped.events.len() as u64;
        let mut d1 = Sha256::new();
        for e in &prefix_dropped.events {
            d1.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        prefix_dropped.sha256_of_event_hashes = hex::encode(d1.finalize());
        let vp = verify_bundle(&prefix_dropped, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(vp.verdict, ProofVerdict::ChainBroken, "{}", vp.summary);
        assert!(vp
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::RangeUncovered { .. })));

        // Drop suffix root (seq 3) while keeping original range.
        let mut suffix_dropped = full;
        let last_id = suffix_dropped.roots.pop().unwrap().id;
        suffix_dropped
            .events
            .retain(|e| e.merkle_root_id.as_deref() != Some(last_id.as_str()));
        suffix_dropped.n_events = suffix_dropped.events.len() as u64;
        let mut d2 = Sha256::new();
        for e in &suffix_dropped.events {
            d2.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        suffix_dropped.sha256_of_event_hashes = hex::encode(d2.finalize());
        let vs = verify_bundle(&suffix_dropped, Some(&signer.verifying_key().to_bytes()));
        assert_eq!(vs.verdict, ProofVerdict::ChainBroken, "{}", vs.summary);
        assert!(vs
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::RangeUncovered { .. })));
    }

    #[test]
    fn partial_slice_verifies_by_default_and_fails_with_require_genesis() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let mut parts = legacy_then_chain(&signer);
        parts.drain(0..2); // keep only seq 2 and seq 3
        let slice = assemble(parts);
        let pk = signer.verifying_key().to_bytes();

        let v_default = verify_bundle(&slice, Some(&pk));
        assert_eq!(v_default.verdict, ProofVerdict::Verified, "{}", v_default.summary);
        assert!(v_default.all_ok);

        let v_gen = verify_bundle_with_options(
            &slice,
            Some(&pk),
            VerifyOptions {
                require_genesis: true,
                ..VerifyOptions::default()
            },
        );
        assert_eq!(v_gen.verdict, ProofVerdict::ChainBroken, "{}", v_gen.summary);
        assert!(v_gen
            .chain_findings
            .contains(&ChainFinding::SeqGap { expected: 1, found: 2 }));
    }

    #[test]
    fn v3_serving_region_and_policy_version_are_attested_and_tamper_evident() {
        let signer = SigningKey::from_bytes(&[9u8; 32]);
        let pk = signer.verifying_key().to_bytes();
        let (mut events, start, end) = fixtures();

        // 1. Populated V3 fields verify when intact and fail on isolated mutation.
        events[0].serving_region = Some("us-west-2".into());
        events[0].policy_version = Some("pol-v42".into());
        let v3_bundle = build_signed_bundle_under(
            &events,
            &[HashVersion::V3, HashVersion::V3, HashVersion::V3],
            start,
            end,
            &signer,
        );
        let ok = verify_bundle(&v3_bundle, Some(&pk));
        assert_eq!(ok.verdict, ProofVerdict::Verified, "{}", ok.summary);

        let mut pop_region = v3_bundle.clone();
        pop_region.events[0].serving_region = Some("ap-south-1".into());
        assert_eq!(
            verify_bundle(&pop_region, Some(&pk)).verdict,
            ProofVerdict::IntegrityFailed
        );

        let mut pop_policy = v3_bundle;
        pop_policy.events[0].policy_version = Some("pol-v99".into());
        assert_eq!(
            verify_bundle(&pop_policy, Some(&pk)).verdict,
            ProofVerdict::IntegrityFailed
        );

        // 2. Null-sealed V3 bundle mutated in JSON fails on isolated field mutation.
        let (null_events, start2, end2) = fixtures();
        let null_bundle = build_signed_bundle_under(
            &null_events,
            &[HashVersion::V3, HashVersion::V3, HashVersion::V3],
            start2,
            end2,
            &signer,
        );
        let base_json = serde_json::to_value(&null_bundle).unwrap();

        let mut null_region = base_json.clone();
        null_region["events"][0]["serving_region"] = serde_json::json!("eu-central-1");
        let bad_region = parse_bundle_json(&null_region.to_string()).unwrap();
        assert_eq!(
            verify_bundle(&bad_region, Some(&pk)).verdict,
            ProofVerdict::IntegrityFailed
        );

        let mut null_policy = base_json;
        null_policy["events"][0]["policy_version"] = serde_json::json!("pol-tampered");
        let bad_policy = parse_bundle_json(&null_policy.to_string()).unwrap();
        assert_eq!(
            verify_bundle(&bad_policy, Some(&pk)).verdict,
            ProofVerdict::IntegrityFailed
        );
    }

    #[test]
    fn legacy_only_and_stripped_chain_omission_fail_range_uncovered() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let pk = signer.verifying_key().to_bytes();

        // 1. Legacy-only bundle with prefix root dropped while keeping wider range.
        let r1 = seal_root("leg-1", &[ev(1_700_000_010, "a", "x")], t(0), t(100), None, &signer);
        let r2 = seal_root("leg-2", &[ev(1_700_000_110, "b", "y")], t(100), t(200), None, &signer);
        let mut leg_prefix = assemble(vec![r1.clone(), r2.clone()]);
        let drop_r1 = leg_prefix.roots.remove(0).id;
        leg_prefix
            .events
            .retain(|e| e.merkle_root_id.as_deref() != Some(drop_r1.as_str()));
        leg_prefix.n_events = leg_prefix.events.len() as u64;
        let mut d1 = Sha256::new();
        for e in &leg_prefix.events {
            d1.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        leg_prefix.sha256_of_event_hashes = hex::encode(d1.finalize());
        let vp = verify_bundle(&leg_prefix, Some(&pk));
        assert_eq!(vp.verdict, ProofVerdict::ChainBroken, "{}", vp.summary);
        assert!(vp
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::RangeUncovered { .. })));

        // 2. Legacy-only bundle with suffix root dropped while keeping wider range.
        let mut leg_suffix = assemble(vec![r1, r2]);
        let drop_r2 = leg_suffix.roots.pop().unwrap().id;
        leg_suffix
            .events
            .retain(|e| e.merkle_root_id.as_deref() != Some(drop_r2.as_str()));
        leg_suffix.n_events = leg_suffix.events.len() as u64;
        let mut d2 = Sha256::new();
        for e in &leg_suffix.events {
            d2.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        leg_suffix.sha256_of_event_hashes = hex::encode(d2.finalize());
        let vs = verify_bundle(&leg_suffix, Some(&pk));
        assert_eq!(vs.verdict, ProofVerdict::ChainBroken, "{}", vs.summary);
        assert!(vs
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::RangeUncovered { .. })));

        // 3. Legacy+chained bundle stripped of all chained roots and downgraded to legacy scheme.
        let mut stripped = assemble(legacy_then_chain(&signer));
        stripped.roots.truncate(1);
        let kept_id = stripped.roots[0].id.clone();
        stripped
            .events
            .retain(|e| e.merkle_root_id.as_deref() == Some(kept_id.as_str()));
        stripped.n_events = stripped.events.len() as u64;
        stripped.sign_payload_scheme = SIGN_PAYLOAD_SCHEME.into();
        let mut d3 = Sha256::new();
        for e in &stripped.events {
            d3.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        stripped.sha256_of_event_hashes = hex::encode(d3.finalize());
        let vc = verify_bundle(&stripped, Some(&pk));
        assert_eq!(vc.verdict, ProofVerdict::ChainBroken, "{}", vc.summary);
        assert!(vc
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::RangeUncovered { .. })));
    }

    #[test]
    fn inverted_root_window_does_not_emit_bogus_range_uncovered() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);
        bundle.roots[0].start = end;
        bundle.roots[0].end = start;
        let v = verify_bundle(&bundle, Some(signer.verifying_key().as_bytes()));
        assert_eq!(v.verdict, ProofVerdict::IntegrityFailed);
        assert!(!v
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::RangeUncovered { .. })));
    }

    #[test]
    fn deleted_interior_legacy_root_fails_range_uncovered() {
        let signer = SigningKey::from_bytes(&[5u8; 32]);
        let pk = signer.verifying_key().to_bytes();
        let r1 = seal_root("leg-1", &[ev(1_700_000_010, "a", "x")], t(0), t(100), None, &signer);
        let r2 = seal_root("leg-2", &[ev(1_700_000_110, "b", "y")], t(100), t(200), None, &signer);
        let r3 = seal_root("leg-3", &[ev(1_700_000_210, "c", "z")], t(200), t(300), None, &signer);

        // Baseline: all three contiguous legacy roots verify.
        let full = assemble(vec![r1, r2, r3]);
        let ok = verify_bundle(&full, Some(&pk));
        assert_eq!(ok.verdict, ProofVerdict::Verified, "{}", ok.summary);
        assert!(ok.all_ok);

        // Delete the interior root (leg-2) and its events, recompute digest, keep outer range.
        let mut stripped = full;
        let drop_id = stripped.roots.remove(1).id;
        stripped
            .events
            .retain(|e| e.merkle_root_id.as_deref() != Some(drop_id.as_str()));
        stripped.n_events = stripped.events.len() as u64;
        let mut digest = Sha256::new();
        for e in &stripped.events {
            digest.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        stripped.sha256_of_event_hashes = hex::encode(digest.finalize());

        let v = verify_bundle(&stripped, Some(&pk));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v.verdict.alleges_tampering());
        assert!(!v.all_ok);
        assert!(v.chain_findings.iter().any(|f| matches!(
            f,
            ChainFinding::RangeUncovered {
                covered_from,
                covered_to,
                ..
            } if *covered_from == t(0) && *covered_to == t(100)
        )));
    }

    #[test]
    fn forged_root_signature_with_bumped_event_count_stays_signature_failed() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let forger = SigningKey::from_bytes(&[8u8; 32]);
        let pk = signer.verifying_key().to_bytes();
        let (events, start, end) = fixtures();

        // 1. Forged signature + bumped unsigned event_count must stay SignatureFailed.
        let mut forged = build_signed_bundle(&events, start, end, &signer);
        forged.roots[0].event_count += 5;
        forged.roots[0].signature_hex = hex::encode(forger.sign(b"forged").to_bytes());
        let v = verify_bundle(&forged, Some(&pk));
        assert!(!v.coverage_ok);
        assert!(!v.signatures_ok);
        assert_eq!(v.verdict, ProofVerdict::SignatureFailed, "{}", v.summary);
        assert!(matches!(
            v.root_results[0].signature,
            SignatureCheck::Invalid(_)
        ));
        assert!(!v.all_ok);

        // 2. Replaced root_hex + forged signature + bumped event_count must stay SignatureFailed.
        let mut replaced_root = build_signed_bundle(&events, start, end, &signer);
        replaced_root.roots[0].event_count += 5;
        replaced_root.roots[0].root_hex = hex::encode([0x42u8; 32]);
        let fake_payload =
            root_sign_payload(&[0x42u8; 32], start, end, None);
        replaced_root.roots[0].signature_hex =
            hex::encode(forger.sign(&fake_payload).to_bytes());
        let v_replaced = verify_bundle(&replaced_root, Some(&pk));
        assert!(!v_replaced.coverage_ok);
        assert!(!v_replaced.signatures_ok);
        assert_eq!(
            v_replaced.verdict,
            ProofVerdict::SignatureFailed,
            "{}",
            v_replaced.summary
        );

        // 3. Weak public key + bumped event_count must stay SignatureFailed.
        let mut truncated = build_signed_bundle(&events, start, end, &signer);
        truncated.roots[0].event_count += 5;
        let weak_pk = [0u8; 32];
        let v_weak = verify_bundle(&truncated, Some(&weak_pk));
        assert!(!v_weak.coverage_ok);
        assert!(!v_weak.signatures_ok);
        assert_eq!(
            v_weak.verdict,
            ProofVerdict::SignatureFailed,
            "{}",
            v_weak.summary
        );

        // 4. Malformed root_hex + bumped event_count must fail closed as IntegrityFailed
        // both with and without a public key supplied.
        let mut bad_root_hex = build_signed_bundle(&events, start, end, &signer);
        bad_root_hex.roots[0].event_count += 5;
        bad_root_hex.roots[0].root_hex = "not-hex".into();
        let v_bad_hex = verify_bundle(&bad_root_hex, Some(&pk));
        assert!(!v_bad_hex.integrity_ok);
        assert!(!v_bad_hex.signatures_ok);
        assert_eq!(
            v_bad_hex.verdict,
            ProofVerdict::IntegrityFailed,
            "{}",
            v_bad_hex.summary
        );
        let v_bad_hex_unsigned = verify_bundle(&bad_root_hex, None);
        assert!(!v_bad_hex_unsigned.integrity_ok);
        assert_eq!(
            v_bad_hex_unsigned.verdict,
            ProofVerdict::IntegrityFailed,
            "{}",
            v_bad_hex_unsigned.summary
        );
    }

    #[test]
    fn rejects_bogus_event_hash_hex_even_with_matching_bundle_digest() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let pk = signer.verifying_key().to_bytes();
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);
        bundle.events[0].event_hash_hex = hex::encode([0u8; 32]);
        let mut digest = Sha256::new();
        for e in &bundle.events {
            digest.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        bundle.sha256_of_event_hashes = hex::encode(digest.finalize());

        let v = verify_bundle(&bundle, Some(&pk));
        assert_eq!(v.verdict, ProofVerdict::IntegrityFailed, "{}", v.summary);
        assert!(!v.all_ok);
        assert_eq!(v.event_hash_mismatches.len(), 1);
    }

    #[test]
    fn rejects_duplicate_legacy_root_id() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let pk = signer.verifying_key().to_bytes();
        let (events, start, end) = fixtures();
        let mut bundle = build_signed_bundle(&events, start, end, &signer);
        let dup = bundle.roots[0].clone();
        bundle.roots.push(dup);

        let v = verify_bundle(&bundle, Some(&pk));
        assert_eq!(v.verdict, ProofVerdict::ChainBroken, "{}", v.summary);
        assert!(v.verdict.alleges_tampering());
        assert!(!v.all_ok);
        assert!(v
            .chain_findings
            .iter()
            .any(|f| matches!(f, ChainFinding::DuplicateRootId { .. })));
    }

    #[test]
    fn rejects_inconsistent_envelope_version_n_events_and_sealed_flag() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let pk = signer.verifying_key().to_bytes();
        let (events, start, end) = fixtures();

        let mut bad_version = build_signed_bundle(&events, start, end, &signer);
        bad_version.version = 99;
        let vv = verify_bundle(&bad_version, Some(&pk));
        assert_eq!(vv.verdict, ProofVerdict::IntegrityFailed, "{}", vv.summary);
        assert!(!vv.all_ok);

        let mut bad_count = build_signed_bundle(&events, start, end, &signer);
        bad_count.n_events += 1;
        let vc = verify_bundle(&bad_count, Some(&pk));
        assert_eq!(vc.verdict, ProofVerdict::IntegrityFailed, "{}", vc.summary);
        assert!(!vc.all_ok);

        let mut bad_sealed = build_signed_bundle(&events, start, end, &signer);
        bad_sealed.events[0].sealed = false;
        let vs = verify_bundle(&bad_sealed, Some(&pk));
        assert_eq!(vs.verdict, ProofVerdict::IntegrityFailed, "{}", vs.summary);
        assert!(!vs.all_ok);

        let mut sealed_without_root = build_signed_bundle(&events, start, end, &signer);
        sealed_without_root.events[0].merkle_root_id = None;
        let vs2 = verify_bundle(&sealed_without_root, Some(&pk));
        assert_eq!(vs2.verdict, ProofVerdict::IntegrityFailed, "{}", vs2.summary);
        assert!(!vs2.integrity_ok);
        assert!(!vs2.all_ok);

        // Bumping unsigned event_count must not downgrade envelope or event_hash_hex
        // tampering from IntegrityFailed to Incomplete.
        let mut bumped_ver = build_signed_bundle(&events, start, end, &signer);
        bumped_ver.version = 99;
        bumped_ver.roots[0].event_count += 1;
        let vb = verify_bundle(&bumped_ver, Some(&pk));
        assert_eq!(vb.verdict, ProofVerdict::IntegrityFailed, "{}", vb.summary);
        assert!(!vb.integrity_ok);

        let mut bumped_ev = build_signed_bundle(&events, start, end, &signer);
        bumped_ev.roots[0].event_count += 1;
        bumped_ev.events[0].event_hash_hex = hex::encode([0u8; 32]);
        let mut d = Sha256::new();
        for e in &bumped_ev.events {
            d.update(hex::decode(&e.event_hash_hex).unwrap());
        }
        bumped_ev.sha256_of_event_hashes = hex::encode(d.finalize());
        let vbe = verify_bundle(&bumped_ev, Some(&pk));
        assert_eq!(vbe.verdict, ProofVerdict::IntegrityFailed, "{}", vbe.summary);
        assert!(!vbe.integrity_ok);
    }
}
