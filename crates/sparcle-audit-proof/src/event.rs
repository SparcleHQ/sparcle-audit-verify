//! Canonical `AuditEvent` wire shape shared across Boltex, Aeira, and Agent Gateway bundles.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::principal::Principal;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Wall-clock timestamp.
    pub at: DateTime<Utc>,
    /// Tenant scope.
    pub tenant_id: String,
    /// Principal (`user:alice`, `service:ingest-worker`, …).
    pub principal: String,
    /// Action (`search`, `ingest`, `delete`, `reveal_pii`, …).
    pub action: String,
    /// Resource id (doc id, query id, tenant id depending on action).
    pub resource: String,
    /// `allow` / `deny` / `error`.
    pub decision: String,
    /// Human-readable reason (auditor-facing). Never includes PII.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Tracing correlation id (matches OTel trace_id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,

    // ── GDPR compliance fields (Batch 1c) ──
    /// Lawful basis under GDPR Article 6. Free-form string; common
    /// values: `"consent"`, `"contract"`, `"legal_obligation"`,
    /// `"vital_interests"`, `"public_task"`, `"legitimate_interests"`.
    ///
    /// The customer's DPO sets the value via the route layer; the
    /// trait itself is value-agnostic.
    ///
    /// Wire-format back-compat: encoded with
    /// `#[serde(default, skip_serializing_if = "Option::is_none")]`
    /// so existing on-disk events deserialize unchanged AND a fresh
    /// `AuditEvent` with `None` here serializes to bytes identical
    /// to a pre-Batch-1c event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lawful_basis: Option<String>,
    /// Processing purpose (GDPR Article 5(1)(b) — purpose limitation).
    /// Free-form short label naming the processing purpose:
    /// `"user_authentication"`, `"audit_chain_seal"`,
    /// `"dpo_dsar_request"`, `"agent_query"`, …
    ///
    /// Wire-format back-compat: see `lawful_basis`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,

    // ── Structured principal (agent-identity batch v1) ──
    /// Typed identity of the actor behind this event. Sibling to the
    /// legacy `principal: String` field, which keeps its existing
    /// freeform `"kind:id"` convention. Callers SHOULD populate both
    /// in lockstep (use [`Principal::to_legacy_string`]) so legacy
    /// consumers continue to see the string they always saw, while
    /// SIEM / audit-review tooling can read the structured form for
    /// GROUP BY / filter operations.
    ///
    /// Wire-format back-compat: encoded with
    /// `#[serde(default, skip_serializing_if = "Option::is_none")]`,
    /// matching the [`lawful_basis`](Self::lawful_basis) /
    /// [`purpose`](Self::purpose) pattern. A pre-batch event with
    /// `actor = None` serializes to bytes identical to before this
    /// field existed; the canonical-event-hash function (see
    /// `aeira-audit-pg::canonical_event_hash`) does NOT include
    /// `actor`, so the Merkle chain stays byte-identical for every
    /// event whose actor is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Principal>,

    // ── Residency + reproducibility (hash domain V3) ──
    /// The region that SERVED this request.
    ///
    /// Not to be confused with a document's `allowed_regions`, which is an
    /// ACL dimension — *who may read it*. This is *where it was handled*,
    /// which is the axis a data-residency obligation is written in.
    ///
    /// It is attested under [`HashVersion::V3`] rather than merely stored,
    /// and that distinction is the whole value: a residency field that can be
    /// edited on the live table without breaking the chain is a FALSE proof,
    /// not a missing one. `lawful_basis` and `purpose` were stored-but-unhashed
    /// under V1 and therefore forgeable by anyone with database write access;
    /// V2 exists to fix exactly that, and repeating it here would be a
    /// knowing regression.
    ///
    /// Populated from the process's own placement (`ShardRouter::local`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serving_region: Option<String>,

    /// Identifier of the policy version that produced this decision.
    ///
    /// Without it a Merkle-sealed decision is tamper-evident but not
    /// *reproducible*: the chain proves the decision was recorded and cannot
    /// say which rules produced it, so "why was this denied in March" has no
    /// answer that survives a policy change.
    ///
    /// Attested under [`HashVersion::V3`], for the same reason as
    /// `serving_region`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
}
