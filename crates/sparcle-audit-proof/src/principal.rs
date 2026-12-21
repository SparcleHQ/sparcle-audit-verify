//! `Principal` — typed identity of the actor behind an action.
//!
//! Replaces (additively, never breaking) the historical freeform
//! `principal: String` field on [`crate::event::AuditEvent`] that used
//! ad-hoc conventions like `"user:alice"` and `"service:ingest-worker"`.
//! The legacy string field stays exactly as it was; this enum lives in
//! a sibling `actor: Option<Principal>` field that audit consumers can
//! read when they want structured access, and that ignore-safe consumers
//! can ignore.
//!
//! # Why an enum
//!
//! The string convention can't be queried structurally (a SIEM can't
//! `GROUP BY principal_kind`), can't enforce that a synthetic identity
//! is distinguishable from a real user UUID, and can't carry the
//! delegation chain (human → agent → tool) that 2026-era agent-identity
//! frameworks require. The enum closes all three gaps without forcing
//! any caller to migrate today.
//!
//! # Variants
//!
//! - [`Principal::User`] — human end user. The canonical identity for
//!   interactive requests.
//! - [`Principal::Agent`] — an LLM agent run on behalf of a user.
//!   Carries the owner so the human-on-whose-behalf is recoverable.
//! - [`Principal::Automation`] — scheduled triggers, webhooks, watches.
//!   The actor is the automation itself, not any user.
//! - [`Principal::Connector`] — ingest/sync connector instance.
//! - [`Principal::Service`] — internal background service (workers,
//!   schedulers, seal jobs).
//! - [`Principal::Peer`] — remote A2A peer agent that called into us.
//!
//! # Back-compat
//!
//! [`Principal::to_legacy_string`] renders the legacy `"kind:id"` form
//! so callers can keep populating `AuditEvent.principal: String` in
//! lockstep with `actor: Some(...)` — same value, two encodings,
//! consumers pick whichever they parse.

use serde::{Deserialize, Serialize};

/// Typed identity of the actor behind an action. See module docs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Principal {
    /// Human end user.
    User {
        /// Canonical user identifier (UUID string in bolt-api).
        id: String,
        /// Optional email (audit-readability convenience).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        /// Optional org/tenant scope.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        org_id: Option<String>,
    },
    /// LLM agent run (built-in or customer-defined).
    Agent {
        /// `AgentDefinition.id` or equivalent stable handle.
        id: String,
        /// Human on whose behalf the agent ran, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_user_id: Option<String>,
        /// Optional org/tenant scope.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        org_id: Option<String>,
    },
    /// Automated trigger fire — scheduled job, webhook, watch.
    Automation {
        /// Stable id of the trigger / webhook / watch row.
        trigger_id: String,
        /// Short kind label: `"cron"`, `"interval"`, `"webhook"`,
        /// `"org_webhook"`, `"watch"`, `"oneshot"`, `"file_watch"`, ...
        /// (Named `trigger_kind` rather than `kind` so it doesn't
        /// collide with the serde internal tag on this enum.)
        trigger_kind: String,
        /// Optional org/tenant scope.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        org_id: Option<String>,
    },
    /// Connector instance running ingest or sync.
    Connector {
        /// Connector type label (`"smartsheet"`, `"salesforce"`, ...).
        /// Named `connector_kind` rather than `kind` so it doesn't
        /// collide with the serde internal tag on this enum.
        connector_kind: String,
        /// Distinguishes multiple instances of the same connector kind
        /// for one tenant.
        instance_id: String,
        /// Tenant scope.
        tenant_id: String,
    },
    /// Internal background service (worker, scheduler, seal job).
    Service {
        /// Short name (`"ingest-worker"`, `"audit-sealer"`, ...).
        name: String,
    },
    /// Remote A2A peer that called into us.
    Peer {
        /// The peer's published AgentCard URL.
        agent_card_url: String,
        /// Optional SHA-256 fingerprint of the peer's verifying key
        /// (when signed AgentCards are in use). `None` while the peer
        /// surface is still unsigned.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
    },
}

impl Principal {
    /// Convenience: a `User` with only the id populated.
    pub fn user(id: impl Into<String>) -> Self {
        Self::User { id: id.into(), email: None, org_id: None }
    }

    /// Convenience: an `Agent` with only id + owner populated.
    pub fn agent(id: impl Into<String>, owner_user_id: impl Into<String>) -> Self {
        Self::Agent {
            id: id.into(),
            owner_user_id: Some(owner_user_id.into()),
            org_id: None,
        }
    }

    /// Convenience: an `Automation`. `trigger_kind` is a short label
    /// like `"cron"`, `"webhook"`, `"org_webhook"`, `"watch"`.
    pub fn automation(
        trigger_id: impl Into<String>,
        trigger_kind: impl Into<String>,
    ) -> Self {
        Self::Automation {
            trigger_id: trigger_id.into(),
            trigger_kind: trigger_kind.into(),
            org_id: None,
        }
    }

    /// Convenience: an internal `Service`.
    pub fn service(name: impl Into<String>) -> Self {
        Self::Service { name: name.into() }
    }

    /// Render to the legacy freeform `"kind:id"` form that the existing
    /// [`crate::event::AuditEvent::principal`] string field uses. Callers
    /// can populate both fields in lockstep so legacy consumers see the
    /// same string they always saw.
    pub fn to_legacy_string(&self) -> String {
        match self {
            Self::User { id, .. } => format!("user:{id}"),
            Self::Agent { id, .. } => format!("agent:{id}"),
            Self::Automation { trigger_id, .. } => format!("automation:{trigger_id}"),
            Self::Connector { connector_kind, instance_id, .. } => {
                format!("connector:{connector_kind}:{instance_id}")
            }
            Self::Service { name } => format!("service:{name}"),
            Self::Peer { agent_card_url, .. } => format!("peer:{agent_card_url}"),
        }
    }

    /// Short discriminator string for SIEM grouping. Stable.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::User { .. } => "user",
            Self::Agent { .. } => "agent",
            Self::Automation { .. } => "automation",
            Self::Connector { .. } => "connector",
            Self::Service { .. } => "service",
            Self::Peer { .. } => "peer",
        }
    }

    /// True iff this principal is a human user (the only kind that
    /// should pass authz checks designed for interactive sessions).
    pub fn is_user(&self) -> bool {
        matches!(self, Self::User { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_round_trips() {
        let p = Principal::User {
            id: "u_42".into(),
            email: Some("alice@example.com".into()),
            org_id: Some("acme".into()),
        };
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains(r#""kind":"user""#));
        let back: Principal = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn automation_round_trips() {
        let p = Principal::automation("ORG-WHK-foo", "org_webhook");
        let json = serde_json::to_string(&p).unwrap();
        let back: Principal = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn omits_none_fields() {
        let p = Principal::user("u_42");
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("email"), "None email must be omitted: {json}");
        assert!(!json.contains("org_id"), "None org_id must be omitted: {json}");
    }

    #[test]
    fn to_legacy_string_matches_historical_convention() {
        assert_eq!(Principal::user("alice").to_legacy_string(), "user:alice");
        assert_eq!(
            Principal::service("ingest-worker").to_legacy_string(),
            "service:ingest-worker"
        );
        assert_eq!(
            Principal::automation("trg_42", "cron").to_legacy_string(),
            "automation:trg_42"
        );
    }

    #[test]
    fn is_user_only_true_for_user() {
        assert!(Principal::user("u").is_user());
        assert!(!Principal::service("s").is_user());
        assert!(!Principal::automation("t", "cron").is_user());
        assert!(!Principal::agent("a", "u").is_user());
    }
}
