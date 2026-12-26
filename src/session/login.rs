use arkret_canonical::Timestamp;
use arkret_models_kernel::session_grants::{
    AgentSessionGrantTarget, RequestedAgentSessionGrantScope, SessionGrantRequestBody,
    agent_key_proof_session_grant_request,
};
use arkret_wire::{DidCoreId, DidUrl, EventId};

use crate::Result;

#[derive(Clone, Debug)]
pub struct AgentKeyProofLogin {
    pub agent_account_id: arkret_wire::AccountId,
    pub requested_scope: Vec<String>,
    pub agent_key_authorization_ref: EventId,
    pub agent_scope_request: RequestedAgentSessionGrantScope,
    pub target: AgentSessionGrantTarget,
    pub verification_method: DidUrl,
    pub challenge: String,
    pub audience_id: DidCoreId,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub signature: String,
}

impl AgentKeyProofLogin {
    pub fn into_session_grant_request(self) -> Result<SessionGrantRequestBody> {
        Ok(agent_key_proof_session_grant_request(
            self.agent_account_id,
            self.requested_scope,
            self.agent_key_authorization_ref,
            self.agent_scope_request,
            self.target,
            self.verification_method,
            self.challenge,
            self.audience_id,
            self.issued_at,
            self.expires_at,
            self.signature,
        )?)
    }
}

#[derive(Clone, Debug)]
pub enum LoginKind {
    AgentKeyProof(AgentKeyProofLogin),
}

impl LoginKind {
    pub fn into_session_grant_request(self) -> Result<SessionGrantRequestBody> {
        match self {
            Self::AgentKeyProof(login) => login.into_session_grant_request(),
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::RealmId;

    use super::*;

    fn principal_id() -> DidCoreId {
        DidCoreId::new("ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG").unwrap()
    }

    fn expires_at() -> Timestamp {
        "2026-07-08T10:05:00.000Z".parse().unwrap()
    }

    fn agent_key_authorization_ref() -> EventId {
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [2; 32])
    }

    #[test]
    fn agent_key_proof_login_builds_bound_request() {
        let request = LoginKind::AgentKeyProof(AgentKeyProofLogin {
            agent_account_id: arkret_wire::AccountId::new(
                principal_id(),
                DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
            ),
            requested_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
            agent_key_authorization_ref: agent_key_authorization_ref(),
            agent_scope_request: RequestedAgentSessionGrantScope {
                realm_ids: vec![
                    RealmId::new("ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO").unwrap(),
                ],
                strand_ids: Vec::new(),
                track_names: Vec::new(),
            },
            target: AgentSessionGrantTarget {
                holder_jkt: "A".repeat(43),
                issuer_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
                canonical_target_uri:
                    "https://authority.example/_arkret/gate/account/session-grants".into(),
            },
            verification_method: DidUrl::new(
                "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime-key-1",
            )
            .unwrap(),
            challenge: "AAECAwQFBgcICQoLDA0ODw".to_owned(),
            audience_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
            issued_at: expires_at() - jiff::SignedDuration::from_mins(5),
            expires_at: expires_at(),
            signature: "agent-signature".to_owned(),
        })
        .into_session_grant_request()
        .unwrap();

        let SessionGrantRequestBody::Agent(request) = request else {
            panic!("agent login must build the Agent branch");
        };
        assert_eq!(
            request.agent_key_authorization_ref,
            agent_key_authorization_ref()
        );
        assert_eq!(request.proof.holder_jkt, "A".repeat(43));
        assert!(
            serde_json::to_value(&request)
                .unwrap()
                .get("dpop_binding_proof")
                .is_none()
        );
        assert_eq!(request.proof.signature, "agent-signature");
        assert_eq!(
            request.proof.audience_id.as_str(),
            "ak:did_core:webvh:z6mkfixture:service.example"
        );
    }
}
