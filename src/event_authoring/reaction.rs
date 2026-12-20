//! Reaction authoring over the verified active row of a single target.
use arkret_models_collaboration::events_payloads::reaction::{
    MessageReactionsCurrentValue, ReactionCurrentEntry, ReactionEncryptedPayloadPlaintext,
    ReactionRemovePayload,
};
use arkret_wire::{AccountId, MessageId, ScopeRef, StreamRef};

use crate::{Error, Result};

/// The same normalized bytes feed both durable material preparation and sealing.
pub struct EncryptedAdd {
    key: String,
    plaintext: Vec<u8>,
}

impl EncryptedAdd {
    pub fn new(key: &str) -> Result<Self> {
        let content = ReactionEncryptedPayloadPlaintext {
            key: arkret_canonical::canonical::to_nfc(key),
            annotation: None,
            remove_add_event_ids: None,
        };
        content.validate()?;
        Ok(Self {
            plaintext: arkret_canonical::canonical_json_bytes(&content)?,
            key: content.key,
        })
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }
}

/// Freeze the reviewed add. Rechecking its active source on confirmation never
/// retargets a replacement add, even when it reused the same routing tag.
#[derive(Clone, Debug)]
pub struct ExactRemoval {
    author: AccountId,
    target: MessageId,
    scope: ScopeRef,
    entry: ReactionCurrentEntry,
}

impl PartialEq for ExactRemoval {
    fn eq(&self, other: &Self) -> bool {
        self.author == other.author
            && self.target == other.target
            && self.scope == other.scope
            && self.matches(&other.entry)
    }
}

impl ExactRemoval {
    pub fn review(
        author: &AccountId,
        target: &MessageId,
        scope: &ScopeRef,
        entry: ReactionCurrentEntry,
    ) -> Result<Self> {
        author.validate()?;
        if entry.source.stream_ref != StreamRef::from_scope(scope, scope.realm_id().cloned())?
            || entry.source.stream_position == 0
        {
            return Err(Error::Protocol(
                "reaction source is outside the selected stream".into(),
            ));
        }
        MessageReactionsCurrentValue::new(vec![entry.clone()])?
            .validate_for_target(target.as_str())?;
        Ok(Self {
            author: author.clone(),
            target: target.clone(),
            scope: scope.clone(),
            entry,
        })
    }

    pub fn target(&self) -> &MessageId {
        &self.target
    }

    pub fn scope(&self) -> &ScopeRef {
        &self.scope
    }

    pub fn entry(&self) -> &ReactionCurrentEntry {
        &self.entry
    }

    pub fn is_own(&self) -> bool {
        self.entry.actor_id.as_account_id() == Some(&self.author)
    }

    fn matches(&self, entry: &ReactionCurrentEntry) -> bool {
        self.entry.actor_id == entry.actor_id
            && self.entry.key == entry.key
            && self.entry.source == entry.source
    }

    /// The caller supplies the complete current row for target() and scope().
    /// No old epoch secret or plaintext is required for either exact branch.
    pub fn confirm(
        &self,
        author: &AccountId,
        active: &[ReactionCurrentEntry],
    ) -> Result<ReactionRemovePayload> {
        if author != &self.author || !active.iter().any(|entry| self.matches(entry)) {
            return Err(Error::Protocol(
                "reaction account or active source changed".into(),
            ));
        }
        let payload = ReactionRemovePayload {
            target_ref: self.target.to_string(),
            key: self.entry.key.clone(),
            annotation: None,
            encrypted_payload: None,
            reaction_actor_id: (!self.is_own()).then(|| self.entry.actor_id.clone()),
            expected_reaction_event_id: Some(self.entry.source.event_id.clone()),
        };
        payload.validate()?;
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use arkret_canonical::DigestSuite;
    use arkret_wire::{ActorId, DidCoreId, EventId, StreamCommitId};
    use serde_json::json;

    use super::*;

    fn account(station: &str) -> AccountId {
        AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new(format!("ak:did_core:web:{station}")).unwrap(),
        )
    }

    #[test]
    fn exact_reaction_removal_preserves_old_tag_and_full_actor_identity() {
        let owner = account("one.example");
        let other = account("two.example");
        let target = MessageId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [1; 32]));
        let scope = ScopeRef::Realm {
            realm_id: crate::test_fixtures::realm_id(),
        };
        let source = EventId::from_digest(DigestSuite::Sha256, [2; 32]);
        let key = arkret_canonical::base64url_encode([7; 32]);
        let entry: ReactionCurrentEntry = serde_json::from_value(json!({
            "actor_id": ActorId::account(owner.clone()), "key":key,
            "source":{"event_id":source,"stream_ref":StreamRef::from_scope(&scope, None).unwrap(),
                "commit_id": StreamCommitId::from_digest([3;32]),"stream_position":2}
        }))
        .unwrap();
        let own = ExactRemoval::review(&owner, &target, &scope, entry.clone()).unwrap();
        let active = std::slice::from_ref(&entry);
        let payload = own.confirm(&owner, active).unwrap();
        assert_eq!(
            serde_json::to_value(payload).unwrap(),
            json!({
                "target_ref":target, "key":key, "expected_reaction_event_id":source
            })
        );
        assert!(own.confirm(&other, active).is_err());
        assert!(own.confirm(&owner, &[]).is_err());
        let moderation = ExactRemoval::review(&other, &target, &scope, entry.clone()).unwrap();
        let payload = moderation.confirm(&other, active).unwrap();
        assert_eq!(payload.reaction_actor_id, Some(entry.actor_id.clone()));
        let mut replacement = entry;
        replacement.source.event_id = EventId::from_digest(DigestSuite::Sha256, [9; 32]);
        assert!(own.confirm(&owner, &[replacement]).is_err());
    }

    #[test]
    fn reaction_material_and_sealing_share_a_closed_normalized_plaintext() {
        let add = EncryptedAdd::new("e\u{301}").unwrap();
        assert_eq!(add.key(), "\u{e9}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(add.plaintext()).unwrap(),
            json!({"key":"\u{e9}"})
        );
        assert!(EncryptedAdd::new(&arkret_canonical::base64url_encode([7; 32])).is_err());
        assert!(EncryptedAdd::new("").is_err());
    }
}
