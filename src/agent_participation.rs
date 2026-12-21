//! Controller-private participation. A receipt proves acceptance, while a
//! later GET may lag behind or already reflect another controller device.
use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_event_draft::{EventIntent, TypedEventDraft};
use arkret_http_client::Client;
use arkret_identity::submission::VerifiedSubmission;
use arkret_models_collaboration::events_payloads::agent::AgentParticipationSetPayload;
use arkret_models_kernel::governance::agent_participation::{
    AgentParticipationResponseBody as View, AgentParticipationView as Entry, ParticipationBits,
    ParticipationScope,
};
use arkret_wire::{
    AccountId, ActorId, ActorPrivateEventSubmitRequestBody as Request,
    ActorPrivateEventSubmitResponseBody as Receipt, DidCoreId, ScopeRef, event_spec,
};

use crate::{Error, Result};

/// A server-provided compare-and-swap input belongs to one controller, Agent and
/// one exact scope, even when two scopes have the same numeric revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplaceInput {
    controller: AccountId,
    agent: DidCoreId,
    scope: ParticipationScope,
    version: u64,
}

impl ReplaceInput {
    pub fn version(&self) -> u64 {
        self.version
    }

    fn for_target(
        &self,
        controller: &AccountId,
        agent: &str,
        scope: &ParticipationScope,
    ) -> Result<u64> {
        if &self.controller != controller || self.agent.as_str() != agent || &self.scope != scope {
            return Err(Error::Protocol(
                "Participation revision belongs to a different controller, Agent or scope".into(),
            ));
        }
        Ok(self.version)
    }
}

pub enum Change {
    /// Preserve all other bits on the exact Strand. Already enabled is a no-op.
    EnableReplies,
    /// Never rebase a user's edited selection on an unobserved revision.
    Replace {
        selection: ParticipationBits,
        replace_input: ReplaceInput,
    },
}

pub enum Outcome {
    Unchanged,
    Accepted(Option<View>),
    Conflict(Option<View>),
}

fn validate(view: &View, agent: &str) -> Result<()> {
    if view.agent_id.as_str() != agent {
        return Err(Error::Protocol(
            "Participation belongs to another Agent".into(),
        ));
    }
    let mut scopes = BTreeSet::new();
    for entry in &view.participation_entries {
        entry.validate().map_err(Error::Protocol)?;
        if !scopes.insert(entry.target_scope.scope_key()) {
            return Err(Error::Protocol("Duplicate participation scope".into()));
        }
    }
    Ok(())
}

pub async fn get(http: &Client, agent: &str) -> Result<View> {
    let view = http.agent_participation_get(agent).await?;
    validate(&view, agent)?;
    Ok(view)
}

/// The absent scope alone is editable at revision zero. Exhausted entries
/// remain readable with no next replace input.
pub fn edit_selection(
    controller: &AccountId,
    view: &View,
    scope: &ParticipationScope,
) -> (ParticipationBits, Option<ReplaceInput>) {
    let (bits, version) = edit_state(&view.participation_entries, scope);
    (
        bits,
        version.map(|version| ReplaceInput {
            controller: controller.clone(),
            agent: view.agent_id.clone(),
            scope: scope.clone(),
            version,
        }),
    )
}

fn edit_state(entries: &[Entry], scope: &ParticipationScope) -> (ParticipationBits, Option<u64>) {
    let mut matching = entries.iter().filter(|entry| &entry.target_scope == scope);
    match matching.next() {
        Some(entry) if entry.validate().is_ok() && matching.next().is_none() => (
            entry.selection,
            entry
                .next_replace_input
                .as_ref()
                .map(|input| input.expected_version),
        ),
        Some(_) => (ParticipationBits::NONE, None),
        None => (ParticipationBits::NONE, Some(0)),
    }
}

fn reply_edit(view: &View, scope: &ParticipationScope) -> Result<Option<(ParticipationBits, u64)>> {
    if !matches!(scope, ParticipationScope::Strand { .. }) {
        return Err(Error::Protocol("Direct reply requires a Strand".into()));
    }
    let (mut selection, version) = edit_state(&view.participation_entries, scope);
    if selection.message_creation_allowed {
        return Ok(None);
    }
    selection.message_creation_allowed = true;
    let expected = version
        .ok_or_else(|| Error::Protocol("Agent reply preference has no next version".into()))?;
    Ok(Some((selection, expected)))
}

fn readback(view: View, payload: &AgentParticipationSetPayload, revision: u64) -> Option<View> {
    if view.agent_id != payload.agent_id {
        return None;
    }
    let entry = view
        .participation_entries
        .iter()
        .find(|entry| entry.target_scope == payload.target_scope)?;
    (entry.version > revision
        || (entry.version == revision && entry.selection == payload.selection))
        .then_some(view)
}

fn intent(controller: &AccountId, payload: &AgentParticipationSetPayload) -> Result<EventIntent> {
    payload.validate()?;
    TypedEventDraft::<event_spec::AgentParticipationSet>::new(
        ScopeRef::Realm {
            realm_id: payload.target_scope.realm_id().clone(),
        },
        ActorId::account(controller.clone()),
        payload.clone(),
    )
    .and_then(|draft| draft.into_intent(Timestamp::now()))
    .map_err(|error| Error::Protocol(error.to_string()))
}

pub struct Target<'a> {
    pub controller: &'a AccountId,
    pub agent: &'a str,
    pub scope: ParticipationScope,
}

/// The host checks its session and signs one exact intent. Evict display
/// caches even on ambiguous transport failure. Never retry a conflict as
/// a fresh write or turn an unavailable readback into a second submission.
pub async fn apply<E: From<Error>>(
    http: &Client,
    target: Target<'_>,
    change: Change,
    check: impl Fn() -> std::result::Result<(), E>,
    sign: impl AsyncFnOnce(EventIntent) -> std::result::Result<VerifiedSubmission<Request>, E>,
    invalidate: impl FnOnce(),
) -> std::result::Result<Outcome, E> {
    let Target {
        controller,
        agent,
        scope,
    } = target;
    check()?;
    let (selection, expected_server_revision) = match change {
        Change::EnableReplies => {
            let existing = get(http, agent).await;
            check()?;
            let Some(edit) = reply_edit(&existing?, &scope)? else {
                return Ok(Outcome::Unchanged);
            };
            edit
        }
        Change::Replace {
            selection,
            ref replace_input,
        } => (
            selection,
            replace_input.for_target(controller, agent, &scope)?,
        ),
    };
    let payload = AgentParticipationSetPayload {
        agent_id: DidCoreId::new(agent).map_err(|e| Error::Protocol(e.to_string()))?,
        target_scope: scope,
        selection,
        expected_server_revision,
    };
    let draft = intent(controller, &payload)?;
    let signed = sign(draft.clone()).await?;
    check()?;
    if !draft.matches_authored_event(&signed.event) {
        return Err(
            Error::Protocol("Signed participation differs from controller intent".into()).into(),
        );
    }
    // The SDK binds the receipt to the signed Event ID, kind and exact successor.
    let receipt = http
        .submit_actor_private_event(&signed)
        .await
        .map_err(Error::from);
    invalidate();
    check()?;
    let revision = match receipt {
        Ok(Receipt::AgentParticipationSet { revision, .. }) => revision,
        Ok(_) => {
            return Err(Error::Protocol("Unexpected participation receipt kind".into()).into());
        }
        Err(Error::Api {
            status: 409, error, ..
        }) if error.error_code() == Some(arkret_wire::ErrorCode::CasConflict)
            && matches!(change, Change::Replace { .. }) =>
        {
            let refreshed = get(http, agent).await.ok();
            check()?;
            return Ok(Outcome::Conflict(refreshed));
        }
        Err(error) => return Err(error.into()),
    };
    let current = get(http, agent).await;
    check()?;
    let current = current
        .ok()
        .and_then(|view| readback(view, &payload, revision));
    if matches!(change, Change::EnableReplies)
        && current.as_ref().is_some_and(|view| {
            !edit_state(&view.participation_entries, &payload.target_scope)
                .0
                .message_creation_allowed
        })
    {
        return Err(Error::Protocol("Direct reply preference was superseded".into()).into());
    }
    Ok(Outcome::Accepted(current))
}

#[cfg(test)]
mod tests {
    use arkret_models_kernel::governance::agent_participation::ParticipationNextReplaceInput;
    use arkret_wire::{RealmId, StrandId};

    use super::*;

    const AGENT: &str = "ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG";

    fn scope() -> ParticipationScope {
        ParticipationScope::Strand {
            realm_id: RealmId::new("ak:realm:ASZ8VNF9qzH4Hcjd-1qOOKONYlZmfQOIRvMYdkQ0XXBH")
                .unwrap(),
            strand_id: StrandId::new("ak:strand:AcsXlJSItqSzy43Swu0nFz2ijj4Yaf0RgjmoTeivRt8M")
                .unwrap(),
        }
    }

    fn view(version: u64, selection: ParticipationBits) -> View {
        View {
            has_more: false,
            next_cursor: None,
            agent_id: DidCoreId::new(AGENT).unwrap(),
            participation_entries: vec![Entry {
                target_scope: scope(),
                selection,
                version,
                next_replace_input: (version < i64::MAX as u64).then_some(
                    ParticipationNextReplaceInput {
                        expected_version: version,
                    },
                ),
            }],
        }
    }

    fn payload(version: u64) -> AgentParticipationSetPayload {
        AgentParticipationSetPayload {
            agent_id: DidCoreId::new(AGENT).unwrap(),
            target_scope: scope(),
            selection: ParticipationBits::ALL,
            expected_server_revision: version,
        }
    }

    #[test]
    fn rejects_other_agent_duplicate_scope_and_mismatched_replace_input() {
        let mut current = view(3, ParticipationBits::NONE);
        assert!(validate(&current, "ak:did_core:web:other.example").is_err());
        current
            .participation_entries
            .push(current.participation_entries[0].clone());
        assert!(validate(&current, AGENT).is_err());
        current.participation_entries.pop();
        current.participation_entries[0]
            .next_replace_input
            .as_mut()
            .unwrap()
            .expected_version = 2;
        assert!(validate(&current, AGENT).is_err());
    }

    #[test]
    fn replace_input_cannot_be_reused_for_another_agent_or_scope() {
        let input = edit_selection(&controller(), &view(7, ParticipationBits::ALL), &scope())
            .1
            .unwrap();
        let realm = ParticipationScope::Realm {
            realm_id: scope().realm_id().clone(),
        };
        let other_station = AccountId::new(
            controller().principal_id,
            DidCoreId::new("ak:did_core:web:second.example").unwrap(),
        );
        assert!(input.for_target(&other_station, AGENT, &scope()).is_err());
        assert_eq!(input.for_target(&controller(), AGENT, &scope()).unwrap(), 7);
        assert!(input.for_target(&controller(), AGENT, &realm).is_err());
        assert!(
            input
                .for_target(&controller(), "ak:did_core:web:other.example", &scope())
                .is_err()
        );
    }

    #[test]
    fn reply_preserves_other_bits_and_skips_an_enabled_strand() {
        let mut bits = ParticipationBits::NONE;
        bits.reaction_addition_allowed = true;
        let current = view(42, bits);
        let (updated, version) = reply_edit(&current, &scope()).unwrap().unwrap();
        assert_eq!(version, 42);
        bits.message_creation_allowed = true;
        assert_eq!(updated, bits);
        assert_eq!(reply_edit(&view(43, updated), &scope()).unwrap(), None);
        let realm = ParticipationScope::Realm {
            realm_id: scope().realm_id().clone(),
        };
        assert_eq!(
            edit_state(&current.participation_entries, &realm),
            (ParticipationBits::NONE, Some(0))
        );
        assert!(reply_edit(&current, &realm).is_err());
    }

    fn controller() -> AccountId {
        AccountId::new(
            DidCoreId::new("ak:did_core:web:owner.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn retired_session_cannot_publish_even_after_successful_signing() {
        use arkret_canonical::DigestSuite;
        use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
        let client = Client::builder(url::Url::parse("http://127.0.0.1:1").unwrap())
            .allow_insecure_localhost()
            .build()
            .unwrap();
        let owner = controller();
        let active = std::cell::Cell::new(true);
        let outcome = apply(
            &client,
            Target {
                controller: &owner,
                agent: AGENT,
                scope: scope(),
            },
            Change::Replace {
                selection: ParticipationBits::ALL,
                replace_input: edit_selection(
                    &owner,
                    &View {
                        agent_id: DidCoreId::new(AGENT).unwrap(),
                        participation_entries: Vec::new(),
                        has_more: false,
                        next_cursor: None,
                    },
                    &scope(),
                )
                .1
                .unwrap(),
            },
            || {
                if active.get() {
                    Ok(())
                } else {
                    Err(Error::OwnStationSessionChanged)
                }
            },
            async |draft| {
                let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
                let method = "did:web:owner.example#key-1";
                let context = arkret_identity::ProducerVerificationContext {
                    actor: ActorId::account(owner.clone()),
                    verification_method: arkret_wire::DidUrl::new(method.to_owned()).unwrap(),
                    public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                        bytes: key.verifying_key().as_bytes().to_vec(),
                    },
                    digest_suite: DigestSuite::Sha256,
                };
                let mut authored = draft
                    .clone()
                    .author_with_digest_suite(DigestSuite::Sha256)
                    .unwrap();
                sign_event(
                    &mut authored,
                    &Ed25519DetachedJwsSigner::new(key, method),
                    SignEventOptions::new(),
                )
                .unwrap();
                let request =
                    VerifiedSubmission::verify(Request::new(authored.into_event()), |_| {
                        Ok(context.clone())
                    })
                    .unwrap();
                assert!(draft.matches_authored_event(&request.event));
                active.set(false);
                Ok(request)
            },
            || panic!("nothing was submitted"),
        )
        .await;
        assert!(matches!(outcome, Err(Error::OwnStationSessionChanged)));
    }

    #[test]
    fn final_replace_roundtrips_exact_decimal_and_exhaustion_disables_writes() {
        let owner = controller();
        let max = i64::MAX as u64;
        let draft = intent(&owner, &payload(max - 1)).unwrap();
        assert_eq!(
            draft.payload()["expected_server_revision"],
            "9223372036854775806"
        );
        assert!(intent(&owner, &payload(max)).is_err());
        let exhausted = view(max, ParticipationBits::NONE);
        let wire = serde_json::to_value(&exhausted).unwrap();
        assert_eq!(
            wire["participation_entries"][0]["revision"],
            "9223372036854775807"
        );
        assert!(
            wire["participation_entries"][0]
                .get("next_replace_input")
                .is_none()
        );
        let decoded: View = serde_json::from_value(wire).unwrap();
        validate(&decoded, AGENT).unwrap();
        assert!(reply_edit(&decoded, &scope()).is_err());
        assert_eq!(edit_state(&decoded.participation_entries, &scope()).1, None);
    }

    #[test]
    fn receipt_readback_distinguishes_lag_mismatch_and_concurrent_successor() {
        let requested = payload(8);
        let accepted = view(9, ParticipationBits::ALL);
        let mut wrong = accepted.clone();
        wrong.agent_id = DidCoreId::new("ak:did_core:web:other.example").unwrap();
        assert!(readback(wrong, &requested, 9).is_none());
        let mut wrong = accepted.clone();
        wrong.participation_entries[0].target_scope = ParticipationScope::Realm {
            realm_id: scope().realm_id().clone(),
        };
        assert!(readback(wrong, &requested, 9).is_none());
        assert!(readback(view(8, ParticipationBits::ALL), &requested, 9).is_none());
        assert!(readback(view(9, ParticipationBits::NONE), &requested, 9).is_none());
        assert!(readback(accepted, &requested, 9).is_some());
        let ahead = readback(view(10, ParticipationBits::NONE), &requested, 9).unwrap();
        assert_eq!(
            edit_state(&ahead.participation_entries, &scope()),
            (ParticipationBits::NONE, Some(10))
        );
    }
}
