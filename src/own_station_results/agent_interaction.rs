//! Authenticated Agent interaction reads with their original response evidence.
use super::*;

/// A typed mode result derived only from an actual authenticated response.
/// Both production paths retain their genuine source until consumption; a
/// snapshot Present row is not reconstructed into a synthetic SDK response.
pub struct OwnStationAgentInteraction {
    value: arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
    source: OwnStationAgentInteractionSource,
}

enum OwnStationAgentInteractionSource {
    Snapshot(Arc<BoundOwnStationResponse<StreamRef, RealmStateSnapshot>>),
    Exact {
        before: Arc<BoundOwnStationResponse<StreamRef, RealmStateSnapshot>>,
        response: Box<
            BoundOwnStationResponse<
                (
                    arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
                    u64,
                ),
                arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
            >,
        >,
        after: Box<BoundOwnStationResponse<StreamRef, RealmStateSnapshot>>,
    },
}

impl OwnStationAgentInteraction {
    pub fn value(
        &self,
    ) -> arkret_http_client::Result<
        &arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
    > {
        match &self.source {
            OwnStationAgentInteractionSource::Snapshot(snapshot) => {
                snapshot.value()?;
            }
            OwnStationAgentInteractionSource::Exact {
                before,
                response,
                after,
            } => {
                before.value()?;
                response.value()?;
                after.value()?;
            }
        }
        Ok(&self.value)
    }

    pub fn into_value(
        self,
    ) -> arkret_http_client::Result<
        arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
    > {
        self.value()?;
        Ok(self.value)
    }
}

/// Exact Agent mode read through its authenticated own Station, fenced by
/// original snapshots before and after. Retry at most three complete reads
/// when an authenticated cut advances; never reuse an outcome across cuts.
pub async fn read_own_station_agent_interaction(
    client: &OwnStationStateClient,
    realm: &RealmId,
    agent: &arkret_wire::AccountId,
) -> Result<OwnStationAgentInteraction> {
    for _ in 0..3 {
        let before = Arc::new(
            client
                .snapshot_head(&StreamRef::Realm {
                    realm_id: realm.clone(),
                })
                .await?,
        );
        if let Some(value) = read_agent_interaction_at_cut(client, realm, agent, before).await? {
            return Ok(value);
        }
    }
    Err(protocol("ordinary Agent mode read crossed a current cut"))
}

/// Read one Agent against an authenticated snapshot shared by this batch.
/// A concurrently advancing cut returns None so the caller can retry at a new head.
pub async fn read_agent_interaction_at_cut(
    client: &OwnStationStateClient,
    realm: &RealmId,
    agent: &arkret_wire::AccountId,
    before: Arc<BoundOwnStationResponse<StreamRef, RealmStateSnapshot>>,
) -> Result<Option<OwnStationAgentInteraction>> {
    use arkret_models_applet::exact_current_state::{
        ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
        ExactCurrentStateSelector,
    };
    use arkret_models_collaboration::agent_interaction::AgentInteractionExactCurrentSelector;
    if before.session() != client.session()? {
        return Err(protocol(
            "Agent mode snapshot belongs to a different session",
        ));
    }
    consume_bound_snapshot(
        &before,
        &StreamRef::Realm {
            realm_id: realm.clone(),
        },
    )?;
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        },
        selector: ExactCurrentStateSelector::AgentInteraction(
            AgentInteractionExactCurrentSelector::new(agent.clone()),
        ),
    };
    let snapshot = before.value()?;
    if let Some(value) = crate::agent_interaction::present_from_snapshot(&request, snapshot)? {
        before.value()?;
        return Ok(Some(OwnStationAgentInteraction {
            value,
            source: OwnStationAgentInteractionSource::Snapshot(before),
        }));
    }
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let expected = snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| protocol("Agent mode snapshot omits Realm head"))?;
    let result = client
        .exact_current_state(&request, snapshot.governance_generation)
        .await?;
    let after = client
        .snapshot_head(&StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await?;
    consume_bound_snapshot(&after, &stream)?;
    let after_value = after.value()?;
    let (generation, result_head) = match result.value()? {
        ExactCurrentStateReadResponseBody::MemberCleanupBasis { .. }
        | ExactCurrentStateReadResponseBody::AppletPublicBotSurface { .. } => {
            return Err(crate::Error::Protocol(
                "Expected an Agent interaction read".into(),
            ));
        }
        ExactCurrentStateReadResponseBody::Present {
            governance_generation,
            effective_stream_head,
            ..
        }
        | ExactCurrentStateReadResponseBody::NeverWritten {
            governance_generation,
            effective_stream_head,
            ..
        } => (*governance_generation, effective_stream_head),
    };
    if before.session() != after.session() {
        return Err(protocol("ordinary Agent mode read changed its session"));
    }
    let after_head = after_value
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| protocol("Agent mode snapshot omits Realm head"))?;
    if generation != snapshot.governance_generation
        || generation != after_value.governance_generation
        || result_head != expected
        || after_head != expected
    {
        // Only observed forward progress permits another independent read.
        // A stable mismatch, rollback, fork or denial remains an error. The
        // mixed result is discarded before any mode can authorize a draft.
        let advanced = after_value.governance_generation >= snapshot.governance_generation
            && after_head.stream_position >= expected.stream_position
            && (after_head.stream_position != expected.stream_position || after_head == expected)
            && (after_value.governance_generation > snapshot.governance_generation
                || after_head.stream_position > expected.stream_position);
        let result_between_cuts = generation >= snapshot.governance_generation
            && generation <= after_value.governance_generation
            && result_head.stream_ref == stream
            && result_head.stream_position >= expected.stream_position
            && result_head.stream_position <= after_head.stream_position
            && (result_head.stream_position != expected.stream_position || result_head == expected)
            && (result_head.stream_position != after_head.stream_position
                || result_head == after_head);
        if advanced && result_between_cuts {
            return Ok(None);
        }
        return Err(protocol("ordinary Agent mode read crossed a current cut"));
    }
    result.value()?;
    Ok(Some(OwnStationAgentInteraction {
        value: result.value()?.clone(),
        source: OwnStationAgentInteractionSource::Exact {
            before,
            response: Box::new(result),
            after: Box::new(after),
        },
    }))
}
