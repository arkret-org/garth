//! Authorized single-Realm full-text search routing and response verification.
//!
//! Server-side search (`POST /_arkret/self/realms/{realm_id}/search`,
//! `ak.self.realm.content.read.search.v1`) is permitted only when the caller
//! holds explicit plaintext visibility for the Realm, the Station advertises
//! `"full_text_index"`, and any attached [`SearchPolicy`] permits
//! [`SearchProfileRef::AuthorizedPlaintext`] over [`SearchDataClass::Plaintext`].
//! All other Realms fail closed to [`SearchRouteDecision::LocalEncryptedIndexOnly`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use arkret_canonical::Timestamp;
use arkret_models_collaboration::objects::productivity::{
    SearchDataClass, SearchPolicy, SearchProfileRef,
};
use arkret_models_collaboration::objects::queries::{
    SearchMatchView, SearchObjectKind, SearchRequestBody, SearchResponseBody,
};
use arkret_models_kernel::governance::plaintext_visibility::{
    PlaintextVisibleService, PlaintextVisibleServiceKind,
};
use arkret_wire::{
    DidCoreId, PlaintextDataClassKind, RealmId, ScopeRef, ServiceOperationId, SpaceId, StrandId,
    StreamRef,
};
use thiserror::Error;

use crate::{Error, MaybeSendSync};

/// Station capability token required before routing a query to server search.
pub const AUTHORIZED_SEARCH_CAPABILITY: &str = "full_text_index";

/// Registered service operation ID for single-Realm authorized search.
pub const AUTHORIZED_SEARCH_OPERATION: ServiceOperationId =
    ServiceOperationId::SelfRealmContentReadSearchV1;

#[cfg(not(target_arch = "wasm32"))]
pub type BoxAuthorizedSearchFuture<'a, T> =
    Pin<Box<dyn Future<Output = crate::Result<T>> + Send + 'a>>;

#[cfg(target_arch = "wasm32")]
pub type BoxAuthorizedSearchFuture<'a, T> = Pin<Box<dyn Future<Output = crate::Result<T>> + 'a>>;

/// Routing decision separating authorized server search from local-only search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchRouteDecision {
    AuthorizedServerSearch,
    LocalEncryptedIndexOnly,
}

/// Realm authorization and capability facts used to route a search query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchRoutingContext {
    pub realm_id: RealmId,
    pub plaintext_visible_to_server: bool,
    pub server_advertises_full_text_index: bool,
    pub search_policy: Option<SearchPolicy>,
}

impl SearchRoutingContext {
    /// Build a routing context for a non-MLS plaintext Collaboration Realm.
    pub fn for_non_mls_realm(
        realm_id: RealmId,
        server_advertises_full_text_index: bool,
        search_policy: Option<SearchPolicy>,
    ) -> Self {
        Self {
            realm_id,
            plaintext_visible_to_server: true,
            server_advertises_full_text_index,
            search_policy,
        }
    }

    /// Build a routing context for an active-MLS encrypted Realm by checking
    /// that `allowed_service_ids` contains `station_service_id` and a single
    /// unexpired `station` entry in `plaintext_visible_services` covers
    /// `full_text_index` and all queried content classes without cross-entry splicing.
    pub fn for_active_mls_realm(
        realm_id: RealmId,
        station_service_id: &DidCoreId,
        server_advertises_full_text_index: bool,
        search_policy: Option<SearchPolicy>,
        plaintext_visible_services: &[PlaintextVisibleService],
        object_kinds: Option<&[SearchObjectKind]>,
        at: Timestamp,
    ) -> (Self, bool) {
        let (want_space, want_strand, want_message) = match object_kinds {
            None | Some([]) => (true, true, true),
            Some(kinds) => (
                kinds.contains(&SearchObjectKind::Space),
                kinds.contains(&SearchObjectKind::Strand),
                kinds.contains(&SearchObjectKind::Message),
            ),
        };
        let service_allowed = search_policy
            .as_ref()
            .is_some_and(|p| p.allowed_service_ids.contains(station_service_id));
        let qualifying: Vec<&PlaintextVisibleService> = plaintext_visible_services
            .iter()
            .filter(|entry| {
                entry.service_id == *station_service_id
                    && entry.service_kind == PlaintextVisibleServiceKind::Station
                    && entry.expires_at.is_none_or(|exp| exp > at)
                    && entry
                        .data_classes
                        .contains(&PlaintextDataClassKind::FullTextIndex)
                    && (!want_message
                        || entry
                            .data_classes
                            .contains(&PlaintextDataClassKind::MessageContent))
                    && (!(want_space || want_strand)
                        || entry
                            .data_classes
                            .contains(&PlaintextDataClassKind::StrandContent))
            })
            .collect();
        let policy_allows_snippet = search_policy
            .as_ref()
            .is_some_and(|p| p.data_classes.contains(&SearchDataClass::SearchSnippet));
        let snippet_authorized = service_allowed
            && policy_allows_snippet
            && qualifying.iter().any(|entry| {
                entry
                    .data_classes
                    .contains(&PlaintextDataClassKind::SearchSnippet)
            });
        let ctx = Self {
            realm_id,
            plaintext_visible_to_server: service_allowed && !qualifying.is_empty(),
            server_advertises_full_text_index,
            search_policy,
        };
        (ctx, snippet_authorized)
    }

    /// Decide whether a query for this Realm may use server-side full-text search.
    pub fn decide_route(&self) -> SearchRouteDecision {
        decide_search_route(self)
    }

    /// Convenience predicate returning `true` only when server search is permitted.
    pub fn allows_server_search(&self) -> bool {
        self.decide_route() == SearchRouteDecision::AuthorizedServerSearch
    }

    /// Return whether `search_policy.data_classes` explicitly authorizes `search_snippet`.
    pub fn policy_allows_snippet(&self) -> bool {
        self.search_policy
            .as_ref()
            .is_some_and(|p| p.data_classes.contains(&SearchDataClass::SearchSnippet))
    }
}

/// Typed errors produced by authorized search routing, validation, or transport.
#[derive(Debug, Error)]
pub enum AuthorizedSearchError {
    #[error("server full-text search is not authorized for Realm {0}")]
    ServerSearchNotAuthorized(RealmId),
    #[error("invalid search request: {0}")]
    InvalidRequest(String),
    #[error("invalid search response: {0}")]
    InvalidResponse(String),
    #[error(
        "search match scope {actual_scope:?} does not match expected Realm {expected_realm_id}"
    )]
    ScopeMismatch {
        expected_realm_id: RealmId,
        actual_scope: ScopeRef,
    },
    #[error("search match object_ref {object_ref} does not satisfy request filter")]
    FilterMismatch { object_ref: String },
    #[error("search match committed_event does not agree with match anchor")]
    CommittedEventMismatch,
    #[error("authorized search transport failed: {0}")]
    Transport(#[from] Box<Error>),
}

/// Transport boundary for `POST /_arkret/self/realms/{realm_id}/search`.
pub trait AuthorizedSearchTransport: MaybeSendSync {
    fn search_realm<'a>(
        &'a self,
        realm_id: &'a RealmId,
        request: &'a SearchRequestBody,
    ) -> BoxAuthorizedSearchFuture<'a, SearchResponseBody>;
}

/// Canonical relative HTTP path for single-Realm authorized search.
pub fn authorized_search_path(realm_id: &RealmId) -> String {
    format!("/_arkret/self/realms/{}/search", realm_id.as_str())
}

/// Fail-closed search routing policy decision.
///
/// Server search is permitted only when the Realm has authorized server plaintext
/// visibility (implicit for non-MLS Collaboration Realms, or proven via a single
/// unexpired `plaintext_visible_services` entry for active-MLS Realms), the
/// Station advertises [`AUTHORIZED_SEARCH_CAPABILITY`], and [`SearchPolicy`]
/// validates and explicitly enables [`SearchProfileRef::AuthorizedPlaintext`].
pub fn decide_search_route(context: &SearchRoutingContext) -> SearchRouteDecision {
    if !context.plaintext_visible_to_server || !context.server_advertises_full_text_index {
        return SearchRouteDecision::LocalEncryptedIndexOnly;
    }
    let Some(policy) = &context.search_policy else {
        return SearchRouteDecision::LocalEncryptedIndexOnly;
    };
    if policy.validate().is_err()
        || !policy
            .enabled_profile_refs
            .contains(&SearchProfileRef::AuthorizedPlaintext)
    {
        return SearchRouteDecision::LocalEncryptedIndexOnly;
    }
    SearchRouteDecision::AuthorizedServerSearch
}

/// Strip unauthorized snippets and drop locally known redacted targets so
/// revoking `search_snippet` or redacting an object immediately suppresses display.
pub fn sanitize_search_response_for_disclosure(
    response: &mut SearchResponseBody,
    snippet_authorized: bool,
    redacted_targets: &BTreeSet<String>,
) {
    response.matches.retain(|entry| {
        !redacted_targets.contains(&entry.object_ref)
            && !redacted_targets.contains(entry.event_id.as_str())
    });
    if !snippet_authorized {
        for entry in &mut response.matches {
            entry.snippet = None;
        }
    }
}

/// Check that a single search match is anchored to `expected_realm_id` and any
/// matching object-kind filters on the originating request.
pub fn verify_search_match(
    expected_realm_id: &RealmId,
    request: &SearchRequestBody,
    entry: &SearchMatchView,
) -> Result<(), AuthorizedSearchError> {
    entry
        .validate()
        .map_err(|error| AuthorizedSearchError::InvalidResponse(error.to_string()))?;

    match &entry.scope_ref {
        ScopeRef::Realm { realm_id } if realm_id == expected_realm_id => {}
        other => {
            return Err(AuthorizedSearchError::ScopeMismatch {
                expected_realm_id: expected_realm_id.clone(),
                actual_scope: other.clone(),
            });
        }
    }

    if let Some(space_ids) = &request.space_ids
        && let Ok(space_id) = SpaceId::new(entry.object_ref.clone())
        && !space_ids.contains(&space_id)
    {
        return Err(AuthorizedSearchError::FilterMismatch {
            object_ref: entry.object_ref.clone(),
        });
    }

    if let Some(strand_ids) = &request.strand_ids
        && let Ok(strand_id) = StrandId::new(entry.object_ref.clone())
        && !strand_ids.contains(&strand_id)
    {
        return Err(AuthorizedSearchError::FilterMismatch {
            object_ref: entry.object_ref.clone(),
        });
    }

    if let Some(committed) = &entry.committed_event {
        let commit = committed.commit();
        let expected_stream = StreamRef::Realm {
            realm_id: expected_realm_id.clone(),
        };
        if commit.stream_ref != expected_stream
            || commit.event_ref != entry.event_id
            || commit.commit_id != entry.commit_id
            || commit.stream_position != entry.stream_position
        {
            return Err(AuthorizedSearchError::CommittedEventMismatch);
        }
    }

    Ok(())
}

/// Validate a full search response page against the expected Realm and request.
pub fn verify_search_response(
    expected_realm_id: &RealmId,
    request: &SearchRequestBody,
    response: &SearchResponseBody,
) -> Result<(), AuthorizedSearchError> {
    response
        .validate()
        .map_err(|error| AuthorizedSearchError::InvalidResponse(error.to_string()))?;
    for entry in &response.matches {
        verify_search_match(expected_realm_id, request, entry)?;
    }
    Ok(())
}

/// Execute an authorized single-Realm search, failing closed before any network
/// call if server search is not authorized for the Realm.
pub async fn execute_authorized_search<T: AuthorizedSearchTransport>(
    transport: &T,
    context: &SearchRoutingContext,
    request: &SearchRequestBody,
) -> Result<SearchResponseBody, AuthorizedSearchError> {
    if decide_search_route(context) != SearchRouteDecision::AuthorizedServerSearch {
        return Err(AuthorizedSearchError::ServerSearchNotAuthorized(
            context.realm_id.clone(),
        ));
    }
    request
        .validate()
        .map_err(|error| AuthorizedSearchError::InvalidRequest(error.to_string()))?;
    let response = transport
        .search_realm(&context.realm_id, request)
        .await
        .map_err(Box::new)?;
    verify_search_response(&context.realm_id, request, &response)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use arkret_canonical::Timestamp;
    use arkret_models_collaboration::objects::productivity::SearchRevocationBehavior;
    use arkret_wire::{EventId, StreamCommitId};

    use super::*;

    fn sample_realm_id(seed: u8) -> RealmId {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x01;
        bytes[1] = seed;
        RealmId::new(arkret_identifiers::encode_event_token("ak:realm:", bytes)).unwrap()
    }

    fn sample_space_id(seed: u8) -> SpaceId {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x01;
        bytes[1] = seed;
        SpaceId::new(arkret_identifiers::encode_event_token("ak:space:", bytes)).unwrap()
    }

    fn sample_event_id(seed: u8) -> EventId {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x01;
        bytes[1] = seed;
        EventId::new(arkret_identifiers::encode_event_token("ak:event:", bytes)).unwrap()
    }

    fn sample_request(query: &str) -> SearchRequestBody {
        SearchRequestBody {
            query: query.to_owned(),
            space_ids: None,
            strand_ids: None,
            object_kinds: None,
            stages: None,
            states: None,
            assigned_actor_ids: None,
            time_range: None,
            include_committed_events: None,
            cursor: None,
            limit: Some(20),
        }
    }

    fn sample_match(realm_id: &RealmId, object_ref: String) -> SearchMatchView {
        SearchMatchView {
            object_ref,
            scope_ref: ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            event_id: sample_event_id(1),
            commit_id: StreamCommitId::from_digest([0x07; 32]),
            stream_position: 1,
            snippet: Some("matching text".to_owned()),
            committed_event: None,
            created_at: Timestamp::now(),
        }
    }

    #[derive(Clone)]
    struct StubSearchTransport {
        response: SearchResponseBody,
    }

    impl AuthorizedSearchTransport for StubSearchTransport {
        fn search_realm<'a>(
            &'a self,
            _realm_id: &'a RealmId,
            _request: &'a SearchRequestBody,
        ) -> BoxAuthorizedSearchFuture<'a, SearchResponseBody> {
            let response = self.response.clone();
            Box::pin(async move { Ok(response) })
        }
    }

    #[test]
    fn route_decision_fails_closed_without_plaintext_or_capability() {
        let realm = sample_realm_id(1);

        let e2ee = SearchRoutingContext {
            realm_id: realm.clone(),
            plaintext_visible_to_server: false,
            server_advertises_full_text_index: true,
            search_policy: None,
        };
        assert_eq!(
            decide_search_route(&e2ee),
            SearchRouteDecision::LocalEncryptedIndexOnly
        );

        let missing_cap = SearchRoutingContext {
            realm_id: realm.clone(),
            plaintext_visible_to_server: true,
            server_advertises_full_text_index: false,
            search_policy: None,
        };
        assert_eq!(
            decide_search_route(&missing_cap),
            SearchRouteDecision::LocalEncryptedIndexOnly
        );

        let client_index_policy = SearchRoutingContext {
            realm_id: realm.clone(),
            plaintext_visible_to_server: true,
            server_advertises_full_text_index: true,
            search_policy: Some(SearchPolicy {
                enabled_profile_refs: vec![SearchProfileRef::ClientIndex],
                allowed_service_ids: Vec::new(),
                data_classes: vec![SearchDataClass::EncryptedIndex],
                index_retention_ms: None,
                revocation_behavior: Some(SearchRevocationBehavior::FailClosed),
            }),
        };
        assert_eq!(
            decide_search_route(&client_index_policy),
            SearchRouteDecision::LocalEncryptedIndexOnly
        );

        let authorized = SearchRoutingContext::for_non_mls_realm(
            realm.clone(),
            true,
            Some(SearchPolicy {
                enabled_profile_refs: vec![SearchProfileRef::AuthorizedPlaintext],
                allowed_service_ids: Vec::new(),
                data_classes: Vec::new(),
                index_retention_ms: None,
                revocation_behavior: Some(SearchRevocationBehavior::FailClosed),
            }),
        );
        assert_eq!(
            decide_search_route(&authorized),
            SearchRouteDecision::AuthorizedServerSearch
        );
        assert!(!authorized.policy_allows_snippet());

        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let now = Timestamp::from_millisecond(1_790_000_000_000).unwrap();
        let split_pvs = vec![
            PlaintextVisibleService {
                service_id: station.clone(),
                service_kind: PlaintextVisibleServiceKind::Station,
                purposes: vec!["full_text_index".to_owned(), "search_snippet".to_owned()],
                data_classes: vec![
                    PlaintextDataClassKind::FullTextIndex,
                    PlaintextDataClassKind::MessageContent,
                ],
                visibility: arkret_models_kernel::governance::plaintext_visibility::PlaintextServiceVisibility::PrivatePlaintext,
                expires_at: None,
            },
            PlaintextVisibleService {
                service_id: station.clone(),
                service_kind: PlaintextVisibleServiceKind::Station,
                purposes: vec!["full_text_index".to_owned()],
                data_classes: vec![
                    PlaintextDataClassKind::StrandContent,
                    PlaintextDataClassKind::SearchSnippet,
                ],
                visibility: arkret_models_kernel::governance::plaintext_visibility::PlaintextServiceVisibility::PrivatePlaintext,
                expires_at: None,
            },
        ];
        let mls_policy = Some(SearchPolicy {
            enabled_profile_refs: vec![SearchProfileRef::AuthorizedPlaintext],
            allowed_service_ids: vec![station.clone()],
            data_classes: vec![SearchDataClass::SearchSnippet],
            index_retention_ms: None,
            revocation_behavior: Some(SearchRevocationBehavior::FailClosed),
        });
        let (split_ctx, split_snippet) = SearchRoutingContext::for_active_mls_realm(
            realm.clone(),
            &station,
            true,
            mls_policy.clone(),
            &split_pvs,
            None,
            now,
        );
        assert_eq!(
            split_ctx.decide_route(),
            SearchRouteDecision::LocalEncryptedIndexOnly
        );
        assert!(!split_snippet);

        let (msg_ctx, msg_snippet) = SearchRoutingContext::for_active_mls_realm(
            realm.clone(),
            &station,
            true,
            mls_policy,
            &split_pvs,
            Some(&[SearchObjectKind::Message]),
            now,
        );
        assert_eq!(
            msg_ctx.decide_route(),
            SearchRouteDecision::AuthorizedServerSearch
        );
        assert!(
            !msg_snippet,
            "search_snippet from a second non-qualifying entry must never be spliced"
        );

        let mut resp = SearchResponseBody {
            matches: vec![
                sample_match(&realm, sample_space_id(10).to_string()),
                sample_match(&realm, sample_space_id(11).to_string()),
            ],
            next_cursor: None,
            has_more: false,
        };
        let mut redacted = BTreeSet::new();
        redacted.insert(sample_space_id(10).to_string());
        sanitize_search_response_for_disclosure(&mut resp, false, &redacted);
        assert_eq!(resp.matches.len(), 1);
        assert_eq!(resp.matches[0].snippet, None);
    }

    #[test]
    fn verify_search_response_rejects_cross_realm_match() {
        let expected_realm = sample_realm_id(1);
        let other_realm = sample_realm_id(2);
        let request = sample_request("alpha");
        let response = SearchResponseBody {
            matches: vec![sample_match(&other_realm, sample_space_id(9).to_string())],
            next_cursor: None,
            has_more: false,
        };
        assert!(matches!(
            verify_search_response(&expected_realm, &request, &response),
            Err(AuthorizedSearchError::ScopeMismatch { .. })
        ));
    }

    #[test]
    fn search_path_matches_registered_route_template() {
        let realm = sample_realm_id(5);
        assert_eq!(
            authorized_search_path(&realm),
            format!("/_arkret/self/realms/{}/search", realm.as_str())
        );
        assert_eq!(
            AUTHORIZED_SEARCH_OPERATION,
            ServiceOperationId::SelfRealmContentReadSearchV1
        );
    }

    #[tokio::test]
    async fn execute_authorized_search_fails_closed_before_transport() {
        let realm = sample_realm_id(1);
        let ctx = SearchRoutingContext {
            realm_id: realm.clone(),
            plaintext_visible_to_server: false,
            server_advertises_full_text_index: true,
            search_policy: None,
        };
        let transport = StubSearchTransport {
            response: SearchResponseBody {
                matches: vec![sample_match(&realm, sample_space_id(2).to_string())],
                next_cursor: None,
                has_more: false,
            },
        };
        let err = execute_authorized_search(&transport, &ctx, &sample_request("hello"))
            .await
            .expect_err("unauthorized realm must fail closed");
        assert!(matches!(
            err,
            AuthorizedSearchError::ServerSearchNotAuthorized(_)
        ));
    }
}
