//! Owned Agent scope selection and projection.

use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyScope, AgentKeyScopeResource, AgentKeyScopeResourceKind, AgentKeyScopeResourceRef,
};
use arkret_models_kernel::governance::grant_constraint::{
    GrantApprovalRelation, GrantConstraint, GrantConstraintEffect, GrantConstraintKind,
    GrantConstraintSubkind,
};
use arkret_wire::{CapabilityActionId, ServiceOperationId};

// ─────────────────────────────────────────────────────────────────────
// §4.7 — additive content grant presets. The five presets are
// UI/SDK affordances only; the canonical content authorization is the
// expanded `ak.capability.grant` object for each preset (actions +
// resource selector + registered constraints + TTL). Runtime endpoint
// access is selected separately through `AgentServiceScopePreset`; both
// selections enter `requested_scope`, while effective content access still
// requires the materialized grant, Realm membership, and participation.
// ─────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentGrantPreset {
    /// `read` preset — agent subscribes/reads selected objects.
    Read,
    /// `draft` preset — agent proposes controller-private drafts.
    Draft,
    /// `reply_as_agent` — agent posts as itself.
    ReplyAsAgent,
    /// `acting_on_behalf_allowed` — controller is actor_id, agent is executed_by.
    /// High risk: the expanded grant carries a controller-approval
    /// constraint per §4.10.
    ActOnBehalf,
    /// `organizer` — agent creates/updates Strands and relations.
    Organizer,
}

impl AgentGrantPreset {
    pub const ALL: [AgentGrantPreset; 5] = [
        Self::Read,
        Self::Draft,
        Self::ReplyAsAgent,
        Self::ActOnBehalf,
        Self::Organizer,
    ];

    /// The §4.7 preset name. Used only for UI labels and as a
    /// `data-preset` attribute; never written to the canonical wire.
    pub fn preset_name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Draft => "draft",
            Self::ReplyAsAgent => "reply_as_agent",
            Self::ActOnBehalf => "acting_on_behalf_allowed",
            Self::Organizer => "organizer",
        }
    }

    /// Registered capability actions for this preset (agent spec §4.7 /
    /// §4.9). Only actions present in `capability-action-registry.json`
    /// are emitted so coland never fail-closes on an unknown action.
    pub fn actions(self) -> &'static [&'static str] {
        match self {
            Self::Read => &[CapabilityActionId::EVENT_READ],
            Self::Draft => &[CapabilityActionId::AGENT_ACTION_REQUEST],
            Self::ReplyAsAgent => &[
                CapabilityActionId::MESSAGE_CREATE,
                CapabilityActionId::REACTION_ADD,
            ],
            Self::ActOnBehalf => &[CapabilityActionId::MESSAGE_CREATE],
            Self::Organizer => &[
                CapabilityActionId::STRAND_CREATE,
                CapabilityActionId::STRAND_UPDATE,
                CapabilityActionId::RELATION_CREATE,
                CapabilityActionId::MESSAGE_CREATE,
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentServiceScopePreset {
    SubscribeEvents,
    ScanCatchUp,
    SubmitEvents,
    SecureMessaging,
    ResolveResources,
}

impl AgentServiceScopePreset {
    pub const ALL: [AgentServiceScopePreset; 5] = [
        Self::SubscribeEvents,
        Self::ScanCatchUp,
        Self::SubmitEvents,
        Self::SecureMessaging,
        Self::ResolveResources,
    ];

    pub const DEFAULTS: [AgentServiceScopePreset; 4] = [
        Self::SubscribeEvents,
        Self::ScanCatchUp,
        Self::SubmitEvents,
        Self::SecureMessaging,
    ];

    pub fn preset_name(self) -> &'static str {
        match self {
            Self::SubscribeEvents => "subscribe_events",
            Self::ScanCatchUp => "scan_catch_up",
            Self::SubmitEvents => "submit_events",
            Self::SecureMessaging => "secure_messaging",
            Self::ResolveResources => "resolve_resources",
        }
    }

    pub fn actions(self) -> &'static [&'static str] {
        match self {
            // Each preset declares only the operation it directly authors.
            // The canonical registry selects capabilities from this draft and
            // `service_actions_for_presets` completes the atomic runtime floor.
            Self::SubscribeEvents => &[
                // The listener must verify the current runtime key against
                // runtime_self before using the authorized streams.
                ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1,
                ServiceOperationId::SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1,
                ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
                ServiceOperationId::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1,
            ],
            Self::ScanCatchUp => &[
                ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
                ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
            ],
            Self::SubmitEvents => &[ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1],
            Self::SecureMessaging => &[
                ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
                ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1,
                ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
                ServiceOperationId::SELF_KEYS_BACKUP_RESOURCE_REPLACE_V1,
                ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
                ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1,
                ServiceOperationId::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1,
                ServiceOperationId::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1,
                ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1,
                ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
                ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
                ServiceOperationId::SELF_SIGNAL_COMMAND_SEND_V1,
            ],
            Self::ResolveResources => &[ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1],
        }
    }
}

fn push_unique_action(actions: &mut Vec<String>, action: &str) {
    if !actions.iter().any(|existing| existing == action) {
        actions.push(action.to_owned());
    }
}

pub fn content_actions_for_presets(presets: &[AgentGrantPreset]) -> Vec<String> {
    let mut actions = Vec::new();
    for preset in presets {
        for action in preset.actions() {
            push_unique_action(&mut actions, action);
        }
    }
    actions
}

pub fn service_actions_for_presets(
    presets: &[AgentServiceScopePreset],
) -> Result<Vec<String>, arkret_schema::agent_runtime_scope::AgentRuntimeScopeError> {
    let mut actions = Vec::new();
    for preset in presets {
        for action in preset.actions() {
            push_unique_action(&mut actions, action);
        }
    }
    let mut completed = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(actions)?;
    if completed
        .iter()
        .any(|operation| operation == ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1)
    {
        push_unique_action(
            &mut completed,
            ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
        );
    }
    Ok(completed)
}

/// Expand the explicit choices for one provision or key authorization.
/// A new key never inherits the birth request or an older key's permissions.
pub fn requested_scope_for_presets(
    controller: &arkret_wire::DidCoreId,
    content_presets: &[AgentGrantPreset],
    service_presets: &[AgentServiceScopePreset],
) -> Option<AgentKeyScope> {
    let mut content_actions = content_actions_for_presets(content_presets);
    // Snapshot/current bootstrap needs its own content action in the new
    // initial key floor. Service operation selectors never imply this action.
    if service_presets.contains(&AgentServiceScopePreset::SecureMessaging) {
        push_unique_action(&mut content_actions, CapabilityActionId::OBJECT_READ);
    }
    let service_actions = service_actions_for_presets(service_presets).ok()?;
    if service_actions.is_empty() {
        return None;
    }
    let mut actions: Vec<String> = Vec::new();
    for action in &content_actions {
        push_unique_action(&mut actions, action);
    }
    for action in &service_actions {
        push_unique_action(&mut actions, action);
    }
    if actions.is_empty() {
        return None;
    }

    let resources = service_actions
        .into_iter()
        .map(|action| AgentKeyScopeResource {
            kind: AgentKeyScopeResourceKind::Operation,
            realm_id: None,
            resource_ref: None,
            schema_ref: None,
            operation: Some(action),
            service_id: None,
        })
        .collect();
    let constraints = if content_presets.contains(&AgentGrantPreset::ActOnBehalf) {
        let mut constraint = GrantConstraint::new(
            GrantConstraintKind::ClaimBased,
            GrantConstraintEffect::RequireReview,
        );
        constraint.constraint_subkind = Some(GrantConstraintSubkind::Approval);
        constraint.applies_to_actions = vec![CapabilityActionId::MESSAGE_CREATE.to_owned()];
        constraint.approval_required = Some(true);
        constraint.approval_principal_ids = vec![controller.clone()];
        constraint.approval_relation = Some(GrantApprovalRelation::Controller);
        vec![constraint].into()
    } else {
        Default::default()
    };
    Some(AgentKeyScope {
        actions,
        resources,
        constraints,
    })
}

pub fn requested_scope_matches_content_preset(
    scope: Option<&AgentKeyScope>,
    preset: AgentGrantPreset,
) -> bool {
    let Some(scope) = scope else {
        return false;
    };
    if !preset
        .actions()
        .iter()
        .all(|action| scope.actions.iter().any(|candidate| candidate == action))
    {
        return false;
    }
    if preset != AgentGrantPreset::ActOnBehalf {
        return true;
    }
    scope.constraints.iter().any(|constraint| {
        constraint.constraint_kind == GrantConstraintKind::ClaimBased
            && constraint.constraint_subkind == Some(GrantConstraintSubkind::Approval)
            && constraint.effect == GrantConstraintEffect::RequireReview
            && constraint.approval_required == Some(true)
            && !constraint.approval_principal_ids.is_empty()
            && constraint.approval_relation == Some(GrantApprovalRelation::Controller)
            && (constraint.applies_to_actions.is_empty()
                || constraint
                    .applies_to_actions
                    .iter()
                    .any(|action| action == CapabilityActionId::MESSAGE_CREATE))
    })
}

pub fn requested_scope_matches_service_preset(
    scope: Option<&AgentKeyScope>,
    preset: AgentServiceScopePreset,
) -> bool {
    let Some(scope) = scope else {
        return false;
    };
    preset
        .actions()
        .iter()
        .all(|action| scope.actions.iter().any(|candidate| candidate == action))
}

/// Build an explicit runtime key scope locked to a single Sidecar Realm.
/// Every Sidecar runtime key carries an explicit single-Realm content resource
/// ceiling in addition to its runtime service operations.
pub fn requested_scope_for_sidecar_presets(
    controller: &arkret_wire::DidCoreId,
    sidecar_realm_id: arkret_wire::RealmId,
    content_presets: &[AgentGrantPreset],
    service_presets: &[AgentServiceScopePreset],
) -> Option<AgentKeyScope> {
    let mut scope = requested_scope_for_presets(controller, content_presets, service_presets)?;
    push_unique_action(&mut scope.actions, CapabilityActionId::SIDECAR_WRITE);
    scope.resources.insert(
        0,
        AgentKeyScopeResource {
            kind: AgentKeyScopeResourceKind::Realm,
            realm_id: Some(sidecar_realm_id),
            resource_ref: None,
            schema_ref: None,
            operation: None,
            service_id: None,
        },
    );
    validate_agent_key_scope_sidecar_isolation(&scope).ok()?;
    Some(scope)
}

/// General interactive keys can explicitly include the private reply action
/// without a content selector. This grants no access: each private session
/// still needs a single project and H's exact current Sidecar authority.
/// Dedicated Sidecar keys and any declared selectors retain their own checks.
pub(crate) fn runtime_key_content_limit(
    scope: &AgentKeyScope,
) -> Result<Option<arkret_wire::RealmId>, String> {
    validate_content_limit(scope, false)
}

/// Validate Sidecar single-Realm runtime key isolation.
/// Human-only Sidecar controller actions are forbidden on Agent runtime keys.
/// Whenever `ak.sidecar.write` is granted, at least one non-service content
/// resource selector must be present and every non-service selector must lock
/// onto the exact same single Sidecar `RealmId`.
pub fn validate_agent_key_scope_sidecar_isolation(
    scope: &AgentKeyScope,
) -> Result<Option<arkret_wire::RealmId>, String> {
    validate_content_limit(scope, true)
}

fn validate_content_limit(
    scope: &AgentKeyScope,
    dedicated: bool,
) -> Result<Option<arkret_wire::RealmId>, String> {
    for forbidden in [
        CapabilityActionId::SIDECAR_ENSURE,
        CapabilityActionId::SIDECAR_EXCHANGE_CONTROL,
    ] {
        if scope.actions.iter().any(|action| action == forbidden) {
            return Err(format!(
                "Agent runtime key scope cannot carry controller-only Sidecar action {forbidden}"
            ));
        }
    }
    let has_sidecar_write = scope
        .actions
        .iter()
        .any(|action| action == CapabilityActionId::SIDECAR_WRITE);
    if !has_sidecar_write {
        return Ok(None);
    }
    let mut locked_realm: Option<arkret_wire::RealmId> = None;
    let mut saw_content_resource = false;
    for resource in &scope.resources {
        resource
            .validate_resource_ref()
            .map_err(|error| error.to_string())?;
        if matches!(
            resource.kind,
            AgentKeyScopeResourceKind::Operation | AgentKeyScopeResourceKind::Service
        ) {
            if resource.realm_id.is_some() {
                return Err(
                    "Agent service resource selector cannot carry a content realm_id".to_owned(),
                );
            }
            continue;
        }
        saw_content_resource = true;
        let object_realm = if resource.kind == AgentKeyScopeResourceKind::Realm
            && let Some(AgentKeyScopeResourceRef::Object(raw)) = &resource.resource_ref
        {
            Some(
                raw.parse::<arkret_wire::RealmId>()
                    .map_err(|_| "Invalid Sidecar Realm resource_ref".to_owned())?,
            )
        } else {
            None
        };
        let realm = match (&resource.realm_id, object_realm) {
            (Some(explicit), Some(parsed)) if explicit != &parsed => {
                return Err(
                    "Sidecar runtime key content resource carries conflicting Realm identifiers"
                        .to_owned(),
                );
            }
            (Some(explicit), _) => explicit.clone(),
            (None, Some(parsed)) => parsed,
            (None, None) => {
                return Err(
                    "Sidecar runtime key content resource must bind an explicit single realm_id"
                        .to_owned(),
                );
            }
        };
        match &locked_realm {
            Some(existing) if existing != &realm => {
                return Err(
                    "Sidecar runtime key scope cannot span more than one Sidecar Realm".to_owned(),
                );
            }
            None => locked_realm = Some(realm),
            Some(_) => {}
        }
    }
    if !saw_content_resource {
        if !dedicated
            && scope
                .actions
                .iter()
                .any(|a| a == CapabilityActionId::MESSAGE_CREATE)
        {
            return Ok(None);
        }
        return Err(
            "Sidecar runtime key scope must declare an explicit single-Realm content resource"
                .to_owned(),
        );
    }
    Ok(locked_realm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_runtime_candidate_requests_metadata_without_widening_read_preset() {
        assert_eq!(AgentGrantPreset::Read.actions(), &["ak.event.read"]);
        let encrypted = requested_scope_for_presets(
            &"ak:did_core:web:alice.example".parse().unwrap(),
            &[AgentGrantPreset::Read],
            &[AgentServiceScopePreset::SecureMessaging],
        )
        .expect("encrypted runtime has an explicit metadata ceiling");
        assert!(
            encrypted
                .actions
                .iter()
                .any(|action| action == "ak.object.read")
        );
        assert!(encrypted.resources.iter().all(|resource| {
            resource.kind == AgentKeyScopeResourceKind::Operation
                && resource.realm_id.is_none()
                && resource.resource_ref.is_none()
                && resource
                    .operation
                    .as_deref()
                    .is_some_and(|operation| ServiceOperationId::from_wire(operation).is_some())
        }));
        let stream_only = requested_scope_for_presets(
            &"ak:did_core:web:alice.example".parse().unwrap(),
            &[AgentGrantPreset::Read],
            &[AgentServiceScopePreset::SubscribeEvents],
        )
        .unwrap();
        assert!(
            !stream_only
                .actions
                .iter()
                .any(|action| action == "ak.object.read")
        );
        assert!(encrypted.constraints.is_empty());
        for operation in [
            ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
            ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1,
        ] {
            assert!(encrypted.actions.iter().any(|action| action == operation));
            assert!(!stream_only.actions.iter().any(|action| action == operation));
        }
        assert!(
            encrypted
                .actions
                .iter()
                .any(|action| action == ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1)
        );
        assert!(
            !stream_only
                .actions
                .iter()
                .any(|action| action == ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1)
        );
    }

    #[test]
    fn initial_key_candidate_has_its_runtime_floor_without_realm_grants() {
        assert!(
            requested_scope_for_presets(
                &"ak:did_core:web:alice.example".parse().unwrap(),
                &[],
                &[]
            )
            .is_none()
        );
        assert!(
            requested_scope_for_presets(
                &"ak:did_core:web:alice.example".parse().unwrap(),
                &[AgentGrantPreset::Read],
                &[]
            )
            .is_none()
        );

        let scope = requested_scope_for_presets(
            &"ak:did_core:web:alice.example".parse().unwrap(),
            &[AgentGrantPreset::Read, AgentGrantPreset::ReplyAsAgent],
            &AgentServiceScopePreset::DEFAULTS,
        )
        .expect("selected presets produce an agent key scope");
        assert_eq!(
            scope.actions,
            vec![
                "ak.event.read",
                "ak.message.create",
                "ak.reaction.add",
                "ak.object.read",
                "ak.self.committed_event.read.scan.v1",
                "ak.self.committed_event.stream.subscribe.v1",
                "ak.self.events.command.submit.v1",
                "ak.self.keys.keypackage_claim.read.resolve.v1",
                "ak.self.keys.keypackage_disposal.read.resolve.v1",
                "ak.self.keys.keypackages.command.consume.v1",
                "ak.self.keys.keypackages.command.revoke.v1",
                "ak.self.keys.keypackages.command.upload.v1",
                "ak.self.agent.resource.get.v1",
                "ak.self.direct_conversation.read.resolve.v1",
                "ak.self.account.stream.subscribe.v1",
                "ak.self.signer_keys.read.resolve.v1",
                "ak.self.committed_event.resource.get.v1",
                "ak.self.keys.backup.read.list.v1",
                "ak.self.keys.backup.resource.replace.v1",
                "ak.self.mls.content_recovery.resource.get.v1",
                "ak.self.blob.resource.get.v1",
                "ak.self.mls.group_state_material.read.resolve.v1",
                "ak.self.mls.roster_authority.read.resolve.v1",
                "ak.self.realm_state_snapshot.head.read.resolve.v1",
                "ak.self.device_messages.read.list.v1",
                "ak.self.device_messages.command.ack.v1",
                "ak.self.signal.command.send.v1",
            ]
        );
        let wire = serde_json::to_value(&scope).unwrap();
        let expected_resources: Vec<_> = scope
            .actions
            .iter()
            .filter(|action| action.starts_with("ak.self."))
            .map(|action| serde_json::json!({"kind": "operation", "operation": action}))
            .collect();
        assert_eq!(
            wire["resources"],
            serde_json::Value::Array(expected_resources)
        );
        assert!(scope.constraints.is_empty());
    }

    #[test]
    fn content_presets_expand_the_provision_scope() {
        let scope = requested_scope_for_presets(
            &"ak:did_core:web:alice.example".parse().unwrap(),
            &[AgentGrantPreset::Read, AgentGrantPreset::Draft],
            &[AgentServiceScopePreset::SubscribeEvents],
        )
        .expect("service scope is required for runtime reachability");

        assert_eq!(
            scope.actions,
            vec![
                "ak.event.read".to_owned(),
                "ak.agent.action_request".to_owned(),
                "ak.self.committed_event.read.scan.v1".to_owned(),
                "ak.self.committed_event.stream.subscribe.v1".to_owned(),
                "ak.self.events.command.submit.v1".to_owned(),
                "ak.self.agent.resource.get.v1".to_owned(),
                "ak.self.direct_conversation.read.resolve.v1".to_owned(),
                "ak.self.account.stream.subscribe.v1".to_owned(),
                "ak.self.signer_keys.read.resolve.v1".to_owned(),
            ]
        );
    }

    #[test]
    fn requested_scope_can_include_service_surface_without_content_grant() {
        let scope = requested_scope_for_presets(
            &"ak:did_core:web:alice.example".parse().unwrap(),
            &[],
            &[
                AgentServiceScopePreset::ScanCatchUp,
                AgentServiceScopePreset::ResolveResources,
            ],
        )
        .expect("service-only scope is still a valid agent key ceiling");

        assert_eq!(
            scope.actions,
            vec![
                "ak.self.committed_event.read.scan.v1",
                "ak.self.committed_event.stream.subscribe.v1",
                "ak.self.events.command.submit.v1",
                "ak.self.signer_keys.read.resolve.v1",
                "ak.self.committed_event.resource.get.v1",
            ]
        );
    }

    #[test]
    fn act_on_behalf_scope_requires_controller_review_for_message_create() {
        let scope = requested_scope_for_presets(
            &"ak:did_core:web:alice.example".parse().unwrap(),
            &[AgentGrantPreset::ActOnBehalf],
            &[AgentServiceScopePreset::SubmitEvents],
        )
        .expect("act-on-behalf produces an explicit scope");

        let wire = serde_json::to_value(scope).unwrap();
        let constraint = &wire["constraints"][0];
        assert_eq!(constraint["constraint_kind"], "claim_based");
        assert_eq!(constraint["effect"], "require_review");
        assert_eq!(constraint["constraint_subkind"], "approval");
        assert_eq!(constraint["applies_to_actions"][0], "ak.message.create");
        assert_eq!(constraint["approval_required"], true);
        assert_eq!(
            constraint["approval_principal_ids"],
            serde_json::json!(["ak:did_core:web:alice.example"])
        );
        assert_eq!(constraint["approval_relation"], "controller");
        assert!(constraint.get("controller_approval_required").is_none());
    }

    #[test]
    fn sidecar_runtime_scope_locks_to_a_single_sidecar_realm() {
        let controller: arkret_wire::DidCoreId = "ak:did_core:web:alice.example".parse().unwrap();
        let realm_a =
            arkret_wire::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                .unwrap();
        let realm_b = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [55; 32],
        ));
        let locked = requested_scope_for_sidecar_presets(
            &controller,
            realm_a.clone(),
            &[AgentGrantPreset::Read, AgentGrantPreset::ReplyAsAgent],
            &AgentServiceScopePreset::DEFAULTS,
        )
        .expect("single-realm Sidecar scope builds cleanly");
        assert_eq!(
            validate_agent_key_scope_sidecar_isolation(&locked).unwrap(),
            Some(realm_a.clone())
        );

        let mut service_only = locked.clone();
        service_only
            .resources
            .retain(|r| r.kind == AgentKeyScopeResourceKind::Operation);
        assert!(validate_agent_key_scope_sidecar_isolation(&service_only).is_err());
        assert_eq!(runtime_key_content_limit(&service_only).unwrap(), None);
        let mut no_interactive_ceiling = service_only.clone();
        no_interactive_ceiling
            .actions
            .retain(|a| a != CapabilityActionId::MESSAGE_CREATE);
        assert!(runtime_key_content_limit(&no_interactive_ceiling).is_err());

        let mut wildcard_realm = locked.clone();
        wildcard_realm.resources[0].realm_id = None;
        assert!(validate_agent_key_scope_sidecar_isolation(&wildcard_realm).is_err());

        let mut multi_realm = locked.clone();
        multi_realm.resources.push(AgentKeyScopeResource {
            kind: AgentKeyScopeResourceKind::Realm,
            realm_id: Some(realm_b),
            resource_ref: None,
            schema_ref: None,
            operation: None,
            service_id: None,
        });
        assert!(validate_agent_key_scope_sidecar_isolation(&multi_realm).is_err());

        let mut controller_action = locked;
        controller_action
            .actions
            .push(CapabilityActionId::SIDECAR_EXCHANGE_CONTROL.to_owned());
        assert!(validate_agent_key_scope_sidecar_isolation(&controller_action).is_err());
    }
}
