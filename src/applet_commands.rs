//! Runtime-neutral Applet command discovery, provider disambiguation, MLS
//! reachability gating, TOCTOU context verification, and execution preparation
//! (`ak.profile.applet_commands.v1`).

use std::collections::{BTreeMap, BTreeSet};

pub use arkret_models_applet::exact_current_state::AppletPublicBotSurfaceValue;
pub use arkret_models_applet::{
    AppletCommandArgumentEntry, AppletCommandBinding, AppletCommandContext,
    AppletCommandDefinition, AppletCommandParameter, AppletFrozenMessageContext,
    AppletFrozenStrandContext, AppletRegistrationPayload, AppletWidgetCommandLaunchContext,
    build_bot_command_message_content,
};
use arkret_models_collaboration::events_payloads::message::ContentBlock;
use arkret_wire::{
    ActorId, AppletId, DidCoreId, EventId, Hash, MessageId, ProfileId, RealmId, ScopeRef,
};

use crate::{Error, Result};

/// Pinned four-tuple identity for an authorized public Bot command provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppletCommandIdentityPin {
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub registration_event_id: EventId,
    pub registration_epoch: Hash,
    pub bot_actor_id: ActorId,
}

impl AppletCommandIdentityPin {
    pub fn from_surface(bot_actor_id: ActorId, surface: &AppletPublicBotSurfaceValue) -> Self {
        Self {
            applet_id: surface.applet_id.clone(),
            service_id: surface.service_id.clone(),
            registration_event_id: surface.registration_event_id.clone(),
            registration_epoch: surface.registration_epoch.clone(),
            bot_actor_id,
        }
    }

    pub fn verify_matches_surface(
        &self,
        bot_actor_id: &ActorId,
        surface: &AppletPublicBotSurfaceValue,
    ) -> Result<()> {
        if &self.bot_actor_id != bot_actor_id
            || self.applet_id != surface.applet_id
            || self.service_id != surface.service_id
            || self.registration_event_id != surface.registration_event_id
            || self.registration_epoch != surface.registration_epoch
        {
            return Err(Error::Protocol(
                "Applet Bot identity or registration epoch changed before command execution".into(),
            ));
        }
        Ok(())
    }
}

/// Verified input per joined Bot candidate in an ordinary Collaboration Realm.
#[derive(Clone, Debug)]
pub struct VerifiedBotCommandProviderInput {
    pub bot_actor_id: ActorId,
    pub surface: AppletPublicBotSurfaceValue,
    pub registration: AppletRegistrationPayload,
}

/// One resolved command entry ready for UI presentation and deterministic invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAppletCommandEntry {
    pub pin: AppletCommandIdentityPin,
    pub bot_display_name: String,
    pub provider_label: String,
    pub requires_provider_disambiguation: bool,
    pub command: AppletCommandDefinition,
    pub bot_message_reachable: bool,
    pub requires_pre_load_disclosure: bool,
}

/// Prepared `bot_message` draft payload ready for ordinary `ak.message.create` submission.
#[derive(Clone, Debug, PartialEq)]
pub struct PreparedBotMessageCommand {
    pub pin: AppletCommandIdentityPin,
    pub content: ContentBlock,
    pub reply_to_id: Option<MessageId>,
}

/// Prepared host-to-widget launch bundle with explicit pre-load disclosure determination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedWidgetCommandLaunch {
    pub pin: AppletCommandIdentityPin,
    pub launch_context: AppletWidgetCommandLaunchContext,
    pub requires_pre_load_disclosure: bool,
}

fn short_bot_suffix(actor_id: &ActorId) -> String {
    let Some(bot) = actor_id.as_realm_actor_id() else {
        return actor_id.to_string();
    };
    let raw = bot.bot_id.as_str();
    let tail_len = raw.len().min(8);
    raw[raw.len() - tail_len..].to_owned()
}

/// Discover and disambiguate Applet commands for a specific UI entry context.
///
/// When `active_mls_members` is `Some(members)`, the Collaboration Realm has an
/// active MLS group; `bot_message` commands are marked `bot_message_reachable = false`
/// unless the Applet registration claims `ak.profile.applet_e2ee_join.v1` and
/// `bot_actor_id` is currently in `members`.
pub fn resolve_applet_commands_for_context(
    realm_id: &RealmId,
    context: AppletCommandContext,
    providers: &[VerifiedBotCommandProviderInput],
    active_mls_members: Option<&BTreeSet<ActorId>>,
) -> Vec<ResolvedAppletCommandEntry> {
    let mut raw_entries: Vec<(
        AppletCommandIdentityPin,
        String,
        AppletCommandDefinition,
        bool,
        bool,
    )> = Vec::new();

    for provider in providers {
        let Some(bot_id) = provider.bot_actor_id.as_realm_actor_id() else {
            continue;
        };
        if &bot_id.realm_id != realm_id || provider.surface.validate().is_err() {
            continue;
        }
        if provider.registration.applet_id != provider.surface.applet_id
            || provider.registration.service_id != provider.surface.service_id
            || provider.registration.registration_epoch != provider.surface.registration_epoch
            || !provider
                .registration
                .claimed_profiles
                .iter()
                .any(|p| p == ProfileId::APPLET_COMMANDS_V1)
        {
            continue;
        }
        let Some(catalog) = provider.registration.manifest.command_catalog.as_ref() else {
            continue;
        };
        if catalog.validate().is_err() {
            continue;
        }
        let claims_e2ee_join = provider
            .registration
            .claimed_profiles
            .iter()
            .any(|p| p == ProfileId::APPLET_E2EE_JOIN_V1);
        let mls_reachable = match active_mls_members {
            None => true,
            Some(members) => claims_e2ee_join && members.contains(&provider.bot_actor_id),
        };
        let widget_consent_required = provider
            .registration
            .manifest
            .widget
            .as_ref()
            .is_some_and(|w| w.consent_required);
        let pin = AppletCommandIdentityPin::from_surface(
            provider.bot_actor_id.clone(),
            &provider.surface,
        );

        for allowed_key in &provider.surface.allowed_command_keys {
            let Some(command) = catalog.command(allowed_key) else {
                continue;
            };
            if !command.contexts.contains(&context) {
                continue;
            }
            if command.binding.is_widget() && !provider.surface.widget_commands_allowed {
                continue;
            }
            let (bot_message_reachable, requires_pre_load_disclosure) = match command.binding {
                AppletCommandBinding::BotMessage {} => (mls_reachable, false),
                AppletCommandBinding::Widget {
                    external_disclosure_required,
                } => (
                    true,
                    external_disclosure_required
                        || widget_consent_required
                        || context == AppletCommandContext::Message,
                ),
            };
            raw_entries.push((
                pin.clone(),
                provider.surface.profile.display_name.clone(),
                command.clone(),
                bot_message_reachable,
                requires_pre_load_disclosure,
            ));
        }
    }

    let mut key_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut title_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, _, cmd, ..) in &raw_entries {
        *key_counts.entry(cmd.command_key.clone()).or_default() += 1;
        *title_counts.entry(cmd.title.clone()).or_default() += 1;
    }

    let mut resolved: Vec<ResolvedAppletCommandEntry> = raw_entries
        .into_iter()
        .map(
            |(
                pin,
                bot_display_name,
                command,
                bot_message_reachable,
                requires_pre_load_disclosure,
            )| {
                let colliding = key_counts
                    .get(command.command_key.as_str())
                    .copied()
                    .unwrap_or(0)
                    > 1
                    || title_counts
                        .get(command.title.as_str())
                        .copied()
                        .unwrap_or(0)
                        > 1;
                let provider_label = if colliding {
                    format!(
                        "{bot_display_name} ({} @ {}, #{})",
                        pin.applet_id.as_str(),
                        pin.service_id.as_str(),
                        short_bot_suffix(&pin.bot_actor_id),
                    )
                } else {
                    bot_display_name.clone()
                };
                ResolvedAppletCommandEntry {
                    pin,
                    bot_display_name,
                    provider_label,
                    requires_provider_disambiguation: colliding,
                    command,
                    bot_message_reachable,
                    requires_pre_load_disclosure,
                }
            },
        )
        .collect();

    resolved.sort_by(|left, right| {
        left.command
            .command_key
            .cmp(&right.command.command_key)
            .then_with(|| {
                left.pin
                    .applet_id
                    .as_str()
                    .cmp(right.pin.applet_id.as_str())
            })
            .then_with(|| {
                left.pin
                    .service_id
                    .as_str()
                    .cmp(right.pin.service_id.as_str())
            })
            .then_with(|| {
                left.pin
                    .bot_actor_id
                    .to_string()
                    .cmp(&right.pin.bot_actor_id.to_string())
            })
    });
    resolved
}

/// Verify identity-pin stability, MLS reachability, and optional frozen message
/// TOCTOU state, then build the canonical `bot_message` text block.
pub fn prepare_bot_message_command(
    entry: &ResolvedAppletCommandEntry,
    latest_surface: &AppletPublicBotSurfaceValue,
    mention_label: &str,
    frozen_message: Option<(&AppletFrozenMessageContext, &EventId, bool)>,
) -> Result<PreparedBotMessageCommand> {
    if !entry.command.binding.is_bot_message() {
        return Err(Error::Protocol(
            "selected Applet command is not bound to bot_message".into(),
        ));
    }
    if !entry.bot_message_reachable {
        return Err(Error::Protocol(
            "target Bot is not an active E2EE MLS member of this Collaboration Realm".into(),
        ));
    }
    entry
        .pin
        .verify_matches_surface(&entry.pin.bot_actor_id, latest_surface)?;
    if !latest_surface
        .allowed_command_keys
        .contains(&entry.command.command_key)
    {
        return Err(Error::Protocol(
            "command_key is no longer authorized on the latest AppletPublicBotSurface".into(),
        ));
    }
    let reply_to_id = if let Some((frozen, current_carrier_id, is_redacted)) = frozen_message {
        frozen
            .verify_unchanged(current_carrier_id, is_redacted)
            .map_err(|err| Error::Protocol(err.to_string()))?;
        Some(frozen.message_id.clone())
    } else {
        let requires_message = entry
            .command
            .parameters
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|param| param.is_context_message_ref());
        if requires_message {
            return Err(Error::Protocol(
                "message-scoped bot_message command requires frozen_message_context".into(),
            ));
        }
        None
    };

    let content = build_bot_command_message_content(
        &entry.pin.bot_actor_id,
        mention_label,
        &entry.command.command_key,
    )
    .map_err(|err| Error::Protocol(err.to_string()))?;

    Ok(PreparedBotMessageCommand {
        pin: entry.pin.clone(),
        content,
        reply_to_id,
    })
}

pub struct WidgetCommandLaunch<'a> {
    pub realm_id: &'a RealmId,
    pub entry: &'a ResolvedAppletCommandEntry,
    pub latest_surface: &'a AppletPublicBotSurfaceValue,
    pub registration: &'a AppletRegistrationPayload,
    pub frozen_strand_context: Option<AppletFrozenStrandContext>,
    pub frozen_message_context: Option<AppletFrozenMessageContext>,
    pub current_message_carrier: Option<(&'a EventId, bool)>,
    pub arguments: Vec<AppletCommandArgumentEntry>,
}

/// Verify identity-pin stability, widget fence status, TOCTOU message carrier,
/// and catalog argument bounds before minting any `ak.self.applet.widget_token.command.issue.v1`.
pub fn prepare_widget_command_launch(
    request: WidgetCommandLaunch<'_>,
) -> Result<PreparedWidgetCommandLaunch> {
    let WidgetCommandLaunch {
        realm_id,
        entry,
        latest_surface,
        registration,
        frozen_strand_context,
        frozen_message_context,
        current_message_carrier,
        arguments,
    } = request;
    let AppletCommandBinding::Widget {
        external_disclosure_required,
    } = entry.command.binding
    else {
        return Err(Error::Protocol(
            "selected Applet command is not bound to widget".into(),
        ));
    };
    entry
        .pin
        .verify_matches_surface(&entry.pin.bot_actor_id, latest_surface)?;
    if !latest_surface.widget_commands_allowed
        || !latest_surface
            .allowed_command_keys
            .contains(&entry.command.command_key)
    {
        return Err(Error::Protocol(
            "widget commands are fenced or unauthorized on the latest AppletPublicBotSurface"
                .into(),
        ));
    }
    let Some(catalog) = registration.manifest.command_catalog.as_ref() else {
        return Err(Error::Protocol(
            "Applet registration omits command_catalog".into(),
        ));
    };
    if frozen_message_context.is_some() && current_message_carrier.is_none() {
        return Err(Error::Protocol(
            "frozen_message_context requires live carrier verification before widget launch".into(),
        ));
    }
    let launch_context = AppletWidgetCommandLaunchContext {
        schema: AppletWidgetCommandLaunchContext::SCHEMA.to_owned(),
        realm_id: realm_id.clone(),
        effective_scope: ScopeRef::realm(realm_id.clone()),
        applet_id: entry.pin.applet_id.clone(),
        service_id: entry.pin.service_id.clone(),
        registration_event_id: entry.pin.registration_event_id.clone(),
        registration_epoch: entry.pin.registration_epoch.clone(),
        bot_actor_id: entry.pin.bot_actor_id.clone(),
        command_key: entry.command.command_key.clone(),
        frozen_strand_context,
        frozen_message_context,
        arguments,
    };
    launch_context
        .validate_against_catalog(catalog, current_message_carrier)
        .map_err(|err| Error::Protocol(err.to_string()))?;

    let widget_consent_required = registration
        .manifest
        .widget
        .as_ref()
        .is_some_and(|w| w.consent_required);
    let requires_pre_load_disclosure = external_disclosure_required
        || widget_consent_required
        || launch_context.frozen_message_context.is_some();

    Ok(PreparedWidgetCommandLaunch {
        pin: entry.pin.clone(),
        launch_context,
        requires_pre_load_disclosure,
    })
}

#[cfg(test)]
mod tests {
    use arkret_models_applet::exact_current_state::AppletPublicBotSurfaceProfile;
    use arkret_models_applet::{
        AppletAcceptedSigningKeyEvidence, AppletCommandCatalog, AppletCommandParameter,
        AppletDidMethodVersionEvidence, AppletRegistrationEpochEvidence,
        AppletRegistrationManifest, DetachedProof, HttpMessageSignatureAlgorithm,
        WebhookSignaturePolicy, Widget, WidgetTokenScope,
    };
    use arkret_wire::{BotId, Did, DidUrl, RealmActorId, StrandId, StreamCommitId, WebOrigin};

    use super::*;

    fn sample_provider(
        realm_id: &RealmId,
        applet_num: u16,
        bot_seed: u8,
        claims_e2ee: bool,
        widget_allowed: bool,
    ) -> VerifiedBotCommandProviderInput {
        let applet_id = AppletId::new(format!(
            "ak:applet:01904100-0000-7000-8000-{applet_num:012x}"
        ))
        .unwrap();
        let service_id = DidCoreId::new("ak:did_core:webvh:z6mkfixtureapplet").unwrap();
        let registration_event_id =
            EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [bot_seed; 32]);
        let registration_epoch = Hash::new(format!(
            "sha256:{}",
            format!("{:02x}", bot_seed.wrapping_add(1)).repeat(32)
        ))
        .unwrap();
        let bot_actor_id = ActorId::realm(
            RealmActorId::new(
                realm_id.clone(),
                BotId::from_event_id(&EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [bot_seed.wrapping_add(2); 32],
                )),
            )
            .unwrap(),
        );
        let catalog = AppletCommandCatalog {
            commands: vec![
                AppletCommandDefinition {
                    command_key: "ping".into(),
                    title: "Ping Bot".into(),
                    description: Some("Quick reachability check".into()),
                    contexts: vec![AppletCommandContext::Composer],
                    binding: AppletCommandBinding::BotMessage {},
                    parameters: None,
                },
                AppletCommandDefinition {
                    command_key: "triage.create".into(),
                    title: "Create Ticket".into(),
                    description: None,
                    contexts: vec![AppletCommandContext::Message],
                    binding: AppletCommandBinding::Widget {
                        external_disclosure_required: true,
                    },
                    parameters: Some(vec![
                        AppletCommandParameter::ContextMessageRef {
                            parameter_key: "source_message".into(),
                            title: "Source Message".into(),
                            description: None,
                            parameter_required: true,
                        },
                        AppletCommandParameter::String {
                            parameter_key: "summary".into(),
                            title: "Summary".into(),
                            description: None,
                            parameter_required: true,
                            max_code_point_count: 120,
                            default_value: None,
                        },
                    ]),
                },
            ],
        };
        let mut claimed_profiles = vec![
            ProfileId::APPLET_COMMANDS_V1.to_owned(),
            ProfileId::APPLET_WIDGET_V1.to_owned(),
        ];
        if claims_e2ee {
            claimed_profiles.push(ProfileId::APPLET_E2EE_JOIN_V1.to_owned());
        }
        let now = arkret_canonical::Timestamp::now();
        let widget = Some(Widget {
            schema: "ak.schema.applet_widget_declaration.v1".into(),
            widget_origin: WebOrigin::new("https://applet.example").unwrap(),
            csp: "default-src 'self'".into(),
            token_scope: WidgetTokenScope {
                actions: vec!["ak.event.read".into()],
                resources: vec![],
                realm_ids: None,
                expires_at: now,
                max_ttl_ms: None,
                extra: Default::default(),
            },
            consent_required: true,
            extra: Default::default(),
        });
        let webhook_signature_policy = WebhookSignaturePolicy::http_message_signature(
            DidUrl::new("did:webvh:z6mkfixtureapplet:applet.example#key-1").unwrap(),
            vec![HttpMessageSignatureAlgorithm::Ed25519],
        );
        let registration = AppletRegistrationPayload {
            applet_id: applet_id.clone(),
            service_id: service_id.clone(),
            expected_commit_id: None,
            controller_principal_id: service_id.clone(),
            base_url: "https://applet.example".into(),
            claimed_profiles: claimed_profiles.clone(),
            protocols: vec![],
            namespaces: Default::default(),
            receive_events: true,
            receive_signals: false,
            rate_limited: false,
            requested_scopes: vec![],
            registration_epoch: registration_epoch.clone(),
            webhook_signature_policy,
            manifest: AppletRegistrationManifest {
                claimed_profiles,
                limits: Default::default(),
                ghost_policy: Default::default(),
                delegation_policy: Default::default(),
                e2ee_policy: Default::default(),
                widget,
                command_catalog: Some(catalog.clone()),
                registration_epoch_evidence: AppletRegistrationEpochEvidence {
                    did: Did::new("did:webvh:z6mkfixtureapplet:applet.example").unwrap(),
                    document_digest: Hash::new(format!("sha256:{}", "2".repeat(64))).unwrap(),
                    method_version_evidence: AppletDidMethodVersionEvidence::versioned(
                        "did:webvh",
                        Some("1-QmFixture".into()),
                        None,
                    )
                    .unwrap(),
                    accepted_signing_keys: vec![AppletAcceptedSigningKeyEvidence {
                        key_ref: "did:webvh:z6mkfixtureapplet:applet.example#key-1".into(),
                        public_key_digest: Hash::new(format!("sha256:{}", "3".repeat(64))).unwrap(),
                    }],
                },
            },
            proof: DetachedProof {
                verification_method: DidUrl::new(
                    "did:webvh:z6mkfixtureapplet:applet.example#key-1",
                )
                .unwrap(),
                created_at: now,
                domain: None,
                audience: None,
                signature: arkret_canonical::base64url_encode([8u8; 64]),
            },
        };
        let surface = AppletPublicBotSurfaceValue {
            applet_id,
            service_id,
            registration_event_id,
            registration_epoch,
            profile: AppletPublicBotSurfaceProfile {
                display_name: "HelperBot".into(),
                avatar_blob_ref: None,
            },
            widget_commands_allowed: widget_allowed,
            allowed_command_keys: catalog.allowed_command_keys(widget_allowed),
        };
        VerifiedBotCommandProviderInput {
            bot_actor_id,
            surface,
            registration,
        }
    }

    #[test]
    fn disambiguates_colliding_providers_and_enforces_mls_reachability() {
        let realm = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [5; 32],
        ));
        let p1 = sample_provider(&realm, 1, 11, true, true);
        let p2 = sample_provider(&realm, 2, 22, false, true);

        let mut mls_members = BTreeSet::new();
        mls_members.insert(p1.bot_actor_id.clone());
        mls_members.insert(p2.bot_actor_id.clone());

        let entries = resolve_applet_commands_for_context(
            &realm,
            AppletCommandContext::Composer,
            &[p1.clone(), p2.clone()],
            Some(&mls_members),
        );
        assert_eq!(entries.len(), 2);
        assert!(entries[0].requires_provider_disambiguation);
        assert!(entries[1].requires_provider_disambiguation);
        assert_ne!(entries[0].provider_label, entries[1].provider_label);
        assert!(entries[0].bot_message_reachable);
        assert!(!entries[1].bot_message_reachable);

        let prepared =
            prepare_bot_message_command(&entries[0], &p1.surface, "HelperBot", None).unwrap();
        assert_eq!(prepared.reply_to_id, None);
        assert!(
            prepare_bot_message_command(&entries[1], &p2.surface, "HelperBot", None).is_err(),
            "non-E2EE Bot must be rejected in an active MLS Realm"
        );
    }

    #[test]
    fn widget_launch_aborts_on_message_toctou_drift_or_widget_fence() {
        let realm = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [6; 32],
        ));
        let provider = sample_provider(&realm, 3, 33, true, true);
        let entries = resolve_applet_commands_for_context(
            &realm,
            AppletCommandContext::Message,
            std::slice::from_ref(&provider),
            None,
        );
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert!(entry.requires_pre_load_disclosure);

        let strand_id = StrandId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [41; 32],
        ));
        let carrier_event_id =
            EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [42; 32]);
        let drifted_event_id =
            EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [43; 32]);
        let frozen_msg = AppletFrozenMessageContext {
            strand_id,
            message_id: MessageId::from_event_id(&carrier_event_id),
            carrier_event_id: carrier_event_id.clone(),
            revision_commit_id: StreamCommitId::from_digest([44; 32]),
        };
        let args = vec![AppletCommandArgumentEntry::String {
            parameter_key: "summary".into(),
            string_value: "Investigate timeout".into(),
        }];

        let ok_launch = prepare_widget_command_launch(WidgetCommandLaunch {
            realm_id: &realm,
            entry,
            latest_surface: &provider.surface,
            registration: &provider.registration,
            frozen_strand_context: None,
            frozen_message_context: Some(frozen_msg.clone()),
            current_message_carrier: Some((&carrier_event_id, false)),
            arguments: args.clone(),
        })
        .unwrap();
        assert!(ok_launch.requires_pre_load_disclosure);

        assert!(
            prepare_widget_command_launch(WidgetCommandLaunch {
                realm_id: &realm,
                entry,
                latest_surface: &provider.surface,
                registration: &provider.registration,
                frozen_strand_context: None,
                frozen_message_context: Some(frozen_msg.clone()),
                current_message_carrier: Some((&drifted_event_id, false)),
                arguments: args.clone(),
            })
            .is_err(),
            "message carrier revision drift must abort widget launch"
        );

        let mut fenced_surface = provider.surface.clone();
        fenced_surface.widget_commands_allowed = false;
        fenced_surface.allowed_command_keys = vec!["ping".into()];
        assert!(
            prepare_widget_command_launch(WidgetCommandLaunch {
                realm_id: &realm,
                entry,
                latest_surface: &fenced_surface,
                registration: &provider.registration,
                frozen_strand_context: None,
                frozen_message_context: Some(frozen_msg),
                current_message_carrier: Some((&carrier_event_id, false)),
                arguments: args,
            })
            .is_err(),
            "revoke_widget_only fence must abort widget command launch"
        );
    }
}
