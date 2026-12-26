# Garth capability migration

This audit records where every application-facing runtime capability lives
after the authority-commit migration, and why each removed mechanism is gone.

Every row below names the module that implements the capability and the
behavior test that proves it. A row is only marked present when the named
symbol exists in `src/` on a module path reachable from the crate root; a file
that exists on disk without a `mod` declaration reaching it is not an
implementation.

## Capability → implementation → behavioral evidence

| Capability | Implementation | Behavioral evidence |
|---|---|---|
| Governance-authority submit, per-stream scan, committed resolve, current authority bundle and planned handoff | `src/authority.rs` — `AuthorityClient`, `AuthorityTransport` | every response is validated against its own request before it is returned; a handoff response that changed the installed handoff is refused |
| Independent Realm and Sidecar replicas over signed snapshots and separately verified tails | `src/replica.rs` — `RealmReplica`, `StreamReplica` | a tail that does not resume exactly after the installed head is refused; a snapshot without sorted independent stream heads is refused |
| Host-facing projection of committed deltas with no Realm-wide order | `src/projection.rs` — `ClientEvent`, `ClientProjector`, `CommittedDelta`, `RealmProjectionState` | `independent_streams_advance_without_a_shared_position`, `a_gap_on_one_stream_is_refused`, `a_commit_that_does_not_bind_its_event_is_refused` |
| Realm product projection fold, full replacement versus incremental overlay | `src/projection.rs` — `RealmProjectionFrame`, `reconcile_realm_projection` | `an_incremental_projection_frame_retains_omitted_state`, `a_full_projection_frame_replaces_cached_state` |
| Station-authored typed current, coverage and per-stream timeline cross-binding before host delivery | `src/projection.rs` — `validate_realm_entry_bindings` | `a_current_state_from_another_realm_is_refused_before_host_projection`, `current_and_complete_baseline_must_name_the_same_stream_heads`, `position_zero_timeline_window_has_no_snapshot_basis`, `historical_timeline_snapshot_generation_is_only_a_shape_claim` |
| Typed message decoding of the inbound message family | `src/projection.rs` — `InboundDecoder`, `DecodedMessage`, `DecodedInbound` | `decoder_parses_a_message_payload` |
| Aggregate frame fan-out into one ordered host batch | `src/projection.rs` — `account_frame_to_client_events`, `account_batch_to_client_events` | `an_account_frame_emits_context_then_per_stream_deltas` |
| Account notification current-row projection with recipient binding and segmented-baseline installation | `src/notification_projection.rs` — `NotificationProjection` | `upsert_replaces_and_remove_deletes_the_current_row`, `ordinary_row_for_another_recipient_is_rejected_atomically`, `an_incomplete_baseline_never_replaces_installed_rows`, `live_remove_during_baseline_is_not_resurrected_by_a_later_frozen_page` |
| Account aggregate subscription with durable cursor checkpointing, projection-before-checkpoint ordering, reconnect reset/resume and explicit cancellation | `src/subscription.rs` — `AccountSubscription`, `SubscriptionControl` | `cancellation_before_start_performs_no_network_call`, `reset_reconnect_clears_the_durable_cursor`, `reconnect_cursor_is_checkpointed_before_retry`, `failed_projection_never_advances_the_cursor` |
| Sync loop control: transport re-acquisition, spec backoff, lifecycle guard, observation and explicit cancellation | `src/run.rs` — `AccountRunner`, `TransportProvider`, `RunOptions`, `RunEvent`, `SyncLoopControl` | `cancellation_before_connect_performs_no_network_call`, `a_projected_batch_is_checkpointed_before_the_loop_continues`, `a_failing_projector_never_advances_the_cursor` |
| Unauthorized recovery and cursor reset inside the run loop | `src/run.rs` — `RunStopReason`, `RunErrorClass`, `classify_error` | `an_unrecoverable_authorization_failure_stops_the_loop`, `an_expired_cursor_resets_and_resumes_from_catchup` |
| Producer message authoring: content-bound `AuthoredEvent`, one local producer proof, `EventCommitSubmission` | `src/message_authoring.rs` | `authoring_attaches_one_producer_proof_and_freezes_submission`, `authoring_rejects_non_message_events_before_signing`, `queued_message_preserves_exact_canonical_event_bytes` |
| Durable producer-submission engine exposing queued / forwarding / committed / rejected | `src/outbound.rs` — `OutboundEngine`, `SendQueueStatus`, `OutboundEngineOutcome` | `an_accepted_submission_becomes_committed_with_its_commit`, `a_refused_submission_keeps_its_reason_code`, `a_transport_fault_requeues_the_same_item_with_a_delay`, `a_rejected_request_shape_fails_without_retrying` |
| Outbound withdrawal, duplicate refusal, terminal compaction and durable snapshot round trip | `src/outbound.rs` — `SendQueue`, `SendQueueSnapshot` | `an_in_flight_item_cannot_be_cancelled`, `a_queued_item_can_be_withdrawn_before_it_is_forwarded`, `the_same_event_is_never_queued_twice`, `terminal_items_are_compacted_only_after_the_cutoff`, `the_queue_snapshot_round_trips_through_serialization` |
| SecurityTransaction create/get/continue, byte-identical continuation replay, opaque staged-secret reference and terminal secret erasure | `src/security_transaction.rs` | same-stream adjacency, gap, cross-Realm and wrong-stream refusal tests |
| PCR recovery completion binding as two consecutive `CommittedEventRef` values in one PCR Realm stream | `src/security_transaction.rs` — `validate_recovery_commit_boundary` | recovery completion boundary tests |
| Session-grant issue/refresh, DPoP helpers, authenticated transport provider and secure grant persistence | `src/session/*` | 27 session tests cover login validation, refresh successor binding, DPoP continuity, single-flight refresh, cancellation recovery, cooldown, forced refresh, cache invalidation and secure persistence |
| Secure-key-store host seam and SDK key-store adapters | `src/store/keystore.rs` | key-store adapter tests, `tests/file_store_noop.rs` |
| Durable cursor and committed-Event cache, bounded dedupe and multi-handle native file-backed state | `src/store.rs`, `src/store/file.rs`, `src/store/seen_window.rs` | `memory_store_round_trips_opaque_cursor`, `memory_event_cache_is_idempotent`, `independent_handles_preserve_each_others_cursor_updates`, `independent_handle_observes_newly_committed_event`, `recent_event_window_is_bounded_and_survives_reopen` |
| Generic durable inbox seam and in-memory implementation | `src/store.rs` — `DurableInboxStore`, `MemoryInboxStore` | `durable_inbox_retries_then_acknowledges_one_delivery`, `durable_inbox_missing_delivery_mutations_are_noops` |
| Signal structural admission, delivered sender-key verification, host decryption, payload binding, sequence high-water and cursorless stream driving | `src/signal.rs` — `SignalReceiver` | heartbeat, drain/reconnect, unauthorized and clean-end tests |
| Typed authoring failure taxonomy and its recovery class | `src/message_authoring.rs` — `MessageAuthoringFailure`, `MessageAuthoringRecovery` | `a_stale_epoch_asks_for_re_encryption`, `a_transport_fault_leaves_the_commit_outcome_unknown`, `an_unavailable_dependency_is_retryable_but_a_refusal_is_not`, `a_plaintext_refusal_never_becomes_a_retry` |
| Transient `ak.message.stream` preview projection on the Signal rail | `src/signal_message_stream.rs` — `MessageStreamProjection` | `a_delta_before_any_keyframe_is_ignored`, `a_keyframe_then_contiguous_deltas_build_one_preview`, `a_delta_that_skips_a_sequence_is_ignored_rather_than_applied`, `a_second_stream_id_for_one_message_identity_forks_the_preview`, `an_abort_terminates_the_attempt`, `a_refused_authorization_fails_closed`, `a_stale_preview_is_marked_then_expired` |
| Raw WebSocket host seam, fresh-grant/fresh-proof connector boundary and advertised binding selection | `src/websocket/socket.rs`, `src/websocket/mod.rs` | raw inbound classification, typed close forwarding and fresh proof-input separation tests |
| Authenticated WebSocket connection pump over current SDK frames | `src/websocket/connection.rs`, `src/websocket/shared.rs` — `WebSocketConnection`, `WebSocketChannelState` | `handshake_sends_authenticate_only_after_challenge`, `data_and_control_frames_are_isolated_by_channel`, `ping_queues_pong_without_advancing_a_durable_cursor`, `binary_and_oversized_messages_close_with_registered_codes`, `reauth_requires_fresh_host_inputs` |
| Authenticated service-route resolution, DID-current-document refresh, describe binding validation and durable cache | `src/service_route.rs`, `src/service_route_material.rs` | endpoint refresh, ambiguity rejection and cache expiry tests |
| Direct Conversation current-resolution action mapping | `src/direct_conversation.rs` | module-local behavior tests |
| Account handoff and identity-creation orchestration over the current two-Event creation carrier | `src/account_handoff.rs` | module-local behavior tests |
| Actor-profile resolution cache and Agent participation admission gates | `src/actor_profile_directory.rs`, `src/runtime_journey.rs` | module-local behavior tests |
| Durable HLC allocation for producer signing | `src/stamp/mod.rs` | monotonic allocation and durable floor tests |
| Encrypted local checkpoints and host-owned installation barriers | `src/mls/checkpoint.rs`, `src/mls/checkpoint_port.rs` | `persist_restore_round_trip_recovers_state_bytes`, `a_wrong_secret_or_a_rewritten_epoch_fails_the_aead`, `an_envelope_below_the_epoch_floor_is_refused`; host durability and consume tests remain in Inkson `src/mls/runtime/artifact_consumer.rs` |
| Welcome delivery admission for one local endpoint | `src/mls/welcome_admission.rs` — `admit_welcome`, `LocalMlsEndpoint` | `a_welcome_for_another_device_is_refused`, `a_welcome_that_does_not_bind_the_accepted_commit_is_refused`, `a_welcome_outside_its_realm_scope_is_refused`, `the_welcome_id_is_the_deduplication_key` |
| MLS runtime status and the installed-epoch read | `src/mls/status.rs` — `MlsRuntimeStatus`, `InstalledMlsEpoch` | `an_undelivered_answer_never_masquerades_as_no_genesis`, `a_missing_device_secret_is_reported_as_its_own_status`, `a_pending_encryption_transition_never_reads_as_ready` |
| KeyPackage inventory maintenance bound to one endpoint | `src/mls/key_package.rs` — `MlsKeyPackageInventoryStore`, `key_package_deficit` | `an_inventory_round_trips_through_the_secure_store`, `an_inventory_for_another_endpoint_is_never_stored`, `a_foreign_stored_inventory_is_refused_on_load`, `expired_and_consumed_packages_do_not_count_toward_the_low_water_mark` |
| Key-backup series chain verification back to genesis | `src/mls/backup_series.rs` — `verify_series_chain` | `a_complete_chain_verifies_back_to_genesis`, `a_withheld_intermediate_envelope_fails_closed`, `a_forged_supersedes_digest_fails_closed`, `a_mislinked_predecessor_fails_closed`, `a_duplicate_sequence_number_fails_closed` |
| Active-series backup selection and recovery-path prompting | `src/mls/backup_selection.rs` | `an_absent_active_series_pointer_selects_nothing`, `a_backup_outside_the_active_series_is_never_selected`, `the_passphrase_and_recovery_key_envelopes_are_selected_separately`, `a_recovery_prompt_needs_an_authoritative_negative_answer` |
| MLS epoch self-preservation policy | `src/mls/self_preservation.rs` — `should_force_epoch_advance` | `a_pending_commit_suppresses_a_new_self_preservation_commit`, `clock_skew_never_reads_as_overdue`, `the_message_count_trigger_is_independent_of_epoch_age`, `a_jitter_slot_opens_within_the_full_window` |
| A compiling network-free `examples/minimal-client.rs` | `examples/minimal-client.rs` | `cargo check --example minimal-client --all-features` |

## Downstream host boundaries (2026-10-15)

The earlier 171-symbol inventory described the old authority-commit transition;
it is no longer a description of the current Inkson source. The retained
removal table above explains historical protocol retirements. Current host
convergence is checked at real production callers:

| Shared engine | Inkson host boundary |
|---|---|
| `event_authoring::EventAuthoringSession`, `event_submission`, `OutboundEngine` | `event_submit` supplies the signer, product authorization and durable queue adapter; `app::runtime_adapter` captures the host runtime context. |
| `mls::checkpoint`, `mls::checkpoint_port`, `mls::accepted_artifact` | SDK provider restore and device-secret access remain in the host; accepted transition and Welcome installation enter the shared staged durability engine. |
| `current_ingest`, `history_recovery`, `OwnStationReplica`, `ClientProjector` | Local current/history transactions, view wakeups and session cancellation remain host adapters. |
| `historical_agent_keys` | The host supplies accepted candidates and an account/session-fenced cache; shared resolution never substitutes current keys. |
| `mls::membership` | Raw host operation records and Session/SyncSignal wakeups remain in Inkson. |
| `SignalReceiver` | Product moderation, calls, Typing and display projections remain host adapters; no view helper is required by the receive engine. |

The unused `WelcomeApplyOutcome` and the duplicate host accepted-artifact
parser were removed. The old RHRK, Seal and merged-stream surfaces remain
retired; the new helpers consume the SDK's current snapshot and per-stream
contracts.

`cargo xtask check-layering --inkson-root ../inkson` checks the native
and wasm normal dependency closure for OpenMLS/Dioxus leakage and verifies
actual host call sites. `tests/host_ports.rs` supplies portable behavioral
vectors. Runtime success is recorded by the owning task's execution evidence,
not inferred from the existence of a module or test.

## Self-check

Two checks are run against this document rather than trusted from it.

- Module reachability: every `.rs` file under `src/` must be reachable from the
  crate root along `mod` declarations, including `#[path]` ones. A file that
  compiles nowhere implements nothing, and a green `cargo check` does not
  detect it, because an unreachable file is never compiled.
- Forbidden-term scan: `Seal`, `Cell`, `CBS`, `ControlProposal`, `Bottom`,
  `frontier`, `lattice`, `sequenced_state`, `or_set`, `causal_register`,
  `authority_revision`, `RHRK`, `history_secret`, `exporter`, `policy_root`,
  `encryption_floor`, `encryption_profile`, `Welcome Event`, `Retired`,
  `Legacy` and `Deprecated` must not appear in the crate. `hpke_seal`,
  `OnceCell`/`RefCell` and the RFC 9420 MLS exporter are the ordinary-English
  and standards exceptions.
