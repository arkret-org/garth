# Building a client on garth

Garth provides a deliberately small boundary around the Arkret SDK. A host
supplies an `AuthorityTransport` and storage, then owns application projection,
credentials, cryptographic key material, and platform lifecycle.

## 1. Construct the authority client

`arkret_http_client::Client` already implements `AuthorityTransport`:

```rust
use garth::AuthorityClient;

let client = AuthorityClient::new(http_client);
```

Alternative transports implement the authority operations in `AuthorityTransport`. These include submit, self-submit, scan, authority bundle reads, authority handoff installation and exact snapshot reads.

## 2. Submit through the current authority

Construct `QueuedSubmission` from an SDK `AuthoritySubmitRequestBody`. The
constructor validates the producer Event or MLS commit submission and records
its stable Event ID. Calling `client.submit(...)` validates the
server outcome before changing the local state to `Committed` or `Rejected`.

Only a returned `StreamCommit` establishes finality. A producer Event carries
no ordering pointer of its own.

## 3. Build a Realm replica

Create `RealmReplica` with the Realm ID. Install a verified current-authority
bundle, then a signed `RealmStateSnapshot`. The snapshot supplies one visible
head per independent stream. For every Realm or Sidecar stream, issue
a `StreamScanRequestBody` starting at that stream's head and pass the validated
result to `apply_verified_scan`. Install the signed current cut with `install_verified_current_snapshot_heads` before scanning.

Do not merge positions across streams. Positions are meaningful only within
their `StreamRef`.

## 4. Consume account aggregate delivery

The `account_sync` module reexports the current account-subscribe DTOs. Its
cursor checkpoints aggregate delivery; it does not confer stream finality.
Timeline items retain their own committed stream coordinates.

Implement `ClientProjector` and hand it to `AccountRunner::run`. The runner
re-acquires an authenticated transport through your `TransportProvider` on
every restart, fans each delivered frame into an ordered `ClientEvent` batch
with `account_frame_to_client_events`, awaits your projector, and only then
persists the cursor. A projector error stops the loop without advancing the
cursor, so the unit is redelivered.

`ClientEvent::Committed` carries a `CommittedDelta` with the exact
`StreamRef` and `stream_position` the Station assigned. Index on that.
`RealmProjectionState` keeps one independent tail per visible stream and
refuses a gap on any one of them; it never builds a Realm-wide sequence.

`RunOptions` carries the reconnect cadence, `RunEvent` reports every lifecycle
transition, and `SyncLoopControl::cancel` stops the loop explicitly. An
`unauthorized` outcome is routed to `TransportProvider::recover_unauthorized`
before the loop gives up; an expired cursor clears the checkpoint and resumes
from catch-up.

## 4b. Queue producer submissions durably

`OutboundEngine` is the durable side of authoring. `enqueue` records a frozen
`QueuedSubmission`; `submit_next` claims the oldest due item, marks it
`Forwarding`, and records the authority outcome as `Committed` (with its
`StreamCommit`) or `Rejected` (with its reason code). A retryable transport
fault requeues the same frozen bytes behind a spec backoff delay; a protocol
violation fails the item instead of looping. An item that is already in flight
cannot be withdrawn, because its outcome is still authoritative.

## 5. Persist minimal client state

Implement `CursorStore` and `EventCacheStore`, or use `MemoryStore`. Native
hosts may use `FileStore` for non-secret cursor and committed-Event metadata.
Credentials and encryption/signing keys remain in a platform secure store and
must not be written to `FileStore`.

`CursorScope::CommitStream` keeps every authority stream checkpoint separate.
`CursorScope::Account` and `CursorScope::DeviceMessages` cover aggregate and
device-message delivery.

## 6. Author Events and coordinate recovery

For any finalized unsigned `AuthoredEvent`, use
`event_authoring::EventAuthoringSession::new(event).sign_with(host_signer)`.
The signer may attach a proof but cannot replace the finalized bytes or Event
identity. `event_authoring::event_submission` freezes the signed Event for the
existing durable outbound engine. Encryption, key access and product-specific
authorization remain host adapters.

For message-specific preparation, finalize a content-bound `AuthoredEvent`, then call `author_message` with the
host signer. Garth attaches the producer proof and returns the exact
`MessageSubmitRequestBody`; `queue_authored_message` freezes it for authority
submission and byte-identical retry.

`SecurityTransactionEngine` persists only canonical public requests and an
opaque reference to host-held secret material. A completed PCR recovery is
accepted only when the completion attestation names distinct consecutive
commits in the same PCR Realm stream. The engine clears staged material only
after observing a terminal authoritative resource.

## 7. Install and persist MLS state

The host installs accepted full Event/Commit originals through the SDK MLS
provider and owns its device secrets, durable checkpoints and consume journal.
Garth supplies the shared admission checks and checkpoint installation port;
it does not maintain a second provider installation queue.

`mls::checkpoint` owns the encrypted v1 local envelope without linking an MLS
provider. The host obtains its checkpoint secret and restores the SDK provider.
`mls::checkpoint_port::install_checkpoint` stages a scope-keyed install through
`MlsCheckpointPort`, waits for its durability, then asks the staged guard to
publish. The guard must release store borrows before awaiting, fence session
replacement at publication, and keep pending consume intents out of delivery
until the checkpoint/consume tuple is durable. Cancellation retains the exact
tuple for recovery rather than erasing an already durable consume obligation.
The host may recover an unpublished checkpoint on restart. A canonical effective scope names the single current checkpoint. Validate its group
before use. Archive historical states separately by scope, group and epoch.
A replaced group cannot regain current status through a historical read.

A Welcome arrives as a producer-signed `MlsWelcomeDelivery` alongside its
accepted Commit, never as an Event. Check the endpoint and accepted Commit using `admit_welcome`. Verify the
original producer signature and use `verify_welcome_claim` with the authenticated
claim authority and local key package before provider admission. Persist the
signed consume intent with the durable checkpoint.

`installed_mls_epoch` reports three distinct answers: installed at an epoch, an
authoritative "no accepted genesis" (so this scope is still plaintext), and
"not delivered yet". Never collapse the last two. `MlsRuntimeStatus` maps the
client-side failure taxonomy onto user-facing readiness.

`MlsKeyPackageInventoryStore` persists what this endpoint published and
`key_package_deficit` says how many fresh single-use packages to publish.
KeyPackages ride their own dedicated ledger, not a commit stream.

`verify_series_chain` walks a key-backup series back to genesis before a
restore trusts the tail, and `select_active_series_tail_for_recipient_method`
picks the envelope the local recovery path can actually open.
`should_force_epoch_advance` is the shared self-preservation commit policy.

## 8. Run transient transports

Session issue and refresh methods take a `HostClock`, normally `SystemClock`.
They sample it again after the Account Authority exchange before validating
and installing the returned credential. A timestamp captured before an async
request cannot validate the new grant's `not_before` or expiry. During Agent
rotation the outgoing observation is validated before the exchange, and the
successor is validated at response time; a successful exchange may outlive the
old grant. Exact outcome, holder, scope, successor and installation fences
still apply. Deterministic tests must advance their host clock across transport
completion and include genuinely future and expired response credentials.

`SignalReceiver` verifies the Station delivery authority and sender proof
before host decryption, validates the plaintext binding, and enforces sequence
high-water state. An accepted outcome carries the verified
`SignalSequenceDomain` alongside the plaintext, so downstream projections key
on the same sender/endpoint/scope the sequence was enforced against.
`MessageStreamProjection` consumes that to build transient `ak.message.stream`
previews; they are never durable and never touch a commit stream. `WebSocketSocket` and `WebSocketConnector` keep platform
socket I/O and fresh DPoP signing outside the runtime-neutral core; the
selected binding and close-code vocabulary come from the SDK.

### Renew a call without reopening revoked tracks

Keep one `call_media_lease::MediaLeases` per authenticated store and one
`call_media_lease::MediaLeg` per dial. Share the same leg with the
watchdog and the credential renewal task. Feed live lease frames to
`MediaLeases::observe` with the authenticated device session and both host
clocks. Never persist or replay these frames. Read the grant using
`MediaCut::expected_join` set to the leg's exact Join commit.

1. Call `MediaLeg::admit` before starting preconfigured capture. A missing
   grant or an uncovered requested track prevents startup.
2. During the call, execute each `LeaseEffect` from `MediaLeg::observe`.
   `Stop` identifies only the tracks to turn off. Close the transport if a
   requested stop fails. `Keep` never asks the host to start capture.
3. Resolve a `call_recovery::CallMediaEpochCut` from one verified snapshot.
   Retain the epoch barrier and accumulated exclusions through retries.
   For a pending refresh, use `PendingRefresh::decide` with the exact
   synchronized Join and its own grant. While waiting, keep the pending
   credentials without submitting a second Join.
4. For an in-place update, execute the effects from `adopt_verified` before
   refreshing the transport. Recheck the grant after the asynchronous update.
   For a reconnect, keep the replacement muted until the accepted cut and
   lease have been checked again. Use `permitted_tracks` to limit publication
   to the current grant and local intent. Keep screen sharing off until the
   user explicitly starts it again.
5. Retire the leg on hangup, redial or session replacement. A delayed
   credential response cannot reactivate that leg.

The tests in `src/call_media_lease.rs` cover all 64 grant transitions.
Inkson executes the effects in `src/views/call/media.rs`.

## Platform notes

- Native Rust hosts normally use `NativeExecutor` and a durable store.
- Browser hosts implement storage with IndexedDB and may use `WasmExecutor`.
- Swift and Kotlin shells should expose a small Rust-owned command facade;
  async Rust traits are not a stable foreign-language ABI.

## 9. Consume current cuts and recover historical tails

`current_ingest` validates typed current rows and their cross-row subjects,
then decodes committed Event batches for the existing `ClientProjector` seam.
SDK models and reducers remain the protocol owners; the projector owns the
host's durable index, notification and UI state.

`history_recovery` drives bounded snapshot-anchored windows and live replay
through `OwnStationStateClient`. A limited preview never becomes a durable
historical prefix. A durable cursor is restored from its exact original,
while a current-head bootstrap establishes current state without inventing
historical rows. Hosts commit the returned admitted pages before moving cursors.

`historical_agent_keys` resolves only accepted Event coordinates through a
`HistoricalAgentKeyPort`. It keeps recipient AccountId, receiver Station,
actual Agent ActorId, signer method and historical target separate from current
key inventory. The host stores results only if the captured session is still
current. `mls::membership` reconciles typed roster hints with accepted host
facts; a roster hint does not authorize a membership-changing Commit.

### Private Sidecar creation and replay

Use `sidecar_query::project_directory` to discover the controller's private
Realm for a project. Pass the active account to `sidecar_query::get`. The
view identifies the private Realm and main discussion. Access also requires
current audience evidence and, for MLS, admission of this device.

1. Sign `sidecar_founding::create_intent` and pass its final Event to
   `main_intent`. Sign both members under the genesis suite. The private main
   discussion has one primary discussion track. Localize its title in the UI.
2. Run `check_frozen`, verify the device proofs and durably flush the two
   originals and the idempotency key before `submit`. Supply a live session
   predicate. On an uncertain result retain the entry. On
   `FoundingOutcome::ReviewProtection` retire that entry and ask the
   controller to review the existing protection mode.
3. Submit `initial_context` only for an unattached source. Refresh the signed
   head and the complete admitted private stream before preparing a request.
   `sidecar_send` binds the source, recipients and audience to the original
   request. Recheck the frozen selection before replaying any pending write.

For reads, use `sidecar_exchange::history_prefix` on authenticated rows.
`rebuild` requires the exact signed cut from genesis through its head.
Implement `ExchangeEvidence` with historical sender verification and MLS
state for one device. A missing historical key defers the fold. Submit
controller closes returned by the fold through durable authoring. A response
requesting completion alone cannot close the exchange.

The runtime consumes `sidecar_exchange::runtime` after verifying its own
admission and the original Event. Persist the canonical request mapping
before dispatch. The controller uses `timeline::echoes` and `timeline::merge`
only in the selected source discussion. Missing anchors withhold their
groups. Private rows never authorize other anchors.

### Switching a private group to solo and back

On an explicit owner action, pass a fresh controller view to
`sidecar_solo::begin` and persist the signed operation before sending it.
Keep the accepted audience revision as a lower bound for later reads.
On restart, drain outstanding originals and read the current view again.

Use `sidecar_roster::sidecar_repair_plan` with the `public-mls-history`
feature and the verified private checkpoint at the signed MLS head. In solo
mode, supply only verified active owner devices. Remove obsolete leaves or
refresh the binding with an UpdatePath. Skip additions even if an owner
device has yet to join. Reopen the durable checkpoint and verify the head
after acceptance. Pass its accepted binding to `sidecar_solo::confirmation`.
Keep writes frozen until the confirmed view, private history and checkpoint
agree. Use `matches_confirmation` to exclude earlier solo cycles.

For an explicit return to the project, load a `sidecar_resume::Review`.
Display its full participant list and protection mode. On owner approval
call `confirm` with the same review. A changed proposal requires a fresh
review. Use `status` after acceptance and verify the local checkpoint and
recipient readiness before allowing collaboration.

### Owned Agent keys

Load the controller's directory with `agent_runtime::owned_agents`. Apply a
complete refresh with `replace_agent_directory` and fetch details through
`controller_view`. For chat, calls and Sidecar, resolve the target with
`current_owned_agent_endpoint`. Only a missing Agent can fall back to
ordinary device routing. Propagate authorization and transport failures.
Never select a runtime by its position in the authorization list.

For owned Agent keys, collect an explicit set of permissions for each new
key. Expand the selection with `agent_scope::requested_scope_for_presets`.
Pass the selected scope, authenticated controller, current KeyState and time
to `agent_runtime::verify_imported_agent_claim`. The host supplies the device
proposal for `runtime_subject`. Retain the `PendingRuntimeKey` returned by
`VerifiedAgentKeyClaim::candidate` and export only its `request()`. Discard
the pending exchange and its response whenever the selection or session changes.

Enable confirmation only after `PendingRuntimeKey::review_response` succeeds.
On confirmation, refresh the reviewed Station state with `refresh_reviewed_state`
and call `ReviewedRuntimeKey::proof_for_issuance` before asking the device
to countersign. Recheck the active session before signing or publishing.
Pass the issued certificate to `ReviewedRuntimeKey::finish` and submit the
resulting intent with the original claim through the durable authoring path.

Use `runtime_scope` for the current signed ceiling. Membership, grants and
participation still govern actual access. The birth request cannot restore
lost permissions. For the same key use `prepare_reconfirmation`, collect the
proof for its subject and prior generation, then call `finish`. Use
`revoke_runtime_key` to draft a revocation of a listed key.

Run `python scripts/check_layering.py --inkson-root ../inkson` in a sibling
workspace to check the dependency closure and concrete consumer wiring.
`tests/host_ports.rs` runs the same checkpoint and Event-signing inputs on
native and wasm; the browser host adapter is exercised by Inkson's
`wasm_host_ports` integration target with `spec-conformance` enabled.
