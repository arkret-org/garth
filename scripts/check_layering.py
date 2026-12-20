#!/usr/bin/env python3
"""Check the production dependency closure and the concrete Inkson adapters."""

import argparse
import re
import subprocess
import tomllib
from pathlib import Path


def forbidden(name):
    return name == "arkret" or name.startswith(("glory", "sapid", "dioxus", "inkson"))


def check_manifest(manifest):
    # Check optional and platform-specific declarations even when inactive.
    shared = manifest.get("workspace", {}).get("dependencies", {})
    for table in [manifest, *manifest.get("target", {}).values()]:
        for alias, spec in table.get("dependencies", {}).items():
            if isinstance(spec, dict) and spec.get("workspace"):
                spec = shared[alias]
            name = spec.get("package", alias) if isinstance(spec, dict) else alias
            if forbidden(name):
                raise SystemExit(f"Forbidden Garth dependency: {alias} ({name})")


def check_tree(output, target, history):
    packages = set(re.findall(r"^([\w-]+) v\S+", output, re.M))
    if "garth" not in packages:
        raise SystemExit(f"{target}: missing Garth root in Cargo tree")
    unexpected = sorted(name for name in packages if forbidden(name)
                        or (not history and name.startswith("openmls")))
    if unexpected:
        raise SystemExit(f"{target}: forbidden production dependencies: {unexpected}")
    if history and "arkret-mls" not in packages:
        raise SystemExit(f"{target}: missing public MLS history verifier")


def check_host(host):
    # Check new modules too, so moving an SDK call to a helper cannot bypass the gate.
    roster = re.compile(
        r"\b(?:struct\s+RosterHistoryTask|enum\s+RosterHistoryPhase)\b"
        r"|\b(?:self_mls_roster_authority|verify_frozen_member_roster_prefix|install_verified_member_roster_bindings|verify_installation_add_origins)\s*\("
    )
    configuration = re.compile(
        r"\b(?:applet_configuration_submit|applet_bot_command_prepare|classify_preview_error_priority)\b"
        r"|\bstruct\s+ConfigurationRecord\b|ak\.self\.applet\.bot\.command\.prepare\.v1"
    )
    agent_query = re.compile(
        r"(?:\.|::)\s*agent_(?:get|list|page|page_after|participation_get)\s*\("
        r"|\bfn\s+(?:agent_projection_runtime_state|key_state_runtime_state|"
        r"active_agents_only|current_owned_agent_endpoint|replace_agent_directory)\s*\("
    )
    private_exchange = re.compile(
        r"(?:\.|::)\s*sidecar_(?:get|list|page|ensure)\s*\("
        r"|\bfn\s+(?:submit_frozen_sidecar_ensure|interleave_private_timeline_rows|"
        r"build_solo_begin_operation|sidecar_repair_plan|solo_history|after_parents|accept_control|accept_response|sidecar_plaintext_message_intent)\s*\("
        r"|\b(?:SidecarSoloBeginPayload|event_spec\s*::\s*(?:SidecarSoloBegin|SidecarContextAttach)|enum\s+SidecarRepairPlan)\b"
        r"|\bstruct\s+(?:PrivateSendAccess|PendingSidecarSubmission)\b"
        r"|\bcompletion_requested\s*[:=]"
    )
    for path in (host / "src").rglob("*.rs"):
        code = re.sub(r"//.*|/\*[\s\S]*?\*/", "", path.read_text(encoding="utf-8"))
        if roster.search(code):
            raise SystemExit(f"host bypasses shared roster history: {path.relative_to(host).as_posix()}")
        if configuration.search(code):
            raise SystemExit(f"host bypasses shared Applet decisions: {path.relative_to(host).as_posix()}")
        if private_exchange.search(code):
            raise SystemExit(f"host bypasses shared Sidecar decisions: {path.relative_to(host).as_posix()}")
        if (path.relative_to(host).as_posix() != "src/bin/inkson-wire/operation_fixture.rs"
                and re.search(r"\b(?:event_spec\s*::\s*AgentParticipationSet|AgentParticipationSetPayload)\b", code)):
            raise SystemExit(f"host constructs private Agent participation: {path.relative_to(host).as_posix()}")
        if (path.relative_to(host).as_posix() != "src/bin/inkson-wire/operation_fixture.rs"
                and re.search(r"\bbuild_agent_(?:pause|resume|deactivate)_intent\b", code)):
            raise SystemExit(f"host constructs Agent lifecycle transition: {path.relative_to(host).as_posix()}")
        if agent_query.search(code):
            raise SystemExit(f"host bypasses the owned Agent query: {path.relative_to(host).as_posix()}")
    checks = {
        "src/app/bootstrap.rs": r"\.\s*accepted_count\b",
        "src/call_media_lease.rs": r"\bstatic\s+(?:mut\s+)?LIVE\b|\bstruct\s+LiveLease\b",
        "src/runtime/session.rs": r"\bstruct\s+SessionCoordinatorState\b|\bfn\s+(?:invalidate_if_generation|refresh)\s*\(",
        "src/transport/media.rs": r"\bfn\s+(?:capture_key|active_capture_segments|capture_segment_is_stopped|call_capture_source)\s*\(",
        "src/views/call/projection.rs": r"\b(?:CallRecordingArtifactCurrentValue|CallTranscriptArtifactCurrentValue)\b",
        "src/views/call/media.rs": (
            r"call_media_lease::current\s*\(|struct\s+(?:CallMediaEpochCut|EpochBarrier)"
            r"|\b\w+\.(audio|video|screen)\s*&&\s*!\s*\w+\.\1\b"
            r"|fn\s+collect_roster_endpoint_exclusions"
        ),
        "src/views/call/types.rs": r"\bstruct\s+CaptureState\b",
        "src/event_submit.rs": r"(?:dioxus|glory|sapid)::|crate::app::|fn from_current_session|fn event_submission",
        "src/event_submit/metadata.rs": r"crate::views::",
        "src/identity/metadata.rs": r"crate::views::",
        "src/state/projection/sync.rs": r"crate::views::",
        "src/signal_receive_engine.rs": r"crate::views::",
        "src/mls/runtime/artifact_consumer.rs": r"enum MlsInstallOutcome",
    }
    checks["src/views/agents/model.rs"] = r"\bfn\s+(?:requested_scope_for_presets|service_actions_for_presets|content_actions_for_presets)\b"
    checks["src/views/agents/admin/model.rs"] = r"\bfn\s+requested_scope_matches_\w+|\.requested_scope\b"
    for module in ("admin.rs", "admin/controller.rs", "admin/key_auth.rs", "admin/confirmation.rs",
                   "admin/controller/refresh_agents.rs", "admin/controller/reconcile_completed_provision.rs",
                   "admin/sessions.rs", "admin/runtime_keys.rs"):
        checks["src/views/agents/" + module] = (
            r"\b(?:build_agent_key_(?:authorize|revoke)_intent|verify_agent_runtime_key_claim|EndpointCapabilityCandidateProof|issuer_signing_input)\b"
            r"|\b(?:AgentKeyAuthorizePayload|AgentKeyRevokePayload|EndpointAgentCandidate|AgentKeySupersession)\s*\{"
            r"|\bagent_key_scope\s*:\s*\w+\.requested_scope\b"
        )
    for relative, pattern in checks.items():
        if re.search(pattern, (host / relative).read_text(encoding="utf-8")):
            raise SystemExit(f"host layering regression: {relative}")
    required = {
        "src/call_media_lease.rs": "garth::call_media_lease",
        "src/runtime/session.rs": "garth::session::SessionCoordinator",
        "src/transport/media.rs": "garth::call_capture",
        "src/views/call/projection.rs": "garth::call_capture::project_capture",
        "src/views/call/media.rs": (
            "call_media_lease::current_bound",
            "garth::call_recovery::",
            "CallMediaEpochCut::resolve",
            "CoreMediaLeg::new",
            "permitted_tracks(",
        ),
        "src/event_submit.rs": "garth::event_authoring::EventAuthoringSession",
        "src/event_submit/ensure_device_authoring_fence.rs": "garth::sidecar_solo::retained_transition(",
        "src/app/bootstrap.rs": "garth::mls::key_package::accepted_key_package_refs(",
        "src/views/chat/right_panel.rs": "garth::sidecar_founding::context_attachment(",
        "src/mls/runtime/artifact_consumer.rs": "garth::mls::checkpoint_port::install_checkpoint",
        "src/realm_events_engine.rs": "garth::current_ingest::",
        "src/state/realm_membership.rs": "garth::mls::membership::admission_joined_members",
        "src/identity/agent_participation.rs": "garth::agent_participation::get(",
        "src/transport/account/conversations.rs": "garth::agent_participation::apply(",
        "src/sidecar_fold.rs": "garth::sidecar_exchange::rebuild(",
        "src/state/sidecar_commits.rs": "garth::sidecar_exchange::history_prefix(",
        "src/realm_events_engine/own_live.rs": "garth::sidecar_query::project_directory(",
        "src/views/chat/model/operations.rs": "garth::sidecar_send::plaintext_intent(",
        "src/views/chat/mod.rs": (
            "garth::sidecar_founding::create_intent(",
            "garth::sidecar_founding::main_intent(",
            "garth::sidecar_founding::check_frozen(",
            "garth::sidecar_founding::submit(",
            "garth::sidecar_exchange::timeline::merge(",
            "garth::sidecar_send::request_context(",
        ),
        "src/views/agents/model.rs": "garth::agent_scope::",
        "src/views/agents/admin/model.rs": "garth::agent_runtime::runtime_scope(",
        "src/views/agents/admin/runtime_keys.rs": "verify_imported_agent_claim(",
        "src/views/agents/admin/controller.rs": (
            "garth::agent_runtime::controller_view(",
            "garth::agent_runtime::ReviewedRuntimeKey",
        ),
        "src/views/agents/admin/controller/refresh_agents.rs": (
            "garth::agent_runtime::owned_agents(",
            "garth::agent_runtime::prepare_lifecycle_change(",
        ),
        "src/views/agents/admin/controller/reconcile_completed_provision.rs": (
            "garth::agent_runtime::refresh_reviewed_state(",
            ".proof_for_issuance(",
            "reviewed.finish(",
            "garth::agent_runtime::revoke_runtime_key(",
        ),
        "src/mls/sidecar_bootstrap.rs": (
            "garth::agent_runtime::current_owned_agent_endpoint(",
            "garth::sidecar_roster::",
            "garth::sidecar_solo::confirmation(",
        ),
        "src/views/chat/right_panel/solo_notes.rs": "garth::sidecar_send::solo_history(",
        "src/views/chat/right_panel/project_resume.rs": (
            "garth::sidecar_solo::begin(",
            "garth::sidecar_resume::",
            "proposal.confirm(",
        ),
        "src/mls/admission_reconcile.rs": "garth::agent_runtime::current_owned_agent_endpoint(",
        "src/mls/call.rs": "garth::agent_runtime::current_owned_agent_endpoint(",
        "src/views/agents/admin/confirmation.rs": (
            "garth::agent_runtime::",
            "pending.request(",
            ".review_response(",
        ),
        "src/views/agents/admin/key_auth.rs": "garth::agent_runtime::prepare_reconfirmation(",
    }
    for relative, needle in required.items():
        source = (host / relative).read_text(encoding="utf-8")
        code = re.sub(r"//.*|/\*[\s\S]*?\*/", "", source)
        needles = (needle,) if isinstance(needle, str) else needle
        if any(item not in code for item in needles):
            raise SystemExit(f"shared engine is disconnected: {relative}")
    if (host / "src/mls/accepted_artifact.rs").exists():
        raise SystemExit("host retains a second accepted-artifact parser")
    print("PASS Inkson: shared engines are connected and host/UI reverse dependencies are absent")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inkson-root", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    check_manifest(tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8")))
    if args.inkson_root:
        check_host(args.inkson_root)
    for target, feature in [("all", "native"), ("wasm32-unknown-unknown", "wasm")]:
        for history in (False, True):
            features = f"{feature},public-mls-history" if history else feature
            tree = subprocess.run(
                ["cargo", "tree", "--locked", "--color", "never", "--edges", "normal", "--prefix", "none",
                 "--no-default-features", "--features", features, "--target", target],
                cwd=root, text=True, stdout=subprocess.PIPE, timeout=1800, check=True,
            )
            check_tree(tree.stdout, target, history)
            print(f"PASS Garth production dependencies: {target} / {features}")


if __name__ == "__main__":
    main()
