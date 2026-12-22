"""Negative cases for production layering, independent of Cargo and the host checkout."""

import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from check_layering import check_host, check_manifest, check_tree


class LayeringTests(unittest.TestCase):
    def test_optional_and_inherited_target_aliases(self):
        for package in ("arkret", "glory-web", "sapid", "dioxus", "inkson"):
            with self.subTest(package=package):
                manifest = tomllib.loads(f"""
                    [workspace.dependencies]
                    ui = {{ package = "{package}", version = "1" }}
                    [target.'cfg(windows)'.dependencies]
                    ui = {{ workspace = true, optional = true }}
                """)
                with self.assertRaisesRegex(SystemExit, package):
                    check_manifest(manifest)

    def test_development_dependencies_are_outside_production(self):
        check_manifest({"dev-dependencies": {"arkret": "1"}, "dependencies": {"arkret-wire": "1"}})

    def test_normal_closure_rejects_transitive_host_or_umbrella(self):
        for history in (False, True):
            for package in ("arkret", "glory", "sapid", "dioxus-core", "inkson"):
                with self.subTest(history=history, package=package):
                    tree = f"garth v1\narkret-mls v1\n{package} v1 (vendor) (*)"
                    with self.assertRaisesRegex(SystemExit, package):
                        check_tree(tree, "all", history)

    def test_verifier_only_in_history_profile(self):
        tree = "garth v1\narkret-wire v1"
        check_tree(tree, "all", False)
        with self.assertRaisesRegex(SystemExit, "missing public"):
            check_tree(tree, "all", True)
        with self.assertRaisesRegex(SystemExit, "openmls"):
            check_tree(tree + "\nopenmls v1", "all", False)
        check_tree(tree + "\narkret-mls v1\nopenmls v1", "all", True)

    def test_invalid_tree_cannot_pass_silently(self):
        with self.assertRaisesRegex(SystemExit, "missing Garth"):
            check_tree("", "all", False)

    def test_panel_cannot_own_recovery_or_capture(self):
        for name, source in (
            ("media.rs", "struct CallMediaEpochCut {}"),
            ("media.rs", "struct EpochBarrier {}"),
            ("media.rs", "if prior.video && !grant.video {}"),
            ("media.rs", "if previous.screen &&\n    !new.screen {}"),
            ("types.rs", "struct CaptureState {}"),
            ("projection.rs", "use sdk::CallRecordingArtifactCurrentValue;"),
        ):
            def read(path, **kwargs):
                return source if path.as_posix().endswith("/views/call/" + name) else ""

            with self.subTest(source=source), patch.object(Path, "read_text", new=read):
                with self.assertRaisesRegex(SystemExit, "host layering regression: src/views/call/" + name):
                    check_host(Path("inkson"))

    def test_roster_history_cannot_move_back_to_the_host(self):
        host = Path("inkson")
        path = host / "src/extra.rs"
        for source in (
            "source.\n self_mls_roster_authority(request)",
            "roster::install_verified_member_roster_bindings(group, verified, material, recovery)",
            "arkret::install_verified_mls_self_roster_bindings(group, pages, request, material)",
            "arkret::install_verified_mls_self_roster_bindings_with_recovery(group, pages, request, material, recovery)",
        ):
            with self.subTest(source=source), patch.object(Path, "rglob", return_value=[path]), \
                    patch.object(Path, "read_text", return_value=source):
                with self.assertRaisesRegex(SystemExit, "host bypasses shared roster history"):
                    check_host(host)

    def test_applet_configuration_cannot_move_back_to_the_host(self):
        host = Path("inkson")
        path = host / "src/extra.rs"
        for source in (
            "http.\n applet_configuration_submit(id, body)",
            "Client::applet_bot_command_prepare(&http, body)",
            "struct ConfigurationRecord {}",
            "fn classify_preview_error_priority(s: &str) {}",
            '"ak.self.applet.bot.command.prepare.v1"',
        ):
            with self.subTest(source=source), patch.object(Path, "rglob", return_value=[path]), \
                    patch.object(Path, "read_text", return_value=source):
                with self.assertRaisesRegex(SystemExit, "host bypasses shared Applet decisions"):
                    check_host(host)

    def test_private_exchange_cannot_move_back_to_the_host(self):
        host = Path("inkson")
        path = host / "src/extra.rs"
        for source in (
            "http.\n sidecar_get(id)",
            "Client::sidecar_page(&http, None, query)",
            "http.sidecar_ensure(&request)",
            "fn sidecar_repair_plan() {}",
            "TypedEventDraft::<event_spec::SidecarContextAttach>::new(",
            "enum SidecarRepairPlan {}",
            "event_spec :: SidecarSoloBegin",
            "let replay = SidecarSoloBeginPayload { expected_audience_revision: 3 };",
            "struct PrivateSendAccess {}",
            "fn accept_control() {}",
            "struct Cached { completion_requested: bool }",
            "fn interleave_private_timeline_rows() {}",
        ):
            with self.subTest(source=source), patch.object(Path, "rglob", return_value=[path]), \
                    patch.object(Path, "read_text", return_value=source):
                with self.assertRaisesRegex(SystemExit, "host bypasses shared Sidecar decisions"):
                    check_host(host)

    def test_agent_directory_bypass_in_a_new_module(self):
        host = Path("inkson")
        path = host / "src/views/another_panel.rs"
        for source in (
            "http.\n agent_get(id).await",
            "http.agent_list().await",
            "http.\n agent_participation_get(id).await",
            "Client::agent_participation_get(&http, id)",
            "Client::agent_page_after(&http, None, None)",
            "fn current_owned_agent_endpoint() {}",
            "fn key_state_runtime_state() {}",
        ):
            with self.subTest(source=source), patch.object(Path, "rglob", return_value=[path]), \
                    patch.object(Path, "read_text", return_value=source):
                with self.assertRaisesRegex(SystemExit, "host bypasses the owned Agent query"):
                    check_host(host)

    def test_inventory_cannot_infer_acceptance_from_count_in_host(self):
        def read(path, **kwargs):
            if path.as_posix().endswith("/app/bootstrap.rs"):
                return "if receipt.accepted_count as usize == records.len() { publish(); }"
            return ""

        with patch.object(Path, "read_text", new=read):
            with self.assertRaisesRegex(SystemExit, "host layering regression: src/app/bootstrap.rs"):
                check_host(Path("inkson"))

    def test_lifecycle_builders_cannot_move_into_another_host_module(self):
        host = Path("inkson")
        for action in ("pause", "resume", "deactivate"):
            source = f"use arkret_event_draft::build_agent_{action}_intent;"
            with self.subTest(action=action), patch.object(Path, "rglob", return_value=[host / "src/helper.rs"]), \
                    patch.object(Path, "read_text", return_value=source):
                with self.assertRaisesRegex(SystemExit, "host constructs Agent lifecycle transition"):
                    check_host(host)

    def test_participation_writes_belong_to_the_engine(self):
        host = Path("inkson")
        path = host / "src/new_view.rs"
        for source in ("event_spec::AgentParticipationSet", "use agent::AgentParticipationSetPayload;"):
            with self.subTest(source=source), patch.object(Path, "rglob", return_value=[path]), \
                    patch.object(Path, "read_text", return_value=source):
                with self.assertRaisesRegex(SystemExit, "host constructs private Agent participation"):
                    check_host(host)

    def test_agent_panel_cannot_rebuild_runtime_authority(self):
        for source in (
            "arkret_signatures::agent::verify_agent_runtime_key_claim(&claim, now)",
            "let payload = AgentKeyRevokePayload {",
            "use arkret_event_draft::build_agent_key_authorize_intent;",
            "agent_key_scope: state.requested_scope.clone(),",
        ):
            def read(path, **kwargs):
                return source if path.as_posix().endswith("/agents/admin/controller.rs") else ""

            with self.subTest(source=source), patch.object(Path, "read_text", new=read):
                with self.assertRaisesRegex(SystemExit, "host layering regression: src/views/agents/"):
                    check_host(Path("inkson"))

    def test_agent_scope_cannot_be_inferred_from_birth_or_expanded_by_host(self):
        for module, source in (
            ("admin/model.rs", "let scope = &state.requested_scope;"),
            ("model.rs", "fn requested_scope_for_presets() {}"),
            ("admin.rs", "let exchange = EndpointAgentCandidate {"),
            ("admin/confirmation.rs", "let proof: EndpointCapabilityCandidateProof = parse(raw);"),
            ("admin/controller.rs", "proof.issuer_signing_input(&proposal, now)?;"),
        ):
            def read(path, **kwargs):
                return source if path.as_posix().endswith("/views/agents/" + module) else ""

            with self.subTest(module=module), patch.object(Path, "read_text", new=read):
                with self.assertRaisesRegex(SystemExit, "host layering regression: src/views/agents/"):
                    check_host(Path("inkson"))

    def test_lease_adapter_cannot_retain_global_state_or_disconnect(self):
        for source in ("use garth::call_media_lease; static LIVE: Mutex<Vec<_>>;", "// garth::call_media_lease"):
            with self.subTest(source=source), patch.object(Path, "read_text", return_value=source):
                with self.assertRaisesRegex(SystemExit, "call_media_lease.rs"):
                    check_host(Path("inkson"))


if __name__ == "__main__":
    unittest.main()
