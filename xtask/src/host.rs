use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Expr, Member};

use crate::Result;
use crate::adapters::REQUIRED;

#[derive(Default)]
struct Audit {
    calls: BTreeSet<String>,
    evidence: BTreeSet<String>,
    macros: String,
    functions: BTreeSet<String>,
    structs: BTreeSet<String>,
    enums: BTreeSet<String>,
    fields: BTreeSet<String>,
    live: bool,
    tracks: bool,
    completion: bool,
    agent_scope: bool,
    bot_command: bool,
}

fn member(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Field(f) => {
            if let Member::Named(name) = &f.member {
                Some(name.to_string())
            } else {
                None
            }
        }
        Expr::Path(p) => p.path.get_ident().map(ToString::to_string),
        Expr::Paren(p) => member(&p.expr),
        Expr::Reference(r) => member(&r.expr),
        Expr::MethodCall(m) if m.method == "clone" => member(&m.receiver),
        _ => None,
    }
}

fn path_name(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string().trim_start_matches("r#").to_string())
        .collect::<Vec<_>>()
        .join("::")
}

impl Audit {
    fn record_path(&mut self, path: &str) {
        let parts: Vec<_> = path.split("::").collect();
        for start in 0..parts.len() {
            for end in start + 1..=parts.len() {
                let part = parts[start..end].join("::");
                if end < parts.len() {
                    self.evidence.insert(format!("{part}::"));
                }
                self.evidence.insert(part);
            }
        }
    }

    fn import(&mut self, prefix: &str, tree: &syn::UseTree) {
        use syn::UseTree::*;
        match tree {
            Path(p) => self.import(&format!("{prefix}{}::", p.ident), &p.tree),
            Group(g) => {
                for item in &g.items {
                    self.import(prefix, item)
                }
            }
            Name(n) => self.record_path(&format!("{prefix}{}", n.ident)),
            Rename(r) => self.record_path(&format!("{prefix}{}", r.ident)),
            Glob(_) => self.record_path(&format!("{prefix}*")),
        }
    }
}

impl<'a> Visit<'a> for Audit {
    fn visit_ident(&mut self, ident: &'a syn::Ident) {
        self.evidence
            .insert(ident.to_string().trim_start_matches("r#").to_string());
    }

    fn visit_path(&mut self, path: &'a syn::Path) {
        self.record_path(&path_name(path));
        visit::visit_path(self, path);
    }

    fn visit_item_use(&mut self, item: &'a syn::ItemUse) {
        self.import("", &item.tree);
        visit::visit_item_use(self, item);
    }

    fn visit_expr_struct(&mut self, x: &'a syn::ExprStruct) {
        if let Some(last) = x.path.segments.last() {
            self.evidence.insert(format!("{}{{", last.ident));
        }
        visit::visit_expr_struct(self, x);
    }

    fn visit_expr_call(&mut self, x: &'a syn::ExprCall) {
        if let Expr::Path(p) = x.func.as_ref() {
            let name = path_name(&p.path);
            self.calls
                .insert(name.rsplit("::").next().unwrap().to_string());
            self.evidence.insert(format!("{name}("));
            if name.ends_with("::call_media_lease::current") {
                self.evidence.insert("call_media_lease::current(".into());
            }
            if name == "submit"
                && let Some(Expr::MethodCall(arg)) = x.args.first()
                && arg.method == "clone"
                && member(&arg.receiver).as_deref() == Some("reviewed")
            {
                self.evidence.insert("submit(reviewed.clone()".into());
            }
        }
        visit::visit_expr_call(self, x);
    }

    fn visit_expr_method_call(&mut self, x: &'a syn::ExprMethodCall) {
        let name = x.method.to_string();
        self.calls.insert(name.trim_start_matches("r#").to_string());
        self.evidence.insert(format!(".{name}("));
        if let Some(receiver) = member(&x.receiver) {
            self.evidence.insert(format!("{receiver}.{name}("));
        }
        visit::visit_expr_method_call(self, x);
    }

    fn visit_signature(&mut self, x: &'a syn::Signature) {
        self.functions.insert(x.ident.to_string());
        visit::visit_signature(self, x);
    }

    fn visit_item_struct(&mut self, x: &'a syn::ItemStruct) {
        self.structs.insert(x.ident.to_string());
        visit::visit_item_struct(self, x);
    }

    fn visit_item_enum(&mut self, x: &'a syn::ItemEnum) {
        self.enums.insert(x.ident.to_string());
        visit::visit_item_enum(self, x);
    }

    fn visit_item_static(&mut self, x: &'a syn::ItemStatic) {
        self.live |= x.ident == "LIVE";
        visit::visit_item_static(self, x);
    }

    fn visit_expr_field(&mut self, x: &'a syn::ExprField) {
        if let Member::Named(name) = &x.member {
            self.fields.insert(name.to_string());
        }
        visit::visit_expr_field(self, x);
    }

    fn visit_field(&mut self, x: &'a syn::Field) {
        self.completion |= x
            .ident
            .as_ref()
            .is_some_and(|i| i == "completion_requested");
        visit::visit_field(self, x);
    }

    fn visit_field_value(&mut self, x: &'a syn::FieldValue) {
        if let Member::Named(name) = &x.member {
            self.completion |= name == "completion_requested";
            self.agent_scope |=
                name == "agent_key_scope" && member(&x.expr).as_deref() == Some("requested_scope");
        }
        visit::visit_field_value(self, x);
    }

    fn visit_pat_ident(&mut self, x: &'a syn::PatIdent) {
        self.completion |= x.ident == "completion_requested";
        visit::visit_pat_ident(self, x);
    }

    fn visit_expr_assign(&mut self, x: &'a syn::ExprAssign) {
        self.completion |= member(&x.left).as_deref() == Some("completion_requested");
        visit::visit_expr_assign(self, x);
    }

    fn visit_expr_binary(&mut self, x: &'a syn::ExprBinary) {
        if matches!(x.op, syn::BinOp::And(_))
            && let Expr::Unary(right) = x.right.as_ref()
            && matches!(right.op, syn::UnOp::Not(_))
        {
            let left = member(&x.left);
            self.tracks |= matches!(left.as_deref(), Some("audio" | "video" | "screen"))
                && left == member(&right.expr);
        }
        visit::visit_expr_binary(self, x);
    }

    fn visit_lit_str(&mut self, x: &'a syn::LitStr) {
        self.bot_command |= x.value() == "ak.self.applet.bot.command.prepare.v1";
    }

    fn visit_macro(&mut self, x: &'a syn::Macro) {
        tokens(x.tokens.clone(), &mut self.macros);
        // Rust expressions inside macros are opaque to the default visitor.
        if let Ok(args) =
            x.parse_body_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        {
            for expr in &args {
                self.visit_expr(expr);
            }
        }
    }
}

// Keep token boundaries only for unexpanded macros. Literal
// contents cannot provide evidence of an adapter connection.
fn tokens(stream: TokenStream, out: &mut String) {
    for token in stream {
        match token {
            TokenTree::Ident(i) => {
                out.push(' ');
                out.push_str(i.to_string().trim_start_matches("r#"));
                out.push(' ');
            }
            TokenTree::Punct(p) => out.push(p.as_char()),
            TokenTree::Literal(_) => out.push('#'),
            TokenTree::Group(g) => {
                let (a, b) = match g.delimiter() {
                    Delimiter::Parenthesis => ('(', ')'),
                    Delimiter::Brace => ('{', '}'),
                    Delimiter::Bracket => ('[', ']'),
                    Delimiter::None => (' ', ' '),
                };
                out.push(a);
                tokens(g.stream(), out);
                out.push(b);
            }
        }
    }
}

fn audit(path: &str, source: &str, required: &[&str]) -> Result<()> {
    let file = syn::parse_file(source).map_err(|e| format!("{path}: {e}"))?;
    let mut a = Audit::default();
    a.visit_file(&file);
    let has = |pattern: &str| {
        let mut needle = String::new();
        let mut ident = false;
        for c in pattern.chars() {
            let next = c.is_alphanumeric() || c == '_';
            if next != ident {
                needle.push(' ');
            }
            needle.push(c);
            ident = next;
        }
        if ident {
            needle.push(' ');
        }
        a.evidence.contains(pattern) || a.macros.contains(&needle)
    };
    let any = |items: &[&str]| items.iter().any(|item| has(item));
    let functions = |names: &[&str]| names.iter().any(|n| a.functions.contains(*n));
    let calls = |names: &[&str]| {
        names
            .iter()
            .any(|n| a.calls.contains(*n) || has(&format!("{n}(")))
    };
    let fail = |reason: &str| Err(format!("{path}: {reason}").into());
    if calls(&[
        "self_mls_roster_authority",
        "install_verified_member_roster_bindings",
        "install_verified_mls_self_roster_bindings",
        "install_verified_mls_self_roster_bindings_with_recovery",
    ]) {
        return fail("host bypasses shared roster history");
    }
    if a.bot_command
        || a.structs.contains("ConfigurationRecord")
        || any(&[
            "applet_configuration_submit",
            "applet_bot_command_prepare",
            "classify_preview_error_priority",
        ])
    {
        return fail("host bypasses shared Applet decisions");
    }
    if calls(&[
        "sidecar_get",
        "sidecar_list",
        "sidecar_page",
        "sidecar_ensure",
    ]) || functions(&[
        "submit_frozen_sidecar_ensure",
        "interleave_private_timeline_rows",
        "sidecar_repair_plan",
        "solo_note_main",
        "after_parents",
        "accept_control",
        "accept_response",
    ]) || has("event_spec::SidecarContextAttach")
        || a.enums.contains("SidecarRepairPlan")
        || a.structs.contains("PrivateSendAccess")
        || a.structs.contains("PendingSidecarSubmission")
        || a.completion
        || any(&["completion_requested:", "completion_requested="])
    {
        return fail("host bypasses shared Sidecar decisions");
    }
    if path != "src/bin/inkson-wire/operation_fixture.rs"
        && any(&[
            "event_spec::AgentParticipationSet",
            "AgentParticipationSetPayload",
            "build_agent_pause_intent",
            "build_agent_resume_intent",
            "build_agent_deactivate_intent",
        ])
    {
        return fail("host constructs private Agent transition");
    }
    if calls(&[
        "agent_get",
        "agent_list",
        "agent_page",
        "agent_page_after",
        "agent_participation_get",
    ]) || functions(&[
        "agent_projection_runtime_state",
        "key_state_runtime_state",
        "active_agents_only",
        "current_owned_agent_endpoint",
        "replace_agent_directory",
    ]) {
        return fail("host bypasses the owned Agent query");
    }
    let regression = match path {
        "src/app/bootstrap.rs" => a.fields.contains("accepted_count") || has(".accepted_count"),
        "src/call_media_lease.rs" => a.live || a.structs.contains("LiveLease"),
        "src/runtime/session.rs" => {
            a.structs.contains("SessionCoordinatorState")
                || functions(&["invalidate_if_generation", "refresh"])
        }
        "src/transport/media.rs" => functions(&[
            "capture_key",
            "active_capture_segments",
            "capture_segment_is_stopped",
            "call_capture_source",
        ]),
        "src/views/call/projection.rs" => any(&[
            "CallRecordingArtifactCurrentValue",
            "CallTranscriptArtifactCurrentValue",
        ]),
        "src/views/call/media.rs" => {
            has("call_media_lease::current(")
                || a.structs.contains("CallMediaEpochCut")
                || a.structs.contains("EpochBarrier")
                || a.tracks
                || a.functions.contains("collect_roster_endpoint_exclusions")
        }
        "src/views/call/types.rs" => a.structs.contains("CaptureState"),
        "src/event_submit.rs" => {
            any(&["dioxus::", "glory::", "sapid::", "crate::app::"])
                || functions(&["from_current_session", "event_submission"])
        }
        "src/event_submit/metadata.rs"
        | "src/identity/metadata.rs"
        | "src/state/projection/sync.rs"
        | "src/signal_receive_engine.rs" => has("crate::views::"),
        "src/mls/runtime/artifact_consumer.rs" => a.enums.contains("MlsInstallOutcome"),
        "src/views/agents/model.rs" => functions(&[
            "requested_scope_for_presets",
            "service_actions_for_presets",
            "content_actions_for_presets",
        ]),
        "src/views/agents/admin/model.rs" => {
            a.functions
                .iter()
                .any(|n| n.starts_with("requested_scope_matches_"))
                || a.fields.contains("requested_scope")
                || has(".requested_scope")
        }
        "src/views/agents/admin.rs"
        | "src/views/agents/admin/controller.rs"
        | "src/views/agents/admin/key_auth.rs"
        | "src/views/agents/admin/confirmation.rs"
        | "src/views/agents/admin/controller/refresh_agents.rs"
        | "src/views/agents/admin/controller/reconcile_completed_provision.rs"
        | "src/views/agents/admin/sessions.rs"
        | "src/views/agents/admin/runtime_keys.rs" => {
            a.agent_scope
                || any(&[
                    "build_agent_key_authorize_intent",
                    "build_agent_key_revoke_intent",
                    "verify_agent_runtime_key_claim",
                    "EndpointCapabilityCandidateProof",
                    "issuer_signing_input",
                    "AgentKeyAuthorizePayload{",
                    "AgentKeyRevokePayload{",
                    "EndpointAgentCandidate{",
                    "AgentKeySupersession{",
                ])
        }
        _ => false,
    };
    if regression {
        return fail("host layering regression");
    }
    for item in required {
        if !has(item) && !item.strip_suffix('(').is_some_and(|n| a.calls.contains(n)) {
            return fail(&format!("shared engine is disconnected: {item}"));
        }
    }
    Ok(())
}

fn walk(root: &Path, dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            walk(root, &path)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let name = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            let required = REQUIRED
                .iter()
                .find(|(file, _)| *file == name)
                .map_or(&[][..], |(_, needs)| *needs);
            audit(&name, &fs::read_to_string(&path)?, required)?;
        }
    }
    Ok(())
}

pub fn check(root: &Path) -> Result<()> {
    for file in REQUIRED.iter().map(|(p, _)| *p).chain([
        "src/views/call/types.rs",
        "src/event_submit/metadata.rs",
        "src/identity/metadata.rs",
        "src/state/projection/sync.rs",
        "src/signal_receive_engine.rs",
        "src/views/agents/admin.rs",
        "src/views/agents/admin/sessions.rs",
    ]) {
        if !root.join(file).is_file() {
            return Err(format!("missing {file}").into());
        }
    }
    if root.join("src/mls/accepted_artifact.rs").exists() {
        return Err("host retains a second accepted-artifact parser".into());
    }
    walk(root, &root.join("src"))?;
    println!("PASS Inkson adapters");
    Ok(())
}

#[test]
fn adapters() {
    for (file, body) in [
        ("extra.rs", "http.agent_list::<T>();"),
        ("extra.rs", "http.r#agent_get();"),
        ("extra.rs", "view!{ node { http.sidecar_ensure(x) } }"),
        (
            "extra.rs",
            "use event_spec::{AgentParticipationSet, Other};",
        ),
        ("extra.rs", "fn current_owned_agent_endpoint() {}"),
        ("extra.rs", "struct PrivateSendAccess;"),
        ("extra.rs", "enum SidecarRepairPlan {}"),
        ("extra.rs", "let _=Client::applet_bot_command_prepare(id);"),
        ("views/call/media.rs", "crate::call_media_lease::current();"),
        (
            "views/call/projection.rs",
            "use sdk::CallRecordingArtifactCurrentValue;",
        ),
        (
            "views/agents/admin/model.rs",
            "let _=&state.requested_scope;",
        ),
        (
            "views/agents/admin/controller.rs",
            "let _=AgentKeyRevokePayload {};",
        ),
        ("extra.rs", "Client::sidecar_page(&http);"),
        ("extra.rs", "http.self_mls_roster_authority(id);"),
        ("extra.rs", "struct ConfigurationRecord;"),
        (
            "extra.rs",
            "let _ = \"ak.self.applet.bot.command.prepare.v1\";",
        ),
        ("extra.rs", "use sdk::build_agent_pause_intent;"),
        ("extra.rs", "struct Cached { completion_requested: bool }"),
        ("extra.rs", "use x::AgentParticipationSetPayload;"),
        ("views/call/media.rs", "if a.screen && !b.screen {}"),
        ("views/call/types.rs", "struct CaptureState;"),
        (
            "views/agents/admin/controller.rs",
            "let _=T{agent_key_scope:state.requested_scope.clone()};",
        ),
        ("app/bootstrap.rs", "let _=a.accepted_count;"),
        ("call_media_lease.rs", "static LIVE: bool = false;"),
    ] {
        let source = format!("fn f(){{{body}}}");
        syn::parse_file(&source).unwrap();
        assert!(
            audit(&format!("src/{file}"), &source, &[]).is_err(),
            "{body}"
        );
    }
    let source = r#"fn f(){ /* http.agent_list(); */ let _="Client::sidecar_page()";garth :: api :: get ();}"#;
    assert!(audit("src/new.rs", source, &["garth::api::get("]).is_ok());
    assert!(audit("src/new.rs", source, &["sidecar_page("]).is_err());
    assert!(audit("src/new.rs", "fn broken(", &[]).is_err());
    assert!(
        audit(
            "src/new.rs",
            "use garth::api::{get,post};",
            &["garth::api::get"]
        )
        .is_ok()
    );
    assert!(audit("src/new.rs", "use garth::api::get;", &["garth::api::get("]).is_err());
    assert!(
        audit(
            "src/bin/inkson-wire/operation_fixture.rs",
            "use event_spec::AgentParticipationSet;",
            &[]
        )
        .is_ok()
    );
}
