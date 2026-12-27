//! Account-private Applet intents share the existing durable outbound vault.

use arkret_models_applet::{
    AppletConfigurationAdmissionStatus as Status, AppletConfigurationCommand,
    AppletConfigurationIntent, AppletConfigurationRequestBody, AppletConfigurationResponseBody,
    AppletInstallPlan, AppletPackage,
};

use crate::{Error, Result};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationRecord {
    pub authority: arkret_wire::AccountId,
    pub applet_id: arkret_wire::AppletId,
    pub intent: AppletConfigurationIntent,
    pub outcome: Option<AppletConfigurationResponseBody>,
}

impl ConfigurationRecord {
    pub fn new(
        authority: arkret_wire::AccountId,
        applet_id: arkret_wire::AppletId,
        service_id: arkret_wire::DidCoreId,
        effective_scope: arkret_wire::ScopeRef,
        selection: arkret_models_applet::AppletConfigurationSelection,
    ) -> Result<Self> {
        let record = Self {
            authority,
            applet_id,
            intent: AppletConfigurationIntent {
                request_id: arkret_wire::new_prefixed_uuid7("ak:request:").parse()?,
                service_id,
                effective_scope,
                selection,
            },
            outcome: None,
        };
        record.intent.validate()?;
        Ok(record)
    }

    /// A cold recovery can deliver the same approval as a configure retry.
    pub fn accepts_approval(command: AppletConfigurationCommand) -> bool {
        matches!(
            command,
            AppletConfigurationCommand::Configure | AppletConfigurationCommand::Recover
        )
    }

    fn command(
        &self,
        command: AppletConfigurationCommand,
        signatures: &str,
    ) -> Result<AppletConfigurationRequestBody> {
        self.validate()?;
        if !self.pending() {
            return Err(Error::Protocol(
                "Applet configuration already closed".into(),
            ));
        }
        let mut request = self.request(command);
        if !signatures.trim().is_empty() {
            if !Self::accepts_approval(command) {
                return Err(Error::Protocol("unexpected approval signatures".into()));
            }
            self.approval_material()?;
            request.approval_signatures = Some(serde_json::from_str(signatures)?);
        }
        request.validate()?;
        Ok(request)
    }
    pub async fn submit(
        &self,
        client: &arkret_http_client::Client,
        command: AppletConfigurationCommand,
        signatures: &str,
    ) -> Result<AppletConfigurationResponseBody> {
        let request = self.command(command, signatures)?;
        Ok(client
            .applet_configuration_submit(&self.applet_id, &request)
            .await?)
    }

    pub fn pending(&self) -> bool {
        self.outcome.as_ref().is_none_or(|outcome| {
            matches!(
                outcome.admission_status,
                Status::NotStarted | Status::Pending
            )
        })
    }

    fn request(&self, command: AppletConfigurationCommand) -> AppletConfigurationRequestBody {
        AppletConfigurationRequestBody {
            command,
            intent: self.intent.clone(),
            approval_signatures: None,
        }
    }

    /// The signed source response travels with the Station outcome. Retain
    /// the exact candidate Event and frozen intent digest for the approver.
    pub fn approval_material(&self) -> Result<&AppletConfigurationResponseBody> {
        self.validate()?;
        let outcome = self
            .outcome
            .as_ref()
            .filter(|outcome| outcome.admission_status == Status::Pending)
            .ok_or_else(|| Error::Protocol("no pending configuration".into()))?;
        let source = outcome
            .source_response_body
            .as_ref()
            .filter(|source| {
                source.status == arkret_models_applet::AppletConfigurationExecutionStatus::Candidate
            })
            .ok_or_else(|| Error::Protocol("missing candidate response".into()))?;
        let event = source
            .create_event
            .as_deref()
            .ok_or_else(|| Error::Protocol("missing signed candidate".into()))?;
        let suite = event.event_id.digest_suite_code().digest_suite();
        event.verify_event_id_matches_content_with_digest_suite(suite)?;
        event.verify_producer_proof_self_consistency(suite)?;
        let candidate: arkret_models_applet::RealmActorCreatePayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        candidate.validate()?;
        if !(event.kind == arkret_wire::EventKind::RealmActorCreate
            && event.actor_id == arkret_wire::ActorId::service(self.intent.service_id.clone())
            && event.applet_id.as_ref() == Some(&self.applet_id)
            && matches!(&event.scope_ref, arkret_wire::ScopeRef::RealmControl { realm_id }
                if self.intent.effective_scope.realm_id() == Some(realm_id))
            && matches!(
                self.intent.selection,
                arkret_models_applet::AppletConfigurationSelection::NewBot { .. }
            )
            && candidate.applet_id == self.applet_id
            && candidate.creation_scope == self.intent.effective_scope
            && candidate.actor_role == arkret_models_applet::RealmActorCreatePayloadActorRole::Bot
            && candidate.request_id == self.intent.request_id
            && candidate.service_id == self.intent.service_id)
        {
            return Err(Error::Protocol(
                "candidate differs from frozen Applet configuration".into(),
            ));
        }
        Ok(outcome)
    }

    fn validate(&self) -> Result<()> {
        self.request(AppletConfigurationCommand::Configure)
            .validate()
            .map_err(|error| Error::Storage(error.to_string()))?;
        if let Some(outcome) = &self.outcome
            && (outcome.request_id != self.intent.request_id
                || outcome.source_response_body.as_ref().is_some_and(|source| {
                    source.request_id != self.intent.request_id
                        || source.service_id != self.intent.service_id
                        || source.intent_digest != outcome.intent_digest
                }))
        {
            return Err(Error::Storage(
                "Applet result differs from its frozen intent".into(),
            ));
        }
        Ok(())
    }
}

fn same_slot(a: &ConfigurationRecord, b: &ConfigurationRecord) -> bool {
    a.applet_id == b.applet_id
        && a.intent.service_id == b.intent.service_id
        && a.intent.effective_scope.authority_scope() == b.intent.effective_scope.authority_scope()
}
pub fn validate_records(records: &[ConfigurationRecord]) -> Result<()> {
    for (i, r) in records.iter().enumerate() {
        r.validate()?;
        if records[..i].iter().any(|o| {
            o.authority != r.authority
                || o.intent.request_id == r.intent.request_id
                || (o.pending() && r.pending() && same_slot(o, r))
        }) {
            return Err(Error::Storage(
                "mixed Account or duplicate Applet intent".into(),
            ));
        }
    }
    Ok(())
}
pub fn pending_for(
    records: &[ConfigurationRecord],
    authority: &arkret_wire::AccountId,
) -> Result<Vec<ConfigurationRecord>> {
    validate_records(records)?;
    if records.iter().any(|r| &r.authority != authority) {
        return Err(Error::Storage(
            "Applet intent belongs to another Account vault".into(),
        ));
    }
    Ok(records.iter().filter(|r| r.pending()).cloned().collect())
}
pub fn freeze(
    records: &mut Vec<ConfigurationRecord>,
    candidate: ConfigurationRecord,
) -> Result<ConfigurationRecord> {
    candidate.validate()?;
    validate_records(records)?;
    if candidate.outcome.is_some()
        || records.iter().any(|r| {
            r.authority != candidate.authority
                || (r.intent.request_id == candidate.intent.request_id
                    && (!r.pending()
                        || r.applet_id != candidate.applet_id
                        || r.intent != candidate.intent))
        })
    {
        return Err(Error::Storage("invalid Applet intent original".into()));
    }
    if let Some(original) = records
        .iter()
        .find(|r| r.pending() && same_slot(r, &candidate))
    {
        if original.intent.effective_scope != candidate.intent.effective_scope
            || original.intent.selection != candidate.intent.selection
        {
            return Err(Error::Storage(
                "resolve the existing Applet intent before starting another".into(),
            ));
        }
        return Ok(original.clone());
    }
    records.push(candidate.clone());
    Ok(candidate)
}
pub fn retain(
    records: &mut [ConfigurationRecord],
    original: &ConfigurationRecord,
    outcome: AppletConfigurationResponseBody,
) -> Result<ConfigurationRecord> {
    validate_records(records)?;
    let mut next = original.clone();
    next.outcome = Some(outcome);
    next.validate()?;

    let saved = records
        .iter_mut()
        .find(|record| record.intent.request_id == original.intent.request_id)
        .ok_or_else(|| Error::Storage("Applet intent original is unavailable".into()))?;
    if saved.authority != original.authority
        || saved.applet_id != original.applet_id
        || saved.intent != original.intent
    {
        return Err(Error::Storage(
            "Applet intent changed before result persistence".into(),
        ));
    }
    if let (Some(old), Some(new)) = (&saved.outcome, &next.outcome) {
        if old.intent_digest != new.intent_digest {
            return Err(Error::Storage(
                "Applet execution intent changed across retries".into(),
            ));
        }
        let frozen = old
            .source_response_body
            .as_ref()
            .and_then(|s| s.create_event.as_deref());
        let incoming = new
            .source_response_body
            .as_ref()
            .and_then(|s| s.create_event.as_deref());
        // An Event ID excludes its producer proof. Compare the complete original
        // even on the transition to a terminal result.
        if let (Some(frozen), Some(incoming)) = (frozen, incoming)
            && frozen != incoming
        {
            return Err(Error::Storage(
                "Applet candidate changed across retries".into(),
            ));
        }
        if old.admission_status == Status::Pending
            && next.pending()
            && (new.admission_status == Status::NotStarted
                || new.source_response_body.is_none()
                || (frozen.is_some() && incoming.is_none()))
        {
            return Ok(saved.clone());
        }
    }
    if !saved.pending() {
        return Ok(saved.clone());
    }
    *saved = next.clone();
    Ok(next)
}

/// An explicit receipt recovery submits the frozen signed request under a
/// fresh key. A Station must check the installation is still live and the
/// caller still authorized. Transport retries retain the selected key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallDispatch {
    Confirm,
    RecoverReceipt,
}

impl InstallDispatch {
    pub fn idempotency_key(self, plan_digest: &arkret_wire::Hash) -> String {
        match self {
            Self::Confirm => plan_digest.to_string(),
            Self::RecoverReceipt => arkret_wire::new_prefixed_uuid7("").to_string(),
        }
    }
}

/// Compare the complete signed body. The plan digest alone does not pin
/// producer proofs, grant order or registration CAS coordinates.
pub fn same_install_originals(
    saved: &arkret_models_applet::AppletInstallRequestBody,
    proposed: &arkret_models_applet::AppletInstallRequestBody,
) -> Result<bool> {
    Ok(arkret_canonical::canonical_json_bytes(saved)?
        == arkret_canonical::canonical_json_bytes(proposed)?)
}

/// Manual attempts only. A malformed delay never schedules an automatic replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppletFailure {
    Permission,
    RateLimited(u64),
    Conflict,
    Validation,
    Other,
}
impl AppletFailure {
    pub fn from_problem(
        status: u16,
        problem: &arkret_wire::Problem,
        hint: arkret_wire::RetryHint,
    ) -> Self {
        if status != problem.status {
            return Self::Other;
        }
        if matches!(
            crate::admission_precondition_reason(problem),
            Some(
                arkret_wire::ReasonCode::AppletInstallPlanMismatch
                    | arkret_wire::ReasonCode::CommitRevisionMismatch
            )
        ) {
            return Self::Conflict;
        }
        Self::classify(Some(status), hint)
    }

    pub fn classify(status: Option<u16>, hint: arkret_wire::RetryHint) -> Self {
        match status {
            Some(401 | 403) => Self::Permission,
            Some(429) => Self::RateLimited(match hint {
                arkret_wire::RetryHint::FloorMs(ms) => ms.div_ceil(1000).max(1),
                arkret_wire::RetryHint::Absent | arkret_wire::RetryHint::MalformedOrOverflow => 5,
            }),
            Some(400 | 422) => Self::Validation,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RetryWindow(i64);
impl RetryWindow {
    pub fn observe(&mut self, now_ms: i64, failure: AppletFailure) {
        if let AppletFailure::RateLimited(seconds) = failure {
            self.0 =
                self.0.max(now_ms.saturating_add(
                    i64::try_from(seconds.saturating_mul(1000)).unwrap_or(i64::MAX),
                ));
        }
    }
    pub fn remaining(&self, now_ms: i64) -> Option<u64> {
        (self.0 > now_ms).then(|| self.0.abs_diff(now_ms).div_ceil(1000))
    }
}

pub fn approved_actions_from_plan(
    plan: &AppletInstallPlan,
    package: &AppletPackage,
) -> Result<Vec<String>> {
    if plan.schema != AppletInstallPlan::SCHEMA {
        return Err(Error::Protocol(format!(
            "preview returned unsupported schema {}",
            plan.schema
        )));
    }
    if plan.applet_id != package.applet_id
        || plan.service_id != package.service_id
        || Some(&plan.package_digest) != package.package_digest.as_ref()
        || plan.registration_epoch != package.registration_epoch
    {
        return Err(Error::Protocol(
            "preview identity does not match the Applet package".into(),
        ));
    }

    approved_actions(
        package,
        plan.approved_scopes.iter().flat_map(|scope| &scope.actions),
    )
}

pub fn approved_actions<'a>(
    package: &AppletPackage,
    actions: impl IntoIterator<Item = &'a String>,
) -> Result<Vec<String>> {
    let mut approved = std::collections::BTreeSet::new();
    for action in actions {
        if !package.requested_scopes.contains(action) || !approved.insert(action.clone()) {
            return Err(Error::Protocol(
                "duplicate or unrequested Applet action".into(),
            ));
        }
    }
    if approved.is_empty() {
        return Err(Error::Protocol("no approved Applet actions".into()));
    }
    Ok(approved.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use arkret_wire::RetryHint;

    use super::*;
    fn original() -> ConfigurationRecord {
        ConfigurationRecord {
            authority: arkret_wire::AccountId::new(
                "ak:did_core:web:admin.example".parse().unwrap(),
                "ak:did_core:web:account.example".parse().unwrap(),
            ),
            applet_id: "ak:applet:01904100-0000-7000-8000-000000000011"
                .parse()
                .unwrap(),
            intent: AppletConfigurationIntent {
                request_id: arkret_wire::new_prefixed_uuid7("ak:request:")
                    .parse()
                    .unwrap(),
                service_id: "ak:did_core:web:applet.example".parse().unwrap(),
                effective_scope: arkret_wire::ScopeRef::realm(arkret_wire::RealmId::from_event_id(
                    &arkret_wire::EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [71; 32],
                    ),
                )),
                selection: arkret_models_applet::AppletConfigurationSelection::NewBot {
                    display_name: Some("Helper".into()),
                },
            },
            outcome: None,
        }
    }

    #[test]
    fn command_rejects_invalid_text_and_unbound_evidence() {
        let record = original();
        let make = |display_name| {
            ConfigurationRecord::new(
                record.authority.clone(),
                record.applet_id.clone(),
                record.intent.service_id.clone(),
                record.intent.effective_scope.clone(),
                arkret_models_applet::AppletConfigurationSelection::NewBot { display_name },
            )
        };
        for label in [
            " ",
            "a\n",
            "a\u{feff}",
            "e\u{301}",
            "\u{202e}abc",
            &"x".repeat(257),
        ] {
            assert!(make(Some(label.into())).is_err(), "{label:?}");
        }
        let omitted = make(None).unwrap();
        assert!(
            serde_json::to_value(&omitted.intent.selection)
                .unwrap()
                .get("display_name")
                .is_none()
        );
        for command in [
            AppletConfigurationCommand::Recover,
            AppletConfigurationCommand::Cancel,
            AppletConfigurationCommand::Configure,
        ] {
            assert_eq!(
                ConfigurationRecord::accepts_approval(command),
                command != AppletConfigurationCommand::Cancel
            );
            assert!(record.command(command, "[]").is_err());
            assert!(record.command(command, "").is_ok());
        }
    }

    #[test]
    fn denied_configuration_survives_restart_and_requires_new_intent() {
        let mut rows = vec![];
        let record = freeze(&mut rows, original()).unwrap();
        let mut response = AppletConfigurationResponseBody {
            request_id: record.intent.request_id.clone(),
            intent_digest: format!("sha256:{}", "1".repeat(64)).parse().unwrap(),
            source_response_body: None,
            admission_status: Status::Denied,
        };
        retain(&mut rows, &record, response.clone()).unwrap();
        let mut rows: Vec<ConfigurationRecord> =
            serde_json::from_slice(&serde_json::to_vec(&rows).unwrap()).unwrap();
        response.admission_status = Status::Pending;
        let recovered = retain(&mut rows, &record, response).unwrap();
        assert_eq!(recovered.outcome.unwrap().admission_status, Status::Denied);
        assert!(pending_for(&rows, &record.authority).unwrap().is_empty());
        assert!(freeze(&mut rows, record.clone()).is_err());
        let fresh = freeze(&mut rows, original()).unwrap();
        assert_ne!(fresh.intent.request_id, record.intent.request_id);
    }

    #[test]
    fn reopened_intent_resists_foreign_accounts_and_late_responses() {
        let mut rows = vec![];
        let record = freeze(&mut rows, original()).unwrap();
        let mut rows: Vec<ConfigurationRecord> =
            serde_json::from_slice(&serde_json::to_vec(&rows).unwrap()).unwrap();
        assert_eq!(freeze(&mut rows, original()).unwrap().intent, record.intent);
        assert!(validate_records(&[record.clone(), original()]).is_err());
        let mut wrong = original();
        wrong.authority.station_id = "ak:did_core:web:wrong.example".parse().unwrap();
        assert!(freeze(&mut rows, wrong).is_err());
        let mut response = AppletConfigurationResponseBody {
            request_id: record.intent.request_id.clone(),
            intent_digest: format!("sha256:{}", "1".repeat(64)).parse().unwrap(),
            source_response_body: None,
            admission_status: Status::Pending,
        };
        retain(&mut rows, &record, response.clone()).unwrap();
        response.admission_status = Status::NotStarted;
        assert_eq!(
            retain(&mut rows, &record, response.clone())
                .unwrap()
                .outcome
                .unwrap()
                .admission_status,
            Status::Pending
        );
        response.admission_status = Status::Accepted;
        let mut bad = response.clone();
        bad.intent_digest = format!("sha256:{}", "2".repeat(64)).parse().unwrap();
        assert!(retain(&mut rows, &record, bad).is_err());
        assert!(
            !retain(&mut rows, &record, response.clone())
                .unwrap()
                .pending()
        );
        response.admission_status = Status::Pending;
        assert!(!retain(&mut rows, &record, response).unwrap().pending());
        assert!(pending_for(&rows, &record.authority).unwrap().is_empty());
    }

    #[test]
    fn same_candidate_id_cannot_replace_the_original_proof_on_acceptance() {
        let mut rows = Vec::new();
        let record = freeze(&mut rows, original()).unwrap();
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/mls-roster-authority-fixture.json",
        )
        .unwrap();
        // Only the persistence boundary is exercised here. Use a signed Event
        // so that changing the proof alone leaves the Event ID intact.
        let event: arkret_wire::Event =
            serde_json::from_value(fixture["signed_member_event"].clone()).unwrap();
        let digest: arkret_wire::Hash = format!("sha256:{}", "1".repeat(64)).parse().unwrap();
        let mut response = AppletConfigurationResponseBody {
            request_id: record.intent.request_id.clone(),
            intent_digest: digest.clone(),
            admission_status: Status::Pending,
            source_response_body: Some(
                arkret_models_applet::AppletConfigurationExecutionResponseBody {
                    request_id: record.intent.request_id.clone(),
                    service_id: record.intent.service_id.clone(),
                    intent_digest: digest,
                    evaluated_at: event.created_at,
                    actor_id: None,
                    creation_refs: None,
                    status: arkret_models_applet::AppletConfigurationExecutionStatus::Candidate,
                    proof: arkret_models_applet::AppletConfigurationSignature {
                        verification_method: event
                            .producer_proof
                            .as_ref()
                            .unwrap()
                            .verification_method
                            .clone(),
                        signature: "A".repeat(86),
                    },
                    create_event: Some(Box::new(event)),
                },
            ),
        };
        retain(&mut rows, &record, response.clone()).unwrap();
        let frozen = serde_json::to_vec(&rows).unwrap();
        let mut changed = response.clone();
        changed
            .source_response_body
            .as_mut()
            .unwrap()
            .create_event
            .as_mut()
            .unwrap()
            .producer_proof = None;
        for status in [Status::Pending, Status::Accepted] {
            changed.admission_status = status;
            assert!(retain(&mut rows, &record, changed.clone()).is_err());
            assert_eq!(serde_json::to_vec(&rows).unwrap(), frozen);
        }
        response.admission_status = Status::Accepted;
        retain(&mut rows, &record, response.clone()).unwrap();
        let accepted = serde_json::to_vec(&rows).unwrap();
        retain(&mut rows, &record, response).unwrap();
        assert_eq!(serde_json::to_vec(&rows).unwrap(), accepted);
    }

    #[test]
    fn install_replay_and_cas_matrix_uses_only_explicit_recovery() {
        use AppletFailure::{Conflict, Other, Permission};
        let corpus: serde_json::Value = serde_json::from_str(include_str!(
            "../../arkret/spec/v1/artifacts/fixtures/managed-governance-fixture.json"
        ))
        .unwrap();
        let case = corpus["acceptance_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["case_id"] == "install_replay_and_cas_matrix")
            .unwrap();
        let steps: Vec<_> = case["input"]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|step| step.get("idempotency_key").is_some())
            .collect();
        let expected = case["expected"].as_array().unwrap();
        assert_eq!((steps.len(), expected.len()), (8, 8));
        let first = steps[0];
        let plan = arkret_wire::Hash::new(format!("sha256:{}", "11".repeat(32))).unwrap();
        let first_key = InstallDispatch::Confirm.idempotency_key(&plan);
        let mut recovery_key = None;
        for (index, (step, result)) in steps.iter().zip(expected).enumerate() {
            let status = result["status"].as_u64().unwrap() as u16;
            let same_body = [
                "caller",
                "originals_id",
                "body_tag",
                "plan_digest",
                "expected_commit_id",
            ]
            .iter()
            .all(|field| step[*field] == first[*field]);
            let same_key = step["idempotency_key"] == first["idempotency_key"];
            if status == 200 {
                assert!(same_body && step["authorized"] == true);
                assert_eq!(result["revision"], expected[0]["revision"]);
                assert_eq!(result["grants"], expected[0]["grants"]);
                let mode = if same_key {
                    InstallDispatch::Confirm
                } else {
                    InstallDispatch::RecoverReceipt
                };
                let key = mode.idempotency_key(&plan);
                assert_eq!(key == first_key, same_key);
                if !same_key {
                    recovery_key = Some(key);
                }
                continue;
            }
            let reason = result["reason_code"]
                .as_str()
                .unwrap_or_else(|| result["error_code"].as_str().unwrap());
            let problem = arkret_wire::Problem::from_code(reason, "installation rejected");
            assert_eq!(problem.code(), result["error_code"].as_str().unwrap());
            let expected_failure = match index {
                2 => {
                    assert!(same_key && !same_body);
                    Other
                }
                4 | 5 => {
                    assert!(!same_key && !same_body);
                    Conflict
                }
                6 => {
                    assert_eq!(step["authorized"], false);
                    Permission
                }
                7 => {
                    assert!(same_body && !same_key);
                    assert_eq!(result["grants"], 0);
                    assert_ne!(
                        Some(InstallDispatch::RecoverReceipt.idempotency_key(&plan)),
                        recovery_key
                    );
                    Conflict
                }
                _ => panic!("unexpected rejected install branch"),
            };
            assert_eq!(
                AppletFailure::from_problem(status, &problem, RetryHint::Absent),
                expected_failure,
                "{reason}"
            );
        }
        assert!(recovery_key.is_some());
    }

    #[test]
    fn typed_backoff_uses_the_longest_floor_and_never_parses_text() {
        use AppletFailure::*;
        for (status, expected) in [
            (401, Permission),
            (403, Permission),
            (409, Other),
            (412, Other),
            (422, Validation),
            (429, RateLimited(2)),
            (500, Other),
        ] {
            assert_eq!(
                AppletFailure::classify(Some(status), RetryHint::FloorMs(1001)),
                expected
            );
        }
        for hint in [RetryHint::Absent, RetryHint::MalformedOrOverflow] {
            assert_eq!(AppletFailure::classify(Some(429), hint), RateLimited(5));
        }
        let mismatch =
            arkret_wire::Problem::from_code("applet_install_plan_mismatch", "plan changed");
        assert_eq!(
            AppletFailure::from_problem(409, &mismatch, RetryHint::Absent),
            Conflict
        );
        assert_eq!(
            AppletFailure::from_problem(412, &mismatch, RetryHint::Absent),
            Other
        );
        let terminal =
            arkret_wire::Problem::from_code("failed_precondition", "applet_install_plan_mismatch");
        assert_eq!(
            AppletFailure::from_problem(409, &terminal, RetryHint::Absent),
            Other
        );
        let mut window = RetryWindow::default();
        window.observe(10, RateLimited(5));
        window.observe(20, RateLimited(1));
        assert_eq!(window.remaining(5009), Some(1));
        assert_eq!(window.remaining(5010), None);
        window.observe(5011, RateLimited(u64::MAX));
        assert!(window.remaining(5012).is_some());
    }
}
