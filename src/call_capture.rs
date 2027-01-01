//! Recording and transcript decisions over a verified current snapshot.
use arkret_models_collaboration::events_payloads::call::{
    CallCaptureResultStatus, CallFocus, CallLifecycleState, CallRecordingArtifactCurrentValue,
    CallRecordingState, CallStateCurrentValue, CallTranscriptArtifactCurrentValue,
    CallTranscriptState,
};
use arkret_models_crypto::{
    EncryptedAttachmentGroupStateRef, EncryptedAttachmentKeyAlgorithm, EncryptedAttachmentKeyRef,
    RecordingCaptureKind,
};
use arkret_wire::{
    CallId, CallRecordingId, CurrentSelector, CurrentState, DidCoreId, Hash, MLS_CIPHERSUITES,
    MlsGroupValue, RealmId, ScopeRef,
};

/// Local selection from a current disclosure. The server still decides the
/// complete permission, approvals, quota and current global refusals.
pub struct CallCaptureSource {
    pub scope: ScopeRef,
    pub recorder: DidCoreId,
    pub key_ref: EncryptedAttachmentKeyRef,
    pub digest: Hash,
}

impl CallCaptureSource {
    pub fn require_unchanged(&self, next: &Self) -> crate::Result<()> {
        if !(self.digest == next.digest
            && self.scope == next.scope
            && self.recorder == next.recorder
            && self.key_ref == next.key_ref)
        {
            return Err(crate::Error::Protocol(
                "Call capture sources changed during Grant selection; reload current state".into(),
            ));
        }
        Ok(())
    }
}

fn current_entry<'a>(
    entries: &'a [CurrentState],
    selector: &CurrentSelector,
) -> crate::Result<&'a CurrentState> {
    crate::call_media_lease::row(entries, selector)?
        .ok_or_else(|| crate::Error::Protocol("Call current source is unavailable".into()))
}

pub fn call_scope(
    parent: &ScopeRef,
    call: &CallId,
    entries: &[CurrentState],
) -> crate::Result<ScopeRef> {
    parent.validate_chat()?;
    let _ = current_entry(
        entries,
        &CurrentSelector::CallState {
            call_id: call.clone(),
        },
    )?;
    Ok(parent.clone())
}

pub fn capture_key<'a>(
    parent: &ScopeRef,
    call: &CallId,
    entries: &'a [CurrentState],
) -> crate::Result<(
    EncryptedAttachmentKeyRef,
    &'a CurrentState,
    &'a CurrentState,
)> {
    let scope = call_scope(parent, call, entries)?;
    let state = current_entry(
        entries,
        &CurrentSelector::CallState {
            call_id: call.clone(),
        },
    )?;
    let CurrentState::Value { value, .. } = state;
    let lifecycle: CallStateCurrentValue =
        crate::current_ingest::closed_current_value(value, "call_state")?;
    lifecycle
        .validate()
        .map_err(|e| crate::Error::Protocol(e.to_string()))?;
    if lifecycle.to != CallLifecycleState::Active {
        return Err(crate::Error::Protocol(
            "Capture requires a committed active Call".into(),
        ));
    }
    let group_scope = ScopeRef::call(scope.clone(), call.clone())?;
    let mls = current_entry(
        entries,
        &CurrentSelector::MlsGroup {
            scope_ref: group_scope.clone(),
        },
    )?;
    let CurrentState::Value { value, .. } = mls;
    let current: MlsGroupValue = crate::current_ingest::closed_current_value(value, "mls_group")?;
    if current.effective_scope != group_scope {
        return Err(crate::Error::Protocol(
            "Capture MLS value belongs to another effective scope".into(),
        ));
    }
    if current.current_key_access_revision != current.covered_key_access_revision {
        return Err(crate::Error::Protocol(
            "Capture requires a winning MLS epoch that covers current key access".into(),
        ));
    }
    if !MLS_CIPHERSUITES.iter().any(|suite| {
        suite.status == "active" && suite.canonical_id == current.cipher_suite.as_str()
    }) {
        return Err(crate::Error::Protocol(
            "Capture MLS current names an unsupported ciphersuite".into(),
        ));
    }
    if (current.epoch == 0) != (current.current_mls_commit_event_ref == current.genesis_event_ref) {
        return Err(crate::Error::Protocol(
            "Capture MLS current has inconsistent Genesis/epoch coordinates".into(),
        ));
    }
    let key_ref = EncryptedAttachmentKeyRef {
        algorithm: EncryptedAttachmentKeyAlgorithm::Mls,
        group_state_ref: EncryptedAttachmentGroupStateRef::Event(
            current.current_mls_commit_event_ref,
        ),
    };
    Ok((key_ref, state, mls))
}

pub fn call_capture_source(
    realm: &RealmId,
    call: &CallId,
    entries: &[CurrentState],
    kind: RecordingCaptureKind,
) -> crate::Result<CallCaptureSource> {
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let (key_ref, state, mls) = capture_key(&scope, call, entries)?;
    let focus = current_entry(
        entries,
        &CurrentSelector::CallFocus {
            call_id: call.clone(),
        },
    )?;
    let CurrentState::Value { value, .. } = focus;
    let selected: CallFocus = crate::current_ingest::closed_current_value(value, "call_focus")?;
    let media = current_entry(entries, &CurrentSelector::RealmSettings)?;
    let CurrentState::Value { value, .. } = media;
    let descriptor: arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue =
        crate::current_ingest::closed_current_value(&value["media_service"], "media_service")?;
    descriptor.validate()?;
    if !selected
        .session_focus
        .as_ref()
        .is_some_and(|focus| descriptor.foci.iter().any(|row| &row.focus_handle == focus))
    {
        return Err(crate::Error::Protocol(
            "Capture requires the committed focus in the current media descriptor".into(),
        ));
    }
    let supported = match kind {
        RecordingCaptureKind::Recording => descriptor.recording_supported,
        RecordingCaptureKind::Transcript => descriptor.transcription_supported,
    };
    if supported != Some(true) {
        return Err(crate::Error::Protocol(
            "Current media service does not support this capture kind".into(),
        ));
    }
    // Both Starts bind the same exact accepted winning MLS source. Each
    // capture kind still uses its own capability, processing policy and axis.
    let sources = [state, focus, media, mls];
    Ok(CallCaptureSource {
        scope,
        recorder: descriptor.service_id,
        key_ref,
        digest: Hash::new(arkret_canonical::canonical_sha256(&sources)?)?,
    })
}

pub fn active_capture_segments(
    realm: &ScopeRef,
    call: &CallId,
    entries: &[CurrentState],
    kind: RecordingCaptureKind,
) -> crate::Result<Vec<CallRecordingId>> {
    let _ = call_scope(realm, call, entries)?;
    let mut active = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for row in entries {
        let CurrentState::Value { selector, .. } = row;
        let id = match (kind, selector) {
            (
                RecordingCaptureKind::Recording,
                CurrentSelector::CallRecordingState {
                    call_id,
                    recording_id,
                },
            ) if call_id == call => recording_id,
            (
                RecordingCaptureKind::Transcript,
                CurrentSelector::CallTranscriptState {
                    call_id,
                    recording_id,
                },
            ) if call_id == call => recording_id,
            _ => continue,
        };
        if !seen.insert(id) {
            return Err(crate::Error::Protocol(
                "Capture current repeats a segment".into(),
            ));
        }
        if capture_state_is_active(row)? {
            active.push(id.clone());
        }
    }
    active.sort();
    Ok(active)
}

pub fn capture_segment_is_stopped(
    realm: &ScopeRef,
    call: &CallId,
    entries: &[CurrentState],
    segment: &CallRecordingId,
    kind: RecordingCaptureKind,
) -> crate::Result<bool> {
    let _ = call_scope(realm, call, entries)?;
    let selector = capture_selector(call, segment, kind);
    let row = current_entry(entries, &selector)?;
    Ok(!capture_state_is_active(row)?)
}

fn capture_selector(
    call: &CallId,
    segment: &CallRecordingId,
    kind: RecordingCaptureKind,
) -> CurrentSelector {
    match kind {
        RecordingCaptureKind::Recording => CurrentSelector::CallRecordingState {
            call_id: call.clone(),
            recording_id: segment.clone(),
        },
        RecordingCaptureKind::Transcript => CurrentSelector::CallTranscriptState {
            call_id: call.clone(),
            recording_id: segment.clone(),
        },
    }
}

pub(crate) fn capture_state_is_active(row: &CurrentState) -> crate::Result<bool> {
    let CurrentState::Value {
        selector, value, ..
    } = row;
    match selector {
        CurrentSelector::CallRecordingState { .. } => {
            match serde_json::from_value::<CallRecordingState>(value.clone())? {
                CallRecordingState::Recording => Ok(true),
                CallRecordingState::Stopped => Ok(false),
                _ => Err(crate::Error::Protocol(
                    "Artifact status cannot replace the native recording permission state".into(),
                )),
            }
        }
        CurrentSelector::CallTranscriptState { .. } => {
            match serde_json::from_value::<CallTranscriptState>(value.clone())? {
                CallTranscriptState::Transcribing => Ok(true),
                CallTranscriptState::Stopped => Ok(false),
                _ => Err(crate::Error::Protocol(
                    "Artifact status cannot replace the native transcript permission state".into(),
                )),
            }
        }
        _ => Err(crate::Error::Protocol(
            "Not a capture permission current selector".into(),
        )),
    }
}

pub fn artifact_status(
    entries: &[CurrentState],
    call_id: &CallId,
    segment: &CallRecordingId,
    kind: RecordingCaptureKind,
) -> crate::Result<Option<CallCaptureResultStatus>> {
    let selector = match kind {
        RecordingCaptureKind::Recording => CurrentSelector::CallRecordingArtifact {
            call_id: call_id.clone(),
            recording_id: segment.clone(),
        },
        RecordingCaptureKind::Transcript => CurrentSelector::CallTranscriptArtifact {
            call_id: call_id.clone(),
            recording_id: segment.clone(),
        },
    };
    let Some(CurrentState::Value { value, .. }) = crate::call_media_lease::row(entries, &selector)?
    else {
        return Ok(None);
    };
    Ok(Some(match kind {
        RecordingCaptureKind::Recording => {
            crate::current_ingest::closed_current_value::<CallRecordingArtifactCurrentValue>(
                value,
                "call_recording_artifact",
            )?
            .status
        }
        RecordingCaptureKind::Transcript => {
            crate::current_ingest::closed_current_value::<CallTranscriptArtifactCurrentValue>(
                value,
                "call_transcript_artifact",
            )?
            .status
        }
    }))
}

/// Client progress for one native capture axis. A stopped permission and
/// completion of its encrypted artifact are independent observations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CapturePhase {
    #[default]
    Off,
    Pending,
    Active,
    Stopped,
    Ready,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureSegment {
    pub epoch: u64,
    pub call: CallId,
    pub kind: RecordingCaptureKind,
    pub id: CallRecordingId,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaptureState {
    segment: Option<CaptureSegment>,
    phase: CapturePhase,
}

impl CaptureState {
    pub fn pending(segment: CaptureSegment) -> Self {
        Self {
            segment: Some(segment),
            phase: CapturePhase::Pending,
        }
    }

    pub fn phase(&self) -> CapturePhase {
        self.phase
    }

    pub fn segment(&self) -> Option<&CaptureSegment> {
        self.segment.as_ref()
    }

    pub fn is_active_capture(&self) -> bool {
        matches!(self.phase, CapturePhase::Pending | CapturePhase::Active)
    }

    pub fn for_call(&self, epoch: u64, call: &CallId, kind: RecordingCaptureKind) -> Self {
        if self
            .segment
            .as_ref()
            .is_some_and(|s| s.epoch == epoch && s.call == *call && s.kind == kind)
        {
            self.clone()
        } else {
            Self::default()
        }
    }

    pub fn committed_start(&mut self, segment: &CaptureSegment) -> bool {
        if self.segment.as_ref() != Some(segment) || self.phase != CapturePhase::Pending {
            return false;
        }
        self.phase = CapturePhase::Active;
        true
    }

    pub fn committed_stop(&mut self, segment: &CaptureSegment) -> bool {
        if self.segment.as_ref() != Some(segment) || !self.is_active_capture() {
            return false;
        }
        self.phase = CapturePhase::Stopped;
        true
    }

    pub fn observe_artifact(
        &mut self,
        segment: &CaptureSegment,
        status: CallCaptureResultStatus,
    ) -> bool {
        if self.segment.as_ref() != Some(segment) || self.phase != CapturePhase::Stopped {
            return false;
        }
        self.phase = match status {
            CallCaptureResultStatus::Ready => CapturePhase::Ready,
            CallCaptureResultStatus::Failed => CapturePhase::Failed,
            CallCaptureResultStatus::Pending => return false,
        };
        true
    }
}

/// Read permission and artifact from a single authenticated cut. Missing
/// permission rows cannot attest Stop, and stale rows cannot revive a segment.
pub fn project_capture(
    scope: &ScopeRef,
    call: &CallId,
    entries: &[CurrentState],
    kind: RecordingCaptureKind,
    epoch: u64,
    previous: &CaptureState,
) -> crate::Result<CaptureState> {
    let mut state = previous.for_call(epoch, call, kind);
    let active = active_capture_segments(scope, call, entries, kind)?;
    match active.as_slice() {
        [id] => {
            let current = CaptureSegment {
                epoch,
                call: call.clone(),
                kind,
                id: id.clone(),
            };
            if state.segment() != Some(&current) {
                state = CaptureState::pending(current.clone());
            }
            state.committed_start(&current);
        }
        [] => {
            if let Some(segment) = state.segment().cloned() {
                let selector = capture_selector(call, &segment.id, kind);
                if let Some(row) = crate::call_media_lease::row(entries, &selector)?
                    && !capture_state_is_active(row)?
                {
                    state.committed_stop(&segment);
                    if let Some(status) = artifact_status(entries, call, &segment.id, kind)? {
                        state.observe_artifact(&segment, status);
                    }
                }
            }
        }
        _ => {
            return Err(crate::Error::Protocol(
                "Multiple native capture segments require an explicit segment selection".into(),
            ));
        }
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use arkret_wire::{CurrentRevision, StreamCommitId};
    use serde_json::json;

    use super::*;

    #[test]
    fn receipts_cannot_cross_sessions_segments_or_capture_axes() {
        let segment = CaptureSegment {
            epoch: 7,
            call: CallId::new("ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz").unwrap(),
            kind: RecordingCaptureKind::Recording,
            id: CallRecordingId::new("segment-1").unwrap(),
        };
        let mut state = CaptureState::pending(segment.clone());
        for stale in [
            CaptureSegment {
                epoch: 8,
                ..segment.clone()
            },
            CaptureSegment {
                kind: RecordingCaptureKind::Transcript,
                ..segment.clone()
            },
            CaptureSegment {
                id: CallRecordingId::new("segment-2").unwrap(),
                ..segment.clone()
            },
        ] {
            assert!(!state.committed_start(&stale));
            assert!(!state.committed_stop(&stale));
        }
        assert!(state.committed_start(&segment));
        assert!(!state.observe_artifact(&segment, CallCaptureResultStatus::Ready));
        assert!(state.committed_stop(&segment));
        assert!(!state.observe_artifact(&segment, CallCaptureResultStatus::Pending));
        assert!(state.observe_artifact(&segment, CallCaptureResultStatus::Failed));
        assert!(!state.observe_artifact(&segment, CallCaptureResultStatus::Ready));
        assert!(!state.committed_start(&segment));
        assert_eq!(state.phase(), CapturePhase::Failed);
        assert_eq!(
            state.for_call(8, &segment.call, segment.kind),
            CaptureState::default()
        );
    }

    #[test]
    fn duplicate_stopped_rows_cannot_authorize_a_second_start() {
        let scope = ScopeRef::Realm {
            realm_id: crate::test_fixtures::realm_id(),
        };
        let call = CallId::new("ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz").unwrap();
        let id = CallRecordingId::new("segment-1").unwrap();
        let entry = |selector, value| CurrentState::Value {
            selector,
            value,
            revision: CurrentRevision {
                commit_id: StreamCommitId::from_digest([2; 32]),
                stream_position: 2,
            },
        };
        for (kind, selector) in [
            (
                RecordingCaptureKind::Recording,
                CurrentSelector::CallRecordingState {
                    call_id: call.clone(),
                    recording_id: id.clone(),
                },
            ),
            (
                RecordingCaptureKind::Transcript,
                CurrentSelector::CallTranscriptState {
                    call_id: call.clone(),
                    recording_id: id.clone(),
                },
            ),
        ] {
            let mut rows = vec![
                entry(
                    CurrentSelector::CallState {
                        call_id: call.clone(),
                    },
                    json!({"from":"connecting","to":"active"}),
                ),
                entry(selector.clone(), json!("stopped")),
            ];
            assert!(
                active_capture_segments(&scope, &call, &rows, kind)
                    .unwrap()
                    .is_empty()
            );
            assert!(capture_segment_is_stopped(&scope, &call, &rows, &id, kind).unwrap());
            let mut live = rows.clone();
            live[1] = entry(
                selector.clone(),
                match kind {
                    RecordingCaptureKind::Recording => json!("recording"),
                    RecordingCaptureKind::Transcript => json!("transcribing"),
                },
            );
            let project = |cut: &[CurrentState], previous: &CaptureState| {
                project_capture(&scope, &call, cut, kind, 7, previous).unwrap()
            };
            let active = project(&live, &CaptureState::default());
            assert_eq!(active.phase(), CapturePhase::Active);
            assert_eq!(project(&rows[..1], &active), active);
            let stopped = project(&rows, &active);
            assert_eq!(stopped.phase(), CapturePhase::Stopped);
            assert_eq!(project(&live, &stopped), stopped);
            rows.push(entry(selector, json!("stopped")));
            assert!(active_capture_segments(&scope, &call, &rows, kind).is_err());
            assert!(capture_segment_is_stopped(&scope, &call, &rows, &id, kind).is_err());
        }
    }
}
