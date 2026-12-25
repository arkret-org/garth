//! Synthesis track realtime collaboration coordinator.
//!
//! Manages encrypted Signal frames carrying [`SynthesisCursorPresence`] and
//! [`SynthesisIncrementalUpdate`] keyed by
//! `(realm_id, strand_id, base_synthesis_commit_id)`. Detects stale
//! `base_synthesis_commit_id` / `expected_synthesis_commit_id` anchors and
//! forces re-anchoring to the authoritative committed snapshot rather than
//! retrying against a stale base.

use std::collections::BTreeMap;

use arkret_models_collaboration::events_payloads::strand::StrandPatchPayload;
use arkret_models_collaboration::synthesis_collab_signal::{
    SynthesisCollabSignalPlaintext, SynthesisCursorPresence, SynthesisIncrementalUpdate,
};
use arkret_wire::{DeviceId, EventKind, Patch, RealmId, StrandId, StreamCommitId};
use thiserror::Error;

/// Default number of buffered incremental updates before requesting a checkpoint flush.
pub const DEFAULT_CHECKPOINT_THRESHOLD_UPDATES: usize = 16;

/// Immutable coordination key identifying a Synthesis realtime session window.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SynthesisCollabSessionKey {
    pub realm_id: RealmId,
    pub strand_id: StrandId,
    pub base_synthesis_commit_id: Option<StreamCommitId>,
}

/// Outcome of applying an inbound peer Signal frame to the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SynthesisSignalOutcome {
    CursorUpdated {
        device_id: DeviceId,
    },
    UpdateBuffered {
        pending_count: usize,
        flush_recommended: bool,
    },
    IgnoredStaleSequence {
        device_id: DeviceId,
        last_sequence: u64,
        observed_sequence: u64,
    },
    StrandMismatch {
        expected_strand_id: StrandId,
        observed_strand_id: StrandId,
    },
    ReanchorRequired {
        expected_base: Option<StreamCommitId>,
        observed_base: Option<StreamCommitId>,
    },
}

/// Draft checkpoint payload for flushing buffered Synthesis edits as `ak.strand.update`.
#[derive(Clone, Debug)]
pub struct SynthesisCollabCheckpointDraft {
    pub event_kind: EventKind,
    pub realm_id: RealmId,
    pub payload: StrandPatchPayload,
}

/// Errors produced by Synthesis collaboration validation or checkpoint construction.
#[derive(Debug, Error)]
pub enum SynthesisCollabError {
    #[error("invalid synthesis collaboration signal: {0}")]
    InvalidSignal(String),
    #[error("invalid checkpoint threshold: must be at least 1")]
    InvalidThreshold,
    #[error("invalid checkpoint patch: {0}")]
    InvalidCheckpointPatch(String),
}

/// Runtime-neutral coordinator for Synthesis cursor presence and Yjs v2 updates.
#[derive(Clone, Debug)]
pub struct SynthesisCollabSession {
    key: SynthesisCollabSessionKey,
    checkpoint_threshold_updates: usize,
    peer_cursors: BTreeMap<DeviceId, SynthesisCursorPresence>,
    last_update_sequence: BTreeMap<DeviceId, u64>,
    pending_updates: Vec<SynthesisIncrementalUpdate>,
    reanchor_required: bool,
}

impl SynthesisCollabSession {
    /// Start a new session anchored to `base_synthesis_commit_id`.
    pub fn new(
        realm_id: RealmId,
        strand_id: StrandId,
        base_synthesis_commit_id: Option<StreamCommitId>,
        checkpoint_threshold_updates: usize,
    ) -> Result<Self, SynthesisCollabError> {
        if checkpoint_threshold_updates == 0 {
            return Err(SynthesisCollabError::InvalidThreshold);
        }
        Ok(Self {
            key: SynthesisCollabSessionKey {
                realm_id,
                strand_id,
                base_synthesis_commit_id,
            },
            checkpoint_threshold_updates,
            peer_cursors: BTreeMap::new(),
            last_update_sequence: BTreeMap::new(),
            pending_updates: Vec::new(),
            reanchor_required: false,
        })
    }

    pub fn key(&self) -> &SynthesisCollabSessionKey {
        &self.key
    }

    pub fn peer_cursors(&self) -> &BTreeMap<DeviceId, SynthesisCursorPresence> {
        &self.peer_cursors
    }

    pub fn pending_updates(&self) -> &[SynthesisIncrementalUpdate] {
        &self.pending_updates
    }

    pub fn needs_reanchor(&self) -> bool {
        self.reanchor_required
    }

    /// Apply a validated inbound peer Signal plaintext frame.
    pub fn apply_signal(
        &mut self,
        sender_device_id: DeviceId,
        signal: SynthesisCollabSignalPlaintext,
    ) -> Result<SynthesisSignalOutcome, SynthesisCollabError> {
        signal
            .validate()
            .map_err(|error| SynthesisCollabError::InvalidSignal(error.to_string()))?;

        if signal.strand_id() != &self.key.strand_id {
            return Ok(SynthesisSignalOutcome::StrandMismatch {
                expected_strand_id: self.key.strand_id.clone(),
                observed_strand_id: signal.strand_id().clone(),
            });
        }

        if signal.base_synthesis_commit_id() != self.key.base_synthesis_commit_id.as_ref() {
            self.reanchor_required = true;
            return Ok(SynthesisSignalOutcome::ReanchorRequired {
                expected_base: self.key.base_synthesis_commit_id.clone(),
                observed_base: signal.base_synthesis_commit_id().cloned(),
            });
        }

        match signal {
            SynthesisCollabSignalPlaintext::CursorPresence(cursor) => {
                if let Some(existing) = self.peer_cursors.get(&sender_device_id)
                    && cursor.payload_sequence.get() <= existing.payload_sequence.get()
                {
                    return Ok(SynthesisSignalOutcome::IgnoredStaleSequence {
                        device_id: sender_device_id,
                        last_sequence: existing.payload_sequence.get(),
                        observed_sequence: cursor.payload_sequence.get(),
                    });
                }
                self.peer_cursors.insert(sender_device_id.clone(), cursor);
                Ok(SynthesisSignalOutcome::CursorUpdated {
                    device_id: sender_device_id,
                })
            }
            SynthesisCollabSignalPlaintext::IncrementalUpdate(update) => {
                let seq = update.payload_sequence.get();
                if let Some(&last_seq) = self.last_update_sequence.get(&sender_device_id)
                    && seq <= last_seq
                {
                    return Ok(SynthesisSignalOutcome::IgnoredStaleSequence {
                        device_id: sender_device_id,
                        last_sequence: last_seq,
                        observed_sequence: seq,
                    });
                }
                self.last_update_sequence.insert(sender_device_id, seq);
                self.pending_updates.push(update);
                let pending_count = self.pending_updates.len();
                Ok(SynthesisSignalOutcome::UpdateBuffered {
                    pending_count,
                    flush_recommended: self.should_flush_checkpoint(false),
                })
            }
        }
    }

    /// Buffer a local incremental update authored on the current session base.
    pub fn record_local_update(
        &mut self,
        update: SynthesisIncrementalUpdate,
    ) -> Result<bool, SynthesisCollabError> {
        update
            .validate()
            .map_err(|error| SynthesisCollabError::InvalidSignal(error.to_string()))?;
        if update.strand_id != self.key.strand_id {
            return Err(SynthesisCollabError::InvalidSignal(
                "local update strand_id does not match session".into(),
            ));
        }
        if update.base_synthesis_commit_id != self.key.base_synthesis_commit_id {
            self.reanchor_required = true;
            return Err(SynthesisCollabError::InvalidSignal(
                "local update base_synthesis_commit_id is stale; re-anchor required".into(),
            ));
        }
        self.pending_updates.push(update);
        Ok(self.should_flush_checkpoint(false))
    }

    /// Remove a departing peer's cursor presence.
    pub fn remove_peer(&mut self, device_id: &DeviceId) {
        self.peer_cursors.remove(device_id);
        self.last_update_sequence.remove(device_id);
    }

    /// Whether a checkpoint `ak.strand.update` should be flushed now.
    pub fn should_flush_checkpoint(&self, leaving: bool) -> bool {
        if self.reanchor_required {
            return false;
        }
        !self.pending_updates.is_empty()
            && (leaving || self.pending_updates.len() >= self.checkpoint_threshold_updates)
    }

    /// Handle an `expected_synthesis_commit_id` staleness conflict or new
    /// authoritative committed snapshot by discarding stale buffers and
    /// re-anchoring to `authoritative_commit_id`.
    pub fn reanchor_to_authoritative_commit(
        &mut self,
        authoritative_commit_id: Option<StreamCommitId>,
    ) {
        self.key.base_synthesis_commit_id = authoritative_commit_id;
        self.pending_updates.clear();
        self.peer_cursors.clear();
        self.last_update_sequence.clear();
        self.reanchor_required = false;
    }

    /// Build an `ak.strand.update` checkpoint draft bound to the current
    /// `base_synthesis_commit_id`. Refuses to build while re-anchor is pending.
    pub fn build_checkpoint_draft(
        &self,
        patch: Patch,
        expected_commit_id: Option<StreamCommitId>,
    ) -> Result<SynthesisCollabCheckpointDraft, SynthesisCollabError> {
        if self.reanchor_required {
            return Err(SynthesisCollabError::InvalidCheckpointPatch(
                "session base_synthesis_commit_id is stale; re-anchor before checkpointing".into(),
            ));
        }
        patch
            .validate()
            .map_err(|error| SynthesisCollabError::InvalidCheckpointPatch(error.to_string()))?;
        Ok(SynthesisCollabCheckpointDraft {
            event_kind: EventKind::StrandUpdate,
            realm_id: self.key.realm_id.clone(),
            payload: StrandPatchPayload {
                strand_id: self.key.strand_id.clone(),
                patch,
                expected_synthesis_commit_id: Some(self.key.base_synthesis_commit_id.clone()),
                expected_commit_id,
            },
        })
    }

    /// Drain buffered incremental updates after a checkpoint has been accepted or discarded.
    pub fn take_pending_updates(&mut self) -> Vec<SynthesisIncrementalUpdate> {
        std::mem::take(&mut self.pending_updates)
    }
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::signal_plaintext::SignalSequence;
    use arkret_models_collaboration::synthesis_collab_signal::SynthesisCrdtFormat;

    use super::*;

    fn sample_realm_id() -> RealmId {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x01;
        bytes[1] = 0x10;
        RealmId::new(arkret_identifiers::encode_event_token("ak:realm:", bytes)).unwrap()
    }

    fn sample_strand_id(seed: u8) -> StrandId {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x01;
        bytes[1] = seed;
        StrandId::new(arkret_identifiers::encode_event_token("ak:strand:", bytes)).unwrap()
    }

    fn sample_device_id(seed: u8) -> DeviceId {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x01;
        bytes[1] = seed;
        DeviceId::new(arkret_identifiers::encode_event_token("ak:device:", bytes)).unwrap()
    }

    fn cursor_frame(
        strand_id: &StrandId,
        base: Option<StreamCommitId>,
        seq: u64,
        offset: u64,
    ) -> SynthesisCollabSignalPlaintext {
        SynthesisCollabSignalPlaintext::CursorPresence(SynthesisCursorPresence {
            strand_id: strand_id.clone(),
            base_synthesis_commit_id: base,
            payload_sequence: SignalSequence::new(seq),
            anchor_offset: offset,
            head_offset: offset,
        })
    }

    fn update_frame(
        strand_id: &StrandId,
        base: Option<StreamCommitId>,
        seq: u64,
    ) -> SynthesisCollabSignalPlaintext {
        SynthesisCollabSignalPlaintext::IncrementalUpdate(SynthesisIncrementalUpdate {
            strand_id: strand_id.clone(),
            base_synthesis_commit_id: base,
            payload_sequence: SignalSequence::new(seq),
            crdt_format: SynthesisCrdtFormat::YjsUpdateV2,
            state_vector_base64url: None,
            update_base64url: "AQIDBA".to_owned(),
        })
    }

    #[test]
    fn tracks_peer_cursors_and_buffers_updates_until_threshold() {
        let realm = sample_realm_id();
        let strand = sample_strand_id(1);
        let peer = sample_device_id(2);
        let base = Some(StreamCommitId::from_digest([0xaa; 32]));
        let mut session = SynthesisCollabSession::new(realm, strand.clone(), base.clone(), 2)
            .expect("valid session");

        assert_eq!(
            session
                .apply_signal(peer.clone(), cursor_frame(&strand, base.clone(), 5, 12))
                .unwrap(),
            SynthesisSignalOutcome::CursorUpdated {
                device_id: peer.clone()
            }
        );
        assert!(matches!(
            session
                .apply_signal(peer.clone(), cursor_frame(&strand, base.clone(), 5, 99))
                .unwrap(),
            SynthesisSignalOutcome::IgnoredStaleSequence { .. }
        ));
        assert_eq!(session.peer_cursors()[&peer].anchor_offset, 12);

        assert_eq!(
            session
                .apply_signal(peer.clone(), update_frame(&strand, base.clone(), 1))
                .unwrap(),
            SynthesisSignalOutcome::UpdateBuffered {
                pending_count: 1,
                flush_recommended: false,
            }
        );
        assert!(session.should_flush_checkpoint(true));
        assert!(!session.should_flush_checkpoint(false));

        assert_eq!(
            session
                .apply_signal(peer, update_frame(&strand, base, 2))
                .unwrap(),
            SynthesisSignalOutcome::UpdateBuffered {
                pending_count: 2,
                flush_recommended: true,
            }
        );
    }

    #[test]
    fn stale_base_forces_reanchor_before_checkpoint_draft() {
        let realm = sample_realm_id();
        let strand = sample_strand_id(1);
        let peer = sample_device_id(2);
        let base_v1 = Some(StreamCommitId::from_digest([0x11; 32]));
        let base_v2 = Some(StreamCommitId::from_digest([0x22; 32]));
        let mut session = SynthesisCollabSession::new(realm, strand.clone(), base_v1.clone(), 4)
            .expect("valid session");

        session
            .apply_signal(peer.clone(), update_frame(&strand, base_v1.clone(), 1))
            .unwrap();

        let outcome = session
            .apply_signal(peer, update_frame(&strand, base_v2.clone(), 2))
            .unwrap();
        assert_eq!(
            outcome,
            SynthesisSignalOutcome::ReanchorRequired {
                expected_base: base_v1,
                observed_base: base_v2.clone(),
            }
        );
        assert!(session.needs_reanchor());

        let mut patch = Patch::new();
        patch.insert("tracks.synthesis.content", "updated").unwrap();
        assert!(session.build_checkpoint_draft(patch.clone(), None).is_err());

        session.reanchor_to_authoritative_commit(base_v2.clone());
        assert!(!session.needs_reanchor());
        assert!(session.pending_updates().is_empty());

        let draft = session.build_checkpoint_draft(patch, None).unwrap();
        assert_eq!(draft.event_kind, EventKind::StrandUpdate);
        assert_eq!(draft.payload.expected_synthesis_commit_id, Some(base_v2));
    }
}
