//! Scope-keyed checkpoint installation. Hosts own storage, secrets and session
//! fences; the engine owns the stage -> durable -> publish ordering.

use std::future::Future;

use arkret_models_crypto::RecipientMlsDurableReceipt;
use arkret_wire::{EventId, ScopeRef};

use super::checkpoint::MlsLocalCheckpointEnvelope;
use crate::{Error, MaybeSend, Result};

pub fn scope_checkpoint_key(scope: &ScopeRef) -> std::result::Result<String, String> {
    String::from_utf8(
        scope
            .canonical_effective_scope_key_bytes()
            .map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("MLS scope key is not UTF-8: {error}"))
}

pub fn validate_checkpoint_group(group_id: &str) -> std::result::Result<(), String> {
    if group_id.trim().is_empty() {
        return Err("MLS storage requires mls_group_id".into());
    }
    Ok(())
}

pub struct MlsCheckpointInstall {
    pub scope: ScopeRef,
    pub checkpoint: MlsLocalCheckpointEnvelope,
    pub accepted_event_id: EventId,
    /// Persist in the same unit as a joined checkpoint; send only after
    /// durability. A retry retains these exact signed bytes.
    pub consume: Option<RecipientMlsDurableReceipt>,
}

pub trait MlsCheckpointPort: MaybeSend {
    type Staged: MlsCheckpointStage;

    /// Capture the session fence and release every host store borrow before
    /// returning. The stage owns the host's cancellation semantics; retained
    /// checkpoint/consume tuples must never be delivered before durability.
    fn stage(self, install: MlsCheckpointInstall) -> Result<Self::Staged>;
}

pub trait MlsCheckpointStage: MaybeSend {
    fn make_durable(&mut self) -> impl Future<Output = Result<()>> + MaybeSend;

    /// Recheck the captured session before publishing readiness. A cancelled
    /// future never calls this method; a durable checkpoint may be recovered
    /// on restart without claiming it was published in the retired session.
    fn publish(self) -> Result<()>;
}

pub async fn install_checkpoint<P: MlsCheckpointPort>(
    port: P,
    install: MlsCheckpointInstall,
) -> Result<()> {
    if scope_checkpoint_key(&install.scope).map_err(crate::Error::Protocol)?
        != install.checkpoint.scope_key
    {
        return Err(Error::Protocol(
            "MLS checkpoint belongs to another scope".into(),
        ));
    }
    validate_checkpoint_group(&install.checkpoint.group_id).map_err(Error::Protocol)?;
    let mut staged = port.stage(install)?;
    staged.make_durable().await?;
    staged.publish()
}
