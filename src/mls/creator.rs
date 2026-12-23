//! A creator can resolve the winning Genesis even when history starts after it.
use arkret_models_applet::exact_current_state::{
    CurrentMlsGroup, ExactCurrentState, ExactCurrentStateReadRequestBody,
    ExactCurrentStateReadResponseBody, ExactCurrentStateSelector, MlsGroupExactCurrentSelector,
    NeverWrittenExactCurrentSelector,
};

pub fn group_request(realm_id: arkret_wire::RealmId) -> ExactCurrentStateReadRequestBody {
    ExactCurrentStateReadRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        selector: ExactCurrentStateSelector::MlsGroup(MlsGroupExactCurrentSelector::realm(
            realm_id,
        )),
    }
}

/// Consume the own Station client's request-bound, generation-checked reply.
pub fn current_group(
    response: ExactCurrentStateReadResponseBody,
) -> crate::Result<Option<CurrentMlsGroup>> {
    match response {
        ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::MlsGroup(group),
            ..
        } => Ok(Some(group)),
        ExactCurrentStateReadResponseBody::NeverWritten {
            selector: NeverWrittenExactCurrentSelector::MlsGroup(_),
            ..
        } => Ok(None),
        _ => Err(crate::Error::Protocol("unexpected exact MLS result".into())),
    }
}
