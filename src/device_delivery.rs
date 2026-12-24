//! Bound a resumable scan to one session. Cursors only select the next page.
//! Each acknowledgement belongs exclusively to its original ordered page.
use std::collections::BTreeSet;

use arkret_models_kernel::device_messages::DeviceMessagesGetResponseBody;

use crate::{Error, Result};

#[derive(Debug, Default, Clone)]
pub struct DurableWindow {
    next: Option<String>,
    seen: BTreeSet<String>,
    complete: bool,
    failed: bool,
}

impl DurableWindow {
    pub fn next_cursor(&self) -> Option<&str> {
        self.next.as_deref()
    }
    pub fn complete(&self) -> bool {
        self.complete
    }

    pub fn record(
        &mut self,
        after: Option<&str>,
        page: &DeviceMessagesGetResponseBody,
    ) -> Result<()> {
        page.validate().map_err(Error::from)?;
        self.append(
            after,
            !page.deliveries.is_empty(),
            page.lost.unwrap_or(false),
            page.has_more,
            page.acknowledgement_token.as_deref(),
            page.next_cursor.as_deref(),
        )
    }

    fn append(
        &mut self,
        after: Option<&str>,
        nonempty: bool,
        lost: bool,
        more: bool,
        token: Option<&str>,
        next: Option<&str>,
    ) -> Result<()> {
        if self.failed
            || self.complete
            || lost
            || after != self.next_cursor()
            || more != next.is_some()
            || (nonempty != token.is_some())
            || token.is_some_and(|t| t.is_empty() || t.chars().count() > 1024)
            || next.is_some_and(|c| {
                arkret_wire::cursor::validate_stream_cursor(c, "device messages cursor").is_err()
                    || self.seen.contains(c)
            })
        {
            self.failed = true;
            return Err(Error::Protocol("broken recipient delivery window".into()));
        }
        if let Some(c) = next {
            self.seen.insert(c.into());
        }
        self.next = next.map(str::to_owned);
        self.complete = !more;
        Ok(())
    }
}

/// Persist returns only page indices that crossed the host write barrier.
/// An isolated item or an entirely deferred page does not block later items.
pub async fn drain_device_pages<E: From<Error>>(
    mut window: DurableWindow,
    fetch: impl AsyncFn(Option<&str>) -> std::result::Result<DeviceMessagesGetResponseBody, E>,
    persist: impl AsyncFn(
        &[arkret_models_kernel::device_messages::RecipientDelivery],
    ) -> std::result::Result<Vec<u8>, E>,
    ack: impl AsyncFn(
        &arkret_models_kernel::device_messages::DeviceMessagesAcknowledgementRequestBody,
    ) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    for _ in 0..32 {
        if window.complete() {
            return Ok(());
        }
        let cursor = window.next_cursor().map(str::to_owned);
        let page = fetch(cursor.as_deref()).await?;
        window.record(cursor.as_deref(), &page)?;
        if !page.deliveries.is_empty() {
            let selected = persist(&page.deliveries).await?;
            if !selected.is_empty() {
                let body = page.acknowledgement(selected).map_err(Error::from)?;
                ack(&body).await?;
            }
        }
    }
    if !window.complete() {
        return Err(Error::Protocol("device backfill exceeded 32 pages".into()).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const NEXT: &str = "ak:cursor:p2";

    fn first() -> DurableWindow {
        let mut window = DurableWindow::default();
        window
            .append(None, true, false, true, Some("one"), Some(NEXT))
            .unwrap();
        window
    }

    #[test]
    fn empty_page_permits_tail_delivery() {
        let mut window = first();
        let page = DeviceMessagesGetResponseBody {
            deliveries: Vec::new(),
            acknowledgement_token: None,
            next_cursor: Some("ak:cursor:p3".into()),
            has_more: true,
            lost: None,
        };
        window.record(Some(NEXT), &page).unwrap();
        assert_eq!(window.next_cursor(), Some("ak:cursor:p3"));
        window
            .append(Some("ak:cursor:p3"), true, false, false, Some("last"), None)
            .unwrap();
        assert!(window.complete());
    }

    #[test]
    fn limited_frame_and_tail_have_independent_acknowledgements() {
        let mut window = first();
        assert!(!window.complete());
        window
            .append(Some(NEXT), true, false, false, Some("last"), None)
            .unwrap();
        assert!(window.complete());
        assert!(
            window
                .append(None, true, false, false, Some("extra"), None)
                .is_err()
        );
    }

    #[test]
    fn gaps_repeats_and_loss_cannot_expand_the_durable_prefix() {
        for (after, lost, token, next, more) in [
            (Some(NEXT), true, Some("bad"), None, false),
            (Some("ak:cursor:wrong"), false, Some("bad"), None, false),
            (Some(NEXT), false, Some("bad"), Some(NEXT), true),
            (Some(NEXT), false, None, None, false),
            (Some(NEXT), false, Some("bad"), None, true),
            (None, false, Some("bad"), None, false),
        ] {
            let mut w = first();
            assert!(w.append(after, true, lost, more, token, next).is_err());
            assert!(
                w.append(Some(NEXT), true, false, false, Some("later"), None)
                    .is_err()
            );
        }
    }
}
