//! One contiguous durable recipient queue window, scoped to one host session.
//! Persistence and session checks are host barriers. Only the final opaque
//! token issued for the persisted prefix may be acknowledged.
use std::collections::BTreeSet;

use arkret_models_kernel::device_messages::DeviceMessagesGetResponseBody;

use crate::{Error, Result};

#[derive(Debug, Default, Clone)]
pub struct DurableWindow {
    next: Option<String>,
    token: Option<String>,
    seen: BTreeSet<String>,
    complete: bool,
    failed: bool,
    deferred: bool,
}

impl DurableWindow {
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
    pub fn next_cursor(&self) -> Option<&str> {
        self.next.as_deref()
    }
    pub fn complete(&self) -> bool {
        self.complete
    }

    /// Record a previously journalled subscription frame as the first page.
    pub fn record_frame(
        &mut self,
        nonempty: bool,
        lost: bool,
        has_more: bool,
        token: Option<&str>,
        next: Option<&str>,
    ) -> Result<()> {
        self.append(None, nonempty, lost, has_more, token, next)
    }

    /// Call only once the entire page has crossed the durable journal barrier.
    pub fn record(
        &mut self,
        after: Option<&str>,
        page: &DeviceMessagesGetResponseBody,
    ) -> Result<()> {
        self.append(
            after,
            !page.deliveries.is_empty(),
            page.lost.unwrap_or(false),
            page.has_more,
            page.acknowledgement_token.as_deref(),
            page.next_cursor.as_deref(),
        )
    }

    /// Continue scanning unrelated deliveries while pinning the ACK before
    /// the first page whose durable journal is incomplete.
    pub fn defer(
        &mut self,
        after: Option<&str>,
        page: &DeviceMessagesGetResponseBody,
    ) -> Result<()> {
        self.deferred = true;
        self.record(after, page)
    }

    pub fn deferred(&self) -> bool {
        self.deferred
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
            || (nonempty && token.is_none())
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
        if nonempty && !self.deferred {
            self.token = token.map(str::to_owned);
        }
        self.next = next.map(str::to_owned);
        self.complete = !more;
        Ok(())
    }
}

/// Drain a bounded run. A failed fetch or journal leaves only the previously
/// committed prefix eligible. The host must recheck session identity inside
/// each callback, including immediately before submitting the single ACK.
pub async fn drain_device_pages<E: From<Error>>(
    mut window: DurableWindow,
    fetch: impl AsyncFn(Option<&str>) -> std::result::Result<DeviceMessagesGetResponseBody, E>,
    persist: impl AsyncFn(
        &[arkret_models_kernel::device_messages::RecipientDelivery],
    ) -> std::result::Result<(), E>,
    ack: impl AsyncFn(&str) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    let result: std::result::Result<(), E> = async {
        for _ in 0..32 {
            if window.complete() {
                return Ok::<(), E>(());
            }
            let cursor = window.next_cursor().map(str::to_owned);
            let page = fetch(cursor.as_deref()).await?;
            page.validate().map_err(Error::from)?;
            // Reject a gap or repeated continuation before journalling the
            // page. Only publish the staged ACK after the write barrier.
            let mut staged = window.clone();
            staged.record(cursor.as_deref(), &page)?;
            if !page.deliveries.is_empty() {
                persist(&page.deliveries).await?;
            }
            window = staged;
        }
        if !window.complete() {
            return Err(Error::Protocol("device backfill exceeded 32 pages".into()).into());
        }
        Ok(())
    }
    .await;
    if let Some(token) = window.token() {
        let submitted = ack(token).await;
        result?;
        return submitted;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    const NEXT: &str = "ak:cursor:p2";

    fn first() -> DurableWindow {
        let mut window = DurableWindow::default();
        window
            .record_frame(true, false, true, Some("one"), Some(NEXT))
            .unwrap();
        window
    }

    #[test]
    fn deferred_page_permits_tail_delivery_but_never_tail_ack() {
        let mut window = first();
        let page = DeviceMessagesGetResponseBody {
            deliveries: Vec::new(),
            acknowledgement_token: None,
            next_cursor: Some("ak:cursor:p3".into()),
            has_more: true,
            lost: None,
        };
        window.defer(Some(NEXT), &page).unwrap();
        assert!(window.deferred());
        assert_eq!(window.next_cursor(), Some("ak:cursor:p3"));
        window
            .append(Some("ak:cursor:p3"), true, false, false, Some("last"), None)
            .unwrap();
        assert!(window.complete());
        assert_eq!(window.token(), Some("one"));
    }

    #[test]
    fn limited_frame_and_tail_share_one_acknowledgement() {
        let mut window = first();
        assert_eq!(window.token(), Some("one"));
        assert!(!window.complete());
        window
            .append(Some(NEXT), true, false, false, Some("last"), None)
            .unwrap();
        assert!(window.complete());
        assert_eq!(window.token(), Some("last"));
        assert!(
            window
                .record_frame(true, false, false, Some("extra"), None)
                .is_err()
        );
        assert_eq!(window.token(), Some("last"));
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
            assert_eq!(w.token(), Some("one"));
        }
    }
}
