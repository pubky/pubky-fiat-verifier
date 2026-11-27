//! Slow-poll fallback for lost webhooks (design §3.3.3). Open fiat
//! correlations with a session are polled in bounded batches using
//! `last_polled_at` round-robin ordering with `paid` rows prioritized first;
//! abandoned `created` checkouts whose expiry has passed beyond the grace
//! window are excluded so they never starve newer checkouts. The same loop
//! performs delay-elapsed promotion, in which case the pull that just
//! happened is the fresh promotion-time re-pull.
//!
//! The same loop is the reversal watch: confirmed correlations are re-pulled
//! every `recheck_interval` for as long as the processors accept a refund or
//! a dispute (`window`), so a reversal whose webhook was lost, rejected or
//! never configured is still recorded. Transient `Unavailable` pulls record an
//! exponential backoff (`reversal_retry_after`) rather than retrying failing
//! rows every tick and starving healthy rows; webhooks remain immediate.

use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;

use crate::store::{CorrelationState, CorrelationStore};
use crate::verification::{pull_and_apply, Processors, PullOutcome};

/// Grace period after `checkout_expires_at` during which an unpaid `created`
/// checkout is still eligible for slow-poll recovery (covers late async
/// settlement notifications). Beyond this grace window, abandoned checkouts
/// drop out of the poll set unless a buyer re-mints a fresh session.
pub const OPEN_CHECKOUT_EXPIRED_GRACE: Duration = Duration::from_secs(24 * 3600);

/// Maximum age for legacy `created` rows lacking `checkout_expires_at` before
/// they drop out of the open slow-poll set.
pub const LEGACY_OPEN_MAX_AGE: Duration = Duration::from_secs(48 * 3600);

/// Base exponential backoff after the first `Unavailable` reversal check (2 minutes).
pub const DEFAULT_REVERSAL_FAILURE_BACKOFF_BASE: Duration = Duration::from_secs(120);

/// Maximum exponential backoff for repeated `Unavailable` reversal checks (24 hours).
pub const DEFAULT_REVERSAL_FAILURE_BACKOFF_MAX: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReversalWatch {
    /// How long after confirmation a reversal is still looked for.
    pub window: Duration,
    /// Minimum time between two successful reversal checks of the same correlation.
    pub recheck_interval: Duration,
    /// Initial retry delay after a reversal check returns `Unavailable`.
    pub failure_backoff_base: Duration,
    /// Upper bound on exponential backoff for repeated `Unavailable` checks.
    pub failure_backoff_max: Duration,
}

impl ReversalWatch {
    pub fn new(window: Duration, recheck_interval: Duration) -> Self {
        let failure_backoff_base = DEFAULT_REVERSAL_FAILURE_BACKOFF_BASE
            .min(recheck_interval)
            .max(Duration::from_secs(1));
        let failure_backoff_max = DEFAULT_REVERSAL_FAILURE_BACKOFF_MAX.max(recheck_interval);
        Self {
            window,
            recheck_interval,
            failure_backoff_base,
            failure_backoff_max,
        }
    }
}

/// Exponential backoff for consecutive `Unavailable` reversal checks:
/// `base * 2^(consecutive_failures - 1)`, capped at `max.max(base)`.
pub fn reversal_failure_backoff(
    consecutive_failures: u32,
    base: Duration,
    max: Duration,
) -> Duration {
    let cap = max.max(base);
    let shift = consecutive_failures.saturating_sub(1).min(30);
    let factor = 1u32 << shift;
    base.saturating_mul(factor).min(cap)
}

pub async fn run(
    store: Arc<dyn CorrelationStore>,
    processors: Arc<Processors>,
    poll_interval: Duration,
    settlement_delay: Duration,
    reversal_watch: ReversalWatch,
) {
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        tick(
            &store,
            &processors,
            settlement_delay,
            reversal_watch,
            OffsetDateTime::now_utc(),
        )
        .await;
    }
}

/// One poll pass: open correlations first, then the reversal watch.
pub async fn tick(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    settlement_delay: Duration,
    reversal_watch: ReversalWatch,
    now: OffsetDateTime,
) {
    poll_open(store, processors, settlement_delay, now).await;
    watch_confirmed(store, processors, reversal_watch, now).await;
}

async fn poll_open(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    settlement_delay: Duration,
    now: OffsetDateTime,
) {
    let expired_before_unix = (now - OPEN_CHECKOUT_EXPIRED_GRACE).unix_timestamp();
    let legacy_created_after = now - LEGACY_OPEN_MAX_AGE;
    let open = match store
        .open_fiat_correlations(expired_before_unix, legacy_created_after)
        .await
    {
        Ok(open) => open,
        Err(error) => {
            tracing::error!(%error, "poll worker could not list open correlations");
            return;
        }
    };
    for correlation in open {
        let outcome = pull_and_apply(store, processors, &correlation, now).await;
        let mut still_open = true;
        match outcome {
            PullOutcome::Reversed => {
                still_open = false;
            }
            PullOutcome::Paid {
                amount_matched: true,
            } => {
                // Re-read: pull_and_apply may have just set paid_at.
                if let Ok(Some(refreshed)) = store
                    .get(&correlation.creator, &correlation.bundle_id)
                    .await
                {
                    if refreshed.state == CorrelationState::Paid {
                        if let Some(paid_at) = refreshed.paid_at {
                            if now >= paid_at + settlement_delay {
                                match store
                                    .mark_confirmed(&refreshed.creator, &refreshed.bundle_id, now)
                                    .await
                                {
                                    Ok(true) => {
                                        still_open = false;
                                        tracing::info!(
                                            creator = %refreshed.creator,
                                            bundle_id = %refreshed.bundle_id,
                                            "fiat payment confirmed by poll worker (delay elapsed, pull verified)"
                                        );
                                    }
                                    Ok(false) => {
                                        still_open = false;
                                        tracing::info!(
                                            creator = %refreshed.creator,
                                            bundle_id = %refreshed.bundle_id,
                                            "poll worker promotion skipped: the correlation is no longer paid"
                                        );
                                    }
                                    Err(error) => {
                                        tracing::error!(
                                            %error,
                                            "poll worker failed to persist confirmation"
                                        );
                                    }
                                }
                            }
                        }
                    } else {
                        still_open = false;
                    }
                }
            }
            PullOutcome::Paid {
                amount_matched: false,
            }
            | PullOutcome::Unpaid
            | PullOutcome::Unavailable => {}
        }
        if still_open {
            if let Err(error) = store
                .mark_open_polled(&correlation.creator, &correlation.bundle_id, now)
                .await
            {
                tracing::error!(%error, "poll worker failed to record open poll timestamp");
            }
        }
    }
}

async fn watch_confirmed(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    reversal_watch: ReversalWatch,
    now: OffsetDateTime,
) {
    let due = match store
        .confirmed_due_for_reversal_check(
            now - reversal_watch.window,
            now - reversal_watch.recheck_interval,
            now,
        )
        .await
    {
        Ok(due) => due,
        Err(error) => {
            tracing::error!(%error, "poll worker could not list confirmed correlations");
            return;
        }
    };
    for correlation in due {
        match pull_and_apply(store, processors, &correlation, now).await {
            PullOutcome::Unavailable => {
                let next_failures = correlation.reversal_failures.saturating_add(1);
                let backoff = reversal_failure_backoff(
                    next_failures,
                    reversal_watch.failure_backoff_base,
                    reversal_watch.failure_backoff_max,
                );
                let retry_after = now + backoff;
                if let Err(error) = store
                    .mark_reversal_check_failed(
                        &correlation.creator,
                        &correlation.bundle_id,
                        retry_after,
                    )
                    .await
                {
                    tracing::error!(%error, "poll worker failed to record reversal retry backoff");
                } else {
                    tracing::warn!(
                        creator = %correlation.creator,
                        bundle_id = %correlation.bundle_id,
                        consecutive_failures = next_failures,
                        retry_after_seconds = backoff.as_secs(),
                        "reversal check unavailable; scheduling retry with backoff"
                    );
                }
            }
            // The row left `confirmed`; nothing left to watch.
            PullOutcome::Reversed => {}
            PullOutcome::Paid { .. } | PullOutcome::Unpaid => {
                if let Err(error) = store
                    .mark_reversal_checked(&correlation.creator, &correlation.bundle_id, now)
                    .await
                {
                    tracing::error!(%error, "poll worker failed to record a reversal check");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reversal_backoff_doubles_and_caps() {
        let base = DEFAULT_REVERSAL_FAILURE_BACKOFF_BASE;
        let max = DEFAULT_REVERSAL_FAILURE_BACKOFF_MAX;
        assert_eq!(
            reversal_failure_backoff(1, base, max),
            Duration::from_secs(120)
        );
        assert_eq!(
            reversal_failure_backoff(2, base, max),
            Duration::from_secs(240)
        );
        assert_eq!(
            reversal_failure_backoff(3, base, max),
            Duration::from_secs(480)
        );
        assert_eq!(
            reversal_failure_backoff(4, base, max),
            Duration::from_secs(960)
        );
        assert_eq!(
            reversal_failure_backoff(10, base, max),
            Duration::from_secs(61_440)
        );
        assert_eq!(reversal_failure_backoff(11, base, max), max);
        assert_eq!(reversal_failure_backoff(u32::MAX, base, max), max);
    }

    #[test]
    fn reversal_watch_new_bounds_backoff_against_recheck_interval() {
        let normal = ReversalWatch::new(
            Duration::from_secs(180 * 86_400),
            Duration::from_secs(43_200),
        );
        assert_eq!(normal.failure_backoff_base, Duration::from_secs(120));
        assert_eq!(normal.failure_backoff_max, Duration::from_secs(86_400));

        let fast = ReversalWatch::new(Duration::from_secs(86_400), Duration::from_secs(30));
        assert_eq!(fast.failure_backoff_base, Duration::from_secs(30));
        assert_eq!(fast.failure_backoff_max, Duration::from_secs(86_400));

        let slow = ReversalWatch::new(
            Duration::from_secs(180 * 86_400),
            Duration::from_secs(172_800),
        );
        assert_eq!(slow.failure_backoff_base, Duration::from_secs(120));
        assert_eq!(slow.failure_backoff_max, Duration::from_secs(172_800));
    }
}
