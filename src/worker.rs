//! Slow-poll fallback for lost webhooks (design §3.3.3). Active open fiat
//! correlations with a session are polled in bounded batches with fair
//! reserved budgets for both `paid` and active `created` rows (round-robined
//! via `last_polled_at` so neither state can starve the other). Aged `created`
//! rows past their expiry grace window remain eligible for a bounded
//! low-frequency reconciliation tail until the processor verifies them
//! `Unpaid` after the grace cutoff (or the 30-day reconciliation horizon ends
//! with an operator alert), so a processor outage across expiry never silently
//! abandons a paid checkout. The same loop performs delay-elapsed promotion,
//! in which case the pull that just happened is the fresh promotion-time
//! re-pull.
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

use crate::store::{
    Correlation, CorrelationState, CorrelationStore, OpenPollWindow, REVERSAL_CHECK_BATCH_LIMIT,
};
use crate::verification::{pull_and_apply_with_clock, Processors, PullOutcome, UnpaidState};

/// Grace period after `checkout_expires_at` during which an unpaid `created`
/// checkout stays in the active slow-poll pool (covers late async settlement
/// notifications). Beyond this grace window, rows move to the aged
/// reconciliation tail until a post-grace `Unpaid` verification retires them.
pub const OPEN_CHECKOUT_EXPIRED_GRACE: Duration = Duration::from_secs(24 * 3600);

/// Active-pool age limit for legacy `created` rows lacking `checkout_expires_at`
/// before they move to the aged reconciliation tail.
pub const LEGACY_OPEN_MAX_AGE: Duration = Duration::from_secs(48 * 3600);

/// PayPal's documented maximum merchant approval window for a `CREATED` order
/// (default is 3 hours; merchants can configure up to 72 hours). Capture-free
/// unapproved PayPal orders stay in the 12-hour aged reconciliation tail until
/// this window plus `OPEN_CHECKOUT_EXPIRED_GRACE` has elapsed, so late
/// captures without webhooks are still detected before retiring the row.
pub const PAYPAL_MAX_APPROVAL_WINDOW: Duration = Duration::from_secs(72 * 3600);

/// Total age past order creation before a capture-free unapproved PayPal order
/// (`CREATED`, `SAVED`, or `PAYER_ACTION_REQUIRED`) retires as verified unpaid
/// (72-hour maximum merchant approval window + 24-hour grace buffer = 96 hours).
pub const PAYPAL_UNAPPROVED_RETIRE_WINDOW: Duration = Duration::from_secs(
    PAYPAL_MAX_APPROVAL_WINDOW.as_secs() + OPEN_CHECKOUT_EXPIRED_GRACE.as_secs(),
);

/// Low-frequency retry cadence for aged `created` rows that returned
/// `Unavailable` on their post-grace check (12 hours).
pub const AGED_OPEN_RECHECK_INTERVAL: Duration = Duration::from_secs(12 * 3600);

/// Final reconciliation horizon past the grace cutoff for aged `created` rows
/// whose processor remained `Unavailable` (30 days); reaching the end emits an
/// operator alert.
pub const AGED_OPEN_RECONCILIATION_HORIZON: Duration = Duration::from_secs(30 * 86_400);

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

/// Saturating `now - delta` that clamps at `UNIX_EPOCH` instead of panicking on
/// out-of-range durations.
pub fn checked_sub_duration(now: OffsetDateTime, delta: Duration) -> OffsetDateTime {
    time::Duration::try_from(delta)
        .ok()
        .and_then(|signed| now.checked_sub(signed))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn checked_add_duration(now: OffsetDateTime, delta: Duration) -> Option<OffsetDateTime> {
    time::Duration::try_from(delta)
        .ok()
        .and_then(|signed| now.checked_add(signed))
}

pub fn open_poll_window(now: OffsetDateTime) -> OpenPollWindow {
    let expired_before = checked_sub_duration(now, OPEN_CHECKOUT_EXPIRED_GRACE);
    let legacy_created_after = checked_sub_duration(now, LEGACY_OPEN_MAX_AGE);
    let aged_recheck_before = checked_sub_duration(now, AGED_OPEN_RECHECK_INTERVAL);
    let horizon_expired_after =
        checked_sub_duration(expired_before, AGED_OPEN_RECONCILIATION_HORIZON);
    let horizon_legacy_created_after =
        checked_sub_duration(legacy_created_after, AGED_OPEN_RECONCILIATION_HORIZON);
    OpenPollWindow {
        expired_before_unix: expired_before.unix_timestamp(),
        legacy_created_after,
        aged_recheck_before,
        horizon_expired_after_unix: horizon_expired_after.unix_timestamp(),
        horizon_legacy_created_after,
        expired_grace: OPEN_CHECKOUT_EXPIRED_GRACE,
        legacy_max_age: LEGACY_OPEN_MAX_AGE,
    }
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
    let mut clock = OffsetDateTime::now_utc;
    loop {
        ticker.tick().await;
        let tick_started_at = clock();
        poll_open(&store, &processors, settlement_delay, &mut clock).await;
        watch_confirmed(
            &store,
            &processors,
            reversal_watch,
            tick_started_at,
            &mut clock,
        )
        .await;
    }
}

/// One deterministic poll pass at `now` for tests: open correlations first,
/// then the reversal watch. Production `run()` samples `now_utc()` at tick
/// start (for the reversal watch expiry cutoff), per selection phase, and
/// around each processor pull so slow earlier pulls never expire a reversal
/// check that was in-window when the tick started, backdate `paid_at`, or
/// consume reversal retry backoffs.
#[cfg(test)]
pub async fn tick(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    settlement_delay: Duration,
    reversal_watch: ReversalWatch,
    now: OffsetDateTime,
) {
    tick_with_clock(store, processors, settlement_delay, reversal_watch, || now).await;
}

/// One poll pass driven by a caller-supplied clock (for tests that advance the
/// clock between individual processor pulls).
#[cfg(test)]
pub async fn tick_with_clock(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    settlement_delay: Duration,
    reversal_watch: ReversalWatch,
    mut clock: impl FnMut() -> OffsetDateTime,
) {
    let tick_started_at = clock();
    poll_open(store, processors, settlement_delay, &mut clock).await;
    watch_confirmed(
        store,
        processors,
        reversal_watch,
        tick_started_at,
        &mut clock,
    )
    .await;
}

fn unapproved_paypal_retire_at(
    correlation: &Correlation,
    order_created_at: Option<OffsetDateTime>,
) -> Option<OffsetDateTime> {
    let session_expires_at = correlation
        .checkout_expires_at
        .and_then(|ts| OffsetDateTime::from_unix_timestamp(ts).ok());
    match (order_created_at, session_expires_at) {
        // PayPal's `create_time` is authoritative for this order (even across
        // session re-mints or legacy rows without `checkout_expires_at`).
        // Also require at least `PAYPAL_MAX_APPROVAL_WINDOW` past our
        // persisted `checkout_expires_at` in case clock skew made `create_time`
        // earlier.
        (Some(created), Some(expires_at)) => {
            let by_order = checked_add_duration(created, PAYPAL_UNAPPROVED_RETIRE_WINDOW)?;
            let by_expiry = checked_add_duration(expires_at, PAYPAL_MAX_APPROVAL_WINDOW)?;
            Some(by_order.max(by_expiry))
        }
        (Some(created), None) => checked_add_duration(created, PAYPAL_UNAPPROVED_RETIRE_WINDOW),
        // Missing `create_time`: anchor to per-session `checkout_expires_at` so
        // re-minted sessions still get the full 72h + grace window, or fall
        // back to `correlation.created_at` on pre-migration legacy rows (which
        // were never re-minted via `set_session`).
        (None, Some(expires_at)) => {
            checked_add_duration(expires_at, PAYPAL_UNAPPROVED_RETIRE_WINDOW)
        }
        (None, None) => {
            checked_add_duration(correlation.created_at, PAYPAL_UNAPPROVED_RETIRE_WINDOW)
        }
    }
}

fn can_retire_unapproved_paypal(
    correlation: &Correlation,
    order_created_at: Option<OffsetDateTime>,
    observed_at: OffsetDateTime,
    aged_post_grace: bool,
) -> bool {
    aged_post_grace
        && unapproved_paypal_retire_at(correlation, order_created_at)
            .is_some_and(|cutoff| observed_at >= cutoff)
}

async fn process_open_row(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    correlation: &Correlation,
    settlement_delay: Duration,
    clock: &mut impl FnMut() -> OffsetDateTime,
    aged_post_grace: bool,
) -> PullOutcome {
    let observation = pull_and_apply_with_clock(store, processors, correlation, clock).await;
    let outcome = observation.outcome;
    let observed_at = observation.observed_at;
    let mut still_open = true;
    match outcome {
        PullOutcome::Reversed => {
            still_open = false;
        }
        PullOutcome::Paid {
            amount_matched: true,
        } => {
            // Re-read: pull_and_apply_with_clock may have just set paid_at.
            if let Ok(Some(refreshed)) = store
                .get(&correlation.creator, &correlation.bundle_id)
                .await
            {
                if refreshed.state == CorrelationState::Paid {
                    if let Some(paid_at) = refreshed.paid_at {
                        // Require the pull itself to have started at or after
                        // the settlement deadline so a capture read before the
                        // deadline cannot confirm a payment refunded mid-pull.
                        if observation.started_at >= paid_at + settlement_delay {
                            match store
                                .mark_confirmed(
                                    &refreshed.creator,
                                    &refreshed.bundle_id,
                                    observed_at,
                                )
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
        | PullOutcome::Unpaid(_)
        | PullOutcome::Unavailable => {}
    }
    if still_open {
        if let Some(session_id) = correlation.session_id.as_deref() {
            let verified_unpaid = match outcome {
                PullOutcome::Unpaid(UnpaidState::Terminal) => true,
                PullOutcome::Unpaid(UnpaidState::Unapproved { order_created_at }) => {
                    can_retire_unapproved_paypal(
                        correlation,
                        order_created_at,
                        observed_at,
                        aged_post_grace,
                    )
                }
                _ => false,
            };
            if let Err(error) = store
                .mark_open_polled(
                    &correlation.creator,
                    &correlation.bundle_id,
                    session_id,
                    correlation.state,
                    observed_at,
                    verified_unpaid,
                )
                .await
            {
                tracing::error!(%error, "poll worker failed to record open poll timestamp");
            }
        }
    }
    outcome
}

async fn poll_open(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    settlement_delay: Duration,
    clock: &mut impl FnMut() -> OffsetDateTime,
) {
    let active_window = open_poll_window(clock());
    match store
        .open_fiat_correlations(
            active_window.expired_before_unix,
            active_window.legacy_created_after,
        )
        .await
    {
        Ok(open) => {
            for correlation in open {
                process_open_row(
                    store,
                    processors,
                    &correlation,
                    settlement_delay,
                    clock,
                    false,
                )
                .await;
            }
        }
        Err(error) => {
            tracing::error!(%error, "poll worker could not list open correlations");
        }
    }

    let aged_window = open_poll_window(clock());
    match store
        .aged_unverified_created_correlations(aged_window)
        .await
    {
        Ok(aged) => {
            for correlation in aged {
                let _ = process_open_row(
                    store,
                    processors,
                    &correlation,
                    settlement_delay,
                    clock,
                    true,
                )
                .await;
            }
        }
        Err(error) => {
            tracing::error!(
                %error,
                "poll worker could not list aged unverified correlations"
            );
        }
    }

    let alert_now = clock();
    let alert_window = open_poll_window(alert_now);
    match store
        .alert_expired_unverified_horizon(alert_window, alert_now)
        .await
    {
        Ok(expired_unverified) => {
            for correlation in expired_unverified {
                tracing::error!(
                    creator = %correlation.creator,
                    bundle_id = %correlation.bundle_id,
                    processor = correlation.processor.as_deref(),
                    session_id = correlation.session_id.as_deref(),
                    "ALERT unverified expired fiat checkout passed final reconciliation \
                     horizon without terminal unpaid verification; inspect processor dashboard"
                );
            }
        }
        Err(error) => {
            tracing::error!(
                %error,
                "poll worker could not alert on aged horizon dropouts"
            );
        }
    }
}

async fn watch_confirmed(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    reversal_watch: ReversalWatch,
    tick_started_at: OffsetDateTime,
    clock: &mut impl FnMut() -> OffsetDateTime,
) {
    let selection_now = clock();
    // Anchor the watch-expiry cutoff to tick start so slow open-checkout polls
    // earlier in this tick cannot drop a confirmed payment that was still
    // inside the reversal watch when the tick began, while keeping current
    // `selection_now` for due checks and post-pull `observed_at` for writes.
    let watch_cutoff_now = tick_started_at.min(selection_now);
    let due = match store
        .confirmed_due_for_reversal_check(
            checked_sub_duration(watch_cutoff_now, reversal_watch.window),
            checked_sub_duration(selection_now, reversal_watch.recheck_interval),
            selection_now,
        )
        .await
    {
        Ok(due) => due,
        Err(error) => {
            tracing::error!(%error, "poll worker could not list confirmed correlations");
            return;
        }
    };
    if due.len() >= REVERSAL_CHECK_BATCH_LIMIT {
        tracing::warn!(
            batch_size = due.len(),
            recheck_interval_seconds = reversal_watch.recheck_interval.as_secs(),
            "reversal watch filled its per-tick batch limit; additional due rows will run on subsequent ticks"
        );
    }
    for correlation in due {
        let observation = pull_and_apply_with_clock(store, processors, &correlation, clock).await;
        let observed_at = observation.observed_at;
        match observation.outcome {
            PullOutcome::Unavailable => {
                let next_failures = correlation.reversal_failures.saturating_add(1);
                let backoff = reversal_failure_backoff(
                    next_failures,
                    reversal_watch.failure_backoff_base,
                    reversal_watch.failure_backoff_max,
                );
                let retry_after = checked_add_duration(observed_at, backoff).unwrap_or(observed_at);
                if let Err(error) = store
                    .mark_reversal_check_failed(
                        &correlation.creator,
                        &correlation.bundle_id,
                        observed_at,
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
            PullOutcome::Paid { .. } | PullOutcome::Unpaid(_) => {
                if let Err(error) = store
                    .mark_reversal_checked(
                        &correlation.creator,
                        &correlation.bundle_id,
                        observed_at,
                    )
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

    #[test]
    fn checked_sub_duration_clamps_instead_of_panicking() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            checked_sub_duration(now, Duration::MAX),
            OffsetDateTime::UNIX_EPOCH
        );
        assert_eq!(
            checked_sub_duration(now, Duration::from_secs(60)),
            now - Duration::from_secs(60)
        );
    }
}
