//! Slow-poll fallback, legacy repair, fair open-session rotation, aged-checkout
//! reconciliation, promotion, reversal watch with exponential failure backoff,
//! duplicate/unresolved/closed-order rechecks, and operator alerting
//! (design §4.5, §4.6).

use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;

use crate::gate::Clock;
use crate::store::{
    CorrelationState, CorrelationStore, OpenPollWindow, OPEN_POLL_BATCH_LIMIT,
    REVERSAL_CHECK_BATCH_LIMIT,
};
use crate::verification::{
    bound_processor, pull_and_apply_session, pull_and_apply_session_observed, Processors,
    PullContext, PullOutcome,
};

const WORKER_BATCH_LIMIT: i64 = OPEN_POLL_BATCH_LIMIT as i64;

/// Grace period after `checkout_sessions.expires_at` during which an open
/// checkout stays in the active slow-poll pool (covers late async settlement
/// notifications). Beyond this grace window, still-open sessions move to the
/// bounded aged reconciliation tail until a terminal unpaid read closes them
/// or the 30-day horizon ends with an operator alert.
pub const OPEN_CHECKOUT_EXPIRED_GRACE: Duration = Duration::from_secs(24 * 3600);

/// Low-frequency retry cadence for aged open sessions that stayed open past
/// their post-expiry grace cutoff (12 hours).
pub const AGED_OPEN_RECHECK_INTERVAL: Duration = Duration::from_secs(12 * 3600);

/// Final reconciliation horizon past the grace cutoff for aged open sessions
/// whose processor remained non-terminal or `Unavailable` (30 days); crossing
/// it atomically marks the session and emits one operator alert.
pub const AGED_OPEN_RECONCILIATION_HORIZON: Duration = Duration::from_secs(30 * 86_400);

/// Base exponential backoff after the first `Unavailable` reversal check (2 minutes).
pub const DEFAULT_REVERSAL_FAILURE_BACKOFF_BASE: Duration = Duration::from_secs(120);

/// Maximum exponential backoff for repeated `Unavailable` reversal checks (24 hours).
pub const DEFAULT_REVERSAL_FAILURE_BACKOFF_MAX: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReversalWatch {
    /// How long after confirmation (or duplicate payment / closed capture attempt)
    /// rechecks continue.
    pub window: Duration,
    /// Minimum time between two successful reversal/recheck passes on the same
    /// row/session.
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
    let aged_recheck_before = checked_sub_duration(now, AGED_OPEN_RECHECK_INTERVAL);
    let horizon_expired_after =
        checked_sub_duration(expired_before, AGED_OPEN_RECONCILIATION_HORIZON);
    OpenPollWindow {
        expired_before_unix: expired_before.unix_timestamp(),
        aged_recheck_before,
        horizon_expired_after_unix: horizon_expired_after.unix_timestamp(),
        expired_grace: OPEN_CHECKOUT_EXPIRED_GRACE,
    }
}

pub async fn run(
    store: Arc<dyn CorrelationStore>,
    processors: Arc<Processors>,
    clock: Arc<dyn Clock>,
    ctx: PullContext,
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
            ctx,
            settlement_delay,
            reversal_watch,
            clock.as_ref(),
        )
        .await;
    }
}

/// One complete 6-step poll worker pass (§4.5). Samples `tick_started_at` at
/// tick entry so slow open-session pulls earlier in the tick cannot expire a
/// reversal-watch check that was in-window when the tick began.
pub async fn tick(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    settlement_delay: Duration,
    reversal_watch: ReversalWatch,
    clock: &dyn Clock,
) {
    let tick_started_at = clock.now();
    step_1_adopt(store, clock).await;
    step_2_legacy_repair(store, processors, ctx, reversal_watch, clock).await;
    step_3_open_sessions(store, processors, ctx, clock).await;
    step_4_paid_promotions(store, processors, ctx, settlement_delay, clock).await;
    step_5_watch_confirmed(
        store,
        processors,
        ctx,
        reversal_watch,
        tick_started_at,
        clock,
    )
    .await;
    step_6_rechecks_and_alerts(
        store,
        processors,
        ctx,
        reversal_watch,
        tick_started_at,
        clock,
    )
    .await;
}

async fn step_1_adopt(store: &Arc<dyn CorrelationStore>, clock: &dyn Clock) {
    let unadopted = match store.unadopted_correlations(WORKER_BATCH_LIMIT).await {
        Ok(rows) => rows,
        Err(error) => {
            tracing::error!(%error, "poll worker could not list unadopted correlations");
            return;
        }
    };
    for (creator, bundle_id) in unadopted {
        if let Err(error) = store
            .adopt_current_session(&creator, &bundle_id, clock.now())
            .await
        {
            tracing::error!(%error, creator, bundle_id, "poll worker failed to adopt session");
        }
    }
}

async fn step_2_legacy_repair(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    reversal_watch: ReversalWatch,
    clock: &dyn Clock,
) {
    let warned_before = checked_sub_duration(clock.now(), reversal_watch.recheck_interval);
    let legacy = match store
        .legacy_rows_awaiting_repair(warned_before, WORKER_BATCH_LIMIT)
        .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::error!(%error, "poll worker could not list legacy rows awaiting repair");
            return;
        }
    };
    for corr in legacy {
        let mut sessions = match store.sessions_for(&corr.creator, &corr.bundle_id).await {
            Ok(sessions) => sessions,
            Err(error) => {
                tracing::error!(%error, creator = %corr.creator, bundle_id = %corr.bundle_id, "failed to list ledger sessions for legacy repair");
                continue;
            }
        };
        // Current session first (§4.5 step 2).
        sessions.sort_by_key(|s| corr.session_id.as_deref() != Some(s.session_id.as_str()));
        let mut repaired = false;
        let mut saw_unavailable = false;
        for session in &sessions {
            let outcome =
                pull_and_apply_session(store, processors, ctx, &corr, session, clock).await;
            if matches!(outcome, PullOutcome::Unavailable | PullOutcome::StoreError) {
                saw_unavailable = true;
            }
            if let Ok(Some(refreshed)) = store.get(&corr.creator, &corr.bundle_id).await {
                if refreshed.paid_session_id.is_some() {
                    repaired = true;
                    break;
                }
            }
        }
        if !repaired && !saw_unavailable {
            if let Ok(true) = store
                .mark_legacy_repair_warned(&corr.creator, &corr.bundle_id, clock.now())
                .await
            {
                tracing::warn!(
                    creator = %corr.creator,
                    bundle_id = %corr.bundle_id,
                    payment_intent = corr.payment_intent.as_deref().unwrap_or(""),
                    "WARN legacy row paying session unknown"
                );
            }
        }
    }
}

async fn step_3_open_sessions(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    clock: &dyn Clock,
) {
    let active_window = open_poll_window(clock.now());
    match store
        .open_sessions(active_window.expired_before_unix, WORKER_BATCH_LIMIT)
        .await
    {
        Ok(open) => {
            for (corr, session) in open {
                let obs =
                    pull_and_apply_session_observed(store, processors, ctx, &corr, &session, clock)
                        .await;
                // Always advance rotation on still-open rows, even after Unavailable (P4-5).
                if let Err(error) = store
                    .mark_session_polled(&session.processor, &session.session_id, obs.observed_at)
                    .await
                {
                    tracing::error!(
                        %error,
                        processor = %session.processor,
                        session_id = %session.session_id,
                        "poll worker failed to record last_polled_at"
                    );
                }
            }
        }
        Err(error) => {
            tracing::error!(%error, "poll worker could not list open sessions");
        }
    }

    let aged_window = open_poll_window(clock.now());
    match store.aged_unverified_open_sessions(aged_window).await {
        Ok(aged) => {
            for (corr, session) in aged {
                let obs =
                    pull_and_apply_session_observed(store, processors, ctx, &corr, &session, clock)
                        .await;
                if let Err(error) = store
                    .mark_session_polled(&session.processor, &session.session_id, obs.observed_at)
                    .await
                {
                    tracing::error!(
                        %error,
                        processor = %session.processor,
                        session_id = %session.session_id,
                        "poll worker failed to record aged open poll timestamp"
                    );
                }
            }
        }
        Err(error) => {
            tracing::error!(
                %error,
                "poll worker could not list aged unverified open sessions"
            );
        }
    }

    let alert_now = clock.now();
    let alert_window = open_poll_window(alert_now);
    match store
        .alert_expired_unverified_horizon(alert_window, alert_now)
        .await
    {
        Ok(expired_unverified) => {
            for (corr, session) in expired_unverified {
                tracing::error!(
                    creator = %corr.creator,
                    bundle_id = %corr.bundle_id,
                    processor = %session.processor,
                    session_id = %session.session_id,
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

async fn step_4_paid_promotions(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    settlement_delay: Duration,
    clock: &dyn Clock,
) {
    let paid = match store.paid_correlations(WORKER_BATCH_LIMIT).await {
        Ok(rows) => rows,
        Err(error) => {
            tracing::error!(%error, "poll worker could not list paid correlations");
            return;
        }
    };
    for corr in paid {
        let Some(kind) = bound_processor(&corr) else {
            tracing::error!(
                creator = %corr.creator,
                bundle_id = %corr.bundle_id,
                processor = corr.processor.as_deref().unwrap_or("<missing>"),
                "paid correlation has unrecognized or missing processor; rotating poll cursor"
            );
            let _ = store
                .mark_paid_polled(&corr.creator, &corr.bundle_id, clock.now())
                .await;
            continue;
        };
        let Some(target_sid) = corr
            .paid_session_id
            .as_deref()
            .or(corr.session_id.as_deref())
        else {
            tracing::error!(
                creator = %corr.creator,
                bundle_id = %corr.bundle_id,
                "paid correlation missing session_id; rotating poll cursor"
            );
            let _ = store
                .mark_paid_polled(&corr.creator, &corr.bundle_id, clock.now())
                .await;
            continue;
        };
        let session = match store.find_session(kind.as_str(), target_sid).await {
            Ok(Some((_, session))) => session,
            Ok(None) => {
                tracing::error!(
                    creator = %corr.creator,
                    bundle_id = %corr.bundle_id,
                    processor = kind.as_str(),
                    session_id = target_sid,
                    "paid correlation references missing checkout_sessions row; rotating poll cursor"
                );
                let _ = store
                    .mark_paid_polled(&corr.creator, &corr.bundle_id, clock.now())
                    .await;
                continue;
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    creator = %corr.creator,
                    bundle_id = %corr.bundle_id,
                    "poll worker failed to load session for paid correlation"
                );
                continue;
            }
        };
        let obs =
            pull_and_apply_session_observed(store, processors, ctx, &corr, &session, clock).await;
        let mut still_paid = true;
        match obs.outcome {
            PullOutcome::Reversed => {
                still_paid = false;
            }
            PullOutcome::Paid {
                amount_matched: true,
            } => {
                if let Ok(Some(refreshed)) = store.get(&corr.creator, &corr.bundle_id).await {
                    if refreshed.state == CorrelationState::Paid {
                        if let (Some(paid_sid), Some(paid_at)) =
                            (refreshed.paid_session_id.as_deref(), refreshed.paid_at)
                        {
                            // Require the pull itself to have started at or after
                            // the settlement deadline so a capture read before the
                            // deadline cannot confirm a payment refunded mid-pull.
                            if crate::state::settlement_deadline(paid_at, settlement_delay)
                                .is_some_and(|deadline| obs.started_at >= deadline)
                            {
                                match store
                                    .mark_confirmed(
                                        &refreshed.creator,
                                        &refreshed.bundle_id,
                                        paid_sid,
                                        obs.observed_at,
                                    )
                                    .await
                                {
                                    Ok(true) => {
                                        still_paid = false;
                                        tracing::info!(
                                            creator = %refreshed.creator,
                                            bundle_id = %refreshed.bundle_id,
                                            session_id = paid_sid,
                                            "fiat payment confirmed by poll worker (delay elapsed, pull verified)"
                                        );
                                    }
                                    Ok(false) => {
                                        still_paid = false;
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
                        still_paid = false;
                    }
                }
            }
            PullOutcome::Paid {
                amount_matched: false,
            }
            | PullOutcome::Unpaid
            | PullOutcome::Duplicate
            | PullOutcome::Unavailable
            | PullOutcome::StoreError => {}
        }
        if still_paid {
            if let Err(error) = store
                .mark_paid_polled(&corr.creator, &corr.bundle_id, obs.observed_at)
                .await
            {
                tracing::error!(
                    %error,
                    creator = %corr.creator,
                    bundle_id = %corr.bundle_id,
                    "poll worker failed to record paid correlation poll timestamp"
                );
            }
        }
    }
}

async fn step_5_watch_confirmed(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    reversal_watch: ReversalWatch,
    tick_started_at: OffsetDateTime,
    clock: &dyn Clock,
) {
    let selection_now = clock.now();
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
    for corr in due {
        let missing_session_backoff = |now: OffsetDateTime| {
            let next_failures = corr.reversal_failures.saturating_add(1);
            let backoff = reversal_failure_backoff(
                next_failures,
                reversal_watch.failure_backoff_base,
                reversal_watch.failure_backoff_max,
            );
            checked_add_duration(now, backoff).unwrap_or(now)
        };
        let Some(kind) = bound_processor(&corr) else {
            let now = clock.now();
            tracing::error!(
                creator = %corr.creator,
                bundle_id = %corr.bundle_id,
                processor = corr.processor.as_deref().unwrap_or("<missing>"),
                "confirmed correlation has unrecognized or missing processor; backing off reversal watch"
            );
            let _ = store
                .mark_reversal_check_failed(
                    &corr.creator,
                    &corr.bundle_id,
                    now,
                    missing_session_backoff(now),
                )
                .await;
            continue;
        };
        let Some(target_sid) = corr
            .paid_session_id
            .as_deref()
            .or(corr.session_id.as_deref())
        else {
            let now = clock.now();
            tracing::error!(
                creator = %corr.creator,
                bundle_id = %corr.bundle_id,
                "confirmed correlation missing session_id; backing off reversal watch"
            );
            let _ = store
                .mark_reversal_check_failed(
                    &corr.creator,
                    &corr.bundle_id,
                    now,
                    missing_session_backoff(now),
                )
                .await;
            continue;
        };
        let session = match store.find_session(kind.as_str(), target_sid).await {
            Ok(Some((_, session))) => session,
            Ok(None) => {
                let now = clock.now();
                tracing::error!(
                    creator = %corr.creator,
                    bundle_id = %corr.bundle_id,
                    processor = kind.as_str(),
                    session_id = target_sid,
                    "confirmed correlation references missing checkout_sessions row; backing off reversal watch"
                );
                let _ = store
                    .mark_reversal_check_failed(
                        &corr.creator,
                        &corr.bundle_id,
                        now,
                        missing_session_backoff(now),
                    )
                    .await;
                continue;
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    creator = %corr.creator,
                    bundle_id = %corr.bundle_id,
                    "poll worker failed to load session for confirmed reversal watch"
                );
                continue;
            }
        };
        let obs =
            pull_and_apply_session_observed(store, processors, ctx, &corr, &session, clock).await;
        let observed_at = obs.observed_at;
        match obs.outcome {
            PullOutcome::Unavailable => {
                let next_failures = corr.reversal_failures.saturating_add(1);
                let backoff = reversal_failure_backoff(
                    next_failures,
                    reversal_watch.failure_backoff_base,
                    reversal_watch.failure_backoff_max,
                );
                let retry_after = checked_add_duration(observed_at, backoff).unwrap_or(observed_at);
                if let Err(error) = store
                    .mark_reversal_check_failed(
                        &corr.creator,
                        &corr.bundle_id,
                        observed_at,
                        retry_after,
                    )
                    .await
                {
                    tracing::error!(%error, "poll worker failed to record reversal retry backoff");
                } else {
                    tracing::warn!(
                        creator = %corr.creator,
                        bundle_id = %corr.bundle_id,
                        consecutive_failures = next_failures,
                        retry_after_seconds = backoff.as_secs(),
                        "reversal check unavailable; scheduling retry with backoff"
                    );
                }
            }
            PullOutcome::StoreError | PullOutcome::Reversed => {}
            PullOutcome::Paid { .. } | PullOutcome::Unpaid | PullOutcome::Duplicate => {
                if let Err(error) = store
                    .mark_reversal_checked(&corr.creator, &corr.bundle_id, observed_at)
                    .await
                {
                    tracing::error!(%error, "poll worker failed to record a reversal check");
                }
            }
        }
    }
}

async fn step_6_rechecks_and_alerts(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    reversal_watch: ReversalWatch,
    tick_started_at: OffsetDateTime,
    clock: &dyn Clock,
) {
    // 6a. Operator-released capture claims (§4.6).
    if let Ok(entries) = store.unlogged_operator_releases(WORKER_BATCH_LIMIT).await {
        for entry in entries {
            if let Ok(true) = store
                .mark_operator_audit_logged(entry.id, clock.now())
                .await
            {
                tracing::warn!(
                    id = entry.id,
                    action = %entry.action,
                    creator = %entry.creator,
                    bundle_id = %entry.bundle_id,
                    session_id = entry.session_id.as_deref().unwrap_or(""),
                    operator = %entry.operator,
                    evidence = %entry.evidence,
                    at = %entry.at,
                    "WARN capture claim released by operator"
                );
            }
        }
    }

    // 6b. Stuck capture claims (§4.6).
    let settle_offset = ctx.paypal_approval_window + ctx.capture_read_settle;
    if let Ok(stuck) = store
        .stuck_capture_claims(clock.now(), settle_offset, WORKER_BATCH_LIMIT)
        .await
    {
        for (corr, sess) in stuck {
            tracing::error!(
                creator = %corr.creator,
                bundle_id = %corr.bundle_id,
                order_id = %sess.session_id,
                capture_claimed_at = ?corr.capture_claimed_at,
                status = sess.status.as_str(),
                capture_outcome = ?sess.capture_outcome,
                "ALERT capture claim unresolved"
            );
        }
    }

    // 6c. Duplicate and OnReversedRow reversal watch (§4.6).
    let now_6c = clock.now();
    let watch_cutoff_6c = tick_started_at.min(now_6c);
    if let Ok(dups) = store
        .duplicates_due_for_reversal_check(
            checked_sub_duration(watch_cutoff_6c, reversal_watch.window),
            checked_sub_duration(now_6c, reversal_watch.recheck_interval),
            WORKER_BATCH_LIMIT,
        )
        .await
    {
        for (corr, sess) in dups {
            let obs =
                pull_and_apply_session_observed(store, processors, ctx, &corr, &sess, clock).await;
            match obs.outcome {
                PullOutcome::Reversed | PullOutcome::StoreError => {}
                PullOutcome::Unavailable
                | PullOutcome::Paid { .. }
                | PullOutcome::Duplicate
                | PullOutcome::Unpaid => {
                    // Advance reversal_checked_at on Unavailable too so unreadable
                    // duplicates back off for recheck_interval instead of starving
                    // the 200-row batch.
                    let _ = store
                        .mark_session_reversal_checked(
                            &sess.processor,
                            &sess.session_id,
                            obs.observed_at,
                        )
                        .await;
                }
            }
        }
    }

    let now_6c_alert = clock.now();
    if let Ok(expired) = store
        .duplicates_past_watch_window_unalerted(
            checked_sub_duration(now_6c_alert, reversal_watch.window),
            WORKER_BATCH_LIMIT,
        )
        .await
    {
        for (corr, sess) in expired {
            if let Ok(true) = store
                .mark_duplicate_watch_alerted(&sess.processor, &sess.session_id, clock.now())
                .await
            {
                tracing::error!(
                    creator = %corr.creator,
                    bundle_id = %corr.bundle_id,
                    processor = %sess.processor,
                    session_id = %sess.session_id,
                    reference = sess.payment_reference.as_deref().unwrap_or(""),
                    "ALERT duplicate still unrefunded at end of watch window"
                );
            }
        }
    }

    // 6d. Unresolved sessions rechecked on the reversal-watch cadence (§4.1).
    if let Ok(unresolved) = store
        .unresolved_due_for_recheck(
            checked_sub_duration(clock.now(), reversal_watch.recheck_interval),
            WORKER_BATCH_LIMIT,
        )
        .await
    {
        for (corr, sess) in unresolved {
            let obs =
                pull_and_apply_session_observed(store, processors, ctx, &corr, &sess, clock).await;
            let _ = store
                .mark_session_reversal_checked(&sess.processor, &sess.session_id, obs.observed_at)
                .await;
        }
    }

    // 6e. Closed PayPal orders with a capture attempt (§4.1).
    let now_6e = clock.now();
    let watch_cutoff_6e = tick_started_at.min(now_6e);
    if let Ok(closed_attempted) = store
        .closed_attempted_due_for_recheck(
            checked_sub_duration(watch_cutoff_6e, reversal_watch.window),
            checked_sub_duration(now_6e, reversal_watch.recheck_interval),
            WORKER_BATCH_LIMIT,
        )
        .await
    {
        for (corr, sess) in closed_attempted {
            let obs =
                pull_and_apply_session_observed(store, processors, ctx, &corr, &sess, clock).await;
            // Always advance reversal_checked_at so purged/unreadable closed orders
            // rotate on the reversal-watch cadence instead of starving the batch.
            let _ = store
                .mark_session_reversal_checked(&sess.processor, &sess.session_id, obs.observed_at)
                .await;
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
