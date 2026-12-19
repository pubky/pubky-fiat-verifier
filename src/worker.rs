//! Slow-poll fallback, legacy repair, fair open-session rotation, promotion,
//! reversal watch, duplicate/unresolved/closed-order rechecks, and operator
//! alerting (design §4.5, §4.6).

use std::sync::Arc;
use std::time::Duration;

use crate::gate::Clock;
use crate::store::CorrelationStore;
use crate::verification::{
    bound_processor, pull_and_apply_session, Processors, PullContext, PullOutcome,
};

const WORKER_BATCH_LIMIT: i64 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReversalWatch {
    /// How long after confirmation (or duplicate payment / closed capture attempt)
    /// rechecks continue.
    pub window: Duration,
    /// Minimum time between two reversal/recheck passes on the same row/session.
    pub recheck_interval: Duration,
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

/// One complete 6-step poll worker pass (§4.5).
pub async fn tick(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    settlement_delay: Duration,
    reversal_watch: ReversalWatch,
    clock: &dyn Clock,
) {
    step_1_adopt(store, clock).await;
    step_2_legacy_repair(store, processors, ctx, reversal_watch, clock).await;
    step_3_open_sessions(store, processors, ctx, clock).await;
    step_4_paid_promotions(store, processors, ctx, settlement_delay, clock).await;
    step_5_watch_confirmed(store, processors, ctx, reversal_watch, clock).await;
    step_6_rechecks_and_alerts(store, processors, ctx, reversal_watch, clock).await;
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
    let warned_before = clock.now() - reversal_watch.recheck_interval;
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
    let open = match store.open_sessions(WORKER_BATCH_LIMIT).await {
        Ok(open) => open,
        Err(error) => {
            tracing::error!(%error, "poll worker could not list open sessions");
            return;
        }
    };
    for (corr, session) in open {
        let _ = pull_and_apply_session(store, processors, ctx, &corr, &session, clock).await;
        // Always advance rotation, even after an Unavailable pull (P4-5).
        if let Err(error) = store
            .mark_session_polled(&session.processor, &session.session_id, clock.now())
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
            continue;
        };
        let Some(target_sid) = corr
            .paid_session_id
            .as_deref()
            .or(corr.session_id.as_deref())
        else {
            continue;
        };
        let Ok(Some((_, session))) = store.find_session(kind.as_str(), target_sid).await else {
            continue;
        };
        let outcome = pull_and_apply_session(store, processors, ctx, &corr, &session, clock).await;
        if !matches!(
            outcome,
            PullOutcome::Paid {
                amount_matched: true
            }
        ) {
            continue;
        }
        let Ok(Some(refreshed)) = store.get(&corr.creator, &corr.bundle_id).await else {
            continue;
        };
        let Some(paid_sid) = refreshed.paid_session_id.as_deref() else {
            continue;
        };
        let now = clock.now();
        if let Some(paid_at) = refreshed.paid_at {
            if now >= paid_at + settlement_delay {
                match store
                    .mark_confirmed(&refreshed.creator, &refreshed.bundle_id, paid_sid, now)
                    .await
                {
                    Ok(true) => tracing::info!(
                        creator = %refreshed.creator,
                        bundle_id = %refreshed.bundle_id,
                        session_id = paid_sid,
                        "fiat payment confirmed by poll worker (delay elapsed, pull verified)"
                    ),
                    Ok(false) => tracing::info!(
                        creator = %refreshed.creator,
                        bundle_id = %refreshed.bundle_id,
                        "poll worker promotion skipped: the correlation is no longer paid"
                    ),
                    Err(error) => {
                        tracing::error!(%error, "poll worker failed to persist confirmation");
                    }
                }
            }
        }
    }
}

async fn step_5_watch_confirmed(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    reversal_watch: ReversalWatch,
    clock: &dyn Clock,
) {
    let now = clock.now();
    let due = match store
        .confirmed_due_for_reversal_check(
            now - reversal_watch.window,
            now - reversal_watch.recheck_interval,
        )
        .await
    {
        Ok(due) => due,
        Err(error) => {
            tracing::error!(%error, "poll worker could not list confirmed correlations");
            return;
        }
    };
    for corr in due {
        let Some(kind) = bound_processor(&corr) else {
            continue;
        };
        let Some(target_sid) = corr
            .paid_session_id
            .as_deref()
            .or(corr.session_id.as_deref())
        else {
            continue;
        };
        let Ok(Some((_, session))) = store.find_session(kind.as_str(), target_sid).await else {
            continue;
        };
        match pull_and_apply_session(store, processors, ctx, &corr, &session, clock).await {
            PullOutcome::Unavailable | PullOutcome::StoreError | PullOutcome::Reversed => {}
            PullOutcome::Paid { .. } | PullOutcome::Unpaid | PullOutcome::Duplicate => {
                if let Err(error) = store
                    .mark_reversal_checked(&corr.creator, &corr.bundle_id, clock.now())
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
    if let Ok(dups) = store
        .duplicates_due_for_reversal_check(
            now_6c - reversal_watch.window,
            now_6c - reversal_watch.recheck_interval,
            WORKER_BATCH_LIMIT,
        )
        .await
    {
        for (corr, sess) in dups {
            match pull_and_apply_session(store, processors, ctx, &corr, &sess, clock).await {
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
                            clock.now(),
                        )
                        .await;
                }
            }
        }
    }

    let now_6c_alert = clock.now();
    if let Ok(expired) = store
        .duplicates_past_watch_window_unalerted(
            now_6c_alert - reversal_watch.window,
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
            clock.now() - reversal_watch.recheck_interval,
            WORKER_BATCH_LIMIT,
        )
        .await
    {
        for (corr, sess) in unresolved {
            let _ = pull_and_apply_session(store, processors, ctx, &corr, &sess, clock).await;
            let _ = store
                .mark_session_reversal_checked(&sess.processor, &sess.session_id, clock.now())
                .await;
        }
    }

    // 6e. Closed PayPal orders with a capture attempt (§4.1).
    let now_6e = clock.now();
    if let Ok(closed_attempted) = store
        .closed_attempted_due_for_recheck(
            now_6e - reversal_watch.window,
            now_6e - reversal_watch.recheck_interval,
            WORKER_BATCH_LIMIT,
        )
        .await
    {
        for (corr, sess) in closed_attempted {
            let _ = pull_and_apply_session(store, processors, ctx, &corr, &sess, clock).await;
            // Always advance reversal_checked_at so purged/unreadable closed orders
            // rotate on the reversal-watch cadence instead of starving the batch.
            let _ = store
                .mark_session_reversal_checked(&sess.processor, &sess.session_id, clock.now())
                .await;
        }
    }
}
