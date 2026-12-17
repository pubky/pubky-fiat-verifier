//! Rollback precondition check and unseen-capture reconciliation (design §4.7).
//!
//! Runs while the new release is stopped, using the release's compiled
//! `GateResults` and database. Performs:
//! 1. Active capture claim check (`capture_claim IS NOT NULL`).
//! 2. Unseen-capture reconciliation (scope (i) always; scope (ii) when
//!    `gate.paypal_auto_capture` is true): checks settle wait before issuing any
//!    HTTP read, then reads in-scope PayPal orders with `GET` only (never
//!    capturing, claiming, or marking paid) and updates observation timestamps
//!    via `mark_session_seen`.
//! 3. Rollback precondition query (a) in the form selected by `gate`.

use std::fmt::Write;
use std::sync::Arc;

use time::OffsetDateTime;

use crate::gate::{
    GateResults, CAPTURE_READ_SETTLE, PAYPAL_APPROVAL_WINDOW, WEBHOOK_REDELIVERY_HORIZON,
};
use crate::paypal::PaypalProcessor;
use crate::store::{Correlation, CorrelationStore, SessionObservation, SessionRecord, StoreError};
use crate::verification::observation_for_paypal_order;

#[derive(Clone, Debug)]
pub struct OrderBlocker {
    pub creator: String,
    pub bundle_id: String,
    pub session_id: String,
    pub status: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub struct RollbackCheckReport {
    pub active_claims: Vec<OrderBlocker>,
    pub unsettled_orders: Vec<OrderBlocker>,
    pub unreadable_orders: Vec<OrderBlocker>,
    pub blocking_captures: Vec<OrderBlocker>,
    pub orders_read: usize,
}

impl RollbackCheckReport {
    pub fn is_clean(&self) -> bool {
        self.active_claims.is_empty()
            && self.unsettled_orders.is_empty()
            && self.unreadable_orders.is_empty()
            && self.blocking_captures.is_empty()
    }

    pub fn format_summary(&self) -> String {
        if self.is_clean() {
            return format!(
                "rollback precondition satisfied (0 blockers, {} order(s) reconciled)\n",
                self.orders_read
            );
        }
        let mut out = String::new();
        if !self.active_claims.is_empty() {
            let _ = writeln!(out, "active capture claims ({}):", self.active_claims.len());
            for item in &self.active_claims {
                let _ = writeln!(
                    out,
                    "  claim {} {} {} [{}]: {}",
                    item.creator, item.bundle_id, item.session_id, item.status, item.reason
                );
            }
        }
        if !self.unsettled_orders.is_empty() {
            let _ = writeln!(
                out,
                "orders still inside window + CAPTURE_READ_SETTLE ({}):",
                self.unsettled_orders.len()
            );
            for item in &self.unsettled_orders {
                let _ = writeln!(
                    out,
                    "  unsettled {} {} {} [{}]: {}",
                    item.creator, item.bundle_id, item.session_id, item.status, item.reason
                );
            }
        }
        if !self.unreadable_orders.is_empty() {
            let _ = writeln!(
                out,
                "orders failed to reconcile ({}):",
                self.unreadable_orders.len()
            );
            for item in &self.unreadable_orders {
                let _ = writeln!(
                    out,
                    "  unreadable {} {} {} [{}]: {}",
                    item.creator, item.bundle_id, item.session_id, item.status, item.reason
                );
            }
        }
        if !self.blocking_captures.is_empty() {
            let _ = writeln!(
                out,
                "blocking non-paying PayPal captures ({}):",
                self.blocking_captures.len()
            );
            for item in &self.blocking_captures {
                let _ = writeln!(
                    out,
                    "  capture {} {} {} [{}]: {}",
                    item.creator, item.bundle_id, item.session_id, item.status, item.reason
                );
            }
        }
        out
    }
}

fn blocker(corr: &Correlation, sess: &SessionRecord, reason: impl Into<String>) -> OrderBlocker {
    OrderBlocker {
        creator: corr.creator.clone(),
        bundle_id: corr.bundle_id.clone(),
        session_id: sess.session_id.clone(),
        status: sess.status.as_str().to_owned(),
        reason: reason.into(),
    }
}

fn is_proven_final_past_horizon(
    sess: &SessionRecord,
    gate: GateResults,
    now: OffsetDateTime,
) -> bool {
    if !gate.redelivery_horizon || sess.capture_seen_at.is_none() {
        return false;
    }
    let cutoff = now - WEBHOOK_REDELIVERY_HORIZON;
    let final_at = if gate.decline_final {
        sess.captures_final_at
    } else {
        sess.captures_refunded_at
    };
    final_at.is_some_and(|ts| ts <= cutoff)
}

/// Executes the full §4.7 rollback check against `store` and `paypal`.
pub async fn run_rollback_check(
    store: &Arc<dyn CorrelationStore>,
    paypal: Option<&PaypalProcessor>,
    gate: GateResults,
    now: OffsetDateTime,
) -> Result<RollbackCheckReport, StoreError> {
    let mut report = RollbackCheckReport::default();

    for (corr, sess) in store.active_capture_claims().await? {
        match sess {
            Some(sess) => {
                report
                    .active_claims
                    .push(blocker(&corr, &sess, "active capture claim held"))
            }
            None => report.active_claims.push(OrderBlocker {
                creator: corr.creator,
                bundle_id: corr.bundle_id,
                session_id: corr.capture_claim.unwrap_or_else(|| "<unknown>".to_owned()),
                status: "missing_session".to_owned(),
                reason: "active capture claim held (session row missing from ledger)".to_owned(),
            }),
        }
    }

    let scope = store.rollback_reconcile_scope(gate).await?;
    let to_check: Vec<_> = scope
        .into_iter()
        .filter(|(_, sess)| !is_proven_final_past_horizon(sess, gate, now))
        .collect();

    let settle_offset = (PAYPAL_APPROVAL_WINDOW + CAPTURE_READ_SETTLE).as_secs() as i64;
    let now_unix = now.unix_timestamp();
    for (corr, sess) in &to_check {
        let ready_at = sess.expires_at.saturating_add(settle_offset);
        if now_unix < ready_at {
            report.unsettled_orders.push(blocker(
                corr,
                sess,
                format!("must wait until unix {ready_at} (now {now_unix})"),
            ));
        }
    }

    // Step 2: read without capturing only once every in-scope order is past
    // its full window + CAPTURE_READ_SETTLE (§4.7).
    if report.unsettled_orders.is_empty() && !to_check.is_empty() {
        match paypal {
            None => {
                for (corr, sess) in &to_check {
                    report.unreadable_orders.push(blocker(
                        corr,
                        sess,
                        "paypal processor is not configured; cannot reconcile order",
                    ));
                }
            }
            Some(paypal) => {
                for (corr, sess) in &to_check {
                    report.orders_read += 1;
                    match paypal.retrieve_order(&sess.session_id).await {
                        Ok(order) => {
                            let obs = observation_for_paypal_order(&order, true, now);
                            store
                                .mark_session_seen("paypal", &sess.session_id, obs)
                                .await?;
                        }
                        Err(err) if err.is_not_found() && gate.completed_order_readable => {
                            store
                                .mark_session_seen(
                                    "paypal",
                                    &sess.session_id,
                                    SessionObservation {
                                        rechecked_at: Some(now),
                                        ..Default::default()
                                    },
                                )
                                .await?;
                        }
                        Err(err) if err.is_not_found() => {
                            report.unreadable_orders.push(blocker(
                                corr,
                                sess,
                                "paypal order returned 404 while E14 (completed_order_readable) is unconfirmed",
                            ));
                        }
                        Err(err) => {
                            report.unreadable_orders.push(blocker(
                                corr,
                                sess,
                                format!("paypal read failed: {err}"),
                            ));
                        }
                    }
                }
            }
        }
    }

    // Step 4: run query (a) on the updated ledger.
    for (corr, sess) in store.rollback_precondition_query_a(gate, now).await? {
        report.blocking_captures.push(blocker(
            &corr,
            &sess,
            "PayPal capture on non-paying order blocks rollback under query (a)",
        ));
    }

    Ok(report)
}
