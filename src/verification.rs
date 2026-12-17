//! The pull-is-truth core: every state advance flows through a fresh read of
//! the processor's API. Webhooks and the slow poll both funnel into
//! `pull_and_apply`; the promotion to `confirmed` additionally requires the
//! settlement delay to have elapsed AND a fresh pull at promotion time.
//!
//! Both processor plugins answer the same question — "does your read API say
//! this correlation's session/order is paid, for exactly the criterion's
//! amount, and not refunded or disputed?" — and dispatch happens on the
//! processor the correlation was bound to when its session was minted.
//! A pull that finds a refund or a dispute reverses the row in any state,
//! so reversal detection never depends on webhook delivery.

use std::sync::Arc;

use time::OffsetDateTime;

use crate::paypal::{decimal_to_minor, PaypalProcessor};
use crate::store::{Correlation, CorrelationState, CorrelationStore, ReversalOutcome};
use crate::stripe::StripeProcessor;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessorKind {
    Stripe,
    Paypal,
}

impl ProcessorKind {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "stripe" => Some(Self::Stripe),
            "paypal" => Some(Self::Paypal),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stripe => "stripe",
            Self::Paypal => "paypal",
        }
    }
}

/// The configured processor plugins. Either may be absent (fail-closed 503
/// on its path); with neither configured the whole fiat path is disabled.
pub struct Processors {
    pub stripe: Option<Arc<StripeProcessor>>,
    pub paypal: Option<Arc<PaypalProcessor>>,
}

impl Processors {
    pub fn any_configured(&self) -> bool {
        self.stripe.is_some() || self.paypal.is_some()
    }

    pub fn is_configured(&self, kind: ProcessorKind) -> bool {
        match kind {
            ProcessorKind::Stripe => self.stripe.is_some(),
            ProcessorKind::Paypal => self.paypal.is_some(),
        }
    }

    /// The single configured processor, when exactly one is configured.
    /// Invoice-time minting is eager only in that case; with both configured
    /// the mint waits for the buyer's checkout request (which carries the
    /// processor choice).
    pub fn sole_configured(&self) -> Option<ProcessorKind> {
        match (&self.stripe, &self.paypal) {
            (Some(_), None) => Some(ProcessorKind::Stripe),
            (None, Some(_)) => Some(ProcessorKind::Paypal),
            _ => None,
        }
    }
}

/// The processor a correlation is bound to. Rows minted before the
/// `processor` column existed are Stripe rows (Stripe was the only
/// processor then); rows without a session are not bound yet.
pub fn bound_processor(correlation: &Correlation) -> Option<ProcessorKind> {
    match correlation.processor.as_deref() {
        Some(value) => ProcessorKind::parse(value),
        None => correlation
            .session_id
            .as_ref()
            .map(|_| ProcessorKind::Stripe),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnpaidState {
    /// The processor affirmatively confirmed the session/order can no longer
    /// settle (for example an expired Stripe Checkout Session with `unpaid` or
    /// `no_payment_required`, a failed charge on a closed Stripe session, a
    /// `VOIDED` PayPal order with no pending or unrecognized captures, or a
    /// `COMPLETED` PayPal order whose captures are all terminally `DECLINED`
    /// or `FAILED`).
    Terminal,
    /// PayPal returned `CREATED`, `SAVED`, or `PAYER_ACTION_REQUIRED` with no
    /// captures. PayPal does not auto-void unapproved orders after their
    /// approval window (default 3 hours, configurable up to 72 hours per
    /// merchant), so the worker keeps polling these rows in the aged tail
    /// until the full 72-hour maximum merchant approval window plus grace has
    /// elapsed, then retires them as verified unpaid. Carries PayPal's
    /// authoritative `create_time` when present on the order response.
    Unapproved {
        order_created_at: Option<OffsetDateTime>,
    },
    /// Open, async-pending, pending-capture, or unrecognized unpaid state
    /// that may still settle or cannot safely be declared unpaid. Never
    /// retires in the aged tail; reaches the 30-day horizon alert if unresolved.
    Pending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullOutcome {
    /// The processor's read API says paid; carries the amount check.
    Paid { amount_matched: bool },
    /// The processor answered and payment has not settled; see `UnpaidState`
    /// for whether the worker may retire the row as verified unpaid.
    Unpaid(UnpaidState),
    /// The processor reports the payment refunded (fully or partially) or
    /// disputed; the row has been marked reversed.
    Reversed,
    /// Transport or processor error: state must not move.
    Unavailable,
}

/// Records a verified reversal. A reversal after confirmation is logged as
/// an alert: the Lock Server may already have released the good.
pub async fn apply_reversal(
    store: &Arc<dyn CorrelationStore>,
    creator: &str,
    bundle_id: &str,
    processor: &str,
    payment_reference: Option<&str>,
    now: OffsetDateTime,
) -> Result<ReversalOutcome, crate::store::StoreError> {
    let outcome = store.mark_reversed(creator, bundle_id, now).await?;
    match outcome {
        ReversalOutcome::Reversed => tracing::warn!(
            creator,
            bundle_id,
            processor,
            payment_reference,
            "verified reversal recorded; promotion suppressed"
        ),
        ReversalOutcome::ReversedAfterConfirm => tracing::error!(
            creator,
            bundle_id,
            processor,
            payment_reference,
            "ALERT fiat payment reversed after confirmation; entitlement may already be \
             released, inspect processor dashboard and handle manually"
        ),
        ReversalOutcome::Unchanged => {}
    }
    Ok(outcome)
}

/// Outcome of a processor pull together with its start and completion times.
/// `started_at` precedes the processor read (so settlement-delay confirmation
/// verifies the read started after the delay elapsed), while `observed_at` is
/// sampled after the pull completes (so slow pulls never backdate `paid_at`,
/// reversals, `last_polled_at`, or retry backoffs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PullObservation {
    pub outcome: PullOutcome,
    pub started_at: OffsetDateTime,
    pub observed_at: OffsetDateTime,
}

/// Pulls the correlation's session/order from its bound processor and
/// applies the verified fact to the store. Returns what the pull established.
pub async fn pull_and_apply(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    correlation: &Correlation,
    now: OffsetDateTime,
) -> PullOutcome {
    pull_and_apply_with_clock(store, processors, correlation, &mut || now)
        .await
        .outcome
}

/// Like `pull_and_apply`, but samples `clock()` before and after the processor
/// pull so callers can gate settlement-delay confirmation on `started_at`
/// while using post-pull `observed_at` for writes and retry deadlines.
pub async fn pull_and_apply_with_clock(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    correlation: &Correlation,
    clock: &mut impl FnMut() -> OffsetDateTime,
) -> PullObservation {
    let started_at = clock();
    let Some(kind) = bound_processor(correlation) else {
        return PullObservation {
            outcome: PullOutcome::Unpaid(UnpaidState::Pending),
            started_at,
            observed_at: started_at,
        };
    };
    let pulled = match kind {
        ProcessorKind::Stripe => match processors.stripe.as_ref() {
            Some(stripe) => pull_stripe(stripe, correlation).await,
            None => {
                return PullObservation {
                    outcome: PullOutcome::Unavailable,
                    started_at,
                    observed_at: started_at,
                };
            }
        },
        ProcessorKind::Paypal => match processors.paypal.as_ref() {
            Some(paypal) => pull_paypal(paypal, correlation).await,
            None => {
                return PullObservation {
                    outcome: PullOutcome::Unavailable,
                    started_at,
                    observed_at: started_at,
                };
            }
        },
    };
    let observed_at = clock();
    let (amount_matched, payment_reference) = match pulled {
        Pulled::Paid {
            amount_matched,
            payment_reference,
        } => (amount_matched, payment_reference),
        Pulled::Unpaid(state) => {
            return PullObservation {
                outcome: PullOutcome::Unpaid(state),
                started_at,
                observed_at,
            };
        }
        Pulled::Unavailable => {
            return PullObservation {
                outcome: PullOutcome::Unavailable,
                started_at,
                observed_at,
            };
        }
        Pulled::Reversed { payment_reference } => {
            let outcome = match apply_reversal(
                store,
                &correlation.creator,
                &correlation.bundle_id,
                kind.as_str(),
                payment_reference.as_deref(),
                observed_at,
            )
            .await
            {
                Ok(_) => PullOutcome::Reversed,
                Err(error) => {
                    tracing::error!(%error, "failed to persist reversal");
                    PullOutcome::Unavailable
                }
            };
            return PullObservation {
                outcome,
                started_at,
                observed_at,
            };
        }
    };
    if !amount_matched {
        tracing::error!(
            creator = %correlation.creator,
            bundle_id = %correlation.bundle_id,
            processor = kind.as_str(),
            expected_amount = correlation.amount_minor,
            expected_asset = %correlation.asset,
            "paid checkout does not match the lock criterion"
        );
    }
    if correlation.state == CorrelationState::Created {
        if let Err(error) = store
            .mark_paid(
                &correlation.creator,
                &correlation.bundle_id,
                amount_matched,
                payment_reference.as_deref(),
                observed_at,
            )
            .await
        {
            tracing::error!(%error, "failed to persist paid observation");
            return PullObservation {
                outcome: PullOutcome::Unavailable,
                started_at,
                observed_at,
            };
        }
        tracing::info!(
            creator = %correlation.creator,
            bundle_id = %correlation.bundle_id,
            processor = kind.as_str(),
            amount_matched,
            "fiat payment detected (verified by API pull)"
        );
    }
    PullObservation {
        outcome: PullOutcome::Paid { amount_matched },
        started_at,
        observed_at,
    }
}

enum Pulled {
    Paid {
        amount_matched: bool,
        /// Processor-side payment reference persisted for reversal lookups:
        /// Stripe payment intent id, PayPal capture id.
        payment_reference: Option<String>,
    },
    Unpaid(UnpaidState),
    Reversed {
        payment_reference: Option<String>,
    },
    Unavailable,
}

async fn pull_stripe(stripe: &StripeProcessor, correlation: &Correlation) -> Pulled {
    let Some(session_id) = correlation.session_id.as_deref() else {
        return Pulled::Unpaid(UnpaidState::Pending);
    };
    let session = match stripe.retrieve_session(session_id).await {
        Ok(session) => session,
        Err(error) => {
            tracing::warn!(%error, session_id, "stripe session pull failed");
            return Pulled::Unavailable;
        }
    };
    if session.payment_status.as_deref() != Some("paid") {
        // An expired session paired with an explicitly unpaid `payment_status`
        // affirmatively confirms no payment. Unknown or missing `payment_status`
        // fails safe as non-terminal pending.
        if session.status.as_deref() == Some("expired")
            && matches!(
                session.payment_status.as_deref(),
                Some("unpaid" | "no_payment_required")
            )
        {
            return Pulled::Unpaid(UnpaidState::Terminal);
        }
        // Delayed payment methods (for example bank debits) move Checkout to
        // `status == "complete"` with `payment_status == "unpaid"` while in
        // flight and leave `payment_status == "unpaid"` if the debit fails.
        // Inspect the PaymentIntent's latest charge so a failed charge retires
        // as terminally unpaid rather than lingering to the 30-day alert.
        if session.status.as_deref() == Some("complete")
            && session.payment_status.as_deref() == Some("unpaid")
        {
            if let Some(payment_intent_id) = session.payment_intent.as_deref() {
                let intent = match stripe.retrieve_payment_intent(payment_intent_id).await {
                    Ok(intent) => intent,
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            payment_intent_id,
                            "stripe payment intent pull failed for unpaid complete session"
                        );
                        return Pulled::Unavailable;
                    }
                };
                if let Some(charge) = intent.latest_charge {
                    if charge.is_reversed() {
                        tracing::warn!(
                            payment_intent_id,
                            charge_id = charge.id.as_deref(),
                            refunded = charge.refunded,
                            amount_refunded = charge.amount_refunded,
                            disputed = charge.disputed,
                            "stripe pull shows a refund or dispute"
                        );
                        return Pulled::Reversed {
                            payment_reference: Some(intent.id),
                        };
                    }
                    if charge.status.as_deref() == Some("failed") {
                        return Pulled::Unpaid(UnpaidState::Terminal);
                    }
                }
            }
        }
        return Pulled::Unpaid(UnpaidState::Pending);
    }
    // `payment_status` stays `paid` through refunds and disputes: only the
    // charge shows them, so a paid session without a readable charge holds.
    let Some(payment_intent_id) = session.payment_intent.as_deref() else {
        tracing::warn!(session_id, "paid stripe session carries no payment intent");
        return Pulled::Unavailable;
    };
    let intent = match stripe.retrieve_payment_intent(payment_intent_id).await {
        Ok(intent) => intent,
        Err(error) => {
            tracing::warn!(%error, payment_intent_id, "stripe payment intent pull failed");
            return Pulled::Unavailable;
        }
    };
    let Some(charge) = intent.latest_charge else {
        tracing::warn!(
            payment_intent_id,
            "paid stripe payment intent has no charge"
        );
        return Pulled::Unavailable;
    };
    if charge.is_reversed() {
        tracing::warn!(
            payment_intent_id,
            charge_id = charge.id.as_deref(),
            refunded = charge.refunded,
            amount_refunded = charge.amount_refunded,
            disputed = charge.disputed,
            "stripe pull shows a refund or dispute"
        );
        return Pulled::Reversed {
            payment_reference: Some(intent.id),
        };
    }
    if charge.status.as_deref() != Some("succeeded") {
        // A pending charge can still clear; only a failed charge on a closed
        // (expired or complete) checkout session is terminal non-payable.
        let state = if charge.status.as_deref() == Some("failed")
            && matches!(session.status.as_deref(), Some("expired" | "complete"))
        {
            UnpaidState::Terminal
        } else {
            UnpaidState::Pending
        };
        return Pulled::Unpaid(state);
    }
    let amount_matched = session.amount_total == Some(correlation.amount_minor)
        && session
            .currency
            .as_deref()
            .is_some_and(|currency| currency.eq_ignore_ascii_case(&correlation.asset));
    Pulled::Paid {
        amount_matched,
        payment_reference: Some(intent.id),
    }
}

async fn pull_paypal(paypal: &PaypalProcessor, correlation: &Correlation) -> Pulled {
    let Some(order_id) = correlation.session_id.as_deref() else {
        return Pulled::Unpaid(UnpaidState::Pending);
    };
    let order = match paypal.retrieve_order(order_id).await {
        Ok(order) => order,
        Err(error) => {
            tracing::warn!(%error, order_id, "paypal order pull failed");
            return Pulled::Unavailable;
        }
    };
    let order = match order.status.as_deref() {
        Some("COMPLETED") => order,
        // The order carries ORDER_COMPLETE_ON_PAYMENT_APPROVAL, so an order
        // still APPROVED means the auto-capture has not landed: capture
        // explicitly (idempotent per order), then judge the capture result.
        Some("APPROVED") => {
            match paypal
                .capture_order(order_id, &format!("cap-{order_id}"))
                .await
            {
                Ok(captured) => {
                    tracing::info!(order_id, "captured approved paypal order");
                    captured
                }
                Err(error) => {
                    tracing::warn!(%error, order_id, "paypal capture-on-approval failed");
                    return Pulled::Unavailable;
                }
            }
        }
        Some("VOIDED") => {
            if let Some(capture) = order.reversed_capture() {
                return Pulled::Reversed {
                    payment_reference: Some(capture.id.clone()),
                };
            }
            let state = if !order.has_any_capture() || order.has_only_terminal_failed_captures() {
                UnpaidState::Terminal
            } else {
                UnpaidState::Pending
            };
            return Pulled::Unpaid(state);
        }
        // PayPal does not auto-void unapproved orders after their approval
        // window (default 3 hours, configurable up to 72 hours per merchant).
        // Capture-free unapproved orders stay non-terminal in the aged tail
        // until the full 72-hour merchant approval window plus grace elapses,
        // then retire as verified unpaid. Any capture present fails safe as
        // pending.
        Some("CREATED" | "SAVED" | "PAYER_ACTION_REQUIRED") => {
            if let Some(capture) = order.reversed_capture() {
                return Pulled::Reversed {
                    payment_reference: Some(capture.id.clone()),
                };
            }
            let state = if order.has_any_capture() {
                UnpaidState::Pending
            } else {
                let order_created_at = order
                    .created_at_unix()
                    .and_then(|ts| OffsetDateTime::from_unix_timestamp(ts).ok());
                UnpaidState::Unapproved { order_created_at }
            };
            return Pulled::Unpaid(state);
        }
        // Unknown or missing status fails safe as non-terminal pending.
        _ => return Pulled::Unpaid(UnpaidState::Pending),
    };
    if let Some(capture) = order.reversed_capture() {
        tracing::warn!(
            order_id,
            capture_id = %capture.id,
            capture_status = capture.status.as_deref(),
            "paypal pull shows a refunded or reversed capture"
        );
        return Pulled::Reversed {
            payment_reference: Some(capture.id.clone()),
        };
    }
    // Order COMPLETED alone is not payment: the capture object's own status
    // must be COMPLETED (design §3.3.3).
    let Some(capture) = order.completed_capture() else {
        let state = if !order.has_pending_capture() && order.has_only_terminal_failed_captures() {
            UnpaidState::Terminal
        } else {
            UnpaidState::Pending
        };
        return Pulled::Unpaid(state);
    };
    // An open dispute leaves the capture COMPLETED; only the Disputes API
    // shows it.
    match paypal.disputes_for_capture(&capture.id).await {
        Ok(disputes) => {
            if let Some(dispute) = disputes.items.first() {
                tracing::warn!(
                    order_id,
                    capture_id = %capture.id,
                    dispute_id = %dispute.dispute_id,
                    "paypal pull shows a dispute"
                );
                return Pulled::Reversed {
                    payment_reference: Some(capture.id.clone()),
                };
            }
        }
        Err(error) => {
            tracing::warn!(%error, order_id, "paypal dispute lookup failed");
            return Pulled::Unavailable;
        }
    }
    let amount_matched = capture.amount.as_ref().is_some_and(|amount| {
        amount
            .currency_code
            .eq_ignore_ascii_case(&correlation.asset)
            && decimal_to_minor(&correlation.asset, &amount.value) == Some(correlation.amount_minor)
    });
    Pulled::Paid {
        amount_matched,
        payment_reference: Some(capture.id.clone()),
    }
}

/// Fresh-pull promotion: only called once the settlement delay has elapsed.
/// Reports `true` (promote) only if the pull still says paid + matched and
/// this call moved the row from `paid` to `confirmed`. A row a webhook or the
/// poll worker moved in the meantime (for example to `reversed`) is not
/// promoted; the caller must answer from the stored state.
pub async fn promote_if_still_paid(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    correlation: &Correlation,
    now: OffsetDateTime,
) -> bool {
    match pull_and_apply(store, processors, correlation, now).await {
        PullOutcome::Paid {
            amount_matched: true,
        } => {
            match store
                .mark_confirmed(&correlation.creator, &correlation.bundle_id, now)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        creator = %correlation.creator,
                        bundle_id = %correlation.bundle_id,
                        "promotion skipped: the correlation is no longer paid"
                    );
                    return false;
                }
                Err(error) => {
                    tracing::error!(%error, "failed to persist confirmation");
                    return false;
                }
            }
            tracing::info!(
                creator = %correlation.creator,
                bundle_id = %correlation.bundle_id,
                "fiat payment confirmed (settlement delay elapsed, re-pull verified)"
            );
            true
        }
        _ => false,
    }
}
