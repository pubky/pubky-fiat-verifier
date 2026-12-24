//! The pull-is-truth core: every state advance flows through a fresh read of
//! the processor's API scoped to a specific `checkout_sessions` ledger row
//! (design §4.1, §4.5, §4.6). Webhooks and the poll worker funnel into
//! `pull_and_apply_session`; promotion to `confirmed` requires the settlement
//! delay to have elapsed AND a fresh pull of the paying session.

use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;

use crate::gate::{
    CaptureOutcome, Clock, GateResults, ABANDONED_UNREADABLE_QUIET_WINDOW, CAPTURE_DEADLINE,
    CAPTURE_LEASE, CAPTURE_READ_SETTLE, PAYPAL_APPROVAL_WINDOW,
};
use crate::paypal::{
    classify_capture_error, decimal_to_minor, is_declined_or_failed_capture_status, Order,
    PaypalProcessor,
};
use crate::store::{
    CaptureTrigger, Correlation, CorrelationStore, ReversalOutcome, SessionObservation,
    SessionPaid, SessionRecord, SessionStatus,
};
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

    pub fn sole_configured(&self) -> Option<ProcessorKind> {
        match (&self.stripe, &self.paypal) {
            (Some(_), None) => Some(ProcessorKind::Stripe),
            (None, Some(_)) => Some(ProcessorKind::Paypal),
            _ => None,
        }
    }
}

/// The processor a correlation is bound to. Rows minted before the `processor`
/// column existed are Stripe rows; rows without a session are not bound yet.
pub fn bound_processor(correlation: &Correlation) -> Option<ProcessorKind> {
    match correlation.processor.as_deref() {
        Some(value) => ProcessorKind::parse(value),
        None => correlation
            .session_id
            .as_ref()
            .map(|_| ProcessorKind::Stripe),
    }
}

/// Compiled gate flags and PayPal timing constants governing pulls (§4.1, §4.6, §8).
#[derive(Clone, Copy, Debug)]
pub struct PullContext {
    pub gate: GateResults,
    pub paypal_approval_window: Duration,
    pub capture_read_settle: Duration,
    pub capture_lease: Duration,
    pub capture_deadline: Duration,
    pub abandoned_unreadable_quiet: Duration,
}

impl PullContext {
    pub const fn production() -> Self {
        Self {
            gate: GateResults::COMPILED,
            paypal_approval_window: PAYPAL_APPROVAL_WINDOW,
            capture_read_settle: CAPTURE_READ_SETTLE,
            capture_lease: CAPTURE_LEASE,
            capture_deadline: CAPTURE_DEADLINE,
            abandoned_unreadable_quiet: ABANDONED_UNREADABLE_QUIET_WINDOW,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullOutcome {
    /// The pulled session is, or has just become, the row's paying session.
    Paid {
        amount_matched: bool,
    },
    /// The pulled session is paid as a duplicate or on a legacy no-payer
    /// reversed row; callers must not promote or cache it as the paying session.
    Duplicate,
    Unpaid,
    Reversed,
    Unavailable,
    /// A database / store failure occurred while pulling or persisting the session.
    StoreError,
}

pub enum Pulled {
    Paid {
        amount_matched: bool,
        payment_reference: Option<String>,
    },
    Unpaid {
        closed: bool,
        unresolved: bool,
    },
    Reversed {
        payment_reference: String,
    },
    Unavailable,
    StoreError,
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

/// Records a verified session-scoped reversal (§4.3, C6).
pub async fn apply_session_reversal(
    store: &Arc<dyn CorrelationStore>,
    creator: &str,
    bundle_id: &str,
    processor: &str,
    session_id: &str,
    payment_reference: &str,
    now: OffsetDateTime,
) -> Result<ReversalOutcome, crate::store::StoreError> {
    let outcome = store
        .mark_reversed(
            creator,
            bundle_id,
            processor,
            session_id,
            payment_reference,
            now,
        )
        .await?;
    match outcome {
        ReversalOutcome::Reversed => tracing::warn!(
            creator,
            bundle_id,
            processor,
            session_id,
            payment_reference,
            "verified reversal recorded; promotion suppressed"
        ),
        ReversalOutcome::ReversedAfterConfirm => tracing::error!(
            creator,
            bundle_id,
            processor,
            session_id,
            payment_reference,
            "ALERT fiat payment reversed after confirmation; entitlement may already be \
             released, inspect processor dashboard and handle manually"
        ),
        ReversalOutcome::SessionOnly => tracing::warn!(
            creator,
            bundle_id,
            processor,
            session_id,
            payment_reference,
            "verified reversal recorded on unpaid purchase session"
        ),
        ReversalOutcome::DuplicateReversed => tracing::info!(
            creator,
            bundle_id,
            processor,
            session_id,
            payment_reference,
            "duplicate fiat payment reversed; purchase row unchanged"
        ),
        ReversalOutcome::Unchanged => {}
    }
    Ok(outcome)
}

/// Builds the `SessionObservation` patch from a successfully read PayPal order
/// (shared between normal pulls and `fiat-verifier-rollback-check`, §4.1 & §4.7).
pub fn observation_for_paypal_order(
    order: &Order,
    mark_rechecked: bool,
    now: OffsetDateTime,
) -> SessionObservation {
    let captures_final = if order.all_captures_final() {
        Some(Some(now))
    } else {
        Some(None)
    };
    let captures_refunded = if order.all_captures_fully_refunded() {
        Some(Some(now))
    } else {
        Some(None)
    };
    SessionObservation {
        approved_seen: (order.status.as_deref() == Some("APPROVED")).then_some(now),
        capture_seen: order.has_any_capture().then_some(now),
        captures_final,
        captures_refunded,
        unreadable_since: Some(None),
        rechecked_at: mark_rechecked.then_some(now),
        known_capture_id: order.pending_capture().map(|c| c.id.clone()),
        reset_definitive_outcome: matches!(
            order.status.as_deref(),
            Some("CREATED" | "PAYER_ACTION_REQUIRED")
        ),
    }
}

/// Reads the processor for one specific ledger session (§4.5). Its only store
/// writes are `mark_session_seen` and the PayPal capture claim (§4.6).
pub async fn pull_session(
    processors: &Processors,
    store: &Arc<dyn CorrelationStore>,
    ctx: PullContext,
    correlation: &Correlation,
    session: &SessionRecord,
    clock: &dyn Clock,
) -> Pulled {
    pull_session_with_trigger(
        processors,
        store,
        ctx,
        correlation,
        session,
        CaptureTrigger::Poll,
        clock,
    )
    .await
}

pub async fn pull_session_with_trigger(
    processors: &Processors,
    store: &Arc<dyn CorrelationStore>,
    ctx: PullContext,
    correlation: &Correlation,
    session: &SessionRecord,
    trigger: CaptureTrigger,
    clock: &dyn Clock,
) -> Pulled {
    let Some(kind) = ProcessorKind::parse(&session.processor) else {
        return Pulled::Unavailable;
    };
    match kind {
        ProcessorKind::Stripe => match processors.stripe.as_ref() {
            Some(stripe) => pull_stripe_session(stripe, correlation, session).await,
            None => Pulled::Unavailable,
        },
        ProcessorKind::Paypal => match processors.paypal.as_ref() {
            Some(paypal) => {
                pull_paypal_session(paypal, store, ctx, correlation, session, trigger, clock).await
            }
            None => Pulled::Unavailable,
        },
    }
}

/// Persists the outcome of `pull_session` through session-scoped store ops (§4.5).
pub async fn apply_session_pull(
    store: &Arc<dyn CorrelationStore>,
    correlation: &Correlation,
    session: &SessionRecord,
    pulled: Pulled,
    now: OffsetDateTime,
) -> PullOutcome {
    match pulled {
        Pulled::Paid {
            amount_matched,
            payment_reference,
        } => {
            if !amount_matched {
                tracing::error!(
                    creator = %correlation.creator,
                    bundle_id = %correlation.bundle_id,
                    processor = %session.processor,
                    session_id = %session.session_id,
                    expected_amount = correlation.amount_minor,
                    expected_asset = %correlation.asset,
                    "paid checkout does not match the lock criterion"
                );
            }
            match store
                .mark_session_paid(
                    &correlation.creator,
                    &correlation.bundle_id,
                    &session.processor,
                    &session.session_id,
                    amount_matched,
                    payment_reference.as_deref(),
                    now,
                )
                .await
            {
                Ok(SessionPaid::Claimed) => {
                    tracing::info!(
                        creator = %correlation.creator,
                        bundle_id = %correlation.bundle_id,
                        processor = %session.processor,
                        session_id = %session.session_id,
                        amount_matched,
                        "fiat payment detected (verified by API pull)"
                    );
                    PullOutcome::Paid { amount_matched }
                }
                Ok(SessionPaid::Recorded) => PullOutcome::Paid { amount_matched },
                Ok(SessionPaid::Duplicate { .. } | SessionPaid::OnReversedRow) => {
                    PullOutcome::Duplicate
                }
                Ok(SessionPaid::AlreadyReversed) => PullOutcome::Reversed,
                Err(error) => {
                    tracing::error!(%error, "failed to persist paid observation");
                    PullOutcome::StoreError
                }
            }
        }
        Pulled::Reversed { payment_reference } => {
            match apply_session_reversal(
                store,
                &correlation.creator,
                &correlation.bundle_id,
                &session.processor,
                &session.session_id,
                &payment_reference,
                now,
            )
            .await
            {
                Ok(_) => PullOutcome::Reversed,
                Err(error) => {
                    tracing::error!(%error, "failed to persist reversal");
                    PullOutcome::StoreError
                }
            }
        }
        Pulled::Unpaid { closed, unresolved } => {
            if closed {
                if let Err(error) = store
                    .close_session(
                        &correlation.creator,
                        &correlation.bundle_id,
                        &session.processor,
                        &session.session_id,
                        now,
                    )
                    .await
                {
                    tracing::error!(%error, "failed to close session");
                }
            } else if unresolved {
                match store
                    .mark_session_unresolved(
                        &correlation.creator,
                        &correlation.bundle_id,
                        &session.processor,
                        &session.session_id,
                    )
                    .await
                {
                    Ok(true) => {
                        let _ = store
                            .mark_session_reversal_checked(
                                &session.processor,
                                &session.session_id,
                                now,
                            )
                            .await;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        tracing::error!(%error, "failed to mark session unresolved");
                    }
                }
                // C7b: an initial open -> unresolved transition arose from an
                // unreadable/404 processor response, so report Unavailable to
                // callers (webhook handlers return 503 and release dedupe).
                return PullOutcome::Unavailable;
            }
            PullOutcome::Unpaid
        }
        Pulled::Unavailable => PullOutcome::Unavailable,
        Pulled::StoreError => PullOutcome::StoreError,
    }
}

pub async fn pull_and_apply_session(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    correlation: &Correlation,
    session: &SessionRecord,
    clock: &dyn Clock,
) -> PullOutcome {
    pull_and_apply_session_with_trigger(
        store,
        processors,
        ctx,
        correlation,
        session,
        CaptureTrigger::Poll,
        clock,
    )
    .await
}

pub async fn pull_and_apply_session_observed(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    correlation: &Correlation,
    session: &SessionRecord,
    clock: &dyn Clock,
) -> PullObservation {
    pull_and_apply_session_with_trigger_observed(
        store,
        processors,
        ctx,
        correlation,
        session,
        CaptureTrigger::Poll,
        clock,
    )
    .await
}

pub async fn pull_and_apply_session_with_trigger(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    correlation: &Correlation,
    session: &SessionRecord,
    trigger: CaptureTrigger,
    clock: &dyn Clock,
) -> PullOutcome {
    pull_and_apply_session_with_trigger_observed(
        store,
        processors,
        ctx,
        correlation,
        session,
        trigger,
        clock,
    )
    .await
    .outcome
}

pub async fn pull_and_apply_session_with_trigger_observed(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    correlation: &Correlation,
    session: &SessionRecord,
    trigger: CaptureTrigger,
    clock: &dyn Clock,
) -> PullObservation {
    let started_at = clock.now();
    let pulled =
        pull_session_with_trigger(processors, store, ctx, correlation, session, trigger, clock)
            .await;
    let observed_at = clock.now();
    let outcome = apply_session_pull(store, correlation, session, pulled, observed_at).await;
    PullObservation {
        outcome,
        started_at,
        observed_at,
    }
}

async fn pull_stripe_session(
    stripe: &StripeProcessor,
    correlation: &Correlation,
    session: &SessionRecord,
) -> Pulled {
    let session_id = session.session_id.as_str();
    let stripe_session = match stripe.retrieve_session(session_id).await {
        Ok(session) => session,
        Err(error) => {
            tracing::warn!(%error, session_id, "stripe session pull failed");
            return Pulled::Unavailable;
        }
    };
    if stripe_session.payment_status.as_deref() != Some("paid") {
        // An expired session paired with an explicitly unpaid `payment_status`
        // affirmatively confirms no payment. Unknown or missing `payment_status`
        // fails safe as non-terminal open.
        if stripe_session.status.as_deref() == Some("expired") {
            let terminal_unpaid = matches!(
                stripe_session.payment_status.as_deref(),
                Some("unpaid" | "no_payment_required")
            );
            return Pulled::Unpaid {
                closed: terminal_unpaid,
                unresolved: false,
            };
        }
        // Claim E12 / C2: a `complete`, explicitly unpaid session must read its
        // PaymentIntent to separate a failed async payment from one still
        // processing or awaiting a payment method. Missing or unrecognized
        // `payment_status` fails safe as non-terminal open.
        if stripe_session.status.as_deref() == Some("complete")
            && matches!(
                stripe_session.payment_status.as_deref(),
                Some("unpaid" | "no_payment_required")
            )
        {
            if let Some(payment_intent_id) = stripe_session.payment_intent.as_deref() {
                let intent = match stripe.retrieve_payment_intent(payment_intent_id).await {
                    Ok(intent) => intent,
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            payment_intent_id,
                            "stripe payment intent pull failed for complete unpaid session"
                        );
                        return Pulled::Unavailable;
                    }
                };
                if intent
                    .latest_charge
                    .as_ref()
                    .is_some_and(|charge| charge.is_reversed())
                {
                    return Pulled::Reversed {
                        payment_reference: intent.id,
                    };
                }
                let failed_charge_without_status = intent.status.is_none()
                    && intent
                        .latest_charge
                        .as_ref()
                        .is_some_and(|charge| charge.status.as_deref() == Some("failed"));
                if intent.is_failed_async_payment() || failed_charge_without_status {
                    return Pulled::Unpaid {
                        closed: true,
                        unresolved: false,
                    };
                }
            }
        }
        return Pulled::Unpaid {
            closed: false,
            unresolved: false,
        };
    }

    let Some(payment_intent_id) = stripe_session.payment_intent.as_deref() else {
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
            payment_reference: intent.id,
        };
    }
    if charge.status.as_deref() != Some("succeeded") {
        let closed = charge.status.as_deref() == Some("failed")
            && matches!(
                stripe_session.status.as_deref(),
                Some("expired" | "complete")
            );
        return Pulled::Unpaid {
            closed,
            unresolved: false,
        };
    }
    let amount_matched = stripe_session.amount_total == Some(correlation.amount_minor)
        && stripe_session
            .currency
            .as_deref()
            .is_some_and(|currency| currency.eq_ignore_ascii_case(&correlation.asset));
    Pulled::Paid {
        amount_matched,
        payment_reference: Some(intent.id),
    }
}

async fn classify_paypal_order_payment(
    paypal: &PaypalProcessor,
    correlation: &Correlation,
    order_id: &str,
    order: &Order,
) -> Option<Pulled> {
    if let Some(capture) = order.reversed_capture() {
        tracing::warn!(
            order_id,
            capture_id = %capture.id,
            capture_status = capture.status.as_deref(),
            "paypal pull shows a refunded or reversed capture"
        );
        return Some(Pulled::Reversed {
            payment_reference: capture.id.clone(),
        });
    }
    if let Some(capture) = order.completed_capture() {
        match paypal.disputes_for_capture(&capture.id).await {
            Ok(disputes) => {
                if let Some(dispute) = disputes.items.first() {
                    tracing::warn!(
                        order_id,
                        capture_id = %capture.id,
                        dispute_id = %dispute.dispute_id,
                        "paypal pull shows a dispute"
                    );
                    return Some(Pulled::Reversed {
                        payment_reference: capture.id.clone(),
                    });
                }
            }
            Err(error) => {
                tracing::warn!(%error, order_id, "paypal dispute lookup failed");
                return Some(Pulled::Unavailable);
            }
        }
        let amount_matched = capture.amount.as_ref().is_some_and(|amount| {
            amount
                .currency_code
                .eq_ignore_ascii_case(&correlation.asset)
                && decimal_to_minor(&correlation.asset, &amount.value)
                    == Some(correlation.amount_minor)
        });
        return Some(Pulled::Paid {
            amount_matched,
            payment_reference: Some(capture.id.clone()),
        });
    }
    if order.pending_capture().is_some() {
        return Some(Pulled::Unpaid {
            closed: false,
            unresolved: false,
        });
    }
    None
}

async fn pull_paypal_session(
    paypal: &PaypalProcessor,
    store: &Arc<dyn CorrelationStore>,
    ctx: PullContext,
    correlation: &Correlation,
    session: &SessionRecord,
    trigger: CaptureTrigger,
    clock: &dyn Clock,
) -> Pulled {
    let order_id = session.session_id.as_str();
    let window_end = session
        .expires_at
        .saturating_add(ctx.paypal_approval_window.as_secs() as i64);
    let claimed_on_this = correlation.capture_claim.as_deref() == Some(order_id);
    // Snapshot the clock BEFORE starting the PayPal order read so a read that
    // began before `window_end` or `window_end + CAPTURE_READ_SETTLE` can never
    // close an order (or mark it rechecked) just because DB work crossed the cutoff.
    let read_started_at = clock.now();
    let window_plus_settle = window_end.saturating_add(ctx.capture_read_settle.as_secs() as i64);

    let order = match paypal.retrieve_order(order_id).await {
        Ok(order) => order,
        Err(error) => {
            let now = clock.now();
            if !matches!(
                session.status,
                SessionStatus::Open | SessionStatus::Unresolved
            ) {
                tracing::warn!(
                    %error,
                    order_id,
                    status = session.status.as_str(),
                    "paypal order pull failed on non-open session"
                );
                return Pulled::Unavailable;
            }
            let past_window = read_started_at.unix_timestamp() >= window_end;
            let lease_live = correlation.capture_lease_until.is_some_and(|u| u > now);
            if !past_window {
                tracing::warn!(%error, order_id, "paypal order pull failed inside window");
                return Pulled::Unavailable;
            }
            let important = session.approved_seen_at.is_some()
                || session.capture_seen_at.is_some()
                || claimed_on_this;
            if error.is_not_found() {
                if !important && !lease_live {
                    if !ctx.gate.paypal_auto_capture || ctx.gate.completed_order_readable {
                        return Pulled::Unpaid {
                            closed: true,
                            unresolved: false,
                        };
                    }
                    // E8-true + E14-unconfirmed: 404 past window becomes unresolved immediately.
                    let _ = store
                        .mark_session_seen(
                            "paypal",
                            order_id,
                            SessionObservation {
                                unreadable_since: Some(Some(now)),
                                ..Default::default()
                            },
                        )
                        .await;
                    if session.status == SessionStatus::Open {
                        tracing::warn!(
                            creator = %correlation.creator,
                            bundle_id = %correlation.bundle_id,
                            order_id,
                            "paypal order returned 404 past window with auto-capture enabled and E14 unconfirmed; marking unresolved"
                        );
                        return Pulled::Unpaid {
                            closed: false,
                            unresolved: true,
                        };
                    }
                    return Pulled::Unavailable;
                }
                let _ = store
                    .mark_session_seen(
                        "paypal",
                        order_id,
                        SessionObservation {
                            unreadable_since: Some(Some(now)),
                            ..Default::default()
                        },
                    )
                    .await;
                tracing::error!(
                    creator = %correlation.creator,
                    bundle_id = %correlation.bundle_id,
                    order_id,
                    "ALERT paypal order unreadable (404) past its window"
                );
                return if session.status == SessionStatus::Open {
                    Pulled::Unpaid {
                        closed: false,
                        unresolved: true,
                    }
                } else {
                    Pulled::Unavailable
                };
            }

            if important {
                let _ = store
                    .mark_session_seen(
                        "paypal",
                        order_id,
                        SessionObservation {
                            unreadable_since: Some(Some(now)),
                            ..Default::default()
                        },
                    )
                    .await;
                tracing::error!(
                    creator = %correlation.creator,
                    bundle_id = %correlation.bundle_id,
                    order_id,
                    %error,
                    "ALERT paypal order unreadable past its window"
                );
                return if session.status == SessionStatus::Open {
                    Pulled::Unpaid {
                        closed: false,
                        unresolved: true,
                    }
                } else {
                    Pulled::Unavailable
                };
            }

            // Abandoned order (never approved, never captured, unclaimed): stay open
            // quietly for 24 h (`unreadable_since`), then mark unresolved with one WARN.
            return match session.unreadable_since {
                None => {
                    let _ = store
                        .mark_session_seen(
                            "paypal",
                            order_id,
                            SessionObservation {
                                unreadable_since: Some(Some(now)),
                                ..Default::default()
                            },
                        )
                        .await;
                    Pulled::Unavailable
                }
                Some(since) if now < since + ctx.abandoned_unreadable_quiet => Pulled::Unavailable,
                Some(_) => {
                    if session.status == SessionStatus::Open {
                        tracing::warn!(
                            creator = %correlation.creator,
                            bundle_id = %correlation.bundle_id,
                            order_id,
                            "abandoned paypal order unreadable for 24h past window; marking unresolved"
                        );
                        Pulled::Unpaid {
                            closed: false,
                            unresolved: true,
                        }
                    } else {
                        Pulled::Unavailable
                    }
                }
            };
        }
    };

    let read_now = clock.now();
    let past_window_at_read = read_started_at.unix_timestamp() >= window_end;
    let past_window_plus_settle_at_read = read_started_at.unix_timestamp() >= window_plus_settle;
    let mark_rechecked = session.status == SessionStatus::Closed && past_window_plus_settle_at_read;
    if let Err(error) = store
        .mark_session_seen(
            "paypal",
            order_id,
            observation_for_paypal_order(&order, mark_rechecked, read_now),
        )
        .await
    {
        tracing::warn!(%error, order_id, "failed to record paypal order observation");
    }

    if let Some(outcome) =
        classify_paypal_order_payment(paypal, correlation, order_id, &order).await
    {
        return outcome;
    }

    if order.status.as_deref() == Some("APPROVED") {
        let claim_now = clock.now();
        match store
            .claim_capture(
                &correlation.creator,
                &correlation.bundle_id,
                order_id,
                claim_now,
                ctx.capture_lease,
                ctx.paypal_approval_window,
                trigger,
            )
            .await
        {
            Ok(Some(claim)) => {
                let attempt = run_paypal_capture_attempt(
                    paypal,
                    store,
                    ctx,
                    correlation,
                    order_id,
                    &claim.lease_token,
                    claim.capture_attempt,
                    clock,
                );
                return match tokio::time::timeout(ctx.capture_deadline, attempt).await {
                    Ok(pulled) => pulled,
                    Err(_) => {
                        // `claim_capture` already persisted `capture_outcome = 'ambiguous'`.
                        tracing::warn!(
                            creator = %correlation.creator,
                            bundle_id = %correlation.bundle_id,
                            order_id,
                            "paypal capture attempt exceeded CAPTURE_DEADLINE; keeping claim ambiguous"
                        );
                        Pulled::Unavailable
                    }
                };
            }
            Ok(None) => {}
            Err(error) => {
                tracing::error!(%error, order_id, "claim_capture store failure");
                return Pulled::StoreError;
            }
        }
    }

    // Outside an attempt: refresh correlation + session to read fresh claim,
    // lease, outcome, and paid_session_id before applying release or closing rules.
    let (fresh_corr, fresh_sess) = match store.find_session("paypal", order_id).await {
        Ok(Some(pair)) => pair,
        _ => (correlation.clone(), session.clone()),
    };
    let after_now = clock.now();
    let claimed_now = fresh_corr.capture_claim.as_deref() == Some(order_id);
    let lease_live_now = fresh_corr
        .capture_lease_until
        .is_some_and(|u| u > after_now);

    if claimed_now {
        if lease_live_now {
            return Pulled::Unpaid {
                closed: false,
                unresolved: false,
            };
        }
        // Known-capture decline release outside an attempt (rule 5, second case).
        let known_declined = fresh_sess.capture_outcome != Some(CaptureOutcome::Ambiguous)
            && fresh_sess
                .known_capture_id
                .as_deref()
                .and_then(|id| order.capture_by_id(id))
                .is_some_and(|c| is_declined_or_failed_capture_status(c.status.as_deref()));
        if known_declined && ctx.gate.decline_final {
            let _ = store
                .release_claim_outside_attempt(
                    &fresh_corr.creator,
                    &fresh_corr.bundle_id,
                    order_id,
                    false,
                    clock.now(),
                )
                .await;
            return Pulled::Unpaid {
                closed: false,
                unresolved: false,
            };
        }
        // Terminal rule (§4.6): only while `terminal_rule_enabled = true`, and
        // gated on `read_started_at` so a pre-cutoff read cannot release early.
        let settled_past_attempt = fresh_sess
            .capture_attempted_at
            .is_some_and(|at| read_started_at >= at + ctx.capture_read_settle);
        if ctx.gate.terminal_rule_enabled && past_window_at_read && settled_past_attempt {
            let _ = store
                .release_claim_outside_attempt(
                    &fresh_corr.creator,
                    &fresh_corr.bundle_id,
                    order_id,
                    true,
                    clock.now(),
                )
                .await;
        }
        return Pulled::Unpaid {
            closed: false,
            unresolved: false,
        };
    }

    if lease_live_now {
        return Pulled::Unpaid {
            closed: false,
            unresolved: false,
        };
    }

    // PayPal non-404 closing triggers (§4.1), fail-safe against unknown order
    // or capture statuses:
    let recognized_unpaid_status = matches!(
        order.status.as_deref(),
        Some("CREATED" | "SAVED" | "PAYER_ACTION_REQUIRED" | "APPROVED" | "COMPLETED" | "VOIDED")
    );
    let captures_safe_to_close =
        !order.has_any_capture() || order.has_only_terminal_failed_captures();
    let voided = order.status.as_deref() == Some("VOIDED") && captures_safe_to_close;
    let completed_failed = order.status.as_deref() == Some("COMPLETED")
        && !order.has_pending_capture()
        && order.has_only_terminal_failed_captures()
        && ctx.gate.decline_final;
    // Require the successful order read to have STARTED after the applicable
    // deadline (`window_end + CAPTURE_READ_SETTLE` while PayPal auto-capture may
    // be active, or `window_end` when disabled) so a stale pre-cutoff read whose
    // DB work finishes after the cutoff can never close a duplicate before it
    // enters the refund queue.
    let settled_after_window = recognized_unpaid_status
        && captures_safe_to_close
        && past_window_at_read
        && (!ctx.gate.paypal_auto_capture || past_window_plus_settle_at_read)
        && fresh_sess
            .capture_attempted_at
            .is_none_or(|at| read_started_at >= at + ctx.capture_read_settle);
    let paid_elsewhere = !ctx.gate.paypal_auto_capture
        && recognized_unpaid_status
        && fresh_corr
            .paid_session_id
            .as_deref()
            .is_some_and(|paid| paid != order_id)
        && !order.has_any_capture();

    Pulled::Unpaid {
        closed: voided || completed_failed || settled_after_window || paid_elsewhere,
        unresolved: false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_paypal_capture_attempt(
    paypal: &PaypalProcessor,
    store: &Arc<dyn CorrelationStore>,
    ctx: PullContext,
    correlation: &Correlation,
    order_id: &str,
    lease_token: &str,
    capture_attempt: i32,
    clock: &dyn Clock,
) -> Pulled {
    let request_id = format!("cap-{order_id}-{capture_attempt}");
    let (outcome, known_capture_id, inline_order) =
        match paypal.capture_order(order_id, &request_id).await {
            Ok(captured_order) => {
                tracing::info!(order_id, request_id, "captured approved paypal order");
                let known = captured_order.primary_capture_id().map(str::to_owned);
                (CaptureOutcome::Captured, known, Some(captured_order))
            }
            Err(error) => {
                let classified = classify_capture_error(&error);
                tracing::warn!(
                    %error,
                    order_id,
                    request_id,
                    outcome = classified.as_str(),
                    "paypal capture call returned an error; re-reading order to reconcile"
                );
                (classified, None, None)
            }
        };

    // Step 1: persist classified outcome before any Step 2 re-read using fresh
    // wall-clock time so expired leases are fenced off (§4.6). On store failure,
    // keep the claim held (`ambiguous`) and propagate `StoreError` so we never
    // release the claim and rotate `capture_attempt` without persisting the refusal.
    let outcome_persisted = match store
        .record_capture_outcome(
            &correlation.creator,
            &correlation.bundle_id,
            order_id,
            lease_token,
            outcome,
            known_capture_id.as_deref(),
            clock.now(),
        )
        .await
    {
        Ok(persisted) => persisted,
        Err(error) => {
            tracing::error!(%error, order_id, "record_capture_outcome store failure");
            return Pulled::StoreError;
        }
    };

    // Step 2: re-read the order unless Step 1 already returned the body.
    let reread_order = match inline_order {
        Some(order) => Some(order),
        None => paypal.retrieve_order(order_id).await.ok(),
    };

    let Some(re_order) = reread_order else {
        if let Err(error) = store
            .end_capture_attempt(
                &correlation.creator,
                &correlation.bundle_id,
                order_id,
                lease_token,
                false,
                false,
                clock.now(),
            )
            .await
        {
            tracing::error!(
                %error,
                order_id,
                "end_capture_attempt store failure after unreadable capture reread"
            );
            return Pulled::StoreError;
        }
        return Pulled::Unavailable;
    };

    let re_obs = observation_for_paypal_order(&re_order, false, clock.now());
    let reset_on_release = re_obs.reset_definitive_outcome;
    if let Err(error) = store.mark_session_seen("paypal", order_id, re_obs).await {
        tracing::error!(
            %error,
            order_id,
            "mark_session_seen store failure after capture reread"
        );
        return Pulled::StoreError;
    }

    // Step 2 rules 1–4: reversed, completed+dispute, completed, pending.
    if let Some(pulled) =
        classify_paypal_order_payment(paypal, correlation, order_id, &re_order).await
    {
        if let Err(error) = store
            .end_capture_attempt(
                &correlation.creator,
                &correlation.bundle_id,
                order_id,
                lease_token,
                false,
                false,
                clock.now(),
            )
            .await
        {
            tracing::error!(
                %error,
                order_id,
                "end_capture_attempt store failure after classified capture"
            );
            return Pulled::StoreError;
        }
        return pulled;
    }

    // Step 2 rule 5: no COMPLETED and no PENDING capture.
    let decline_blocked = !ctx.gate.decline_final && re_order.has_declined_or_failed_capture();
    let release_claim = if !outcome_persisted || decline_blocked {
        false
    } else {
        match outcome {
            CaptureOutcome::Definitive => true,
            CaptureOutcome::Captured => known_capture_id
                .as_deref()
                .and_then(|id| re_order.capture_by_id(id))
                .is_some_and(|c| is_declined_or_failed_capture_status(c.status.as_deref())),
            CaptureOutcome::Ambiguous => false,
        }
    };

    if let Err(error) = store
        .end_capture_attempt(
            &correlation.creator,
            &correlation.bundle_id,
            order_id,
            lease_token,
            release_claim,
            release_claim && reset_on_release,
            clock.now(),
        )
        .await
    {
        tracing::error!(%error, order_id, "end_capture_attempt store failure");
        return Pulled::StoreError;
    }

    Pulled::Unpaid {
        closed: false,
        unresolved: false,
    }
}

/// Fresh-pull promotion of the paying session (falling back to `session_id`
/// on an unrepaired legacy row, §4.5).
pub async fn promote_if_still_paid(
    store: &Arc<dyn CorrelationStore>,
    processors: &Processors,
    ctx: PullContext,
    correlation: &Correlation,
    clock: &dyn Clock,
) -> bool {
    let Some(kind) = bound_processor(correlation) else {
        return false;
    };
    let Some(target_sid) = correlation
        .paid_session_id
        .as_deref()
        .or(correlation.session_id.as_deref())
    else {
        return false;
    };
    let Ok(Some((_, session))) = store.find_session(kind.as_str(), target_sid).await else {
        return false;
    };
    let obs =
        pull_and_apply_session_observed(store, processors, ctx, correlation, &session, clock).await;
    match obs.outcome {
        PullOutcome::Paid {
            amount_matched: true,
        } => {
            match store
                .mark_confirmed(
                    &correlation.creator,
                    &correlation.bundle_id,
                    target_sid,
                    obs.observed_at,
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        creator = %correlation.creator,
                        bundle_id = %correlation.bundle_id,
                        session_id = target_sid,
                        "promotion skipped: the correlation is no longer paid by this session"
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
                session_id = target_sid,
                "fiat payment confirmed (settlement delay elapsed, re-pull verified)"
            );
            true
        }
        _ => false,
    }
}
