//! Correlation and session-ledger persistence. One row per `(creator, bundle_id)`
//! in `correlations`, plus one row per ever-persisted checkout session in
//! `checkout_sessions` (design §4.1–§4.3). State transitions on `correlations`
//! are monotonic: `created -> paid -> confirmed`, with `reversed` reachable from
//! `paid` and `confirmed` (and from `created` only for legacy rows written by
//! pre-ledger code). Multi-row writes lock `correlations` before
//! `checkout_sessions`.

use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;

pub use crate::gate::{CaptureOutcome, GateResults};

#[path = "store_postgres.rs"]
mod postgres;
#[cfg(test)]
pub(crate) use postgres::LockOrderBarrier;
pub use postgres::{CheckoutPool, PostgresStore, PostgresStores, STORE_POOL_SIZE};

#[cfg(test)]
#[path = "store_memory.rs"]
pub mod memory;

#[cfg(test)]
#[path = "store_tests.rs"]
pub(crate) mod postgres_tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorrelationState {
    Created,
    Paid,
    Confirmed,
    Reversed,
}

impl CorrelationState {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "created" => Some(Self::Created),
            "paid" => Some(Self::Paid),
            "confirmed" => Some(Self::Confirmed),
            "reversed" => Some(Self::Reversed),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Paid => "paid",
            Self::Confirmed => "confirmed",
            Self::Reversed => "reversed",
        }
    }
}

/// Lifecycle status of a single session row in `checkout_sessions` (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionStatus {
    Open,
    Closed,
    Paid,
    Reversed,
    Unresolved,
}

impl SessionStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "closed" => Some(Self::Closed),
            "paid" => Some(Self::Paid),
            "reversed" => Some(Self::Reversed),
            "unresolved" => Some(Self::Unresolved),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Paid => "paid",
            Self::Reversed => "reversed",
            Self::Unresolved => "unresolved",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Correlation {
    pub creator: String,
    pub bundle_id: String,
    pub lock_resource: String,
    pub reader: String,
    pub asset: String,
    pub amount_minor: i64,
    pub state: CorrelationState,
    /// Processor bound to this purchase (`stripe` | `paypal`). Legacy rows are
    /// backfilled to `stripe` on boot (§4.7).
    pub processor: Option<String>,
    pub session_id: Option<String>,
    pub checkout_url: Option<String>,
    pub checkout_expires_at: Option<i64>,
    pub return_origin: Option<String>,
    pub session_attempt: i32,
    pub payment_intent: Option<String>,
    pub amount_matched: bool,
    pub paid_at: Option<OffsetDateTime>,
    /// Row creation timestamp (`correlations.created_at`), used for fair
    /// round-robin ordering before any poll timestamp exists.
    pub created_at: OffsetDateTime,
    /// Consecutive `Unavailable` reversal-watch pulls since the last
    /// successful check or confirmation (drives exponential retry backoff).
    pub reversal_failures: u32,
    /// Session whose payment the row's `paid`, `confirmed`, and `reversed`
    /// states follow (§4.2, C6).
    pub paid_session_id: Option<String>,
    /// Active PayPal capture claim order id, if any (§4.6).
    pub capture_claim: Option<String>,
    pub capture_claimed_at: Option<OffsetDateTime>,
    pub capture_lease_token: Option<String>,
    pub capture_lease_until: Option<OffsetDateTime>,
    /// Set when a reversal hits a session of a `created` row (FV-4 b).
    pub reversal_seen_at: Option<OffsetDateTime>,
    /// Rotated after a 5xx or transport failure on session creation (C8, E9).
    pub mint_nonce: i32,
    /// Ledger status of the current `(processor, session_id)` joined on read.
    pub session_status: Option<SessionStatus>,
    /// Set while a Stripe retire is in progress on the current session (§4.4).
    pub retiring_at: Option<OffsetDateTime>,
    /// Capture attempt count of the current `(processor, session_id)` joined on read.
    pub session_capture_attempt: Option<i32>,
}

/// One row of the `checkout_sessions` ledger (§4.1).
#[derive(Clone, Debug)]
pub struct SessionRecord {
    pub processor: String,
    pub session_id: String,
    pub creator: String,
    pub bundle_id: String,
    pub attempt: i32,
    pub return_origin: Option<String>,
    pub checkout_url: String,
    pub expires_at: i64,
    pub status: SessionStatus,
    pub payment_reference: Option<String>,
    pub amount_matched: bool,
    pub paid_at: Option<OffsetDateTime>,
    pub closed_at: Option<OffsetDateTime>,
    pub superseded_at: Option<OffsetDateTime>,
    pub retiring_at: Option<OffsetDateTime>,
    pub approved_seen_at: Option<OffsetDateTime>,
    pub capture_seen_at: Option<OffsetDateTime>,
    pub unreadable_since: Option<OffsetDateTime>,
    pub capture_attempt: i32,
    pub capture_outcome: Option<CaptureOutcome>,
    pub capture_attempted_at: Option<OffsetDateTime>,
    pub known_capture_id: Option<String>,
    pub captures_final_at: Option<OffsetDateTime>,
    pub captures_refunded_at: Option<OffsetDateTime>,
    pub rechecked_at: Option<OffsetDateTime>,
    pub last_polled_at: Option<OffsetDateTime>,
    pub reversal_checked_at: Option<OffsetDateTime>,
    pub minted_at: OffsetDateTime,
}

/// Single-row observation update for `mark_session_seen` (§4.1, §4.3, §4.7).
#[derive(Clone, Debug, Default)]
pub struct SessionObservation {
    pub approved_seen: Option<OffsetDateTime>,
    pub capture_seen: Option<OffsetDateTime>,
    /// `Some(Some(t))` sets if NULL; `Some(None)` clears to NULL; `None` leaves as-is.
    pub captures_final: Option<Option<OffsetDateTime>>,
    /// `Some(Some(t))` sets if NULL; `Some(None)` clears to NULL; `None` leaves as-is.
    pub captures_refunded: Option<Option<OffsetDateTime>>,
    /// `Some(Some(t))` sets if NULL; `Some(None)` clears to NULL; `None` leaves as-is.
    pub unreadable_since: Option<Option<OffsetDateTime>>,
    pub rechecked_at: Option<OffsetDateTime>,
    pub known_capture_id: Option<String>,
    /// When `true` (order observed in `CREATED` or `PAYER_ACTION_REQUIRED`),
    /// clears a prior `definitive` `capture_outcome` on an unclaimed session so
    /// a subsequent return to `APPROVED` can attempt capture in poll-only mode.
    pub reset_definitive_outcome: bool,
}

/// Time cutoffs separating the active open-session slow-poll pool from the
/// aged reconciliation tail and the final unverified-session alert horizon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenPollWindow {
    /// Active pool cutoff for `checkout_sessions.expires_at` (unix seconds):
    /// open sessions with `expires_at >= expired_before_unix` stay in the
    /// active pool; older open sessions move to the aged reconciliation tail.
    pub expired_before_unix: i64,
    /// Minimum age since `last_polled_at` before an aged open session is
    /// eligible for another 12-hour reconciliation retry.
    pub aged_recheck_before: OffsetDateTime,
    /// Final horizon cutoff for `expires_at` (unix seconds): open sessions
    /// older than this leave the aged tail and emit one operator alert.
    pub horizon_expired_after_unix: i64,
    /// Grace duration past `expires_at` before a session enters the aged tail
    /// (so a poll recorded before `expires_at + expired_grace` does not defer
    /// the first post-grace reconciliation check).
    pub expired_grace: Duration,
}

/// Maximum active open sessions (and separately paid correlations) read per
/// slow-poll tick.
pub const OPEN_POLL_BATCH_LIMIT: usize = 200;

/// Maximum aged-unverified open sessions reconciled per slow-poll tick.
pub const OPEN_POLL_AGED_TAIL_LIMIT: usize = 10;

/// Maximum unverified horizon-dropout sessions marked for alerting per
/// slow-poll tick.
pub const AGED_HORIZON_ALERT_BATCH_LIMIT: usize = 200;

/// Maximum confirmed correlations returned per reversal-watch tick.
pub const REVERSAL_CHECK_BATCH_LIMIT: usize = 50;

/// Reserved batch share for healthy scheduled reversal checks when both
/// scheduled rows and due backoff retries are waiting.
pub const REVERSAL_REGULAR_QUOTA: usize = 40;

#[derive(Clone, Debug)]
pub struct NewCorrelation {
    pub creator: String,
    pub bundle_id: String,
    pub lock_resource: String,
    pub reader: String,
    pub asset: String,
    pub amount_minor: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    Inserted,
    ExactReplay,
    Conflict,
}

/// Result of `mark_session_paid` (§4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionPaid {
    Claimed,
    Recorded,
    Duplicate { legacy_unrepaired: bool },
    OnReversedRow,
    AlreadyReversed,
}

/// What a verified reversal did to the session and correlation row (§4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReversalOutcome {
    Reversed,
    ReversedAfterConfirm,
    SessionOnly,
    DuplicateReversed,
    Unchanged,
}

/// Acquired capture lease on a PayPal order (§4.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureClaim {
    pub lease_token: String,
    pub capture_attempt: i32,
}

/// What prompted a PayPal capture claim attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureTrigger {
    /// Regular poll (worker tick, status poll, or non-approval webhook).
    /// Never auto-retries an order whose previous capture was definitively refused.
    Poll,
    /// Fresh `CHECKOUT.ORDER.APPROVED` webhook naming this order.
    /// Allows re-capturing a definitively refused order up to
    /// [`crate::gate::MAX_DEFINITIVE_CAPTURE_ATTEMPTS`], rejecting delayed events
    /// whose `event_time` predates or equals `capture_attempted_at`.
    Reapproval { event_time: Option<OffsetDateTime> },
}

/// Shared guard used by both Postgres and Memory stores inside `claim_capture`.
pub(crate) fn blocked_after_definitive_refusal(
    claim_held_by_this: bool,
    capture_attempt: i32,
    capture_outcome: Option<CaptureOutcome>,
    capture_attempted_at: Option<OffsetDateTime>,
    trigger: CaptureTrigger,
) -> bool {
    if claim_held_by_this {
        return false;
    }
    if capture_attempt >= crate::gate::MAX_DEFINITIVE_CAPTURE_ATTEMPTS {
        return true;
    }
    if matches!(
        capture_outcome,
        Some(CaptureOutcome::Definitive | CaptureOutcome::Captured)
    ) {
        return match trigger {
            CaptureTrigger::Poll => true,
            CaptureTrigger::Reapproval { event_time } => !matches!(
                (event_time, capture_attempted_at),
                // Require both valid timestamps and a strictly newer event
                // (microsecond precision matches Postgres TIMESTAMPTZ storage).
                (Some(ev_t), Some(att_t))
                    if ev_t.unix_timestamp_nanos().div_euclid(1_000)
                        > att_t.unix_timestamp_nanos().div_euclid(1_000)
            ),
        };
    }
    false
}

/// Row from `operator_audit` for worker WARN logging (§4.6, §4.7).
#[derive(Clone, Debug)]
pub struct OperatorAuditEntry {
    pub id: i64,
    pub action: String,
    pub creator: String,
    pub bundle_id: String,
    pub session_id: Option<String>,
    pub operator: String,
    pub evidence: String,
    pub at: OffsetDateTime,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("correlation store error: {0}")]
    Failed(String),
    #[error("correlation store busy: no pooled connection within the wait")]
    Busy,
}

/// Emits §4.3 / §4.6 ALERT logs after a committed `mark_session_paid`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn log_session_paid_alerts(
    outcome: SessionPaid,
    was_closed: bool,
    was_already_paid: bool,
    processor: &str,
    session_id: &str,
    reference: Option<&str>,
    creator: &str,
    bundle_id: &str,
) {
    if was_closed {
        tracing::error!(
            processor,
            session_id,
            creator,
            bundle_id,
            "ALERT session closed in error was paid"
        );
    }
    if !was_already_paid {
        let reference = reference.unwrap_or("");
        match outcome {
            SessionPaid::OnReversedRow => {
                tracing::error!(
                    processor,
                    session_id,
                    reference,
                    creator,
                    bundle_id,
                    "ALERT fiat payment on a purchase reversed before any payment was recorded; refund it in the processor dashboard"
                );
            }
            SessionPaid::Duplicate {
                legacy_unrepaired: true,
            } => {
                tracing::error!(
                    processor,
                    session_id,
                    reference,
                    creator,
                    bundle_id,
                    "ALERT second fiat payment on a legacy row; do not refund until the paying session is repaired"
                );
            }
            SessionPaid::Duplicate {
                legacy_unrepaired: false,
            } => {
                tracing::error!(
                    processor,
                    session_id,
                    reference,
                    creator,
                    bundle_id,
                    "ALERT duplicate fiat payment for one purchase; refund the duplicate in the processor dashboard"
                );
            }
            SessionPaid::Claimed | SessionPaid::Recorded | SessionPaid::AlreadyReversed => {}
        }
    }
}

#[async_trait]
pub trait CorrelationStore: Send + Sync {
    async fn insert_new(&self, new: NewCorrelation) -> Result<InsertOutcome, StoreError>;
    async fn get(&self, creator: &str, bundle_id: &str) -> Result<Option<Correlation>, StoreError>;

    /// Atomically applies #4's binding guards, updates the current session on
    /// `correlations`, inserts the ledger row, and marks any predecessor
    /// session superseded (§4.3).
    #[allow(clippy::too_many_arguments)]
    async fn record_session(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        checkout_url: &str,
        checkout_expires_at: i64,
        session_attempt: i32,
        return_origin: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    async fn adopt_current_session(
        &self,
        creator: &str,
        bundle_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    async fn unadopted_correlations(&self, limit: i64)
        -> Result<Vec<(String, String)>, StoreError>;

    async fn legacy_rows_awaiting_repair(
        &self,
        warned_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<Correlation>, StoreError>;

    async fn mark_legacy_repair_warned(
        &self,
        creator: &str,
        bundle_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    /// Marks an unrepaired legacy correlation row (`paid_session_id IS NULL`)
    /// reversed directly when none of its recorded ledger sessions carried the
    /// payment reference (pre-upgrade row whose paying session was never
    /// recorded in `checkout_sessions`). Never writes `payment_intent` onto an
    /// unrelated `checkout_sessions` row.
    async fn mark_legacy_row_reversed(
        &self,
        creator: &str,
        bundle_id: &str,
        reversed_at: OffsetDateTime,
    ) -> Result<ReversalOutcome, StoreError>;

    async fn skip_session_attempt(
        &self,
        creator: &str,
        bundle_id: &str,
        session_attempt: i32,
    ) -> Result<(), StoreError>;

    async fn bump_mint_nonce(&self, creator: &str, bundle_id: &str) -> Result<(), StoreError>;

    async fn begin_retire(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    async fn end_retire(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
    ) -> Result<(), StoreError>;

    #[allow(clippy::too_many_arguments)]
    async fn mark_session_paid(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        amount_matched: bool,
        reference: Option<&str>,
        paid_at: OffsetDateTime,
    ) -> Result<SessionPaid, StoreError>;

    async fn mark_confirmed(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        confirmed_at: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    #[allow(clippy::too_many_arguments)]
    async fn mark_reversed(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        reference: &str,
        reversed_at: OffsetDateTime,
    ) -> Result<ReversalOutcome, StoreError>;

    async fn close_session(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    async fn mark_session_unresolved(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
    ) -> Result<bool, StoreError>;

    async fn mark_session_seen(
        &self,
        processor: &str,
        session_id: &str,
        observation: SessionObservation,
    ) -> Result<(), StoreError>;

    #[allow(clippy::too_many_arguments)]
    async fn claim_capture(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        now: OffsetDateTime,
        lease_duration: Duration,
        approval_window: Duration,
        trigger: CaptureTrigger,
    ) -> Result<Option<CaptureClaim>, StoreError>;

    #[allow(clippy::too_many_arguments)]
    async fn record_capture_outcome(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        lease_token: &str,
        outcome: CaptureOutcome,
        known_capture_id: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    #[allow(clippy::too_many_arguments)]
    async fn end_capture_attempt(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        lease_token: &str,
        release_claim: bool,
        reset_definitive_outcome: bool,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    async fn release_claim_outside_attempt(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        close_order: bool,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    async fn open_sessions(
        &self,
        expired_before_unix: i64,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn aged_unverified_open_sessions(
        &self,
        window: OpenPollWindow,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn alert_expired_unverified_horizon(
        &self,
        window: OpenPollWindow,
        alerted_at: OffsetDateTime,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn mark_session_polled(
        &self,
        processor: &str,
        session_id: &str,
        polled_at: OffsetDateTime,
    ) -> Result<(), StoreError>;

    async fn paid_correlations(&self, limit: i64) -> Result<Vec<Correlation>, StoreError>;

    async fn mark_paid_polled(
        &self,
        creator: &str,
        bundle_id: &str,
        polled_at: OffsetDateTime,
    ) -> Result<(), StoreError>;

    async fn sessions_for(
        &self,
        creator: &str,
        bundle_id: &str,
    ) -> Result<Vec<SessionRecord>, StoreError>;

    async fn find_by_payment_reference(
        &self,
        reference: &str,
    ) -> Result<Option<(Correlation, SessionRecord)>, StoreError>;

    async fn find_legacy_by_payment_intent(
        &self,
        payment_intent: &str,
    ) -> Result<Option<Correlation>, StoreError>;

    async fn find_session(
        &self,
        processor: &str,
        session_id: &str,
    ) -> Result<Option<(Correlation, SessionRecord)>, StoreError>;

    async fn record_webhook_event(
        &self,
        event_id: &str,
        event_type: &str,
    ) -> Result<bool, StoreError>;

    async fn forget_webhook_event(&self, event_id: &str) -> Result<(), StoreError>;

    async fn confirmed_due_for_reversal_check(
        &self,
        confirmed_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Vec<Correlation>, StoreError>;

    async fn mark_reversal_checked(
        &self,
        creator: &str,
        bundle_id: &str,
        checked_at: OffsetDateTime,
    ) -> Result<(), StoreError>;

    async fn mark_reversal_check_failed(
        &self,
        creator: &str,
        bundle_id: &str,
        failed_at: OffsetDateTime,
        retry_after: OffsetDateTime,
    ) -> Result<(), StoreError>;

    async fn duplicates_due_for_reversal_check(
        &self,
        paid_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn duplicates_past_watch_window_unalerted(
        &self,
        paid_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn mark_duplicate_watch_alerted(
        &self,
        processor: &str,
        session_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    async fn mark_session_reversal_checked(
        &self,
        processor: &str,
        session_id: &str,
        checked_at: OffsetDateTime,
    ) -> Result<(), StoreError>;

    async fn unresolved_due_for_recheck(
        &self,
        checked_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn closed_attempted_due_for_recheck(
        &self,
        closed_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn stuck_capture_claims(
        &self,
        now: OffsetDateTime,
        settle_offset: Duration,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn unlogged_operator_releases(
        &self,
        limit: i64,
    ) -> Result<Vec<OperatorAuditEntry>, StoreError>;

    async fn mark_operator_audit_logged(
        &self,
        id: i64,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    async fn active_capture_claims(
        &self,
    ) -> Result<Vec<(Correlation, Option<SessionRecord>)>, StoreError>;

    async fn rollback_reconcile_scope(
        &self,
        gate: GateResults,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn rollback_precondition_query_a(
        &self,
        gate: GateResults,
        now: OffsetDateTime,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn legacy_no_payer_reversed_rows(&self) -> Result<Vec<Correlation>, StoreError>;

    async fn unrefunded_duplicates_and_no_payer(
        &self,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError>;

    async fn healthy(&self) -> bool;
}
