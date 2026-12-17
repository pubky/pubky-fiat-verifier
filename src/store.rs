//! Correlation persistence. One row per (creator, bundle_id), the invoice
//! identity the Lock Server polls with. State transitions are monotonic:
//! created, paid, confirmed, with reversed as a terminal branch reachable
//! from all three. A reversal of a confirmed row is recorded as
//! `reversed_after_confirm`: Locks has no un-complete transition, so an
//! entitlement the Lock Server already completed stays granted and must be
//! handled out of band through the processor dashboard, while this gateway
//! stops reporting `confirmed` for it from then on.

use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;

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

#[derive(Clone, Debug)]
pub struct Correlation {
    pub creator: String,
    pub bundle_id: String,
    pub lock_resource: String,
    pub reader: String,
    pub asset: String,
    pub amount_minor: i64,
    pub state: CorrelationState,
    /// Which processor the session/order belongs to (`stripe` | `paypal`).
    /// Bound when the session is minted and never rebound (fail-closed: a
    /// switch could leave a payable session on the abandoned processor).
    /// Rows minted before this column existed are Stripe rows.
    pub processor: Option<String>,
    pub session_id: Option<String>,
    pub checkout_url: Option<String>,
    pub checkout_expires_at: Option<i64>,
    /// Buyer return origin the session's redirect URLs were derived from
    /// (`None` = the static fallback URLs). Bound when the session is minted
    /// and never rebound, so a later callback or re-fetch cannot change it.
    pub return_origin: Option<String>,
    pub session_attempt: i32,
    /// Populated on the first verified-paid pull; the reversal path resolves
    /// charges back to correlations through it (SQL lookup in production).
    #[allow(dead_code)]
    pub payment_intent: Option<String>,
    pub amount_matched: bool,
    pub paid_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    /// Consecutive `Unavailable` reversal-watch attempts since the last
    /// successful check or confirmation; drives exponential retry backoff.
    pub reversal_failures: u32,
}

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
    /// Same (creator, bundle_id) with identical lock_resource + reader:
    /// idempotent replay, mirrors paykit-server's exact-replay acceptance.
    ExactReplay,
    /// Same identity bound to different terms: 409 upstream.
    Conflict,
}

/// What a verified reversal did to the row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReversalOutcome {
    /// created/paid -> reversed: promotion is suppressed.
    Reversed,
    /// Confirmed to reversed: the Lock Server may already have completed
    /// the task; inspect the processor dashboard and handle manually.
    ReversedAfterConfirm,
    /// Already reversed, or no such row.
    Unchanged,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("correlation store error: {0}")]
    Failed(String),
    /// No pooled connection became free, and no new one opened, within the
    /// pool's acquire timeout; the statement never ran.
    #[error("correlation store busy: no pooled connection within the wait")]
    Busy,
}

/// Bounds used to classify active vs aged-unverified `created` checkouts.
#[derive(Clone, Copy, Debug)]
pub struct OpenPollWindow {
    /// `created` rows with `checkout_expires_at >= expired_before_unix` stay in
    /// the active open-poll pool (`now - OPEN_CHECKOUT_EXPIRED_GRACE`).
    pub expired_before_unix: i64,
    /// Legacy `created` rows lacking `checkout_expires_at` with
    /// `created_at >= legacy_created_after` stay in the active pool
    /// (`now - LEGACY_OPEN_MAX_AGE`).
    pub legacy_created_after: OffsetDateTime,
    /// Aged unverified rows already polled after their grace cutoff are retried
    /// once `last_polled_at <= aged_recheck_before` (`now - AGED_OPEN_RECHECK_INTERVAL`).
    pub aged_recheck_before: OffsetDateTime,
    /// Earliest `checkout_expires_at` still inside the final reconciliation
    /// horizon (`now - OPEN_CHECKOUT_EXPIRED_GRACE - AGED_OPEN_RECONCILIATION_HORIZON`).
    pub horizon_expired_after_unix: i64,
    /// Earliest `created_at` for legacy rows still inside the final horizon
    /// (`now - LEGACY_OPEN_MAX_AGE - AGED_OPEN_RECONCILIATION_HORIZON`).
    pub horizon_legacy_created_after: OffsetDateTime,
    /// Grace duration added to `checkout_expires_at` before a verified-unpaid
    /// check can retire a `created` row.
    pub expired_grace: Duration,
    /// Age added to `created_at` for legacy rows lacking `checkout_expires_at`.
    pub legacy_max_age: Duration,
}

#[async_trait]
pub trait CorrelationStore: Send + Sync {
    async fn insert_new(&self, new: NewCorrelation) -> Result<InsertOutcome, StoreError>;
    async fn get(&self, creator: &str, bundle_id: &str) -> Result<Option<Correlation>, StoreError>;
    /// Persists a freshly minted session only while the row is `created` and
    /// both bindings permit it. The stored `return_origin` must be unbound
    /// (NULL) or equal `return_origin`. The processor must be wholly unbound
    /// (NULL processor and session), or its effective value must equal the
    /// minted processor; a legacy row with a session and NULL processor is
    /// effectively Stripe. Thus the first persisted processor wins, while a
    /// same-processor re-mint remains valid. An attempt older than the
    /// stored `session_attempt` never applies, so a late persist cannot
    /// replace a newer session. At an equal attempt the write applies only
    /// when the row holds no session or the same `session_id`: two mints
    /// with different redirect URLs share an attempt under distinct keys,
    /// and the first to persist wins, so a session already served is never
    /// replaced by its concurrent sibling. A row whose attempt was skipped
    /// still holds its earlier session and refuses every other session at
    /// that attempt. Returns `false` when any guard
    /// rejects the write; the caller must not serve the session it minted.
    #[allow(clippy::too_many_arguments)]
    async fn set_session(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        checkout_url: &str,
        checkout_expires_at: i64,
        session_attempt: i32,
        return_origin: Option<&str>,
    ) -> Result<bool, StoreError>;
    /// Records `session_attempt` as spent without a session, so the next
    /// mint starts after it. Forward-only and only while `created`; any
    /// other row is left as it is.
    async fn skip_session_attempt(
        &self,
        creator: &str,
        bundle_id: &str,
        session_attempt: i32,
    ) -> Result<(), StoreError>;
    /// Records a verified-paid observation (from the API pull, never from a
    /// webhook body). Forward-only: no-op unless current state is `created`.
    async fn mark_paid(
        &self,
        creator: &str,
        bundle_id: &str,
        amount_matched: bool,
        payment_intent: Option<&str>,
        paid_at: OffsetDateTime,
    ) -> Result<(), StoreError>;
    /// Promotes paid -> confirmed. No-op unless current state is `paid`.
    /// Promotion only follows a fresh pull, so it also counts as the first
    /// reversal check. Returns `true` only when this call moved the row; a
    /// row a concurrent writer already moved (for example to `reversed`)
    /// returns `false`.
    async fn mark_confirmed(
        &self,
        creator: &str,
        bundle_id: &str,
        confirmed_at: OffsetDateTime,
    ) -> Result<bool, StoreError>;
    /// Marks created/paid/confirmed -> reversed (verified reversal only).
    async fn mark_reversed(
        &self,
        creator: &str,
        bundle_id: &str,
        reversed_at: OffsetDateTime,
    ) -> Result<ReversalOutcome, StoreError>;
    async fn find_by_payment_intent(
        &self,
        payment_intent: &str,
    ) -> Result<Option<Correlation>, StoreError>;
    /// Returns true when the event id was new (i.e. should be processed).
    async fn record_webhook_event(
        &self,
        event_id: &str,
        event_type: &str,
    ) -> Result<bool, StoreError>;
    /// Drops a recorded event id after its processing failed transiently,
    /// so the processor's redelivery is processed instead of deduplicated.
    async fn forget_webhook_event(&self, event_id: &str) -> Result<(), StoreError>;
    /// Active open fiat correlations with a session that still need observation
    /// (state `paid`, or `created` inside the expiry grace window). Reserves
    /// fair batch capacity for both `paid` (`OPEN_POLL_PAID_QUOTA`) and active
    /// `created` rows with bidirectional spillover up to `OPEN_POLL_BATCH_LIMIT`,
    /// round-robining each group by
    /// `COALESCE(last_polled_at, created_at) ASC, created_at ASC, creator ASC, bundle_id ASC`.
    async fn open_fiat_correlations(
        &self,
        expired_before_unix: i64,
        legacy_created_after: OffsetDateTime,
    ) -> Result<Vec<Correlation>, StoreError>;
    /// Bounded low-frequency reconciliation tail for aged `created` checkouts
    /// past their expiry grace cutoff whose processor status was never verified
    /// terminally unpaid after that cutoff.
    async fn aged_unverified_created_correlations(
        &self,
        window: OpenPollWindow,
    ) -> Result<Vec<Correlation>, StoreError>;
    /// Atomically marks and returns up to `AGED_HORIZON_ALERT_BATCH_LIMIT`
    /// unverified `created` rows that have crossed their final reconciliation
    /// horizon without terminal unpaid verification and have not yet been
    /// marked for a horizon alert (`aged_alerted_at IS NULL`).
    async fn alert_expired_unverified_horizon(
        &self,
        window: OpenPollWindow,
        alerted_at: OffsetDateTime,
    ) -> Result<Vec<Correlation>, StoreError>;
    /// Advances `last_polled_at` (and, when `verified_unpaid` is true on a
    /// `created` row, `unpaid_verified_at`) monotonically on a still-open row
    /// only if its current `state` and `session_id` still match, preventing a
    /// stale poll for an earlier state or attempt from clobbering `mark_paid`
    /// or `set_session` resets.
    async fn mark_open_polled(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        expected_state: CorrelationState,
        polled_at: OffsetDateTime,
        verified_unpaid: bool,
    ) -> Result<(), StoreError>;
    /// Confirmed correlations still inside the reversal watch window
    /// (`confirmed_at >= confirmed_after`, anchored to tick start so open-poll
    /// latency in the same tick cannot drop an in-window row) that are due at
    /// `now`: regular scheduled rows (`reversal_retry_after IS NULL` and
    /// `reversal_checked_at` missing or `<= checked_before`) plus due backoff
    /// retries (`reversal_retry_after <= now`), combined with fair reserved
    /// quotas and bidirectional spillover up to `REVERSAL_CHECK_BATCH_LIMIT`.
    async fn confirmed_due_for_reversal_check(
        &self,
        confirmed_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Vec<Correlation>, StoreError>;
    /// Records a successful reversal check and clears any failure backoff that
    /// is strictly older than `checked_at`.
    async fn mark_reversal_checked(
        &self,
        creator: &str,
        bundle_id: &str,
        checked_at: OffsetDateTime,
    ) -> Result<(), StoreError>;
    /// Records a transient `Unavailable` reversal check at `failed_at` when it
    /// is not strictly older than the latest `reversal_checked_at`, incrementing
    /// `reversal_failures` and advancing `reversal_failed_at` and
    /// `reversal_retry_after` monotonically.
    async fn mark_reversal_check_failed(
        &self,
        creator: &str,
        bundle_id: &str,
        failed_at: OffsetDateTime,
        retry_after: OffsetDateTime,
    ) -> Result<(), StoreError>;
    async fn healthy(&self) -> bool;
}

/// Maximum active open correlations returned per slow-poll tick.
pub const OPEN_POLL_BATCH_LIMIT: usize = 200;

/// Reserved batch share for `paid` rows when both `paid` and active `created`
/// rows are waiting (leaves at least `OPEN_POLL_BATCH_LIMIT - OPEN_POLL_PAID_QUOTA`
/// slots for `created` rows so `paid` rows can never starve `created` checkouts).
pub const OPEN_POLL_PAID_QUOTA: usize = 100;

/// Maximum aged-unverified `created` rows reconciled per slow-poll tick.
pub const OPEN_POLL_AGED_TAIL_LIMIT: usize = 10;

/// Maximum unverified horizon-dropout rows marked for alerting per slow-poll tick.
pub const AGED_HORIZON_ALERT_BATCH_LIMIT: usize = 200;

/// Maximum confirmed correlations returned per reversal-watch tick.
pub const REVERSAL_CHECK_BATCH_LIMIT: usize = 50;

/// Reserved batch share for healthy scheduled reversal checks when both
/// scheduled rows and due backoff retries are waiting.
pub const REVERSAL_REGULAR_QUOTA: usize = 40;

// ---------------------------------------------------------------------------
// Postgres implementation
// ---------------------------------------------------------------------------

pub struct PostgresStore {
    pool: sqlx::PgPool,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS correlations (
    creator TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    lock_resource TEXT NOT NULL,
    reader TEXT NOT NULL,
    asset TEXT NOT NULL,
    amount_minor BIGINT NOT NULL,
    state TEXT NOT NULL DEFAULT 'created',
    processor TEXT,
    session_id TEXT,
    checkout_url TEXT,
    checkout_expires_at BIGINT,
    return_origin TEXT,
    session_attempt INTEGER NOT NULL DEFAULT 0,
    payment_intent TEXT,
    amount_matched BOOLEAN NOT NULL DEFAULT FALSE,
    paid_at TIMESTAMPTZ,
    confirmed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (creator, bundle_id)
);
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS processor TEXT;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS return_origin TEXT;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS reversed_at TIMESTAMPTZ;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS reversed_after_confirm BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS reversal_checked_at TIMESTAMPTZ;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS last_polled_at TIMESTAMPTZ;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS unpaid_verified_at TIMESTAMPTZ;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS aged_alerted_at TIMESTAMPTZ;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS reversal_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS reversal_failed_at TIMESTAMPTZ;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS reversal_retry_after TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS correlations_payment_intent_idx
    ON correlations (payment_intent) WHERE payment_intent IS NOT NULL;
CREATE INDEX IF NOT EXISTS correlations_open_idx
    ON correlations (state) WHERE state IN ('created', 'paid');
CREATE INDEX IF NOT EXISTS correlations_open_paid_fair_idx
    ON correlations ((COALESCE(last_polled_at, created_at)) ASC, created_at ASC, creator ASC, bundle_id ASC)
    WHERE state = 'paid' AND session_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS correlations_open_created_fair_idx
    ON correlations ((COALESCE(last_polled_at, created_at)) ASC, created_at ASC, creator ASC, bundle_id ASC)
    WHERE state = 'created' AND session_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS correlations_aged_alert_idx
    ON correlations (checkout_expires_at, created_at)
    WHERE state = 'created' AND session_id IS NOT NULL AND aged_alerted_at IS NULL;
CREATE INDEX IF NOT EXISTS correlations_reversal_watch_idx
    ON correlations (reversal_checked_at NULLS FIRST, confirmed_at) WHERE state = 'confirmed';
CREATE INDEX IF NOT EXISTS correlations_reversal_regular_idx
    ON correlations (reversal_checked_at ASC NULLS FIRST, confirmed_at ASC, creator ASC, bundle_id ASC)
    WHERE state = 'confirmed' AND session_id IS NOT NULL AND reversal_retry_after IS NULL;
CREATE INDEX IF NOT EXISTS correlations_reversal_retry_due_idx
    ON correlations (reversal_retry_after ASC, confirmed_at ASC, creator ASC, bundle_id ASC)
    WHERE state = 'confirmed' AND session_id IS NOT NULL AND reversal_retry_after IS NOT NULL;
CREATE TABLE IF NOT EXISTS webhook_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
"#;

/// Postgres connections one replica opens, split between the main pool and
/// the checkout pool. The checkout lookup concurrency is validated against
/// this value, so the main pool always keeps at least one connection.
pub const STORE_POOL_SIZE: u32 = 10;

/// The checkout pool's share of `STORE_POOL_SIZE`.
#[derive(Clone, Copy, Debug)]
pub struct CheckoutPool {
    pub connections: u32,
    /// How long a checkout statement waits for a connection before it fails
    /// with `StoreError::Busy` without running.
    pub acquire_timeout: Duration,
}

/// Two stores over one database. `/checkout-sessions` uses `checkout`;
/// everything else uses `main`. SQLx returns a dropped connection to its
/// pool in a spawned task that pings it first, and until then the
/// connection still counts against that pool's `max_connections`
/// (sqlx-core 0.8.6 `pool/connection.rs`). Separate pools therefore keep
/// checkout off the main pool's connections whatever the return timing.
pub struct PostgresStores {
    pub main: PostgresStore,
    pub checkout: PostgresStore,
}

impl PostgresStore {
    pub async fn connect(
        database_url: &str,
        checkout: CheckoutPool,
    ) -> Result<PostgresStores, StoreError> {
        if checkout.connections == 0 || checkout.connections >= STORE_POOL_SIZE {
            return Err(StoreError::Failed(format!(
                "checkout pool needs 1 to {} of the {STORE_POOL_SIZE} connections, got {}",
                STORE_POOL_SIZE - 1,
                checkout.connections
            )));
        }
        let main = sqlx::postgres::PgPoolOptions::new()
            .max_connections(STORE_POOL_SIZE - checkout.connections)
            .connect(database_url)
            .await
            .map_err(db_err)?;
        sqlx::raw_sql(SCHEMA).execute(&main).await.map_err(db_err)?;
        // Lazy so opening the pool does not run TCP/TLS under
        // `acquire_timeout`. The main pool already reached Postgres and
        // applied the schema; checkout connections open on first use, where
        // `acquire_timeout` bounds the wait as `FIAT_CHECKOUT_LOOKUP_WAIT_MS`.
        let checkout = sqlx::postgres::PgPoolOptions::new()
            .max_connections(checkout.connections)
            .acquire_timeout(checkout.acquire_timeout)
            .connect_lazy(database_url)
            .map_err(db_err)?;
        Ok(PostgresStores {
            main: Self { pool: main },
            checkout: Self { pool: checkout },
        })
    }

    #[cfg(test)]
    pub(crate) fn pool(&self) -> &sqlx::PgPool {
        &self.pool
    }
}

fn row_to_correlation(row: sqlx::postgres::PgRow) -> Result<Correlation, StoreError> {
    use sqlx::Row;
    let state: String = row.try_get("state").map_err(db_err)?;
    Ok(Correlation {
        creator: row.try_get("creator").map_err(db_err)?,
        bundle_id: row.try_get("bundle_id").map_err(db_err)?,
        lock_resource: row.try_get("lock_resource").map_err(db_err)?,
        reader: row.try_get("reader").map_err(db_err)?,
        asset: row.try_get("asset").map_err(db_err)?,
        amount_minor: row.try_get("amount_minor").map_err(db_err)?,
        state: CorrelationState::parse(&state)
            .ok_or_else(|| StoreError::Failed(format!("unknown state '{state}'")))?,
        processor: row.try_get("processor").map_err(db_err)?,
        session_id: row.try_get("session_id").map_err(db_err)?,
        checkout_url: row.try_get("checkout_url").map_err(db_err)?,
        checkout_expires_at: row.try_get("checkout_expires_at").map_err(db_err)?,
        return_origin: row.try_get("return_origin").map_err(db_err)?,
        session_attempt: row.try_get("session_attempt").map_err(db_err)?,
        payment_intent: row.try_get("payment_intent").map_err(db_err)?,
        amount_matched: row.try_get("amount_matched").map_err(db_err)?,
        paid_at: row.try_get("paid_at").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        reversal_failures: u32::try_from(
            row.try_get::<i32, _>("reversal_failures")
                .map_err(db_err)?
                .max(0),
        )
        .unwrap_or(0),
    })
}

fn db_err(error: sqlx::Error) -> StoreError {
    match error {
        sqlx::Error::PoolTimedOut => StoreError::Busy,
        error => StoreError::Failed(error.to_string()),
    }
}

const SELECT_COLUMNS: &str = "creator, bundle_id, lock_resource, reader, asset, amount_minor, \
     state, processor, session_id, checkout_url, checkout_expires_at, return_origin, \
     session_attempt, payment_intent, amount_matched, paid_at, created_at, reversal_failures";

const SELECT_COLUMNS_C: &str = "c.creator, c.bundle_id, c.lock_resource, c.reader, c.asset, \
     c.amount_minor, c.state, c.processor, c.session_id, c.checkout_url, c.checkout_expires_at, \
     c.return_origin, c.session_attempt, c.payment_intent, c.amount_matched, c.paid_at, \
     c.created_at, c.reversal_failures";

#[async_trait]
impl CorrelationStore for PostgresStore {
    async fn insert_new(&self, new: NewCorrelation) -> Result<InsertOutcome, StoreError> {
        let inserted = sqlx::query(
            "INSERT INTO correlations (creator, bundle_id, lock_resource, reader, asset, amount_minor) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (creator, bundle_id) DO NOTHING",
        )
        .bind(&new.creator)
        .bind(&new.bundle_id)
        .bind(&new.lock_resource)
        .bind(&new.reader)
        .bind(&new.asset)
        .bind(new.amount_minor)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if inserted.rows_affected() == 1 {
            return Ok(InsertOutcome::Inserted);
        }
        let existing = self
            .get(&new.creator, &new.bundle_id)
            .await?
            .ok_or_else(|| StoreError::Failed("conflicting row vanished".to_owned()))?;
        if existing.lock_resource == new.lock_resource
            && existing.reader == new.reader
            && existing.asset == new.asset
            && existing.amount_minor == new.amount_minor
        {
            Ok(InsertOutcome::ExactReplay)
        } else {
            Ok(InsertOutcome::Conflict)
        }
    }

    async fn get(&self, creator: &str, bundle_id: &str) -> Result<Option<Correlation>, StoreError> {
        let row = sqlx::query(&format!(
            "SELECT {SELECT_COLUMNS} FROM correlations WHERE creator = $1 AND bundle_id = $2"
        ))
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(row_to_correlation).transpose()
    }

    async fn set_session(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        checkout_url: &str,
        checkout_expires_at: i64,
        session_attempt: i32,
        return_origin: Option<&str>,
    ) -> Result<bool, StoreError> {
        // One statement keeps the origin, processor, attempt, session, and
        // state guards atomic.
        // A legacy session with NULL processor is effectively Stripe.
        let updated = sqlx::query(
            "UPDATE correlations SET processor = $3, session_id = $4, checkout_url = $5, \
             checkout_expires_at = $6, session_attempt = $7, \
             return_origin = COALESCE($8, return_origin), \
             last_polled_at = NULL, unpaid_verified_at = NULL, aged_alerted_at = NULL, \
             updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2 AND state = 'created' \
             AND (session_attempt < $7 \
                  OR (session_attempt = $7 AND (session_id IS NULL OR session_id = $4))) \
             AND (return_origin IS NULL OR return_origin = $8) \
             AND ((processor IS NULL AND session_id IS NULL) \
                  OR COALESCE(processor, CASE WHEN session_id IS NOT NULL THEN 'stripe' END) = $3)",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(processor)
        .bind(session_id)
        .bind(checkout_url)
        .bind(checkout_expires_at)
        .bind(session_attempt)
        .bind(return_origin)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(updated.rows_affected() == 1)
    }

    async fn skip_session_attempt(
        &self,
        creator: &str,
        bundle_id: &str,
        session_attempt: i32,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE correlations SET session_attempt = $3, updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2 AND state = 'created' \
             AND session_attempt < $3",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(session_attempt)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn mark_paid(
        &self,
        creator: &str,
        bundle_id: &str,
        amount_matched: bool,
        payment_intent: Option<&str>,
        paid_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE correlations SET state = 'paid', amount_matched = $3, \
             payment_intent = COALESCE($4, payment_intent), paid_at = $5, \
             last_polled_at = NULL, updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2 AND state = 'created'",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(amount_matched)
        .bind(payment_intent)
        .bind(paid_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn mark_confirmed(
        &self,
        creator: &str,
        bundle_id: &str,
        confirmed_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE correlations SET state = 'confirmed', confirmed_at = $3, \
             reversal_checked_at = $3, reversal_failures = 0, \
             reversal_failed_at = NULL, reversal_retry_after = NULL, \
             updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2 AND state = 'paid'",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(confirmed_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn mark_reversed(
        &self,
        creator: &str,
        bundle_id: &str,
        reversed_at: OffsetDateTime,
    ) -> Result<ReversalOutcome, StoreError> {
        use sqlx::Row;
        // SET expressions read the pre-update row, so `state = 'confirmed'`
        // records whether this reversal landed after confirmation.
        let row = sqlx::query(
            "UPDATE correlations SET state = 'reversed', reversed_at = $3, \
             reversed_after_confirm = (state = 'confirmed'), updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2 \
             AND state IN ('created', 'paid', 'confirmed') \
             RETURNING reversed_after_confirm",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(reversed_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(match row {
            None => ReversalOutcome::Unchanged,
            Some(row) => {
                if row
                    .try_get::<bool, _>("reversed_after_confirm")
                    .map_err(db_err)?
                {
                    ReversalOutcome::ReversedAfterConfirm
                } else {
                    ReversalOutcome::Reversed
                }
            }
        })
    }

    async fn find_by_payment_intent(
        &self,
        payment_intent: &str,
    ) -> Result<Option<Correlation>, StoreError> {
        let row = sqlx::query(&format!(
            "SELECT {SELECT_COLUMNS} FROM correlations WHERE payment_intent = $1 LIMIT 1"
        ))
        .bind(payment_intent)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(row_to_correlation).transpose()
    }

    async fn record_webhook_event(
        &self,
        event_id: &str,
        event_type: &str,
    ) -> Result<bool, StoreError> {
        let inserted = sqlx::query(
            "INSERT INTO webhook_events (event_id, event_type) VALUES ($1, $2) \
             ON CONFLICT (event_id) DO NOTHING",
        )
        .bind(event_id)
        .bind(event_type)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(inserted.rows_affected() == 1)
    }

    async fn forget_webhook_event(&self, event_id: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM webhook_events WHERE event_id = $1")
            .bind(event_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn open_fiat_correlations(
        &self,
        expired_before_unix: i64,
        legacy_created_after: OffsetDateTime,
    ) -> Result<Vec<Correlation>, StoreError> {
        let paid_quota = i64::try_from(OPEN_POLL_PAID_QUOTA).unwrap_or(100);
        let paid_sql = format!(
            "SELECT {SELECT_COLUMNS} FROM correlations \
             WHERE state = 'paid' AND session_id IS NOT NULL \
             ORDER BY COALESCE(last_polled_at, created_at) ASC, created_at ASC, \
                      creator ASC, bundle_id ASC \
             LIMIT $1"
        );
        let paid_rows = sqlx::query(&paid_sql)
            .bind(paid_quota)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        let mut paid: Vec<Correlation> = paid_rows
            .into_iter()
            .map(row_to_correlation)
            .collect::<Result<_, _>>()?;

        let created_limit =
            i64::try_from(OPEN_POLL_BATCH_LIMIT.saturating_sub(paid.len())).unwrap_or(100);
        let created_rows = sqlx::query(&format!(
            "SELECT {SELECT_COLUMNS} FROM correlations \
             WHERE state = 'created' AND session_id IS NOT NULL \
             AND ((checkout_expires_at IS NOT NULL AND checkout_expires_at >= $1) \
                  OR (checkout_expires_at IS NULL AND created_at >= $2)) \
             ORDER BY COALESCE(last_polled_at, created_at) ASC, created_at ASC, \
                      creator ASC, bundle_id ASC \
             LIMIT $3"
        ))
        .bind(expired_before_unix)
        .bind(legacy_created_after)
        .bind(created_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let created: Vec<Correlation> = created_rows
            .into_iter()
            .map(row_to_correlation)
            .collect::<Result<_, _>>()?;

        if paid.len() == OPEN_POLL_PAID_QUOTA && paid.len() + created.len() < OPEN_POLL_BATCH_LIMIT
        {
            let target_paid = OPEN_POLL_BATCH_LIMIT - created.len();
            let extra_rows = sqlx::query(&paid_sql)
                .bind(i64::try_from(target_paid).unwrap_or(200))
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
            let mut seen: std::collections::HashSet<(String, String)> = paid
                .iter()
                .map(|row| (row.creator.clone(), row.bundle_id.clone()))
                .collect();
            for row in extra_rows {
                if paid.len() >= target_paid {
                    break;
                }
                let corr = row_to_correlation(row)?;
                if seen.insert((corr.creator.clone(), corr.bundle_id.clone())) {
                    paid.push(corr);
                }
            }
        }

        paid.extend(created);
        Ok(paid)
    }

    async fn aged_unverified_created_correlations(
        &self,
        window: OpenPollWindow,
    ) -> Result<Vec<Correlation>, StoreError> {
        let grace_secs = i64::try_from(window.expired_grace.as_secs()).unwrap_or(86_400);
        let legacy_secs = i64::try_from(window.legacy_max_age.as_secs()).unwrap_or(172_800);
        let limit = i64::try_from(OPEN_POLL_AGED_TAIL_LIMIT).unwrap_or(10);
        let rows = sqlx::query(&format!(
            "SELECT {SELECT_COLUMNS} FROM correlations \
             WHERE state = 'created' AND session_id IS NOT NULL \
             AND ((checkout_expires_at IS NOT NULL \
                   AND checkout_expires_at < $1 \
                   AND checkout_expires_at >= $4 \
                   AND (unpaid_verified_at IS NULL \
                        OR unpaid_verified_at < to_timestamp(checkout_expires_at + $6)) \
                   AND (last_polled_at IS NULL \
                        OR last_polled_at < to_timestamp(checkout_expires_at + $6) \
                        OR last_polled_at <= $3)) \
                  OR (checkout_expires_at IS NULL \
                      AND created_at < $2 \
                      AND created_at >= $5 \
                      AND (unpaid_verified_at IS NULL \
                           OR unpaid_verified_at < created_at + ($7 * INTERVAL '1 second')) \
                      AND (last_polled_at IS NULL \
                           OR last_polled_at < created_at + ($7 * INTERVAL '1 second') \
                           OR last_polled_at <= $3))) \
             ORDER BY COALESCE(last_polled_at, created_at) ASC, created_at ASC, \
                      creator ASC, bundle_id ASC \
             LIMIT $8"
        ))
        .bind(window.expired_before_unix)
        .bind(window.legacy_created_after)
        .bind(window.aged_recheck_before)
        .bind(window.horizon_expired_after_unix)
        .bind(window.horizon_legacy_created_after)
        .bind(grace_secs)
        .bind(legacy_secs)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(row_to_correlation).collect()
    }

    async fn alert_expired_unverified_horizon(
        &self,
        window: OpenPollWindow,
        alerted_at: OffsetDateTime,
    ) -> Result<Vec<Correlation>, StoreError> {
        let grace_secs = i64::try_from(window.expired_grace.as_secs()).unwrap_or(86_400);
        let legacy_secs = i64::try_from(window.legacy_max_age.as_secs()).unwrap_or(172_800);
        let rows = sqlx::query(&format!(
            "WITH due AS ( \
                 SELECT creator, bundle_id \
                 FROM correlations \
                 WHERE state = 'created' AND session_id IS NOT NULL \
                 AND aged_alerted_at IS NULL \
                 AND ((checkout_expires_at IS NOT NULL \
                       AND checkout_expires_at < $1 \
                       AND (unpaid_verified_at IS NULL \
                            OR unpaid_verified_at < to_timestamp(checkout_expires_at + $3))) \
                      OR (checkout_expires_at IS NULL \
                          AND created_at < $2 \
                          AND (unpaid_verified_at IS NULL \
                               OR unpaid_verified_at < created_at + ($4 * INTERVAL '1 second')))) \
                 ORDER BY checkout_expires_at ASC NULLS LAST, created_at ASC, creator ASC, bundle_id ASC \
                 LIMIT $6 \
                 FOR UPDATE SKIP LOCKED \
             ) \
             UPDATE correlations AS c \
             SET aged_alerted_at = $5 \
             FROM due \
             WHERE c.creator = due.creator AND c.bundle_id = due.bundle_id \
             RETURNING {SELECT_COLUMNS_C}"
        ))
        .bind(window.horizon_expired_after_unix)
        .bind(window.horizon_legacy_created_after)
        .bind(grace_secs)
        .bind(legacy_secs)
        .bind(alerted_at)
        .bind(AGED_HORIZON_ALERT_BATCH_LIMIT as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(row_to_correlation).collect()
    }

    async fn mark_open_polled(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        expected_state: CorrelationState,
        polled_at: OffsetDateTime,
        verified_unpaid: bool,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE correlations \
             SET last_polled_at = GREATEST(COALESCE(last_polled_at, created_at), created_at, $5), \
                 unpaid_verified_at = CASE \
                     WHEN $6 AND state = 'created' THEN GREATEST(COALESCE(unpaid_verified_at, $5), $5) \
                     ELSE unpaid_verified_at \
                 END \
             WHERE creator = $1 AND bundle_id = $2 \
             AND state = $4 AND state IN ('created', 'paid') \
             AND session_id = $3",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(session_id)
        .bind(expected_state.as_str())
        .bind(polled_at)
        .bind(verified_unpaid)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn confirmed_due_for_reversal_check(
        &self,
        confirmed_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Vec<Correlation>, StoreError> {
        let regular_sql = format!(
            "SELECT {SELECT_COLUMNS} FROM correlations \
             WHERE state = 'confirmed' AND session_id IS NOT NULL \
             AND reversal_retry_after IS NULL \
             AND confirmed_at >= $1 \
             AND (reversal_checked_at IS NULL OR reversal_checked_at <= $2) \
             ORDER BY reversal_checked_at ASC NULLS FIRST, confirmed_at ASC, \
                      creator ASC, bundle_id ASC \
             LIMIT $3"
        );
        let regular_quota = i64::try_from(REVERSAL_REGULAR_QUOTA).unwrap_or(40);
        let regular_rows = sqlx::query(&regular_sql)
            .bind(confirmed_after)
            .bind(checked_before)
            .bind(regular_quota)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        let mut regular: Vec<Correlation> = regular_rows
            .into_iter()
            .map(row_to_correlation)
            .collect::<Result<_, _>>()?;

        let retry_limit =
            i64::try_from(REVERSAL_CHECK_BATCH_LIMIT.saturating_sub(regular.len())).unwrap_or(10);
        let retry_rows = sqlx::query(&format!(
            "SELECT {SELECT_COLUMNS} FROM correlations \
             WHERE state = 'confirmed' AND session_id IS NOT NULL \
             AND reversal_retry_after IS NOT NULL \
             AND confirmed_at >= $1 \
             AND reversal_retry_after <= $2 \
             ORDER BY reversal_retry_after ASC, confirmed_at ASC, creator ASC, bundle_id ASC \
             LIMIT $3"
        ))
        .bind(confirmed_after)
        .bind(now)
        .bind(retry_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let retries: Vec<Correlation> = retry_rows
            .into_iter()
            .map(row_to_correlation)
            .collect::<Result<_, _>>()?;

        if regular.len() == REVERSAL_REGULAR_QUOTA
            && regular.len() + retries.len() < REVERSAL_CHECK_BATCH_LIMIT
        {
            let target_regular = REVERSAL_CHECK_BATCH_LIMIT - retries.len();
            let extra_rows = sqlx::query(&regular_sql)
                .bind(confirmed_after)
                .bind(checked_before)
                .bind(i64::try_from(target_regular).unwrap_or(50))
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
            let mut seen: std::collections::HashSet<(String, String)> = regular
                .iter()
                .map(|row| (row.creator.clone(), row.bundle_id.clone()))
                .collect();
            for row in extra_rows {
                if regular.len() >= target_regular {
                    break;
                }
                let corr = row_to_correlation(row)?;
                if seen.insert((corr.creator.clone(), corr.bundle_id.clone())) {
                    regular.push(corr);
                }
            }
        }

        regular.extend(retries);
        Ok(regular)
    }

    async fn mark_reversal_checked(
        &self,
        creator: &str,
        bundle_id: &str,
        checked_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE correlations \
             SET reversal_checked_at = GREATEST(COALESCE(reversal_checked_at, $3), $3), \
                 reversal_failures = CASE \
                     WHEN reversal_failed_at IS NULL OR reversal_failed_at < $3 THEN 0 \
                     ELSE reversal_failures \
                 END, \
                 reversal_retry_after = CASE \
                     WHEN reversal_failed_at IS NULL OR reversal_failed_at < $3 THEN NULL \
                     ELSE reversal_retry_after \
                 END, \
                 reversal_failed_at = CASE \
                     WHEN reversal_failed_at IS NULL OR reversal_failed_at < $3 THEN NULL \
                     ELSE reversal_failed_at \
                 END \
             WHERE creator = $1 AND bundle_id = $2 AND state = 'confirmed'",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(checked_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn mark_reversal_check_failed(
        &self,
        creator: &str,
        bundle_id: &str,
        failed_at: OffsetDateTime,
        retry_after: OffsetDateTime,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE correlations SET reversal_failures = LEAST(reversal_failures + 1, 1000000), \
             reversal_failed_at = GREATEST(COALESCE(reversal_failed_at, $3), $3), \
             reversal_retry_after = GREATEST(COALESCE(reversal_retry_after, $4), $4) \
             WHERE creator = $1 AND bundle_id = $2 AND state = 'confirmed' \
             AND (reversal_checked_at IS NULL OR reversal_checked_at <= $3)",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(failed_at)
        .bind(retry_after)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn healthy(&self) -> bool {
        sqlx::query("SELECT 1").execute(&self.pool).await.is_ok()
    }
}

// ---------------------------------------------------------------------------
// In-memory implementation (unit tests)
// ---------------------------------------------------------------------------

#[cfg(test)]
pub mod memory {
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    use super::*;

    /// Columns the Postgres store keeps outside `Correlation`.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct RowMeta {
        pub created_at: Option<OffsetDateTime>,
        pub last_polled_at: Option<OffsetDateTime>,
        pub unpaid_verified_at: Option<OffsetDateTime>,
        pub aged_alerted_at: Option<OffsetDateTime>,
        pub confirmed_at: Option<OffsetDateTime>,
        pub reversed_at: Option<OffsetDateTime>,
        pub reversed_after_confirm: bool,
        pub reversal_checked_at: Option<OffsetDateTime>,
        pub reversal_failed_at: Option<OffsetDateTime>,
        pub reversal_retry_after: Option<OffsetDateTime>,
    }

    #[derive(Default)]
    pub struct MemoryStore {
        rows: Mutex<HashMap<(String, String), Correlation>>,
        meta: Mutex<HashMap<(String, String), RowMeta>>,
        events: Mutex<HashSet<String>>,
        gets: std::sync::atomic::AtomicUsize,
        set_session_pause: Mutex<Option<SetSessionPause>>,
    }

    /// Signals `reached` once the next `set_session` has been applied, then
    /// holds that call until `resume` fires.
    struct SetSessionPause {
        reached: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    }

    impl MemoryStore {
        /// Correlation reads served so far.
        pub fn get_calls(&self) -> usize {
            self.gets.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Pauses the next `set_session` after it is applied. Returns the
        /// receiver that fires when the call reaches the pause and the
        /// sender that lets it return.
        pub fn pause_next_set_session(
            &self,
        ) -> (
            tokio::sync::oneshot::Receiver<()>,
            tokio::sync::oneshot::Sender<()>,
        ) {
            let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            *self.set_session_pause.lock().unwrap() = Some(SetSessionPause {
                reached: reached_tx,
                resume: resume_rx,
            });
            (reached_rx, resume_tx)
        }

        #[allow(clippy::too_many_arguments)]
        fn apply_session(
            &self,
            creator: &str,
            bundle_id: &str,
            processor: &str,
            session_id: &str,
            checkout_url: &str,
            checkout_expires_at: i64,
            session_attempt: i32,
            return_origin: Option<&str>,
        ) -> bool {
            let mut rows = self.rows.lock().unwrap();
            let Some(row) = rows.get_mut(&(creator.to_owned(), bundle_id.to_owned())) else {
                return false;
            };
            if row.state != CorrelationState::Created {
                return false;
            }
            if session_attempt < row.session_attempt {
                return false;
            }
            if session_attempt == row.session_attempt
                && row
                    .session_id
                    .as_deref()
                    .is_some_and(|held| held != session_id)
            {
                return false;
            }
            // Same origin guard as the SQL predicate: apply only while the
            // row is unbound or bound to exactly the minted origin. (When
            // `return_origin` is None this reduces to `is_none()`.)
            if row.return_origin.is_some() && row.return_origin.as_deref() != return_origin {
                return false;
            }
            let wholly_unbound = row.processor.is_none() && row.session_id.is_none();
            let effective_processor = crate::verification::bound_processor(row)
                .map(crate::verification::ProcessorKind::as_str);
            if !wholly_unbound && effective_processor != Some(processor) {
                return false;
            }
            row.processor = Some(processor.to_owned());
            row.session_id = Some(session_id.to_owned());
            row.checkout_url = Some(checkout_url.to_owned());
            row.checkout_expires_at = Some(checkout_expires_at);
            row.session_attempt = session_attempt;
            if let Some(origin) = return_origin {
                row.return_origin = Some(origin.to_owned());
            }
            if let Some(meta) = self
                .meta
                .lock()
                .unwrap()
                .get_mut(&(creator.to_owned(), bundle_id.to_owned()))
            {
                meta.last_polled_at = None;
                meta.unpaid_verified_at = None;
                meta.aged_alerted_at = None;
            }
            true
        }

        pub fn meta(&self, creator: &str, bundle_id: &str) -> RowMeta {
            self.meta
                .lock()
                .unwrap()
                .get(&(creator.to_owned(), bundle_id.to_owned()))
                .copied()
                .unwrap_or_default()
        }

        /// Test helper for setting `created_at` (for example to model older
        /// rows under `COALESCE(last_polled_at, created_at)` ordering).
        pub fn set_created_at(&self, creator: &str, bundle_id: &str, created_at: OffsetDateTime) {
            let key = (creator.to_owned(), bundle_id.to_owned());
            if let Some(row) = self.rows.lock().unwrap().get_mut(&key) {
                row.created_at = created_at;
            }
            self.meta.lock().unwrap().entry(key).or_default().created_at = Some(created_at);
        }

        /// Test helper for simulating legacy rows created at an earlier time
        /// without `checkout_expires_at`.
        pub fn set_legacy_row_without_expiry(
            &self,
            creator: &str,
            bundle_id: &str,
            created_at: OffsetDateTime,
        ) {
            let key = (creator.to_owned(), bundle_id.to_owned());
            if let Some(row) = self.rows.lock().unwrap().get_mut(&key) {
                row.checkout_expires_at = None;
                row.created_at = created_at;
            }
            self.meta.lock().unwrap().entry(key).or_default().created_at = Some(created_at);
        }
    }

    #[async_trait]
    impl CorrelationStore for MemoryStore {
        async fn insert_new(&self, new: NewCorrelation) -> Result<InsertOutcome, StoreError> {
            let mut rows = self.rows.lock().unwrap();
            let key = (new.creator.clone(), new.bundle_id.clone());
            if let Some(existing) = rows.get(&key) {
                return Ok(
                    if existing.lock_resource == new.lock_resource
                        && existing.reader == new.reader
                        && existing.asset == new.asset
                        && existing.amount_minor == new.amount_minor
                    {
                        InsertOutcome::ExactReplay
                    } else {
                        InsertOutcome::Conflict
                    },
                );
            }
            let created_at = OffsetDateTime::now_utc();
            rows.insert(
                key.clone(),
                Correlation {
                    creator: new.creator,
                    bundle_id: new.bundle_id,
                    lock_resource: new.lock_resource,
                    reader: new.reader,
                    asset: new.asset,
                    amount_minor: new.amount_minor,
                    state: CorrelationState::Created,
                    processor: None,
                    session_id: None,
                    checkout_url: None,
                    checkout_expires_at: None,
                    return_origin: None,
                    session_attempt: 0,
                    payment_intent: None,
                    amount_matched: false,
                    paid_at: None,
                    created_at,
                    reversal_failures: 0,
                },
            );
            self.meta.lock().unwrap().insert(
                key,
                RowMeta {
                    created_at: Some(created_at),
                    ..RowMeta::default()
                },
            );
            Ok(InsertOutcome::Inserted)
        }

        async fn get(
            &self,
            creator: &str,
            bundle_id: &str,
        ) -> Result<Option<Correlation>, StoreError> {
            self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self
                .rows
                .lock()
                .unwrap()
                .get(&(creator.to_owned(), bundle_id.to_owned()))
                .cloned())
        }

        async fn set_session(
            &self,
            creator: &str,
            bundle_id: &str,
            processor: &str,
            session_id: &str,
            checkout_url: &str,
            checkout_expires_at: i64,
            session_attempt: i32,
            return_origin: Option<&str>,
        ) -> Result<bool, StoreError> {
            let applied = self.apply_session(
                creator,
                bundle_id,
                processor,
                session_id,
                checkout_url,
                checkout_expires_at,
                session_attempt,
                return_origin,
            );
            let pause = self.set_session_pause.lock().unwrap().take();
            if let Some(pause) = pause {
                let _ = pause.reached.send(());
                let _ = pause.resume.await;
            }
            Ok(applied)
        }

        async fn skip_session_attempt(
            &self,
            creator: &str,
            bundle_id: &str,
            session_attempt: i32,
        ) -> Result<(), StoreError> {
            let mut rows = self.rows.lock().unwrap();
            if let Some(row) = rows.get_mut(&(creator.to_owned(), bundle_id.to_owned())) {
                if row.state == CorrelationState::Created && row.session_attempt < session_attempt {
                    row.session_attempt = session_attempt;
                }
            }
            Ok(())
        }

        async fn mark_paid(
            &self,
            creator: &str,
            bundle_id: &str,
            amount_matched: bool,
            payment_intent: Option<&str>,
            paid_at: OffsetDateTime,
        ) -> Result<(), StoreError> {
            let key = (creator.to_owned(), bundle_id.to_owned());
            let mut rows = self.rows.lock().unwrap();
            if let Some(row) = rows.get_mut(&key) {
                if row.state == CorrelationState::Created {
                    row.state = CorrelationState::Paid;
                    row.amount_matched = amount_matched;
                    if let Some(pi) = payment_intent {
                        row.payment_intent = Some(pi.to_owned());
                    }
                    row.paid_at = Some(paid_at);
                    self.meta
                        .lock()
                        .unwrap()
                        .entry(key)
                        .or_default()
                        .last_polled_at = None;
                }
            }
            Ok(())
        }

        async fn mark_confirmed(
            &self,
            creator: &str,
            bundle_id: &str,
            confirmed_at: OffsetDateTime,
        ) -> Result<bool, StoreError> {
            let key = (creator.to_owned(), bundle_id.to_owned());
            let mut rows = self.rows.lock().unwrap();
            let Some(row) = rows.get_mut(&key) else {
                return Ok(false);
            };
            if row.state != CorrelationState::Paid {
                return Ok(false);
            }
            row.state = CorrelationState::Confirmed;
            row.reversal_failures = 0;
            let mut meta = self.meta.lock().unwrap();
            let meta = meta.entry(key).or_default();
            meta.confirmed_at = Some(confirmed_at);
            meta.reversal_checked_at = Some(confirmed_at);
            meta.reversal_failed_at = None;
            meta.reversal_retry_after = None;
            Ok(true)
        }

        async fn mark_reversed(
            &self,
            creator: &str,
            bundle_id: &str,
            reversed_at: OffsetDateTime,
        ) -> Result<ReversalOutcome, StoreError> {
            let key = (creator.to_owned(), bundle_id.to_owned());
            let mut rows = self.rows.lock().unwrap();
            let Some(row) = rows.get_mut(&key) else {
                return Ok(ReversalOutcome::Unchanged);
            };
            let after_confirm = match row.state {
                CorrelationState::Created | CorrelationState::Paid => false,
                CorrelationState::Confirmed => true,
                CorrelationState::Reversed => return Ok(ReversalOutcome::Unchanged),
            };
            row.state = CorrelationState::Reversed;
            let mut meta = self.meta.lock().unwrap();
            let meta = meta.entry(key).or_default();
            meta.reversed_at = Some(reversed_at);
            meta.reversed_after_confirm = after_confirm;
            Ok(if after_confirm {
                ReversalOutcome::ReversedAfterConfirm
            } else {
                ReversalOutcome::Reversed
            })
        }

        async fn find_by_payment_intent(
            &self,
            payment_intent: &str,
        ) -> Result<Option<Correlation>, StoreError> {
            Ok(self
                .rows
                .lock()
                .unwrap()
                .values()
                .find(|row| row.payment_intent.as_deref() == Some(payment_intent))
                .cloned())
        }

        async fn record_webhook_event(
            &self,
            event_id: &str,
            _event_type: &str,
        ) -> Result<bool, StoreError> {
            Ok(self.events.lock().unwrap().insert(event_id.to_owned()))
        }

        async fn forget_webhook_event(&self, event_id: &str) -> Result<(), StoreError> {
            self.events.lock().unwrap().remove(event_id);
            Ok(())
        }

        async fn open_fiat_correlations(
            &self,
            expired_before_unix: i64,
            legacy_created_after: OffsetDateTime,
        ) -> Result<Vec<Correlation>, StoreError> {
            let rows = self.rows.lock().unwrap();
            let meta = self.meta.lock().unwrap();
            let mut paid_all: Vec<(OffsetDateTime, OffsetDateTime, String, String, Correlation)> =
                Vec::new();
            let mut created_all: Vec<(
                OffsetDateTime,
                OffsetDateTime,
                String,
                String,
                Correlation,
            )> = Vec::new();

            for (key, row) in rows.iter() {
                if row.session_id.is_none() {
                    continue;
                }
                let row_meta = meta.get(key).copied().unwrap_or_default();
                let created_at = row_meta.created_at.unwrap_or(OffsetDateTime::UNIX_EPOCH);
                let fair_ts = row_meta.last_polled_at.unwrap_or(created_at);
                let entry = (
                    fair_ts,
                    created_at,
                    row.creator.clone(),
                    row.bundle_id.clone(),
                    row.clone(),
                );
                match row.state {
                    CorrelationState::Paid => paid_all.push(entry),
                    CorrelationState::Created => {
                        let active = match row.checkout_expires_at {
                            Some(expires_at) => expires_at >= expired_before_unix,
                            None => row_meta
                                .created_at
                                .is_some_and(|created| created >= legacy_created_after),
                        };
                        if active {
                            created_all.push(entry);
                        }
                    }
                    CorrelationState::Confirmed | CorrelationState::Reversed => {}
                }
            }

            let cmp = |a: &(OffsetDateTime, OffsetDateTime, String, String, Correlation),
                       b: &(OffsetDateTime, OffsetDateTime, String, String, Correlation)| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
            };
            paid_all.sort_by(cmp);
            created_all.sort_by(cmp);

            let initial_paid = paid_all.len().min(OPEN_POLL_PAID_QUOTA);
            let created_take = created_all
                .len()
                .min(OPEN_POLL_BATCH_LIMIT.saturating_sub(initial_paid));
            let paid_take = paid_all
                .len()
                .min(OPEN_POLL_BATCH_LIMIT.saturating_sub(created_take));

            let mut out: Vec<Correlation> = paid_all
                .into_iter()
                .take(paid_take)
                .map(|entry| entry.4)
                .collect();
            out.extend(
                created_all
                    .into_iter()
                    .take(created_take)
                    .map(|entry| entry.4),
            );
            Ok(out)
        }

        async fn aged_unverified_created_correlations(
            &self,
            window: OpenPollWindow,
        ) -> Result<Vec<Correlation>, StoreError> {
            let rows = self.rows.lock().unwrap();
            let meta = self.meta.lock().unwrap();
            let mut aged: Vec<(OffsetDateTime, OffsetDateTime, String, String, Correlation)> =
                Vec::new();

            for (key, row) in rows.iter() {
                if row.state != CorrelationState::Created || row.session_id.is_none() {
                    continue;
                }
                let row_meta = meta.get(key).copied().unwrap_or_default();
                let created_at = row_meta.created_at.unwrap_or(OffsetDateTime::UNIX_EPOCH);
                let grace_end = match row.checkout_expires_at {
                    Some(exp) => {
                        if exp >= window.expired_before_unix
                            || exp < window.horizon_expired_after_unix
                        {
                            continue;
                        }
                        OffsetDateTime::from_unix_timestamp(exp)
                            .unwrap_or(OffsetDateTime::UNIX_EPOCH)
                            + window.expired_grace
                    }
                    None => {
                        let Some(created_at) = row_meta.created_at else {
                            continue;
                        };
                        if created_at >= window.legacy_created_after
                            || created_at < window.horizon_legacy_created_after
                        {
                            continue;
                        }
                        created_at + window.legacy_max_age
                    }
                };
                if row_meta
                    .unpaid_verified_at
                    .is_some_and(|verified| verified >= grace_end)
                {
                    continue;
                }
                let due = match row_meta.last_polled_at {
                    None => true,
                    Some(polled) => polled < grace_end || polled <= window.aged_recheck_before,
                };
                if !due {
                    continue;
                }
                let fair_ts = row_meta.last_polled_at.unwrap_or(created_at);
                aged.push((
                    fair_ts,
                    created_at,
                    row.creator.clone(),
                    row.bundle_id.clone(),
                    row.clone(),
                ));
            }

            aged.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
            });
            Ok(aged
                .into_iter()
                .take(OPEN_POLL_AGED_TAIL_LIMIT)
                .map(|entry| entry.4)
                .collect())
        }

        async fn alert_expired_unverified_horizon(
            &self,
            window: OpenPollWindow,
            alerted_at: OffsetDateTime,
        ) -> Result<Vec<Correlation>, StoreError> {
            let rows = self.rows.lock().unwrap();
            let mut meta = self.meta.lock().unwrap();
            let mut candidates: Vec<(
                bool,
                i64,
                OffsetDateTime,
                String,
                String,
                (String, String),
                Correlation,
            )> = Vec::new();

            for (key, row) in rows.iter() {
                if row.state != CorrelationState::Created || row.session_id.is_none() {
                    continue;
                }
                let entry = meta.get(key).copied().unwrap_or_default();
                if entry.aged_alerted_at.is_some() {
                    continue;
                }
                let past_horizon_grace_end = match row.checkout_expires_at {
                    Some(exp) if exp < window.horizon_expired_after_unix => Some(
                        OffsetDateTime::from_unix_timestamp(exp)
                            .unwrap_or(OffsetDateTime::UNIX_EPOCH)
                            + window.expired_grace,
                    ),
                    None => entry.created_at.and_then(|created| {
                        (created < window.horizon_legacy_created_after)
                            .then_some(created + window.legacy_max_age)
                    }),
                    _ => None,
                };
                let Some(grace_end) = past_horizon_grace_end else {
                    continue;
                };
                if entry
                    .unpaid_verified_at
                    .is_some_and(|verified| verified >= grace_end)
                {
                    continue;
                }
                let created_at = entry.created_at.unwrap_or(OffsetDateTime::UNIX_EPOCH);
                candidates.push((
                    row.checkout_expires_at.is_none(),
                    row.checkout_expires_at.unwrap_or(i64::MAX),
                    created_at,
                    row.creator.clone(),
                    row.bundle_id.clone(),
                    key.clone(),
                    row.clone(),
                ));
            }

            candidates.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
                    .then_with(|| a.4.cmp(&b.4))
            });

            let mut alerted = Vec::new();
            for (_, _, _, _, _, key, row) in
                candidates.into_iter().take(AGED_HORIZON_ALERT_BATCH_LIMIT)
            {
                meta.entry(key).or_default().aged_alerted_at = Some(alerted_at);
                alerted.push(row);
            }
            Ok(alerted)
        }

        async fn mark_open_polled(
            &self,
            creator: &str,
            bundle_id: &str,
            session_id: &str,
            expected_state: CorrelationState,
            polled_at: OffsetDateTime,
            verified_unpaid: bool,
        ) -> Result<(), StoreError> {
            let key = (creator.to_owned(), bundle_id.to_owned());
            let rows = self.rows.lock().unwrap();
            let Some(row) = rows.get(&key) else {
                return Ok(());
            };
            if !matches!(
                row.state,
                CorrelationState::Created | CorrelationState::Paid
            ) || row.state != expected_state
                || row.session_id.as_deref() != Some(session_id)
            {
                return Ok(());
            }
            let mut meta = self.meta.lock().unwrap();
            let entry = meta.entry(key).or_default();
            let created_floor = entry.created_at.unwrap_or(polled_at);
            entry.last_polled_at = Some(
                entry
                    .last_polled_at
                    .unwrap_or(created_floor)
                    .max(created_floor)
                    .max(polled_at),
            );
            if verified_unpaid && row.state == CorrelationState::Created {
                entry.unpaid_verified_at = Some(match entry.unpaid_verified_at {
                    Some(prev) => prev.max(polled_at),
                    None => polled_at,
                });
            }
            Ok(())
        }

        async fn confirmed_due_for_reversal_check(
            &self,
            confirmed_after: OffsetDateTime,
            checked_before: OffsetDateTime,
            now: OffsetDateTime,
        ) -> Result<Vec<Correlation>, StoreError> {
            let rows = self.rows.lock().unwrap();
            let meta = self.meta.lock().unwrap();
            let mut regular_all: Vec<(
                Option<OffsetDateTime>,
                OffsetDateTime,
                String,
                String,
                Correlation,
            )> = Vec::new();
            let mut retries_all: Vec<(
                OffsetDateTime,
                OffsetDateTime,
                String,
                String,
                Correlation,
            )> = Vec::new();

            for (key, row) in rows.iter() {
                if row.state != CorrelationState::Confirmed || row.session_id.is_none() {
                    continue;
                }
                let row_meta = meta.get(key).copied().unwrap_or_default();
                let Some(confirmed_at) = row_meta.confirmed_at else {
                    continue;
                };
                if confirmed_at < confirmed_after {
                    continue;
                }
                match row_meta.reversal_retry_after {
                    Some(retry_after) if retry_after <= now => retries_all.push((
                        retry_after,
                        confirmed_at,
                        row.creator.clone(),
                        row.bundle_id.clone(),
                        row.clone(),
                    )),
                    Some(_) => {}
                    None => {
                        if row_meta
                            .reversal_checked_at
                            .is_none_or(|checked| checked <= checked_before)
                        {
                            regular_all.push((
                                row_meta.reversal_checked_at,
                                confirmed_at,
                                row.creator.clone(),
                                row.bundle_id.clone(),
                                row.clone(),
                            ));
                        }
                    }
                }
            }

            regular_all.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
            });
            retries_all.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
            });

            let initial_regular = regular_all.len().min(REVERSAL_REGULAR_QUOTA);
            let retry_take = retries_all
                .len()
                .min(REVERSAL_CHECK_BATCH_LIMIT.saturating_sub(initial_regular));
            let regular_take = regular_all
                .len()
                .min(REVERSAL_CHECK_BATCH_LIMIT.saturating_sub(retry_take));

            let mut out: Vec<Correlation> = regular_all
                .into_iter()
                .take(regular_take)
                .map(|entry| entry.4)
                .collect();
            out.extend(
                retries_all
                    .into_iter()
                    .take(retry_take)
                    .map(|entry| entry.4),
            );
            Ok(out)
        }

        async fn mark_reversal_checked(
            &self,
            creator: &str,
            bundle_id: &str,
            checked_at: OffsetDateTime,
        ) -> Result<(), StoreError> {
            let key = (creator.to_owned(), bundle_id.to_owned());
            let mut rows = self.rows.lock().unwrap();
            if let Some(row) = rows.get_mut(&key) {
                if row.state == CorrelationState::Confirmed {
                    let mut meta = self.meta.lock().unwrap();
                    let entry = meta.entry(key).or_default();
                    entry.reversal_checked_at = Some(match entry.reversal_checked_at {
                        Some(prev) => prev.max(checked_at),
                        None => checked_at,
                    });
                    if entry
                        .reversal_failed_at
                        .is_none_or(|failed_at| failed_at < checked_at)
                    {
                        row.reversal_failures = 0;
                        entry.reversal_retry_after = None;
                        entry.reversal_failed_at = None;
                    }
                }
            }
            Ok(())
        }

        async fn mark_reversal_check_failed(
            &self,
            creator: &str,
            bundle_id: &str,
            failed_at: OffsetDateTime,
            retry_after: OffsetDateTime,
        ) -> Result<(), StoreError> {
            let key = (creator.to_owned(), bundle_id.to_owned());
            let mut rows = self.rows.lock().unwrap();
            if let Some(row) = rows.get_mut(&key) {
                if row.state == CorrelationState::Confirmed {
                    let mut meta = self.meta.lock().unwrap();
                    let entry = meta.entry(key).or_default();
                    if entry
                        .reversal_checked_at
                        .is_none_or(|checked_at| checked_at <= failed_at)
                    {
                        row.reversal_failures =
                            row.reversal_failures.saturating_add(1).min(1_000_000);
                        entry.reversal_failed_at = Some(match entry.reversal_failed_at {
                            Some(prev) => prev.max(failed_at),
                            None => failed_at,
                        });
                        entry.reversal_retry_after = Some(match entry.reversal_retry_after {
                            Some(prev) => prev.max(retry_after),
                            None => retry_after,
                        });
                    }
                }
            }
            Ok(())
        }

        async fn healthy(&self) -> bool {
            true
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const CREATOR: &str = "pubkycreator";

        fn new_row(bundle_id: &str) -> NewCorrelation {
            NewCorrelation {
                creator: CREATOR.to_owned(),
                bundle_id: bundle_id.to_owned(),
                lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
                reader: "pubkyreader".to_owned(),
                asset: "USD".to_owned(),
                amount_minor: 1999,
            }
        }

        async fn insert(store: &MemoryStore, bundle_id: &str) {
            assert_eq!(
                store.insert_new(new_row(bundle_id)).await.unwrap(),
                InsertOutcome::Inserted
            );
        }

        async fn mint(
            store: &MemoryStore,
            bundle_id: &str,
            processor: &str,
            session_id: &str,
            attempt: i32,
        ) -> bool {
            store
                .set_session(
                    CREATOR,
                    bundle_id,
                    processor,
                    session_id,
                    "https://checkout.test/session",
                    1000,
                    attempt,
                    None,
                )
                .await
                .unwrap()
        }

        async fn row(store: &MemoryStore, bundle_id: &str) -> Correlation {
            store.get(CREATOR, bundle_id).await.unwrap().unwrap()
        }

        async fn row_id(store: &MemoryStore, bundle_id: &str) -> Option<String> {
            row(store, bundle_id).await.session_id
        }

        async fn mint_for_origin(
            store: &MemoryStore,
            bundle_id: &str,
            session_id: &str,
            attempt: i32,
            return_origin: Option<&str>,
        ) -> bool {
            store
                .set_session(
                    CREATOR,
                    bundle_id,
                    "stripe",
                    session_id,
                    "https://checkout.test/session",
                    1000,
                    attempt,
                    return_origin,
                )
                .await
                .unwrap()
        }

        #[tokio::test]
        async fn a_bound_origin_refuses_writes_for_no_origin_or_another_origin() {
            const ORIGIN_A: &str = "https://a.test";
            const ORIGIN_B: &str = "https://b.test";
            let store = MemoryStore::default();
            insert(&store, "ORIGIN").await;
            assert!(mint_for_origin(&store, "ORIGIN", "cs_a", 1, Some(ORIGIN_A)).await);
            for attempt in [1, 2] {
                assert!(
                    !mint_for_origin(&store, "ORIGIN", "cs_none", attempt, None).await,
                    "a write naming no origin applied at attempt {attempt}"
                );
                assert!(
                    !mint_for_origin(&store, "ORIGIN", "cs_b", attempt, Some(ORIGIN_B)).await,
                    "a write naming another origin applied at attempt {attempt}"
                );
            }
            let bound = row(&store, "ORIGIN").await;
            assert_eq!(bound.session_id.as_deref(), Some("cs_a"));
            assert_eq!(bound.session_attempt, 1);
            assert_eq!(bound.return_origin.as_deref(), Some(ORIGIN_A));

            assert!(mint_for_origin(&store, "ORIGIN", "cs_a2", 2, Some(ORIGIN_A)).await);
            let rebound = row(&store, "ORIGIN").await;
            assert_eq!(rebound.session_id.as_deref(), Some("cs_a2"));
            assert_eq!(rebound.session_attempt, 2);
            assert_eq!(rebound.return_origin.as_deref(), Some(ORIGIN_A));
        }

        #[tokio::test]
        async fn set_session_never_moves_the_attempt_backwards() {
            let store = MemoryStore::default();
            insert(&store, "BACK").await;
            assert!(mint(&store, "BACK", "stripe", "cs_new", 2).await);
            assert!(!mint(&store, "BACK", "stripe", "cs_old", 1).await);
            let row = row(&store, "BACK").await;
            assert_eq!(row.session_id.as_deref(), Some("cs_new"));
            assert_eq!(row.session_attempt, 2);
            assert!(mint(&store, "BACK", "stripe", "cs_new", 2).await);
            assert_eq!(row_id(&store, "BACK").await, Some("cs_new".to_owned()));
        }

        #[tokio::test]
        async fn an_equal_attempt_never_replaces_a_different_session() {
            let store = MemoryStore::default();
            insert(&store, "EQUAL").await;
            assert!(mint(&store, "EQUAL", "stripe", "cs_first", 2).await);
            assert!(
                !mint(&store, "EQUAL", "stripe", "cs_second", 2).await,
                "a second session at the same attempt applied"
            );
            assert!(
                !mint_for_origin(&store, "EQUAL", "cs_origin", 2, Some("https://a.test")).await,
                "an origin-bound session at the same attempt applied"
            );
            let held = row(&store, "EQUAL").await;
            assert_eq!(held.session_id.as_deref(), Some("cs_first"));
            assert_eq!(held.return_origin, None);
            assert!(mint(&store, "EQUAL", "stripe", "cs_first", 2).await);

            insert(&store, "SKIPPED").await;
            store
                .skip_session_attempt(CREATOR, "SKIPPED", 2)
                .await
                .unwrap();
            assert!(mint(&store, "SKIPPED", "stripe", "cs_after_skip", 2).await);

            insert(&store, "HELD").await;
            assert!(mint(&store, "HELD", "stripe", "cs_held", 1).await);
            store
                .skip_session_attempt(CREATOR, "HELD", 2)
                .await
                .unwrap();
            assert!(
                !mint(&store, "HELD", "stripe", "cs_skipped", 2).await,
                "a session at a skipped attempt replaced the held session"
            );
            assert_eq!(row_id(&store, "HELD").await, Some("cs_held".to_owned()));
            assert!(mint(&store, "HELD", "stripe", "cs_next", 3).await);
        }

        #[tokio::test]
        async fn a_skipped_session_attempt_only_moves_forward_on_created_rows() {
            let store = MemoryStore::default();
            insert(&store, "SKIP1").await;
            store
                .skip_session_attempt(CREATOR, "SKIP1", 2)
                .await
                .unwrap();
            assert_eq!(row(&store, "SKIP1").await.session_attempt, 2);
            store
                .skip_session_attempt(CREATOR, "SKIP1", 1)
                .await
                .unwrap();
            assert_eq!(row(&store, "SKIP1").await.session_attempt, 2);
            assert!(mint(&store, "SKIP1", "stripe", "cs_skip", 3).await);
            assert_eq!(row(&store, "SKIP1").await.session_attempt, 3);

            insert(&store, "SKIP2").await;
            assert!(mint(&store, "SKIP2", "stripe", "cs_paid", 1).await);
            store
                .mark_paid(
                    CREATOR,
                    "SKIP2",
                    true,
                    Some("pi_paid"),
                    OffsetDateTime::now_utc(),
                )
                .await
                .unwrap();
            store
                .skip_session_attempt(CREATOR, "SKIP2", 5)
                .await
                .unwrap();
            assert_eq!(row(&store, "SKIP2").await.session_attempt, 1);

            store
                .skip_session_attempt(CREATOR, "NOSUCHROW", 1)
                .await
                .unwrap();
        }

        fn make_legacy(store: &MemoryStore, bundle_id: &str) {
            store
                .rows
                .lock()
                .unwrap()
                .get_mut(&(CREATOR.to_owned(), bundle_id.to_owned()))
                .unwrap()
                .processor = None;
        }

        fn assert_unchanged(before: &Correlation, after: &Correlation) {
            assert_eq!(format!("{before:?}"), format!("{after:?}"));
        }

        #[tokio::test]
        async fn set_session_guards_processor_binding_and_created_state() {
            let store = MemoryStore::default();
            for bundle in ["BOUND", "LEGACYPAYPAL", "PAID", "REMINT", "LEGACYSTRIPE"] {
                insert(&store, bundle).await;
            }

            assert!(mint(&store, "BOUND", "stripe", "cs_1", 1).await);
            let before = row(&store, "BOUND").await;
            assert!(!mint(&store, "BOUND", "paypal", "pp_1", 2).await);
            assert_unchanged(&before, &row(&store, "BOUND").await);

            assert!(mint(&store, "LEGACYPAYPAL", "stripe", "cs_legacy", 1).await);
            make_legacy(&store, "LEGACYPAYPAL");
            let before = row(&store, "LEGACYPAYPAL").await;
            assert!(!mint(&store, "LEGACYPAYPAL", "paypal", "pp_legacy", 2).await);
            assert_unchanged(&before, &row(&store, "LEGACYPAYPAL").await);

            assert!(mint(&store, "PAID", "stripe", "cs_paid", 1).await);
            store
                .mark_paid(CREATOR, "PAID", true, None, OffsetDateTime::now_utc())
                .await
                .unwrap();
            let before = row(&store, "PAID").await;
            assert!(!mint(&store, "PAID", "stripe", "cs_replacement", 2).await);
            assert_unchanged(&before, &row(&store, "PAID").await);

            assert!(mint(&store, "REMINT", "stripe", "cs_old", 1).await);
            assert!(mint(&store, "REMINT", "stripe", "cs_new", 2).await);
            let reminted = row(&store, "REMINT").await;
            assert_eq!(reminted.processor.as_deref(), Some("stripe"));
            assert_eq!(reminted.session_id.as_deref(), Some("cs_new"));

            assert!(mint(&store, "LEGACYSTRIPE", "stripe", "cs_legacy", 1).await);
            make_legacy(&store, "LEGACYSTRIPE");
            assert!(mint(&store, "LEGACYSTRIPE", "stripe", "cs_new", 2).await);
            let rebound = row(&store, "LEGACYSTRIPE").await;
            assert_eq!(rebound.processor.as_deref(), Some("stripe"));
            assert_eq!(rebound.session_id.as_deref(), Some("cs_new"));
        }

        #[tokio::test]
        async fn mark_confirmed_reports_whether_the_row_moved() {
            let store = MemoryStore::default();
            let now = OffsetDateTime::now_utc();
            for bundle in ["PROMOTE", "REVERSED"] {
                insert(&store, bundle).await;
                assert!(mint(&store, bundle, "stripe", "cs_1", 1).await);
                store
                    .mark_paid(CREATOR, bundle, true, None, now)
                    .await
                    .unwrap();
            }

            assert!(store.mark_confirmed(CREATOR, "PROMOTE", now).await.unwrap());
            assert!(!store.mark_confirmed(CREATOR, "PROMOTE", now).await.unwrap());
            assert_eq!(
                row(&store, "PROMOTE").await.state,
                CorrelationState::Confirmed
            );

            store.mark_reversed(CREATOR, "REVERSED", now).await.unwrap();
            assert!(!store
                .mark_confirmed(CREATOR, "REVERSED", now)
                .await
                .unwrap());
            assert_eq!(
                row(&store, "REVERSED").await.state,
                CorrelationState::Reversed
            );
            assert!(store.meta(CREATOR, "REVERSED").confirmed_at.is_none());
            assert!(!store.mark_confirmed(CREATOR, "MISSING", now).await.unwrap());
        }
    }
}

/// The Postgres store against a real database. Runs when
/// `FIAT_TEST_DATABASE_URL` is set (CI provides a Postgres service); rows
/// use a per-run creator so runs never interfere.
#[cfg(test)]
pub(crate) mod postgres_tests {
    use std::time::Duration;

    use super::*;

    /// Concurrent `CREATE ... IF NOT EXISTS` on a fresh database can race in
    /// Postgres, so the tests bootstrap the schema one at a time.
    static BOOTSTRAP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Serializes bulk open-poll Postgres tests that populate 200+ rows in the
    /// shared `fiat_test` database so they cannot push each other's rows across
    /// batch limits.
    pub(crate) static BULK_OPEN_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    async fn cleanup_bulk_test_rows(pool: &sqlx::PgPool) {
        sqlx::query(
            "DELETE FROM correlations WHERE creator LIKE 'pubkytest_open_%' \
             OR creator LIKE 'pubkytest_fair_%' \
             OR creator LIKE 'pubkytest_aged_%' \
             OR creator LIKE 'pubkytest_r23_%' \
             OR creator LIKE 'pubkytest_hbatch_%'",
        )
        .execute(pool)
        .await
        .unwrap();
    }

    /// The acquire timeout bounds runtime pool acquisition on a loaded
    /// machine. Tests that assert a pool timeout use `stores_with`.
    pub(crate) const TEST_CHECKOUT_POOL: CheckoutPool = CheckoutPool {
        connections: 4,
        acquire_timeout: Duration::from_secs(10),
    };

    pub(crate) async fn store() -> Option<PostgresStore> {
        stores().await.map(|stores| stores.main)
    }

    pub(crate) async fn stores() -> Option<PostgresStores> {
        stores_with(TEST_CHECKOUT_POOL).await
    }

    pub(crate) async fn stores_with(checkout: CheckoutPool) -> Option<PostgresStores> {
        let Ok(url) = std::env::var("FIAT_TEST_DATABASE_URL") else {
            eprintln!("FIAT_TEST_DATABASE_URL unset: skipping the Postgres store test");
            return None;
        };
        let _bootstrap = BOOTSTRAP.lock().await;
        // Connecting twice proves the schema bootstrap is idempotent.
        PostgresStore::connect(&url, checkout)
            .await
            .expect("first connect");
        Some(
            PostgresStore::connect(&url, checkout)
                .await
                .expect("second connect"),
        )
    }

    fn new_row(creator: &str, bundle_id: &str) -> NewCorrelation {
        NewCorrelation {
            creator: creator.to_owned(),
            bundle_id: bundle_id.to_owned(),
            lock_resource: format!("{creator}/pub/locks.app/usd.json"),
            reader: "pubkyreader".to_owned(),
            asset: "USD".to_owned(),
            amount_minor: 1999,
        }
    }

    async fn paid_row(store: &PostgresStore, creator: &str, bundle_id: &str, at: OffsetDateTime) {
        assert_eq!(
            store.insert_new(new_row(creator, bundle_id)).await.unwrap(),
            InsertOutcome::Inserted
        );
        assert!(store
            .set_session(
                creator,
                bundle_id,
                "stripe",
                "cs_1",
                "https://x",
                0,
                1,
                None
            )
            .await
            .unwrap());
        store
            .mark_paid(
                creator,
                bundle_id,
                true,
                Some(&format!("pi_{creator}_{bundle_id}")),
                at,
            )
            .await
            .unwrap();
    }

    async fn mint(
        store: &PostgresStore,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        attempt: i32,
    ) -> bool {
        store
            .set_session(
                creator,
                bundle_id,
                processor,
                session_id,
                "https://checkout.test/session",
                1000,
                attempt,
                None,
            )
            .await
            .unwrap()
    }

    async fn make_legacy(store: &PostgresStore, creator: &str, bundle_id: &str) {
        sqlx::query(
            "UPDATE correlations SET processor = NULL WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(creator)
        .bind(bundle_id)
        .execute(&store.pool)
        .await
        .unwrap();
    }

    fn assert_unchanged(before: &Correlation, after: &Correlation) {
        assert_eq!(format!("{before:?}"), format!("{after:?}"));
    }

    #[tokio::test]
    async fn checkout_pool_lazy_connect_survives_a_short_acquire_budget() {
        let Some(url) = std::env::var("FIAT_TEST_DATABASE_URL").ok() else {
            eprintln!("FIAT_TEST_DATABASE_URL unset: skipping the Postgres store test");
            return;
        };
        let _bootstrap = BOOTSTRAP.lock().await;
        let checkout = CheckoutPool {
            connections: 2,
            acquire_timeout: Duration::from_millis(1),
        };
        let stores = PostgresStore::connect(&url, checkout)
            .await
            .expect("lazy checkout pool must not open checkout TCP at boot");
        assert_eq!(stores.checkout.pool().size(), 0);
    }

    #[tokio::test]
    async fn checkout_pool_acquire_waits_then_times_out_at_runtime() {
        let Some(stores) = stores_with(CheckoutPool {
            connections: 1,
            acquire_timeout: Duration::from_millis(250),
        })
        .await
        else {
            return;
        };
        let held = stores
            .checkout
            .pool()
            .acquire()
            .await
            .expect("first checkout acquire succeeds");
        let started = std::time::Instant::now();
        let second =
            tokio::time::timeout(Duration::from_secs(2), stores.checkout.pool().acquire()).await;
        assert!(
            matches!(second, Ok(Err(sqlx::Error::PoolTimedOut)),),
            "second acquire must time out"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(200),
            "waited only {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "acquire must not exceed the test harness timeout"
        );
        drop(held);
    }

    #[tokio::test]
    async fn the_pools_split_the_shared_connection_budget() {
        let Some(stores) = stores().await else {
            return;
        };
        assert_eq!(
            stores.main.pool().options().get_max_connections(),
            STORE_POOL_SIZE - TEST_CHECKOUT_POOL.connections
        );
        assert_eq!(
            stores.checkout.pool().options().get_max_connections(),
            TEST_CHECKOUT_POOL.connections
        );
        assert_eq!(
            stores.checkout.pool().options().get_acquire_timeout(),
            TEST_CHECKOUT_POOL.acquire_timeout
        );
        let url = std::env::var("FIAT_TEST_DATABASE_URL").unwrap();
        for connections in [0, STORE_POOL_SIZE] {
            let refused = PostgresStore::connect(
                &url,
                CheckoutPool {
                    connections,
                    ..TEST_CHECKOUT_POOL
                },
            )
            .await;
            assert!(
                matches!(refused, Err(StoreError::Failed(_))),
                "{connections}"
            );
        }
    }

    #[tokio::test]
    async fn a_skipped_session_attempt_only_moves_forward_on_created_rows() {
        let Some(store) = store().await else {
            return;
        };
        let creator = format!(
            "pubkytest{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        store.insert_new(new_row(&creator, "SKIP1")).await.unwrap();
        store
            .skip_session_attempt(&creator, "SKIP1", 2)
            .await
            .unwrap();
        assert_eq!(
            store
                .get(&creator, "SKIP1")
                .await
                .unwrap()
                .unwrap()
                .session_attempt,
            2
        );
        store
            .skip_session_attempt(&creator, "SKIP1", 1)
            .await
            .unwrap();
        assert_eq!(
            store
                .get(&creator, "SKIP1")
                .await
                .unwrap()
                .unwrap()
                .session_attempt,
            2,
            "never backwards"
        );
        assert!(mint(&store, &creator, "SKIP1", "stripe", "cs_skip", 3).await);
        assert_eq!(
            store
                .get(&creator, "SKIP1")
                .await
                .unwrap()
                .unwrap()
                .session_attempt,
            3
        );

        paid_row(&store, &creator, "SKIP2", OffsetDateTime::now_utc()).await;
        let before = store.get(&creator, "SKIP2").await.unwrap().unwrap();
        store
            .skip_session_attempt(&creator, "SKIP2", 5)
            .await
            .unwrap();
        assert_unchanged(
            &before,
            &store.get(&creator, "SKIP2").await.unwrap().unwrap(),
        );

        store
            .skip_session_attempt(&creator, "NOSUCHROW", 1)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn reversal_columns_and_queries_round_trip() {
        let Some(store) = store().await else {
            return;
        };
        // Postgres keeps microseconds; truncate so round-trips compare equal.
        let now = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
            .unwrap();
        let creator = format!(
            "pubkytest{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let mine = |rows: Vec<Correlation>| -> Vec<String> {
            rows.into_iter()
                .filter(|row| row.creator == creator)
                .map(|row| row.bundle_id)
                .collect()
        };
        let hour = Duration::from_secs(3600);
        let day = Duration::from_secs(86_400);

        // Reversed before confirmation.
        paid_row(&store, &creator, "EARLY", now).await;
        assert_eq!(
            store.mark_reversed(&creator, "EARLY", now).await.unwrap(),
            ReversalOutcome::Reversed
        );
        assert_eq!(
            store.mark_reversed(&creator, "EARLY", now).await.unwrap(),
            ReversalOutcome::Unchanged
        );

        // Confirmed: the confirmation counts as the first check.
        paid_row(&store, &creator, "LATE", now).await;
        assert!(store.mark_confirmed(&creator, "LATE", now).await.unwrap());
        assert!(mine(
            store
                .confirmed_due_for_reversal_check(now - day, now - Duration::from_secs(1), now)
                .await
                .unwrap()
        )
        .is_empty());
        assert!(mine(
            store
                .confirmed_due_for_reversal_check(now - day, now - hour, now)
                .await
                .unwrap()
        )
        .is_empty());
        let later = now + hour;
        assert_eq!(
            mine(
                store
                    .confirmed_due_for_reversal_check(later - day, later - hour, later)
                    .await
                    .unwrap()
            ),
            vec!["LATE".to_owned()]
        );
        // Outside the watch window it is no longer listed.
        assert!(mine(
            store
                .confirmed_due_for_reversal_check(now + Duration::from_secs(1), later - hour, later)
                .await
                .unwrap()
        )
        .is_empty());

        store
            .mark_reversal_checked(&creator, "LATE", later)
            .await
            .unwrap();
        assert!(mine(
            store
                .confirmed_due_for_reversal_check(
                    later - day,
                    later - Duration::from_secs(1),
                    later
                )
                .await
                .unwrap()
        )
        .is_empty());
        assert_eq!(
            mine(
                store
                    .confirmed_due_for_reversal_check(later - day, later + hour, later + hour)
                    .await
                    .unwrap()
            ),
            vec!["LATE".to_owned()]
        );

        // Reversed after confirmation, recorded as such, and off the watch.
        assert_eq!(
            store.mark_reversed(&creator, "LATE", later).await.unwrap(),
            ReversalOutcome::ReversedAfterConfirm
        );
        assert_eq!(
            store.get(&creator, "LATE").await.unwrap().unwrap().state,
            CorrelationState::Reversed
        );
        assert!(mine(
            store
                .confirmed_due_for_reversal_check(later - day, later + day, later + day)
                .await
                .unwrap()
        )
        .is_empty());
        assert_eq!(
            store
                .find_by_payment_intent(&format!("pi_{creator}_LATE"))
                .await
                .unwrap()
                .unwrap()
                .bundle_id,
            "LATE"
        );
    }

    #[tokio::test]
    async fn set_session_guards_processor_binding_and_created_state() {
        let Some(store) = store().await else {
            return;
        };
        let creator = format!(
            "pubkytest{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        for bundle in ["BOUND", "LEGACYPAYPAL", "PAID", "REMINT", "LEGACYSTRIPE"] {
            assert_eq!(
                store.insert_new(new_row(&creator, bundle)).await.unwrap(),
                InsertOutcome::Inserted
            );
        }
        let row = |bundle| {
            let store = &store;
            let creator = &creator;
            async move { store.get(creator, bundle).await.unwrap().unwrap() }
        };

        assert!(mint(&store, &creator, "BOUND", "stripe", "cs_1", 1).await);
        let before = row("BOUND").await;
        assert!(!mint(&store, &creator, "BOUND", "paypal", "pp_1", 2).await);
        assert_unchanged(&before, &row("BOUND").await);

        assert!(mint(&store, &creator, "LEGACYPAYPAL", "stripe", "cs_legacy", 1).await);
        make_legacy(&store, &creator, "LEGACYPAYPAL").await;
        let before = row("LEGACYPAYPAL").await;
        assert!(!mint(&store, &creator, "LEGACYPAYPAL", "paypal", "pp_legacy", 2).await);
        assert_unchanged(&before, &row("LEGACYPAYPAL").await);

        assert!(mint(&store, &creator, "PAID", "stripe", "cs_paid", 1).await);
        store
            .mark_paid(&creator, "PAID", true, None, OffsetDateTime::now_utc())
            .await
            .unwrap();
        let before = row("PAID").await;
        assert!(!mint(&store, &creator, "PAID", "stripe", "cs_replacement", 2).await);
        assert_unchanged(&before, &row("PAID").await);

        assert!(mint(&store, &creator, "REMINT", "stripe", "cs_old", 1).await);
        assert!(mint(&store, &creator, "REMINT", "stripe", "cs_new", 2).await);
        let reminted = row("REMINT").await;
        assert_eq!(reminted.processor.as_deref(), Some("stripe"));
        assert_eq!(reminted.session_id.as_deref(), Some("cs_new"));

        assert!(mint(&store, &creator, "LEGACYSTRIPE", "stripe", "cs_legacy", 1).await);
        make_legacy(&store, &creator, "LEGACYSTRIPE").await;
        assert!(mint(&store, &creator, "LEGACYSTRIPE", "stripe", "cs_new", 2).await);
        let rebound = row("LEGACYSTRIPE").await;
        assert_eq!(rebound.processor.as_deref(), Some("stripe"));
        assert_eq!(rebound.session_id.as_deref(), Some("cs_new"));
    }

    #[tokio::test]
    async fn mark_confirmed_reports_whether_the_row_moved() {
        let Some(store) = store().await else {
            return;
        };
        let now = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
            .unwrap();
        let creator = format!(
            "pubkytest{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        paid_row(&store, &creator, "PROMOTE", now).await;
        paid_row(&store, &creator, "REVERSED", now).await;

        assert!(store
            .mark_confirmed(&creator, "PROMOTE", now)
            .await
            .unwrap());
        assert!(!store
            .mark_confirmed(&creator, "PROMOTE", now)
            .await
            .unwrap());
        assert_eq!(
            store.get(&creator, "PROMOTE").await.unwrap().unwrap().state,
            CorrelationState::Confirmed
        );

        store
            .mark_reversed(&creator, "REVERSED", now)
            .await
            .unwrap();
        assert!(!store
            .mark_confirmed(&creator, "REVERSED", now)
            .await
            .unwrap());
        assert_eq!(
            store
                .get(&creator, "REVERSED")
                .await
                .unwrap()
                .unwrap()
                .state,
            CorrelationState::Reversed
        );
        assert!(!store
            .mark_confirmed(&creator, "MISSING", now)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn forgotten_webhook_events_are_processed_again() {
        let Some(store) = store().await else {
            return;
        };
        let event_id = format!(
            "evt_test_{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        assert!(store
            .record_webhook_event(&event_id, "charge.refunded")
            .await
            .unwrap());
        assert!(!store
            .record_webhook_event(&event_id, "charge.refunded")
            .await
            .unwrap());
        store.forget_webhook_event(&event_id).await.unwrap();
        assert!(store
            .record_webhook_event(&event_id, "charge.refunded")
            .await
            .unwrap());
    }

    async fn mint_for_origin(
        store: &PostgresStore,
        creator: &str,
        session_id: &str,
        attempt: i32,
        return_origin: Option<&str>,
    ) -> bool {
        store
            .set_session(
                creator,
                "ORIGIN",
                "stripe",
                session_id,
                "https://checkout.test/session",
                1000,
                attempt,
                return_origin,
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_bound_origin_refuses_writes_for_no_origin_or_another_origin() {
        const ORIGIN_A: &str = "https://a.test";
        const ORIGIN_B: &str = "https://b.test";
        let Some(store) = store().await else {
            return;
        };
        let creator = format!(
            "pubkytest{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        store.insert_new(new_row(&creator, "ORIGIN")).await.unwrap();
        assert!(mint_for_origin(&store, &creator, "cs_a", 1, Some(ORIGIN_A)).await);
        for attempt in [1, 2] {
            assert!(
                !mint_for_origin(&store, &creator, "cs_none", attempt, None).await,
                "a write naming no origin applied at attempt {attempt}"
            );
            assert!(
                !mint_for_origin(&store, &creator, "cs_b", attempt, Some(ORIGIN_B)).await,
                "a write naming another origin applied at attempt {attempt}"
            );
        }
        let bound = store.get(&creator, "ORIGIN").await.unwrap().unwrap();
        assert_eq!(bound.session_id.as_deref(), Some("cs_a"));
        assert_eq!(bound.session_attempt, 1);
        assert_eq!(bound.return_origin.as_deref(), Some(ORIGIN_A));

        assert!(mint_for_origin(&store, &creator, "cs_a2", 2, Some(ORIGIN_A)).await);
        let rebound = store.get(&creator, "ORIGIN").await.unwrap().unwrap();
        assert_eq!(rebound.session_id.as_deref(), Some("cs_a2"));
        assert_eq!(rebound.session_attempt, 2);
        assert_eq!(rebound.return_origin.as_deref(), Some(ORIGIN_A));
    }

    #[tokio::test]
    async fn set_session_never_moves_the_attempt_backwards() {
        let Some(store) = store().await else {
            return;
        };
        let creator = format!(
            "pubkytest{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        store.insert_new(new_row(&creator, "BACK")).await.unwrap();
        assert!(mint(&store, &creator, "BACK", "stripe", "cs_new", 2).await);
        let older = mint(&store, &creator, "BACK", "stripe", "cs_old", 1).await;
        let row = store.get(&creator, "BACK").await.unwrap().unwrap();
        assert!(
            !older,
            "attempt 1 replaced attempt 2: row is {:?} at attempt {}",
            row.session_id, row.session_attempt
        );
        assert_eq!(row.session_id.as_deref(), Some("cs_new"));
        assert_eq!(row.session_attempt, 2);
        assert!(
            mint(&store, &creator, "BACK", "stripe", "cs_new", 2).await,
            "re-persisting the same attempt stays allowed"
        );
    }

    #[tokio::test]
    async fn an_equal_attempt_never_replaces_a_different_session() {
        let Some(store) = store().await else {
            return;
        };
        let creator = format!(
            "pubkytest{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        for bundle in ["EQUAL", "SKIPPED", "HELD"] {
            store.insert_new(new_row(&creator, bundle)).await.unwrap();
        }
        assert!(mint(&store, &creator, "EQUAL", "stripe", "cs_first", 2).await);
        assert!(
            !mint(&store, &creator, "EQUAL", "stripe", "cs_second", 2).await,
            "a second session at the same attempt applied"
        );
        let origin_write = store
            .set_session(
                &creator,
                "EQUAL",
                "stripe",
                "cs_origin",
                "https://checkout.test/session",
                1000,
                2,
                Some("https://a.test"),
            )
            .await
            .unwrap();
        assert!(
            !origin_write,
            "an origin-bound session at the same attempt applied"
        );
        let held = store.get(&creator, "EQUAL").await.unwrap().unwrap();
        assert_eq!(held.session_id.as_deref(), Some("cs_first"));
        assert_eq!(held.return_origin, None);
        assert!(mint(&store, &creator, "EQUAL", "stripe", "cs_first", 2).await);

        store
            .skip_session_attempt(&creator, "SKIPPED", 2)
            .await
            .unwrap();
        assert!(mint(&store, &creator, "SKIPPED", "stripe", "cs_after_skip", 2).await);

        assert!(mint(&store, &creator, "HELD", "stripe", "cs_held", 1).await);
        store
            .skip_session_attempt(&creator, "HELD", 2)
            .await
            .unwrap();
        assert!(
            !mint(&store, &creator, "HELD", "stripe", "cs_skipped", 2).await,
            "a session at a skipped attempt replaced the held session"
        );
        assert_eq!(
            store
                .get(&creator, "HELD")
                .await
                .unwrap()
                .unwrap()
                .session_id
                .as_deref(),
            Some("cs_held")
        );
        assert!(mint(&store, &creator, "HELD", "stripe", "cs_next", 3).await);
    }

    #[tokio::test]
    async fn open_fiat_correlations_excludes_expired_and_round_robins_postgres() {
        let _bulk = BULK_OPEN_TEST_LOCK.lock().await;
        let Some(store) = store().await else {
            return;
        };
        cleanup_bulk_test_rows(&store.pool).await;
        let creator = format!(
            "pubkytest_open_{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        // Far-future anchor isolates this test from rows created by concurrent
        // Postgres tests in the same database.
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let expired_cutoff = (base - Duration::from_secs(24 * 3600)).unix_timestamp();
        let legacy_cutoff = base - Duration::from_secs(48 * 3600);

        // 205 abandoned checkouts whose expiry passed well before the grace cutoff.
        for idx in 0..205 {
            let bundle = format!("ABANDONED_{idx:03}");
            store.insert_new(new_row(&creator, &bundle)).await.unwrap();
            assert!(store
                .set_session(
                    &creator,
                    &bundle,
                    "stripe",
                    &format!("cs_old_{idx}"),
                    "https://checkout.test/old",
                    expired_cutoff - 3600,
                    1,
                    None,
                )
                .await
                .unwrap());
        }

        // 210 live checkouts plus 1 paid row whose checkout_expires_at is ancient.
        for idx in 0..210 {
            let bundle = format!("LIVE_{idx:03}");
            store.insert_new(new_row(&creator, &bundle)).await.unwrap();
            assert!(store
                .set_session(
                    &creator,
                    &bundle,
                    "stripe",
                    &format!("cs_live_{idx}"),
                    "https://checkout.test/live",
                    base.unix_timestamp() + 3600,
                    1,
                    None,
                )
                .await
                .unwrap());
        }
        store
            .insert_new(new_row(&creator, "PAID_EXPIRED"))
            .await
            .unwrap();
        assert!(store
            .set_session(
                &creator,
                "PAID_EXPIRED",
                "stripe",
                "cs_paid_old",
                "https://checkout.test/paid",
                expired_cutoff - 7200,
                1,
                None,
            )
            .await
            .unwrap());
        store
            .mark_paid(&creator, "PAID_EXPIRED", true, Some("pi_paid_old"), base)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE correlations SET created_at = $3 WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind("PAID_EXPIRED")
        .bind(OffsetDateTime::from_unix_timestamp(86_400).unwrap())
        .execute(&store.pool)
        .await
        .unwrap();

        let batch1 = store
            .open_fiat_correlations(expired_cutoff, legacy_cutoff)
            .await
            .unwrap();
        let batch1_mine: Vec<Correlation> = batch1
            .into_iter()
            .filter(|row| row.creator == creator)
            .collect();
        assert!(
            batch1_mine
                .iter()
                .all(|row| !row.bundle_id.starts_with("ABANDONED_")),
            "expired abandoned checkouts must not enter active open_fiat_correlations"
        );
        assert!(
            batch1_mine
                .iter()
                .any(|row| row.bundle_id == "PAID_EXPIRED"),
            "paid row must be prioritized even with expired checkout_expires_at"
        );
        assert!(
            batch1_mine.len() <= OPEN_POLL_BATCH_LIMIT,
            "batch must respect OPEN_POLL_BATCH_LIMIT"
        );

        // Advance last_polled_at for every returned row and verify round-robin
        // covers the remaining live checkouts on the next pass.
        for row in &batch1_mine {
            store
                .mark_open_polled(
                    &creator,
                    &row.bundle_id,
                    row.session_id.as_deref().unwrap(),
                    row.state,
                    base,
                    row.state == CorrelationState::Created,
                )
                .await
                .unwrap();
        }
        let batch2 = store
            .open_fiat_correlations(expired_cutoff, legacy_cutoff)
            .await
            .unwrap();
        let batch2_mine: Vec<String> = batch2
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        let mut seen: std::collections::HashSet<String> =
            batch1_mine.into_iter().map(|row| row.bundle_id).collect();
        seen.extend(batch2_mine);
        for idx in 0..210 {
            let bundle = format!("LIVE_{idx:03}");
            assert!(
                seen.contains(&bundle),
                "live checkout {bundle} was starved across two poll batches"
            );
        }

        // Re-minting a session clears last_polled_at so the refreshed checkout
        // returns to the front of the queue.
        let remint_target = "LIVE_000";
        let advanced_poll = base + Duration::from_secs(60);
        store
            .mark_open_polled(
                &creator,
                remint_target,
                "cs_live_0",
                CorrelationState::Created,
                advanced_poll,
                true,
            )
            .await
            .unwrap();
        let before_remint_polled: Option<OffsetDateTime> = sqlx::query_scalar(
            "SELECT last_polled_at FROM correlations WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind(remint_target)
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            before_remint_polled,
            Some(advanced_poll),
            "mark_open_polled must advance last_polled_at for matching session_id before remint"
        );
        assert!(store
            .set_session(
                &creator,
                remint_target,
                "stripe",
                "cs_live_0_r2",
                "https://checkout.test/live-r2",
                base.unix_timestamp() + 7200,
                2,
                None,
            )
            .await
            .unwrap());
        let after_remint_polled: Option<OffsetDateTime> = sqlx::query_scalar(
            "SELECT last_polled_at FROM correlations WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind(remint_target)
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            after_remint_polled, None,
            "re-minting via set_session must clear last_polled_at to NULL"
        );
        let after_remint = store
            .open_fiat_correlations(expired_cutoff, legacy_cutoff)
            .await
            .unwrap();
        assert!(
            after_remint
                .iter()
                .any(|row| row.creator == creator && row.bundle_id == remint_target),
            "re-minted session must reset last_polled_at and be polled immediately"
        );

        sqlx::query("DELETE FROM correlations WHERE creator = $1")
            .bind(&creator)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn paid_rows_cannot_starve_created_checkouts_postgres() {
        let _bulk = BULK_OPEN_TEST_LOCK.lock().await;
        let Some(store) = store().await else {
            return;
        };
        cleanup_bulk_test_rows(&store.pool).await;
        let creator = format!(
            "pubkytest_fair_{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let expired_cutoff = (base - Duration::from_secs(24 * 3600)).unix_timestamp();
        let legacy_cutoff = base - Duration::from_secs(48 * 3600);

        // 200 persistent paid rows (e.g. amount_matched = false or failing provider).
        // Anchor created_at to an early timestamp so leftover paid rows from other
        // tests in the shared fiat_test DB cannot sort ahead of this batch.
        let early_created = OffsetDateTime::from_unix_timestamp(86_400).unwrap();
        for idx in 0..200 {
            let bundle = format!("STUCK_PAID_{idx:03}");
            store.insert_new(new_row(&creator, &bundle)).await.unwrap();
            assert!(store
                .set_session(
                    &creator,
                    &bundle,
                    "stripe",
                    &format!("cs_stuck_{idx}"),
                    "https://checkout.test/stuck",
                    base.unix_timestamp() + 3600,
                    1,
                    None,
                )
                .await
                .unwrap());
            store
                .mark_paid(&creator, &bundle, false, Some("pi_stuck"), base)
                .await
                .unwrap();
        }
        sqlx::query(
            "UPDATE correlations SET created_at = $2 WHERE creator = $1 AND state = 'paid'",
        )
        .bind(&creator)
        .bind(early_created)
        .execute(&store.pool)
        .await
        .unwrap();

        // 5 live created checkouts.
        for idx in 0..5 {
            let bundle = format!("LIVE_CREATED_{idx:03}");
            store.insert_new(new_row(&creator, &bundle)).await.unwrap();
            assert!(store
                .set_session(
                    &creator,
                    &bundle,
                    "stripe",
                    &format!("cs_created_{idx}"),
                    "https://checkout.test/created",
                    base.unix_timestamp() + 3600,
                    1,
                    None,
                )
                .await
                .unwrap());
        }

        let batch = store
            .open_fiat_correlations(expired_cutoff, legacy_cutoff)
            .await
            .unwrap();
        let mine: Vec<Correlation> = batch
            .into_iter()
            .filter(|row| row.creator == creator)
            .collect();
        let created_count = mine
            .iter()
            .filter(|row| row.state == CorrelationState::Created)
            .count();
        let paid_count = mine
            .iter()
            .filter(|row| row.state == CorrelationState::Paid)
            .count();
        assert_eq!(
            created_count, 5,
            "all 5 live created checkouts must be included despite 200 persistent paid rows"
        );
        assert!(
            paid_count >= OPEN_POLL_PAID_QUOTA,
            "unused created quota should spill back to paid rows"
        );
        assert!(mine.len() <= OPEN_POLL_BATCH_LIMIT);

        sqlx::query("DELETE FROM correlations WHERE creator = $1")
            .bind(&creator)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn aged_unverified_created_and_legacy_rows_reconcile_until_verified_unpaid_postgres() {
        let _bulk = BULK_OPEN_TEST_LOCK.lock().await;
        let Some(store) = store().await else {
            return;
        };
        cleanup_bulk_test_rows(&store.pool).await;
        let creator = format!(
            "pubkytest_aged_{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let now = base + Duration::from_secs(49 * 3600);
        let window = crate::worker::open_poll_window(now);

        // Row 1: expired checkout past 24h grace, never verified unpaid after grace.
        let exp_unix = (base + Duration::from_secs(3600)).unix_timestamp();
        store
            .insert_new(new_row(&creator, "EXPIRED_UNVERIFIED"))
            .await
            .unwrap();
        assert!(store
            .set_session(
                &creator,
                "EXPIRED_UNVERIFIED",
                "stripe",
                "cs_exp_1",
                "https://checkout.test/exp",
                exp_unix,
                1,
                None,
            )
            .await
            .unwrap());

        // Row 2: legacy row with checkout_expires_at IS NULL created 49h ago.
        store
            .insert_new(new_row(&creator, "LEGACY_NULL_EXP"))
            .await
            .unwrap();
        assert!(store
            .set_session(
                &creator,
                "LEGACY_NULL_EXP",
                "stripe",
                "cs_leg_1",
                "https://checkout.test/leg",
                exp_unix,
                1,
                None,
            )
            .await
            .unwrap());
        sqlx::query(
            "UPDATE correlations SET checkout_expires_at = NULL, created_at = $3 \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind("LEGACY_NULL_EXP")
        .bind(base)
        .execute(&store.pool)
        .await
        .unwrap();

        // Neither row appears in the active open-poll pool.
        let active = store
            .open_fiat_correlations(window.expired_before_unix, window.legacy_created_after)
            .await
            .unwrap();
        assert!(
            active.iter().all(|row| row.creator != creator),
            "aged rows must not occupy active open-poll slots"
        );

        // Both rows appear in the aged reconciliation tail because unpaid_verified_at is NULL.
        let aged1: Vec<String> = store
            .aged_unverified_created_correlations(window)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert!(aged1.contains(&"EXPIRED_UNVERIFIED".to_owned()));
        assert!(aged1.contains(&"LEGACY_NULL_EXP".to_owned()));

        // Recording an Unavailable poll (verified_unpaid = false) paces retries by 12h
        // instead of retiring or hammering every 60s.
        store
            .mark_open_polled(
                &creator,
                "EXPIRED_UNVERIFIED",
                "cs_exp_1",
                CorrelationState::Created,
                now,
                false,
            )
            .await
            .unwrap();
        store
            .mark_open_polled(
                &creator,
                "LEGACY_NULL_EXP",
                "cs_leg_1",
                CorrelationState::Created,
                now,
                false,
            )
            .await
            .unwrap();
        let shortly_after = crate::worker::open_poll_window(now + Duration::from_secs(60));
        let aged_60s: Vec<String> = store
            .aged_unverified_created_correlations(shortly_after)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert!(
            aged_60s.is_empty(),
            "aged rows must wait AGED_OPEN_RECHECK_INTERVAL after Unavailable"
        );

        // 12 hours later, both rows return for reconciliation.
        let retry_time = now + crate::worker::AGED_OPEN_RECHECK_INTERVAL;
        let retry_window = crate::worker::open_poll_window(retry_time);
        let aged_12h: Vec<String> = store
            .aged_unverified_created_correlations(retry_window)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert!(aged_12h.contains(&"EXPIRED_UNVERIFIED".to_owned()));
        assert!(aged_12h.contains(&"LEGACY_NULL_EXP".to_owned()));

        // Once verified terminally unpaid after grace, both rows retire permanently.
        store
            .mark_open_polled(
                &creator,
                "EXPIRED_UNVERIFIED",
                "cs_exp_1",
                CorrelationState::Created,
                retry_time,
                true,
            )
            .await
            .unwrap();
        store
            .mark_open_polled(
                &creator,
                "LEGACY_NULL_EXP",
                "cs_leg_1",
                CorrelationState::Created,
                retry_time,
                true,
            )
            .await
            .unwrap();
        let day_later = crate::worker::open_poll_window(retry_time + Duration::from_secs(86_400));
        let after_verify: Vec<String> = store
            .aged_unverified_created_correlations(day_later)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert!(
            after_verify.is_empty(),
            "verified-unpaid rows must stay retired"
        );

        sqlx::query("DELETE FROM correlations WHERE creator = $1")
            .bind(&creator)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn stale_open_poll_guard_and_monotonic_retry_after_postgres() {
        let Some(store) = store().await else {
            return;
        };
        let creator = format!(
            "pubkytest_guards_{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let now = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
            .unwrap();

        // S6-F3: stale mark_open_polled for attempt 1 must not clobber attempt 2's NULL reset.
        store
            .insert_new(new_row(&creator, "REMINT_GUARD"))
            .await
            .unwrap();
        assert!(store
            .set_session(
                &creator,
                "REMINT_GUARD",
                "stripe",
                "cs_attempt_1",
                "https://checkout.test/1",
                now.unix_timestamp() + 3600,
                1,
                None,
            )
            .await
            .unwrap());
        assert!(store
            .set_session(
                &creator,
                "REMINT_GUARD",
                "stripe",
                "cs_attempt_2",
                "https://checkout.test/2",
                now.unix_timestamp() + 7200,
                2,
                None,
            )
            .await
            .unwrap());
        store
            .mark_open_polled(
                &creator,
                "REMINT_GUARD",
                "cs_attempt_1",
                CorrelationState::Created,
                now,
                true,
            )
            .await
            .unwrap();
        let (polled, verified): (Option<OffsetDateTime>, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT last_polled_at, unpaid_verified_at FROM correlations \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind("REMINT_GUARD")
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(polled, None, "stale session_id must not set last_polled_at");
        assert_eq!(
            verified, None,
            "stale session_id must not set unpaid_verified_at"
        );

        let poll_after_insert = now + Duration::from_secs(5);
        store
            .mark_open_polled(
                &creator,
                "REMINT_GUARD",
                "cs_attempt_2",
                CorrelationState::Created,
                poll_after_insert,
                true,
            )
            .await
            .unwrap();
        let (polled2, verified2): (Option<OffsetDateTime>, Option<OffsetDateTime>) =
            sqlx::query_as(
                "SELECT last_polled_at, unpaid_verified_at FROM correlations \
                 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(&creator)
            .bind("REMINT_GUARD")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(polled2, Some(poll_after_insert));
        assert_eq!(verified2, Some(poll_after_insert));

        // S6-R2-2: stale Created poll completion must not overwrite mark_paid's last_polled_at = NULL.
        store
            .insert_new(new_row(&creator, "STATE_GUARD"))
            .await
            .unwrap();
        assert!(store
            .set_session(
                &creator,
                "STATE_GUARD",
                "stripe",
                "cs_state_1",
                "https://checkout.test/state",
                now.unix_timestamp() + 3600,
                1,
                None,
            )
            .await
            .unwrap());
        store
            .mark_paid(&creator, "STATE_GUARD", true, Some("pi_state_1"), now)
            .await
            .unwrap();
        store
            .mark_open_polled(
                &creator,
                "STATE_GUARD",
                "cs_state_1",
                CorrelationState::Created,
                poll_after_insert,
                true,
            )
            .await
            .unwrap();
        let (state_polled, state_verified): (Option<OffsetDateTime>, Option<OffsetDateTime>) =
            sqlx::query_as(
                "SELECT last_polled_at, unpaid_verified_at FROM correlations \
                 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(&creator)
            .bind("STATE_GUARD")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(
            state_polled, None,
            "stale Created poll must not clobber mark_paid's last_polled_at = NULL reset"
        );
        assert_eq!(state_verified, None);

        // S6-F6 & S6-R2-5: monotonic retry_after and stale mark_reversal_checked guard.
        paid_row(&store, &creator, "MONO_RETRY", now).await;
        assert!(store
            .mark_confirmed(&creator, "MONO_RETRY", now)
            .await
            .unwrap());
        let failed_at_t1 = now + Duration::from_secs(60);
        let later_retry = failed_at_t1 + Duration::from_secs(480);
        let earlier_retry = now + Duration::from_secs(120);
        store
            .mark_reversal_check_failed(&creator, "MONO_RETRY", failed_at_t1, later_retry)
            .await
            .unwrap();
        store
            .mark_reversal_check_failed(&creator, "MONO_RETRY", now, earlier_retry)
            .await
            .unwrap();
        // Stale clean check from T0 < failed_at_t1 must not wipe the newer backoff.
        store
            .mark_reversal_checked(&creator, "MONO_RETRY", now)
            .await
            .unwrap();
        let (stored_failures, stored_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind("MONO_RETRY")
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            stored_retry,
            Some(later_retry),
            "earlier retry_after or stale clean check must never wipe a newer backoff deadline"
        );
        assert_eq!(stored_failures, 2);

        // Exact timestamp tie (checked_at == failed_at_t1) keeps failure state.
        store
            .mark_reversal_checked(&creator, "MONO_RETRY", failed_at_t1)
            .await
            .unwrap();
        let (tie_failures, tie_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind("MONO_RETRY")
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            tie_failures, 2,
            "exact timestamp tie must preserve failure backoff"
        );
        assert_eq!(tie_retry, Some(later_retry));

        // A strictly newer clean check (T2 > failed_at_t1) clears failures and retry_after.
        store
            .mark_reversal_checked(&creator, "MONO_RETRY", later_retry)
            .await
            .unwrap();
        let (cleared_failures, cleared_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind("MONO_RETRY")
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(cleared_failures, 0);
        assert_eq!(cleared_retry, None);

        // Reverse-order stale failure (failed_at < reversal_checked_at) must be ignored.
        store
            .mark_reversal_check_failed(
                &creator,
                "MONO_RETRY",
                later_retry - Duration::from_secs(1),
                later_retry + Duration::from_secs(600),
            )
            .await
            .unwrap();
        let (stale_fail_count, stale_fail_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind("MONO_RETRY")
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            stale_fail_count, 0,
            "stale failure older than reversal_checked_at must be ignored"
        );
        assert_eq!(stale_fail_retry, None);

        // Reverse-order exact tie (failed_at == reversal_checked_at) records the failure.
        let tie_retry_after = later_retry + Duration::from_secs(60);
        store
            .mark_reversal_check_failed(&creator, "MONO_RETRY", later_retry, tie_retry_after)
            .await
            .unwrap();
        let (tie_fail_count, tie_fail_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind("MONO_RETRY")
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(tie_fail_count, 1);
        assert_eq!(tie_fail_retry, Some(tie_retry_after));

        sqlx::query("DELETE FROM correlations WHERE creator = $1")
            .bind(&creator)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn reversal_watch_backoff_and_healthy_priority_postgres() {
        let Some(store) = store().await else {
            return;
        };
        let creator = format!(
            "pubkytest_rev_{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let window = Duration::from_secs(180 * 86_400);
        let interval = Duration::from_secs(12 * 3600);

        // Create REVERSAL_CHECK_BATCH_LIMIT + 5 failing rows + 1 healthy row.
        for idx in 0..(REVERSAL_CHECK_BATCH_LIMIT + 5) {
            let bundle = format!("FAIL_{idx:03}");
            paid_row(&store, &creator, &bundle, base).await;
            assert!(store.mark_confirmed(&creator, &bundle, base).await.unwrap());
        }
        paid_row(&store, &creator, "HEALTHY", base + Duration::from_secs(1)).await;
        assert!(store
            .mark_confirmed(&creator, "HEALTHY", base + Duration::from_secs(1))
            .await
            .unwrap());

        let due_at = base + interval + Duration::from_secs(10);
        let first_batch = store
            .confirmed_due_for_reversal_check(due_at - window, due_at - interval, due_at)
            .await
            .unwrap();
        assert_eq!(first_batch.len(), REVERSAL_CHECK_BATCH_LIMIT);
        for row in &first_batch {
            assert_eq!(row.reversal_failures, 0);
            store
                .mark_reversal_check_failed(
                    &row.creator,
                    &row.bundle_id,
                    due_at,
                    due_at + Duration::from_secs(120),
                )
                .await
                .unwrap();
        }
        assert_eq!(
            store
                .get(&creator, &first_batch[0].bundle_id)
                .await
                .unwrap()
                .unwrap()
                .reversal_failures,
            1
        );

        // 60s later, backed-off failing rows are skipped and HEALTHY is returned.
        let next_tick = due_at + Duration::from_secs(60);
        let second_batch = store
            .confirmed_due_for_reversal_check(next_tick - window, next_tick - interval, next_tick)
            .await
            .unwrap();
        let second_ids: Vec<String> = second_batch
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert!(
            second_ids.iter().any(|id| id == "HEALTHY"),
            "backed-off failing rows must not starve HEALTHY"
        );
        assert!(
            !second_ids.contains(&first_batch[0].bundle_id),
            "backed-off row must not retry before reversal_retry_after"
        );

        // Once backoff expires, the failed row becomes due again; marking it
        // checked clears reversal_failures and reversal_retry_after.
        let retry_time = due_at + Duration::from_secs(120);
        let retry_batch = store
            .confirmed_due_for_reversal_check(
                retry_time - window,
                retry_time - interval,
                retry_time,
            )
            .await
            .unwrap();
        let failed_id = &first_batch[0].bundle_id;
        assert!(
            retry_batch
                .iter()
                .any(|row| row.creator == creator && &row.bundle_id == failed_id),
            "row must become due once reversal_retry_after elapses"
        );
        store
            .mark_reversal_checked(&creator, failed_id, retry_time)
            .await
            .unwrap();
        let recovered = store.get(&creator, failed_id).await.unwrap().unwrap();
        assert_eq!(recovered.reversal_failures, 0);

        sqlx::query("DELETE FROM correlations WHERE creator = $1")
            .bind(&creator)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn churn_does_not_starve_older_checkouts_and_horizon_alerts_all_dropouts_postgres() {
        let _bulk = BULK_OPEN_TEST_LOCK.lock().await;
        let Some(store) = store().await else {
            return;
        };
        cleanup_bulk_test_rows(&store.pool).await;
        let creator = format!(
            "pubkytest_r23_{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let expired_cutoff = (base - Duration::from_secs(24 * 3600)).unix_timestamp();
        let legacy_cutoff = base - Duration::from_secs(48 * 3600);

        // S6-R2-3a: Older active checkout polled once at base - 5m must NOT be
        // starved by 210 brand-new checkouts arriving at base with NULL last_polled_at.
        store
            .insert_new(new_row(&creator, "OLDER_ACTIVE"))
            .await
            .unwrap();
        assert!(store
            .set_session(
                &creator,
                "OLDER_ACTIVE",
                "stripe",
                "cs_older_active",
                "https://checkout.test/older",
                base.unix_timestamp() + 3600,
                1,
                None,
            )
            .await
            .unwrap());
        sqlx::query(
            "UPDATE correlations SET created_at = $3, last_polled_at = $4 \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(&creator)
        .bind("OLDER_ACTIVE")
        .bind(base - Duration::from_secs(600))
        .bind(base - Duration::from_secs(300))
        .execute(&store.pool)
        .await
        .unwrap();

        for idx in 0..210 {
            let bundle = format!("NEW_CHURN_{idx:03}");
            store.insert_new(new_row(&creator, &bundle)).await.unwrap();
            assert!(store
                .set_session(
                    &creator,
                    &bundle,
                    "stripe",
                    &format!("cs_churn_{idx}"),
                    "https://checkout.test/churn",
                    base.unix_timestamp() + 3600,
                    1,
                    None,
                )
                .await
                .unwrap());
            sqlx::query(
                "UPDATE correlations SET created_at = $3 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(&creator)
            .bind(&bundle)
            .bind(base)
            .execute(&store.pool)
            .await
            .unwrap();
        }

        let batch = store
            .open_fiat_correlations(expired_cutoff, legacy_cutoff)
            .await
            .unwrap();
        let mine: Vec<String> = batch
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert_eq!(
            mine.first().map(String::as_str),
            Some("OLDER_ACTIVE"),
            "older previously-polled checkout must sort ahead of newer NULL-polled arrivals"
        );

        // Clean up part (a) rows before part (b) jumps the clock 40 days ahead.
        sqlx::query("DELETE FROM correlations WHERE creator = $1")
            .bind(&creator)
            .execute(&store.pool)
            .await
            .unwrap();

        // S6-R2-3b: 15 (> OPEN_POLL_AGED_TAIL_LIMIT) unverified rows crossing
        // the 30-day final horizon must ALL alert exactly once without silent dropouts,
        // while a verified-unpaid row must NOT alert.
        let alert_now = base + Duration::from_secs(40 * 86_400);
        let alert_window = crate::worker::open_poll_window(alert_now);
        let past_horizon_exp = alert_window.horizon_expired_after_unix - 3600;
        for idx in 0..15 {
            let bundle = format!("HORIZON_DROP_{idx:02}");
            store.insert_new(new_row(&creator, &bundle)).await.unwrap();
            assert!(store
                .set_session(
                    &creator,
                    &bundle,
                    "stripe",
                    &format!("cs_hdrop_{idx}"),
                    "https://checkout.test/hdrop",
                    past_horizon_exp,
                    1,
                    None,
                )
                .await
                .unwrap());
        }
        store
            .insert_new(new_row(&creator, "HORIZON_VERIFIED"))
            .await
            .unwrap();
        assert!(store
            .set_session(
                &creator,
                "HORIZON_VERIFIED",
                "stripe",
                "cs_hver",
                "https://checkout.test/hver",
                past_horizon_exp,
                1,
                None,
            )
            .await
            .unwrap());
        store
            .mark_open_polled(
                &creator,
                "HORIZON_VERIFIED",
                "cs_hver",
                CorrelationState::Created,
                OffsetDateTime::from_unix_timestamp(past_horizon_exp).unwrap()
                    + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
                    + Duration::from_secs(60),
                true,
            )
            .await
            .unwrap();

        let alerted_first: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert_eq!(
            alerted_first.len(),
            15,
            "all 15 unverified rows past the 30d horizon must alert without >10 silent dropout"
        );
        assert!(!alerted_first.contains(&"HORIZON_VERIFIED".to_owned()));

        let alerted_second: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now + Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert!(
            alerted_second.is_empty(),
            "horizon alerting must be exact-once per session"
        );

        sqlx::query("DELETE FROM correlations WHERE creator = $1")
            .bind(&creator)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn horizon_alert_drains_in_bounded_batches_without_duplicates_postgres() {
        let _bulk = BULK_OPEN_TEST_LOCK.lock().await;
        let Some(store) = store().await else {
            return;
        };
        cleanup_bulk_test_rows(&store.pool).await;
        let creator = format!(
            "pubkytest_hbatch_{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        // Isolate from concurrent tests in the shared database by placing this
        // test's horizon cutoff at unix -1000 (below 0, 1000, and current wall
        // timestamps used by other tests).
        let alert_now = OffsetDateTime::from_unix_timestamp(31 * 86_400 - 1_000).unwrap();
        let alert_window = crate::worker::open_poll_window(alert_now);
        let base_exp = alert_window.horizon_expired_after_unix - 10_000;
        let total = AGED_HORIZON_ALERT_BATCH_LIMIT + 5;

        for idx in 0..total {
            let bundle = format!("HBATCH_{idx:03}");
            store.insert_new(new_row(&creator, &bundle)).await.unwrap();
            assert!(store
                .set_session(
                    &creator,
                    &bundle,
                    "stripe",
                    &format!("cs_hbatch_{idx}"),
                    "https://checkout.test/hbatch",
                    base_exp + idx as i64,
                    1,
                    None,
                )
                .await
                .unwrap());
        }
        // Verified-unpaid row past horizon must never be selected.
        store
            .insert_new(new_row(&creator, "HBATCH_VERIFIED"))
            .await
            .unwrap();
        assert!(store
            .set_session(
                &creator,
                "HBATCH_VERIFIED",
                "stripe",
                "cs_hbatch_ver",
                "https://checkout.test/hbatch_ver",
                base_exp - 1,
                1,
                None,
            )
            .await
            .unwrap());
        store
            .mark_open_polled(
                &creator,
                "HBATCH_VERIFIED",
                "cs_hbatch_ver",
                CorrelationState::Created,
                OffsetDateTime::from_unix_timestamp(base_exp - 1).unwrap()
                    + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
                    + Duration::from_secs(60),
                true,
            )
            .await
            .unwrap();

        let batch1: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert_eq!(batch1.len(), AGED_HORIZON_ALERT_BATCH_LIMIT);

        let batch2: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now + Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert_eq!(batch2.len(), 5);

        let batch3: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now + Duration::from_secs(120))
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.creator == creator)
            .map(|row| row.bundle_id)
            .collect();
        assert!(batch3.is_empty());

        let set1: std::collections::HashSet<String> = batch1.into_iter().collect();
        let set2: std::collections::HashSet<String> = batch2.into_iter().collect();
        assert_eq!(set1.len(), AGED_HORIZON_ALERT_BATCH_LIMIT);
        assert_eq!(set2.len(), 5);
        assert!(set1.is_disjoint(&set2), "batches must not overlap");
        let union: std::collections::HashSet<String> = set1.union(&set2).cloned().collect();
        assert_eq!(union.len(), total);
        assert!(!union.contains("HBATCH_VERIFIED"));
        for idx in 0..total {
            assert!(
                union.contains(&format!("HBATCH_{idx:03}")),
                "missing HBATCH_{idx:03}"
            );
        }

        sqlx::query("DELETE FROM correlations WHERE creator = $1")
            .bind(&creator)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn horizon_alert_drains_in_bounded_batches_without_duplicates_memory() {
        let store = memory::MemoryStore::default();
        let creator = "pubky_mem_hbatch";
        let alert_now = OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap();
        let alert_window = crate::worker::open_poll_window(alert_now);
        let base_exp = alert_window.horizon_expired_after_unix - 10_000;
        let total = AGED_HORIZON_ALERT_BATCH_LIMIT + 5;

        for idx in 0..total {
            let bundle = format!("HBATCH_{idx:03}");
            store.insert_new(new_row(creator, &bundle)).await.unwrap();
            assert!(store
                .set_session(
                    creator,
                    &bundle,
                    "stripe",
                    &format!("cs_mem_{idx}"),
                    "https://checkout.test/mem",
                    base_exp + idx as i64,
                    1,
                    None,
                )
                .await
                .unwrap());
        }
        store
            .insert_new(new_row(creator, "HBATCH_VERIFIED"))
            .await
            .unwrap();
        assert!(store
            .set_session(
                creator,
                "HBATCH_VERIFIED",
                "stripe",
                "cs_mem_ver",
                "https://checkout.test/mem_ver",
                base_exp - 1,
                1,
                None,
            )
            .await
            .unwrap());
        store
            .mark_open_polled(
                creator,
                "HBATCH_VERIFIED",
                "cs_mem_ver",
                CorrelationState::Created,
                OffsetDateTime::from_unix_timestamp(base_exp - 1).unwrap()
                    + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
                    + Duration::from_secs(60),
                true,
            )
            .await
            .unwrap();

        let batch1: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.bundle_id)
            .collect();
        let batch2: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now + Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.bundle_id)
            .collect();
        let batch3 = store
            .alert_expired_unverified_horizon(alert_window, alert_now + Duration::from_secs(120))
            .await
            .unwrap();

        assert_eq!(batch1.len(), AGED_HORIZON_ALERT_BATCH_LIMIT);
        assert_eq!(batch2.len(), 5);
        assert!(batch3.is_empty());
        assert_eq!(batch1.first().map(String::as_str), Some("HBATCH_000"));
        assert_eq!(batch2.last().map(String::as_str), Some("HBATCH_204"));

        let set1: std::collections::HashSet<String> = batch1.into_iter().collect();
        let set2: std::collections::HashSet<String> = batch2.into_iter().collect();
        assert!(set1.is_disjoint(&set2));
        let union: std::collections::HashSet<String> = set1.union(&set2).cloned().collect();
        assert_eq!(union.len(), total);
        assert!(!union.contains("HBATCH_VERIFIED"));
    }

    #[tokio::test]
    async fn reversal_check_and_failure_tie_and_staleness_guards_memory() {
        let store = memory::MemoryStore::default();
        let creator = "pubky_mem_rev";
        let now = OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap();
        store.insert_new(new_row(creator, "REV_TIE")).await.unwrap();
        assert!(store
            .set_session(
                creator,
                "REV_TIE",
                "stripe",
                "cs_rev_tie",
                "https://checkout.test/rev_tie",
                now.unix_timestamp() + 3600,
                1,
                None,
            )
            .await
            .unwrap());
        store
            .mark_paid(creator, "REV_TIE", true, Some("pi_rev_tie"), now)
            .await
            .unwrap();
        assert!(store.mark_confirmed(creator, "REV_TIE", now).await.unwrap());

        let t1 = now + Duration::from_secs(60);
        let retry1 = t1 + Duration::from_secs(300);
        store
            .mark_reversal_check_failed(creator, "REV_TIE", t1, retry1)
            .await
            .unwrap();

        // Exact tie on mark_reversal_checked keeps failure state.
        store
            .mark_reversal_checked(creator, "REV_TIE", t1)
            .await
            .unwrap();
        assert_eq!(
            store
                .get(creator, "REV_TIE")
                .await
                .unwrap()
                .unwrap()
                .reversal_failures,
            1
        );
        assert_eq!(
            store.meta(creator, "REV_TIE").reversal_retry_after,
            Some(retry1)
        );

        // Strictly newer clean check clears failure state.
        let t2 = t1 + Duration::from_secs(10);
        store
            .mark_reversal_checked(creator, "REV_TIE", t2)
            .await
            .unwrap();
        assert_eq!(
            store
                .get(creator, "REV_TIE")
                .await
                .unwrap()
                .unwrap()
                .reversal_failures,
            0
        );
        assert_eq!(store.meta(creator, "REV_TIE").reversal_retry_after, None);

        // Stale failure (failed_at < reversal_checked_at) is ignored.
        store
            .mark_reversal_check_failed(
                creator,
                "REV_TIE",
                t2 - Duration::from_secs(1),
                t2 + Duration::from_secs(600),
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .get(creator, "REV_TIE")
                .await
                .unwrap()
                .unwrap()
                .reversal_failures,
            0
        );
        assert_eq!(store.meta(creator, "REV_TIE").reversal_retry_after, None);

        // Exact tie in reverse order (failed_at == reversal_checked_at) applies failure.
        let retry2 = t2 + Duration::from_secs(60);
        store
            .mark_reversal_check_failed(creator, "REV_TIE", t2, retry2)
            .await
            .unwrap();
        assert_eq!(
            store
                .get(creator, "REV_TIE")
                .await
                .unwrap()
                .unwrap()
                .reversal_failures,
            1
        );
        assert_eq!(
            store.meta(creator, "REV_TIE").reversal_retry_after,
            Some(retry2)
        );
    }
}
