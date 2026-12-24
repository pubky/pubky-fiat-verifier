//! PostgreSQL implementation of `CorrelationStore` (design §4.1–§4.3, §4.6, §4.7).
//!
//! Every multi-row transaction locks `correlations` (`FOR UPDATE`) before touching
//! `checkout_sessions`. Boot schema migration and backfill execute inside a single
//! transaction holding `pg_advisory_xact_lock(7342019001)`.

#[cfg(test)]
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::Row;
use time::OffsetDateTime;

use crate::gate::{fresh_lease_token, CaptureOutcome, GateResults, WEBHOOK_REDELIVERY_HORIZON};
use crate::store::{
    blocked_after_definitive_refusal, log_session_paid_alerts, CaptureClaim, CaptureTrigger,
    Correlation, CorrelationState, CorrelationStore, InsertOutcome, NewCorrelation, OpenPollWindow,
    OperatorAuditEntry, ReversalOutcome, SessionObservation, SessionPaid, SessionRecord,
    SessionStatus, StoreError, AGED_HORIZON_ALERT_BATCH_LIMIT, OPEN_POLL_AGED_TAIL_LIMIT,
    REVERSAL_CHECK_BATCH_LIMIT, REVERSAL_REGULAR_QUOTA,
};

/// Advisory lock key serializing concurrent boots through `SCHEMA` (§4.7).
const SCHEMA_ADVISORY_LOCK_KEY: i64 = 7_342_019_001;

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
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS paid_session_id TEXT;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS capture_claim TEXT;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS capture_claimed_at TIMESTAMPTZ;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS capture_lease_token TEXT;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS capture_lease_until TIMESTAMPTZ;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS reversal_seen_at TIMESTAMPTZ;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS mint_nonce INTEGER NOT NULL DEFAULT 0;
ALTER TABLE correlations ADD COLUMN IF NOT EXISTS legacy_repair_warned_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS correlations_payment_intent_idx
    ON correlations (payment_intent) WHERE payment_intent IS NOT NULL;
CREATE INDEX IF NOT EXISTS correlations_open_idx
    ON correlations (state) WHERE state IN ('created', 'paid');
CREATE INDEX IF NOT EXISTS correlations_open_paid_fair_v2_idx
    ON correlations (amount_matched DESC, (COALESCE(last_polled_at, created_at)) ASC, paid_at ASC NULLS LAST, created_at ASC, creator ASC, bundle_id ASC)
    WHERE state = 'paid' AND session_id IS NOT NULL;
DROP INDEX IF EXISTS correlations_open_paid_fair_idx;
DROP INDEX IF EXISTS correlations_open_created_fair_idx;
DROP INDEX IF EXISTS correlations_aged_alert_idx;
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
CREATE TABLE IF NOT EXISTS checkout_sessions (
    processor TEXT NOT NULL,
    session_id TEXT NOT NULL,
    creator TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    return_origin TEXT,
    checkout_url TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'closed', 'paid', 'reversed', 'unresolved')),
    payment_reference TEXT,
    amount_matched BOOLEAN NOT NULL DEFAULT FALSE,
    paid_at TIMESTAMPTZ,
    closed_at TIMESTAMPTZ,
    superseded_at TIMESTAMPTZ,
    retiring_at TIMESTAMPTZ,
    approved_seen_at TIMESTAMPTZ,
    capture_seen_at TIMESTAMPTZ,
    unreadable_since TIMESTAMPTZ,
    capture_attempt INTEGER NOT NULL DEFAULT 0,
    capture_outcome TEXT CHECK (capture_outcome IN ('definitive', 'ambiguous', 'captured')),
    capture_attempted_at TIMESTAMPTZ,
    known_capture_id TEXT,
    captures_final_at TIMESTAMPTZ,
    captures_refunded_at TIMESTAMPTZ,
    rechecked_at TIMESTAMPTZ,
    last_polled_at TIMESTAMPTZ,
    reversal_checked_at TIMESTAMPTZ,
    watch_expired_alerted_at TIMESTAMPTZ,
    aged_alerted_at TIMESTAMPTZ,
    minted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (processor, session_id),
    FOREIGN KEY (creator, bundle_id) REFERENCES correlations (creator, bundle_id)
);
ALTER TABLE checkout_sessions ADD COLUMN IF NOT EXISTS watch_expired_alerted_at TIMESTAMPTZ;
ALTER TABLE checkout_sessions ADD COLUMN IF NOT EXISTS aged_alerted_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS checkout_sessions_correlation_idx
    ON checkout_sessions (creator, bundle_id);
CREATE UNIQUE INDEX IF NOT EXISTS checkout_sessions_payment_reference_idx
    ON checkout_sessions (payment_reference) WHERE payment_reference IS NOT NULL;
CREATE INDEX IF NOT EXISTS checkout_sessions_open_idx
    ON checkout_sessions (last_polled_at NULLS FIRST, minted_at) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS checkout_sessions_open_fair_idx
    ON checkout_sessions ((COALESCE(last_polled_at, minted_at)) ASC, minted_at ASC, processor ASC, session_id ASC)
    WHERE status = 'open';
CREATE INDEX IF NOT EXISTS checkout_sessions_aged_alert_idx
    ON checkout_sessions (expires_at, minted_at)
    WHERE status = 'open' AND aged_alerted_at IS NULL;
CREATE TABLE IF NOT EXISTS operator_audit (
    id BIGSERIAL PRIMARY KEY,
    action TEXT NOT NULL,
    creator TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    session_id TEXT,
    operator TEXT NOT NULL,
    evidence TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    logged_at TIMESTAMPTZ
);
ALTER TABLE operator_audit ADD COLUMN IF NOT EXISTS logged_at TIMESTAMPTZ;
UPDATE correlations SET processor = 'stripe'
WHERE processor IS NULL AND session_id IS NOT NULL;
INSERT INTO checkout_sessions (
    processor, session_id, creator, bundle_id, attempt,
    return_origin, checkout_url, expires_at,
    status, closed_at, last_polled_at, aged_alerted_at, minted_at
)
SELECT processor, session_id, creator, bundle_id, session_attempt,
       return_origin, checkout_url, checkout_expires_at,
       CASE
           WHEN state = 'created'
                AND unpaid_verified_at IS NOT NULL
                AND unpaid_verified_at >= to_timestamp(checkout_expires_at::double precision + 86400.0)
           THEN 'closed'
           ELSE 'open'
       END,
       CASE
           WHEN state = 'created'
                AND unpaid_verified_at IS NOT NULL
                AND unpaid_verified_at >= to_timestamp(checkout_expires_at::double precision + 86400.0)
           THEN unpaid_verified_at
           ELSE NULL
       END,
       CASE WHEN state = 'created' THEN last_polled_at ELSE NULL END,
       aged_alerted_at,
       created_at
FROM correlations
WHERE session_id IS NOT NULL
  AND checkout_url IS NOT NULL
  AND checkout_expires_at IS NOT NULL
ON CONFLICT (processor, session_id) DO NOTHING;
"#;

/// Postgres connections one replica opens, split between the main pool and
/// the checkout pool.
pub const STORE_POOL_SIZE: u32 = 10;

/// The checkout pool's share of `STORE_POOL_SIZE`.
#[derive(Clone, Copy, Debug)]
pub struct CheckoutPool {
    pub connections: u32,
    pub acquire_timeout: Duration,
}

pub struct PostgresStores {
    pub main: PostgresStore,
    pub checkout: PostgresStore,
}

/// Deterministic two-party barrier hook used by `lock_order_is_deterministic`
/// (design §7) between a transaction's first and second lock.
#[cfg(test)]
pub(crate) struct LockOrderBarrier {
    barrier: tokio::sync::Barrier,
    timeout: Duration,
    timed_out: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl LockOrderBarrier {
    pub(crate) fn new(timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            barrier: tokio::sync::Barrier::new(2),
            timeout,
            timed_out: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(crate) async fn wait(&self) {
        if self.timed_out.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if tokio::time::timeout(self.timeout, self.barrier.wait())
            .await
            .is_err()
        {
            self.timed_out
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

pub struct PostgresStore {
    pool: sqlx::PgPool,
    #[cfg(test)]
    lock_barrier: Arc<std::sync::Mutex<Option<Arc<LockOrderBarrier>>>>,
}

impl PostgresStore {
    pub async fn connect(
        database_url: &str,
        checkout: CheckoutPool,
    ) -> Result<PostgresStores, StoreError> {
        Self::connect_with_schema(database_url, checkout, None).await
    }

    #[cfg(test)]
    pub(crate) async fn connect_in_schema(
        database_url: &str,
        checkout: CheckoutPool,
        schema: &str,
    ) -> Result<PostgresStores, StoreError> {
        Self::connect_with_schema(database_url, checkout, Some(schema.to_owned())).await
    }

    async fn connect_with_schema(
        database_url: &str,
        checkout: CheckoutPool,
        schema: Option<String>,
    ) -> Result<PostgresStores, StoreError> {
        if checkout.connections == 0 || checkout.connections >= STORE_POOL_SIZE {
            return Err(StoreError::Failed(format!(
                "checkout pool needs 1 to {} of the {STORE_POOL_SIZE} connections, got {}",
                STORE_POOL_SIZE - 1,
                checkout.connections
            )));
        }
        if let Some(ref schema_name) = schema {
            let init = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .connect(database_url)
                .await
                .map_err(db_err)?;
            sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema_name}\""))
                .execute(&init)
                .await
                .map_err(db_err)?;
            init.close().await;
        }
        let mut main_opts = sqlx::postgres::PgPoolOptions::new()
            .max_connections(STORE_POOL_SIZE - checkout.connections);
        if let Some(ref schema_name) = schema {
            let set_path = format!("SET search_path TO \"{schema_name}\"");
            main_opts = main_opts.after_connect(move |conn, _meta| {
                let sql = set_path.clone();
                Box::pin(async move {
                    sqlx::query(&sql).execute(conn).await?;
                    Ok(())
                })
            });
        }
        let main = main_opts.connect(database_url).await.map_err(db_err)?;

        let mut tx = main.begin().await.map_err(db_err)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SCHEMA_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::raw_sql(SCHEMA)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;

        let mut checkout_opts = sqlx::postgres::PgPoolOptions::new()
            .max_connections(checkout.connections)
            .acquire_timeout(checkout.acquire_timeout);
        if let Some(schema_name) = schema {
            let set_path = format!("SET search_path TO \"{schema_name}\"");
            checkout_opts = checkout_opts.after_connect(move |conn, _meta| {
                let sql = set_path.clone();
                Box::pin(async move {
                    sqlx::query(&sql).execute(conn).await?;
                    Ok(())
                })
            });
        }
        let checkout_pool = checkout_opts.connect_lazy(database_url).map_err(db_err)?;
        Ok(PostgresStores {
            main: Self {
                pool: main,
                #[cfg(test)]
                lock_barrier: Arc::new(std::sync::Mutex::new(None)),
            },
            checkout: Self {
                pool: checkout_pool,
                #[cfg(test)]
                lock_barrier: Arc::new(std::sync::Mutex::new(None)),
            },
        })
    }

    #[cfg(test)]
    pub(crate) fn pool(&self) -> &sqlx::PgPool {
        &self.pool
    }

    #[cfg(test)]
    pub(crate) fn set_lock_barrier(&self, barrier: Option<Arc<LockOrderBarrier>>) {
        *self.lock_barrier.lock().unwrap() = barrier;
    }

    #[cfg(test)]
    async fn wait_lock_barrier(&self) {
        let barrier = self.lock_barrier.lock().unwrap().clone();
        if let Some(barrier) = barrier {
            barrier.wait().await;
        }
    }

    #[cfg(not(test))]
    async fn wait_lock_barrier(&self) {}
}

fn db_err(error: sqlx::Error) -> StoreError {
    match error {
        sqlx::Error::PoolTimedOut => StoreError::Busy,
        error => StoreError::Failed(error.to_string()),
    }
}

const CORR_SELECT: &str = "\
    c.creator, c.bundle_id, c.lock_resource, c.reader, c.asset, c.amount_minor, \
    c.state, c.processor, c.session_id, c.checkout_url, c.checkout_expires_at, \
    c.return_origin, c.session_attempt, c.payment_intent, c.amount_matched, \
    c.paid_at, c.created_at, c.reversal_failures, c.paid_session_id, \
    c.capture_claim, c.capture_claimed_at, c.capture_lease_token, \
    c.capture_lease_until, c.reversal_seen_at, c.mint_nonce, \
    cur.status AS session_status, cur.retiring_at AS retiring_at, \
    cur.capture_attempt AS session_capture_attempt";

const CORR_FROM: &str = "\
    FROM correlations c \
    LEFT JOIN checkout_sessions cur \
      ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id";

const SESSION_COLUMNS_UNALIASED: &str = "\
    processor, session_id, creator, bundle_id, attempt, return_origin, \
    checkout_url, expires_at, status, payment_reference, amount_matched, \
    paid_at, closed_at, superseded_at, retiring_at, approved_seen_at, \
    capture_seen_at, unreadable_since, capture_attempt, capture_outcome, \
    capture_attempted_at, known_capture_id, captures_final_at, \
    captures_refunded_at, rechecked_at, last_polled_at, reversal_checked_at, minted_at";

const SESSION_SELECT_ALIASED: &str = "\
    s.processor AS s_processor, s.session_id AS s_session_id, \
    s.creator AS s_creator, s.bundle_id AS s_bundle_id, \
    s.attempt AS s_attempt, s.return_origin AS s_return_origin, \
    s.checkout_url AS s_checkout_url, s.expires_at AS s_expires_at, \
    s.status AS s_status, s.payment_reference AS s_payment_reference, \
    s.amount_matched AS s_amount_matched, s.paid_at AS s_paid_at, \
    s.closed_at AS s_closed_at, s.superseded_at AS s_superseded_at, \
    s.retiring_at AS s_retiring_at, s.approved_seen_at AS s_approved_seen_at, \
    s.capture_seen_at AS s_capture_seen_at, s.unreadable_since AS s_unreadable_since, \
    s.capture_attempt AS s_capture_attempt, s.capture_outcome AS s_capture_outcome, \
    s.capture_attempted_at AS s_capture_attempted_at, s.known_capture_id AS s_known_capture_id, \
    s.captures_final_at AS s_captures_final_at, s.captures_refunded_at AS s_captures_refunded_at, \
    s.rechecked_at AS s_rechecked_at, s.last_polled_at AS s_last_polled_at, \
    s.reversal_checked_at AS s_reversal_checked_at, s.minted_at AS s_minted_at";

fn row_to_correlation(row: &sqlx::postgres::PgRow) -> Result<Correlation, StoreError> {
    let state: String = row.try_get("state").map_err(db_err)?;
    let session_status: Option<String> = row.try_get("session_status").map_err(db_err)?;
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
        paid_session_id: row.try_get("paid_session_id").map_err(db_err)?,
        capture_claim: row.try_get("capture_claim").map_err(db_err)?,
        capture_claimed_at: row.try_get("capture_claimed_at").map_err(db_err)?,
        capture_lease_token: row.try_get("capture_lease_token").map_err(db_err)?,
        capture_lease_until: row.try_get("capture_lease_until").map_err(db_err)?,
        reversal_seen_at: row.try_get("reversal_seen_at").map_err(db_err)?,
        mint_nonce: row.try_get("mint_nonce").map_err(db_err)?,
        session_status: session_status
            .map(|s| {
                SessionStatus::parse(&s)
                    .ok_or_else(|| StoreError::Failed(format!("unknown session status '{s}'")))
            })
            .transpose()?,
        retiring_at: row.try_get("retiring_at").map_err(db_err)?,
        session_capture_attempt: row.try_get("session_capture_attempt").map_err(db_err)?,
    })
}

fn row_to_session(row: &sqlx::postgres::PgRow, prefix: &str) -> Result<SessionRecord, StoreError> {
    let col = |name: &str| format!("{prefix}{name}");
    let status: String = row.try_get(col("status").as_str()).map_err(db_err)?;
    let outcome: Option<String> = row
        .try_get(col("capture_outcome").as_str())
        .map_err(db_err)?;
    Ok(SessionRecord {
        processor: row.try_get(col("processor").as_str()).map_err(db_err)?,
        session_id: row.try_get(col("session_id").as_str()).map_err(db_err)?,
        creator: row.try_get(col("creator").as_str()).map_err(db_err)?,
        bundle_id: row.try_get(col("bundle_id").as_str()).map_err(db_err)?,
        attempt: row.try_get(col("attempt").as_str()).map_err(db_err)?,
        return_origin: row.try_get(col("return_origin").as_str()).map_err(db_err)?,
        checkout_url: row.try_get(col("checkout_url").as_str()).map_err(db_err)?,
        expires_at: row.try_get(col("expires_at").as_str()).map_err(db_err)?,
        status: SessionStatus::parse(&status)
            .ok_or_else(|| StoreError::Failed(format!("unknown session status '{status}'")))?,
        payment_reference: row
            .try_get(col("payment_reference").as_str())
            .map_err(db_err)?,
        amount_matched: row
            .try_get(col("amount_matched").as_str())
            .map_err(db_err)?,
        paid_at: row.try_get(col("paid_at").as_str()).map_err(db_err)?,
        closed_at: row.try_get(col("closed_at").as_str()).map_err(db_err)?,
        superseded_at: row.try_get(col("superseded_at").as_str()).map_err(db_err)?,
        retiring_at: row.try_get(col("retiring_at").as_str()).map_err(db_err)?,
        approved_seen_at: row
            .try_get(col("approved_seen_at").as_str())
            .map_err(db_err)?,
        capture_seen_at: row
            .try_get(col("capture_seen_at").as_str())
            .map_err(db_err)?,
        unreadable_since: row
            .try_get(col("unreadable_since").as_str())
            .map_err(db_err)?,
        capture_attempt: row
            .try_get(col("capture_attempt").as_str())
            .map_err(db_err)?,
        capture_outcome: outcome
            .map(|o| {
                CaptureOutcome::parse(&o)
                    .ok_or_else(|| StoreError::Failed(format!("unknown capture outcome '{o}'")))
            })
            .transpose()?,
        capture_attempted_at: row
            .try_get(col("capture_attempted_at").as_str())
            .map_err(db_err)?,
        known_capture_id: row
            .try_get(col("known_capture_id").as_str())
            .map_err(db_err)?,
        captures_final_at: row
            .try_get(col("captures_final_at").as_str())
            .map_err(db_err)?,
        captures_refunded_at: row
            .try_get(col("captures_refunded_at").as_str())
            .map_err(db_err)?,
        rechecked_at: row.try_get(col("rechecked_at").as_str()).map_err(db_err)?,
        last_polled_at: row
            .try_get(col("last_polled_at").as_str())
            .map_err(db_err)?,
        reversal_checked_at: row
            .try_get(col("reversal_checked_at").as_str())
            .map_err(db_err)?,
        minted_at: row.try_get(col("minted_at").as_str()).map_err(db_err)?,
    })
}

fn row_to_pair(row: &sqlx::postgres::PgRow) -> Result<(Correlation, SessionRecord), StoreError> {
    Ok((row_to_correlation(row)?, row_to_session(row, "s_")?))
}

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
            "SELECT {CORR_SELECT} {CORR_FROM} WHERE c.creator = $1 AND c.bundle_id = $2"
        ))
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(row_to_correlation).transpose()
    }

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
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let locked = sqlx::query(
            "SELECT state, processor, session_id, return_origin, session_attempt, reversal_seen_at \
             FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let Some(row) = locked else {
            return Ok(false);
        };
        let state: String = row.try_get("state").map_err(db_err)?;
        let prev_processor: Option<String> = row.try_get("processor").map_err(db_err)?;
        let prev_session_id: Option<String> = row.try_get("session_id").map_err(db_err)?;
        let prev_origin: Option<String> = row.try_get("return_origin").map_err(db_err)?;
        let prev_attempt: i32 = row.try_get("session_attempt").map_err(db_err)?;
        let reversal_seen_at: Option<OffsetDateTime> =
            row.try_get("reversal_seen_at").map_err(db_err)?;

        let state_ok = state == "created" && reversal_seen_at.is_none();
        let attempt_ok = session_attempt > prev_attempt
            || (session_attempt == prev_attempt
                && prev_session_id
                    .as_deref()
                    .is_none_or(|held| held == session_id));
        let origin_ok = prev_origin.is_none() || prev_origin.as_deref() == return_origin;
        let wholly_unbound = prev_processor.is_none() && prev_session_id.is_none();
        let effective_processor = prev_processor
            .as_deref()
            .or_else(|| prev_session_id.as_deref().map(|_| "stripe"));
        let processor_ok = wholly_unbound || effective_processor == Some(processor);

        if !(state_ok && attempt_ok && origin_ok && processor_ok) {
            return Ok(false);
        }

        sqlx::query(
            "UPDATE correlations SET processor = $3, session_id = $4, checkout_url = $5, \
             checkout_expires_at = $6, session_attempt = $7, \
             return_origin = COALESCE($8, return_origin), updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(processor)
        .bind(session_id)
        .bind(checkout_url)
        .bind(checkout_expires_at)
        .bind(session_attempt)
        .bind(return_origin)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        self.wait_lock_barrier().await;

        if let Some(prev_sid) = prev_session_id.as_deref().filter(|sid| *sid != session_id) {
            let prev_proc = prev_processor.as_deref().unwrap_or("stripe");
            sqlx::query(
                "UPDATE checkout_sessions SET superseded_at = COALESCE(superseded_at, $3) \
                 WHERE processor = $1 AND session_id = $2 AND creator = $4 AND bundle_id = $5",
            )
            .bind(prev_proc)
            .bind(prev_sid)
            .bind(now)
            .bind(creator)
            .bind(bundle_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        sqlx::query(
            "INSERT INTO checkout_sessions \
             (processor, session_id, creator, bundle_id, attempt, return_origin, \
              checkout_url, expires_at, status, minted_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'open', $9) \
             ON CONFLICT (processor, session_id) DO NOTHING",
        )
        .bind(processor)
        .bind(session_id)
        .bind(creator)
        .bind(bundle_id)
        .bind(session_attempt)
        .bind(return_origin)
        .bind(checkout_url)
        .bind(checkout_expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn adopt_current_session(
        &self,
        creator: &str,
        bundle_id: &str,
        _now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let locked = sqlx::query(
            "SELECT state, processor, session_id, session_attempt, return_origin, \
                    checkout_url, checkout_expires_at, created_at, last_polled_at, \
                    unpaid_verified_at, aged_alerted_at \
             FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Some(row) = locked {
            let state: String = row.try_get("state").map_err(db_err)?;
            let processor_opt: Option<String> = row.try_get("processor").map_err(db_err)?;
            let session_id: Option<String> = row.try_get("session_id").map_err(db_err)?;
            if let Some(session_id) = session_id {
                let processor = match processor_opt {
                    Some(p) => p,
                    None => {
                        sqlx::query(
                            "UPDATE correlations SET processor = 'stripe', updated_at = now() \
                             WHERE creator = $1 AND bundle_id = $2 AND processor IS NULL",
                        )
                        .bind(creator)
                        .bind(bundle_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                        "stripe".to_owned()
                    }
                };
                let attempt: i32 = row.try_get("session_attempt").map_err(db_err)?;
                let return_origin: Option<String> = row.try_get("return_origin").map_err(db_err)?;
                let checkout_url: Option<String> = row.try_get("checkout_url").map_err(db_err)?;
                let expires_at: Option<i64> = row.try_get("checkout_expires_at").map_err(db_err)?;
                let created_at: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
                let row_last_polled_at: Option<OffsetDateTime> =
                    row.try_get("last_polled_at").map_err(db_err)?;
                let unpaid_verified_at: Option<OffsetDateTime> =
                    row.try_get("unpaid_verified_at").map_err(db_err)?;
                let aged_alerted_at: Option<OffsetDateTime> =
                    row.try_get("aged_alerted_at").map_err(db_err)?;
                if let (Some(checkout_url), Some(expires_at)) = (checkout_url, expires_at) {
                    let grace_end =
                        OffsetDateTime::from_unix_timestamp(expires_at.saturating_add(86_400)).ok();
                    let verified_unpaid = state == "created"
                        && matches!((unpaid_verified_at, grace_end), (Some(v), Some(g)) if v >= g);
                    let (status, closed_at) = if verified_unpaid {
                        ("closed", unpaid_verified_at)
                    } else {
                        ("open", None)
                    };
                    let last_polled_at = if state == "created" {
                        row_last_polled_at
                    } else {
                        None
                    };
                    sqlx::query(
                        "INSERT INTO checkout_sessions \
                         (processor, session_id, creator, bundle_id, attempt, return_origin, \
                          checkout_url, expires_at, status, closed_at, last_polled_at, \
                          aged_alerted_at, minted_at) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
                         ON CONFLICT (processor, session_id) DO NOTHING",
                    )
                    .bind(&processor)
                    .bind(&session_id)
                    .bind(creator)
                    .bind(bundle_id)
                    .bind(attempt)
                    .bind(&return_origin)
                    .bind(&checkout_url)
                    .bind(expires_at)
                    .bind(status)
                    .bind(closed_at)
                    .bind(last_polled_at)
                    .bind(aged_alerted_at)
                    .bind(created_at)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                }
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn unadopted_correlations(
        &self,
        limit: i64,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let rows = sqlx::query(
            "SELECT c.creator, c.bundle_id FROM correlations c \
             WHERE c.session_id IS NOT NULL \
               AND c.checkout_url IS NOT NULL \
               AND c.checkout_expires_at IS NOT NULL \
               AND NOT EXISTS ( \
                 SELECT 1 FROM checkout_sessions s \
                 WHERE s.processor = COALESCE(c.processor, 'stripe') AND s.session_id = c.session_id \
               ) \
             ORDER BY c.created_at ASC LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter()
            .map(|r| {
                Ok((
                    r.try_get("creator").map_err(db_err)?,
                    r.try_get("bundle_id").map_err(db_err)?,
                ))
            })
            .collect()
    }

    async fn legacy_rows_awaiting_repair(
        &self,
        warned_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<Correlation>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT} {CORR_FROM} \
             WHERE c.state IN ('paid', 'confirmed', 'reversed') \
               AND c.paid_session_id IS NULL \
               AND c.payment_intent IS NOT NULL \
               AND (c.legacy_repair_warned_at IS NULL OR c.legacy_repair_warned_at <= $1) \
             ORDER BY (c.legacy_repair_warned_at IS NOT NULL) ASC, \
                      c.legacy_repair_warned_at ASC NULLS FIRST, \
                      c.created_at ASC LIMIT $2"
        ))
        .bind(warned_before)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_correlation).collect()
    }

    async fn mark_legacy_repair_warned(
        &self,
        creator: &str,
        bundle_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let existing = sqlx::query(
            "SELECT legacy_repair_warned_at FROM correlations \
             WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let Some(row) = existing else {
            return Ok(false);
        };
        let was_null: bool = row
            .try_get::<Option<OffsetDateTime>, _>("legacy_repair_warned_at")
            .map_err(db_err)?
            .is_none();
        sqlx::query(
            "UPDATE correlations SET legacy_repair_warned_at = $3 \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(was_null)
    }

    async fn mark_legacy_row_reversed(
        &self,
        creator: &str,
        bundle_id: &str,
        reversed_at: OffsetDateTime,
    ) -> Result<ReversalOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let locked = sqlx::query(
            "SELECT state, paid_session_id FROM correlations \
             WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let Some(row) = locked else {
            return Ok(ReversalOutcome::Unchanged);
        };
        let state: String = row.try_get("state").map_err(db_err)?;
        let paid_session_id: Option<String> = row.try_get("paid_session_id").map_err(db_err)?;
        if paid_session_id.is_some() || state == "reversed" {
            return Ok(ReversalOutcome::Unchanged);
        }
        let outcome = match state.as_str() {
            "created" => {
                sqlx::query(
                    "UPDATE correlations \
                     SET reversal_seen_at = COALESCE(reversal_seen_at, $3), updated_at = now() \
                     WHERE creator = $1 AND bundle_id = $2",
                )
                .bind(creator)
                .bind(bundle_id)
                .bind(reversed_at)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                ReversalOutcome::SessionOnly
            }
            "paid" => {
                sqlx::query(
                    "UPDATE correlations \
                     SET state = 'reversed', \
                         reversed_at = $3, \
                         reversal_seen_at = COALESCE(reversal_seen_at, $3), \
                         capture_claim = NULL, capture_claimed_at = NULL, \
                         capture_lease_token = NULL, capture_lease_until = NULL, \
                         updated_at = now() \
                     WHERE creator = $1 AND bundle_id = $2",
                )
                .bind(creator)
                .bind(bundle_id)
                .bind(reversed_at)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                ReversalOutcome::Reversed
            }
            "confirmed" => {
                sqlx::query(
                    "UPDATE correlations \
                     SET state = 'reversed', \
                         reversed_at = $3, \
                         reversed_after_confirm = TRUE, \
                         reversal_seen_at = COALESCE(reversal_seen_at, $3), \
                         capture_claim = NULL, capture_claimed_at = NULL, \
                         capture_lease_token = NULL, capture_lease_until = NULL, \
                         updated_at = now() \
                     WHERE creator = $1 AND bundle_id = $2",
                )
                .bind(creator)
                .bind(bundle_id)
                .bind(reversed_at)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                ReversalOutcome::ReversedAfterConfirm
            }
            _ => ReversalOutcome::Unchanged,
        };
        tx.commit().await.map_err(db_err)?;
        Ok(outcome)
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

    async fn bump_mint_nonce(&self, creator: &str, bundle_id: &str) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE correlations SET mint_nonce = mint_nonce + 1, updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2 AND state = 'created'",
        )
        .bind(creator)
        .bind(bundle_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn begin_retire(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let locked = sqlx::query(
            "SELECT state, reversal_seen_at FROM correlations \
             WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let Some(row) = locked else {
            return Ok(false);
        };
        let state: String = row.try_get("state").map_err(db_err)?;
        let reversal_seen_at: Option<OffsetDateTime> =
            row.try_get("reversal_seen_at").map_err(db_err)?;
        if state != "created" || reversal_seen_at.is_some() {
            return Ok(false);
        }
        let res = sqlx::query(
            "UPDATE checkout_sessions SET retiring_at = COALESCE(retiring_at, $5) \
             WHERE processor = $3 AND session_id = $4 AND creator = $1 AND bundle_id = $2 \
               AND status = 'open'",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(processor)
        .bind(session_id)
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn end_retire(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let locked = sqlx::query(
            "SELECT 1 FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if locked.is_some() {
            sqlx::query(
                "UPDATE checkout_sessions SET retiring_at = NULL \
                 WHERE processor = $3 AND session_id = $4 AND creator = $1 AND bundle_id = $2",
            )
            .bind(creator)
            .bind(bundle_id)
            .bind(processor)
            .bind(session_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }
    async fn mark_session_paid(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        amount_matched: bool,
        reference: Option<&str>,
        paid_at: OffsetDateTime,
    ) -> Result<SessionPaid, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let corr = sqlx::query(
            "SELECT state, paid_session_id, payment_intent, capture_claim \
             FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| StoreError::Failed("correlation row not found".to_owned()))?;

        self.wait_lock_barrier().await;

        let sess = sqlx::query(
            "SELECT status, checkout_url, expires_at \
             FROM checkout_sessions \
             WHERE processor = $1 AND session_id = $2 AND creator = $3 AND bundle_id = $4 \
             FOR UPDATE",
        )
        .bind(processor)
        .bind(session_id)
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| StoreError::Failed("checkout session row not found".to_owned()))?;

        let sess_status: String = sess.try_get("status").map_err(db_err)?;
        if sess_status == "reversed" {
            return Ok(SessionPaid::AlreadyReversed);
        }
        let was_closed = sess_status == "closed";
        let was_already_paid = sess_status == "paid";
        let sess_url: String = sess.try_get("checkout_url").map_err(db_err)?;
        let sess_expires_at: i64 = sess.try_get("expires_at").map_err(db_err)?;

        sqlx::query(
            "UPDATE checkout_sessions \
             SET status = 'paid', \
                 payment_reference = COALESCE(payment_reference, $5), \
                 amount_matched = $6, \
                 paid_at = COALESCE(paid_at, $7), \
                 retiring_at = NULL \
             WHERE processor = $1 AND session_id = $2 AND creator = $3 AND bundle_id = $4",
        )
        .bind(processor)
        .bind(session_id)
        .bind(creator)
        .bind(bundle_id)
        .bind(reference)
        .bind(amount_matched)
        .bind(paid_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        let state: String = corr.try_get("state").map_err(db_err)?;
        let paid_session_id: Option<String> = corr.try_get("paid_session_id").map_err(db_err)?;
        let payment_intent: Option<String> = corr.try_get("payment_intent").map_err(db_err)?;
        let capture_claim: Option<String> = corr.try_get("capture_claim").map_err(db_err)?;

        let outcome = if state == "created" && paid_session_id.is_none() {
            sqlx::query(
                "UPDATE correlations \
                 SET state = 'paid', paid_session_id = $3, \
                     payment_intent = COALESCE($4, payment_intent), \
                     amount_matched = $5, paid_at = $6, \
                     session_id = $3, checkout_url = $7, checkout_expires_at = $8, \
                     capture_claim = NULL, capture_claimed_at = NULL, \
                     capture_lease_token = NULL, capture_lease_until = NULL, \
                     last_polled_at = NULL, \
                     updated_at = now() \
                 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(creator)
            .bind(bundle_id)
            .bind(session_id)
            .bind(reference)
            .bind(amount_matched)
            .bind(paid_at)
            .bind(&sess_url)
            .bind(sess_expires_at)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            SessionPaid::Claimed
        } else if state != "created"
            && paid_session_id.is_none()
            && reference.is_some()
            && payment_intent.as_deref() == reference
        {
            sqlx::query(
                "UPDATE correlations \
                 SET paid_session_id = $3, \
                     session_id = $3, checkout_url = $4, checkout_expires_at = $5, \
                     capture_claim = NULL, capture_claimed_at = NULL, \
                     capture_lease_token = NULL, capture_lease_until = NULL, \
                     updated_at = now() \
                 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(creator)
            .bind(bundle_id)
            .bind(session_id)
            .bind(&sess_url)
            .bind(sess_expires_at)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            SessionPaid::Recorded
        } else if paid_session_id.as_deref() == Some(session_id) {
            if capture_claim.as_deref() == Some(session_id) {
                sqlx::query(
                    "UPDATE correlations \
                     SET capture_claim = NULL, capture_claimed_at = NULL, \
                         capture_lease_token = NULL, capture_lease_until = NULL, \
                         updated_at = now() \
                     WHERE creator = $1 AND bundle_id = $2",
                )
                .bind(creator)
                .bind(bundle_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }
            SessionPaid::Recorded
        } else {
            if capture_claim.as_deref() == Some(session_id) {
                sqlx::query(
                    "UPDATE correlations \
                     SET capture_claim = NULL, capture_claimed_at = NULL, \
                         capture_lease_token = NULL, capture_lease_until = NULL, \
                         updated_at = now() \
                     WHERE creator = $1 AND bundle_id = $2",
                )
                .bind(creator)
                .bind(bundle_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }
            if state == "reversed" && paid_session_id.is_none() && payment_intent.is_none() {
                SessionPaid::OnReversedRow
            } else {
                SessionPaid::Duplicate {
                    legacy_unrepaired: paid_session_id.is_none() && payment_intent.is_some(),
                }
            }
        };

        tx.commit().await.map_err(db_err)?;
        log_session_paid_alerts(
            outcome,
            was_closed,
            was_already_paid,
            processor,
            session_id,
            reference,
            creator,
            bundle_id,
        );
        Ok(outcome)
    }

    async fn mark_confirmed(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        confirmed_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE correlations \
             SET state = 'confirmed', confirmed_at = $4, reversal_checked_at = $4, \
                 reversal_failures = 0, reversal_failed_at = NULL, reversal_retry_after = NULL, \
                 updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2 AND state = 'paid' AND paid_session_id = $3",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(session_id)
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
        processor: &str,
        session_id: &str,
        reference: &str,
        reversed_at: OffsetDateTime,
    ) -> Result<ReversalOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some(corr) = sqlx::query(
            "SELECT state, paid_session_id, payment_intent, capture_claim, reversal_seen_at \
             FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(ReversalOutcome::Unchanged);
        };
        let Some(sess) = sqlx::query(
            "SELECT status, checkout_url, expires_at FROM checkout_sessions \
             WHERE processor = $1 AND session_id = $2 AND creator = $3 AND bundle_id = $4 \
             FOR UPDATE",
        )
        .bind(processor)
        .bind(session_id)
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(ReversalOutcome::Unchanged);
        };

        let sess_status: String = sess.try_get("status").map_err(db_err)?;
        let sess_url: String = sess.try_get("checkout_url").map_err(db_err)?;
        let sess_expires_at: i64 = sess.try_get("expires_at").map_err(db_err)?;
        let state: String = corr.try_get("state").map_err(db_err)?;
        let paid_session_id: Option<String> = corr.try_get("paid_session_id").map_err(db_err)?;
        let payment_intent: Option<String> = corr.try_get("payment_intent").map_err(db_err)?;
        let capture_claim: Option<String> = corr.try_get("capture_claim").map_err(db_err)?;
        let reversal_seen_at: Option<OffsetDateTime> =
            corr.try_get("reversal_seen_at").map_err(db_err)?;

        sqlx::query(
            "UPDATE checkout_sessions \
             SET status = 'reversed', \
                 payment_reference = COALESCE(payment_reference, $5), \
                 retiring_at = NULL \
             WHERE processor = $1 AND session_id = $2 AND creator = $3 AND bundle_id = $4",
        )
        .bind(processor)
        .bind(session_id)
        .bind(creator)
        .bind(bundle_id)
        .bind(reference)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        if capture_claim.as_deref() == Some(session_id) {
            sqlx::query(
                "UPDATE correlations \
                 SET capture_claim = NULL, capture_claimed_at = NULL, \
                     capture_lease_token = NULL, capture_lease_until = NULL, \
                     updated_at = now() \
                 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(creator)
            .bind(bundle_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        let outcome = if state == "created" {
            if sess_status == "reversed" && reversal_seen_at.is_some() {
                ReversalOutcome::Unchanged
            } else {
                sqlx::query(
                    "UPDATE correlations \
                     SET reversal_seen_at = COALESCE(reversal_seen_at, $3), updated_at = now() \
                     WHERE creator = $1 AND bundle_id = $2",
                )
                .bind(creator)
                .bind(bundle_id)
                .bind(reversed_at)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                ReversalOutcome::SessionOnly
            }
        } else {
            // Repair a legacy row whose payment_intent equals this reversal's reference.
            let is_paying = if paid_session_id.as_deref() == Some(session_id) {
                true
            } else if paid_session_id.is_none() && payment_intent.as_deref() == Some(reference) {
                sqlx::query(
                    "UPDATE correlations \
                     SET paid_session_id = $3, session_id = $3, \
                         checkout_url = $4, checkout_expires_at = $5, updated_at = now() \
                     WHERE creator = $1 AND bundle_id = $2",
                )
                .bind(creator)
                .bind(bundle_id)
                .bind(session_id)
                .bind(&sess_url)
                .bind(sess_expires_at)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                true
            } else {
                false
            };

            if is_paying {
                match state.as_str() {
                    "paid" => {
                        sqlx::query(
                            "UPDATE correlations \
                             SET state = 'reversed', reversed_at = $3, \
                                 reversed_after_confirm = FALSE, updated_at = now() \
                             WHERE creator = $1 AND bundle_id = $2",
                        )
                        .bind(creator)
                        .bind(bundle_id)
                        .bind(reversed_at)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                        ReversalOutcome::Reversed
                    }
                    "confirmed" => {
                        sqlx::query(
                            "UPDATE correlations \
                             SET state = 'reversed', reversed_at = $3, \
                                 reversed_after_confirm = TRUE, updated_at = now() \
                             WHERE creator = $1 AND bundle_id = $2",
                        )
                        .bind(creator)
                        .bind(bundle_id)
                        .bind(reversed_at)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                        ReversalOutcome::ReversedAfterConfirm
                    }
                    _ => ReversalOutcome::Unchanged,
                }
            } else if sess_status == "reversed" {
                ReversalOutcome::Unchanged
            } else {
                ReversalOutcome::DuplicateReversed
            }
        };

        tx.commit().await.map_err(db_err)?;
        Ok(outcome)
    }
    async fn close_session(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some(corr) = sqlx::query(
            "SELECT capture_claim, capture_lease_until \
             FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(false);
        };
        let capture_claim: Option<String> = corr.try_get("capture_claim").map_err(db_err)?;
        let lease_until: Option<OffsetDateTime> =
            corr.try_get("capture_lease_until").map_err(db_err)?;
        if capture_claim.as_deref() == Some(session_id)
            || lease_until.is_some_and(|until| until > at)
        {
            return Ok(false);
        }
        let res = sqlx::query(
            "UPDATE checkout_sessions \
             SET status = 'closed', closed_at = COALESCE(closed_at, $5), retiring_at = NULL \
             WHERE processor = $3 AND session_id = $4 AND creator = $1 AND bundle_id = $2 \
               AND status IN ('open', 'unresolved')",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(processor)
        .bind(session_id)
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn mark_session_unresolved(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let locked = sqlx::query(
            "SELECT 1 FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if locked.is_none() {
            return Ok(false);
        }
        let res = sqlx::query(
            "UPDATE checkout_sessions SET status = 'unresolved' \
             WHERE processor = $3 AND session_id = $4 AND creator = $1 AND bundle_id = $2 \
               AND status = 'open'",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(processor)
        .bind(session_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn mark_session_seen(
        &self,
        processor: &str,
        session_id: &str,
        obs: SessionObservation,
    ) -> Result<(), StoreError> {
        let (final_mode, final_ts) = match obs.captures_final {
            None => (0i16, None),
            Some(Some(ts)) => (1i16, Some(ts)),
            Some(None) => (2i16, None),
        };
        let (refunded_mode, refunded_ts) = match obs.captures_refunded {
            None => (0i16, None),
            Some(Some(ts)) => (1i16, Some(ts)),
            Some(None) => (2i16, None),
        };
        let (unreadable_mode, unreadable_ts) = match obs.unreadable_since {
            None => (0i16, None),
            Some(Some(ts)) => (1i16, Some(ts)),
            Some(None) => (2i16, None),
        };
        sqlx::query(
            "UPDATE checkout_sessions SET \
               approved_seen_at = COALESCE(approved_seen_at, $3), \
               capture_seen_at = COALESCE(capture_seen_at, $4), \
               captures_final_at = CASE \
                 WHEN $5 = 1 THEN COALESCE(captures_final_at, $6) \
                 WHEN $5 = 2 THEN NULL \
                 ELSE captures_final_at END, \
               captures_refunded_at = CASE \
                 WHEN $7 = 1 THEN COALESCE(captures_refunded_at, $8) \
                 WHEN $7 = 2 THEN NULL \
                 ELSE captures_refunded_at END, \
               unreadable_since = CASE \
                 WHEN $9 = 1 THEN COALESCE(unreadable_since, $10) \
                 WHEN $9 = 2 THEN NULL \
                 ELSE unreadable_since END, \
               rechecked_at = COALESCE(rechecked_at, $11), \
               known_capture_id = COALESCE($12, known_capture_id), \
               capture_outcome = CASE \
                 WHEN $13 AND capture_outcome IN ('definitive', 'captured') \
                   AND NOT EXISTS ( \
                     SELECT 1 FROM correlations c \
                     WHERE c.creator = checkout_sessions.creator \
                       AND c.bundle_id = checkout_sessions.bundle_id \
                       AND c.capture_claim = checkout_sessions.session_id \
                   ) THEN NULL \
                 ELSE capture_outcome END \
             WHERE processor = $1 AND session_id = $2",
        )
        .bind(processor)
        .bind(session_id)
        .bind(obs.approved_seen)
        .bind(obs.capture_seen)
        .bind(final_mode)
        .bind(final_ts)
        .bind(refunded_mode)
        .bind(refunded_ts)
        .bind(unreadable_mode)
        .bind(unreadable_ts)
        .bind(obs.rechecked_at)
        .bind(obs.known_capture_id)
        .bind(obs.reset_definitive_outcome)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn claim_capture(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        now: OffsetDateTime,
        lease_duration: Duration,
        approval_window: Duration,
        trigger: CaptureTrigger,
    ) -> Result<Option<CaptureClaim>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some(corr) = sqlx::query(
            "SELECT state, paid_session_id, capture_claim, capture_lease_until \
             FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(None);
        };
        let Some(sess) = sqlx::query(
            "SELECT status, expires_at, capture_attempt, capture_outcome, capture_attempted_at \
             FROM checkout_sessions \
             WHERE processor = 'paypal' AND session_id = $1 AND creator = $2 AND bundle_id = $3 \
             FOR UPDATE",
        )
        .bind(session_id)
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(None);
        };

        let state: String = corr.try_get("state").map_err(db_err)?;
        let paid_session_id: Option<String> = corr.try_get("paid_session_id").map_err(db_err)?;
        let capture_claim: Option<String> = corr.try_get("capture_claim").map_err(db_err)?;
        let lease_until: Option<OffsetDateTime> =
            corr.try_get("capture_lease_until").map_err(db_err)?;
        let sess_status: String = sess.try_get("status").map_err(db_err)?;
        let expires_at: i64 = sess.try_get("expires_at").map_err(db_err)?;
        let capture_attempt: i32 = sess.try_get("capture_attempt").map_err(db_err)?;
        let capture_outcome = sess
            .try_get::<Option<String>, _>("capture_outcome")
            .map_err(db_err)?
            .and_then(|s| CaptureOutcome::parse(&s));
        let capture_attempted_at: Option<OffsetDateTime> =
            sess.try_get("capture_attempted_at").map_err(db_err)?;

        let window_end = expires_at.saturating_add(approval_window.as_secs() as i64);
        let claim_held_by_this = capture_claim.as_deref() == Some(session_id);
        if sess_status != "open"
            || now.unix_timestamp() >= window_end
            || state != "created"
            || paid_session_id.is_some()
            || capture_claim
                .as_deref()
                .is_some_and(|held| held != session_id)
            || lease_until.is_some_and(|until| until > now)
            || blocked_after_definitive_refusal(
                claim_held_by_this,
                capture_attempt,
                capture_outcome,
                capture_attempted_at,
                trigger,
            )
        {
            return Ok(None);
        }

        let lease_token = fresh_lease_token();
        let lease_until = now + lease_duration;

        sqlx::query(
            "UPDATE correlations \
             SET capture_claim = $3, \
                 capture_claimed_at = COALESCE(capture_claimed_at, $4), \
                 capture_lease_token = $5, \
                 capture_lease_until = $6, \
                 updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(session_id)
        .bind(now)
        .bind(&lease_token)
        .bind(lease_until)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        sqlx::query(
            "UPDATE checkout_sessions \
             SET capture_outcome = 'ambiguous', capture_attempted_at = $4 \
             WHERE processor = 'paypal' AND session_id = $3 AND creator = $1 AND bundle_id = $2",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(session_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(Some(CaptureClaim {
            lease_token,
            capture_attempt,
        }))
    }

    async fn record_capture_outcome(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        lease_token: &str,
        outcome: CaptureOutcome,
        known_capture_id: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some(corr) = sqlx::query(
            "SELECT capture_claim, capture_lease_token, capture_lease_until \
             FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(false);
        };
        let claim: Option<String> = corr.try_get("capture_claim").map_err(db_err)?;
        let token: Option<String> = corr.try_get("capture_lease_token").map_err(db_err)?;
        let until: Option<OffsetDateTime> = corr.try_get("capture_lease_until").map_err(db_err)?;
        if claim.as_deref() != Some(session_id)
            || token.as_deref() != Some(lease_token)
            || until.is_none_or(|u| u <= now)
        {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE checkout_sessions \
             SET capture_outcome = $4, \
                 capture_attempted_at = $5, \
                 known_capture_id = COALESCE($6, known_capture_id) \
             WHERE processor = 'paypal' AND session_id = $3 AND creator = $1 AND bundle_id = $2",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(session_id)
        .bind(outcome.as_str())
        .bind(now)
        .bind(known_capture_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn end_capture_attempt(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        lease_token: &str,
        release_claim: bool,
        reset_definitive_outcome: bool,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some(corr) = sqlx::query(
            "SELECT capture_claim, capture_lease_token, capture_lease_until \
             FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(false);
        };
        let claim: Option<String> = corr.try_get("capture_claim").map_err(db_err)?;
        let token: Option<String> = corr.try_get("capture_lease_token").map_err(db_err)?;
        let until: Option<OffsetDateTime> = corr.try_get("capture_lease_until").map_err(db_err)?;
        if token.as_deref() != Some(lease_token) || until.is_none_or(|u| u <= now) {
            return Ok(false);
        }
        let releasing = release_claim && claim.as_deref() == Some(session_id);
        if releasing {
            sqlx::query(
                "UPDATE correlations \
                 SET capture_claim = NULL, capture_claimed_at = NULL, \
                     capture_lease_token = NULL, capture_lease_until = NULL, \
                     updated_at = now() \
                 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(creator)
            .bind(bundle_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            sqlx::query(
                "UPDATE checkout_sessions \
                 SET capture_attempt = capture_attempt + 1, \
                     capture_outcome = CASE \
                       WHEN $4 AND capture_outcome IN ('definitive', 'captured') THEN NULL \
                       ELSE capture_outcome END \
                 WHERE processor = 'paypal' AND session_id = $3 AND creator = $1 AND bundle_id = $2",
            )
            .bind(creator)
            .bind(bundle_id)
            .bind(session_id)
            .bind(reset_definitive_outcome)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        } else {
            sqlx::query(
                "UPDATE correlations \
                 SET capture_lease_token = NULL, capture_lease_until = NULL, updated_at = now() \
                 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(creator)
            .bind(bundle_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn release_claim_outside_attempt(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        close_order: bool,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some(corr) = sqlx::query(
            "SELECT capture_claim, capture_lease_until \
             FROM correlations WHERE creator = $1 AND bundle_id = $2 FOR UPDATE",
        )
        .bind(creator)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(false);
        };
        let claim: Option<String> = corr.try_get("capture_claim").map_err(db_err)?;
        let until: Option<OffsetDateTime> = corr.try_get("capture_lease_until").map_err(db_err)?;
        if claim.as_deref() != Some(session_id) || until.is_some_and(|u| u > now) {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE correlations \
             SET capture_claim = NULL, capture_claimed_at = NULL, \
                 capture_lease_token = NULL, capture_lease_until = NULL, updated_at = now() \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(creator)
        .bind(bundle_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        if close_order {
            sqlx::query(
                "UPDATE checkout_sessions \
                 SET capture_attempt = capture_attempt + 1, \
                     status = CASE WHEN status IN ('open', 'unresolved') THEN 'closed' ELSE status END, \
                     closed_at = CASE WHEN status IN ('open', 'unresolved') THEN COALESCE(closed_at, $4) ELSE closed_at END \
                 WHERE processor = 'paypal' AND session_id = $3 AND creator = $1 AND bundle_id = $2",
            )
            .bind(creator)
            .bind(bundle_id)
            .bind(session_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        } else {
            sqlx::query(
                "UPDATE checkout_sessions SET capture_attempt = capture_attempt + 1 \
                 WHERE processor = 'paypal' AND session_id = $3 AND creator = $1 AND bundle_id = $2",
            )
            .bind(creator)
            .bind(bundle_id)
            .bind(session_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }
    async fn open_sessions(
        &self,
        expired_before_unix: i64,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE s.status = 'open' AND s.expires_at >= $1 \
             ORDER BY COALESCE(s.last_polled_at, s.minted_at) ASC, s.minted_at ASC, \
                      s.processor ASC, s.session_id ASC \
             LIMIT $2"
        ))
        .bind(expired_before_unix)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn aged_unverified_open_sessions(
        &self,
        window: OpenPollWindow,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let grace_secs = i64::try_from(window.expired_grace.as_secs()).unwrap_or(86_400);
        let limit = i64::try_from(OPEN_POLL_AGED_TAIL_LIMIT).unwrap_or(10);
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE s.status = 'open' \
               AND s.expires_at < $1 \
               AND s.expires_at >= $2 \
               AND NOT (c.state IN ('paid', 'confirmed', 'reversed') \
                        AND c.paid_session_id IS NULL \
                        AND COALESCE(c.processor, 'stripe') = s.processor \
                        AND c.session_id = s.session_id) \
               AND (s.last_polled_at IS NULL \
                    OR s.last_polled_at < to_timestamp(s.expires_at::double precision + $3::double precision) \
                    OR s.last_polled_at <= $4) \
             ORDER BY COALESCE(s.last_polled_at, s.minted_at) ASC, s.minted_at ASC, \
                      s.processor ASC, s.session_id ASC \
             LIMIT $5"
        ))
        .bind(window.expired_before_unix)
        .bind(window.horizon_expired_after_unix)
        .bind(grace_secs)
        .bind(window.aged_recheck_before)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn alert_expired_unverified_horizon(
        &self,
        window: OpenPollWindow,
        alerted_at: OffsetDateTime,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = sqlx::query(&format!(
            "WITH due AS ( \
                 SELECT s.processor, s.session_id \
                 FROM checkout_sessions s \
                 JOIN correlations c USING (creator, bundle_id) \
                 WHERE s.status = 'open' \
                   AND s.aged_alerted_at IS NULL \
                   AND s.expires_at < $1 \
                   AND NOT (c.state IN ('paid', 'confirmed', 'reversed') \
                            AND c.paid_session_id IS NULL \
                            AND COALESCE(c.processor, 'stripe') = s.processor \
                            AND c.session_id = s.session_id) \
                 ORDER BY s.expires_at ASC, s.minted_at ASC, s.processor ASC, s.session_id ASC \
                 LIMIT $3 \
                 FOR UPDATE OF s SKIP LOCKED \
             ), \
             updated AS ( \
                 UPDATE checkout_sessions AS s \
                 SET aged_alerted_at = $2 \
                 FROM due \
                 WHERE s.processor = due.processor AND s.session_id = due.session_id \
                 RETURNING s.* \
             ) \
             SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM updated s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             ORDER BY s.expires_at ASC, s.minted_at ASC, s.processor ASC, s.session_id ASC"
        ))
        .bind(window.horizon_expired_after_unix)
        .bind(alerted_at)
        .bind(AGED_HORIZON_ALERT_BATCH_LIMIT as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn mark_session_polled(
        &self,
        processor: &str,
        session_id: &str,
        polled_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE checkout_sessions \
             SET last_polled_at = GREATEST(COALESCE(last_polled_at, minted_at), minted_at, $3) \
             WHERE processor = $1 AND session_id = $2 AND status = 'open'",
        )
        .bind(processor)
        .bind(session_id)
        .bind(polled_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn paid_correlations(&self, limit: i64) -> Result<Vec<Correlation>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT} {CORR_FROM} \
             WHERE c.state = 'paid' AND c.session_id IS NOT NULL \
             ORDER BY c.amount_matched DESC, COALESCE(c.last_polled_at, c.created_at) ASC, \
                      c.paid_at ASC NULLS LAST, c.created_at ASC, c.creator ASC, c.bundle_id ASC \
             LIMIT $1"
        ))
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_correlation).collect()
    }

    async fn mark_paid_polled(
        &self,
        creator: &str,
        bundle_id: &str,
        polled_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE correlations \
             SET last_polled_at = GREATEST(COALESCE(last_polled_at, created_at), created_at, $3) \
             WHERE creator = $1 AND bundle_id = $2 AND state = 'paid'",
        )
        .bind(creator)
        .bind(bundle_id)
        .bind(polled_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn sessions_for(
        &self,
        creator: &str,
        bundle_id: &str,
    ) -> Result<Vec<SessionRecord>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {SESSION_COLUMNS_UNALIASED} FROM checkout_sessions \
             WHERE creator = $1 AND bundle_id = $2 \
             ORDER BY attempt ASC, minted_at ASC"
        ))
        .bind(creator)
        .bind(bundle_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(|r| row_to_session(r, "")).collect()
    }

    async fn find_by_payment_reference(
        &self,
        reference: &str,
    ) -> Result<Option<(Correlation, SessionRecord)>, StoreError> {
        let row = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE s.payment_reference = $1 LIMIT 1"
        ))
        .bind(reference)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(row_to_pair).transpose()
    }

    async fn find_legacy_by_payment_intent(
        &self,
        payment_intent: &str,
    ) -> Result<Option<Correlation>, StoreError> {
        let row = sqlx::query(&format!(
            "SELECT {CORR_SELECT} {CORR_FROM} \
             WHERE c.payment_intent = $1 AND c.paid_session_id IS NULL LIMIT 1"
        ))
        .bind(payment_intent)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(row_to_correlation).transpose()
    }

    async fn find_session(
        &self,
        processor: &str,
        session_id: &str,
    ) -> Result<Option<(Correlation, SessionRecord)>, StoreError> {
        let row = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE s.processor = $1 AND s.session_id = $2 LIMIT 1"
        ))
        .bind(processor)
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(row_to_pair).transpose()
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

    async fn confirmed_due_for_reversal_check(
        &self,
        confirmed_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Vec<Correlation>, StoreError> {
        let regular_sql = format!(
            "SELECT {CORR_SELECT} {CORR_FROM} \
             WHERE c.state = 'confirmed' AND c.session_id IS NOT NULL \
               AND c.reversal_retry_after IS NULL \
               AND c.confirmed_at >= $1 \
               AND (c.reversal_checked_at IS NULL OR c.reversal_checked_at <= $2) \
             ORDER BY c.reversal_checked_at ASC NULLS FIRST, c.confirmed_at ASC, \
                      c.creator ASC, c.bundle_id ASC \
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
            .iter()
            .map(row_to_correlation)
            .collect::<Result<_, _>>()?;

        let retry_limit =
            i64::try_from(REVERSAL_CHECK_BATCH_LIMIT.saturating_sub(regular.len())).unwrap_or(10);
        let retry_rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT} {CORR_FROM} \
             WHERE c.state = 'confirmed' AND c.session_id IS NOT NULL \
               AND c.reversal_retry_after IS NOT NULL \
               AND c.confirmed_at >= $1 \
               AND c.reversal_retry_after <= $2 \
             ORDER BY c.reversal_retry_after ASC, c.confirmed_at ASC, \
                      c.creator ASC, c.bundle_id ASC \
             LIMIT $3"
        ))
        .bind(confirmed_after)
        .bind(now)
        .bind(retry_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let retries: Vec<Correlation> = retry_rows
            .iter()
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
            for row in &extra_rows {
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
            "UPDATE correlations \
             SET reversal_failures = LEAST(reversal_failures + 1, 1000000), \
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

    async fn duplicates_due_for_reversal_check(
        &self,
        paid_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE s.status = 'paid' \
               AND ( \
                 (c.paid_session_id IS NOT NULL AND s.session_id <> c.paid_session_id) \
                 OR (c.state = 'reversed' AND c.paid_session_id IS NULL AND c.payment_intent IS NULL) \
               ) \
               AND s.paid_at >= $1 \
               AND (s.reversal_checked_at IS NULL OR s.reversal_checked_at <= $2) \
             ORDER BY s.reversal_checked_at ASC NULLS FIRST, s.paid_at ASC LIMIT $3"
        ))
        .bind(paid_after)
        .bind(checked_before)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn duplicates_past_watch_window_unalerted(
        &self,
        paid_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE s.status = 'paid' \
               AND ( \
                 (c.paid_session_id IS NOT NULL AND s.session_id <> c.paid_session_id) \
                 OR (c.state = 'reversed' AND c.paid_session_id IS NULL AND c.payment_intent IS NULL) \
               ) \
               AND s.paid_at < $1 \
               AND s.watch_expired_alerted_at IS NULL \
             ORDER BY s.paid_at ASC LIMIT $2"
        ))
        .bind(paid_before)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn mark_duplicate_watch_alerted(
        &self,
        processor: &str,
        session_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let res = sqlx::query(
            "UPDATE checkout_sessions SET watch_expired_alerted_at = $3 \
             WHERE processor = $1 AND session_id = $2 AND watch_expired_alerted_at IS NULL",
        )
        .bind(processor)
        .bind(session_id)
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn mark_session_reversal_checked(
        &self,
        processor: &str,
        session_id: &str,
        checked_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE checkout_sessions SET reversal_checked_at = $3 \
             WHERE processor = $1 AND session_id = $2",
        )
        .bind(processor)
        .bind(session_id)
        .bind(checked_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn unresolved_due_for_recheck(
        &self,
        checked_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE s.status = 'unresolved' \
               AND (s.reversal_checked_at IS NULL OR s.reversal_checked_at <= $1) \
             ORDER BY s.reversal_checked_at ASC NULLS FIRST, s.minted_at ASC LIMIT $2"
        ))
        .bind(checked_before)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn closed_attempted_due_for_recheck(
        &self,
        closed_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE s.processor = 'paypal' AND s.status = 'closed' \
               AND s.capture_attempted_at IS NOT NULL \
               AND s.closed_at >= $1 \
               AND COALESCE(s.reversal_checked_at, s.closed_at) <= $2 \
             ORDER BY s.reversal_checked_at ASC NULLS FIRST, s.closed_at ASC LIMIT $3"
        ))
        .bind(closed_after)
        .bind(checked_before)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn stuck_capture_claims(
        &self,
        now: OffsetDateTime,
        settle_offset: Duration,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM correlations c \
             JOIN checkout_sessions s \
               ON s.processor = 'paypal' AND s.session_id = c.capture_claim \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE c.capture_claim IS NOT NULL \
               AND s.expires_at + $1 < $2 \
             ORDER BY c.capture_claimed_at ASC NULLS FIRST LIMIT $3"
        ))
        .bind(settle_offset.as_secs() as i64)
        .bind(now.unix_timestamp())
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn unlogged_operator_releases(
        &self,
        limit: i64,
    ) -> Result<Vec<OperatorAuditEntry>, StoreError> {
        let rows = sqlx::query(
            "SELECT a.id, a.action, a.creator, a.bundle_id, a.session_id, a.operator, a.evidence, a.at \
             FROM operator_audit a \
             JOIN correlations c USING (creator, bundle_id) \
             WHERE a.action = 'release_capture_claim' \
               AND a.logged_at IS NULL \
               AND c.capture_claim IS DISTINCT FROM a.session_id \
             ORDER BY a.id ASC LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter()
            .map(|r| {
                Ok(OperatorAuditEntry {
                    id: r.try_get("id").map_err(db_err)?,
                    action: r.try_get("action").map_err(db_err)?,
                    creator: r.try_get("creator").map_err(db_err)?,
                    bundle_id: r.try_get("bundle_id").map_err(db_err)?,
                    session_id: r.try_get("session_id").map_err(db_err)?,
                    operator: r.try_get("operator").map_err(db_err)?,
                    evidence: r.try_get("evidence").map_err(db_err)?,
                    at: r.try_get("at").map_err(db_err)?,
                })
            })
            .collect()
    }

    async fn mark_operator_audit_logged(
        &self,
        id: i64,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let res = sqlx::query(
            "UPDATE operator_audit SET logged_at = $2 WHERE id = $1 AND logged_at IS NULL",
        )
        .bind(id)
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn active_capture_claims(
        &self,
    ) -> Result<Vec<(Correlation, Option<SessionRecord>)>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM correlations c \
             LEFT JOIN checkout_sessions s \
               ON s.processor = 'paypal' AND s.session_id = c.capture_claim \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE c.capture_claim IS NOT NULL \
             ORDER BY c.creator, c.bundle_id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter()
            .map(|r| {
                let corr = row_to_correlation(r)?;
                let sid: Option<String> = r.try_get("s_session_id").map_err(db_err)?;
                let sess = match sid {
                    Some(_) => Some(row_to_session(r, "s_")?),
                    None => None,
                };
                Ok((corr, sess))
            })
            .collect()
    }

    async fn rollback_reconcile_scope(
        &self,
        gate: GateResults,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let predicate = if gate.paypal_auto_capture {
            "s.processor = 'paypal' AND ( \
               (s.session_id IS DISTINCT FROM c.paid_session_id \
                AND s.capture_attempted_at IS NOT NULL \
                AND s.capture_seen_at IS NULL \
                AND s.rechecked_at IS NULL) \
               OR (c.paid_session_id IS NOT NULL AND s.session_id <> c.paid_session_id) \
               OR (c.paid_session_id IS NULL \
                   AND (c.state <> 'created' OR s.session_id IS DISTINCT FROM c.session_id)) \
             )"
        } else {
            "s.processor = 'paypal' \
             AND s.session_id IS DISTINCT FROM c.paid_session_id \
             AND s.capture_attempted_at IS NOT NULL \
             AND s.capture_seen_at IS NULL \
             AND s.rechecked_at IS NULL"
        };
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE {predicate} \
             ORDER BY s.creator, s.bundle_id, s.session_id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn rollback_precondition_query_a(
        &self,
        gate: GateResults,
        now: OffsetDateTime,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = if !gate.redelivery_horizon {
            sqlx::query(&format!(
                "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
                 FROM checkout_sessions s \
                 JOIN correlations c USING (creator, bundle_id) \
                 LEFT JOIN checkout_sessions cur \
                   ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
                 WHERE s.processor = 'paypal' \
                   AND s.capture_seen_at IS NOT NULL \
                   AND s.session_id IS DISTINCT FROM c.paid_session_id \
                 ORDER BY s.creator, s.bundle_id, s.session_id"
            ))
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
        } else {
            let cutoff = now - WEBHOOK_REDELIVERY_HORIZON;
            let col = if gate.decline_final {
                "s.captures_final_at"
            } else {
                "s.captures_refunded_at"
            };
            sqlx::query(&format!(
                "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
                 FROM checkout_sessions s \
                 JOIN correlations c USING (creator, bundle_id) \
                 LEFT JOIN checkout_sessions cur \
                   ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
                 WHERE s.processor = 'paypal' \
                   AND s.capture_seen_at IS NOT NULL \
                   AND s.session_id IS DISTINCT FROM c.paid_session_id \
                   AND ({col} IS NULL OR {col} > $1) \
                 ORDER BY s.creator, s.bundle_id, s.session_id"
            ))
            .bind(cutoff)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
        };
        rows.iter().map(row_to_pair).collect()
    }

    async fn legacy_no_payer_reversed_rows(&self) -> Result<Vec<Correlation>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT} {CORR_FROM} \
             WHERE c.state = 'reversed' AND c.paid_session_id IS NULL AND c.payment_intent IS NULL \
             ORDER BY c.creator, c.bundle_id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_correlation).collect()
    }

    async fn unrefunded_duplicates_and_no_payer(
        &self,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = sqlx::query(&format!(
            "SELECT {CORR_SELECT}, {SESSION_SELECT_ALIASED} \
             FROM checkout_sessions s \
             JOIN correlations c USING (creator, bundle_id) \
             LEFT JOIN checkout_sessions cur \
               ON cur.processor = COALESCE(c.processor, 'stripe') AND cur.session_id = c.session_id \
             WHERE s.status = 'paid' \
               AND ( \
                 (c.paid_session_id IS NOT NULL AND s.session_id <> c.paid_session_id) \
                 OR (c.state = 'reversed' AND c.paid_session_id IS NULL AND c.payment_intent IS NULL) \
               ) \
             ORDER BY s.creator, s.bundle_id, s.session_id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_pair).collect()
    }

    async fn healthy(&self) -> bool {
        sqlx::query("SELECT 1").execute(&self.pool).await.is_ok()
    }
}
