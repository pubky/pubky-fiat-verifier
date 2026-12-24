//! In-memory `CorrelationStore` implementation for deterministic unit and HTTP
//! tests. Enforces the exact same guards, UNIQUE `payment_reference` rule, and
//! lock order (`rows`, then `meta`, then `sessions`) as `PostgresStore` (§4.3).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;

use crate::gate::{fresh_lease_token, CaptureOutcome, GateResults, WEBHOOK_REDELIVERY_HORIZON};
use crate::store::{
    blocked_after_definitive_refusal, log_session_paid_alerts, CaptureClaim, CaptureTrigger,
    Correlation, CorrelationState, CorrelationStore, InsertOutcome, NewCorrelation, OpenPollWindow,
    OperatorAuditEntry, ReversalOutcome, SessionObservation, SessionPaid, SessionRecord,
    SessionStatus, StoreError, AGED_HORIZON_ALERT_BATCH_LIMIT, OPEN_POLL_AGED_TAIL_LIMIT,
    REVERSAL_CHECK_BATCH_LIMIT, REVERSAL_REGULAR_QUOTA,
};

/// Columns `PostgresStore` keeps outside `Correlation`.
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
    pub legacy_repair_warned_at: Option<OffsetDateTime>,
}

fn is_unrepaired_legacy_non_created_session(row: &Correlation, sess: &SessionRecord) -> bool {
    matches!(
        row.state,
        CorrelationState::Paid | CorrelationState::Confirmed | CorrelationState::Reversed
    ) && row.paid_session_id.is_none()
        && row.processor.as_deref().unwrap_or("stripe") == sess.processor
        && row.session_id.as_deref() == Some(sess.session_id.as_str())
}

/// Signals `reached` once the next `record_session` has been applied, then
/// holds that call until `resume` fires.
struct RecordSessionPause {
    reached: tokio::sync::oneshot::Sender<()>,
    resume: tokio::sync::oneshot::Receiver<()>,
}

#[derive(Default)]
pub struct MemoryStore {
    rows: Mutex<HashMap<(String, String), Correlation>>,
    meta: Mutex<HashMap<(String, String), RowMeta>>,
    sessions: Mutex<HashMap<(String, String), SessionRecord>>,
    watch_alerted: Mutex<HashSet<(String, String)>>,
    aged_alerted: Mutex<HashSet<(String, String)>>,
    operator_audit: Mutex<Vec<(OperatorAuditEntry, Option<OffsetDateTime>)>>,
    events: Mutex<HashSet<String>>,
    gets: std::sync::atomic::AtomicUsize,
    record_session_pause: Mutex<Option<RecordSessionPause>>,
    mark_paid_pause: Mutex<Option<(String, RecordSessionPause)>>,
    begin_retire_pause: Mutex<Option<RecordSessionPause>>,
    fail_next_adopt: std::sync::atomic::AtomicBool,
    fail_next_find_session: std::sync::atomic::AtomicBool,
    fail_next_record_capture_outcome: std::sync::atomic::AtomicBool,
    fail_mark_session_seen_countdown: std::sync::atomic::AtomicUsize,
    fail_next_end_capture_attempt: std::sync::atomic::AtomicBool,
}

impl MemoryStore {
    pub fn get_calls(&self) -> usize {
        self.gets.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn fail_next_adopt(&self) {
        self.fail_next_adopt
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn fail_next_find_session(&self) {
        self.fail_next_find_session
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn fail_next_record_capture_outcome(&self) {
        self.fail_next_record_capture_outcome
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn fail_mark_session_seen_on_call(&self, nth: usize) {
        self.fail_mark_session_seen_countdown
            .store(nth, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn fail_next_end_capture_attempt(&self) {
        self.fail_next_end_capture_attempt
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn pause_next_begin_retire(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *self.begin_retire_pause.lock().unwrap() = Some(RecordSessionPause {
            reached: reached_tx,
            resume: resume_rx,
        });
        (reached_rx, resume_tx)
    }

    /// Test helper: sets `session_id` without a URL/expiry (simulates a
    /// corrupt legacy row that `adopt_current_session` cannot backfill).
    pub fn set_corrupt_legacy_session_without_url(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
    ) {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .get_mut(&(creator.to_owned(), bundle_id.to_owned()))
            .expect("row must exist");
        row.processor = Some("stripe".to_owned());
        row.session_id = Some(session_id.to_owned());
        row.checkout_url = None;
        row.checkout_expires_at = None;
        row.session_attempt = 1;
    }

    pub fn pause_next_mark_session_paid_for(
        &self,
        session_id: &str,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *self.mark_paid_pause.lock().unwrap() = Some((
            session_id.to_owned(),
            RecordSessionPause {
                reached: reached_tx,
                resume: resume_rx,
            },
        ));
        (reached_rx, resume_tx)
    }

    pub fn pause_next_record_session(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *self.record_session_pause.lock().unwrap() = Some(RecordSessionPause {
            reached: reached_tx,
            resume: resume_rx,
        });
        (reached_rx, resume_tx)
    }

    pub fn meta(&self, creator: &str, bundle_id: &str) -> RowMeta {
        self.meta
            .lock()
            .unwrap()
            .get(&(creator.to_owned(), bundle_id.to_owned()))
            .copied()
            .unwrap_or_default()
    }

    /// Test helper: writes a session directly onto `correlations` without
    /// inserting a `checkout_sessions` ledger row (simulating pre-ledger code).
    #[allow(clippy::too_many_arguments)]
    pub fn set_legacy_session_without_ledger(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: Option<&str>,
        session_id: &str,
        checkout_url: &str,
        checkout_expires_at: i64,
        attempt: i32,
        return_origin: Option<&str>,
    ) {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .get_mut(&(creator.to_owned(), bundle_id.to_owned()))
            .expect("row must exist");
        row.processor = processor.map(str::to_owned);
        row.session_id = Some(session_id.to_owned());
        row.checkout_url = Some(checkout_url.to_owned());
        row.checkout_expires_at = Some(checkout_expires_at);
        row.session_attempt = attempt;
        row.return_origin = return_origin.map(str::to_owned);
    }

    /// Test helper: writes an unadoptable legacy session (`session_id` set,
    /// `checkout_url = None`, `checkout_expires_at = None`, no ledger row).
    pub fn set_unadoptable_legacy_session(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: Option<&str>,
        session_id: &str,
    ) {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .get_mut(&(creator.to_owned(), bundle_id.to_owned()))
            .expect("row must exist");
        row.processor = processor.map(str::to_owned);
        row.session_id = Some(session_id.to_owned());
        row.checkout_url = None;
        row.checkout_expires_at = None;
        row.session_attempt = 1;
    }

    /// Test helper: simulates a stale cached `correlations.session_id` pointing
    /// to a different session while `paid_session_id` points to the real payer.
    pub fn set_cached_session_id(&self, creator: &str, bundle_id: &str, session_id: &str) {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .get_mut(&(creator.to_owned(), bundle_id.to_owned()))
            .expect("row must exist");
        row.session_id = Some(session_id.to_owned());
    }

    /// Test helper: simulates pre-ledger `ac6cb8dc` row-scoped `mark_paid`.
    pub fn legacy_mark_paid(
        &self,
        creator: &str,
        bundle_id: &str,
        amount_matched: bool,
        payment_intent: Option<&str>,
        paid_at: OffsetDateTime,
    ) {
        let mut rows = self.rows.lock().unwrap();
        if let Some(row) = rows.get_mut(&(creator.to_owned(), bundle_id.to_owned())) {
            if row.state == CorrelationState::Created {
                row.state = CorrelationState::Paid;
                row.amount_matched = amount_matched;
                if let Some(pi) = payment_intent {
                    row.payment_intent = Some(pi.to_owned());
                }
                row.paid_at = Some(paid_at);
            }
        }
    }

    /// Test helper: simulates pre-ledger `ac6cb8dc` row-scoped `mark_confirmed`.
    pub fn legacy_mark_confirmed(
        &self,
        creator: &str,
        bundle_id: &str,
        confirmed_at: OffsetDateTime,
    ) {
        let key = (creator.to_owned(), bundle_id.to_owned());
        let mut rows = self.rows.lock().unwrap();
        if let Some(row) = rows.get_mut(&key) {
            if row.state == CorrelationState::Paid {
                row.state = CorrelationState::Confirmed;
                let mut meta = self.meta.lock().unwrap();
                let entry = meta.entry(key).or_default();
                entry.confirmed_at = Some(confirmed_at);
                entry.reversal_checked_at = Some(confirmed_at);
            }
        }
    }

    /// Test helper: overrides `created_at` on an existing correlation row.
    pub fn set_created_at(&self, creator: &str, bundle_id: &str, created_at: OffsetDateTime) {
        let key = (creator.to_owned(), bundle_id.to_owned());
        let mut rows = self.rows.lock().unwrap();
        if let Some(row) = rows.get_mut(&key) {
            row.created_at = created_at;
        }
        self.meta.lock().unwrap().entry(key).or_default().created_at = Some(created_at);
    }

    /// Test helper: seeds PR #5 correlation-level metadata (`last_polled_at`,
    /// `unpaid_verified_at`, `aged_alerted_at`) before `adopt_current_session`.
    pub fn set_pr5_legacy_meta(
        &self,
        creator: &str,
        bundle_id: &str,
        last_polled_at: Option<OffsetDateTime>,
        unpaid_verified_at: Option<OffsetDateTime>,
        aged_alerted_at: Option<OffsetDateTime>,
    ) {
        let key = (creator.to_owned(), bundle_id.to_owned());
        let _rows = self.rows.lock().unwrap();
        let mut meta = self.meta.lock().unwrap();
        let entry = meta.entry(key).or_default();
        entry.last_polled_at = last_polled_at;
        entry.unpaid_verified_at = unpaid_verified_at;
        entry.aged_alerted_at = aged_alerted_at;
    }

    /// Test helper: overrides `minted_at` on an existing session row.
    pub fn set_session_minted_at(
        &self,
        processor: &str,
        session_id: &str,
        minted_at: OffsetDateTime,
    ) {
        if let Some(sess) = self
            .sessions
            .lock()
            .unwrap()
            .get_mut(&(processor.to_owned(), session_id.to_owned()))
        {
            sess.minted_at = minted_at;
        }
    }

    /// Test helper: returns whether an open session has been marked as having
    /// emitted its final-horizon aged-unverified alert.
    pub fn is_aged_alerted(&self, processor: &str, session_id: &str) -> bool {
        self.aged_alerted
            .lock()
            .unwrap()
            .contains(&(processor.to_owned(), session_id.to_owned()))
    }

    /// Test helper: simulates pre-ledger `ac6cb8dc` row-scoped `mark_reversed`
    /// (leaves `payment_intent` untouched, so a `created` row becomes a legacy
    /// no-payer `reversed` row).
    pub fn legacy_mark_reversed(
        &self,
        creator: &str,
        bundle_id: &str,
        reversed_at: OffsetDateTime,
    ) {
        let key = (creator.to_owned(), bundle_id.to_owned());
        let mut rows = self.rows.lock().unwrap();
        if let Some(row) = rows.get_mut(&key) {
            if row.state != CorrelationState::Reversed {
                let after = row.state == CorrelationState::Confirmed;
                row.state = CorrelationState::Reversed;
                let mut meta = self.meta.lock().unwrap();
                let entry = meta.entry(key).or_default();
                entry.reversed_at = Some(reversed_at);
                entry.reversed_after_confirm = after;
            }
        }
    }

    /// Test helper: simulates the §4.6 operator release SQL on `MemoryStore`.
    pub fn operator_release_claim(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        operator: &str,
        evidence: &str,
        now: OffsetDateTime,
    ) -> Option<i64> {
        let key = (creator.to_owned(), bundle_id.to_owned());
        let mut rows = self.rows.lock().unwrap();
        let row = rows.get_mut(&key)?;
        if row.capture_claim.as_deref() != Some(session_id)
            || row.capture_lease_until.is_some_and(|u| u > now)
        {
            return None;
        }
        row.capture_claim = None;
        row.capture_claimed_at = None;
        row.capture_lease_token = None;
        row.capture_lease_until = None;
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(sess) = sessions.get_mut(&("paypal".to_owned(), session_id.to_owned())) {
            if sess.creator == creator
                && sess.bundle_id == bundle_id
                && matches!(sess.status, SessionStatus::Open | SessionStatus::Unresolved)
            {
                sess.status = SessionStatus::Closed;
                sess.closed_at.get_or_insert(now);
                sess.capture_attempt += 1;
            }
        }
        let mut audit = self.operator_audit.lock().unwrap();
        let id = audit.len() as i64 + 1;
        audit.push((
            OperatorAuditEntry {
                id,
                action: "release_capture_claim".to_owned(),
                creator: creator.to_owned(),
                bundle_id: bundle_id.to_owned(),
                session_id: Some(session_id.to_owned()),
                operator: operator.to_owned(),
                evidence: evidence.to_owned(),
                at: now,
            },
            None,
        ));
        Some(id)
    }

    /// Joins `session_status` and `retiring_at` from `sessions` using the stored
    /// `processor` (matching Postgres `LEFT JOIN`). Caller must hold `rows` and
    /// `sessions` in lock order.
    fn hydrate_row(
        row: &Correlation,
        sessions: &HashMap<(String, String), SessionRecord>,
    ) -> Correlation {
        let mut out = row.clone();
        if let Some(sid) = row.session_id.as_ref() {
            let proc = row.processor.as_deref().unwrap_or("stripe").to_owned();
            if let Some(sess) = sessions.get(&(proc, sid.clone())) {
                out.session_status = Some(sess.status);
                out.retiring_at = sess.retiring_at;
                out.session_capture_attempt = Some(sess.capture_attempt);
                return out;
            }
        }
        out.session_status = None;
        out.retiring_at = None;
        out.session_capture_attempt = None;
        out
    }

    fn check_unique_payment_reference(
        sessions: &HashMap<(String, String), SessionRecord>,
        processor: &str,
        session_id: &str,
        reference: &str,
    ) -> Result<(), StoreError> {
        let conflict = sessions.iter().any(|((p, s), rec)| {
            (p != processor || s != session_id)
                && rec.payment_reference.as_deref() == Some(reference)
        });
        if conflict {
            Err(StoreError::Failed(
                "duplicate key value violates unique constraint \"checkout_sessions_payment_reference_idx\"".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_record_session(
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
    ) -> bool {
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.get_mut(&(creator.to_owned(), bundle_id.to_owned())) else {
            return false;
        };
        if row.state != CorrelationState::Created || row.reversal_seen_at.is_some() {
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
        if row.return_origin.is_some() && row.return_origin.as_deref() != return_origin {
            return false;
        }
        let wholly_unbound = row.processor.is_none() && row.session_id.is_none();
        let effective_processor = row
            .processor
            .as_deref()
            .or_else(|| row.session_id.as_deref().map(|_| "stripe"));
        if !wholly_unbound && effective_processor != Some(processor) {
            return false;
        }
        let prev_proc = row.processor.clone().unwrap_or_else(|| "stripe".to_owned());
        let prev_sid = row.session_id.clone();

        row.processor = Some(processor.to_owned());
        row.session_id = Some(session_id.to_owned());
        row.checkout_url = Some(checkout_url.to_owned());
        row.checkout_expires_at = Some(checkout_expires_at);
        row.session_attempt = session_attempt;
        if let Some(origin) = return_origin {
            row.return_origin = Some(origin.to_owned());
        }

        let mut sessions = self.sessions.lock().unwrap();
        if let Some(prev_sid) = prev_sid.filter(|prev| prev != session_id) {
            if let Some(prev_rec) = sessions.get_mut(&(prev_proc, prev_sid)) {
                prev_rec.superseded_at.get_or_insert(now);
            }
        }
        sessions
            .entry((processor.to_owned(), session_id.to_owned()))
            .or_insert_with(|| SessionRecord {
                processor: processor.to_owned(),
                session_id: session_id.to_owned(),
                creator: creator.to_owned(),
                bundle_id: bundle_id.to_owned(),
                attempt: session_attempt,
                return_origin: return_origin.map(str::to_owned),
                checkout_url: checkout_url.to_owned(),
                expires_at: checkout_expires_at,
                status: SessionStatus::Open,
                payment_reference: None,
                amount_matched: false,
                paid_at: None,
                closed_at: None,
                superseded_at: None,
                retiring_at: None,
                approved_seen_at: None,
                capture_seen_at: None,
                unreadable_since: None,
                capture_attempt: 0,
                capture_outcome: None,
                capture_attempted_at: None,
                known_capture_id: None,
                captures_final_at: None,
                captures_refunded_at: None,
                rechecked_at: None,
                last_polled_at: None,
                reversal_checked_at: None,
                minted_at: now,
            });
        true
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
                paid_session_id: None,
                capture_claim: None,
                capture_claimed_at: None,
                capture_lease_token: None,
                capture_lease_until: None,
                reversal_seen_at: None,
                mint_nonce: 0,
                session_status: None,
                retiring_at: None,
                session_capture_attempt: None,
            },
        );
        self.meta.lock().unwrap().entry(key).or_default().created_at = Some(created_at);
        Ok(InsertOutcome::Inserted)
    }

    async fn get(&self, creator: &str, bundle_id: &str) -> Result<Option<Correlation>, StoreError> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        Ok(rows
            .get(&(creator.to_owned(), bundle_id.to_owned()))
            .map(|r| Self::hydrate_row(r, &sessions)))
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
        let applied = self.apply_record_session(
            creator,
            bundle_id,
            processor,
            session_id,
            checkout_url,
            checkout_expires_at,
            session_attempt,
            return_origin,
            now,
        );
        let pause = self.record_session_pause.lock().unwrap().take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.await;
        }
        Ok(applied)
    }

    async fn adopt_current_session(
        &self,
        creator: &str,
        bundle_id: &str,
        _now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        if self
            .fail_next_adopt
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::Failed(
                "injected adopt_current_session error".to_owned(),
            ));
        }
        let key = (creator.to_owned(), bundle_id.to_owned());
        let mut rows = self.rows.lock().unwrap();
        let meta = self.meta.lock().unwrap();
        let mut sessions = self.sessions.lock().unwrap();
        let mut alerted = self.aged_alerted.lock().unwrap();
        if let Some(row) = rows.get_mut(&key) {
            if let (Some(sid), Some(url), Some(exp)) = (
                row.session_id.clone(),
                row.checkout_url.clone(),
                row.checkout_expires_at,
            ) {
                let proc = match row.processor.clone() {
                    Some(p) => p,
                    None => {
                        row.processor = Some("stripe".to_owned());
                        "stripe".to_owned()
                    }
                };
                let row_meta = meta.get(&key).copied().unwrap_or_default();
                let grace_end =
                    OffsetDateTime::from_unix_timestamp(exp.saturating_add(86_400)).ok();
                let verified_unpaid = row.state == CorrelationState::Created
                    && matches!(
                        (row_meta.unpaid_verified_at, grace_end),
                        (Some(v), Some(g)) if v >= g
                    );
                let (status, closed_at) = if verified_unpaid {
                    (SessionStatus::Closed, row_meta.unpaid_verified_at)
                } else {
                    (SessionStatus::Open, None)
                };
                let last_polled_at = if row.state == CorrelationState::Created {
                    row_meta.last_polled_at
                } else {
                    None
                };
                let inserted = !sessions.contains_key(&(proc.clone(), sid.clone()));
                sessions
                    .entry((proc.clone(), sid.clone()))
                    .or_insert_with(|| SessionRecord {
                        processor: proc.clone(),
                        session_id: sid.clone(),
                        creator: row.creator.clone(),
                        bundle_id: row.bundle_id.clone(),
                        attempt: row.session_attempt,
                        return_origin: row.return_origin.clone(),
                        checkout_url: url,
                        expires_at: exp,
                        status,
                        payment_reference: None,
                        amount_matched: false,
                        paid_at: None,
                        closed_at,
                        superseded_at: None,
                        retiring_at: None,
                        approved_seen_at: None,
                        capture_seen_at: None,
                        unreadable_since: None,
                        capture_attempt: 0,
                        capture_outcome: None,
                        capture_attempted_at: None,
                        known_capture_id: None,
                        captures_final_at: None,
                        captures_refunded_at: None,
                        rechecked_at: None,
                        last_polled_at,
                        reversal_checked_at: None,
                        minted_at: row.created_at,
                    });
                if inserted && row_meta.aged_alerted_at.is_some() {
                    alerted.insert((proc, sid));
                }
            }
        }
        Ok(())
    }

    async fn unadopted_correlations(
        &self,
        limit: i64,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = rows
            .values()
            .filter(|r| {
                r.checkout_url.is_some()
                    && r.checkout_expires_at.is_some()
                    && r.session_id.as_ref().is_some_and(|s| {
                        let p = r.processor.as_deref().unwrap_or("stripe").to_owned();
                        !sessions.contains_key(&(p, s.clone()))
                    })
            })
            .map(|r| (r.creator.clone(), r.bundle_id.clone()))
            .collect();
        out.sort();
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    async fn legacy_rows_awaiting_repair(
        &self,
        warned_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<Correlation>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let meta = self.meta.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = rows
            .values()
            .filter(|r| {
                matches!(
                    r.state,
                    CorrelationState::Paid
                        | CorrelationState::Confirmed
                        | CorrelationState::Reversed
                ) && r.paid_session_id.is_none()
                    && r.payment_intent.is_some()
                    && meta
                        .get(&(r.creator.clone(), r.bundle_id.clone()))
                        .and_then(|m| m.legacy_repair_warned_at)
                        .is_none_or(|t| t <= warned_before)
            })
            .map(|r| {
                let warned = meta
                    .get(&(r.creator.clone(), r.bundle_id.clone()))
                    .and_then(|m| m.legacy_repair_warned_at);
                (warned, Self::hydrate_row(r, &sessions))
            })
            .collect();
        out.sort_by(|(wa, a), (wb, b)| {
            (wa.is_some(), *wa, &a.creator, &a.bundle_id).cmp(&(
                wb.is_some(),
                *wb,
                &b.creator,
                &b.bundle_id,
            ))
        });
        out.truncate(limit.max(0) as usize);
        Ok(out.into_iter().map(|(_, c)| c).collect())
    }

    async fn mark_legacy_repair_warned(
        &self,
        creator: &str,
        bundle_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let key = (creator.to_owned(), bundle_id.to_owned());
        let rows = self.rows.lock().unwrap();
        if !rows.contains_key(&key) {
            return Ok(false);
        }
        let mut meta = self.meta.lock().unwrap();
        let entry = meta.entry(key).or_default();
        let was_null = entry.legacy_repair_warned_at.is_none();
        entry.legacy_repair_warned_at = Some(at);
        Ok(was_null)
    }

    async fn mark_legacy_row_reversed(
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
        if row.paid_session_id.is_some() || row.state == CorrelationState::Reversed {
            return Ok(ReversalOutcome::Unchanged);
        }
        match row.state {
            CorrelationState::Created => {
                row.reversal_seen_at.get_or_insert(reversed_at);
                Ok(ReversalOutcome::SessionOnly)
            }
            CorrelationState::Paid => {
                row.state = CorrelationState::Reversed;
                row.reversal_seen_at.get_or_insert(reversed_at);
                row.capture_claim = None;
                row.capture_claimed_at = None;
                row.capture_lease_token = None;
                row.capture_lease_until = None;
                let mut meta = self.meta.lock().unwrap();
                let entry = meta.entry(key).or_default();
                entry.reversed_at = Some(reversed_at);
                Ok(ReversalOutcome::Reversed)
            }
            CorrelationState::Confirmed => {
                row.state = CorrelationState::Reversed;
                row.reversal_seen_at.get_or_insert(reversed_at);
                row.capture_claim = None;
                row.capture_claimed_at = None;
                row.capture_lease_token = None;
                row.capture_lease_until = None;
                let mut meta = self.meta.lock().unwrap();
                let entry = meta.entry(key).or_default();
                entry.reversed_at = Some(reversed_at);
                entry.reversed_after_confirm = true;
                Ok(ReversalOutcome::ReversedAfterConfirm)
            }
            CorrelationState::Reversed => Ok(ReversalOutcome::Unchanged),
        }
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

    async fn bump_mint_nonce(&self, creator: &str, bundle_id: &str) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().unwrap();
        if let Some(row) = rows.get_mut(&(creator.to_owned(), bundle_id.to_owned())) {
            if row.state == CorrelationState::Created {
                row.mint_nonce += 1;
            }
        }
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
        let pause = self.begin_retire_pause.lock().unwrap().take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.await;
        }
        let rows = self.rows.lock().unwrap();
        let Some(row) = rows.get(&(creator.to_owned(), bundle_id.to_owned())) else {
            return Ok(false);
        };
        if row.state != CorrelationState::Created || row.reversal_seen_at.is_some() {
            return Ok(false);
        }
        let mut sessions = self.sessions.lock().unwrap();
        let Some(sess) = sessions.get_mut(&(processor.to_owned(), session_id.to_owned())) else {
            return Ok(false);
        };
        if sess.creator != creator
            || sess.bundle_id != bundle_id
            || sess.status != SessionStatus::Open
        {
            return Ok(false);
        }
        sess.retiring_at.get_or_insert(at);
        Ok(true)
    }

    async fn end_retire(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
    ) -> Result<(), StoreError> {
        let rows = self.rows.lock().unwrap();
        if !rows.contains_key(&(creator.to_owned(), bundle_id.to_owned())) {
            return Ok(());
        }
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(sess) = sessions.get_mut(&(processor.to_owned(), session_id.to_owned())) {
            if sess.creator == creator && sess.bundle_id == bundle_id {
                sess.retiring_at = None;
            }
        }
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
        let pause = {
            let mut guard = self.mark_paid_pause.lock().unwrap();
            if guard.as_ref().is_some_and(|(sid, _)| sid == session_id) {
                guard.take().map(|(_, p)| p)
            } else {
                None
            }
        };
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.await;
        }
        let (outcome, was_closed, was_already_paid) = {
            let key = (creator.to_owned(), bundle_id.to_owned());
            let mut rows = self.rows.lock().unwrap();
            let row = rows
                .get_mut(&key)
                .ok_or_else(|| StoreError::Failed("correlation row not found".to_owned()))?;
            let mut meta = self.meta.lock().unwrap();
            let mut sessions = self.sessions.lock().unwrap();
            let sess_key = (processor.to_owned(), session_id.to_owned());
            let Some(existing) = sessions.get(&sess_key) else {
                return Err(StoreError::Failed(
                    "checkout session row not found".to_owned(),
                ));
            };
            if existing.creator != creator || existing.bundle_id != bundle_id {
                return Err(StoreError::Failed(
                    "checkout session row not found".to_owned(),
                ));
            }
            if existing.status == SessionStatus::Reversed {
                return Ok(SessionPaid::AlreadyReversed);
            }
            if existing.payment_reference.is_none() {
                if let Some(ref_val) = reference {
                    Self::check_unique_payment_reference(
                        &sessions, processor, session_id, ref_val,
                    )?;
                }
            }
            let sess = sessions.get_mut(&sess_key).unwrap();
            let was_closed = sess.status == SessionStatus::Closed;
            let was_already_paid = sess.status == SessionStatus::Paid;
            sess.status = SessionStatus::Paid;
            if sess.payment_reference.is_none() {
                sess.payment_reference = reference.map(str::to_owned);
            }
            sess.amount_matched = amount_matched;
            sess.paid_at.get_or_insert(paid_at);
            sess.retiring_at = None;
            let sess_url = sess.checkout_url.clone();
            let sess_expires_at = sess.expires_at;

            let clear_claim = |row: &mut Correlation| {
                row.capture_claim = None;
                row.capture_claimed_at = None;
                row.capture_lease_token = None;
                row.capture_lease_until = None;
            };

            let outcome = if row.state == CorrelationState::Created && row.paid_session_id.is_none()
            {
                row.state = CorrelationState::Paid;
                row.paid_session_id = Some(session_id.to_owned());
                if let Some(r) = reference {
                    row.payment_intent = Some(r.to_owned());
                }
                row.amount_matched = amount_matched;
                row.paid_at = Some(paid_at);
                row.session_id = Some(session_id.to_owned());
                row.checkout_url = Some(sess_url);
                row.checkout_expires_at = Some(sess_expires_at);
                clear_claim(row);
                meta.entry(key).or_default().last_polled_at = None;
                SessionPaid::Claimed
            } else if row.state != CorrelationState::Created
                && row.paid_session_id.is_none()
                && reference.is_some()
                && row.payment_intent.as_deref() == reference
            {
                row.paid_session_id = Some(session_id.to_owned());
                row.session_id = Some(session_id.to_owned());
                row.checkout_url = Some(sess_url);
                row.checkout_expires_at = Some(sess_expires_at);
                clear_claim(row);
                SessionPaid::Recorded
            } else if row.paid_session_id.as_deref() == Some(session_id) {
                if row.capture_claim.as_deref() == Some(session_id) {
                    clear_claim(row);
                }
                SessionPaid::Recorded
            } else {
                if row.capture_claim.as_deref() == Some(session_id) {
                    clear_claim(row);
                }
                if row.state == CorrelationState::Reversed
                    && row.paid_session_id.is_none()
                    && row.payment_intent.is_none()
                {
                    SessionPaid::OnReversedRow
                } else {
                    SessionPaid::Duplicate {
                        legacy_unrepaired: row.paid_session_id.is_none()
                            && row.payment_intent.is_some(),
                    }
                }
            };
            (outcome, was_closed, was_already_paid)
        };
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
        let key = (creator.to_owned(), bundle_id.to_owned());
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.get_mut(&key) else {
            return Ok(false);
        };
        if row.state != CorrelationState::Paid || row.paid_session_id.as_deref() != Some(session_id)
        {
            return Ok(false);
        }
        row.state = CorrelationState::Confirmed;
        row.reversal_failures = 0;
        let mut meta = self.meta.lock().unwrap();
        let entry = meta.entry(key).or_default();
        entry.confirmed_at = Some(confirmed_at);
        entry.reversal_checked_at = Some(confirmed_at);
        entry.reversal_failed_at = None;
        entry.reversal_retry_after = None;
        Ok(true)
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
        let key = (creator.to_owned(), bundle_id.to_owned());
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.get_mut(&key) else {
            return Ok(ReversalOutcome::Unchanged);
        };
        let mut meta = self.meta.lock().unwrap();
        let mut sessions = self.sessions.lock().unwrap();
        let sess_key = (processor.to_owned(), session_id.to_owned());
        let Some(existing) = sessions.get(&sess_key) else {
            return Ok(ReversalOutcome::Unchanged);
        };
        if existing.creator != creator || existing.bundle_id != bundle_id {
            return Ok(ReversalOutcome::Unchanged);
        }
        if existing.payment_reference.is_none() {
            Self::check_unique_payment_reference(&sessions, processor, session_id, reference)?;
        }
        let sess = sessions.get_mut(&sess_key).unwrap();
        let prev_status = sess.status;
        sess.status = SessionStatus::Reversed;
        if sess.payment_reference.is_none() {
            sess.payment_reference = Some(reference.to_owned());
        }
        sess.retiring_at = None;
        let sess_url = sess.checkout_url.clone();
        let sess_expires_at = sess.expires_at;

        if row.capture_claim.as_deref() == Some(session_id) {
            row.capture_claim = None;
            row.capture_claimed_at = None;
            row.capture_lease_token = None;
            row.capture_lease_until = None;
        }

        if row.state == CorrelationState::Created {
            if prev_status == SessionStatus::Reversed && row.reversal_seen_at.is_some() {
                return Ok(ReversalOutcome::Unchanged);
            }
            row.reversal_seen_at.get_or_insert(reversed_at);
            return Ok(ReversalOutcome::SessionOnly);
        }

        let is_paying = if row.paid_session_id.as_deref() == Some(session_id) {
            true
        } else if row.paid_session_id.is_none() && row.payment_intent.as_deref() == Some(reference)
        {
            row.paid_session_id = Some(session_id.to_owned());
            row.session_id = Some(session_id.to_owned());
            row.checkout_url = Some(sess_url);
            row.checkout_expires_at = Some(sess_expires_at);
            true
        } else {
            false
        };

        if is_paying {
            match row.state {
                CorrelationState::Paid => {
                    row.state = CorrelationState::Reversed;
                    let entry = meta.entry(key).or_default();
                    entry.reversed_at = Some(reversed_at);
                    entry.reversed_after_confirm = false;
                    Ok(ReversalOutcome::Reversed)
                }
                CorrelationState::Confirmed => {
                    row.state = CorrelationState::Reversed;
                    let entry = meta.entry(key).or_default();
                    entry.reversed_at = Some(reversed_at);
                    entry.reversed_after_confirm = true;
                    Ok(ReversalOutcome::ReversedAfterConfirm)
                }
                CorrelationState::Reversed | CorrelationState::Created => {
                    Ok(ReversalOutcome::Unchanged)
                }
            }
        } else if prev_status == SessionStatus::Reversed {
            Ok(ReversalOutcome::Unchanged)
        } else {
            Ok(ReversalOutcome::DuplicateReversed)
        }
    }

    async fn close_session(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let rows = self.rows.lock().unwrap();
        let Some(row) = rows.get(&(creator.to_owned(), bundle_id.to_owned())) else {
            return Ok(false);
        };
        if row.capture_claim.as_deref() == Some(session_id)
            || row.capture_lease_until.is_some_and(|u| u > at)
        {
            return Ok(false);
        }
        let mut sessions = self.sessions.lock().unwrap();
        let Some(sess) = sessions.get_mut(&(processor.to_owned(), session_id.to_owned())) else {
            return Ok(false);
        };
        if sess.creator != creator
            || sess.bundle_id != bundle_id
            || !matches!(sess.status, SessionStatus::Open | SessionStatus::Unresolved)
        {
            return Ok(false);
        }
        sess.status = SessionStatus::Closed;
        sess.closed_at.get_or_insert(at);
        sess.retiring_at = None;
        Ok(true)
    }

    async fn mark_session_unresolved(
        &self,
        creator: &str,
        bundle_id: &str,
        processor: &str,
        session_id: &str,
    ) -> Result<bool, StoreError> {
        let rows = self.rows.lock().unwrap();
        if !rows.contains_key(&(creator.to_owned(), bundle_id.to_owned())) {
            return Ok(false);
        }
        let mut sessions = self.sessions.lock().unwrap();
        let Some(sess) = sessions.get_mut(&(processor.to_owned(), session_id.to_owned())) else {
            return Ok(false);
        };
        if sess.creator != creator
            || sess.bundle_id != bundle_id
            || sess.status != SessionStatus::Open
        {
            return Ok(false);
        }
        sess.status = SessionStatus::Unresolved;
        Ok(true)
    }

    async fn mark_session_seen(
        &self,
        processor: &str,
        session_id: &str,
        obs: SessionObservation,
    ) -> Result<(), StoreError> {
        let prev = self
            .fail_mark_session_seen_countdown
            .fetch_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| n.checked_sub(1),
            )
            .unwrap_or(0);
        if prev == 1 {
            return Err(StoreError::Failed(
                "injected mark_session_seen store error".to_owned(),
            ));
        }
        // Maintain lock order: `rows` before `sessions` whenever `rows` is inspected.
        let rows = obs
            .reset_definitive_outcome
            .then(|| self.rows.lock().unwrap());
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(sess) = sessions.get_mut(&(processor.to_owned(), session_id.to_owned())) {
            if let Some(ts) = obs.approved_seen {
                sess.approved_seen_at.get_or_insert(ts);
            }
            if let Some(ts) = obs.capture_seen {
                sess.capture_seen_at.get_or_insert(ts);
            }
            match obs.captures_final {
                Some(Some(ts)) => {
                    sess.captures_final_at.get_or_insert(ts);
                }
                Some(None) => sess.captures_final_at = None,
                None => {}
            }
            match obs.captures_refunded {
                Some(Some(ts)) => {
                    sess.captures_refunded_at.get_or_insert(ts);
                }
                Some(None) => sess.captures_refunded_at = None,
                None => {}
            }
            match obs.unreadable_since {
                Some(Some(ts)) => {
                    sess.unreadable_since.get_or_insert(ts);
                }
                Some(None) => sess.unreadable_since = None,
                None => {}
            }
            if let Some(ts) = obs.rechecked_at {
                sess.rechecked_at.get_or_insert(ts);
            }
            if let Some(id) = obs.known_capture_id {
                sess.known_capture_id = Some(id);
            }
            if let Some(rows_guard) = rows.as_ref() {
                let claimed = rows_guard
                    .get(&(sess.creator.clone(), sess.bundle_id.clone()))
                    .is_some_and(|r| r.capture_claim.as_deref() == Some(session_id));
                if !claimed
                    && matches!(
                        sess.capture_outcome,
                        Some(CaptureOutcome::Definitive | CaptureOutcome::Captured)
                    )
                {
                    sess.capture_outcome = None;
                }
            }
        }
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
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.get_mut(&(creator.to_owned(), bundle_id.to_owned())) else {
            return Ok(None);
        };
        let mut sessions = self.sessions.lock().unwrap();
        let Some(sess) = sessions.get_mut(&("paypal".to_owned(), session_id.to_owned())) else {
            return Ok(None);
        };
        if sess.creator != creator || sess.bundle_id != bundle_id {
            return Ok(None);
        }
        let window_end = sess
            .expires_at
            .saturating_add(approval_window.as_secs() as i64);
        let claim_held_by_this = row.capture_claim.as_deref() == Some(session_id);
        if sess.status != SessionStatus::Open
            || now.unix_timestamp() >= window_end
            || row.state != CorrelationState::Created
            || row.paid_session_id.is_some()
            || row
                .capture_claim
                .as_deref()
                .is_some_and(|held| held != session_id)
            || row.capture_lease_until.is_some_and(|until| until > now)
            || blocked_after_definitive_refusal(
                claim_held_by_this,
                sess.capture_attempt,
                sess.capture_outcome,
                sess.capture_attempted_at,
                trigger,
            )
        {
            return Ok(None);
        }
        let lease_token = fresh_lease_token();
        row.capture_claim = Some(session_id.to_owned());
        row.capture_claimed_at.get_or_insert(now);
        row.capture_lease_token = Some(lease_token.clone());
        row.capture_lease_until = Some(now + lease_duration);
        sess.capture_outcome = Some(CaptureOutcome::Ambiguous);
        sess.capture_attempted_at = Some(now);
        Ok(Some(CaptureClaim {
            lease_token,
            capture_attempt: sess.capture_attempt,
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
        if self
            .fail_next_record_capture_outcome
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::Failed(
                "injected record_capture_outcome store error".to_owned(),
            ));
        }
        let rows = self.rows.lock().unwrap();
        let Some(row) = rows.get(&(creator.to_owned(), bundle_id.to_owned())) else {
            return Ok(false);
        };
        if row.capture_claim.as_deref() != Some(session_id)
            || row.capture_lease_token.as_deref() != Some(lease_token)
            || row.capture_lease_until.is_none_or(|u| u <= now)
        {
            return Ok(false);
        }
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(sess) = sessions.get_mut(&("paypal".to_owned(), session_id.to_owned())) {
            sess.capture_outcome = Some(outcome);
            sess.capture_attempted_at = Some(now);
            if let Some(id) = known_capture_id {
                sess.known_capture_id = Some(id.to_owned());
            }
        }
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
        if self
            .fail_next_end_capture_attempt
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::Failed(
                "injected end_capture_attempt store error".to_owned(),
            ));
        }
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.get_mut(&(creator.to_owned(), bundle_id.to_owned())) else {
            return Ok(false);
        };
        if row.capture_lease_token.as_deref() != Some(lease_token)
            || row.capture_lease_until.is_none_or(|u| u <= now)
        {
            return Ok(false);
        }
        row.capture_lease_token = None;
        row.capture_lease_until = None;
        if release_claim && row.capture_claim.as_deref() == Some(session_id) {
            row.capture_claim = None;
            row.capture_claimed_at = None;
            let mut sessions = self.sessions.lock().unwrap();
            if let Some(sess) = sessions.get_mut(&("paypal".to_owned(), session_id.to_owned())) {
                sess.capture_attempt += 1;
                if reset_definitive_outcome
                    && matches!(
                        sess.capture_outcome,
                        Some(CaptureOutcome::Definitive | CaptureOutcome::Captured)
                    )
                {
                    sess.capture_outcome = None;
                }
            }
        }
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
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.get_mut(&(creator.to_owned(), bundle_id.to_owned())) else {
            return Ok(false);
        };
        if row.capture_claim.as_deref() != Some(session_id)
            || row.capture_lease_until.is_some_and(|u| u > now)
        {
            return Ok(false);
        }
        row.capture_claim = None;
        row.capture_claimed_at = None;
        row.capture_lease_token = None;
        row.capture_lease_until = None;
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(sess) = sessions.get_mut(&("paypal".to_owned(), session_id.to_owned())) {
            sess.capture_attempt += 1;
            if close_order && matches!(sess.status, SessionStatus::Open | SessionStatus::Unresolved)
            {
                sess.status = SessionStatus::Closed;
                sess.closed_at.get_or_insert(now);
            }
        }
        Ok(true)
    }
    async fn open_sessions(
        &self,
        expired_before_unix: i64,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| s.status == SessionStatus::Open && s.expires_at >= expired_before_unix)
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                Some((Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        out.sort_by(|(_, a), (_, b)| {
            let a_key = a.last_polled_at.unwrap_or(a.minted_at);
            let b_key = b.last_polled_at.unwrap_or(b.minted_at);
            (a_key, a.minted_at, &a.processor, &a.session_id).cmp(&(
                b_key,
                b.minted_at,
                &b.processor,
                &b.session_id,
            ))
        });
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    async fn aged_unverified_open_sessions(
        &self,
        window: OpenPollWindow,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let grace_secs = i64::try_from(window.expired_grace.as_secs()).unwrap_or(86_400);
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| {
                if s.status != SessionStatus::Open {
                    return false;
                }
                if s.expires_at >= window.expired_before_unix
                    || s.expires_at < window.horizon_expired_after_unix
                {
                    return false;
                }
                let grace_end =
                    OffsetDateTime::from_unix_timestamp(s.expires_at.saturating_add(grace_secs))
                        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
                s.last_polled_at
                    .is_none_or(|polled| polled < grace_end || polled <= window.aged_recheck_before)
            })
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                if is_unrepaired_legacy_non_created_session(row, s) {
                    return None;
                }
                Some((Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        out.sort_by(|(_, a), (_, b)| {
            let a_key = a.last_polled_at.unwrap_or(a.minted_at);
            let b_key = b.last_polled_at.unwrap_or(b.minted_at);
            (a_key, a.minted_at, &a.processor, &a.session_id).cmp(&(
                b_key,
                b.minted_at,
                &b.processor,
                &b.session_id,
            ))
        });
        out.truncate(OPEN_POLL_AGED_TAIL_LIMIT);
        Ok(out)
    }

    async fn alert_expired_unverified_horizon(
        &self,
        window: OpenPollWindow,
        _alerted_at: OffsetDateTime,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut alerted = self.aged_alerted.lock().unwrap();
        let mut due: Vec<_> = sessions
            .values()
            .filter(|s| {
                s.status == SessionStatus::Open
                    && s.expires_at < window.horizon_expired_after_unix
                    && !alerted.contains(&(s.processor.clone(), s.session_id.clone()))
            })
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                if is_unrepaired_legacy_non_created_session(row, s) {
                    return None;
                }
                Some((Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        due.sort_by(|(_, a), (_, b)| {
            (a.expires_at, a.minted_at, &a.processor, &a.session_id).cmp(&(
                b.expires_at,
                b.minted_at,
                &b.processor,
                &b.session_id,
            ))
        });
        due.truncate(AGED_HORIZON_ALERT_BATCH_LIMIT);
        for (_, s) in &due {
            alerted.insert((s.processor.clone(), s.session_id.clone()));
        }
        Ok(due)
    }

    async fn mark_session_polled(
        &self,
        processor: &str,
        session_id: &str,
        polled_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        if let Some(sess) = self
            .sessions
            .lock()
            .unwrap()
            .get_mut(&(processor.to_owned(), session_id.to_owned()))
        {
            if sess.status == SessionStatus::Open {
                let current = sess.last_polled_at.unwrap_or(sess.minted_at);
                sess.last_polled_at = Some(current.max(sess.minted_at).max(polled_at));
            }
        }
        Ok(())
    }

    async fn paid_correlations(&self, limit: i64) -> Result<Vec<Correlation>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let meta = self.meta.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<(OffsetDateTime, Correlation)> = rows
            .iter()
            .filter(|(_, r)| r.state == CorrelationState::Paid && r.session_id.is_some())
            .map(|(key, r)| {
                let poll_key = meta
                    .get(key)
                    .and_then(|m| m.last_polled_at)
                    .unwrap_or(r.created_at);
                (poll_key, Self::hydrate_row(r, &sessions))
            })
            .collect();
        out.sort_by(|(a_poll, a), (b_poll, b)| {
            (
                !a.amount_matched,
                *a_poll,
                a.paid_at.is_none(),
                a.paid_at,
                a.created_at,
                &a.creator,
                &a.bundle_id,
            )
                .cmp(&(
                    !b.amount_matched,
                    *b_poll,
                    b.paid_at.is_none(),
                    b.paid_at,
                    b.created_at,
                    &b.creator,
                    &b.bundle_id,
                ))
        });
        out.truncate(limit.max(0) as usize);
        Ok(out.into_iter().map(|(_, corr)| corr).collect())
    }

    async fn mark_paid_polled(
        &self,
        creator: &str,
        bundle_id: &str,
        polled_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let key = (creator.to_owned(), bundle_id.to_owned());
        let rows = self.rows.lock().unwrap();
        let Some(row) = rows.get(&key) else {
            return Ok(());
        };
        if row.state != CorrelationState::Paid {
            return Ok(());
        }
        let mut meta = self.meta.lock().unwrap();
        let entry = meta.entry(key).or_default();
        let current = entry.last_polled_at.unwrap_or(row.created_at);
        entry.last_polled_at = Some(current.max(row.created_at).max(polled_at));
        Ok(())
    }

    async fn sessions_for(
        &self,
        creator: &str,
        bundle_id: &str,
    ) -> Result<Vec<SessionRecord>, StoreError> {
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| s.creator == creator && s.bundle_id == bundle_id)
            .cloned()
            .collect();
        out.sort_by_key(|s| (s.attempt, s.minted_at));
        Ok(out)
    }

    async fn find_by_payment_reference(
        &self,
        reference: &str,
    ) -> Result<Option<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        Ok(sessions
            .values()
            .find(|s| s.payment_reference.as_deref() == Some(reference))
            .and_then(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                Some((Self::hydrate_row(row, &sessions), s.clone()))
            }))
    }

    async fn find_legacy_by_payment_intent(
        &self,
        payment_intent: &str,
    ) -> Result<Option<Correlation>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        Ok(rows
            .values()
            .find(|r| {
                r.paid_session_id.is_none() && r.payment_intent.as_deref() == Some(payment_intent)
            })
            .map(|r| Self::hydrate_row(r, &sessions)))
    }

    async fn find_session(
        &self,
        processor: &str,
        session_id: &str,
    ) -> Result<Option<(Correlation, SessionRecord)>, StoreError> {
        if self
            .fail_next_find_session
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::Failed("injected find_session error".to_owned()));
        }
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        Ok(sessions
            .get(&(processor.to_owned(), session_id.to_owned()))
            .and_then(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                Some((Self::hydrate_row(row, &sessions), s.clone()))
            }))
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

    async fn confirmed_due_for_reversal_check(
        &self,
        confirmed_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Vec<Correlation>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let meta = self.meta.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut regular: Vec<(Option<OffsetDateTime>, OffsetDateTime, Correlation)> = Vec::new();
        let mut retries: Vec<(OffsetDateTime, OffsetDateTime, Correlation)> = Vec::new();
        for (key, row) in rows.iter() {
            if row.state != CorrelationState::Confirmed || row.session_id.is_none() {
                continue;
            }
            let m = meta.get(key).copied().unwrap_or_default();
            let Some(confirmed_at) = m.confirmed_at else {
                continue;
            };
            if confirmed_at < confirmed_after {
                continue;
            }
            match m.reversal_retry_after {
                None => {
                    if m.reversal_checked_at
                        .is_none_or(|checked| checked <= checked_before)
                    {
                        regular.push((
                            m.reversal_checked_at,
                            confirmed_at,
                            Self::hydrate_row(row, &sessions),
                        ));
                    }
                }
                Some(retry_after) => {
                    if retry_after <= now {
                        retries.push((
                            retry_after,
                            confirmed_at,
                            Self::hydrate_row(row, &sessions),
                        ));
                    }
                }
            }
        }
        regular.sort_by(|a, b| {
            (a.0.is_some(), a.0, a.1, &a.2.creator, &a.2.bundle_id).cmp(&(
                b.0.is_some(),
                b.0,
                b.1,
                &b.2.creator,
                &b.2.bundle_id,
            ))
        });
        retries.sort_by(|a, b| {
            (a.0, a.1, &a.2.creator, &a.2.bundle_id).cmp(&(b.0, b.1, &b.2.creator, &b.2.bundle_id))
        });

        let mut selected: Vec<Correlation> = regular
            .iter()
            .take(REVERSAL_REGULAR_QUOTA)
            .map(|(_, _, row)| row.clone())
            .collect();
        let retry_limit = REVERSAL_CHECK_BATCH_LIMIT.saturating_sub(selected.len());
        let selected_retries: Vec<Correlation> = retries
            .into_iter()
            .take(retry_limit)
            .map(|(_, _, row)| row)
            .collect();
        if selected.len() == REVERSAL_REGULAR_QUOTA
            && selected.len() + selected_retries.len() < REVERSAL_CHECK_BATCH_LIMIT
        {
            let extra = REVERSAL_CHECK_BATCH_LIMIT - selected.len() - selected_retries.len();
            selected.extend(
                regular
                    .into_iter()
                    .skip(REVERSAL_REGULAR_QUOTA)
                    .take(extra)
                    .map(|(_, _, row)| row),
            );
        }
        selected.extend(selected_retries);
        Ok(selected)
    }

    async fn mark_reversal_checked(
        &self,
        creator: &str,
        bundle_id: &str,
        checked_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let key = (creator.to_owned(), bundle_id.to_owned());
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.get_mut(&key) else {
            return Ok(());
        };
        if row.state != CorrelationState::Confirmed {
            return Ok(());
        }
        let mut meta = self.meta.lock().unwrap();
        let entry = meta.entry(key).or_default();
        entry.reversal_checked_at = Some(
            entry
                .reversal_checked_at
                .map_or(checked_at, |prev| prev.max(checked_at)),
        );
        if entry
            .reversal_failed_at
            .is_none_or(|failed_at| failed_at < checked_at)
        {
            row.reversal_failures = 0;
            entry.reversal_failed_at = None;
            entry.reversal_retry_after = None;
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
        let Some(row) = rows.get_mut(&key) else {
            return Ok(());
        };
        if row.state != CorrelationState::Confirmed {
            return Ok(());
        }
        let mut meta = self.meta.lock().unwrap();
        let entry = meta.entry(key).or_default();
        if entry
            .reversal_checked_at
            .is_some_and(|checked| checked > failed_at)
        {
            return Ok(());
        }
        row.reversal_failures = row.reversal_failures.saturating_add(1).min(1_000_000);
        entry.reversal_failed_at = Some(
            entry
                .reversal_failed_at
                .map_or(failed_at, |prev| prev.max(failed_at)),
        );
        entry.reversal_retry_after = Some(
            entry
                .reversal_retry_after
                .map_or(retry_after, |prev| prev.max(retry_after)),
        );
        Ok(())
    }

    async fn duplicates_due_for_reversal_check(
        &self,
        paid_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| s.status == SessionStatus::Paid)
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                let is_dup_or_no_payer = row
                    .paid_session_id
                    .as_deref()
                    .is_some_and(|paid| paid != s.session_id)
                    || (row.state == CorrelationState::Reversed
                        && row.paid_session_id.is_none()
                        && row.payment_intent.is_none());
                let paid_at = s.paid_at?;
                let checked_ok = s
                    .reversal_checked_at
                    .is_none_or(|checked| checked <= checked_before);
                (is_dup_or_no_payer && paid_at >= paid_after && checked_ok)
                    .then(|| (Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        out.sort_by_key(|(_, s)| {
            (
                s.reversal_checked_at.is_some(),
                s.reversal_checked_at,
                s.paid_at,
            )
        });
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    async fn duplicates_past_watch_window_unalerted(
        &self,
        paid_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let alerted = self.watch_alerted.lock().unwrap();
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| s.status == SessionStatus::Paid)
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                let is_dup_or_no_payer = row
                    .paid_session_id
                    .as_deref()
                    .is_some_and(|paid| paid != s.session_id)
                    || (row.state == CorrelationState::Reversed
                        && row.paid_session_id.is_none()
                        && row.payment_intent.is_none());
                let paid_at = s.paid_at?;
                let not_alerted = !alerted.contains(&(s.processor.clone(), s.session_id.clone()));
                (is_dup_or_no_payer && paid_at < paid_before && not_alerted)
                    .then(|| (Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        out.sort_by_key(|(_, s)| s.paid_at);
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    async fn mark_duplicate_watch_alerted(
        &self,
        processor: &str,
        session_id: &str,
        _at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        Ok(self
            .watch_alerted
            .lock()
            .unwrap()
            .insert((processor.to_owned(), session_id.to_owned())))
    }

    async fn mark_session_reversal_checked(
        &self,
        processor: &str,
        session_id: &str,
        checked_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        if let Some(sess) = self
            .sessions
            .lock()
            .unwrap()
            .get_mut(&(processor.to_owned(), session_id.to_owned()))
        {
            sess.reversal_checked_at = Some(checked_at);
        }
        Ok(())
    }

    async fn unresolved_due_for_recheck(
        &self,
        checked_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| {
                s.status == SessionStatus::Unresolved
                    && s.reversal_checked_at
                        .is_none_or(|checked| checked <= checked_before)
            })
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                Some((Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        out.sort_by_key(|(_, s)| {
            (
                s.reversal_checked_at.is_some(),
                s.reversal_checked_at,
                s.minted_at,
            )
        });
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    async fn closed_attempted_due_for_recheck(
        &self,
        closed_after: OffsetDateTime,
        checked_before: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| {
                s.processor == "paypal"
                    && s.status == SessionStatus::Closed
                    && s.capture_attempted_at.is_some()
                    && s.closed_at.is_some_and(|c| c >= closed_after)
                    && s.reversal_checked_at
                        .or(s.closed_at)
                        .is_some_and(|checked| checked <= checked_before)
            })
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                Some((Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        out.sort_by_key(|(_, s)| {
            (
                s.reversal_checked_at.is_some(),
                s.reversal_checked_at,
                s.closed_at,
            )
        });
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    async fn stuck_capture_claims(
        &self,
        now: OffsetDateTime,
        settle_offset: Duration,
        limit: i64,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let offset = settle_offset.as_secs() as i64;
        let now_ts = now.unix_timestamp();
        let mut out: Vec<_> = rows
            .values()
            .filter_map(|row| {
                let claim = row.capture_claim.as_ref()?;
                let sess = sessions.get(&("paypal".to_owned(), claim.clone()))?;
                (sess.expires_at.saturating_add(offset) < now_ts)
                    .then(|| (Self::hydrate_row(row, &sessions), sess.clone()))
            })
            .collect();
        out.sort_by_key(|(c, _)| (c.capture_claimed_at.is_some(), c.capture_claimed_at));
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    async fn unlogged_operator_releases(
        &self,
        limit: i64,
    ) -> Result<Vec<OperatorAuditEntry>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let audit = self.operator_audit.lock().unwrap();
        let mut out: Vec<_> = audit
            .iter()
            .filter(|(entry, logged_at)| {
                entry.action == "release_capture_claim"
                    && logged_at.is_none()
                    && rows
                        .get(&(entry.creator.clone(), entry.bundle_id.clone()))
                        .is_some_and(|r| r.capture_claim != entry.session_id)
            })
            .map(|(entry, _)| entry.clone())
            .collect();
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    async fn mark_operator_audit_logged(
        &self,
        id: i64,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut audit = self.operator_audit.lock().unwrap();
        for (entry, logged_at) in audit.iter_mut() {
            if entry.id == id && logged_at.is_none() {
                *logged_at = Some(at);
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn active_capture_claims(
        &self,
    ) -> Result<Vec<(Correlation, Option<SessionRecord>)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = rows
            .values()
            .filter_map(|row| {
                let claim = row.capture_claim.as_ref()?;
                let sess = sessions.get(&("paypal".to_owned(), claim.clone())).cloned();
                Some((Self::hydrate_row(row, &sessions), sess))
            })
            .collect();
        out.sort_by(|(a, _), (b, _)| (&a.creator, &a.bundle_id).cmp(&(&b.creator, &b.bundle_id)));
        Ok(out)
    }

    async fn rollback_reconcile_scope(
        &self,
        gate: GateResults,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| s.processor == "paypal")
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                let in_scope_1 = row.paid_session_id.as_deref() != Some(s.session_id.as_str())
                    && s.capture_attempted_at.is_some()
                    && s.capture_seen_at.is_none()
                    && s.rechecked_at.is_none();
                let followed = row.paid_session_id.as_deref().or_else(|| {
                    (row.state == CorrelationState::Created)
                        .then_some(row.session_id.as_deref())
                        .flatten()
                });
                let in_scope_2 =
                    gate.paypal_auto_capture && followed != Some(s.session_id.as_str());
                (in_scope_1 || in_scope_2).then(|| (Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        out.sort_by(|(_, a), (_, b)| {
            (&a.creator, &a.bundle_id, &a.session_id).cmp(&(
                &b.creator,
                &b.bundle_id,
                &b.session_id,
            ))
        });
        Ok(out)
    }

    async fn rollback_precondition_query_a(
        &self,
        gate: GateResults,
        now: OffsetDateTime,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let cutoff = now - WEBHOOK_REDELIVERY_HORIZON;
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| s.processor == "paypal" && s.capture_seen_at.is_some())
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                if row.paid_session_id.as_deref() == Some(s.session_id.as_str()) {
                    return None;
                }
                let blocks = if !gate.redelivery_horizon {
                    true
                } else {
                    let final_at = if gate.decline_final {
                        s.captures_final_at
                    } else {
                        s.captures_refunded_at
                    };
                    final_at.is_none_or(|ts| ts > cutoff)
                };
                blocks.then(|| (Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        out.sort_by(|(_, a), (_, b)| {
            (&a.creator, &a.bundle_id, &a.session_id).cmp(&(
                &b.creator,
                &b.bundle_id,
                &b.session_id,
            ))
        });
        Ok(out)
    }

    async fn legacy_no_payer_reversed_rows(&self) -> Result<Vec<Correlation>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = rows
            .values()
            .filter(|r| {
                r.state == CorrelationState::Reversed
                    && r.paid_session_id.is_none()
                    && r.payment_intent.is_none()
            })
            .map(|r| Self::hydrate_row(r, &sessions))
            .collect();
        out.sort_by(|a, b| (&a.creator, &a.bundle_id).cmp(&(&b.creator, &b.bundle_id)));
        Ok(out)
    }

    async fn unrefunded_duplicates_and_no_payer(
        &self,
    ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
        let rows = self.rows.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let mut out: Vec<_> = sessions
            .values()
            .filter(|s| s.status == SessionStatus::Paid)
            .filter_map(|s| {
                let row = rows.get(&(s.creator.clone(), s.bundle_id.clone()))?;
                let matched = row
                    .paid_session_id
                    .as_deref()
                    .is_some_and(|paid| paid != s.session_id)
                    || (row.state == CorrelationState::Reversed
                        && row.paid_session_id.is_none()
                        && row.payment_intent.is_none());
                matched.then(|| (Self::hydrate_row(row, &sessions), s.clone()))
            })
            .collect();
        out.sort_by(|(_, a), (_, b)| {
            (&a.creator, &a.bundle_id, &a.session_id).cmp(&(
                &b.creator,
                &b.bundle_id,
                &b.session_id,
            ))
        });
        Ok(out)
    }

    async fn healthy(&self) -> bool {
        true
    }
}
