//! Shared Postgres test harness and comprehensive unit + Postgres 16 tests
//! for `CorrelationStore` (design §7).

use std::time::Duration;

use crate::store::{CheckoutPool, PostgresStore, PostgresStores};

/// The acquire timeout bounds runtime pool acquisition on a loaded
/// machine. Tests that assert a pool timeout use `stores_with`.
pub(crate) const TEST_CHECKOUT_POOL: CheckoutPool = CheckoutPool {
    connections: 4,
    acquire_timeout: Duration::from_secs(10),
};

pub(crate) async fn stores() -> Option<PostgresStores> {
    stores_with(TEST_CHECKOUT_POOL).await
}

pub(crate) async fn stores_with(checkout: CheckoutPool) -> Option<PostgresStores> {
    let Ok(url) = std::env::var("FIAT_TEST_DATABASE_URL") else {
        eprintln!("FIAT_TEST_DATABASE_URL unset: skipping the Postgres store test");
        return None;
    };
    // Connecting twice proves the advisory-locked schema bootstrap is idempotent.
    PostgresStore::connect(&url, checkout)
        .await
        .expect("first connect");
    Some(
        PostgresStore::connect(&url, checkout)
            .await
            .expect("second connect"),
    )
}

/// Connects to an isolated schema dedicated to one test so repeated runs and
/// parallel tests never collide on `checkout_sessions (processor, session_id)`
/// or leave residual rows in `public`.
pub(crate) async fn isolated_store(prefix: &str) -> Option<(PostgresStore, String)> {
    let Ok(url) = std::env::var("FIAT_TEST_DATABASE_URL") else {
        eprintln!("FIAT_TEST_DATABASE_URL unset: skipping the Postgres store test");
        return None;
    };
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let nanos = time::OffsetDateTime::now_utc().unix_timestamp_nanos();
    let schema = format!("test_{prefix}_{seq}_{}", (nanos & 0xffff_ffff) as u32);
    let stores = PostgresStore::connect_in_schema(&url, TEST_CHECKOUT_POOL, &schema)
        .await
        .expect("connect_in_schema");
    Some((stores.main, schema))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use time::OffsetDateTime;

    use super::*;
    use crate::gate::{
        CaptureOutcome, GateResults, MAX_DEFINITIVE_CAPTURE_ATTEMPTS, PAYPAL_APPROVAL_WINDOW,
    };
    use crate::http_tests::LogCapture;
    use crate::store::memory::MemoryStore;
    use crate::store::{
        CaptureTrigger, CorrelationState, CorrelationStore, InsertOutcome, LockOrderBarrier,
        NewCorrelation, ReversalOutcome, SessionObservation, SessionPaid, SessionStatus,
        AGED_HORIZON_ALERT_BATCH_LIMIT, OPEN_POLL_BATCH_LIMIT, REVERSAL_CHECK_BATCH_LIMIT,
    };

    const CREATOR: &str = "pubky_store_test_creator";

    fn new_corr(bundle: &str) -> NewCorrelation {
        NewCorrelation {
            creator: CREATOR.to_owned(),
            bundle_id: bundle.to_owned(),
            lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
            reader: "pubky_reader".to_owned(),
            asset: "USD".to_owned(),
            amount_minor: 1999,
        }
    }

    async fn check_record_session_guards_and_ledger(store: &dyn CorrelationStore) {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        assert_eq!(
            store.insert_new(new_corr("B_REC")).await.unwrap(),
            InsertOutcome::Inserted
        );
        // Attempt 1 inserts ledger row and binds processor.
        assert!(store
            .record_session(
                CREATOR,
                "B_REC",
                "stripe",
                "cs_1",
                "https://s/1",
                exp,
                1,
                None,
                now
            )
            .await
            .unwrap());
        // Replay with same attempt + same session id is allowed (updates expiry, no duplicate ledger row).
        assert!(store
            .record_session(
                CREATOR,
                "B_REC",
                "stripe",
                "cs_1",
                "https://s/1",
                exp + 10,
                1,
                None,
                now
            )
            .await
            .unwrap());
        // Equal attempt with DIFFERENT session id is rejected.
        assert!(!store
            .record_session(
                CREATOR,
                "B_REC",
                "stripe",
                "cs_other",
                "https://s/o",
                exp,
                1,
                None,
                now
            )
            .await
            .unwrap());
        // Processor change is rejected.
        assert!(!store
            .record_session(
                CREATOR,
                "B_REC",
                "paypal",
                "pp_2",
                "https://p/2",
                exp,
                2,
                None,
                now
            )
            .await
            .unwrap());
        // Attempt 2 binds origin A, supersedes cs_1, inserts cs_2.
        assert!(store
            .record_session(
                CREATOR,
                "B_REC",
                "stripe",
                "cs_2",
                "https://s/2",
                exp,
                2,
                Some("https://a.test"),
                now
            )
            .await
            .unwrap());
        // Origin change or clearing bound origin is rejected.
        assert!(!store
            .record_session(
                CREATOR,
                "B_REC",
                "stripe",
                "cs_3",
                "https://s/3",
                exp,
                3,
                Some("https://b.test"),
                now
            )
            .await
            .unwrap());
        assert!(!store
            .record_session(
                CREATOR,
                "B_REC",
                "stripe",
                "cs_3",
                "https://s/3",
                exp,
                3,
                None,
                now
            )
            .await
            .unwrap());

        let sessions = store.sessions_for(CREATOR, "B_REC").await.unwrap();
        assert_eq!(sessions.len(), 2);
        let s1 = sessions.iter().find(|s| s.session_id == "cs_1").unwrap();
        let s2 = sessions.iter().find(|s| s.session_id == "cs_2").unwrap();
        assert!(s1.superseded_at.is_some());
        assert!(s2.superseded_at.is_none());
        assert_eq!(s2.return_origin.as_deref(), Some("https://a.test"));
    }

    async fn check_mark_session_paid_and_reversed_cases(store: &dyn CorrelationStore) {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        store.insert_new(new_corr("B_PAID")).await.unwrap();
        store
            .record_session(
                CREATOR,
                "B_PAID",
                "paypal",
                "pp_1",
                "https://p/1",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
        store
            .record_session(
                CREATOR,
                "B_PAID",
                "paypal",
                "pp_2",
                "https://p/2",
                exp + 60,
                2,
                None,
                now,
            )
            .await
            .unwrap();

        // Superseded session claims the row by its own id and repoints served-session columns.
        let outcome = store
            .mark_session_paid(
                CREATOR,
                "B_PAID",
                "paypal",
                "pp_1",
                true,
                Some("cap_1"),
                now,
            )
            .await
            .unwrap();
        assert_eq!(outcome, SessionPaid::Claimed);
        let row = store.get(CREATOR, "B_PAID").await.unwrap().unwrap();
        assert_eq!(row.state, CorrelationState::Paid);
        assert_eq!(row.paid_session_id.as_deref(), Some("pp_1"));
        assert_eq!(row.session_id.as_deref(), Some("pp_1"));
        assert_eq!(row.checkout_url.as_deref(), Some("https://p/1"));
        assert_eq!(row.checkout_expires_at, Some(exp));

        // Repeat on paying session -> Recorded.
        assert_eq!(
            store
                .mark_session_paid(
                    CREATOR,
                    "B_PAID",
                    "paypal",
                    "pp_1",
                    true,
                    Some("cap_1"),
                    now,
                )
                .await
                .unwrap(),
            SessionPaid::Recorded
        );

        // Close pp_2 then pay pp_2 -> Duplicate + closed-in-error & duplicate ALERTs.
        assert!(store
            .close_session(CREATOR, "B_PAID", "paypal", "pp_2", now)
            .await
            .unwrap());
        let logs = LogCapture::default();
        let dup = logs
            .capture(store.mark_session_paid(
                CREATOR,
                "B_PAID",
                "paypal",
                "pp_2",
                true,
                Some("cap_2"),
                now,
            ))
            .await
            .unwrap();
        assert_eq!(
            dup,
            SessionPaid::Duplicate {
                legacy_unrepaired: false
            }
        );
        assert_eq!(
            logs.count(
                tracing::Level::ERROR,
                "ALERT session closed in error was paid"
            ),
            1
        );
        assert_eq!(
            logs.count(tracing::Level::ERROR, "ALERT duplicate fiat payment"),
            1
        );

        // Confirm paying session (wrong session refused; paying session succeeds).
        assert!(!store
            .mark_confirmed(CREATOR, "B_PAID", "pp_2", now)
            .await
            .unwrap());
        assert!(store
            .mark_confirmed(CREATOR, "B_PAID", "pp_1", now)
            .await
            .unwrap());

        // Reversal of duplicate -> DuplicateReversed; row stays confirmed.
        assert_eq!(
            store
                .mark_reversed(CREATOR, "B_PAID", "paypal", "pp_2", "cap_2", now)
                .await
                .unwrap(),
            ReversalOutcome::DuplicateReversed
        );
        assert_eq!(
            store.get(CREATOR, "B_PAID").await.unwrap().unwrap().state,
            CorrelationState::Confirmed
        );

        // Reversal of paying session -> ReversedAfterConfirm.
        assert_eq!(
            store
                .mark_reversed(CREATOR, "B_PAID", "paypal", "pp_1", "cap_1", now)
                .await
                .unwrap(),
            ReversalOutcome::ReversedAfterConfirm
        );
        assert_eq!(
            store.get(CREATOR, "B_PAID").await.unwrap().unwrap().state,
            CorrelationState::Reversed
        );

        // Reversed session never claims a row (`AlreadyReversed`), and reversal on
        // an unpaid row returns `SessionOnly` and sets `reversal_seen_at`.
        store.insert_new(new_corr("B_REV_FIRST")).await.unwrap();
        store
            .record_session(
                CREATOR,
                "B_REV_FIRST",
                "paypal",
                "pp_r1",
                "https://p/r1",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .mark_reversed(CREATOR, "B_REV_FIRST", "paypal", "pp_r1", "cap_r1", now)
                .await
                .unwrap(),
            ReversalOutcome::SessionOnly
        );
        let r = store.get(CREATOR, "B_REV_FIRST").await.unwrap().unwrap();
        assert_eq!(r.state, CorrelationState::Created);
        assert!(r.reversal_seen_at.is_some());
        let (_, s_r1) = store
            .find_session("paypal", "pp_r1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s_r1.payment_reference.as_deref(), Some("cap_r1"));
        assert_eq!(
            store
                .mark_session_paid(
                    CREATOR,
                    "B_REV_FIRST",
                    "paypal",
                    "pp_r1",
                    true,
                    Some("cap_r1"),
                    now,
                )
                .await
                .unwrap(),
            SessionPaid::AlreadyReversed
        );
        assert_eq!(
            store
                .get(CREATOR, "B_REV_FIRST")
                .await
                .unwrap()
                .unwrap()
                .state,
            CorrelationState::Created
        );
    }

    async fn check_claim_capture_close_unique_and_rotation(store: &dyn CorrelationStore) {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        let lease = Duration::from_secs(90);

        store.insert_new(new_corr("B_CAP")).await.unwrap();
        store
            .record_session(
                CREATOR,
                "B_CAP",
                "paypal",
                "pp_c1",
                "https://p/c1",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
        store
            .record_session(
                CREATOR,
                "B_CAP",
                "paypal",
                "pp_c2",
                "https://p/c2",
                exp,
                2,
                None,
                now,
            )
            .await
            .unwrap();

        // Refuses past window (`expires_at + approval_window`).
        let past_win = OffsetDateTime::from_unix_timestamp(exp).unwrap()
            + PAYPAL_APPROVAL_WINDOW
            + Duration::from_secs(1);
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                past_win,
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .is_none());

        // Succeeds inside window, returns attempt = 0.
        let claim = store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now,
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .expect("first claim succeeds");
        assert_eq!(claim.capture_attempt, 0);

        // Refuses while live lease on same or other order.
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(10),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .is_none());
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c2",
                now + Duration::from_secs(10),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .is_none());

        // close_session refuses while claimed / leased.
        assert!(!store
            .close_session(CREATOR, "B_CAP", "paypal", "pp_c1", now)
            .await
            .unwrap());

        // end_capture_attempt ignores stale token and expired lease.
        assert!(!store
            .end_capture_attempt(CREATOR, "B_CAP", "pp_c1", "wrong_token", true, false, now)
            .await
            .unwrap());
        assert!(!store
            .end_capture_attempt(
                CREATOR,
                "B_CAP",
                "pp_c1",
                &claim.lease_token,
                true,
                false,
                now + lease + Duration::from_secs(1),
            )
            .await
            .unwrap());

        // Record Definitive outcome & release with valid live token -> increments capture_attempt.
        let refused_at = now + Duration::from_secs(1);
        assert!(store
            .record_capture_outcome(
                CREATOR,
                "B_CAP",
                "pp_c1",
                &claim.lease_token,
                CaptureOutcome::Definitive,
                None,
                refused_at,
            )
            .await
            .unwrap());
        assert!(store
            .end_capture_attempt(
                CREATOR,
                "B_CAP",
                "pp_c1",
                &claim.lease_token,
                true,
                false,
                now + Duration::from_secs(2),
            )
            .await
            .unwrap());

        // After a Definitive refusal, automatic Poll triggers, undated Reapproval
        // webhooks (event_time == None), and stale/original Reapproval webhooks
        // (event_time <= capture_attempted_at) must NOT re-claim.
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(3),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .is_none());
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(3),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Reapproval { event_time: None },
            )
            .await
            .unwrap()
            .is_none());
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(3),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Reapproval {
                    event_time: Some(refused_at),
                },
            )
            .await
            .unwrap()
            .is_none());

        // Fresh Reapproval after refusal yields capture_attempt = 1.
        let claim2 = store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(3),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Reapproval {
                    event_time: Some(refused_at + Duration::from_secs(1)),
                },
            )
            .await
            .unwrap()
            .expect("second claim succeeds on fresh reapproval");
        assert_eq!(claim2.capture_attempt, 1);
        let refused_at_2 = now + Duration::from_secs(4);
        assert!(store
            .record_capture_outcome(
                CREATOR,
                "B_CAP",
                "pp_c1",
                &claim2.lease_token,
                CaptureOutcome::Definitive,
                None,
                refused_at_2,
            )
            .await
            .unwrap());
        // Release WITHOUT atomic reset: Poll remains blocked until a later poll
        // observes PAYER_ACTION_REQUIRED/CREATED via mark_session_seen below the
        // attempt limit (covers store_postgres.rs mark_session_seen reset).
        assert!(store
            .end_capture_attempt(
                CREATOR,
                "B_CAP",
                "pp_c1",
                &claim2.lease_token,
                true,
                false,
                now + Duration::from_secs(5),
            )
            .await
            .unwrap());
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(6),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .is_none());
        store
            .mark_session_seen(
                "paypal",
                "pp_c1",
                SessionObservation {
                    reset_definitive_outcome: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let claim3 = store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(6),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .expect("third claim succeeds after below-limit later-poll mark_session_seen reset");
        assert_eq!(claim3.capture_attempt, 2);
        let refused_at_3 = now + Duration::from_secs(7);
        assert!(store
            .record_capture_outcome(
                CREATOR,
                "B_CAP",
                "pp_c1",
                &claim3.lease_token,
                CaptureOutcome::Definitive,
                None,
                refused_at_3,
            )
            .await
            .unwrap());
        assert!(store
            .end_capture_attempt(
                CREATOR,
                "B_CAP",
                "pp_c1",
                &claim3.lease_token,
                true,
                true,
                now + Duration::from_secs(8),
            )
            .await
            .unwrap());
        assert_eq!(MAX_DEFINITIVE_CAPTURE_ATTEMPTS, 3);
        let (_, sess_c1) = store
            .find_session("paypal", "pp_c1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sess_c1.capture_attempt, 3);
        // Also verify current-session `session_capture_attempt` is hydrated on get() for pp_c2/current.
        let corr_cap = store.get(CREATOR, "B_CAP").await.unwrap().unwrap();
        assert_eq!(corr_cap.session_id.as_deref(), Some("pp_c2"));
        assert_eq!(corr_cap.session_capture_attempt, Some(0));

        // Hard cap reached (capture_attempt == 3): neither Poll, atomic/seen
        // reset_definitive_outcome, nor a fresh Reapproval may claim pp_c1 again.
        store
            .mark_session_seen(
                "paypal",
                "pp_c1",
                SessionObservation {
                    reset_definitive_outcome: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(9),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .is_none());
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(9),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Reapproval {
                    event_time: Some(refused_at_3 + Duration::from_secs(10)),
                },
            )
            .await
            .unwrap()
            .is_none());

        // Hydrated `session_capture_attempt` AND below-limit atomic release reset
        // on `pp_c2`: releasing with `reset_definitive_outcome = true` clears the
        // definitive outcome atomically so the next Poll claims attempt = 1.
        let c2_claim = store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c2",
                now + Duration::from_secs(9),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .expect("pp_c2 claim succeeds");
        assert!(store
            .record_capture_outcome(
                CREATOR,
                "B_CAP",
                "pp_c2",
                &c2_claim.lease_token,
                CaptureOutcome::Definitive,
                None,
                now + Duration::from_secs(9),
            )
            .await
            .unwrap());
        assert!(store
            .end_capture_attempt(
                CREATOR,
                "B_CAP",
                "pp_c2",
                &c2_claim.lease_token,
                true,
                true,
                now + Duration::from_secs(9),
            )
            .await
            .unwrap());
        let corr_after_c2 = store.get(CREATOR, "B_CAP").await.unwrap().unwrap();
        assert_eq!(corr_after_c2.session_capture_attempt, Some(1));
        let c2_claim2 = store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c2",
                now + Duration::from_secs(10),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .expect("pp_c2 Poll succeeds immediately after below-limit atomic release reset");
        assert_eq!(c2_claim2.capture_attempt, 1);
        assert!(store
            .end_capture_attempt(
                CREATOR,
                "B_CAP",
                "pp_c2",
                &c2_claim2.lease_token,
                true,
                false,
                now + Duration::from_secs(10),
            )
            .await
            .unwrap());

        // Closed and unresolved orders cannot be claimed.
        assert!(store
            .close_session(CREATOR, "B_CAP", "paypal", "pp_c1", now)
            .await
            .unwrap());
        assert!(store
            .mark_session_unresolved(CREATOR, "B_CAP", "paypal", "pp_c2")
            .await
            .unwrap());
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c1",
                now + Duration::from_secs(10),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .is_none());
        assert!(store
            .claim_capture(
                CREATOR,
                "B_CAP",
                "pp_c2",
                now + Duration::from_secs(10),
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .is_none());

        // Refuses once paid_session_id is set.
        store.insert_new(new_corr("B_PAID_NO_CLAIM")).await.unwrap();
        store
            .record_session(
                CREATOR,
                "B_PAID_NO_CLAIM",
                "paypal",
                "pp_p1",
                "https://p/p1",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
        store
            .record_session(
                CREATOR,
                "B_PAID_NO_CLAIM",
                "paypal",
                "pp_p2",
                "https://p/p2",
                exp,
                2,
                None,
                now,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .mark_session_paid(
                    CREATOR,
                    "B_PAID_NO_CLAIM",
                    "paypal",
                    "pp_p1",
                    true,
                    Some("cap_unique_1"),
                    now
                )
                .await
                .unwrap(),
            SessionPaid::Claimed
        );
        assert!(store
            .claim_capture(
                CREATOR,
                "B_PAID_NO_CLAIM",
                "pp_p2",
                now,
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .is_none());

        // UNIQUE payment_reference: second session with same reference fails.
        let dup_ref = store
            .mark_session_paid(
                CREATOR,
                "B_PAID_NO_CLAIM",
                "paypal",
                "pp_p2",
                true,
                Some("cap_unique_1"),
                now,
            )
            .await;
        assert!(
            dup_ref.is_err(),
            "duplicate payment_reference across two sessions must fail: {dup_ref:?}"
        );

        // open_sessions skips closed/unresolved and rotates fairly by last_polled_at.
        store.insert_new(new_corr("B_ROT")).await.unwrap();
        store
            .record_session(
                CREATOR,
                "B_ROT",
                "stripe",
                "cs_rot_1",
                "https://s/r1",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
        store
            .record_session(
                CREATOR,
                "B_ROT",
                "stripe",
                "cs_rot_2",
                "https://s/r2",
                exp,
                2,
                None,
                now,
            )
            .await
            .unwrap();
        store
            .mark_session_polled("stripe", "cs_rot_1", now + Duration::from_secs(10))
            .await
            .unwrap();
        let open = store.open_sessions(0, 50).await.unwrap();
        assert!(!open.iter().any(|(_, s)| s.session_id == "pp_c1"));
        assert!(!open.iter().any(|(_, s)| s.session_id == "pp_c2"));
        let pos_2 = open
            .iter()
            .position(|(_, s)| s.session_id == "cs_rot_2")
            .expect("cs_rot_2 open");
        let pos_1 = open
            .iter()
            .position(|(_, s)| s.session_id == "cs_rot_1")
            .expect("cs_rot_1 open");
        assert!(
            pos_2 < pos_1,
            "unpolled cs_rot_2 must sort ahead of recently-polled cs_rot_1"
        );
    }

    #[tokio::test]
    async fn store_contract_memory() {
        let store = MemoryStore::default();
        check_record_session_guards_and_ledger(&store).await;
        check_mark_session_paid_and_reversed_cases(&store).await;
        check_claim_capture_close_unique_and_rotation(&store).await;
    }

    #[tokio::test]
    async fn store_contract_postgres() {
        let Some((store, _schema)) = isolated_store("contract").await else {
            return;
        };
        check_record_session_guards_and_ledger(&store).await;
        check_mark_session_paid_and_reversed_cases(&store).await;
        check_claim_capture_close_unique_and_rotation(&store).await;
    }

    #[tokio::test]
    async fn mark_session_paid_on_a_superseded_session_claims_the_row_by_its_own_id() {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        let run = |store: Arc<dyn CorrelationStore>| async move {
            store.insert_new(new_corr("SUP1")).await.unwrap();
            store
                .record_session(
                    CREATOR,
                    "SUP1",
                    "stripe",
                    "cs_old",
                    "https://s/old",
                    exp,
                    1,
                    None,
                    now,
                )
                .await
                .unwrap();
            store
                .record_session(
                    CREATOR,
                    "SUP1",
                    "stripe",
                    "cs_new",
                    "https://s/new",
                    exp + 100,
                    2,
                    None,
                    now,
                )
                .await
                .unwrap();
            assert_eq!(
                store
                    .mark_session_paid(
                        CREATOR,
                        "SUP1",
                        "stripe",
                        "cs_old",
                        true,
                        Some("pi_old"),
                        now
                    )
                    .await
                    .unwrap(),
                SessionPaid::Claimed
            );
            let row = store.get(CREATOR, "SUP1").await.unwrap().unwrap();
            assert_eq!(row.paid_session_id.as_deref(), Some("cs_old"));
            assert_eq!(row.session_id.as_deref(), Some("cs_old"));
            assert_eq!(row.checkout_url.as_deref(), Some("https://s/old"));
            assert_eq!(row.checkout_expires_at, Some(exp));
        };
        run(Arc::new(MemoryStore::default())).await;
        if let Some((pg, _)) = isolated_store("sup_claim").await {
            run(Arc::new(pg)).await;
        }
    }

    #[tokio::test]
    async fn mark_reversed_stores_the_passed_reference_and_repairs_by_it() {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;

        // Memory
        {
            let mem = MemoryStore::default();
            mem.insert_new(new_corr("LREV")).await.unwrap();
            mem.record_session(
                CREATOR,
                "LREV",
                "paypal",
                "pp_1",
                "https://p/1",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            mem.record_session(
                CREATOR,
                "LREV",
                "paypal",
                "pp_2",
                "https://p/2",
                exp,
                2,
                None,
                now,
            )
            .await
            .unwrap();
            mem.legacy_mark_paid(CREATOR, "LREV", true, Some("cap_real"), now);
            mem.legacy_mark_reversed(CREATOR, "LREV", now);

            // Different reference -> DuplicateReversed, paid_session_id stays NULL, reference stored on pp_2.
            assert_eq!(
                mem.mark_reversed(CREATOR, "LREV", "paypal", "pp_2", "cap_other", now)
                    .await
                    .unwrap(),
                ReversalOutcome::DuplicateReversed
            );
            let row = mem.get(CREATOR, "LREV").await.unwrap().unwrap();
            assert!(row.paid_session_id.is_none());
            assert_eq!(
                mem.find_session("paypal", "pp_2")
                    .await
                    .unwrap()
                    .unwrap()
                    .1
                    .payment_reference
                    .as_deref(),
                Some("cap_other")
            );

            // Matching reference on already-reversed legacy row -> repairs paid_session_id to pp_1,
            // stores cap_real, and returns Unchanged because row state was already reversed.
            assert_eq!(
                mem.mark_reversed(CREATOR, "LREV", "paypal", "pp_1", "cap_real", now)
                    .await
                    .unwrap(),
                ReversalOutcome::Unchanged
            );
            let row = mem.get(CREATOR, "LREV").await.unwrap().unwrap();
            assert_eq!(row.paid_session_id.as_deref(), Some("pp_1"));
            assert_eq!(
                mem.find_session("paypal", "pp_1")
                    .await
                    .unwrap()
                    .unwrap()
                    .1
                    .payment_reference
                    .as_deref(),
                Some("cap_real")
            );
        }

        // Postgres
        if let Some((pg, _)) = isolated_store("rev_repair").await {
            pg.insert_new(new_corr("LREV")).await.unwrap();
            pg.record_session(
                CREATOR,
                "LREV",
                "paypal",
                "pp_1",
                "https://p/1",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            pg.record_session(
                CREATOR,
                "LREV",
                "paypal",
                "pp_2",
                "https://p/2",
                exp,
                2,
                None,
                now,
            )
            .await
            .unwrap();
            sqlx::query(
                "UPDATE correlations SET state = 'reversed', payment_intent = 'cap_real', \
                 paid_at = $3, reversed_at = $3 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(CREATOR)
            .bind("LREV")
            .bind(now)
            .execute(pg.pool())
            .await
            .unwrap();

            assert_eq!(
                pg.mark_reversed(CREATOR, "LREV", "paypal", "pp_2", "cap_other", now)
                    .await
                    .unwrap(),
                ReversalOutcome::DuplicateReversed
            );
            assert!(pg
                .get(CREATOR, "LREV")
                .await
                .unwrap()
                .unwrap()
                .paid_session_id
                .is_none());
            assert_eq!(
                pg.find_session("paypal", "pp_2")
                    .await
                    .unwrap()
                    .unwrap()
                    .1
                    .payment_reference
                    .as_deref(),
                Some("cap_other")
            );

            assert_eq!(
                pg.mark_reversed(CREATOR, "LREV", "paypal", "pp_1", "cap_real", now)
                    .await
                    .unwrap(),
                ReversalOutcome::Unchanged
            );
            let row = pg.get(CREATOR, "LREV").await.unwrap().unwrap();
            assert_eq!(row.paid_session_id.as_deref(), Some("pp_1"));
            assert_eq!(
                pg.find_session("paypal", "pp_1")
                    .await
                    .unwrap()
                    .unwrap()
                    .1
                    .payment_reference
                    .as_deref(),
                Some("cap_real")
            );
        }
    }

    #[tokio::test]
    async fn legacy_reversed_row_without_payment_intent_is_not_a_repair_candidate() {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;

        // Memory: 250 no-payer legacy reversed rows + 1 repairable legacy paid row.
        {
            let mem = MemoryStore::default();
            for i in 0..250 {
                let b = format!("NOPAY_{i:03}");
                mem.insert_new(new_corr(&b)).await.unwrap();
                mem.record_session(
                    CREATOR,
                    &b,
                    "stripe",
                    &format!("cs_np_{i}"),
                    "https://s/x",
                    exp,
                    1,
                    None,
                    now,
                )
                .await
                .unwrap();
                mem.legacy_mark_reversed(CREATOR, &b, now);
            }
            mem.insert_new(new_corr("REPAIR_ME")).await.unwrap();
            mem.record_session(
                CREATOR,
                "REPAIR_ME",
                "stripe",
                "cs_rep",
                "https://s/r",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            mem.legacy_mark_paid(CREATOR, "REPAIR_ME", true, Some("pi_rep"), now);

            let candidates = mem.legacy_rows_awaiting_repair(now, 200).await.unwrap();
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].bundle_id, "REPAIR_ME");
            let no_payer = mem.legacy_no_payer_reversed_rows().await.unwrap();
            assert_eq!(no_payer.len(), 250);

            // Payment on a no-payer row returns OnReversedRow with refund ALERT (no legacy duplicate ALERT).
            let logs = LogCapture::default();
            let res = logs
                .capture(mem.mark_session_paid(
                    CREATOR,
                    "NOPAY_000",
                    "stripe",
                    "cs_np_0",
                    true,
                    Some("pi_late"),
                    now,
                ))
                .await
                .unwrap();
            assert_eq!(res, SessionPaid::OnReversedRow);
            assert_eq!(
                logs.count(
                    tracing::Level::ERROR,
                    "ALERT fiat payment on a purchase reversed before any payment"
                ),
                1
            );
            assert_eq!(
                logs.count(
                    tracing::Level::ERROR,
                    "ALERT second fiat payment on a legacy row"
                ),
                0
            );
        }

        // Postgres: same 250 no-payer reversed rows + 1 repairable paid row.
        if let Some((pg, _)) = isolated_store("no_payer_250").await {
            for i in 0..250 {
                let b = format!("NOPAY_{i:03}");
                pg.insert_new(new_corr(&b)).await.unwrap();
                pg.record_session(
                    CREATOR,
                    &b,
                    "stripe",
                    &format!("cs_np_{i}"),
                    "https://s/x",
                    exp,
                    1,
                    None,
                    now,
                )
                .await
                .unwrap();
                sqlx::query(
                    "UPDATE correlations SET state = 'reversed', reversed_at = $3 \
                     WHERE creator = $1 AND bundle_id = $2",
                )
                .bind(CREATOR)
                .bind(&b)
                .bind(now)
                .execute(pg.pool())
                .await
                .unwrap();
            }
            pg.insert_new(new_corr("REPAIR_ME")).await.unwrap();
            pg.record_session(
                CREATOR,
                "REPAIR_ME",
                "stripe",
                "cs_rep",
                "https://s/r",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            sqlx::query(
                "UPDATE correlations SET state = 'paid', amount_matched = TRUE, \
                 payment_intent = 'pi_rep', paid_at = $3 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(CREATOR)
            .bind("REPAIR_ME")
            .bind(now)
            .execute(pg.pool())
            .await
            .unwrap();

            let candidates = pg.legacy_rows_awaiting_repair(now, 200).await.unwrap();
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].bundle_id, "REPAIR_ME");
            assert_eq!(pg.legacy_no_payer_reversed_rows().await.unwrap().len(), 250);

            let logs = LogCapture::default();
            let res = logs
                .capture(pg.mark_session_paid(
                    CREATOR,
                    "NOPAY_000",
                    "stripe",
                    "cs_np_0",
                    true,
                    Some("pi_late"),
                    now,
                ))
                .await
                .unwrap();
            assert_eq!(res, SessionPaid::OnReversedRow);
            assert_eq!(
                logs.count(
                    tracing::Level::ERROR,
                    "ALERT fiat payment on a purchase reversed before any payment"
                ),
                1
            );
            assert_eq!(
                logs.count(
                    tracing::Level::ERROR,
                    "ALERT second fiat payment on a legacy row"
                ),
                0
            );
        }
    }

    #[tokio::test]
    async fn postgres_concurrent_claim_and_capture_claim() {
        let Some((pg, _)) = isolated_store("pg_conc").await else {
            return;
        };
        let pg = Arc::new(pg);
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;

        // Concurrent mark_session_paid: exactly one Claimed, one Duplicate.
        pg.insert_new(new_corr("CONC_PAID")).await.unwrap();
        pg.record_session(
            CREATOR,
            "CONC_PAID",
            "paypal",
            "pp_a",
            "https://p/a",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();
        pg.record_session(
            CREATOR,
            "CONC_PAID",
            "paypal",
            "pp_b",
            "https://p/b",
            exp,
            2,
            None,
            now,
        )
        .await
        .unwrap();
        let (r1, r2) = tokio::join!(
            pg.mark_session_paid(
                CREATOR,
                "CONC_PAID",
                "paypal",
                "pp_a",
                true,
                Some("cap_a"),
                now
            ),
            pg.mark_session_paid(
                CREATOR,
                "CONC_PAID",
                "paypal",
                "pp_b",
                true,
                Some("cap_b"),
                now
            ),
        );
        let outcomes = [r1.unwrap(), r2.unwrap()];
        assert_eq!(
            outcomes
                .iter()
                .filter(|o| **o == SessionPaid::Claimed)
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|o| **o
                    == SessionPaid::Duplicate {
                        legacy_unrepaired: false
                    })
                .count(),
            1
        );

        // Concurrent claim_capture: exactly one holder.
        pg.insert_new(new_corr("CONC_CAP")).await.unwrap();
        pg.record_session(
            CREATOR,
            "CONC_CAP",
            "paypal",
            "pp_c1",
            "https://p/c1",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();
        pg.record_session(
            CREATOR,
            "CONC_CAP",
            "paypal",
            "pp_c2",
            "https://p/c2",
            exp,
            2,
            None,
            now,
        )
        .await
        .unwrap();
        let lease = Duration::from_secs(90);
        let (c1, c2) = tokio::join!(
            pg.claim_capture(
                CREATOR,
                "CONC_CAP",
                "pp_c1",
                now,
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            ),
            pg.claim_capture(
                CREATOR,
                "CONC_CAP",
                "pp_c2",
                now,
                lease,
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            ),
        );
        let holders = [c1.unwrap().is_some(), c2.unwrap().is_some()];
        assert_eq!(holders.iter().filter(|h| **h).count(), 1);
    }

    #[tokio::test]
    async fn lock_order_is_deterministic() {
        let Some((pg, _)) = isolated_store("lock_order").await else {
            return;
        };
        let pg = Arc::new(pg);
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        pg.insert_new(new_corr("LOCK1")).await.unwrap();
        pg.record_session(
            CREATOR,
            "LOCK1",
            "stripe",
            "cs_1",
            "https://s/1",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();

        // Barrier phase: both transactions lock `correlations` first, so the
        // second blocks before reaching the barrier, the first times out cleanly
        // after 2 s, and zero SQLSTATE 40P01 deadlocks occur.
        let barrier = LockOrderBarrier::new(Duration::from_secs(2));
        pg.set_lock_barrier(Some(barrier));
        let (rec, paid) = tokio::join!(
            pg.record_session(
                CREATOR,
                "LOCK1",
                "stripe",
                "cs_2",
                "https://s/2",
                exp + 60,
                2,
                None,
                now
            ),
            pg.mark_session_paid(
                CREATOR,
                "LOCK1",
                "stripe",
                "cs_1",
                true,
                Some("pi_lock1"),
                now
            ),
        );
        pg.set_lock_barrier(None);
        rec.expect("record_session must not deadlock");
        let paid_outcome = paid.expect("mark_session_paid must not deadlock");
        assert_eq!(paid_outcome, SessionPaid::Claimed);
        let row = pg.get(CREATOR, "LOCK1").await.unwrap().unwrap();
        assert_eq!(row.state, CorrelationState::Paid);
        assert_eq!(row.paid_session_id.as_deref(), Some("cs_1"));

        // 200-iteration concurrent stress loop.
        for i in 0..200 {
            let b = format!("STRESS_{i}");
            let s1 = format!("cs_st1_{i}");
            let s2 = format!("cs_st2_{i}");
            let pi = format!("pi_st_{i}");
            pg.insert_new(new_corr(&b)).await.unwrap();
            pg.record_session(CREATOR, &b, "stripe", &s1, "https://s/1", exp, 1, None, now)
                .await
                .unwrap();
            let (r1, r2) = tokio::join!(
                pg.record_session(CREATOR, &b, "stripe", &s2, "https://s/2", exp, 2, None, now),
                pg.mark_session_paid(CREATOR, &b, "stripe", &s1, true, Some(&pi), now),
            );
            r1.expect("stress record_session deadlock-free");
            assert_eq!(
                r2.expect("stress mark_session_paid deadlock-free"),
                SessionPaid::Claimed
            );
        }
    }

    const OPERATOR_RELEASE_SQL: &str = r#"
WITH released AS (
    UPDATE correlations
    SET capture_claim = NULL, capture_claimed_at = NULL,
        capture_lease_token = NULL, capture_lease_until = NULL
    WHERE creator = $1 AND bundle_id = $2 AND capture_claim = $3
      AND (capture_lease_until IS NULL OR capture_lease_until < now())
    RETURNING creator, bundle_id
),
closed AS (
    UPDATE checkout_sessions s
    SET status = 'closed', closed_at = now(), capture_attempt = s.capture_attempt + 1
    FROM released r
    WHERE s.processor = 'paypal' AND s.session_id = $3
      AND s.creator = r.creator AND s.bundle_id = r.bundle_id
      AND s.status IN ('open', 'unresolved')
    RETURNING s.session_id
)
INSERT INTO operator_audit (action, creator, bundle_id, session_id, operator, evidence, at)
SELECT 'release_capture_claim', r.creator, r.bundle_id, $3, $4, $5, now()
FROM released r
RETURNING id;
"#;

    #[tokio::test]
    async fn operator_release_requires_an_unleased_claim_and_writes_an_audit_row() {
        let Some((pg, _)) = isolated_store("op_rel_1").await else {
            return;
        };
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        pg.insert_new(new_corr("OP1")).await.unwrap();
        pg.record_session(
            CREATOR,
            "OP1",
            "paypal",
            "pp_op1",
            "https://p/1",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();
        let claim = pg
            .claim_capture(
                CREATOR,
                "OP1",
                "pp_op1",
                now,
                Duration::from_secs(90),
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .unwrap();
        // End attempt keeping claim (lease cleared -> stale/unleased claim).
        assert!(pg
            .end_capture_attempt(
                CREATOR,
                "OP1",
                "pp_op1",
                &claim.lease_token,
                false,
                false,
                now,
            )
            .await
            .unwrap());

        let id: Option<i64> = sqlx::query_scalar(OPERATOR_RELEASE_SQL)
            .bind(CREATOR)
            .bind("OP1")
            .bind("pp_op1")
            .bind("alice")
            .bind("dashboard: declined capture, window ended")
            .fetch_optional(pg.pool())
            .await
            .unwrap();
        assert!(id.is_some());

        let row = pg.get(CREATOR, "OP1").await.unwrap().unwrap();
        assert!(row.capture_claim.is_none());
        let (_, sess) = pg.find_session("paypal", "pp_op1").await.unwrap().unwrap();
        assert_eq!(sess.status, SessionStatus::Closed);
        assert_eq!(sess.capture_attempt, 1);

        let audit = pg.unlogged_operator_releases(10).await.unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].operator, "alice");
        assert_eq!(audit[0].session_id.as_deref(), Some("pp_op1"));
    }

    #[tokio::test]
    async fn operator_release_statement_changes_nothing_on_a_live_lease_or_another_order() {
        let Some((pg, _)) = isolated_store("op_rel_2").await else {
            return;
        };
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        pg.insert_new(new_corr("OP2")).await.unwrap();
        pg.record_session(
            CREATOR,
            "OP2",
            "paypal",
            "pp_a",
            "https://p/a",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();
        pg.record_session(
            CREATOR,
            "OP2",
            "paypal",
            "pp_b",
            "https://p/b",
            exp,
            2,
            None,
            now,
        )
        .await
        .unwrap();
        let claim = pg
            .claim_capture(
                CREATOR,
                "OP2",
                "pp_a",
                now,
                Duration::from_secs(90),
                PAYPAL_APPROVAL_WINDOW,
                CaptureTrigger::Poll,
            )
            .await
            .unwrap()
            .unwrap();

        // 1. Live lease on pp_a: single autocommit statement returns no row & changes nothing.
        let id_live: Option<i64> = sqlx::query_scalar(OPERATOR_RELEASE_SQL)
            .bind(CREATOR)
            .bind("OP2")
            .bind("pp_a")
            .bind("bob")
            .bind("premature attempt")
            .fetch_optional(pg.pool())
            .await
            .unwrap();
        assert!(id_live.is_none());

        // 2. Wrong order ($3 = pp_b): returns no row & changes nothing.
        let id_wrong: Option<i64> = sqlx::query_scalar(OPERATOR_RELEASE_SQL)
            .bind(CREATOR)
            .bind("OP2")
            .bind("pp_b")
            .bind("bob")
            .bind("wrong order")
            .fetch_optional(pg.pool())
            .await
            .unwrap();
        assert!(id_wrong.is_none());

        let row = pg.get(CREATOR, "OP2").await.unwrap().unwrap();
        assert_eq!(row.capture_claim.as_deref(), Some("pp_a"));
        assert_eq!(
            row.capture_lease_token.as_deref(),
            Some(claim.lease_token.as_str())
        );
        let (_, sa) = pg.find_session("paypal", "pp_a").await.unwrap().unwrap();
        let (_, sb) = pg.find_session("paypal", "pp_b").await.unwrap().unwrap();
        assert_eq!(sa.status, SessionStatus::Open);
        assert_eq!(sa.capture_attempt, 0);
        assert_eq!(sb.status, SessionStatus::Open);
        assert_eq!(sb.capture_attempt, 0);
        assert!(pg.unlogged_operator_releases(10).await.unwrap().is_empty());

        // 3. Expire the lease (set capture_lease_until in the past) -> statement succeeds and returns 1 id.
        sqlx::query(
            "UPDATE correlations SET capture_lease_until = now() - interval '10 seconds' \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(CREATOR)
        .bind("OP2")
        .execute(pg.pool())
        .await
        .unwrap();

        let id_ok: Option<i64> = sqlx::query_scalar(OPERATOR_RELEASE_SQL)
            .bind(CREATOR)
            .bind("OP2")
            .bind("pp_a")
            .bind("bob")
            .bind("verified stale")
            .fetch_optional(pg.pool())
            .await
            .unwrap();
        assert!(id_ok.is_some());
        assert_eq!(pg.unlogged_operator_releases(10).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn migration_from_ac6cb8dc_backfills_and_repairs_cleanly() {
        let Ok(url) = std::env::var("FIAT_TEST_DATABASE_URL") else {
            return;
        };
        let schema = format!(
            "test_mig_{}",
            (OffsetDateTime::now_utc().unix_timestamp_nanos() & 0xffff_ffff) as u32
        );
        let init = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
            .execute(&init)
            .await
            .unwrap();
        // Exact pre-ledger `ac6cb8dc` schema (correlations + webhook_events only).
        let old_ddl = format!(
            r#"
            SET search_path TO "{schema}";
            CREATE TABLE correlations (
                creator TEXT NOT NULL,
                bundle_id TEXT NOT NULL,
                lock_resource TEXT NOT NULL,
                reader TEXT NOT NULL,
                asset TEXT NOT NULL,
                amount_minor BIGINT NOT NULL,
                processor TEXT,
                session_id TEXT,
                checkout_url TEXT,
                checkout_expires_at BIGINT,
                session_attempt INTEGER NOT NULL DEFAULT 0,
                return_origin TEXT,
                state TEXT NOT NULL DEFAULT 'created',
                amount_matched BOOLEAN NOT NULL DEFAULT FALSE,
                payment_intent TEXT,
                paid_at TIMESTAMPTZ,
                confirmed_at TIMESTAMPTZ,
                reversed_at TIMESTAMPTZ,
                reversed_after_confirm BOOLEAN NOT NULL DEFAULT FALSE,
                reversal_checked_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                PRIMARY KEY (creator, bundle_id)
            );
            CREATE TABLE webhook_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                processed_at TIMESTAMPTZ NOT NULL DEFAULT now()
            );
            "#
        );
        sqlx::raw_sql(&old_ddl).execute(&init).await.unwrap();

        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        // Seed one row in every state + NULL-processor row + no-payer reversed row.
        for (bundle, proc_opt, sid, state, pi) in [
            ("B_NULL_PROC", None, "cs_nullp", "created", None),
            ("B_CREATED", Some("stripe"), "cs_cr", "created", None),
            ("B_PAID", Some("stripe"), "cs_pd", "paid", Some("pi_pd")),
            (
                "B_CONF",
                Some("paypal"),
                "pp_cf",
                "confirmed",
                Some("cap_cf"),
            ),
            (
                "B_REV_PI",
                Some("stripe"),
                "cs_rv",
                "reversed",
                Some("pi_rv"),
            ),
            ("B_REV_NOPI", Some("stripe"), "cs_np", "reversed", None),
        ] {
            sqlx::query(&format!(
                "INSERT INTO \"{schema}\".correlations \
                 (creator, bundle_id, lock_resource, reader, asset, amount_minor, \
                  processor, session_id, checkout_url, checkout_expires_at, session_attempt, \
                  state, payment_intent, paid_at, confirmed_at, reversed_at) \
                 VALUES ($1, $2, $3, $4, 'USD', 1999, $5, $6, $7, $8, 1, $9, $10, $11, $12, $13)"
            ))
            .bind(CREATOR)
            .bind(bundle)
            .bind(format!("{CREATOR}/pub/locks.app/usd.json"))
            .bind("reader")
            .bind(proc_opt)
            .bind(sid)
            .bind(format!("https://checkout/{sid}"))
            .bind(exp)
            .bind(state)
            .bind(pi)
            .bind(
                if matches!(state, "paid" | "confirmed" | "reversed") && pi.is_some() {
                    Some(now)
                } else {
                    None
                },
            )
            .bind(if state == "confirmed" {
                Some(now)
            } else {
                None
            })
            .bind(if state == "reversed" { Some(now) } else { None })
            .execute(&init)
            .await
            .unwrap();
        }
        init.close().await;

        // Two concurrent boots serialize on pg_advisory_xact_lock and succeed cleanly.
        let (boot1, boot2) = tokio::join!(
            PostgresStore::connect_in_schema(&url, TEST_CHECKOUT_POOL, &schema),
            PostgresStore::connect_in_schema(&url, TEST_CHECKOUT_POOL, &schema),
        );
        let pg = boot1.expect("first concurrent boot").main;
        let _pg2 = boot2.expect("second concurrent boot");

        // Processor NULL backfilled to 'stripe'.
        let null_p = pg.get(CREATOR, "B_NULL_PROC").await.unwrap().unwrap();
        assert_eq!(null_p.processor.as_deref(), Some("stripe"));

        // Every seeded row got an 'open' ledger row with NULL payment_reference,
        // copied checkout_url/expires_at, and paid_session_id still NULL on every row.
        for (bundle, proc_name, sid) in [
            ("B_NULL_PROC", "stripe", "cs_nullp"),
            ("B_CREATED", "stripe", "cs_cr"),
            ("B_PAID", "stripe", "cs_pd"),
            ("B_CONF", "paypal", "pp_cf"),
            ("B_REV_PI", "stripe", "cs_rv"),
            ("B_REV_NOPI", "stripe", "cs_np"),
        ] {
            let row = pg.get(CREATOR, bundle).await.unwrap().unwrap();
            assert!(
                row.paid_session_id.is_none(),
                "{bundle} paid_session_id must stay NULL"
            );
            let (_, s) = pg.find_session(proc_name, sid).await.unwrap().unwrap();
            assert_eq!(s.status, SessionStatus::Open);
            assert!(s.payment_reference.is_none());
            assert_eq!(s.checkout_url, format!("https://checkout/{sid}"));
            assert_eq!(s.expires_at, exp);
        }

        // No-payer reversed row is excluded from repair candidates and listed in no-payer query.
        let awaiting = pg.legacy_rows_awaiting_repair(now, 50).await.unwrap();
        let awaiting_ids: Vec<&str> = awaiting.iter().map(|c| c.bundle_id.as_str()).collect();
        assert!(awaiting_ids.contains(&"B_PAID"));
        assert!(awaiting_ids.contains(&"B_CONF"));
        assert!(awaiting_ids.contains(&"B_REV_PI"));
        assert!(!awaiting_ids.contains(&"B_REV_NOPI"));
        let no_payer = pg.legacy_no_payer_reversed_rows().await.unwrap();
        assert_eq!(no_payer.len(), 1);
        assert_eq!(no_payer[0].bundle_id, "B_REV_NOPI");

        // Idempotent second connect leaves everything intact and operator_audit accessible.
        let pg_again = PostgresStore::connect_in_schema(&url, TEST_CHECKOUT_POOL, &schema)
            .await
            .expect("second connect")
            .main;
        assert!(pg_again
            .unlogged_operator_releases(10)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            pg_again
                .sessions_for(CREATOR, "B_PAID")
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn rollback_precondition_lists_paypal_captures_the_row_does_not_follow() {
        let Some((pg, _)) = isolated_store("rb_query").await else {
            return;
        };
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        let two_days_ago = now - Duration::from_secs(2 * 86_400);
        let eight_days_ago = now - Duration::from_secs(8 * 86_400);

        // PayPal correlation with P (paying), N (never captured), D (duplicate),
        // Q (PENDING capture), R2/R8 (fully refunded 2d/8d ago), X2/X8 (declined 2d/8d ago).
        pg.insert_new(new_corr("RB_PP")).await.unwrap();
        let orders = [
            ("P", 1),
            ("N", 2),
            ("D", 3),
            ("Q", 4),
            ("R2", 5),
            ("R8", 6),
            ("X2", 7),
            ("X8", 8),
        ];
        for (sid, attempt) in orders {
            pg.record_session(
                CREATOR,
                "RB_PP",
                "paypal",
                sid,
                "https://p/x",
                exp,
                attempt,
                None,
                now,
            )
            .await
            .unwrap();
        }
        // P pays the row.
        pg.mark_session_paid(CREATOR, "RB_PP", "paypal", "P", true, Some("cap_P"), now)
            .await
            .unwrap();
        pg.mark_session_seen(
            "paypal",
            "P",
            SessionObservation {
                capture_seen: Some(now),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // D is an unrefunded duplicate.
        pg.mark_session_paid(CREATOR, "RB_PP", "paypal", "D", true, Some("cap_D"), now)
            .await
            .unwrap();
        pg.mark_session_seen(
            "paypal",
            "D",
            SessionObservation {
                capture_seen: Some(now),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // Q has a PENDING capture (neither captures_final_at nor captures_refunded_at).
        pg.mark_session_seen(
            "paypal",
            "Q",
            SessionObservation {
                capture_seen: Some(now),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // R2 and R8: all captures fully refunded 2d and 8d ago.
        for (sid, at) in [("R2", two_days_ago), ("R8", eight_days_ago)] {
            pg.mark_session_seen(
                "paypal",
                sid,
                SessionObservation {
                    capture_seen: Some(at),
                    captures_final: Some(Some(at)),
                    captures_refunded: Some(Some(at)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        // X2 and X8: only declined capture 2d and 8d ago (captures_final_at set, captures_refunded_at NULL).
        for (sid, at) in [("X2", two_days_ago), ("X8", eight_days_ago)] {
            pg.mark_session_seen(
                "paypal",
                sid,
                SessionObservation {
                    capture_seen: Some(at),
                    captures_final: Some(Some(at)),
                    captures_refunded: Some(None),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }

        // Stripe correlation (must never appear in query (a)).
        pg.insert_new(new_corr("RB_ST")).await.unwrap();
        pg.record_session(
            CREATOR,
            "RB_ST",
            "stripe",
            "cs_rb1",
            "https://s/1",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();
        pg.mark_session_seen(
            "stripe",
            "cs_rb1",
            SessionObservation {
                capture_seen: Some(now),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let ids = |rows: Vec<(crate::store::Correlation, crate::store::SessionRecord)>| {
            let mut v: Vec<String> = rows.into_iter().map(|(_, s)| s.session_id).collect();
            v.sort();
            v
        };

        // 1. E19 confirmed, E10/E15 unconfirmed: exactly D, Q, R2, X2, X8.
        let g1 = GateResults {
            redelivery_horizon: true,
            decline_final: false,
            ..GateResults::COMPILED
        };
        assert_eq!(
            ids(pg.rollback_precondition_query_a(g1, now).await.unwrap()),
            vec!["D", "Q", "R2", "X2", "X8"]
        );

        // 2. E19 confirmed, E10/E15 confirmed: exactly D, Q, R2, X2.
        let g2 = GateResults {
            redelivery_horizon: true,
            decline_final: true,
            ..GateResults::COMPILED
        };
        assert_eq!(
            ids(pg.rollback_precondition_query_a(g2, now).await.unwrap()),
            vec!["D", "Q", "R2", "X2"]
        );

        // 3. No-horizon form (E19 unconfirmed): exactly D, Q, R2, R8, X2, X8.
        let g3 = GateResults {
            redelivery_horizon: false,
            decline_final: false,
            ..GateResults::COMPILED
        };
        assert_eq!(
            ids(pg.rollback_precondition_query_a(g3, now).await.unwrap()),
            vec!["D", "Q", "R2", "R8", "X2", "X8"]
        );
    }

    async fn check_record_and_retire_refuse_after_reversal_seen(store: &dyn CorrelationStore) {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        store.insert_new(new_corr("P1_1")).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "P1_1",
                "stripe",
                "cs_p1_1",
                "https://s/1",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap());

        // Session reversal on a `created` row sets `reversal_seen_at` while keeping state = Created.
        let outcome = store
            .mark_reversed(CREATOR, "P1_1", "stripe", "cs_p1_1", "pi_p1_1", now)
            .await
            .unwrap();
        assert_eq!(outcome, ReversalOutcome::SessionOnly);
        let row = store.get(CREATOR, "P1_1").await.unwrap().unwrap();
        assert_eq!(row.state, CorrelationState::Created);
        assert!(row.reversal_seen_at.is_some());

        // Both record_session (attempt 2) and begin_retire must refuse once reversal_seen_at is set.
        assert!(!store
            .record_session(
                CREATOR,
                "P1_1",
                "stripe",
                "cs_p1_2",
                "https://s/2",
                exp + 60,
                2,
                None,
                now,
            )
            .await
            .unwrap());
        assert!(store
            .find_session("stripe", "cs_p1_2")
            .await
            .unwrap()
            .is_none());
        assert!(!store
            .begin_retire(CREATOR, "P1_1", "stripe", "cs_p1_1", now)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn record_session_and_begin_retire_refuse_after_reversal_seen_on_memory_and_postgres() {
        let mem = MemoryStore::default();
        check_record_and_retire_refuse_after_reversal_seen(&mem).await;

        let Some((pg, _schema)) = isolated_store("p1_1").await else {
            return;
        };
        check_record_and_retire_refuse_after_reversal_seen(&pg).await;
    }

    #[tokio::test]
    async fn mark_legacy_row_reversed_reverses_only_correlation_without_touching_sessions() {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;

        // Memory
        {
            let mem = MemoryStore::default();
            for (bundle, confirmed) in [("LEG_PAID", false), ("LEG_CONF", true)] {
                mem.insert_new(new_corr(bundle)).await.unwrap();
                mem.record_session(
                    CREATOR,
                    bundle,
                    "stripe",
                    &format!("cs_unrel_{bundle}"),
                    "https://s/u",
                    exp,
                    1,
                    None,
                    now,
                )
                .await
                .unwrap();
                mem.legacy_mark_paid(CREATOR, bundle, true, Some("pi_gone"), now);
                if confirmed {
                    mem.legacy_mark_confirmed(CREATOR, bundle, now);
                }
                let out = mem
                    .mark_legacy_row_reversed(CREATOR, bundle, now)
                    .await
                    .unwrap();
                assert_eq!(
                    out,
                    if confirmed {
                        ReversalOutcome::ReversedAfterConfirm
                    } else {
                        ReversalOutcome::Reversed
                    }
                );
                assert_eq!(
                    mem.mark_legacy_row_reversed(CREATOR, bundle, now)
                        .await
                        .unwrap(),
                    ReversalOutcome::Unchanged
                );
                let row = mem.get(CREATOR, bundle).await.unwrap().unwrap();
                assert_eq!(row.state, CorrelationState::Reversed);
                assert!(row.paid_session_id.is_none());
                assert!(row.reversal_seen_at.is_some());
                let meta = mem.meta(CREATOR, bundle);
                assert_eq!(meta.reversed_at, Some(now));
                assert_eq!(meta.reversed_after_confirm, confirmed);
                let (_, sess) = mem
                    .find_session("stripe", &format!("cs_unrel_{bundle}"))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(sess.status, SessionStatus::Open);
                assert!(sess.payment_reference.is_none());
            }
        }

        // Postgres
        let Some((pg, _schema)) = isolated_store("p1_3_leg_rev").await else {
            return;
        };
        for (bundle, confirmed) in [("LEG_PAID", false), ("LEG_CONF", true)] {
            pg.insert_new(new_corr(bundle)).await.unwrap();
            pg.record_session(
                CREATOR,
                bundle,
                "stripe",
                &format!("cs_unrel_{bundle}"),
                "https://s/u",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            sqlx::query(
                "UPDATE correlations SET state = $3, amount_matched = TRUE, \
                 payment_intent = 'pi_gone', paid_at = $4, confirmed_at = $5 \
                 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(CREATOR)
            .bind(bundle)
            .bind(if confirmed { "confirmed" } else { "paid" })
            .bind(now)
            .bind(confirmed.then_some(now))
            .execute(pg.pool())
            .await
            .unwrap();

            let out = pg
                .mark_legacy_row_reversed(CREATOR, bundle, now)
                .await
                .unwrap();
            assert_eq!(
                out,
                if confirmed {
                    ReversalOutcome::ReversedAfterConfirm
                } else {
                    ReversalOutcome::Reversed
                }
            );
            assert_eq!(
                pg.mark_legacy_row_reversed(CREATOR, bundle, now)
                    .await
                    .unwrap(),
                ReversalOutcome::Unchanged
            );
            let row = pg.get(CREATOR, bundle).await.unwrap().unwrap();
            assert_eq!(row.state, CorrelationState::Reversed);
            assert!(row.paid_session_id.is_none());
            assert!(row.reversal_seen_at.is_some());
            let (reversed_at, reversed_after_confirm): (Option<OffsetDateTime>, bool) =
                sqlx::query_as(
                    "SELECT reversed_at, reversed_after_confirm FROM correlations \
                     WHERE creator = $1 AND bundle_id = $2",
                )
                .bind(CREATOR)
                .bind(bundle)
                .fetch_one(pg.pool())
                .await
                .unwrap();
            assert!(
                reversed_at.is_some(),
                "mark_legacy_row_reversed must populate reversed_at for {bundle}"
            );
            assert_eq!(reversed_after_confirm, confirmed);
            let (_, sess) = pg
                .find_session("stripe", &format!("cs_unrel_{bundle}"))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(sess.status, SessionStatus::Open);
            assert!(sess.payment_reference.is_none());
        }
    }

    #[tokio::test]
    async fn rollback_reconcile_scope_includes_unfollowed_non_created_null_paid_session_rows() {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;
        let gate = GateResults {
            paypal_auto_capture: true,
            ..GateResults::COMPILED
        };

        let ids = |rows: Vec<(crate::store::Correlation, crate::store::SessionRecord)>| {
            let mut v: Vec<String> = rows.into_iter().map(|(_, s)| s.session_id).collect();
            v.sort();
            v
        };

        // Memory
        {
            let mem = MemoryStore::default();
            // 1. Legacy reversed no-payer row with session_id = pp_rev (must be INCLUDED).
            mem.insert_new(new_corr("B_REV")).await.unwrap();
            mem.record_session(
                CREATOR,
                "B_REV",
                "paypal",
                "pp_rev",
                "https://p/r",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            mem.legacy_mark_reversed(CREATOR, "B_REV", now);

            // 2. Unrepaired legacy paid row with session_id = pp_unrep (must be INCLUDED).
            mem.insert_new(new_corr("B_UNREP")).await.unwrap();
            mem.record_session(
                CREATOR,
                "B_UNREP",
                "paypal",
                "pp_unrep",
                "https://p/u",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            mem.legacy_mark_paid(CREATOR, "B_UNREP", true, Some("cap_old"), now);

            // 3. Normal created row: superseded pp_old included, current pp_cur excluded.
            mem.insert_new(new_corr("B_CRE")).await.unwrap();
            mem.record_session(
                CREATOR,
                "B_CRE",
                "paypal",
                "pp_old",
                "https://p/o",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            mem.record_session(
                CREATOR,
                "B_CRE",
                "paypal",
                "pp_cur",
                "https://p/c",
                exp,
                2,
                None,
                now,
            )
            .await
            .unwrap();

            // 4. Normal paid row: superseded pp_dup included, paying pp_payer excluded.
            mem.insert_new(new_corr("B_PAID")).await.unwrap();
            mem.record_session(
                CREATOR,
                "B_PAID",
                "paypal",
                "pp_payer",
                "https://p/p",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            mem.record_session(
                CREATOR,
                "B_PAID",
                "paypal",
                "pp_dup",
                "https://p/d",
                exp,
                2,
                None,
                now,
            )
            .await
            .unwrap();
            mem.mark_session_paid(
                CREATOR,
                "B_PAID",
                "paypal",
                "pp_payer",
                true,
                Some("cap_p"),
                now,
            )
            .await
            .unwrap();

            assert_eq!(
                ids(mem.rollback_reconcile_scope(gate).await.unwrap()),
                vec!["pp_dup", "pp_old", "pp_rev", "pp_unrep"]
            );
        }

        // Postgres
        let Some((pg, _schema)) = isolated_store("p1_5_scope").await else {
            return;
        };
        pg.insert_new(new_corr("B_REV")).await.unwrap();
        pg.record_session(
            CREATOR,
            "B_REV",
            "paypal",
            "pp_rev",
            "https://p/r",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE correlations SET state = 'reversed', reversed_at = $3 \
             WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(CREATOR)
        .bind("B_REV")
        .bind(now)
        .execute(pg.pool())
        .await
        .unwrap();

        pg.insert_new(new_corr("B_UNREP")).await.unwrap();
        pg.record_session(
            CREATOR,
            "B_UNREP",
            "paypal",
            "pp_unrep",
            "https://p/u",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE correlations SET state = 'paid', amount_matched = TRUE, \
             payment_intent = 'cap_old', paid_at = $3 WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(CREATOR)
        .bind("B_UNREP")
        .bind(now)
        .execute(pg.pool())
        .await
        .unwrap();

        pg.insert_new(new_corr("B_CRE")).await.unwrap();
        pg.record_session(
            CREATOR,
            "B_CRE",
            "paypal",
            "pp_old",
            "https://p/o",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();
        pg.record_session(
            CREATOR,
            "B_CRE",
            "paypal",
            "pp_cur",
            "https://p/c",
            exp,
            2,
            None,
            now,
        )
        .await
        .unwrap();

        pg.insert_new(new_corr("B_PAID")).await.unwrap();
        pg.record_session(
            CREATOR,
            "B_PAID",
            "paypal",
            "pp_payer",
            "https://p/p",
            exp,
            1,
            None,
            now,
        )
        .await
        .unwrap();
        pg.record_session(
            CREATOR,
            "B_PAID",
            "paypal",
            "pp_dup",
            "https://p/d",
            exp,
            2,
            None,
            now,
        )
        .await
        .unwrap();
        pg.mark_session_paid(
            CREATOR,
            "B_PAID",
            "paypal",
            "pp_payer",
            true,
            Some("cap_p"),
            now,
        )
        .await
        .unwrap();

        assert_eq!(
            ids(pg.rollback_reconcile_scope(gate).await.unwrap()),
            vec!["pp_dup", "pp_old", "pp_rev", "pp_unrep"]
        );
    }

    #[tokio::test]
    async fn worker_batch_queries_prioritize_unwarned_legacy_and_amount_matched_paid_rows() {
        let t0 = OffsetDateTime::now_utc();
        let exp = t0.unix_timestamp() + 3600;

        // Memory
        {
            let mem = MemoryStore::default();
            for i in 0..205 {
                let b = format!("WARN_{i:03}");
                mem.insert_new(new_corr(&b)).await.unwrap();
                mem.record_session(
                    CREATOR,
                    &b,
                    "stripe",
                    &format!("cs_w_{i}"),
                    "https://s/w",
                    exp,
                    1,
                    None,
                    t0,
                )
                .await
                .unwrap();
                mem.legacy_mark_paid(CREATOR, &b, true, Some(&format!("pi_w_{i}")), t0);
                assert!(mem
                    .mark_legacy_repair_warned(CREATOR, &b, t0)
                    .await
                    .unwrap());
                assert!(!mem
                    .mark_legacy_repair_warned(CREATOR, &b, t0 + time::Duration::seconds(10))
                    .await
                    .unwrap());
            }
            mem.insert_new(new_corr("UNWARNED_206")).await.unwrap();
            mem.record_session(
                CREATOR,
                "UNWARNED_206",
                "stripe",
                "cs_u",
                "https://s/u",
                exp,
                1,
                None,
                t0,
            )
            .await
            .unwrap();
            mem.legacy_mark_paid(CREATOR, "UNWARNED_206", true, Some("pi_u"), t0);

            // Recently warned rows are held back; unwarned row #206 is selected immediately.
            let batch = mem
                .legacy_rows_awaiting_repair(t0 - time::Duration::seconds(60), 200)
                .await
                .unwrap();
            assert_eq!(batch.len(), 1);
            assert_eq!(batch[0].bundle_id, "UNWARNED_206");

            // 205 underpaid rows do not starve a newer amount_matched=true row in paid_correlations.
            let mem_paid = MemoryStore::default();
            for i in 0..205 {
                let b = format!("UNDER_{i:03}");
                mem_paid.insert_new(new_corr(&b)).await.unwrap();
                mem_paid
                    .record_session(
                        CREATOR,
                        &b,
                        "stripe",
                        &format!("cs_up_{i}"),
                        "https://s/up",
                        exp,
                        1,
                        None,
                        t0,
                    )
                    .await
                    .unwrap();
                mem_paid
                    .mark_session_paid(
                        CREATOR,
                        &b,
                        "stripe",
                        &format!("cs_up_{i}"),
                        false,
                        Some(&format!("pi_up_{i}")),
                        t0,
                    )
                    .await
                    .unwrap();
            }
            mem_paid.insert_new(new_corr("VALID_206")).await.unwrap();
            mem_paid
                .record_session(
                    CREATOR,
                    "VALID_206",
                    "stripe",
                    "cs_v",
                    "https://s/v",
                    exp,
                    1,
                    None,
                    t0,
                )
                .await
                .unwrap();
            mem_paid
                .mark_session_paid(
                    CREATOR,
                    "VALID_206",
                    "stripe",
                    "cs_v",
                    true,
                    Some("pi_v"),
                    t0 + time::Duration::seconds(60),
                )
                .await
                .unwrap();

            let paid = mem_paid.paid_correlations(200).await.unwrap();
            assert_eq!(paid.len(), 200);
            assert_eq!(paid[0].bundle_id, "VALID_206");
        }

        // Postgres
        let Some((pg, _schema)) = isolated_store("p2_1_batch").await else {
            return;
        };
        for i in 0..205 {
            let b = format!("WARN_{i:03}");
            pg.insert_new(new_corr(&b)).await.unwrap();
            pg.record_session(
                CREATOR,
                &b,
                "stripe",
                &format!("cs_w_{i}"),
                "https://s/w",
                exp,
                1,
                None,
                t0,
            )
            .await
            .unwrap();
            sqlx::query(
                "UPDATE correlations SET state = 'paid', amount_matched = TRUE, \
                 payment_intent = $3, paid_at = $4 WHERE creator = $1 AND bundle_id = $2",
            )
            .bind(CREATOR)
            .bind(&b)
            .bind(format!("pi_w_{i}"))
            .bind(t0)
            .execute(pg.pool())
            .await
            .unwrap();
            assert!(pg.mark_legacy_repair_warned(CREATOR, &b, t0).await.unwrap());
            assert!(!pg
                .mark_legacy_repair_warned(CREATOR, &b, t0 + time::Duration::seconds(10))
                .await
                .unwrap());
        }
        pg.insert_new(new_corr("UNWARNED_206")).await.unwrap();
        pg.record_session(
            CREATOR,
            "UNWARNED_206",
            "stripe",
            "cs_u",
            "https://s/u",
            exp,
            1,
            None,
            t0,
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE correlations SET state = 'paid', amount_matched = TRUE, \
             payment_intent = 'pi_u', paid_at = $3 WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(CREATOR)
        .bind("UNWARNED_206")
        .bind(t0)
        .execute(pg.pool())
        .await
        .unwrap();

        let batch = pg
            .legacy_rows_awaiting_repair(t0 - time::Duration::seconds(60), 200)
            .await
            .unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].bundle_id, "UNWARNED_206");

        let Some((pg_paid, _schema2)) = isolated_store("p2_1_paid").await else {
            return;
        };
        for i in 0..205 {
            let b = format!("UNDER_{i:03}");
            pg_paid.insert_new(new_corr(&b)).await.unwrap();
            pg_paid
                .record_session(
                    CREATOR,
                    &b,
                    "stripe",
                    &format!("cs_up_{i}"),
                    "https://s/up",
                    exp,
                    1,
                    None,
                    t0,
                )
                .await
                .unwrap();
            pg_paid
                .mark_session_paid(
                    CREATOR,
                    &b,
                    "stripe",
                    &format!("cs_up_{i}"),
                    false,
                    Some(&format!("pi_up_{i}")),
                    t0,
                )
                .await
                .unwrap();
        }
        pg_paid.insert_new(new_corr("VALID_206")).await.unwrap();
        pg_paid
            .record_session(
                CREATOR,
                "VALID_206",
                "stripe",
                "cs_v",
                "https://s/v",
                exp,
                1,
                None,
                t0,
            )
            .await
            .unwrap();
        pg_paid
            .mark_session_paid(
                CREATOR,
                "VALID_206",
                "stripe",
                "cs_v",
                true,
                Some("pi_v"),
                t0 + time::Duration::seconds(60),
            )
            .await
            .unwrap();

        let paid = pg_paid.paid_correlations(200).await.unwrap();
        assert_eq!(paid.len(), 200);
        assert_eq!(paid[0].bundle_id, "VALID_206");
    }

    #[tokio::test]
    async fn boot_backfill_skips_null_url_or_expiry_and_active_claims_detects_dangling_claim() {
        let now = OffsetDateTime::now_utc();
        let exp = now.unix_timestamp() + 3600;

        // Memory: dangling capture_claim with missing checkout_sessions row is still surfaced.
        {
            let mem = MemoryStore::default();
            mem.insert_new(new_corr("DANGLE_MEM")).await.unwrap();
            mem.record_session(
                CREATOR,
                "DANGLE_MEM",
                "paypal",
                "pp_ok",
                "https://p/ok",
                exp,
                1,
                None,
                now,
            )
            .await
            .unwrap();
            let _ = mem
                .claim_capture(
                    CREATOR,
                    "DANGLE_MEM",
                    "pp_ok",
                    now,
                    crate::gate::CAPTURE_LEASE,
                    crate::gate::PAYPAL_APPROVAL_WINDOW,
                    CaptureTrigger::Poll,
                )
                .await
                .unwrap();
            let claims = mem.active_capture_claims().await.unwrap();
            assert_eq!(claims.len(), 1);
            assert!(claims[0].1.is_some());
        }

        let Ok(url) = std::env::var("FIAT_TEST_DATABASE_URL") else {
            eprintln!("FIAT_TEST_DATABASE_URL unset: skipping Postgres boot/dangling-claim test");
            return;
        };
        let nanos = now.unix_timestamp_nanos();
        let schema = format!("test_p3_2_3_{}", (nanos & 0xffff_ffff) as u32);
        let init = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
            .execute(&init)
            .await
            .unwrap();
        sqlx::query(&format!(
            "CREATE TABLE \"{schema}\".correlations ( \
                creator TEXT NOT NULL, bundle_id TEXT NOT NULL, lock_resource TEXT NOT NULL, \
                reader TEXT NOT NULL, asset TEXT NOT NULL, amount_minor BIGINT NOT NULL, \
                processor TEXT, session_id TEXT, checkout_url TEXT, checkout_expires_at BIGINT, \
                return_origin TEXT, session_attempt INTEGER NOT NULL DEFAULT 0, \
                state TEXT NOT NULL, payment_intent TEXT, amount_matched BOOLEAN NOT NULL DEFAULT FALSE, \
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(), paid_at TIMESTAMPTZ, \
                confirmed_at TIMESTAMPTZ, reversed_at TIMESTAMPTZ, \
                reversed_after_confirm BOOLEAN NOT NULL DEFAULT FALSE, \
                reversal_checked_at TIMESTAMPTZ, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), \
                PRIMARY KEY (creator, bundle_id) \
            )"
        ))
        .execute(&init)
        .await
        .unwrap();

        // Corrupt legacy row: session_id non-null, checkout_url and checkout_expires_at NULL.
        sqlx::query(&format!(
            "INSERT INTO \"{schema}\".correlations \
             (creator, bundle_id, lock_resource, reader, asset, amount_minor, processor, session_id, checkout_url, checkout_expires_at, session_attempt, state) \
             VALUES ($1, 'B_NULL_URL', 'r', 'reader', 'USD', 1999, 'stripe', 'cs_corrupt', NULL, NULL, 1, 'created'), \
                    ($1, 'B_VALID', 'r', 'reader', 'USD', 1999, 'stripe', 'cs_valid', 'https://s/ok', $2, 1, 'created')"
        ))
        .bind(CREATOR)
        .bind(exp)
        .execute(&init)
        .await
        .unwrap();

        // P3-2: Boot SCHEMA backfill must succeed without aborting on NULL checkout_url / checkout_expires_at.
        let pg = PostgresStore::connect_in_schema(&url, TEST_CHECKOUT_POOL, &schema)
            .await
            .expect("boot schema should skip rows with NULL url/expiry")
            .main;
        assert!(pg
            .find_session("stripe", "cs_valid")
            .await
            .unwrap()
            .is_some());
        assert!(pg
            .find_session("stripe", "cs_corrupt")
            .await
            .unwrap()
            .is_none());

        // P3-3: Dangling capture_claim (no matching checkout_sessions row) must still be reported by active_capture_claims.
        sqlx::query(
            "UPDATE correlations SET capture_claim = 'pp_missing_row', capture_claimed_at = $2 \
             WHERE creator = $1 AND bundle_id = 'B_VALID'",
        )
        .bind(CREATOR)
        .bind(now)
        .execute(pg.pool())
        .await
        .unwrap();
        let claims = pg.active_capture_claims().await.unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].0.capture_claim.as_deref(), Some("pp_missing_row"));
        assert!(claims[0].1.is_none());
    }

    async fn confirm_stripe_row(
        store: &PostgresStore,
        bundle: &str,
        session_id: &str,
        payment_ref: &str,
        at: OffsetDateTime,
    ) {
        store.insert_new(new_corr(bundle)).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                bundle,
                "stripe",
                session_id,
                "https://checkout.test/s",
                at.unix_timestamp() + 3600,
                1,
                None,
                at,
            )
            .await
            .unwrap());
        assert_eq!(
            store
                .mark_session_paid(
                    CREATOR,
                    bundle,
                    "stripe",
                    session_id,
                    true,
                    Some(payment_ref),
                    at,
                )
                .await
                .unwrap(),
            SessionPaid::Claimed
        );
        assert!(store
            .mark_confirmed(CREATOR, bundle, session_id, at)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn open_sessions_excludes_expired_and_round_robins_postgres() {
        let Some((store, _schema)) = isolated_store("open_rr").await else {
            return;
        };
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let expired_cutoff = (base - Duration::from_secs(24 * 3600)).unix_timestamp();

        // 205 abandoned open sessions whose expiry passed well before the 24h grace cutoff.
        for idx in 0..205 {
            let bundle = format!("ABANDONED_{idx:03}");
            store.insert_new(new_corr(&bundle)).await.unwrap();
            assert!(store
                .record_session(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &format!("cs_old_{idx}"),
                    "https://checkout.test/old",
                    expired_cutoff - 3600,
                    1,
                    None,
                    base - Duration::from_secs(48 * 3600),
                )
                .await
                .unwrap());
        }

        // 210 live open sessions.
        for idx in 0..210 {
            let bundle = format!("LIVE_{idx:03}");
            store.insert_new(new_corr(&bundle)).await.unwrap();
            assert!(store
                .record_session(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &format!("cs_live_{idx}"),
                    "https://checkout.test/live",
                    base.unix_timestamp() + 3600,
                    1,
                    None,
                    base - Duration::from_secs(600) + Duration::from_millis(idx as u64),
                )
                .await
                .unwrap());
        }

        // Paid row whose checkout_expires_at is ancient is still returned by paid_correlations.
        store.insert_new(new_corr("PAID_EXPIRED")).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "PAID_EXPIRED",
                "stripe",
                "cs_paid_old",
                "https://checkout.test/paid",
                expired_cutoff - 7200,
                1,
                None,
                base - Duration::from_secs(48 * 3600),
            )
            .await
            .unwrap());
        assert_eq!(
            store
                .mark_session_paid(
                    CREATOR,
                    "PAID_EXPIRED",
                    "stripe",
                    "cs_paid_old",
                    true,
                    Some("pi_paid_old"),
                    base,
                )
                .await
                .unwrap(),
            SessionPaid::Claimed
        );

        let batch1 = store
            .open_sessions(expired_cutoff, OPEN_POLL_BATCH_LIMIT as i64)
            .await
            .unwrap();
        assert_eq!(batch1.len(), OPEN_POLL_BATCH_LIMIT);
        assert!(
            batch1
                .iter()
                .all(|(row, _)| !row.bundle_id.starts_with("ABANDONED_")),
            "expired abandoned checkouts must not enter active open_sessions"
        );
        let paid_batch = store
            .paid_correlations(OPEN_POLL_BATCH_LIMIT as i64)
            .await
            .unwrap();
        assert!(
            paid_batch.iter().any(|row| row.bundle_id == "PAID_EXPIRED"),
            "paid row must remain eligible even with expired checkout_expires_at"
        );

        // Advance last_polled_at for every returned session and verify round-robin
        // covers the remaining live checkouts on the next pass.
        for (_, sess) in &batch1 {
            store
                .mark_session_polled(&sess.processor, &sess.session_id, base)
                .await
                .unwrap();
        }
        let batch2 = store
            .open_sessions(expired_cutoff, OPEN_POLL_BATCH_LIMIT as i64)
            .await
            .unwrap();
        let mut seen: std::collections::HashSet<String> =
            batch1.into_iter().map(|(row, _)| row.bundle_id).collect();
        seen.extend(batch2.into_iter().map(|(row, _)| row.bundle_id));
        for idx in 0..210 {
            let bundle = format!("LIVE_{idx:03}");
            assert!(
                seen.contains(&bundle),
                "live checkout {bundle} was starved across two poll batches"
            );
        }

        // Re-minting a session creates a fresh ledger row with last_polled_at = NULL
        // and minted_at = t_remint, which is selected cleanly without being blocked by
        // the superseded session's advanced last_polled_at.
        let remint_target = "LIVE_000";
        let advanced_poll = base + Duration::from_secs(60);
        store
            .mark_session_polled("stripe", "cs_live_0", advanced_poll)
            .await
            .unwrap();
        assert!(store
            .record_session(
                CREATOR,
                remint_target,
                "stripe",
                "cs_live_0_r2",
                "https://checkout.test/live-r2",
                base.unix_timestamp() + 7200,
                2,
                None,
                base + Duration::from_secs(10),
            )
            .await
            .unwrap());
        let after_remint_polled: Option<OffsetDateTime> = sqlx::query_scalar(
            "SELECT last_polled_at FROM checkout_sessions WHERE processor = 'stripe' AND session_id = 'cs_live_0_r2'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(after_remint_polled, None);
    }

    #[tokio::test]
    async fn paid_rows_cannot_starve_open_sessions_and_rotate_fairly_postgres() {
        let Some((store, _schema)) = isolated_store("paid_fair").await else {
            return;
        };
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let expired_cutoff = (base - Duration::from_secs(24 * 3600)).unix_timestamp();

        // 205 persistent paid rows (all amount_matched = true, e.g. still inside settlement delay).
        for idx in 0..205 {
            let bundle = format!("STUCK_PAID_{idx:03}");
            store.insert_new(new_corr(&bundle)).await.unwrap();
            assert!(store
                .record_session(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &format!("cs_stuck_{idx}"),
                    "https://checkout.test/stuck",
                    base.unix_timestamp() + 3600,
                    1,
                    None,
                    base - Duration::from_secs(600),
                )
                .await
                .unwrap());
            store
                .mark_session_paid(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &format!("cs_stuck_{idx}"),
                    true,
                    Some(&format!("pi_stuck_{idx}")),
                    base - Duration::from_secs(300) + Duration::from_millis(idx as u64),
                )
                .await
                .unwrap();
            sqlx::query(
                "UPDATE correlations SET created_at = $2 WHERE creator = $1 AND bundle_id = $3",
            )
            .bind(CREATOR)
            .bind(base - Duration::from_secs(600) + Duration::from_millis(idx as u64))
            .bind(&bundle)
            .execute(store.pool())
            .await
            .unwrap();
        }

        // 5 live open checkouts.
        for idx in 0..5 {
            let bundle = format!("LIVE_CREATED_{idx:03}");
            store.insert_new(new_corr(&bundle)).await.unwrap();
            assert!(store
                .record_session(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &format!("cs_created_{idx}"),
                    "https://checkout.test/created",
                    base.unix_timestamp() + 3600,
                    1,
                    None,
                    base - Duration::from_secs(60),
                )
                .await
                .unwrap());
        }

        // Open sessions are served by a dedicated pass and never starved by 205 paid rows.
        let open_batch = store
            .open_sessions(expired_cutoff, OPEN_POLL_BATCH_LIMIT as i64)
            .await
            .unwrap();
        assert_eq!(open_batch.len(), 5);

        // Paid correlations rotate fairly across >200 persistent rows via mark_paid_polled.
        let paid1 = store
            .paid_correlations(OPEN_POLL_BATCH_LIMIT as i64)
            .await
            .unwrap();
        assert_eq!(paid1.len(), OPEN_POLL_BATCH_LIMIT);
        for row in &paid1 {
            store
                .mark_paid_polled(&row.creator, &row.bundle_id, base)
                .await
                .unwrap();
        }
        let paid2 = store
            .paid_correlations(OPEN_POLL_BATCH_LIMIT as i64)
            .await
            .unwrap();
        let mut seen: std::collections::HashSet<String> =
            paid1.into_iter().map(|r| r.bundle_id).collect();
        seen.extend(paid2.into_iter().map(|r| r.bundle_id));
        for idx in 0..205 {
            assert!(
                seen.contains(&format!("STUCK_PAID_{idx:03}")),
                "paid correlation STUCK_PAID_{idx:03} was starved across two passes"
            );
        }
    }

    #[tokio::test]
    async fn aged_unverified_open_sessions_reconcile_until_closed_postgres() {
        let Some((store, _schema)) = isolated_store("aged_tail").await else {
            return;
        };
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let now = base + Duration::from_secs(49 * 3600);
        let window = crate::worker::open_poll_window(now);

        let exp_unix = (base + Duration::from_secs(3600)).unix_timestamp();
        store
            .insert_new(new_corr("EXPIRED_UNVERIFIED"))
            .await
            .unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "EXPIRED_UNVERIFIED",
                "stripe",
                "cs_exp_1",
                "https://checkout.test/exp",
                exp_unix,
                1,
                None,
                base,
            )
            .await
            .unwrap());

        // A pre-grace poll (at exp + 23h59m) must NOT defer the first post-grace aged check.
        let pre_grace_poll = OffsetDateTime::from_unix_timestamp(exp_unix).unwrap()
            + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
            - Duration::from_secs(60);
        store
            .mark_session_polled("stripe", "cs_exp_1", pre_grace_poll)
            .await
            .unwrap();

        let active = store
            .open_sessions(window.expired_before_unix, OPEN_POLL_BATCH_LIMIT as i64)
            .await
            .unwrap();
        assert!(active.is_empty(), "aged session must leave active pool");

        let aged1: Vec<String> = store
            .aged_unverified_open_sessions(window)
            .await
            .unwrap()
            .into_iter()
            .map(|(row, _)| row.bundle_id)
            .collect();
        assert_eq!(aged1, vec!["EXPIRED_UNVERIFIED".to_owned()]);

        // Recording a post-grace Unavailable poll paces retries by 12h instead of hammering every tick.
        store
            .mark_session_polled("stripe", "cs_exp_1", now)
            .await
            .unwrap();
        let shortly_after = crate::worker::open_poll_window(now + Duration::from_secs(60));
        assert!(
            store
                .aged_unverified_open_sessions(shortly_after)
                .await
                .unwrap()
                .is_empty(),
            "aged session must wait AGED_OPEN_RECHECK_INTERVAL after Unavailable"
        );

        // 12 hours later, the session returns for reconciliation.
        let retry_time = now + crate::worker::AGED_OPEN_RECHECK_INTERVAL;
        let retry_window = crate::worker::open_poll_window(retry_time);
        let aged_12h: Vec<String> = store
            .aged_unverified_open_sessions(retry_window)
            .await
            .unwrap()
            .into_iter()
            .map(|(row, _)| row.bundle_id)
            .collect();
        assert_eq!(aged_12h, vec!["EXPIRED_UNVERIFIED".to_owned()]);

        // Closing the session retires it permanently from the aged tail.
        assert!(store
            .close_session(
                CREATOR,
                "EXPIRED_UNVERIFIED",
                "stripe",
                "cs_exp_1",
                retry_time
            )
            .await
            .unwrap());
        let day_later = crate::worker::open_poll_window(retry_time + Duration::from_secs(86_400));
        assert!(store
            .aged_unverified_open_sessions(day_later)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn stale_open_poll_guard_and_monotonic_retry_after_postgres() {
        let Some((store, _schema)) = isolated_store("guards").await else {
            return;
        };
        let now = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
            .unwrap();
        let minted = now - Duration::from_secs(60);

        // S6-F3: polling attempt 1 must not touch attempt 2's NULL last_polled_at.
        store.insert_new(new_corr("REMINT_GUARD")).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "REMINT_GUARD",
                "stripe",
                "cs_attempt_1",
                "https://checkout.test/1",
                now.unix_timestamp() + 3600,
                1,
                None,
                minted,
            )
            .await
            .unwrap());
        assert!(store
            .record_session(
                CREATOR,
                "REMINT_GUARD",
                "stripe",
                "cs_attempt_2",
                "https://checkout.test/2",
                now.unix_timestamp() + 7200,
                2,
                None,
                minted + Duration::from_secs(10),
            )
            .await
            .unwrap());
        store
            .mark_session_polled("stripe", "cs_attempt_1", now)
            .await
            .unwrap();
        let (_, sess2) = store
            .find_session("stripe", "cs_attempt_2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sess2.last_polled_at, None);

        // S6-R2-2: stale mark_session_polled on a paid session must be ignored,
        // and mark_session_paid resets correlations.last_polled_at = NULL.
        store.insert_new(new_corr("STATE_GUARD")).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "STATE_GUARD",
                "stripe",
                "cs_state_1",
                "https://checkout.test/state",
                now.unix_timestamp() + 3600,
                1,
                None,
                minted,
            )
            .await
            .unwrap());
        sqlx::query("UPDATE correlations SET last_polled_at = $2 WHERE creator = $1 AND bundle_id = 'STATE_GUARD'")
            .bind(CREATOR)
            .bind(now)
            .execute(store.pool())
            .await
            .unwrap();
        store
            .mark_session_paid(
                CREATOR,
                "STATE_GUARD",
                "stripe",
                "cs_state_1",
                true,
                Some("pi_state_1"),
                now,
            )
            .await
            .unwrap();
        store
            .mark_session_polled("stripe", "cs_state_1", now + Duration::from_secs(5))
            .await
            .unwrap();
        let corr_polled: Option<OffsetDateTime> = sqlx::query_scalar(
            "SELECT last_polled_at FROM correlations WHERE creator = $1 AND bundle_id = 'STATE_GUARD'",
        )
        .bind(CREATOR)
        .fetch_one(store.pool())
        .await
        .unwrap();
        let (_, paid_sess) = store
            .find_session("stripe", "cs_state_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            corr_polled, None,
            "mark_session_paid must clear correlations.last_polled_at"
        );
        assert_eq!(
            paid_sess.last_polled_at, None,
            "mark_session_polled must ignore non-open sessions"
        );

        // S6-F6 & S6-R2-5: monotonic retry_after, tie-preservation, and staleness guards.
        confirm_stripe_row(&store, "MONO_RETRY", "cs_mono", "pi_mono", now).await;
        let failed_at_t1 = now + Duration::from_secs(60);
        let later_retry = failed_at_t1 + Duration::from_secs(480);
        let earlier_retry = now + Duration::from_secs(120);
        store
            .mark_reversal_check_failed(CREATOR, "MONO_RETRY", failed_at_t1, later_retry)
            .await
            .unwrap();
        store
            .mark_reversal_check_failed(CREATOR, "MONO_RETRY", now, earlier_retry)
            .await
            .unwrap();
        // Stale clean check from T0 < failed_at_t1 must not wipe the newer backoff.
        store
            .mark_reversal_checked(CREATOR, "MONO_RETRY", now)
            .await
            .unwrap();
        let (stored_failures, stored_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = 'MONO_RETRY'",
        )
        .bind(CREATOR)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(stored_retry, Some(later_retry));
        assert_eq!(stored_failures, 2);

        // Exact timestamp tie (checked_at == failed_at_t1) keeps failure state.
        store
            .mark_reversal_checked(CREATOR, "MONO_RETRY", failed_at_t1)
            .await
            .unwrap();
        let (tie_failures, tie_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = 'MONO_RETRY'",
        )
        .bind(CREATOR)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(tie_failures, 2);
        assert_eq!(tie_retry, Some(later_retry));

        // Strictly newer clean check (T2 > failed_at_t1) clears failures and retry_after.
        store
            .mark_reversal_checked(CREATOR, "MONO_RETRY", later_retry)
            .await
            .unwrap();
        let (cleared_failures, cleared_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = 'MONO_RETRY'",
        )
        .bind(CREATOR)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(cleared_failures, 0);
        assert_eq!(cleared_retry, None);

        // Reverse-order stale failure (failed_at < reversal_checked_at) must be ignored.
        store
            .mark_reversal_check_failed(
                CREATOR,
                "MONO_RETRY",
                later_retry - Duration::from_secs(1),
                later_retry + Duration::from_secs(600),
            )
            .await
            .unwrap();
        let (stale_fail_count, stale_fail_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = 'MONO_RETRY'",
        )
        .bind(CREATOR)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(stale_fail_count, 0);
        assert_eq!(stale_fail_retry, None);

        // Reverse-order exact tie (failed_at == reversal_checked_at) records the failure.
        let tie_retry_after = later_retry + Duration::from_secs(60);
        store
            .mark_reversal_check_failed(CREATOR, "MONO_RETRY", later_retry, tie_retry_after)
            .await
            .unwrap();
        let (tie_fail_count, tie_fail_retry): (i32, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT reversal_failures, reversal_retry_after FROM correlations \
             WHERE creator = $1 AND bundle_id = 'MONO_RETRY'",
        )
        .bind(CREATOR)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(tie_fail_count, 1);
        assert_eq!(tie_fail_retry, Some(tie_retry_after));
    }

    #[tokio::test]
    async fn reversal_watch_backoff_and_healthy_priority_postgres() {
        let Some((store, _schema)) = isolated_store("rev_prio").await else {
            return;
        };
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let window = Duration::from_secs(180 * 86_400);
        let interval = Duration::from_secs(12 * 3600);

        for idx in 0..(REVERSAL_CHECK_BATCH_LIMIT + 5) {
            let bundle = format!("FAIL_{idx:03}");
            confirm_stripe_row(
                &store,
                &bundle,
                &format!("cs_fail_{idx}"),
                &format!("pi_fail_{idx}"),
                base,
            )
            .await;
        }
        confirm_stripe_row(
            &store,
            "HEALTHY",
            "cs_healthy",
            "pi_healthy",
            base + Duration::from_secs(1),
        )
        .await;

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
                .get(CREATOR, &first_batch[0].bundle_id)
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
        let second_ids: Vec<String> = second_batch.into_iter().map(|row| row.bundle_id).collect();
        assert!(second_ids.iter().any(|id| id == "HEALTHY"));
        assert!(!second_ids.contains(&first_batch[0].bundle_id));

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
        assert!(retry_batch.iter().any(|row| &row.bundle_id == failed_id));
        store
            .mark_reversal_checked(CREATOR, failed_id, retry_time)
            .await
            .unwrap();
        let recovered = store.get(CREATOR, failed_id).await.unwrap().unwrap();
        assert_eq!(recovered.reversal_failures, 0);
    }

    #[tokio::test]
    async fn churn_does_not_starve_older_checkouts_and_horizon_alerts_all_dropouts_postgres() {
        let Some((store, _schema)) = isolated_store("churn_hor").await else {
            return;
        };
        let base = OffsetDateTime::from_unix_timestamp(
            OffsetDateTime::now_utc().unix_timestamp() + 365 * 86_400,
        )
        .unwrap();
        let expired_cutoff = (base - Duration::from_secs(24 * 3600)).unix_timestamp();

        // Older active checkout polled once at base - 5m must NOT be starved by
        // 210 brand-new checkouts arriving at base with NULL last_polled_at.
        store.insert_new(new_corr("OLDER_ACTIVE")).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "OLDER_ACTIVE",
                "stripe",
                "cs_older_active",
                "https://checkout.test/older",
                base.unix_timestamp() + 3600,
                1,
                None,
                base - Duration::from_secs(600),
            )
            .await
            .unwrap());
        store
            .mark_session_polled("stripe", "cs_older_active", base - Duration::from_secs(300))
            .await
            .unwrap();

        for idx in 0..210 {
            let bundle = format!("NEW_CHURN_{idx:03}");
            store.insert_new(new_corr(&bundle)).await.unwrap();
            assert!(store
                .record_session(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &format!("cs_churn_{idx}"),
                    "https://checkout.test/churn",
                    base.unix_timestamp() + 3600,
                    1,
                    None,
                    base,
                )
                .await
                .unwrap());
        }

        let batch = store
            .open_sessions(expired_cutoff, OPEN_POLL_BATCH_LIMIT as i64)
            .await
            .unwrap();
        assert_eq!(
            batch.first().map(|(row, _)| row.bundle_id.as_str()),
            Some("OLDER_ACTIVE"),
            "older previously-polled checkout must sort ahead of newer NULL-polled arrivals"
        );

        // Clean up part (a) rows before part (b) jumps the clock 40 days ahead.
        sqlx::query("DELETE FROM checkout_sessions")
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("DELETE FROM correlations")
            .execute(store.pool())
            .await
            .unwrap();

        // 15 (> OPEN_POLL_AGED_TAIL_LIMIT) unverified open sessions crossing
        // the 30-day horizon must ALL alert exactly once without silent dropouts,
        // while a closed (verified-unpaid) session must NOT alert.
        let alert_now = base + Duration::from_secs(40 * 86_400);
        let alert_window = crate::worker::open_poll_window(alert_now);
        let past_horizon_exp = alert_window.horizon_expired_after_unix - 3600;
        for idx in 0..15 {
            let bundle = format!("HORIZON_DROP_{idx:02}");
            store.insert_new(new_corr(&bundle)).await.unwrap();
            assert!(store
                .record_session(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &format!("cs_hdrop_{idx}"),
                    "https://checkout.test/hdrop",
                    past_horizon_exp,
                    1,
                    None,
                    base,
                )
                .await
                .unwrap());
        }
        store
            .insert_new(new_corr("HORIZON_VERIFIED"))
            .await
            .unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "HORIZON_VERIFIED",
                "stripe",
                "cs_hver",
                "https://checkout.test/hver",
                past_horizon_exp,
                1,
                None,
                base,
            )
            .await
            .unwrap());
        assert!(store
            .close_session(
                CREATOR,
                "HORIZON_VERIFIED",
                "stripe",
                "cs_hver",
                OffsetDateTime::from_unix_timestamp(past_horizon_exp).unwrap()
                    + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
                    + Duration::from_secs(60),
            )
            .await
            .unwrap());

        let alerted_first: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now)
            .await
            .unwrap()
            .into_iter()
            .map(|(row, _)| row.bundle_id)
            .collect();
        assert_eq!(alerted_first.len(), 15);
        assert!(!alerted_first.contains(&"HORIZON_VERIFIED".to_owned()));

        let alerted_second = store
            .alert_expired_unverified_horizon(alert_window, alert_now + Duration::from_secs(60))
            .await
            .unwrap();
        assert!(
            alerted_second.is_empty(),
            "horizon alerting must be exact-once per session"
        );
    }

    #[tokio::test]
    async fn horizon_alert_drains_in_bounded_batches_without_duplicates_postgres() {
        let Some((store, _schema)) = isolated_store("hbatch").await else {
            return;
        };
        let alert_now = OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap();
        let alert_window = crate::worker::open_poll_window(alert_now);
        let base_exp = alert_window.horizon_expired_after_unix - 10_000;
        let total = AGED_HORIZON_ALERT_BATCH_LIMIT + 5;

        for idx in 0..total {
            let bundle = format!("HBATCH_{idx:03}");
            store.insert_new(new_corr(&bundle)).await.unwrap();
            assert!(store
                .record_session(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &format!("cs_hbatch_{idx}"),
                    "https://checkout.test/hbatch",
                    base_exp + idx as i64,
                    1,
                    None,
                    alert_now - Duration::from_secs(40 * 86_400),
                )
                .await
                .unwrap());
        }
        store.insert_new(new_corr("HBATCH_VERIFIED")).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "HBATCH_VERIFIED",
                "stripe",
                "cs_hbatch_ver",
                "https://checkout.test/hbatch_ver",
                base_exp - 1,
                1,
                None,
                alert_now - Duration::from_secs(40 * 86_400),
            )
            .await
            .unwrap());
        assert!(store
            .close_session(
                CREATOR,
                "HBATCH_VERIFIED",
                "stripe",
                "cs_hbatch_ver",
                OffsetDateTime::from_unix_timestamp(base_exp - 1).unwrap()
                    + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
                    + Duration::from_secs(60),
            )
            .await
            .unwrap());

        let batch1: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now)
            .await
            .unwrap()
            .into_iter()
            .map(|(row, _)| row.bundle_id)
            .collect();
        let batch2: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now + Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .map(|(row, _)| row.bundle_id)
            .collect();
        let batch3 = store
            .alert_expired_unverified_horizon(alert_window, alert_now + Duration::from_secs(120))
            .await
            .unwrap();

        assert_eq!(batch1.len(), AGED_HORIZON_ALERT_BATCH_LIMIT);
        assert_eq!(batch2.len(), 5);
        assert!(batch3.is_empty());

        let set1: std::collections::HashSet<String> = batch1.into_iter().collect();
        let set2: std::collections::HashSet<String> = batch2.into_iter().collect();
        assert!(set1.is_disjoint(&set2));
        let union: std::collections::HashSet<String> = set1.union(&set2).cloned().collect();
        assert_eq!(union.len(), total);
        assert!(!union.contains("HBATCH_VERIFIED"));
    }

    #[tokio::test]
    async fn horizon_alert_drains_in_bounded_batches_without_duplicates_memory() {
        let store = MemoryStore::default();
        let alert_now = OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap();
        let alert_window = crate::worker::open_poll_window(alert_now);
        let base_exp = alert_window.horizon_expired_after_unix - 10_000;
        let total = AGED_HORIZON_ALERT_BATCH_LIMIT + 5;

        for idx in 0..total {
            let bundle = format!("HBATCH_{idx:03}");
            store.insert_new(new_corr(&bundle)).await.unwrap();
            assert!(store
                .record_session(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &format!("cs_mem_{idx}"),
                    "https://checkout.test/mem",
                    base_exp + idx as i64,
                    1,
                    None,
                    alert_now - Duration::from_secs(40 * 86_400),
                )
                .await
                .unwrap());
        }
        store.insert_new(new_corr("HBATCH_VERIFIED")).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "HBATCH_VERIFIED",
                "stripe",
                "cs_mem_ver",
                "https://checkout.test/mem_ver",
                base_exp - 1,
                1,
                None,
                alert_now - Duration::from_secs(40 * 86_400),
            )
            .await
            .unwrap());
        assert!(store
            .close_session(
                CREATOR,
                "HBATCH_VERIFIED",
                "stripe",
                "cs_mem_ver",
                OffsetDateTime::from_unix_timestamp(base_exp - 1).unwrap()
                    + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
                    + Duration::from_secs(60),
            )
            .await
            .unwrap());

        let batch1: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now)
            .await
            .unwrap()
            .into_iter()
            .map(|(row, _)| row.bundle_id)
            .collect();
        let batch2: Vec<String> = store
            .alert_expired_unverified_horizon(alert_window, alert_now + Duration::from_secs(60))
            .await
            .unwrap()
            .into_iter()
            .map(|(row, _)| row.bundle_id)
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
        let store = MemoryStore::default();
        let now = OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap();
        store.insert_new(new_corr("REV_TIE")).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "REV_TIE",
                "stripe",
                "cs_rev_tie",
                "https://checkout.test/rev_tie",
                now.unix_timestamp() + 3600,
                1,
                None,
                now,
            )
            .await
            .unwrap());
        assert_eq!(
            store
                .mark_session_paid(
                    CREATOR,
                    "REV_TIE",
                    "stripe",
                    "cs_rev_tie",
                    true,
                    Some("pi_rev_tie"),
                    now,
                )
                .await
                .unwrap(),
            SessionPaid::Claimed
        );
        assert!(store
            .mark_confirmed(CREATOR, "REV_TIE", "cs_rev_tie", now)
            .await
            .unwrap());

        let t1 = now + Duration::from_secs(60);
        let retry1 = t1 + Duration::from_secs(300);
        store
            .mark_reversal_check_failed(CREATOR, "REV_TIE", t1, retry1)
            .await
            .unwrap();

        // Exact tie on mark_reversal_checked keeps failure state.
        store
            .mark_reversal_checked(CREATOR, "REV_TIE", t1)
            .await
            .unwrap();
        assert_eq!(
            store
                .get(CREATOR, "REV_TIE")
                .await
                .unwrap()
                .unwrap()
                .reversal_failures,
            1
        );
        assert_eq!(
            store.meta(CREATOR, "REV_TIE").reversal_retry_after,
            Some(retry1)
        );

        // Strictly newer clean check clears failure state.
        let t2 = t1 + Duration::from_secs(10);
        store
            .mark_reversal_checked(CREATOR, "REV_TIE", t2)
            .await
            .unwrap();
        assert_eq!(
            store
                .get(CREATOR, "REV_TIE")
                .await
                .unwrap()
                .unwrap()
                .reversal_failures,
            0
        );
        assert_eq!(store.meta(CREATOR, "REV_TIE").reversal_retry_after, None);

        // Stale failure (failed_at < reversal_checked_at) is ignored.
        store
            .mark_reversal_check_failed(
                CREATOR,
                "REV_TIE",
                t2 - Duration::from_secs(1),
                t2 + Duration::from_secs(600),
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .get(CREATOR, "REV_TIE")
                .await
                .unwrap()
                .unwrap()
                .reversal_failures,
            0
        );
        assert_eq!(store.meta(CREATOR, "REV_TIE").reversal_retry_after, None);

        // Exact tie in reverse order (failed_at == reversal_checked_at) applies failure.
        let retry2 = t2 + Duration::from_secs(60);
        store
            .mark_reversal_check_failed(CREATOR, "REV_TIE", t2, retry2)
            .await
            .unwrap();
        assert_eq!(
            store
                .get(CREATOR, "REV_TIE")
                .await
                .unwrap()
                .unwrap()
                .reversal_failures,
            1
        );
        assert_eq!(
            store.meta(CREATOR, "REV_TIE").reversal_retry_after,
            Some(retry2)
        );
    }

    #[tokio::test]
    async fn upgrade_from_pr5_schema_preserves_backfill_horizon_parity_and_indexes() {
        let Ok(url) = std::env::var("FIAT_TEST_DATABASE_URL") else {
            return;
        };
        let nanos = OffsetDateTime::now_utc().unix_timestamp_nanos();
        let schema = format!("test_pr5_upg_{}", (nanos & 0xffff_ffff) as u32);
        let init = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
            .execute(&init)
            .await
            .unwrap();

        // Exact PR #5 (`origin/master`) SCHEMA: correlations + PR #5 columns/indexes + webhook_events.
        let pr5_ddl = format!(
            r#"
            SET search_path TO "{schema}";
            CREATE TABLE correlations (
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
            "#
        );
        sqlx::raw_sql(&pr5_ddl).execute(&init).await.unwrap();

        let now = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
            .unwrap();
        let sixty_days_ago = now - Duration::from_secs(60 * 86_400);
        let five_days_ago = now - Duration::from_secs(5 * 86_400);
        let exp_60d = sixty_days_ago.unix_timestamp();
        let exp_5d = five_days_ago.unix_timestamp();
        let exp_active = now.unix_timestamp() + 3600;
        let active_created = now - Duration::from_secs(1800);
        let active_polled = now - Duration::from_secs(300);

        #[allow(clippy::type_complexity)]
        let seed_rows: Vec<(
            &str,
            &str,
            &str,
            Option<&str>,
            Option<i64>,
            &str,
            Option<&str>,
            OffsetDateTime,
            Option<OffsetDateTime>,
            Option<OffsetDateTime>,
            Option<OffsetDateTime>,
        )> = vec![
            // 1. 60d created verified unpaid past 24h grace -> closes on backfill; never alerts.
            (
                "B_60D_VERIFIED",
                "stripe",
                "cs_60d_ver",
                Some("https://checkout/60d_ver"),
                Some(exp_60d),
                "created",
                None,
                sixty_days_ago - Duration::from_secs(3600),
                Some(sixty_days_ago + Duration::from_secs(86_400 + 60)),
                Some(sixty_days_ago + Duration::from_secs(86_400 + 60)),
                None,
            ),
            // 2. 60d created already alerted in #5 -> carries aged_alerted_at; never re-alerts.
            (
                "B_60D_ALERTED",
                "stripe",
                "cs_60d_alert",
                Some("https://checkout/60d_alert"),
                Some(exp_60d),
                "created",
                None,
                sixty_days_ago - Duration::from_secs(3600),
                Some(sixty_days_ago + Duration::from_secs(20 * 86_400)),
                None,
                Some(sixty_days_ago + Duration::from_secs(32 * 86_400)),
            ),
            // 3. 60d confirmed (paid_session_id NULL) -> excluded from aged tail & horizon alert.
            (
                "B_60D_CONFIRMED",
                "stripe",
                "cs_60d_conf",
                Some("https://checkout/60d_conf"),
                Some(exp_60d),
                "confirmed",
                Some("pi_60d_conf"),
                sixty_days_ago - Duration::from_secs(3600),
                Some(sixty_days_ago),
                None,
                None,
            ),
            // 4. 60d reversed with payment_intent (paid_session_id NULL) -> excluded.
            (
                "B_60D_REV_PI",
                "stripe",
                "cs_60d_rev_pi",
                Some("https://checkout/60d_rev_pi"),
                Some(exp_60d),
                "reversed",
                Some("pi_60d_rev"),
                sixty_days_ago - Duration::from_secs(3600),
                None,
                None,
                None,
            ),
            // 5. 60d reversed without payment_intent -> excluded from horizon alert.
            (
                "B_60D_REV_NOPI",
                "stripe",
                "cs_60d_rev_nopi",
                Some("https://checkout/60d_rev_nopi"),
                Some(exp_60d),
                "reversed",
                None,
                sixty_days_ago - Duration::from_secs(3600),
                None,
                None,
                None,
            ),
            // 6. 60d paid (paid_session_id NULL) -> excluded from aged tail & horizon alert.
            (
                "B_60D_PAID",
                "stripe",
                "cs_60d_paid",
                Some("https://checkout/60d_paid"),
                Some(exp_60d),
                "paid",
                Some("pi_60d_paid"),
                sixty_days_ago - Duration::from_secs(3600),
                Some(sixty_days_ago + Duration::from_secs(60)),
                None,
                None,
            ),
            // 7. 60d unverified created -> MUST alert exactly once!
            (
                "B_60D_UNVERIFIED",
                "stripe",
                "cs_60d_unver",
                Some("https://checkout/60d_unver"),
                Some(exp_60d),
                "created",
                None,
                sixty_days_ago - Duration::from_secs(3600),
                None,
                None,
                None,
            ),
            // 8. 5d created verified unpaid past grace -> closed on backfill; skipped by aged tail.
            (
                "B_5D_VERIFIED",
                "stripe",
                "cs_5d_ver",
                Some("https://checkout/5d_ver"),
                Some(exp_5d),
                "created",
                None,
                five_days_ago - Duration::from_secs(3600),
                Some(five_days_ago + Duration::from_secs(86_400 + 60)),
                Some(five_days_ago + Duration::from_secs(86_400 + 60)),
                None,
            ),
            // 9. 5d created verified unpaid BEFORE grace -> stays open; polled by aged tail!
            (
                "B_5D_PREGRACE",
                "stripe",
                "cs_5d_pre",
                Some("https://checkout/5d_pre"),
                Some(exp_5d),
                "created",
                None,
                five_days_ago - Duration::from_secs(3600),
                Some(five_days_ago + Duration::from_secs(3600)),
                Some(five_days_ago + Duration::from_secs(3600)),
                None,
            ),
            // 10. Active created row -> preserves created_at -> minted_at and last_polled_at.
            (
                "B_ACTIVE",
                "stripe",
                "cs_active",
                Some("https://checkout/active"),
                Some(exp_active),
                "created",
                None,
                active_created,
                Some(active_polled),
                None,
                None,
            ),
            // 11. Unadoptable legacy row (NULL url & expiry) -> excluded from unadopted_correlations.
            (
                "B_UNADOPTABLE",
                "stripe",
                "cs_unadoptable",
                None,
                None,
                "created",
                None,
                five_days_ago,
                None,
                None,
                None,
            ),
        ];

        for (
            bundle,
            proc_name,
            sid,
            url_opt,
            exp_opt,
            state,
            pi_opt,
            created_at,
            last_polled_at,
            unpaid_verified_at,
            aged_alerted_at,
        ) in seed_rows
        {
            sqlx::query(&format!(
                "INSERT INTO \"{schema}\".correlations \
                 (creator, bundle_id, lock_resource, reader, asset, amount_minor, \
                  processor, session_id, checkout_url, checkout_expires_at, session_attempt, \
                  state, payment_intent, paid_at, confirmed_at, reversed_at, \
                  created_at, last_polled_at, unpaid_verified_at, aged_alerted_at) \
                 VALUES ($1, $2, $3, 'reader', 'USD', 1999, $4, $5, $6, $7, 1, $8, $9, \
                         $10, $11, $12, $13, $14, $15, $16)"
            ))
            .bind(CREATOR)
            .bind(bundle)
            .bind(format!("{CREATOR}/pub/locks.app/usd.json"))
            .bind(proc_name)
            .bind(sid)
            .bind(url_opt)
            .bind(exp_opt)
            .bind(state)
            .bind(pi_opt)
            .bind(
                if matches!(state, "paid" | "confirmed" | "reversed") && pi_opt.is_some() {
                    Some(created_at)
                } else {
                    None
                },
            )
            .bind(if state == "confirmed" {
                Some(created_at)
            } else {
                None
            })
            .bind(if state == "reversed" {
                Some(created_at)
            } else {
                None
            })
            .bind(created_at)
            .bind(last_polled_at)
            .bind(unpaid_verified_at)
            .bind(aged_alerted_at)
            .execute(&init)
            .await
            .unwrap();
        }
        init.close().await;

        // Apply PR #6 SCHEMA in-place onto the populated PR #5 schema.
        let pg = PostgresStore::connect_in_schema(&url, TEST_CHECKOUT_POOL, &schema)
            .await
            .expect("PR #5 -> PR #6 schema upgrade should succeed")
            .main;

        // Verify backfilled row statuses & timestamps.
        let (_, s_60d_ver) = pg
            .find_session("stripe", "cs_60d_ver")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s_60d_ver.status, SessionStatus::Closed);
        assert_eq!(
            s_60d_ver.closed_at,
            Some(sixty_days_ago + Duration::from_secs(86_400 + 60))
        );

        let (_, s_5d_ver) = pg
            .find_session("stripe", "cs_5d_ver")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s_5d_ver.status, SessionStatus::Closed);

        let (_, s_5d_pre) = pg
            .find_session("stripe", "cs_5d_pre")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s_5d_pre.status, SessionStatus::Open);

        let (_, s_active) = pg
            .find_session("stripe", "cs_active")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s_active.status, SessionStatus::Open);
        assert_eq!(s_active.minted_at, active_created);
        assert_eq!(s_active.last_polled_at, Some(active_polled));

        // Paid row's correlation last_polled_at must NOT be copied into checkout_sessions.
        let (_, s_60d_paid) = pg
            .find_session("stripe", "cs_60d_paid")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s_60d_paid.last_polled_at, None);

        // Aged tail polls ONLY B_5D_PREGRACE (not verified B_5D_VERIFIED, not 60d rows).
        let window = crate::worker::open_poll_window(now);
        let aged: Vec<String> = pg
            .aged_unverified_open_sessions(window)
            .await
            .unwrap()
            .into_iter()
            .map(|(c, _)| c.bundle_id)
            .collect();
        assert_eq!(aged, vec!["B_5D_PREGRACE"]);

        // Horizon alert matches ONLY B_60D_UNVERIFIED (exact parity with PR #5).
        let alerted_first: Vec<String> = pg
            .alert_expired_unverified_horizon(window, now)
            .await
            .unwrap()
            .into_iter()
            .map(|(c, _)| c.bundle_id)
            .collect();
        assert_eq!(alerted_first, vec!["B_60D_UNVERIFIED"]);
        assert!(pg
            .alert_expired_unverified_horizon(window, now + Duration::from_secs(60))
            .await
            .unwrap()
            .is_empty());

        // Unadoptable row (NULL url/expiry) must NOT spin unadopted_correlations.
        assert!(pg.unadopted_correlations(50).await.unwrap().is_empty());

        // Also verify post-boot `adopt_current_session` carries PR #5 metadata identically.
        for (bundle, sid, unpaid_ver, aged_alert, polled) in [
            (
                "B_ADOPT_VER",
                "cs_ad_ver",
                Some(sixty_days_ago + Duration::from_secs(86_400 + 30)),
                None,
                Some(sixty_days_ago + Duration::from_secs(86_400 + 30)),
            ),
            (
                "B_ADOPT_ALERT",
                "cs_ad_alert",
                None,
                Some(sixty_days_ago + Duration::from_secs(33 * 86_400)),
                Some(sixty_days_ago + Duration::from_secs(10 * 86_400)),
            ),
        ] {
            sqlx::query(
                "INSERT INTO correlations \
                 (creator, bundle_id, lock_resource, reader, asset, amount_minor, \
                  processor, session_id, checkout_url, checkout_expires_at, session_attempt, \
                  state, created_at, last_polled_at, unpaid_verified_at, aged_alerted_at) \
                 VALUES ($1, $2, 'r', 'reader', 'USD', 1999, 'stripe', $3, 'https://c/ad', $4, 1, \
                         'created', $5, $6, $7, $8)",
            )
            .bind(CREATOR)
            .bind(bundle)
            .bind(sid)
            .bind(exp_60d)
            .bind(sixty_days_ago - Duration::from_secs(3600))
            .bind(polled)
            .bind(unpaid_ver)
            .bind(aged_alert)
            .execute(pg.pool())
            .await
            .unwrap();
            pg.adopt_current_session(CREATOR, bundle, now)
                .await
                .unwrap();
        }
        let (_, ad_ver) = pg
            .find_session("stripe", "cs_ad_ver")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ad_ver.status, SessionStatus::Closed);
        assert_eq!(ad_ver.minted_at, sixty_days_ago - Duration::from_secs(3600));
        let (_, ad_alert) = pg
            .find_session("stripe", "cs_ad_alert")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ad_alert.status, SessionStatus::Open);
        assert_eq!(
            ad_alert.last_polled_at,
            Some(sixty_days_ago + Duration::from_secs(10 * 86_400))
        );
        assert!(pg
            .alert_expired_unverified_horizon(window, now + Duration::from_secs(120))
            .await
            .unwrap()
            .is_empty());

        // Verify upgraded index set: new v2 index exists with amount_matched DESC, old PR #5 indexes dropped.
        use sqlx::Row as _;
        let idx_rows = sqlx::query(
            "SELECT indexname, indexdef FROM pg_indexes \
             WHERE schemaname = $1 AND tablename = 'correlations'",
        )
        .bind(&schema)
        .fetch_all(pg.pool())
        .await
        .unwrap();
        let idx_map: std::collections::HashMap<String, String> = idx_rows
            .into_iter()
            .map(|r| {
                (
                    r.try_get::<String, _>("indexname").unwrap(),
                    r.try_get::<String, _>("indexdef").unwrap(),
                )
            })
            .collect();
        let v2_def = idx_map
            .get("correlations_open_paid_fair_v2_idx")
            .expect("correlations_open_paid_fair_v2_idx must exist after upgrade");
        assert!(
            v2_def.contains("amount_matched DESC"),
            "v2 index must lead with amount_matched DESC: {v2_def}"
        );
        assert!(!idx_map.contains_key("correlations_open_paid_fair_idx"));
        assert!(!idx_map.contains_key("correlations_open_created_fair_idx"));
        assert!(!idx_map.contains_key("correlations_aged_alert_idx"));
    }

    #[tokio::test]
    async fn memory_store_adopt_horizon_parity_and_unadopted_filter() {
        let store = MemoryStore::default();
        let now = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
            .unwrap();
        let sixty_days_ago = now - Duration::from_secs(60 * 86_400);
        let exp_60d = sixty_days_ago.unix_timestamp();

        // 1. Verified unpaid past grace -> adopts as Closed; never alerts.
        store.insert_new(new_corr("MEM_VER")).await.unwrap();
        store.set_created_at(
            CREATOR,
            "MEM_VER",
            sixty_days_ago - Duration::from_secs(3600),
        );
        store.set_legacy_session_without_ledger(
            CREATOR,
            "MEM_VER",
            Some("stripe"),
            "cs_m_ver",
            "https://c/m_ver",
            exp_60d,
            1,
            None,
        );
        store.set_pr5_legacy_meta(
            CREATOR,
            "MEM_VER",
            Some(sixty_days_ago + Duration::from_secs(86_400 + 60)),
            Some(sixty_days_ago + Duration::from_secs(86_400 + 60)),
            None,
        );
        store
            .adopt_current_session(CREATOR, "MEM_VER", now)
            .await
            .unwrap();
        let (_, s_ver) = store
            .find_session("stripe", "cs_m_ver")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s_ver.status, SessionStatus::Closed);
        assert_eq!(s_ver.minted_at, sixty_days_ago - Duration::from_secs(3600));

        // 2. Already alerted -> adopts as Open with aged_alerted set; never re-alerts.
        store.insert_new(new_corr("MEM_ALERTED")).await.unwrap();
        store.set_legacy_session_without_ledger(
            CREATOR,
            "MEM_ALERTED",
            Some("stripe"),
            "cs_m_al",
            "https://c/m_al",
            exp_60d,
            1,
            None,
        );
        store.set_pr5_legacy_meta(
            CREATOR,
            "MEM_ALERTED",
            None,
            None,
            Some(sixty_days_ago + Duration::from_secs(32 * 86_400)),
        );
        store
            .adopt_current_session(CREATOR, "MEM_ALERTED", now)
            .await
            .unwrap();

        // 3. Unrepaired legacy confirmed row (paid_session_id NULL) -> excluded from horizon alert.
        store.insert_new(new_corr("MEM_LEG_CONF")).await.unwrap();
        store.set_legacy_session_without_ledger(
            CREATOR,
            "MEM_LEG_CONF",
            Some("stripe"),
            "cs_m_conf",
            "https://c/m_conf",
            exp_60d,
            1,
            None,
        );
        store.legacy_mark_paid(
            CREATOR,
            "MEM_LEG_CONF",
            true,
            Some("pi_m_conf"),
            sixty_days_ago - Duration::from_secs(600),
        );
        store.legacy_mark_confirmed(CREATOR, "MEM_LEG_CONF", sixty_days_ago);
        store
            .adopt_current_session(CREATOR, "MEM_LEG_CONF", now)
            .await
            .unwrap();

        // 4. PR #6 confirmed row with a DIFFERENT superseded open session -> MUST still alert!
        store.insert_new(new_corr("MEM_SUPERSEDED")).await.unwrap();
        assert!(store
            .record_session(
                CREATOR,
                "MEM_SUPERSEDED",
                "stripe",
                "cs_m_old_open",
                "https://c/old",
                exp_60d,
                1,
                None,
                sixty_days_ago,
            )
            .await
            .unwrap());
        assert!(store
            .record_session(
                CREATOR,
                "MEM_SUPERSEDED",
                "stripe",
                "cs_m_new_paid",
                "https://c/new",
                exp_60d + 60,
                2,
                None,
                sixty_days_ago + Duration::from_secs(60),
            )
            .await
            .unwrap());
        store
            .mark_session_paid(
                CREATOR,
                "MEM_SUPERSEDED",
                "stripe",
                "cs_m_new_paid",
                true,
                Some("pi_m_new_paid"),
                sixty_days_ago + Duration::from_secs(120),
            )
            .await
            .unwrap();
        store
            .mark_confirmed(
                CREATOR,
                "MEM_SUPERSEDED",
                "cs_m_new_paid",
                sixty_days_ago + Duration::from_secs(500),
            )
            .await
            .unwrap();

        let window = crate::worker::open_poll_window(now);
        let alerted: Vec<String> = store
            .alert_expired_unverified_horizon(window, now)
            .await
            .unwrap()
            .into_iter()
            .map(|(_, s)| s.session_id)
            .collect();
        assert_eq!(
            alerted,
            vec!["cs_m_old_open"],
            "only superseded unverified open session should alert; verified, alerted, and unrepaired legacy rows must be skipped"
        );

        // 5. Corrupt row without url/expiry must NOT appear in unadopted_correlations,
        // while a valid unadopted row IS returned.
        store.insert_new(new_corr("MEM_CORRUPT")).await.unwrap();
        store.set_unadoptable_legacy_session(
            CREATOR,
            "MEM_CORRUPT",
            Some("stripe"),
            "cs_m_corrupt",
        );
        store
            .insert_new(new_corr("MEM_VALID_UNADOPT"))
            .await
            .unwrap();
        store.set_legacy_session_without_ledger(
            CREATOR,
            "MEM_VALID_UNADOPT",
            Some("stripe"),
            "cs_m_unadopt",
            "https://c/unadopt",
            exp_60d,
            1,
            None,
        );
        let unadopted = store.unadopted_correlations(50).await.unwrap();
        assert_eq!(
            unadopted,
            vec![(CREATOR.to_owned(), "MEM_VALID_UNADOPT".to_owned())]
        );
    }
}
