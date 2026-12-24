//! Stripe session re-mint, retirement (FV-1 a), idempotency (C8), and
//! webhook tests (design §7).

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{json, Value};

use crate::http_tests::{
    build_harness, expire_eager_session, harness, harness_with_delay, spawn_origin_checkout,
    wait_for_create_calls, HarnessOptions, LogCapture, StripeCreateScript, StripeExpireScript,
    BUNDLE, CREATOR, ORIGIN_A, ORIGIN_B,
};
use crate::store::{CorrelationState, SessionStatus};

#[tokio::test]
async fn stripe_paid_session_with_a_pull_in_flight_blocks_replacement_with_409() {
    let harness = harness_with_delay(Duration::from_secs(60)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");

    // Park a status pull of cs_test_1 in flight.
    let (release_read, read_gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.session_read_gate.lock().unwrap() = Some(read_gate);
    let status_fut = harness.status(BUNDLE);
    let checkout_fut = async {
        // Wait until the status pull has arrived at GET /v1/checkout/sessions/cs_test_1.
        for _ in 0..500 {
            if harness.stripe_mock.session_reads.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // Origin-binding checkout attempts to retire cs_test_1; Stripe refuses expire
        // because cs_test_1 is complete/paid -> 409 with NO second session created.
        let resp = harness
            .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
            .await;
        assert_eq!(resp.status().as_u16(), 409);
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
        release_read.send(()).unwrap();
    };
    let (status_body, _) = tokio::join!(status_fut, checkout_fut);
    assert_eq!(status_body["status"], "detected");

    // Advance past settlement delay and confirm by cs_test_1.
    harness.clock.advance(Duration::from_secs(120));
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Confirmed);
    assert_eq!(row.paid_session_id.as_deref(), Some("cs_test_1"));
}

#[tokio::test]
async fn stripe_origin_binding_retires_the_fallback_session_before_minting() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);

    let resp = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );

    // Expire was called on cs_test_1 before cs_test_2 was minted.
    assert_eq!(
        harness.stripe_mock.expire_calls.lock().unwrap().as_slice(),
        &["cs_test_1".to_owned()]
    );
    assert_eq!(
        harness.stripe_mock.sessions.lock().unwrap()["cs_test_1"]["status"],
        json!("expired")
    );
    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    let (_, s2) = harness
        .store
        .find_session("stripe", "cs_test_2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Closed);
    assert_eq!(s2.status, SessionStatus::Open);
}

#[tokio::test]
async fn stripe_near_expiry_replacement_retires_the_old_session() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    expire_eager_session(&harness, "stripe").await;

    let resp = harness.checkout(BUNDLE, None).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );
    assert_eq!(
        harness.stripe_mock.expire_calls.lock().unwrap().as_slice(),
        &["cs_test_1".to_owned()]
    );
    assert_eq!(
        harness.stripe_mock.sessions.lock().unwrap()["cs_test_1"]["status"],
        json!("expired")
    );
    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    let (_, s2) = harness
        .store
        .find_session("stripe", "cs_test_2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Closed);
    assert_eq!(s2.status, SessionStatus::Open);
}

#[tokio::test]
async fn stripe_session_paid_before_replacement_is_kept_and_confirmed() {
    let harness = harness_with_delay(Duration::from_secs(60)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");

    let resp = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(resp.status().as_u16(), 409);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);

    harness.clock.advance(Duration::from_secs(120));
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Confirmed);
    assert_eq!(row.paid_session_id.as_deref(), Some("cs_test_1"));
}

#[tokio::test]
async fn stripe_processing_session_blocks_replacement_and_is_observed() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness
        .stripe_mock
        .set_complete_unpaid_pi("cs_test_1", "processing", None);

    // Expire refused because session is complete; PI is processing -> 409, stays open, no mint.
    let resp = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(resp.status().as_u16(), 409);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Open);
    assert!(s1.retiring_at.is_none());

    // Later the async payment settles -> worker detects it.
    harness.stripe_mock.payment_intents.lock().unwrap().clear();
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    harness.tick(harness.clock.now()).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
}

#[tokio::test]
async fn stripe_failed_async_payment_closes_the_session_and_allows_replacement() {
    // Path 1: via `checkout.session.async_payment_failed` webhook with PI `canceled`.
    {
        let harness = harness().await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness
            .stripe_mock
            .set_complete_unpaid_pi("cs_test_1", "canceled", None);

        let wh = harness
            .send_webhook(&json!({
                "id": "evt_async_fail_1",
                "type": "checkout.session.async_payment_failed",
                "data": {"object": {"id": "cs_test_1", "client_reference_id": format!("{CREATOR}_{BUNDLE}")}}
            }))
            .await;
        assert_eq!(wh.status().as_u16(), 200);
        let (_, s1) = harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s1.status, SessionStatus::Closed);

        // Replacement mints cleanly.
        let resp = harness.checkout(BUNDLE, None).await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 2);
    }

    // Path 2: via worker with no webhook, PI `requires_payment_method` + `last_payment_error`.
    {
        let harness = harness().await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness.stripe_mock.set_complete_unpaid_pi(
            "cs_test_1",
            "requires_payment_method",
            Some(json!({"message": "bank transfer failed"})),
        );

        harness.tick(harness.clock.now()).await;
        let (_, s1) = harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s1.status, SessionStatus::Closed);

        let resp = harness.checkout(BUNDLE, None).await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn stripe_requires_payment_method_without_a_failed_attempt_stays_open() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness
        .stripe_mock
        .set_complete_unpaid_pi("cs_test_1", "requires_payment_method", None);

    let resp = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(resp.status().as_u16(), 409);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Open);
}

#[tokio::test]
async fn stripe_retire_outage_mints_nothing() {
    // Checkout bucket has burst 1 (rate 0) so we prove C7e spends the mint token on retire!
    let harness = build_harness(HarnessOptions {
        checkout_bucket: (0, 1),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness
        .stripe_mock
        .expire_scripts
        .lock()
        .unwrap()
        .push_back(StripeExpireScript::Error(
            503,
            json!({"error": {"type": "api_error"}}),
        ));

    let resp = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(resp.status().as_u16(), 503);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);

    // Mint token was spent by the retire attempt -> second checkout is rate-limited (429).
    let second = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(second.status().as_u16(), 429);
}

#[tokio::test]
async fn stripe_failed_read_after_refused_expire_answers_503_and_keeps_retiring() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness
        .stripe_mock
        .expire_scripts
        .lock()
        .unwrap()
        .push_back(StripeExpireScript::Error(
            400,
            json!({"error": {"type": "invalid_request_error", "message": "cannot expire"}}),
        ));
    harness.stripe_mock.fail_session_reads(true);

    let resp = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(resp.status().as_u16(), 503);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    assert!(
        s1.retiring_at.is_some(),
        "retiring_at must remain set when post-refusal read fails"
    );
}

#[tokio::test]
async fn stripe_failure_after_retire_is_not_served_again() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Expire succeeds, then create fails with 503.
    harness
        .stripe_mock
        .create_scripts
        .lock()
        .unwrap()
        .push_back(StripeCreateScript::Error(
            503,
            json!({"error": {"type": "api_error"}}),
        ));

    let failed = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(failed.status().as_u16(), 503);
    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Closed);

    // Next checkout with NO origin must NOT reuse closed cs_test_1 (C3); it mints cs_test_2.
    let next = harness.checkout(BUNDLE, None).await;
    assert_eq!(next.status().as_u16(), 200);
    let body: Value = next.json().await.unwrap();
    assert_eq!(
        body["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );
}

#[tokio::test]
async fn stripe_lost_expire_response_is_not_reused() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Stripe expires cs_test_1 but the response is lost (503).
    harness
        .stripe_mock
        .expire_scripts
        .lock()
        .unwrap()
        .push_back(StripeExpireScript::ExpireThenError(
            503,
            json!({"error": {"type": "api_error"}}),
        ));

    let first = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(first.status().as_u16(), 503);
    // cs_test_1 is marked retiring_at != NULL, so it is not reusable.
    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    assert!(s1.retiring_at.is_some());

    // Next request (even without origin!) refuses to serve cs_test_1, tries to retire -> 400
    // -> reads status=expired -> closes cs_test_1 -> mints cs_test_2!
    let next = harness.checkout(BUNDLE, None).await;
    assert_eq!(next.status().as_u16(), 200);
    let body: Value = next.json().await.unwrap();
    assert_eq!(
        body["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );
    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Closed);
}

#[tokio::test]
async fn stripe_saved_create_error_rotates_the_key() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness
        .stripe_mock
        .create_scripts
        .lock()
        .unwrap()
        .push_back(StripeCreateScript::Saved500);

    let failed = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(failed.status().as_u16(), 503);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.mint_nonce, 1, "transient 500 must bump mint_nonce (C8)");

    // Next request mints with a fresh idempotency key and succeeds instead of replaying the saved 500.
    let ok = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(ok.status().as_u16(), 200);
    let body: Value = ok.json().await.unwrap();
    assert_eq!(
        body["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );
}

#[tokio::test]
async fn stripe_overlapping_same_key_creates_answer_503_for_the_loser() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    expire_eager_session(&harness, "stripe").await;
    // Close cs_test_1 first so the create call is reached directly.
    harness
        .stripe_mock
        .set_session_status("cs_test_1", "expired");
    harness
        .store
        .close_session(CREATOR, BUNDLE, "stripe", "cs_test_1", harness.clock.now())
        .await
        .unwrap();

    harness.stripe_mock.create_scripts.lock().unwrap().push_back(
        StripeCreateScript::Error(
            409,
            json!({"error": {"type": "idempotency_error", "message": "concurrent request in progress"}}),
        ),
    );
    let conflict = harness.checkout(BUNDLE, None).await;
    assert_eq!(conflict.status().as_u16(), 503);
    // 409 is non-transient -> mint_nonce MUST NOT be bumped (C8).
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.mint_nonce, 0);

    // Winner's session succeeds cleanly with the unchanged nonce.
    let winner = harness.checkout(BUNDLE, None).await;
    assert_eq!(winner.status().as_u16(), 200);
}

#[tokio::test]
async fn legacy_null_processor_row_is_retired_before_replacement() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Replace correlation row with a pre-ledger NULL-processor session and no ledger row.
    let exp = harness.clock.now().unix_timestamp() + 3600;
    harness.memory.set_legacy_session_without_ledger(
        CREATOR,
        BUNDLE,
        None,
        "cs_test_1",
        "https://checkout.stripe.test/c/pay/cs_test_1",
        exp,
        1,
        None,
    );
    // Reuse while live (adopted first, processor inferred as stripe).
    let reused = harness.checkout(BUNDLE, None).await;
    assert_eq!(reused.status().as_u16(), 200);
    assert_eq!(
        reused.json::<Value>().await.unwrap()["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_1"
    );

    // Origin binding retires cs_test_1 before minting cs_test_2.
    let bound = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(bound.status().as_u16(), 200);
    assert_eq!(
        harness.stripe_mock.expire_calls.lock().unwrap().as_slice(),
        &["cs_test_1".to_owned()]
    );
    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Closed);
}

#[tokio::test]
async fn ledgerless_current_session_is_adopted_before_any_decision() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Simulate a legacy row whose current session cs_test_99 exists in MockStripe and
    // on `correlations`, but has NO row in `checkout_sessions`.
    let exp = harness.clock.now().unix_timestamp() + 3600;
    harness.stripe_mock.sessions.lock().unwrap().insert(
        "cs_legacy_99".into(),
        json!({
            "id": "cs_legacy_99",
            "object": "checkout.session",
            "url": "https://checkout.stripe.test/c/pay/cs_legacy_99",
            "status": "open",
            "payment_status": "unpaid",
            "amount_total": 1999,
            "currency": "usd",
            "expires_at": exp,
            "client_reference_id": format!("{CREATOR}_{BUNDLE}"),
            "livemode": false
        }),
    );
    harness.memory.set_legacy_session_without_ledger(
        CREATOR,
        BUNDLE,
        Some("stripe"),
        "cs_legacy_99",
        "https://checkout.stripe.test/c/pay/cs_legacy_99",
        exp,
        2,
        None,
    );
    assert!(harness
        .store
        .find_session("stripe", "cs_legacy_99")
        .await
        .unwrap()
        .is_none());

    // Checkout adopts cs_legacy_99 first, then reuses it while live.
    let resp = harness.checkout(BUNDLE, None).await;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_legacy_99"
    );
    assert!(harness
        .store
        .find_session("stripe", "cs_legacy_99")
        .await
        .unwrap()
        .is_some());

    // Paying cs_legacy_99 is observed by the worker.
    harness
        .stripe_mock
        .set_payment_status("cs_legacy_99", "paid");
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("cs_legacy_99"));
}

#[tokio::test]
async fn concurrent_mints_with_different_origins_never_share_a_session() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    expire_eager_session(&harness, "stripe").await;

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let buyer_a = spawn_origin_checkout(&harness.base);
    wait_for_create_calls(&harness.stripe_mock.create_calls, 2).await;

    let buyer_b = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_B))
        .await;
    assert_eq!(buyer_b.status().as_u16(), 200);
    release.send(()).unwrap();
    let buyer_a_resp = buyer_a.await.unwrap();
    assert_eq!(buyer_a_resp.status().as_u16(), 409);

    let creates = harness.stripe_mock.creates.lock().unwrap().clone();
    assert_eq!(creates.len(), 3);
    assert_ne!(
        creates[1].0, creates[2].0,
        "different origins must use distinct idempotency keys (C8)"
    );
}

#[tokio::test]
async fn lost_race_with_a_different_origin_answers_409() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    expire_eager_session(&harness, "stripe").await;

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let loser_a = spawn_origin_checkout(&harness.base);
    wait_for_create_calls(&harness.stripe_mock.create_calls, 2).await;

    let winner_b = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_B))
        .await;
    assert_eq!(winner_b.status().as_u16(), 200);
    let winner_body: Value = winner_b.json().await.unwrap();
    assert_eq!(
        winner_body["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );

    release.send(()).unwrap();
    let loser_resp = loser_a.await.unwrap();
    assert_eq!(loser_resp.status().as_u16(), 409);
    let body: Value = loser_resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invoice_conflict");
}

#[tokio::test]
async fn stripe_completion_webhook_naming_a_superseded_session_is_pulled() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Record a second session directly (and add it to MockStripe) so cs_test_1 is
    // superseded (still open) while cs_test_2 is current.
    let exp = harness.clock.now().unix_timestamp() + 3600;
    harness.stripe_mock.sessions.lock().unwrap().insert(
        "cs_test_2".into(),
        json!({
            "id": "cs_test_2",
            "object": "checkout.session",
            "url": "https://checkout.stripe.test/c/pay/cs_test_2",
            "status": "open",
            "payment_status": "unpaid",
            "amount_total": 1999,
            "currency": "usd",
            "expires_at": exp,
            "client_reference_id": format!("{CREATOR}_{BUNDLE}"),
            "livemode": false
        }),
    );
    harness
        .store
        .record_session(
            CREATOR,
            BUNDLE,
            "stripe",
            "cs_test_2",
            "https://checkout.stripe.test/c/pay/cs_test_2",
            exp,
            2,
            None,
            harness.clock.now(),
        )
        .await
        .unwrap();
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");

    let wh = harness
        .send_webhook(&json!({
            "id": "evt_sup_1",
            "type": "checkout.session.completed",
            "data": {"object": {"id": "cs_test_1", "client_reference_id": format!("{CREATOR}_{BUNDLE}")}}
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("cs_test_1"));
    assert_eq!(row.session_id.as_deref(), Some("cs_test_1"));
}

#[tokio::test]
async fn stripe_completion_webhook_naming_a_closed_session_that_is_paid_records_it_with_an_alert() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    assert!(harness
        .store
        .close_session(CREATOR, BUNDLE, "stripe", "cs_test_1", harness.clock.now())
        .await
        .unwrap());
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");

    // Capture tracing events directly by running `pull_and_apply_session` or via webhook!
    // Wait: the router runs in a spawned tokio task, so we also assert via direct pull or subscriber.
    // Let's verify via `send_webhook` that the webhook records the payment even on a closed session!
    let wh = harness
        .send_webhook(&json!({
            "id": "evt_closed_paid_1",
            "type": "checkout.session.completed",
            "data": {"object": {"id": "cs_test_1", "client_reference_id": format!("{CREATOR}_{BUNDLE}")}}
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("cs_test_1"));

    // Also prove the exact ALERT is logged when `mark_session_paid` transitions closed -> paid!
    let logs = LogCapture::default();
    assert_eq!(
        harness
            .invoice("usd", "CLOSEDALERT2")
            .await
            .status()
            .as_u16(),
        204
    );
    let s2_id = harness
        .store
        .get(CREATOR, "CLOSEDALERT2")
        .await
        .unwrap()
        .unwrap()
        .session_id
        .unwrap();
    harness
        .store
        .close_session(
            CREATOR,
            "CLOSEDALERT2",
            "stripe",
            &s2_id,
            harness.clock.now(),
        )
        .await
        .unwrap();
    harness.stripe_mock.set_payment_status(&s2_id, "paid");
    let (_, sess2) = harness
        .store
        .find_session("stripe", &s2_id)
        .await
        .unwrap()
        .unwrap();
    let corr2 = harness
        .store
        .get(CREATOR, "CLOSEDALERT2")
        .await
        .unwrap()
        .unwrap();
    logs.capture(crate::verification::pull_and_apply_session(
        &harness.store,
        &harness.processors,
        harness.app.pull_ctx,
        &corr2,
        &sess2,
        &harness.clock,
    ))
    .await;
    assert_eq!(
        logs.count(
            tracing::Level::ERROR,
            "ALERT session closed in error was paid"
        ),
        1
    );
}

#[tokio::test]
async fn stripe_refund_webhook_resolves_the_paying_session_through_the_ledger() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let exp = harness.clock.now().unix_timestamp() + 3600;
    // Superseded cs_test_1 pays, cs_test_2 is another session; refund webhook carries pi_cs_test_1.
    harness
        .store
        .record_session(
            CREATOR,
            BUNDLE,
            "stripe",
            "cs_test_2",
            "https://checkout.stripe.test/c/pay/cs_test_2",
            exp,
            2,
            None,
            harness.clock.now(),
        )
        .await
        .unwrap();
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    harness.tick(harness.clock.now()).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);

    harness.stripe_mock.refund("cs_test_1", 1999);
    let wh = harness
        .send_webhook(&json!({
            "id": "evt_ref_ledger_1",
            "type": "charge.refunded",
            "data": {"object": {"id": "ch_cs_test_1", "payment_intent": "pi_cs_test_1"}}
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert_eq!(
        harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Reversed
    );
}

#[tokio::test]
async fn stripe_retire_returns_409_without_minting_when_reversed_before_begin_retire() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);

    // Park checkout right before begin_retire, inject a concurrent reversal on cs_test_1
    // (setting reversal_seen_at on the Created row), then resume.
    let (reached, resume) = harness.memory.pause_next_begin_retire();
    let checkout_fut = harness.checkout_with_origin(BUNDLE, None, Some(ORIGIN_A));
    let race_fut = async {
        reached.await.unwrap();
        harness
            .store
            .mark_reversed(
                CREATOR,
                BUNDLE,
                "stripe",
                "cs_test_1",
                "pi_cs_test_1",
                harness.clock.now(),
            )
            .await
            .unwrap();
        resume.send(()).unwrap();
    };
    let (resp, ()) = tokio::join!(checkout_fut, race_fut);
    assert_eq!(
        resp.status().as_u16(),
        409,
        "retire_stripe_session must refuse replacement with 409 when begin_retire returns false after reversal"
    );
    assert_eq!(
        harness.stripe_mock.creates.lock().unwrap().len(),
        1,
        "must not mint a second Stripe session after reversal_seen_at is set"
    );
}

#[tokio::test]
async fn checkout_session_fails_closed_503_on_adopt_error_or_corrupt_ledgerless_row() {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        ..HarnessOptions::default()
    })
    .await;

    // Case A: adopt_current_session returns StoreError -> must answer 503 and mint nothing.
    assert_eq!(
        harness.invoice("usd", "ADOPTERR").await.status().as_u16(),
        204
    );
    let exp = harness.clock.now().unix_timestamp() + 3600;
    harness.memory.set_legacy_session_without_ledger(
        CREATOR,
        "ADOPTERR",
        Some("stripe"),
        "cs_legacy_err",
        "https://checkout.stripe.test/c/pay/cs_legacy_err",
        exp,
        1,
        None,
    );
    harness.memory.fail_next_adopt();
    let resp = harness.checkout("ADOPTERR", Some("stripe")).await;
    assert_eq!(resp.status().as_u16(), 503);
    assert_eq!(
        harness.stripe_mock.creates.lock().unwrap().len(),
        0,
        "must not mint a replacement Stripe session when adopt_current_session fails"
    );

    // Case B: corrupt legacy row with session_id non-null but NULL url/expiry ->
    // adopt_current_session leaves session_status = None -> must fail closed 503.
    assert_eq!(
        harness.invoice("usd", "CORRUPTLEG").await.status().as_u16(),
        204
    );
    harness
        .memory
        .set_corrupt_legacy_session_without_url(CREATOR, "CORRUPTLEG", "cs_corrupt_1");
    let resp2 = harness.checkout("CORRUPTLEG", Some("stripe")).await;
    assert_eq!(resp2.status().as_u16(), 503);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn stripe_legacy_reversal_webhook_on_inflight_race_attributes_only_true_payer_and_preserves_duplicate(
) {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Mint a second session cs_test_2 so correlations.session_id = cs_test_2 while
    // cs_test_1 is also in checkout_sessions.
    expire_eager_session(&harness, "stripe").await;
    let r2 = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(r2.status().as_u16(), 200);
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .session_id
            .as_deref(),
        Some("cs_test_2")
    );

    // Both cs_test_1 (pi_cs_test_1, now refunded) and cs_test_2 (pi_cs_test_2, still paid!)
    // were paid in Stripe. Pre-ledger code wrote payment_intent = pi_cs_test_1, paid_session_id = NULL,
    // state = Confirmed while session_id stayed cs_test_2.
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    harness.stripe_mock.refund("cs_test_1", 1999);
    harness.stripe_mock.set_payment_status("cs_test_2", "paid");
    let now = harness.clock.now();
    harness
        .memory
        .legacy_mark_paid(CREATOR, BUNDLE, true, Some("pi_cs_test_1"), now);
    harness.memory.legacy_mark_confirmed(CREATOR, BUNDLE, now);

    // Deliver charge.refunded for pi_cs_test_1 BEFORE worker repair runs.
    let wh = harness
        .send_webhook(&json!({
            "id": "evt_leg_race_ref_1",
            "type": "charge.refunded",
            "data": {"object": {"id": "ch_cs_test_1", "payment_intent": "pi_cs_test_1"}}
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);

    // True payer cs_test_1 was repaired & reversed; cs_test_2 keeps pi_cs_test_2 as Paid duplicate!
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Reversed);
    assert_eq!(row.paid_session_id.as_deref(), Some("cs_test_1"));
    assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);

    let (_, s1) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Reversed);
    assert_eq!(s1.payment_reference.as_deref(), Some("pi_cs_test_1"));

    let (_, s2) = harness
        .store
        .find_session("stripe", "cs_test_2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s2.status, SessionStatus::Paid);
    assert_eq!(s2.payment_reference.as_deref(), Some("pi_cs_test_2"));

    let dups = harness
        .store
        .unrefunded_duplicates_and_no_payer()
        .await
        .unwrap();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].1.session_id, "cs_test_2");
}

#[tokio::test]
async fn stripe_webhook_adopt_db_error_returns_503_and_releases_dedupe() {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let exp = harness.clock.now().unix_timestamp() + 3600;
    harness.memory.set_legacy_session_without_ledger(
        CREATOR,
        BUNDLE,
        Some("stripe"),
        "cs_wh_leg",
        "https://checkout.stripe.test/c/pay/cs_wh_leg",
        exp,
        1,
        None,
    );
    harness.stripe_mock.sessions.lock().unwrap().insert(
        "cs_wh_leg".into(),
        json!({
            "id": "cs_wh_leg",
            "status": "complete",
            "payment_status": "paid",
            "payment_intent": "pi_wh_leg",
            "amount_total": 1999,
            "currency": "usd",
            "expires_at": exp,
            "url": "https://checkout.stripe.test/c/pay/cs_wh_leg"
        }),
    );
    harness.stripe_mock.set_payment_status("cs_wh_leg", "paid");

    harness.memory.fail_next_adopt();
    let event = json!({
        "id": "evt_adopt_fail_1",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": "cs_wh_leg",
            "client_reference_id": format!("{CREATOR}_{BUNDLE}")
        }}
    });
    let first = harness.send_webhook(&event).await;
    assert_eq!(
        first.status().as_u16(),
        503,
        "DB error in adopt_current_session must answer 503 and release webhook dedupe"
    );
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Created);

    // Retry with the exact same event id must NOT be deduplicated and must now process!
    let retry = harness.send_webhook(&event).await;
    assert_eq!(retry.status().as_u16(), 200);
    let body: Value = retry.json().await.unwrap();
    assert!(body.get("duplicate").is_none());
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
}

#[tokio::test]
async fn stripe_retire_fails_safe_on_expired_or_complete_with_paid_missing_or_unknown_payment_status(
) {
    // Case 1: Direct `expire_session` returns status=expired with payment_status=paid
    // -> must NOT close or mint; must pull & apply Paid, clear retiring_at, answer 409.
    {
        let harness = harness().await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness.stripe_mock.set_payment_status("cs_test_1", "paid");
        // Keep mock session status="open" so POST /expire returns 200 with status="expired" + payment_status="paid".
        harness.stripe_mock.set_session_status("cs_test_1", "open");
        harness.clock.advance(Duration::from_secs(86_500));

        let resp = harness.checkout(BUNDLE, None).await;
        assert_eq!(
            resp.status().as_u16(),
            409,
            "expired+paid from expire_session must refuse replacement with 409"
        );
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
        assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
        let (_, sess) = harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sess.status, SessionStatus::Paid);
        assert!(sess.retiring_at.is_none());
    }

    // Case 2: 4xx expire refusal -> retrieve_session returns status=expired with payment_status=paid
    // -> must NOT close or mint; must pull & apply Paid and answer 409.
    {
        let harness = harness().await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness.stripe_mock.set_payment_status("cs_test_1", "paid");
        harness
            .stripe_mock
            .set_session_status("cs_test_1", "expired");
        harness.clock.advance(Duration::from_secs(86_500));

        let resp = harness.checkout(BUNDLE, None).await;
        assert_eq!(
            resp.status().as_u16(),
            409,
            "expired+paid from retrieve_session fallback must refuse replacement with 409"
        );
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
        assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    }

    // Case 3: Direct expire_session returns status=expired with MISSING payment_status
    // -> fail closed 503, keep Open + retiring_at set, mint nothing.
    {
        let harness = harness().await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness
            .stripe_mock
            .sessions
            .lock()
            .unwrap()
            .get_mut("cs_test_1")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("payment_status");
        harness.clock.advance(Duration::from_secs(86_500));

        let resp = harness.checkout(BUNDLE, None).await;
        assert_eq!(
            resp.status().as_u16(),
            503,
            "expired session with missing payment_status must fail closed 503"
        );
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
        let (_, sess) = harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sess.status, SessionStatus::Open);
        assert!(sess.retiring_at.is_some());
    }

    // Case 4: 4xx expire refusal -> retrieve_session returns status=expired with unknown payment_status
    // -> fail closed 503, keep Open + retiring_at set, mint nothing.
    {
        let harness = harness().await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        {
            let mut sessions = harness.stripe_mock.sessions.lock().unwrap();
            let s = sessions.get_mut("cs_test_1").unwrap();
            s["status"] = json!("expired");
            s["payment_status"] = json!("settled_later");
        }
        harness.clock.advance(Duration::from_secs(86_500));

        let resp = harness.checkout(BUNDLE, None).await;
        assert_eq!(
            resp.status().as_u16(),
            503,
            "expired session with unrecognized payment_status must fail closed 503"
        );
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
        let (_, sess) = harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sess.status, SessionStatus::Open);
        assert!(sess.retiring_at.is_some());
    }

    // Case 5: status=complete with unrecognized payment_status -> fail closed 503, mint nothing.
    {
        let harness = harness().await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        {
            let mut sessions = harness.stripe_mock.sessions.lock().unwrap();
            let s = sessions.get_mut("cs_test_1").unwrap();
            s["status"] = json!("complete");
            s["payment_status"] = json!("settled_later");
        }
        harness.clock.advance(Duration::from_secs(86_500));

        let resp = harness.checkout(BUNDLE, None).await;
        assert_eq!(
            resp.status().as_u16(),
            503,
            "complete session with unrecognized payment_status must fail closed 503"
        );
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
        let (_, sess) = harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sess.status, SessionStatus::Open);
        assert!(sess.retiring_at.is_some());
    }

    // Case 6 (control): expired + explicitly "no_payment_required" closes and mints cleanly.
    {
        let harness = harness().await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        {
            let mut sessions = harness.stripe_mock.sessions.lock().unwrap();
            let s = sessions.get_mut("cs_test_1").unwrap();
            s["status"] = json!("expired");
            s["payment_status"] = json!("no_payment_required");
        }
        harness.clock.advance(Duration::from_secs(86_500));

        let resp = harness.checkout(BUNDLE, None).await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 2);
        let (_, sess) = harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sess.status, SessionStatus::Closed);
    }
}
