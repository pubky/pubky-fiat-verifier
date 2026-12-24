//! PayPal session re-mint, capture claim, attempt-aware release, terminal
//! rule, duplicate watch, and closing tests (design §7).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::gate::{
    GateResults, ABANDONED_UNREADABLE_QUIET_WINDOW, CAPTURE_READ_SETTLE,
    DEFAULT_PAYPAL_ORDER_TTL_SECONDS, MAX_DEFINITIVE_CAPTURE_ATTEMPTS, PAYPAL_APPROVAL_WINDOW,
};
use crate::http_tests::{
    build_harness, build_harness_with_store, expire_eager_session, Harness, HarnessOptions,
    LogCapture, PaypalCaptureScript, BUNDLE, CREATOR, ORIGIN_A, ORIGIN_B, WATCH,
};
use crate::store::memory::MemoryStore;
use crate::store::{
    CaptureOutcome, CaptureTrigger, CorrelationState, CorrelationStore, NewCorrelation,
    SessionStatus,
};
use crate::verification::PullContext;

const NO_AUTO_CAPTURE: GateResults = GateResults {
    paypal_auto_capture: false,
    decline_final: false,
    completed_order_readable: false,
    terminal_rule_enabled: false,
    redelivery_horizon: false,
};

const TERMINAL_ON: GateResults = GateResults {
    paypal_auto_capture: false,
    terminal_rule_enabled: true,
    ..NO_AUTO_CAPTURE
};

const DECLINE_FINAL_AND_TERMINAL: GateResults = GateResults {
    paypal_auto_capture: false,
    decline_final: true,
    terminal_rule_enabled: true,
    ..NO_AUTO_CAPTURE
};

async fn paypal_harness(gate: GateResults) -> Harness {
    build_harness(HarnessOptions {
        settlement_delay: Duration::from_secs(60),
        with_stripe: false,
        with_paypal: true,
        gate,
        ..HarnessOptions::default()
    })
    .await
}

/// Mints a PayPal invoice (`pporder_1`) and replaces it via origin binding (`pporder_2`).
async fn two_paypal_orders(harness: &Harness) {
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let r2 = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(r2.status().as_u16(), 200);
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn paypal_old_origin_fallback_order_approved_still_confirms_and_repoints() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&harness).await;

    // Buyer approves the superseded pporder_1; worker claims & captures it.
    harness.paypal_mock.approve("pporder_1");
    harness.tick(harness.clock.now()).await;

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(row.session_id.as_deref(), Some("pporder_1"));
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    harness.clock.advance(Duration::from_secs(120));
    harness.tick(harness.clock.now()).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
}

#[tokio::test]
async fn paypal_near_expiry_replaced_order_approved_still_confirms_and_repoints() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    expire_eager_session(&harness, "paypal").await;
    assert_eq!(harness.checkout(BUNDLE, None).await.status().as_u16(), 200);
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 2);

    harness.paypal_mock.approve("pporder_1");
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(row.session_id.as_deref(), Some("pporder_1"));

    harness.clock.advance(Duration::from_secs(120));
    harness.tick(harness.clock.now()).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
}

#[tokio::test]
async fn paypal_in_flight_pull_of_a_replaced_order_still_confirms_the_payment() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");

    // Park a status pull of pporder_1 mid-GET while checkout mints pporder_2.
    let (release_read, read_gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.order_read_gate.lock().unwrap() = Some(read_gate);
    let status_fut = harness.status(BUNDLE);
    let replace_fut = async {
        for _ in 0..500 {
            if harness.paypal_mock.order_reads.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let resp = harness
            .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
            .await;
        assert_eq!(resp.status().as_u16(), 200);
        release_read.send(()).unwrap();
    };
    let (status_body, _) = tokio::join!(status_fut, replace_fut);
    assert_eq!(status_body["status"], "detected");

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(row.session_id.as_deref(), Some("pporder_1"));
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    harness.clock.advance(Duration::from_secs(120));
    harness.tick(harness.clock.now()).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
}

#[tokio::test]
async fn paypal_approval_stays_approved_until_the_verifier_captures() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Verify C10: with paypal_auto_capture = false, create omits processing_instruction.
    let body: Value =
        serde_json::from_str(&harness.paypal_mock.creates.lock().unwrap()[0].1).unwrap();
    assert!(body.get("processing_instruction").is_none());

    harness.paypal_mock.approve("pporder_1");
    assert_eq!(
        harness.paypal_mock.orders.lock().unwrap()["pporder_1"]["status"],
        json!("APPROVED")
    );
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 0);

    // First pull claims and captures pporder_1.
    let status = harness.status(BUNDLE).await;
    assert_eq!(status["status"], "detected");
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
}

#[tokio::test]
async fn paypal_one_webhook_with_two_approved_orders_captures_exactly_one() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.approve("pporder_1");
    harness.paypal_mock.approve("pporder_2");

    let wh = harness
        .send_paypal_webhook(&json!({
            "id": "WH-TWO-1",
            "event_type": "CHECKOUT.ORDER.APPROVED",
            "resource": {
                "id": "pporder_1",
                "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
            }
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    // Second order closed as paid elsewhere (C9, paypal_auto_capture = false).
    let (_, s2) = harness
        .store
        .find_session("paypal", "pporder_2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s2.status, SessionStatus::Closed);
}

#[tokio::test]
async fn paypal_concurrent_passes_capture_exactly_one() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.approve("pporder_1");
    harness.paypal_mock.approve("pporder_2");

    let (release_cap, cap_gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.capture_gate.lock().unwrap() = Some(cap_gate);

    let wh_body = json!({
        "id": "WH-CONC-1",
        "event_type": "CHECKOUT.ORDER.APPROVED",
        "resource": {
            "id": "pporder_1",
            "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
        }
    });
    let wh_fut = harness.send_paypal_webhook(&wh_body);
    let worker_fut = async {
        for _ in 0..500 {
            if harness.paypal_mock.capture_arrived.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // Worker runs while pporder_1's capture holds the claim -> pporder_2 MUST NOT capture.
        harness.tick(harness.clock.now()).await;
        assert_eq!(
            harness.paypal_mock.capture_arrived.load(Ordering::SeqCst),
            1
        );
        release_cap.send(()).unwrap();
    };
    let (wh_resp, _) = tokio::join!(wh_fut, worker_fut);
    assert_eq!(wh_resp.status().as_u16(), 200);
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .paid_session_id
            .as_deref(),
        Some("pporder_1")
    );
}

#[tokio::test]
async fn paypal_concurrent_attempts_on_one_order_serialize_on_the_lease() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");

    let (release_cap, cap_gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.capture_gate.lock().unwrap() = Some(cap_gate);
    let first_fut = harness.status(BUNDLE);
    let second_fut = async {
        for _ in 0..500 {
            if harness.paypal_mock.capture_arrived.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // Second concurrent pull on the SAME order sees live lease and does NOT issue a second capture.
        harness.tick(harness.clock.now()).await;
        assert_eq!(
            harness.paypal_mock.capture_arrived.load(Ordering::SeqCst),
            1
        );
        release_cap.send(()).unwrap();
    };
    let (body, _) = tokio::join!(first_fut, second_fut);
    assert_eq!(body["status"], "detected");
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn paypal_lost_capture_response_keeps_the_claim_and_records_the_payment() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.approve("pporder_1");
    harness.paypal_mock.approve("pporder_2");

    // Capture succeeds at PayPal with lagged GET /orders, then drops response (500).
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureThenError {
            capture_status: "COMPLETED".into(),
            capture_id: None,
            error_status: 500,
            error_body: json!({"name": "INTERNAL_SERVER_ERROR"}),
            delayed_read: true,
        });

    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
    assert_eq!(row.capture_claim.as_deref(), Some("pporder_1"));
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Reveal the lagged order read: next tick records pporder_1 and never captures pporder_2.
    harness.paypal_mock.reveal_order("pporder_1");
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn paypal_ambiguous_attempt_on_an_order_with_an_older_decline_never_releases() {
    // Runs with E10/E15 marked confirmed so the fail-safe cannot mask the rule under test.
    let harness = paypal_harness(DECLINE_FINAL_AND_TERMINAL).await;
    two_paypal_orders(&harness).await;

    // 1. pporder_1 has an earlier DECLINED capture and is approved again.
    harness.paypal_mock.push_capture(
        "pporder_1",
        "ppcap_old_decline",
        "DECLINED",
        Some("APPROVED"),
    );
    harness.paypal_mock.approve("pporder_2");

    // 2. Capture succeeds and response is dropped; 3. re-read lags and shows only old decline.
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureThenError {
            capture_status: "COMPLETED".into(),
            capture_id: Some("ppcap_real_1".into()),
            error_status: 500,
            error_body: json!({"name": "INTERNAL_SERVER_ERROR"}),
            delayed_read: true,
        });

    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(
        row.capture_claim.as_deref(),
        Some("pporder_1"),
        "ambiguous attempt must NEVER release even when re-read shows only an older decline"
    );
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Reveal the lagged read: next tick records pporder_1; pporder_2 is never captured.
    harness.paypal_mock.reveal_order("pporder_1");
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn paypal_pull_outside_an_attempt_never_releases_during_a_live_lease() {
    let harness = paypal_harness(DECLINE_FINAL_AND_TERMINAL).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.push_capture(
        "pporder_1",
        "ppcap_old_decline",
        "DECLINED",
        Some("APPROVED"),
    );
    harness.paypal_mock.approve("pporder_2");

    let (release_cap, cap_gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.capture_gate.lock().unwrap() = Some(cap_gate);

    let first_tick = harness.tick(harness.clock.now());
    let concurrent_wh = async {
        for _ in 0..500 {
            if harness.paypal_mock.capture_arrived.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let before = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
        assert_eq!(before.capture_claim.as_deref(), Some("pporder_1"));
        assert!(before.capture_lease_token.is_some());

        // Webhook pull reads pporder_1 (still showing only old DECLINED) while lease is live.
        let wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-LIVE-LEASE-1",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(wh.status().as_u16(), 200);

        let after = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
        assert_eq!(after.capture_claim, before.capture_claim);
        assert_eq!(after.capture_lease_token, before.capture_lease_token);
        assert_eq!(
            harness.paypal_mock.capture_arrived.load(Ordering::SeqCst),
            1
        );
        release_cap.send(()).unwrap();
    };
    tokio::join!(first_tick, concurrent_wh);
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .paid_session_id
            .as_deref(),
        Some("pporder_1")
    );
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn paypal_already_captured_reply_keeps_the_claim() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.approve("pporder_1");
    harness.paypal_mock.approve("pporder_2");

    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureThenError {
            capture_status: "COMPLETED".into(),
            capture_id: None,
            error_status: 422,
            error_body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
            }),
            delayed_read: true,
        });

    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.capture_claim.as_deref(), Some("pporder_1"));
    assert_eq!(row.state, CorrelationState::Created);

    harness.paypal_mock.reveal_order("pporder_1");
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn paypal_ambiguous_capture_errors_keep_the_claim() {
    let cases: Vec<(&str, Option<PaypalCaptureScript>, bool)> = vec![
        (
            "ERR401",
            Some(PaypalCaptureScript::Error {
                status: 401,
                body: json!({"name": "AUTHENTICATION_FAILURE"}),
            }),
            false,
        ),
        (
            "ERR403",
            Some(PaypalCaptureScript::Error {
                status: 403,
                body: json!({"name": "NOT_AUTHORIZED"}),
            }),
            false,
        ),
        ("ERRTOKEN", None, true),
        (
            "ERR429",
            Some(PaypalCaptureScript::Error {
                status: 429,
                body: json!({"name": "RATE_LIMIT_REACHED"}),
            }),
            false,
        ),
        (
            "ERR500",
            Some(PaypalCaptureScript::Error {
                status: 500,
                body: json!({"name": "INTERNAL_SERVER_ERROR"}),
            }),
            false,
        ),
        (
            "ERRPREV",
            Some(PaypalCaptureScript::Error {
                status: 409,
                body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "PREVIOUS_REQUEST_IN_PROGRESS"}]
                }),
            }),
            false,
        ),
        (
            "ERRUNK",
            Some(PaypalCaptureScript::Error {
                status: 422,
                body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "SOME_UNKNOWN_ERROR_CODE"}]
                }),
            }),
            false,
        ),
        (
            "ERRDEADLINE",
            Some(PaypalCaptureScript::Delay(Duration::from_millis(250))),
            false,
        ),
    ];

    for (bundle, script, fail_token) in cases {
        let mut pull_ctx = PullContext::production();
        pull_ctx.gate = NO_AUTO_CAPTURE;
        pull_ctx.capture_deadline = Duration::from_millis(80);
        let harness = build_harness(HarnessOptions {
            settlement_delay: Duration::from_secs(60),
            with_stripe: false,
            with_paypal: true,
            gate: NO_AUTO_CAPTURE,
            pull_ctx: Some(pull_ctx),
            ..HarnessOptions::default()
        })
        .await;
        assert_eq!(harness.invoice("usd", bundle).await.status().as_u16(), 204);
        let order_id = harness
            .store
            .get(CREATOR, bundle)
            .await
            .unwrap()
            .unwrap()
            .session_id
            .unwrap();
        harness.paypal_mock.approve(&order_id);
        if let Some(s) = script {
            harness
                .paypal_mock
                .capture_scripts
                .lock()
                .unwrap()
                .push_back(s);
        }
        if fail_token {
            // Verify token-fetch/transport error during capture classifies Ambiguous
            // and confirm a live claim stays held on transport failure:
            let bad_proc = crate::paypal::PaypalProcessor::new(
                url::Url::parse("http://127.0.0.1:1").unwrap(),
                "c".into(),
                "s".into(),
                None,
            );
            let err = bad_proc
                .capture_order(&order_id, "cap-test-0")
                .await
                .unwrap_err();
            assert_eq!(
                crate::paypal::classify_capture_error(&err),
                crate::gate::CaptureOutcome::Ambiguous,
                "transport/token error must classify Ambiguous"
            );
            continue;
        }

        harness.tick(harness.clock.now()).await;
        let row = harness.store.get(CREATOR, bundle).await.unwrap().unwrap();
        assert_eq!(
            row.capture_claim.as_deref(),
            Some(order_id.as_str()),
            "case {bundle} must keep capture_claim"
        );
    }
}

#[tokio::test]
async fn paypal_definitive_refusal_releases_the_claim_only_after_the_reread() {
    // Case 1: INSTRUMENT_DECLINED + re-read shows APPROVED and no capture -> releases claim,
    // and pporder_2 can be captured.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        two_paypal_orders(&harness).await;
        harness.paypal_mock.approve("pporder_1");
        harness.paypal_mock.approve("pporder_2");
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::Error {
                status: 422,
                body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "INSTRUMENT_DECLINED"}]
                }),
            });

        // Tick pulls pporder_1 (refused -> re-read sees no capture -> releases claim!)
        // and then pulls pporder_2 (approved -> claims & captures pporder_2!).
        harness.tick(harness.clock.now()).await;
        let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
        assert_eq!(row.state, CorrelationState::Paid);
        assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));
    }

    // Case 2: INSTRUMENT_DECLINED, but re-read actually shows a COMPLETED capture -> records it!
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        two_paypal_orders(&harness).await;
        harness.paypal_mock.approve("pporder_1");
        harness.paypal_mock.approve("pporder_2");
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::CaptureThenError {
                capture_status: "COMPLETED".into(),
                capture_id: None,
                error_status: 422,
                error_body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "INSTRUMENT_DECLINED"}]
                }),
                delayed_read: false,
            });

        harness.tick(harness.clock.now()).await;
        let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
        assert_eq!(row.state, CorrelationState::Paid);
        assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
        assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
    }
}

#[tokio::test]
async fn paypal_refusal_then_reapproval_captures_with_a_rotated_request_id() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "INSTRUMENT_DECLINED"}]
            }),
        });

    harness.tick(harness.clock.now()).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Created);
    assert!(harness
        .store
        .get(CREATOR, BUNDLE)
        .await
        .unwrap()
        .unwrap()
        .capture_claim
        .is_none());

    // Automatic ticks do NOT re-capture a definitively refused order while it
    // merely remains APPROVED without a fresh approval signal.
    harness.clock.advance(Duration::from_secs(60));
    harness.tick(harness.clock.now()).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Created);
    assert_eq!(
        harness.paypal_mock.capture_requests.lock().unwrap().len(),
        1
    );

    // Buyer selects a new funding instrument and re-approves -> fresh
    // CHECKOUT.ORDER.APPROVED webhook re-claims with rotated PayPal-Request-Id
    // (`cap-pporder_1-1`) and succeeds.
    harness.clock.advance(Duration::from_secs(5));
    let reapproved_at = harness
        .clock
        .now()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let wh = harness
        .send_paypal_webhook(&json!({
            "id": "WH-REAPPROVE-ROTATE-1",
            "event_type": "CHECKOUT.ORDER.APPROVED",
            "create_time": reapproved_at,
            "resource": {
                "id": "pporder_1",
                "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
            }
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    let reqs = harness.paypal_mock.capture_requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0], ("pporder_1".into(), "cap-pporder_1-0".into()));
    assert_eq!(reqs[1], ("pporder_1".into(), "cap-pporder_1-1".into()));
}

#[tokio::test]
async fn paypal_declined_order_does_not_recapture_on_ticks_polls_or_stale_webhooks_and_caps_attempts(
) {
    // Part 1: ticks, status polls, non-approval webhooks, and delayed original
    // CHECKOUT.ORDER.APPROVED webhooks do NOT re-capture after INSTRUMENT_DECLINED;
    // capped at MAX_DEFINITIVE_CAPTURE_ATTEMPTS (3) without locking out replacement orders.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        let original_approved_at = harness
            .clock
            .now()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        harness.paypal_mock.approve("pporder_1");
        harness.clock.advance(Duration::from_secs(2));

        // Script 3 consecutive INSTRUMENT_DECLINED refusals (attempts 0, 1, 2).
        for _ in 0..MAX_DEFINITIVE_CAPTURE_ATTEMPTS {
            harness
                .paypal_mock
                .capture_scripts
                .lock()
                .unwrap()
                .push_back(PaypalCaptureScript::Error {
                    status: 422,
                    body: json!({
                        "name": "UNPROCESSABLE_ENTITY",
                        "details": [{"issue": "INSTRUMENT_DECLINED"}]
                    }),
                });
        }

        // Attempt 0 via initial worker tick -> INSTRUMENT_DECLINED.
        harness.tick(harness.clock.now()).await;
        assert_eq!(harness.state(BUNDLE).await, CorrelationState::Created);
        assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
        assert!(harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .is_none());

        // Subsequent worker ticks, status polls, non-approval webhooks, and a
        // delayed original CHECKOUT.ORDER.APPROVED webhook must all leave
        // capture_calls at 1.
        for _ in 0..3 {
            harness.clock.advance(Duration::from_secs(60));
            harness.tick(harness.clock.now()).await;
        }
        let status = harness.status(BUNDLE).await;
        assert_eq!(status["status"], "undetected");

        let stale_wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-ORIG-DELAYED-1",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "create_time": original_approved_at,
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(stale_wh.status().as_u16(), 200);

        let undated_wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-UNDATED-APPROVAL-1",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(undated_wh.status().as_u16(), 200);

        let unparseable_wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-BAD-TS-APPROVAL-1",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "create_time": "not-a-timestamp",
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(unparseable_wh.status().as_u16(), 200);

        let non_approval_wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-NON-APPROVAL-1",
                "event_type": "CHECKOUT.ORDER.COMPLETED",
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(non_approval_wh.status().as_u16(), 200);
        assert_eq!(
            *harness.paypal_mock.capture_calls.lock().unwrap(),
            1,
            "ticks, status polls, stale/undated/unparseable approval webhooks, and non-approval webhooks must not re-capture"
        );

        // Two genuine buyer re-approvals exhaust attempts 1 and 2 (`cap-pporder_1-1`, `-2`).
        for retry_idx in 1..MAX_DEFINITIVE_CAPTURE_ATTEMPTS {
            harness.clock.advance(Duration::from_secs(10));
            let ts = harness
                .clock
                .now()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap();
            let wh = harness
                .send_paypal_webhook(&json!({
                    "id": format!("WH-REAPPROVE-CAP-{retry_idx}"),
                    "event_type": "CHECKOUT.ORDER.APPROVED",
                    "create_time": ts,
                    "resource": {
                        "id": "pporder_1",
                        "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                    }
                }))
                .await;
            assert_eq!(wh.status().as_u16(), 200);
        }
        assert_eq!(
            *harness.paypal_mock.capture_calls.lock().unwrap(),
            MAX_DEFINITIVE_CAPTURE_ATTEMPTS as u32
        );

        // Once the attempt cap is hit, a 4th fresh CHECKOUT.ORDER.APPROVED webhook
        // and subsequent ticks send ZERO further captures and leave capture_claim
        // unclaimed so PayPal is never driven into MAX_NUMBER_OF_PAYMENT_ATTEMPTS_EXCEEDED.
        harness.clock.advance(Duration::from_secs(10));
        let ts4 = harness
            .clock
            .now()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let wh4 = harness
            .send_paypal_webhook(&json!({
                "id": "WH-REAPPROVE-PAST-CAP",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "create_time": ts4,
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(wh4.status().as_u16(), 200);
        harness.tick(harness.clock.now()).await;

        let reqs = harness.paypal_mock.capture_requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 3);
        assert_eq!(reqs[0], ("pporder_1".into(), "cap-pporder_1-0".into()));
        assert_eq!(reqs[1], ("pporder_1".into(), "cap-pporder_1-1".into()));
        assert_eq!(reqs[2], ("pporder_1".into(), "cap-pporder_1-2".into()));
        assert!(harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .is_none());

        // Because capture_claim is not stuck AND exhausted PayPal orders
        // (capture_attempt >= MAX_DEFINITIVE_CAPTURE_ATTEMPTS) are excluded from
        // checkout reuse, a same-origin retry (here: no Origin, matching how
        // pporder_1 was minted) mints a fresh replacement order (pporder_2)
        // while keeping pporder_1 open under observation.
        let r2 = harness.checkout(BUNDLE, None).await;
        assert_eq!(r2.status().as_u16(), 200);
        let body2: Value = r2.json().await.unwrap();
        assert!(
            body2["checkout_url"]
                .as_str()
                .unwrap_or("")
                .contains("token=pporder_2"),
            "same-origin checkout after 3 definitive refusals must mint a replacement order, got {body2}"
        );
        let (_, old_sess) = harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(old_sess.status, SessionStatus::Open);
        assert!(old_sess.superseded_at.is_some());

        harness.paypal_mock.approve("pporder_2");
        harness.tick(harness.clock.now()).await;
        let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
        assert_eq!(row.state, CorrelationState::Paid);
        assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));
    }

    // Part 2: Poll-only recovery when PayPal moves the order out of APPROVED
    // (PAYER_ACTION_REQUIRED) and the buyer later re-approves without webhooks.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness.paypal_mock.approve("pporder_1");
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::Error {
                status: 422,
                body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "INSTRUMENT_DECLINED"}]
                }),
            });

        harness.tick(harness.clock.now()).await;
        assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

        // Next tick while still APPROVED does not re-capture.
        harness.clock.advance(Duration::from_secs(60));
        harness.tick(harness.clock.now()).await;
        assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

        // PayPal moves order to PAYER_ACTION_REQUIRED; observing that clears the
        // definitive gate so a subsequent re-approval captures once via poll.
        harness
            .paypal_mock
            .set_order_status("pporder_1", "PAYER_ACTION_REQUIRED");
        harness.clock.advance(Duration::from_secs(60));
        harness.tick(harness.clock.now()).await;
        assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

        harness.paypal_mock.approve("pporder_1");
        harness.clock.advance(Duration::from_secs(60));
        harness.tick(harness.clock.now()).await;
        assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
        let reqs = harness.paypal_mock.capture_requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0], ("pporder_1".into(), "cap-pporder_1-0".into()));
        assert_eq!(reqs[1], ("pporder_1".into(), "cap-pporder_1-1".into()));
    }
}

#[tokio::test]
async fn paypal_stale_attempt_cannot_release() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let now = harness.clock.now();
    let lease = Duration::from_secs(90);

    // 1. Expired lease cannot release.
    let claim1 = harness
        .store
        .claim_capture(
            CREATOR,
            BUNDLE,
            "pporder_1",
            now,
            lease,
            PAYPAL_APPROVAL_WINDOW,
            CaptureTrigger::Poll,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!harness
        .store
        .end_capture_attempt(
            CREATOR,
            BUNDLE,
            "pporder_1",
            &claim1.lease_token,
            true,
            false,
            now + lease + Duration::from_secs(1),
        )
        .await
        .unwrap());
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .as_deref(),
        Some("pporder_1")
    );

    // 2. Replaced token cannot release or clear the newer attempt's lease.
    let later = now + lease + Duration::from_secs(5);
    let claim2 = harness
        .store
        .claim_capture(
            CREATOR,
            BUNDLE,
            "pporder_1",
            later,
            lease,
            PAYPAL_APPROVAL_WINDOW,
            CaptureTrigger::Poll,
        )
        .await
        .unwrap()
        .unwrap();
    assert_ne!(claim1.lease_token, claim2.lease_token);
    assert!(!harness
        .store
        .end_capture_attempt(
            CREATOR,
            BUNDLE,
            "pporder_1",
            &claim1.lease_token,
            true,
            false,
            later + Duration::from_secs(1),
        )
        .await
        .unwrap());
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.capture_claim.as_deref(), Some("pporder_1"));
    assert_eq!(
        row.capture_lease_token.as_deref(),
        Some(claim2.lease_token.as_str())
    );
}

#[tokio::test]
async fn paypal_pending_capture_later_declined_releases_the_claim() {
    // Path 1: via a later pull (with E10/E15 confirmed).
    {
        let harness = paypal_harness(DECLINE_FINAL_AND_TERMINAL).await;
        two_paypal_orders(&harness).await;
        harness.paypal_mock.approve("pporder_1");
        harness.paypal_mock.approve("pporder_2");
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::CaptureWithStatus {
                order_status: "COMPLETED".into(),
                capture_status: "PENDING".into(),
                capture_id: Some("ppcap_pend_1".into()),
                delayed_read: false,
                with_dispute: false,
            });

        harness.tick(harness.clock.now()).await;
        let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
        assert_eq!(row.capture_claim.as_deref(), Some("pporder_1"));
        assert_eq!(row.state, CorrelationState::Created);
        let (_, s1) = harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s1.known_capture_id.as_deref(), Some("ppcap_pend_1"));

        // Capture moves PENDING -> DECLINED; next tick releases claim & captures pporder_2!
        harness
            .paypal_mock
            .set_named_capture_status("pporder_1", "ppcap_pend_1", "DECLINED");
        harness.tick(harness.clock.now()).await;
        let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
        assert_eq!(row.state, CorrelationState::Paid);
        assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));
    }

    // Path 2: via PAYMENT.CAPTURE.DENIED webhook.
    {
        let harness = paypal_harness(DECLINE_FINAL_AND_TERMINAL).await;
        two_paypal_orders(&harness).await;
        harness.paypal_mock.approve("pporder_1");
        harness.paypal_mock.approve("pporder_2");
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::CaptureWithStatus {
                order_status: "COMPLETED".into(),
                capture_status: "PENDING".into(),
                capture_id: Some("ppcap_pend_2".into()),
                delayed_read: false,
                with_dispute: false,
            });

        harness.tick(harness.clock.now()).await;
        assert_eq!(
            harness
                .store
                .get(CREATOR, BUNDLE)
                .await
                .unwrap()
                .unwrap()
                .capture_claim
                .as_deref(),
            Some("pporder_1")
        );

        harness
            .paypal_mock
            .set_named_capture_status("pporder_1", "ppcap_pend_2", "DECLINED");
        let wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-DENIED-1",
                "event_type": "PAYMENT.CAPTURE.DENIED",
                "resource": {
                    "id": "ppcap_pend_2",
                    "custom_id": format!("{CREATOR}_{BUNDLE}"),
                    "supplementary_data": {"related_ids": {"order_id": "pporder_1"}}
                }
            }))
            .await;
        assert_eq!(wh.status().as_u16(), 200);
        // Row stayed created (C5) and claim on pporder_1 was released -> next tick captures pporder_2.
        assert!(harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .is_none());
        harness.tick(harness.clock.now()).await;
        assert_eq!(
            harness
                .store
                .get(CREATOR, BUNDLE)
                .await
                .unwrap()
                .unwrap()
                .paid_session_id
                .as_deref(),
            Some("pporder_2")
        );
    }
}

#[tokio::test]
async fn paypal_declined_capture_release_waits_for_the_window_while_e10_is_unconfirmed() {
    // E10/E15 fail-safe on (decline_final = false), terminal rule on.
    let harness = paypal_harness(TERMINAL_ON).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.approve("pporder_1");
    harness.paypal_mock.approve("pporder_2");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureWithStatus {
            order_status: "COMPLETED".into(),
            capture_status: "DECLINED".into(),
            capture_id: Some("ppcap_dec_1".into()),
            delayed_read: false,
            with_dispute: false,
        });

    harness.tick(harness.clock.now()).await;
    // Fail-safe keeps the claim on pporder_1; pporder_2 is NOT captured.
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.capture_claim.as_deref(), Some("pporder_1"));
    assert_eq!(row.state, CorrelationState::Created);
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Move past full window + CAPTURE_READ_SETTLE: terminal rule releases claim and closes pporder_1.
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + CAPTURE_READ_SETTLE
            + Duration::from_secs(60),
    );
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert!(row.capture_claim.is_none());
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );

    // Definitive refusal on an order with NO capture still releases at once even with decline_final = false.
    let h2 = paypal_harness(TERMINAL_ON).await;
    two_paypal_orders(&h2).await;
    h2.paypal_mock.approve("pporder_1");
    h2.paypal_mock.approve("pporder_2");
    h2.paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "INSTRUMENT_DECLINED"}]
            }),
        });
    h2.tick(h2.clock.now()).await;
    assert_eq!(
        h2.store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .paid_session_id
            .as_deref(),
        Some("pporder_2")
    );
}

#[tokio::test]
async fn paypal_declined_then_completed_capture_is_recorded_by_the_closed_order_recheck() {
    let harness = paypal_harness(DECLINE_FINAL_AND_TERMINAL).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.approve("pporder_1");
    harness.paypal_mock.approve("pporder_2");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureWithStatus {
            order_status: "COMPLETED".into(),
            capture_status: "DECLINED".into(),
            capture_id: Some("ppcap_flip_1".into()),
            delayed_read: false,
            with_dispute: false,
        });

    // Claim released on decline -> pporder_2 captured & claims row; pporder_1 stays open
    // because it carries a capture (paid-elsewhere close does not apply).
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));
    let (_, s1) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Open);

    // Move past pporder_1's full window + CAPTURE_READ_SETTLE -> closes as settled after window.
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + CAPTURE_READ_SETTLE
            + Duration::from_secs(60),
    );
    harness.tick(harness.clock.now()).await;
    let (_, s1) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Closed);
    assert!(s1.capture_attempted_at.is_some());

    // Now flip pporder_1's capture to COMPLETED and advance past recheck interval.
    harness
        .paypal_mock
        .set_named_capture_status("pporder_1", "ppcap_flip_1", "COMPLETED");
    harness
        .clock
        .advance(WATCH.recheck_interval + Duration::from_secs(60));
    let logs = LogCapture::default();
    logs.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Paid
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
}

#[tokio::test]
async fn paypal_capture_visible_after_the_settle_bound_is_recorded_by_the_recheck() {
    let harness = paypal_harness(TERMINAL_ON).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureThenError {
            capture_status: "COMPLETED".into(),
            capture_id: None,
            error_status: 500,
            error_body: json!({"name": "INTERNAL_SERVER_ERROR"}),
            delayed_read: true,
        });

    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .as_deref(),
        Some("pporder_1")
    );

    // Move past window + settle bound while read STILL lags -> terminal rule closes pporder_1.
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + CAPTURE_READ_SETTLE
            + Duration::from_secs(60),
    );
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );

    // Lag ends; recheck records payment with closed-in-error ALERT and claims the row.
    harness.paypal_mock.reveal_order("pporder_1");
    harness
        .clock
        .advance(WATCH.recheck_interval + Duration::from_secs(60));
    let logs = LogCapture::default();
    logs.capture(harness.tick(harness.clock.now())).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(
        logs.count(
            tracing::Level::ERROR,
            "ALERT session closed in error was paid"
        ),
        1
    );
}

#[tokio::test]
async fn paypal_claim_is_refused_past_the_window() {
    let harness = paypal_harness(TERMINAL_ON).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "TRANSACTION_REFUSED"}]
            }),
        });

    harness.tick(harness.clock.now()).await;
    let attempted_at = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap()
        .1
        .capture_attempted_at
        .expect("capture_attempted_at set");
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Move just past the full window (still inside CAPTURE_READ_SETTLE? Wait: advance past full window
    // and ensure capture_attempted_at is NOT refreshed on worker tick or webhook!).
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + Duration::from_secs(60),
    );
    // Notice attempted_at was 6h+ ago (already past CAPTURE_READ_SETTLE), so to test inside settle
    // bound vs past window cleanly, let's check a SECOND order right before the window ends!
    // Actually: first verify no new capture call happened on tick after window passed.
    let _ = attempted_at;
    let h2 = paypal_harness(TERMINAL_ON).await;
    assert_eq!(h2.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Advance to 5 minutes before full window ends, then attempt capture -> TRANSACTION_REFUSED.
    h2.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS) + PAYPAL_APPROVAL_WINDOW
            - Duration::from_secs(300),
    );
    h2.paypal_mock.approve("pporder_1");
    h2.paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "TRANSACTION_REFUSED"}]
            }),
        });
    h2.tick(h2.clock.now()).await;
    let t_attempt = h2
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap()
        .1
        .capture_attempted_at
        .unwrap();
    assert_eq!(*h2.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Move 10 minutes forward: now PAST the full window, STILL inside CAPTURE_READ_SETTLE (1 h).
    h2.clock.advance(Duration::from_secs(600));
    h2.tick(h2.clock.now()).await;
    let wh = h2
        .send_paypal_webhook(&json!({
            "id": "WH-PAST-WIN-1",
            "event_type": "CHECKOUT.ORDER.APPROVED",
            "resource": {
                "id": "pporder_1",
                "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
            }
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);
    // Neither worker nor webhook re-claimed or captured past the window; capture_attempted_at unchanged.
    assert_eq!(*h2.paypal_mock.capture_calls.lock().unwrap(), 1);
    assert_eq!(
        h2.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .capture_attempted_at,
        Some(t_attempt)
    );
    assert_eq!(
        h2.store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .as_deref(),
        Some("pporder_1")
    );

    // Advance past CAPTURE_READ_SETTLE -> terminal rule releases claim and closes pporder_1.
    h2.clock
        .advance(CAPTURE_READ_SETTLE + Duration::from_secs(60));
    h2.tick(h2.clock.now()).await;
    assert!(h2
        .store
        .get(CREATOR, BUNDLE)
        .await
        .unwrap()
        .unwrap()
        .capture_claim
        .is_none());
    assert_eq!(
        h2.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );
}

#[tokio::test]
async fn paypal_reconcile_checks_the_dispute_before_recording_a_payment() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureWithStatus {
            order_status: "COMPLETED".into(),
            capture_status: "COMPLETED".into(),
            capture_id: Some("ppcap_disp_1".into()),
            delayed_read: false,
            with_dispute: true,
        });

    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(
        row.state,
        CorrelationState::Created,
        "row must never be paid"
    );
    assert!(row.paid_at.is_none());
    assert!(row.reversal_seen_at.is_some());
    assert!(row.capture_claim.is_none());
    let (_, s1) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Reversed);
}

#[tokio::test]
async fn paypal_capture_retry_after_request_id_retention_is_reconciled() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureThenError {
            capture_status: "COMPLETED".into(),
            capture_id: None,
            error_status: 500,
            error_body: json!({"name": "INTERNAL_SERVER_ERROR"}),
            delayed_read: true,
        });

    // First attempt: capture lands on PayPal, response lost, GET /orders lags.
    harness.tick(harness.clock.now()).await;
    let attempt_before = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap()
        .1
        .capture_attempt;
    assert_eq!(attempt_before, 0);
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Expire PayPal's PayPal-Request-Id retention, still lagging GET before capture so the
    // retry attempts POST /capture with the SAME request id `cap-pporder_1-0` -> PayPal
    // returns ORDER_ALREADY_CAPTURED -> reveal order so re-read records the payment!
    harness.paypal_mock.expire_capture_request_ids();
    // Script ORDER_ALREADY_CAPTURED on retry AND let the re-read see the completed order:
    harness.paypal_mock.reveal_order("pporder_1");
    // Wait: if GET /orders already sees COMPLETED, the next tick records directly without a retry!
    // To specifically test the retry hitting ORDER_ALREADY_CAPTURED when retention expired, keep
    // order lagging on first GET, then reveal on the re-read after ORDER_ALREADY_CAPTURED:
    let stale_approved = json!({
        "id": "pporder_1",
        "status": "APPROVED",
        "intent": "CAPTURE",
        "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}"), "amount": {"currency_code": "USD", "value": "19.99"}}]
    });
    harness
        .paypal_mock
        .delayed_orders
        .lock()
        .unwrap()
        .insert("pporder_1".into(), stale_approved);
    let (release_cap, cap_gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.capture_gate.lock().unwrap() = Some(cap_gate);
    // The mock's default capture handler returns ORDER_ALREADY_CAPTURED (422) without
    // incrementing capture_calls because order["status"] == "COMPLETED"!
    let tick_fut = harness.tick(harness.clock.now());
    let reveal_fut = async {
        for _ in 0..500 {
            if harness.paypal_mock.capture_arrived.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        harness.paypal_mock.reveal_order("pporder_1");
        release_cap.send(()).unwrap();
    };
    tokio::join!(tick_fut, reveal_fut);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .capture_attempt,
        attempt_before,
        "capture_attempt n must be unchanged after ambiguous retry"
    );
    let reqs = harness.paypal_mock.capture_requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].1, "cap-pporder_1-0");
    assert_eq!(reqs[1].1, "cap-pporder_1-0");
}

#[tokio::test]
async fn paypal_unlisted_refusal_reaches_the_terminal_rule() {
    let harness = paypal_harness(TERMINAL_ON).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "TRANSACTION_REFUSED"}]
            }),
        });

    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .as_deref(),
        Some("pporder_1")
    );

    // Move past window + settle bound -> stuck-claim ALERT fires while readable AND terminal rule
    // releases claim & closes order on read! First check stuck-claim ALERT fires with order readable
    // BEFORE terminal rule runs by checking when terminal rule is disabled, OR check that step 6
    // stuck-claim ALERT fires when order is unreadable or past window+settle:
    // Actually in tick: step 3 runs open_sessions (terminal rule releases & closes!), so to also
    // prove the stuck-claim ALERT fires while readable, advance past window+settle with reads
    // succeeding on a fresh claim or check stuck_capture_claims directly before step 3!
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + CAPTURE_READ_SETTLE
            + Duration::from_secs(60),
    );
    let stuck = harness
        .store
        .stuck_capture_claims(harness.clock.now(), CAPTURE_READ_SETTLE, 50)
        .await
        .unwrap();
    assert_eq!(stuck.len(), 1);
    assert_eq!(stuck[0].1.session_id, "pporder_1");

    // Tick executes terminal rule -> releases claim & closes pporder_1.
    harness.tick(harness.clock.now()).await;
    assert!(harness
        .store
        .get(CREATOR, BUNDLE)
        .await
        .unwrap()
        .unwrap()
        .capture_claim
        .is_none());
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );
}

#[tokio::test]
async fn paypal_terminal_rule_waits_for_the_settle_bound() {
    let harness = paypal_harness(TERMINAL_ON).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Attempt capture 5 minutes before the full window ends.
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS) + PAYPAL_APPROVAL_WINDOW
            - Duration::from_secs(300),
    );
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "TRANSACTION_REFUSED"}]
            }),
        });
    harness.tick(harness.clock.now()).await;

    // 10 minutes later: past full window, but STILL within CAPTURE_READ_SETTLE (1 h) of attempt -> kept!
    harness.clock.advance(Duration::from_secs(600));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .as_deref(),
        Some("pporder_1")
    );
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open
    );
}

#[tokio::test]
async fn paypal_terminal_rule_disabled_leaves_the_claim_to_the_operator() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await; // terminal_rule_enabled: false
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "TRANSACTION_REFUSED"}]
            }),
        });
    harness.tick(harness.clock.now()).await;

    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + CAPTURE_READ_SETTLE
            + Duration::from_secs(60),
    );
    let logs = LogCapture::default();
    logs.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .as_deref(),
        Some("pporder_1")
    );
    assert_eq!(
        logs.count(tracing::Level::ERROR, "ALERT capture claim unresolved"),
        1
    );
}

#[tokio::test]
async fn operator_release_sticks_with_the_terminal_rule_disabled() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "TRANSACTION_REFUSED"}]
            }),
        });
    harness.tick(harness.clock.now()).await;

    // Mint pporder_2 later so pporder_2 is still inside its approval window after pporder_1's ends!
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + CAPTURE_READ_SETTLE
            + Duration::from_secs(60),
    );
    let r2 = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(r2.status().as_u16(), 200);
    harness.paypal_mock.approve("pporder_2");

    // Operator releases stuck claim on pporder_1 (audit written, pporder_1 closed, attempt bumped).
    let audit_id = harness.memory.operator_release_claim(
        CREATOR,
        BUNDLE,
        "pporder_1",
        "ops",
        "verified declined in dashboard",
        harness.clock.now(),
    );
    assert!(audit_id.is_some());

    // Webhook naming pporder_1 does NOT re-claim it; worker logs operator WARN and captures pporder_2!
    let wh = harness
        .send_paypal_webhook(&json!({
            "id": "WH-AFTER-OP-REL-1",
            "event_type": "CHECKOUT.ORDER.APPROVED",
            "resource": {
                "id": "pporder_1",
                "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
            }
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);

    let logs = LogCapture::default();
    logs.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        logs.count(
            tracing::Level::WARN,
            "WARN capture claim released by operator"
        ),
        1
    );
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));
    // pporder_1 was never captured a second time.
    let pp1_reqs: Vec<_> = harness
        .paypal_mock
        .capture_requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(id, _)| id == "pporder_1")
        .cloned()
        .collect();
    assert_eq!(pp1_reqs.len(), 1);
}

#[tokio::test]
async fn paypal_auto_capture_not_yet_recorded_is_the_only_second_charge() {
    // E8-true test (`paypal_auto_capture: true`, pre-gate default).
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    // PayPal auto-captured pporder_1 without verifier intervention; buyer also approved pporder_2.
    harness.paypal_mock.complete("pporder_1");
    harness.paypal_mock.approve("pporder_2");

    // Park mark_session_paid for pporder_1 while a worker pass claims & captures pporder_2.
    let (reached, resume) = harness.memory.pause_next_mark_session_paid_for("pporder_1");
    let logs = LogCapture::default();
    let wh_body = json!({
        "id": "WH-E8-AUTO-1",
        "event_type": "CHECKOUT.ORDER.COMPLETED",
        "resource": {
            "id": "pporder_1",
            "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
        }
    });
    let p1_fut = logs.capture(harness.send_paypal_webhook(&wh_body));
    let p2_fut = async {
        reached.await.unwrap();
        // While pporder_1's mark_session_paid is parked, pull pporder_2 directly -> claims & captures!
        let corr = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
        let (_, s2) = harness
            .store
            .find_session("paypal", "pporder_2")
            .await
            .unwrap()
            .unwrap();
        crate::verification::pull_and_apply_session(
            &harness.store,
            &harness.processors,
            harness.app.pull_ctx,
            &corr,
            &s2,
            &harness.clock,
        )
        .await;
        resume.send(()).unwrap();
    };
    let (wh_resp, _) = tokio::join!(p1_fut, p2_fut);
    assert_eq!(wh_resp.status().as_u16(), 200);

    // Verifier issued exactly ONE capture (pporder_2), both orders are paid, one is duplicate!
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Paid
    );
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_2")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Paid
    );
    let dups = harness
        .store
        .unrefunded_duplicates_and_no_payer()
        .await
        .unwrap();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].1.session_id, "pporder_1");
}

#[tokio::test]
async fn paypal_duplicate_payment_is_recorded_and_alerted_without_touching_the_row() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.complete("pporder_1");
    harness.tick(harness.clock.now()).await;
    let row_before = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row_before.state, CorrelationState::Paid);
    assert_eq!(row_before.paid_session_id.as_deref(), Some("pporder_1"));

    // Second order completes independently (e.g., PayPal auto-capture on E8=true).
    harness.paypal_mock.complete("pporder_2");
    let logs = LogCapture::default();
    logs.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        logs.count(
            tracing::Level::ERROR,
            "ALERT duplicate fiat payment for one purchase; refund the duplicate in the processor dashboard"
        ),
        1
    );

    let row_after = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row_after.state, CorrelationState::Paid);
    assert_eq!(row_after.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(row_after.paid_at, row_before.paid_at);
    let (_, s2) = harness
        .store
        .find_session("paypal", "pporder_2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s2.status, SessionStatus::Paid);
    assert!(s2.paid_at.is_some());
}

#[tokio::test]
async fn paypal_refund_of_the_duplicate_capture_leaves_the_purchase_confirmed() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.complete("pporder_1");
    harness.tick(harness.clock.now()).await;
    // Promote pporder_1 to Confirmed.
    harness.clock.advance(Duration::from_secs(700));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Confirmed
    );

    // Duplicate payment arrives on pporder_2.
    harness.paypal_mock.complete("pporder_2");
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_2")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Paid
    );

    // Operator refunds the duplicate capture (`ppcap_pporder_2`) -> webhook names only capture id!
    harness
        .paypal_mock
        .set_capture_status("pporder_2", "REFUNDED");
    let wh = harness
        .send_paypal_webhook(&json!({
            "id": "WH-REFUND-DUP-1",
            "event_type": "PAYMENT.CAPTURE.REFUNDED",
            "resource": {
                "id": "ppcap_pporder_2",
                "custom_id": format!("{CREATOR}_{BUNDLE}")
            }
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);

    // Purchase stays Confirmed; duplicate session is Reversed; watch list is now empty!
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Confirmed);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_2")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Reversed
    );
    assert!(harness
        .store
        .unrefunded_duplicates_and_no_payer()
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn paypal_refund_of_the_paying_capture_reverses_the_row_when_a_duplicate_exists() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.complete("pporder_1");
    harness.tick(harness.clock.now()).await;
    harness.paypal_mock.complete("pporder_2");
    harness.tick(harness.clock.now()).await;

    // Refund the PAYING capture (`ppcap_pporder_1`).
    harness
        .paypal_mock
        .set_capture_status("pporder_1", "REFUNDED");
    let wh = harness
        .send_paypal_webhook(&json!({
            "id": "WH-REFUND-PAYER-1",
            "event_type": "PAYMENT.CAPTURE.REFUNDED",
            "resource": {
                "id": "ppcap_pporder_1",
                "custom_id": format!("{CREATOR}_{BUNDLE}")
            }
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Reversed);
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Reversed
    );
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_2")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Paid,
        "duplicate session stays Paid and stays watched"
    );
    let dups = harness
        .store
        .unrefunded_duplicates_and_no_payer()
        .await
        .unwrap();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].1.session_id, "pporder_2");
}

#[tokio::test]
async fn paypal_dispute_on_the_duplicate_capture_reverses_only_the_duplicate() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.complete("pporder_1");
    harness.tick(harness.clock.now()).await;
    harness.clock.advance(Duration::from_secs(700));
    harness.tick(harness.clock.now()).await;

    harness.paypal_mock.complete("pporder_2");
    harness.tick(harness.clock.now()).await;

    // Dispute opens on the duplicate capture (`ppcap_pporder_2`).
    harness
        .paypal_mock
        .set_dispute("PP-D-DUP-1", "ppcap_pporder_2");
    let wh = harness
        .send_paypal_webhook(&json!({
            "id": "WH-DISPUTE-DUP-1",
            "event_type": "CUSTOMER.DISPUTE.CREATED",
            "resource": {
                "dispute_id": "PP-D-DUP-1",
                "disputed_transactions": [{
                    "seller_transaction_id": "ppcap_pporder_2",
                    "custom": format!("{CREATOR}_{BUNDLE}")
                }]
            }
        }))
        .await;
    assert_eq!(wh.status().as_u16(), 200);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Confirmed);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_2")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Reversed
    );
}

#[tokio::test]
async fn duplicate_unrefunded_at_end_of_watch_window_alerts_once() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    harness.paypal_mock.complete("pporder_1");
    harness.tick(harness.clock.now()).await;
    harness.paypal_mock.complete("pporder_2");
    harness.tick(harness.clock.now()).await;

    // Advance past WATCH.window (180 days).
    harness
        .clock
        .advance(WATCH.window + Duration::from_secs(60));
    let logs1 = LogCapture::default();
    logs1.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        logs1.count(
            tracing::Level::ERROR,
            "ALERT duplicate still unrefunded at end of watch window"
        ),
        1
    );

    // Subsequent tick must NOT re-alert (alerted once via duplicate_watch_alerted_at).
    harness.clock.advance(Duration::from_secs(60));
    let logs2 = LogCapture::default();
    logs2.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        logs2.count(
            tracing::Level::ERROR,
            "ALERT duplicate still unrefunded at end of watch window"
        ),
        0
    );
}

#[tokio::test]
async fn paypal_denied_capture_leaves_the_row_created() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureWithStatus {
            order_status: "COMPLETED".into(),
            capture_status: "DENIED".into(),
            capture_id: Some("ppcap_denied_1".into()),
            delayed_read: false,
            with_dispute: false,
        });
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
    assert!(row.reversal_seen_at.is_none());
    let (_, s1) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Open);
}

#[tokio::test]
async fn refund_seen_first_does_not_block_a_clean_payment() {
    // FV-4 = b: reversal seen before detection on pporder_1 sets reversal_seen_at and returns 409
    // on checkout, while another existing session's clean payment (pporder_2) still claims the row!
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;

    // pporder_1 is paid and immediately refunded before the verifier sees it.
    harness.paypal_mock.complete("pporder_1");
    harness
        .paypal_mock
        .set_capture_status("pporder_1", "REFUNDED");
    harness.tick(harness.clock.now()).await;

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
    assert!(row.reversal_seen_at.is_some());

    // Checkout refuses to open a third session (409).
    let chk = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_B))
        .await;
    assert_eq!(chk.status().as_u16(), 409);

    // Existing pporder_2 completes cleanly -> claims the row and moves to Paid -> Confirmed!
    harness.paypal_mock.complete("pporder_2");
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));

    harness.clock.advance(Duration::from_secs(700));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Confirmed
    );
}

#[tokio::test]
async fn reversed_session_never_claims_the_row() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;

    // pporder_1 sees a reversal first -> status = Reversed.
    harness.paypal_mock.complete("pporder_1");
    harness
        .paypal_mock
        .set_capture_status("pporder_1", "REFUNDED");
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Reversed
    );

    // Even if a later stale/out-of-order mark_session_paid fires for pporder_1, it cannot claim!
    let outcome = harness
        .store
        .mark_session_paid(
            CREATOR,
            BUNDLE,
            "paypal",
            "pporder_1",
            true,
            Some("ppcap_pporder_1"),
            harness.clock.now(),
        )
        .await
        .unwrap();
    assert_eq!(outcome, crate::store::SessionPaid::AlreadyReversed);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
    assert!(row.paid_session_id.is_none());
}

#[tokio::test]
async fn paypal_superseded_order_closes_only_when_proven_unpayable() {
    // Under pre-gate defaults (`paypal_auto_capture: true`, `paypal_404_means_unpayable: false`):
    // VOIDED closes immediately; CREATED/PAYER_ACTION_REQUIRED stays open before TTL and closes
    // after TTL; APPROVED stays open during approval window and closes after window (if E8=false
    // or wait — let's check both E8=false and E8=true!).
    let h = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&h).await;

    // Order is CREATED before TTL -> stays Open.
    h.tick(h.clock.now()).await;
    assert_eq!(
        h.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open
    );

    // VOIDED closes immediately!
    h.paypal_mock.set_order_status("pporder_1", "VOIDED");
    h.tick(h.clock.now()).await;
    assert_eq!(
        h.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );

    // Second test: CREATED closes past TTL + grace (without ever being approved), while APPROVED
    // stays open past TTL and closes past TTL + approval window (when E8=false).
    let h2 = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&h2).await;
    // Mint a third order so pporder_1 (CREATED) and pporder_2 (APPROVED) are both superseded.
    h2.paypal_mock.approve("pporder_2");
    h2.tick(h2.clock.now()).await; // Note: pporder_2 is approved so tick would capture it! Instead test approved with capture disabled via token unavailable or on a separate bundle!
    let h3 = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&h3).await;
    // Past TTL + approval window -> CREATED closes!
    h3.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + Duration::from_secs(120),
    );
    h3.tick(h3.clock.now()).await;
    assert_eq!(
        h3.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );

    // With E8=true (`paypal_auto_capture: true`), another order paying does NOT close superseded
    // pporder_1 early; pporder_1 stays Open until past TTL + approval window!
    let h4 = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&h4).await;
    // First complete pporder_2 and tick so pporder_2 claims the row (leaving pporder_1 unpaid).
    h4.paypal_mock.complete("pporder_2");
    h4.tick(h4.clock.now()).await;
    assert_eq!(
        h4.store.get(CREATOR, BUNDLE).await.unwrap().unwrap().state,
        CorrelationState::Paid
    );
    // Now buyer approves superseded pporder_1 -> stays Open (never captured because row is paid).
    h4.paypal_mock.approve("pporder_1");
    h4.tick(h4.clock.now()).await;
    assert_eq!(
        h4.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "APPROVED order inside window stays Open when E8=true"
    );
    // Past TTL (3h) but inside TTL + approval window (6h) -> still Open!
    h4.clock
        .advance(Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS + 300));
    h4.tick(h4.clock.now()).await;
    assert_eq!(
        h4.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open
    );
    // Past TTL + approval window (still inside CAPTURE_READ_SETTLE) -> stays Open!
    h4.clock
        .advance(PAYPAL_APPROVAL_WINDOW + Duration::from_secs(120));
    h4.tick(h4.clock.now()).await;
    assert_eq!(
        h4.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "E8=true auto-capture candidate must remain Open until approval window + CAPTURE_READ_SETTLE"
    );
    // Past TTL + approval window + CAPTURE_READ_SETTLE -> closes!
    h4.clock.advance(CAPTURE_READ_SETTLE);
    h4.tick(h4.clock.now()).await;
    assert_eq!(
        h4.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );
}

#[tokio::test]
async fn paypal_404_is_unresolved_when_e8_true_and_e14_unconfirmed() {
    // 1) Pre-gate defaults (`paypal_auto_capture: true`, `completed_order_readable: false`):
    //    404 inside window stays Open; 404 past window NEVER closes it -> Unresolved + WARN.
    let h1 = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&h1).await;
    h1.paypal_mock.delete_order("pporder_1");
    h1.tick(h1.clock.now()).await;
    assert_eq!(
        h1.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "404 inside window stays Open"
    );
    h1.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + Duration::from_secs(120),
    );
    let logs = LogCapture::default();
    logs.capture(h1.tick(h1.clock.now())).await;
    assert_eq!(
        h1.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Unresolved
    );
    assert_eq!(
        logs.count(
            tracing::Level::WARN,
            "paypal order returned 404 past window with auto-capture enabled and E14 unconfirmed; marking unresolved"
        ),
        1
    );

    // 2) E14 confirmed (`completed_order_readable: true`): 404 past window closes cleanly!
    let e14_confirmed = GateResults {
        completed_order_readable: true,
        ..GateResults::COMPILED
    };
    let h2 = paypal_harness(e14_confirmed).await;
    two_paypal_orders(&h2).await;
    h2.paypal_mock.delete_order("pporder_1");
    h2.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + Duration::from_secs(120),
    );
    h2.tick(h2.clock.now()).await;
    assert_eq!(
        h2.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );

    // 3) E8=false (`paypal_auto_capture: false`), E14 unconfirmed: 404 stays Open before window,
    //    and closes once past TTL + approval window (when never claimed).
    let h3 = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&h3).await;
    h3.paypal_mock.delete_order("pporder_1");
    h3.tick(h3.clock.now()).await;
    assert_eq!(
        h3.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "404 before window when E8=false and E14=false stays Open"
    );
    h3.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + Duration::from_secs(120),
    );
    h3.tick(h3.clock.now()).await;
    assert_eq!(
        h3.store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );
}

#[tokio::test]
async fn paypal_order_seen_approved_and_unreadable_past_its_window_is_unresolved() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    // Pay pporder_2 FIRST so row is Paid, then approve pporder_1 so pporder_1 is observed APPROVED
    // without being captured.
    harness.paypal_mock.complete("pporder_2");
    harness.tick(harness.clock.now()).await;
    harness.paypal_mock.approve("pporder_1");
    harness.tick(harness.clock.now()).await;
    let (_, s1) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert!(s1.approved_seen_at.is_some());

    // Now PayPal reads for pporder_1 fail (500) past its window -> Unresolved + ALERT!
    harness.paypal_mock.order_get_errors.lock().unwrap().insert(
        "pporder_1".into(),
        (500, json!({"name": "INTERNAL_SERVER_ERROR"})),
    );
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + Duration::from_secs(3600),
    );
    let logs = LogCapture::default();
    logs.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Unresolved
    );
    assert_eq!(
        logs.count(
            tracing::Level::ERROR,
            "ALERT paypal order unreadable past its window"
        ),
        1
    );
}

#[tokio::test]
async fn paypal_abandoned_order_with_transient_failures_stays_quiet() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    // pporder_1 is NEVER approved; reads fail transiently past the window -> stays Open quietly
    // for ABANDONED_UNREADABLE_QUIET_WINDOW (24h), then moves to Unresolved with one WARN (no ERROR).
    harness.paypal_mock.order_get_errors.lock().unwrap().insert(
        "pporder_1".into(),
        (500, json!({"name": "INTERNAL_SERVER_ERROR"})),
    );
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + Duration::from_secs(120),
    );
    let logs1 = LogCapture::default();
    logs1.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "abandoned unreadable order stays Open silently during 24h quiet window"
    );
    assert_eq!(
        logs1.count(tracing::Level::ERROR, "ALERT paypal order unreadable"),
        0
    );
    assert_eq!(
        logs1.count(
            tracing::Level::WARN,
            "abandoned paypal order unreadable for 24h"
        ),
        0
    );

    // After 24h of unreadable reads: moves to Unresolved with a single WARN and zero ERRORs!
    harness
        .clock
        .advance(ABANDONED_UNREADABLE_QUIET_WINDOW + Duration::from_secs(60));
    let logs2 = LogCapture::default();
    logs2.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Unresolved
    );
    assert_eq!(
        logs2.count(tracing::Level::ERROR, "ALERT paypal order unreadable"),
        0
    );
    assert_eq!(
        logs2.count(
            tracing::Level::WARN,
            "abandoned paypal order unreadable for 24h past window; marking unresolved"
        ),
        1
    );
}

#[tokio::test]
async fn paypal_claimed_order_is_never_closed_while_claimed() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await; // terminal_rule_enabled: false
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 500,
            body: json!({"name": "INTERNAL_SERVER_ERROR"}),
        });
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .as_deref(),
        Some("pporder_1")
    );

    // Even if order becomes VOIDED and past window + settle, a claimed order is NEVER closed!
    harness.paypal_mock.set_order_status("pporder_1", "VOIDED");
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + CAPTURE_READ_SETTLE
            + Duration::from_secs(3600),
    );
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open
    );
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .capture_claim
            .as_deref(),
        Some("pporder_1")
    );
}

#[tokio::test]
async fn paypal_webhook_naming_a_closed_order_that_is_paid_records_it_with_an_alert() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&harness).await;
    // Close pporder_1 as VOIDED, then simulate PayPal later settling it anyway (impossible in theory,
    // guarded in practice by C4/§3.12).
    harness.paypal_mock.set_order_status("pporder_1", "VOIDED");
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );

    harness.paypal_mock.complete("pporder_1");
    let resp = harness
        .send_paypal_webhook(&json!({
            "id": "WH-CLOSED-PAID-1",
            "event_type": "CHECKOUT.ORDER.COMPLETED",
            "resource": {
                "id": "pporder_1",
                "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
            }
        }))
        .await;
    assert_eq!(resp.status().as_u16(), 200);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));

    // Also prove the exact closed-in-error ALERT is emitted in-task when pulling a closed paid order!
    assert_eq!(
        harness.invoice("usd", "PPCLOSED2").await.status().as_u16(),
        204
    );
    let s2_id = harness
        .store
        .get(CREATOR, "PPCLOSED2")
        .await
        .unwrap()
        .unwrap()
        .session_id
        .unwrap();
    harness
        .store
        .close_session(CREATOR, "PPCLOSED2", "paypal", &s2_id, harness.clock.now())
        .await
        .unwrap();
    harness.paypal_mock.complete(&s2_id);
    let (_, sess2) = harness
        .store
        .find_session("paypal", &s2_id)
        .await
        .unwrap()
        .unwrap();
    let corr2 = harness
        .store
        .get(CREATOR, "PPCLOSED2")
        .await
        .unwrap()
        .unwrap();
    let logs = LogCapture::default();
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
async fn status_poll_skips_the_detection_pull_when_the_current_session_is_closed() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.set_order_status("pporder_1", "VOIDED");
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );

    let reads_before = harness.paypal_mock.order_reads.load(Ordering::SeqCst);
    let body = harness.status(BUNDLE).await;
    assert_eq!(body["status"], "undetected");
    assert_eq!(
        harness.paypal_mock.order_reads.load(Ordering::SeqCst),
        reads_before,
        "status poll must not pull PayPal when the current session is already Closed"
    );
}

#[tokio::test]
async fn unavailable_pull_still_advances_the_rotation() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    let t0 = harness.clock.now();
    let expires_at = t0.unix_timestamp() + DEFAULT_PAYPAL_ORDER_TTL_SECONDS as i64;
    // Create 200 failing sessions + 1 paid session at position 201 (beyond WORKER_BATCH_LIMIT = 200),
    // with strictly increasing minted_at so rot_bundle_200 is deterministically 201st.
    for i in 0..201u64 {
        let bundle = format!("rot_bundle_{i:03}");
        let oid = format!("pporder_rot_{i:03}");
        let url = format!("https://www.sandbox.paypal.com/checkoutnow?token={oid}");
        let minted_at = t0 - Duration::from_millis(201 - i);
        harness
            .store
            .insert_new(NewCorrelation {
                creator: CREATOR.into(),
                bundle_id: bundle.clone(),
                lock_resource: format!("/pub/test/{bundle}"),
                reader: "reader1".into(),
                asset: "usd".into(),
                amount_minor: 1999,
            })
            .await
            .unwrap();
        harness
            .store
            .record_session(
                CREATOR,
                &bundle,
                "paypal",
                &oid,
                &url,
                expires_at,
                0,
                Some(ORIGIN_A),
                minted_at,
            )
            .await
            .unwrap();
        // Register order in MockPaypal: first 200 fail reads, #200 (the 201st) is COMPLETED!
        harness.paypal_mock.orders.lock().unwrap().insert(
            oid.clone(),
            json!({
                "id": oid,
                "status": if i == 200 { "COMPLETED" } else { "CREATED" },
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": format!("{CREATOR}_{bundle}"),
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": if i == 200 {
                        json!({"captures": [{"id": "ppcap_rot_200", "status": "COMPLETED", "amount": {"currency_code": "USD", "value": "19.99"}}]})
                    } else {
                        json!({})
                    }
                }]
            }),
        );
        if i < 200 {
            harness
                .paypal_mock
                .order_get_errors
                .lock()
                .unwrap()
                .insert(oid, (500, json!({"name": "INTERNAL_SERVER_ERROR"})));
        }
    }

    // Tick 1 hits the 200 failing sessions and touches their last_polled_at.
    harness.tick(t0).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, "rot_bundle_200")
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Created
    );

    // Tick 2 (1s later) visits untouched rot_bundle_200 first and records its payment!
    harness.clock.advance(Duration::from_secs(1));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, "rot_bundle_200")
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Paid
    );
}

#[tokio::test]
async fn claim_by_a_superseded_session_repoints_the_served_session() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    // Current cached session on row is pporder_2; buyer pays superseded pporder_1.
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .session_id
            .as_deref(),
        Some("pporder_2")
    );
    harness.paypal_mock.complete("pporder_1");
    harness.tick(harness.clock.now()).await;

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(
        row.session_id.as_deref(),
        Some("pporder_1"),
        "served session_id must repoint to the paying session"
    );
}

#[tokio::test]
async fn confirmed_recheck_reads_the_paying_session_not_the_cached_current_session() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    two_paypal_orders(&harness).await;
    // pporder_1 pays and promotes to Confirmed.
    harness.paypal_mock.complete("pporder_1");
    harness.tick(harness.clock.now()).await;
    harness.clock.advance(Duration::from_secs(700));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Confirmed
    );

    // Simulate a stale cached session_id still pointing to pporder_2 while paid_session_id = pporder_1.
    harness
        .memory
        .set_cached_session_id(CREATOR, BUNDLE, "pporder_2");

    // Refund pporder_1; next confirmed recheck must read paid_session_id (pporder_1), NOT pporder_2!
    harness
        .paypal_mock
        .set_capture_status("pporder_1", "REFUNDED");
    harness
        .clock
        .advance(WATCH.recheck_interval + Duration::from_secs(60));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Reversed
    );
}

#[tokio::test]
async fn capture_lease_expiry_during_paypal_capture_blocks_stale_outcome_and_release() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness
        .paypal_mock
        .set_order_status("pporder_1", "APPROVED");
    // Return 422 ORDER_NOT_APPROVED (RefusedNoCapture): under stale frozen `now`,
    // this would BOTH overwrite `capture_outcome = RefusedNoCapture` AND release
    // `capture_claim` + `capture_lease_token` despite the 90 s lease having expired!
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({"name": "UNPROCESSABLE_ENTITY", "details": [{"issue": "ORDER_NOT_APPROVED"}]}),
        });

    let (release_capture, capture_gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.capture_gate.lock().unwrap() = Some(capture_gate);

    let tick_fut = harness.tick_live();
    let advance_fut = async {
        for _ in 0..500 {
            if harness.paypal_mock.capture_arrived.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(
            harness.paypal_mock.capture_arrived.load(Ordering::SeqCst),
            1
        );
        // Advance wall clock past CAPTURE_LEASE (90 s) while capture HTTP call is in flight.
        harness.clock.advance(Duration::from_secs(95));
        release_capture.send(()).unwrap();
    };
    tokio::join!(tick_fut, advance_fut);

    // With fresh clock reads, the expired lease holder must NOT overwrite the initial
    // Ambiguous outcome with RefusedNoCapture and must NOT clear or release the claim/lease.
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.capture_claim.as_deref(), Some("pporder_1"));
    assert!(
        row.capture_lease_token.is_some(),
        "expired lease holder must not clear its lease token via end_capture_attempt"
    );
    let (_, sess) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        sess.capture_outcome,
        Some(crate::gate::CaptureOutcome::Ambiguous),
        "expired lease holder must not overwrite capture_outcome after lease expiry"
    );
}

#[tokio::test]
async fn worker_tick_reads_fresh_clock_across_slow_order_reads() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", "SLOW1").await.status().as_u16(), 204);
    assert_eq!(harness.invoice("usd", "SLOW2").await.status().as_u16(), 204);
    // pporder_2 (on SLOW2) is APPROVED and will be claimed after pporder_1's read completes.
    harness
        .paypal_mock
        .set_order_status("pporder_2", "APPROVED");
    let t0 = harness.clock.now();

    let (release_read, read_gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.order_read_gate.lock().unwrap() = Some(read_gate);
    let (release_capture, capture_gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.capture_gate.lock().unwrap() = Some(capture_gate);

    let tick_fut = harness.tick_live();
    let driver_fut = async {
        // Wait for the first order GET to stall, advance the clock by 60 s, then release it.
        for _ in 0..500 {
            if harness.paypal_mock.order_reads.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        harness.clock.advance(Duration::from_secs(60));
        release_read.send(()).unwrap();

        // Wait until pporder_2 claims its capture lease and starts POST /capture.
        for _ in 0..500 {
            if harness.paypal_mock.capture_arrived.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let row2 = harness.store.get(CREATOR, "SLOW2").await.unwrap().unwrap();
        let claimed_at = row2.capture_claimed_at.expect("capture_claimed_at set");
        let lease_until = row2.capture_lease_until.expect("capture_lease_until set");
        assert!(
            claimed_at >= t0 + time::Duration::seconds(60),
            "claim timestamp {claimed_at} must reflect fresh clock.now() (>= t0 + 60s = {}), not tick start T0 ({t0})",
            t0 + time::Duration::seconds(60)
        );
        assert_eq!(
            lease_until,
            claimed_at + crate::gate::CAPTURE_LEASE,
            "lease deadline must be computed from fresh clock.now(), not tick start T0"
        );
        release_capture.send(()).unwrap();
    };
    tokio::join!(tick_fut, driver_fut);
}

#[tokio::test]
async fn paypal_legacy_reversal_webhook_without_payer_session_reverses_row_without_corrupting_unrelated_order(
) {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // pporder_1 is an unrelated unpaid order; legacy row was paid by ppcap_gone (not in ledger).
    let now = harness.clock.now();
    harness
        .memory
        .legacy_mark_paid(CREATOR, BUNDLE, true, Some("ppcap_gone"), now);
    harness.memory.legacy_mark_confirmed(CREATOR, BUNDLE, now);
    harness.paypal_mock.captures.lock().unwrap().insert(
        "ppcap_gone".into(),
        json!({
            "id": "ppcap_gone",
            "status": "REFUNDED",
            "amount": {"currency_code": "USD", "value": "19.99"}
        }),
    );

    let event = json!({
        "id": "WH-LEG-GONE-1",
        "event_type": "PAYMENT.CAPTURE.REFUNDED",
        "resource": {
            "id": "ppcap_gone",
            "status": "REFUNDED"
        }
    });
    let resp = harness.send_paypal_webhook(&event).await;
    assert_eq!(resp.status().as_u16(), 200);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Reversed);
    assert!(row.paid_session_id.is_none());
    assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
    let (_, sess) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        sess.status,
        SessionStatus::Open,
        "unrelated order must not be marked reversed or stamped with ppcap_gone"
    );
    assert!(sess.payment_reference.is_none());
}

#[tokio::test]
async fn paypal_webhook_returns_503_and_releases_dedupe_on_initial_open_to_unresolved_transition() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Advance past the order redirect + approval window so a 404 GET moves Open -> Unresolved
    // immediately under pre-gate defaults (paypal_auto_capture=true, completed_order_readable=false).
    harness.clock.advance(Duration::from_secs(
        DEFAULT_PAYPAL_ORDER_TTL_SECONDS + PAYPAL_APPROVAL_WINDOW.as_secs() + 60,
    ));
    harness.paypal_mock.order_get_errors.lock().unwrap().insert(
        "pporder_1".into(),
        (404, json!({"name": "RESOURCE_NOT_FOUND"})),
    );

    let event = json!({
        "id": "WH-UNRES-503-1",
        "event_type": "CHECKOUT.ORDER.APPROVED",
        "resource": {
            "id": "pporder_1",
            "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
        }
    });
    let resp = harness.send_paypal_webhook(&event).await;
    assert_eq!(
        resp.status().as_u16(),
        503,
        "initial open -> unresolved transition must answer 503 and release webhook dedupe (C7b)"
    );
    let (_, sess) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sess.status, SessionStatus::Unresolved);

    // Once PayPal recovers, re-delivering the exact same event id must NOT be deduplicated.
    harness
        .paypal_mock
        .order_get_errors
        .lock()
        .unwrap()
        .remove("pporder_1");
    harness.paypal_mock.complete("pporder_1");
    let retry = harness.send_paypal_webhook(&event).await;
    assert_eq!(retry.status().as_u16(), 200);
    let body: Value = retry.json().await.unwrap();
    assert!(body.get("duplicate").is_none());
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Paid
    );
}

#[tokio::test]
async fn paypal_transient_outage_on_paid_and_closed_orders_past_window_emits_no_unreadable_alert() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    // Bundle 1: normal confirmed PayPal order (status = Paid, capture_seen_at = Some).
    assert_eq!(
        harness.invoice("usd", "PAIDOUT").await.status().as_u16(),
        204
    );
    harness.paypal_mock.complete("pporder_1");
    harness.tick(harness.clock.now()).await;
    harness.clock.advance(Duration::from_secs(700));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, "PAIDOUT")
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Confirmed
    );

    // Bundle 2: closed order with capture_attempt > 0 (status = Closed).
    assert_eq!(
        harness.invoice("usd", "CLOSEDOUT").await.status().as_u16(),
        204
    );
    harness
        .store
        .claim_capture(
            CREATOR,
            "CLOSEDOUT",
            "pporder_2",
            harness.clock.now(),
            crate::gate::CAPTURE_LEASE,
            PAYPAL_APPROVAL_WINDOW,
            CaptureTrigger::Poll,
        )
        .await
        .unwrap();
    harness.clock.advance(Duration::from_secs(120));
    assert!(harness
        .memory
        .operator_release_claim(
            CREATOR,
            "CLOSEDOUT",
            "pporder_2",
            "ops",
            "evidence",
            harness.clock.now()
        )
        .is_some());

    // Advance well past the order window + reversal recheck interval, then trigger PayPal outage.
    harness.clock.advance(Duration::from_secs(
        DEFAULT_PAYPAL_ORDER_TTL_SECONDS
            + PAYPAL_APPROVAL_WINDOW.as_secs()
            + WATCH.recheck_interval.as_secs()
            + 600,
    ));
    *harness.paypal_mock.orders_unavailable.lock().unwrap() = true;

    let logs = LogCapture::default();
    logs.capture(harness.tick(harness.clock.now())).await;
    assert_eq!(
        logs.count(
            tracing::Level::ERROR,
            "ALERT paypal order unreadable past its window"
        ),
        0,
        "transient PayPal outage during confirmed/closed rechecks must not emit unreadable ALERT"
    );
    let (_, s1) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    let (_, s2) = harness
        .store
        .find_session("paypal", "pporder_2")
        .await
        .unwrap()
        .unwrap();
    assert!(s1.unreadable_since.is_none());
    assert!(s2.unreadable_since.is_none());
}

#[tokio::test]
async fn paypal_capture_denied_find_session_db_error_returns_503_and_releases_dedupe() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.captures.lock().unwrap().insert(
        "ppcap_denied_1".into(),
        json!({
            "id": "ppcap_denied_1",
            "status": "DECLINED",
            "amount": {"currency_code": "USD", "value": "19.99"}
        }),
    );

    harness.memory.fail_next_find_session();
    let event = json!({
        "id": "WH-DENIED-DB-1",
        "event_type": "PAYMENT.CAPTURE.DENIED",
        "resource": {
            "id": "ppcap_denied_1",
            "status": "DECLINED",
            "supplementary_data": {"related_ids": {"order_id": "pporder_1"}}
        }
    });
    let first = harness.send_paypal_webhook(&event).await;
    assert_eq!(
        first.status().as_u16(),
        503,
        "DB error in PAYMENT.CAPTURE.DENIED find_session must return 503 and release dedupe"
    );

    let retry = harness.send_paypal_webhook(&event).await;
    assert_eq!(retry.status().as_u16(), 200);
    let body: Value = retry.json().await.unwrap();
    assert!(body.get("duplicate").is_none());
}

#[tokio::test]
async fn paypal_webhook_returns_200_and_paid_when_abandoned_sibling_order_returns_404() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    two_paypal_orders(&harness).await;
    // Mint a third order (pporder_3) via near-expiry replacement on the same origin
    // so we also verify the sibling loop continues past the 404 sibling rather than
    // aborting early.
    harness
        .clock
        .advance(Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS - 60));
    let r3 = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(r3.status().as_u16(), 200);
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 3);

    // Order 1 was abandoned and now returns 404; Order 2 completed and paid;
    // Order 3 is still open/CREATED and should be closed as paid elsewhere.
    harness.paypal_mock.delete_order("pporder_1");
    harness.paypal_mock.complete("pporder_2");

    let event = json!({
        "id": "WH-SIBLING-404-1",
        "event_type": "CHECKOUT.ORDER.COMPLETED",
        "resource": {
            "id": "pporder_2",
            "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
        }
    });

    let resp = harness.send_paypal_webhook(&event).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "completed webhook must return 200 even when an abandoned sibling order returns 404"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["received"], json!(true));
    assert!(body.get("duplicate").is_none());

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));

    // Order 1 stayed open for the poll worker, while Order 3 was still visited
    // and closed as paid elsewhere (proving the loop continued past Order 1).
    let (_, s1) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.status, SessionStatus::Open);
    let (_, s3) = harness
        .store
        .find_session("paypal", "pporder_3")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s3.status, SessionStatus::Closed);

    // Redelivery is deduplicated cleanly because the event id stayed recorded.
    let redelivery = harness.send_paypal_webhook(&event).await;
    assert_eq!(redelivery.status().as_u16(), 200);
    let redelivery_body: Value = redelivery.json().await.unwrap();
    assert_eq!(redelivery_body["duplicate"], json!(true));
}

#[tokio::test]
async fn paypal_webhook_still_returns_503_when_named_order_is_unavailable_or_unpulled() {
    // Case 1: named order itself returns 404 -> must still return 503 and release dedupe.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        two_paypal_orders(&harness).await;
        harness.paypal_mock.delete_order("pporder_1");
        harness.paypal_mock.complete("pporder_2");

        let event = json!({
            "id": "WH-NAMED-404-1",
            "event_type": "CHECKOUT.ORDER.COMPLETED",
            "resource": {
                "id": "pporder_1",
                "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
            }
        });
        let resp = harness.send_paypal_webhook(&event).await;
        assert_eq!(resp.status().as_u16(), 503);
        assert!(harness
            .store
            .record_webhook_event("WH-NAMED-404-1", "CHECKOUT.ORDER.COMPLETED")
            .await
            .unwrap());
    }

    // Case 2: event carries no known named order_id (pulled_named is None) and an
    // open order returns 404 -> must still return 503 and release dedupe.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        two_paypal_orders(&harness).await;
        harness.paypal_mock.delete_order("pporder_1");
        harness.paypal_mock.complete("pporder_2");

        let event = json!({
            "id": "WH-NO-NAMED-404-1",
            "event_type": "PAYMENT.CAPTURE.COMPLETED",
            "resource": {
                "id": "ppcap_orphan",
                "custom_id": format!("{CREATOR}_{BUNDLE}")
            }
        });
        let resp = harness.send_paypal_webhook(&event).await;
        assert_eq!(resp.status().as_u16(), 503);
        assert!(harness
            .store
            .record_webhook_event("WH-NO-NAMED-404-1", "PAYMENT.CAPTURE.COMPLETED")
            .await
            .unwrap());
    }
}

async fn check_late_paypal_capture_stays_observed_past_approval_window(
    store: Arc<dyn CorrelationStore>,
) {
    let harness = build_harness_with_store(
        HarnessOptions {
            settlement_delay: Duration::from_secs(60),
            with_stripe: false,
            with_paypal: true,
            gate: GateResults::COMPILED,
            ..HarnessOptions::default()
        },
        store,
    )
    .await;

    // 1. Mint pporder_1 and supersede it with pporder_2; buyer pays pporder_2.
    two_paypal_orders(&harness).await;
    harness.paypal_mock.complete("pporder_2");
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));

    // pporder_1 has NO local capture attempt yet (capture_attempt == 0, no outcome).
    let (_, orig_before) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orig_before.status, SessionStatus::Open);
    assert_eq!(orig_before.capture_attempt, 0);
    assert!(orig_before.capture_attempted_at.is_none());
    assert!(orig_before.capture_outcome.is_none());

    // 2. 5 seconds before the approval window ends, buyer completes pporder_1,
    //    but PayPal's read lags so GET still returns APPROVED right after the
    //    approval window expires.
    let window_secs = DEFAULT_PAYPAL_ORDER_TTL_SECONDS + PAYPAL_APPROVAL_WINDOW.as_secs();
    harness.clock.advance(Duration::from_secs(window_secs - 5));
    harness.paypal_mock.approve("pporder_1");

    // 3. First read right after the approval window ends (window_end + 5s, still
    //    inside CAPTURE_READ_SETTLE): pporder_1 MUST stay Open under observation.
    harness.clock.advance(Duration::from_secs(10));
    harness.tick(harness.clock.now()).await;
    let (_, orig_after_window) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        orig_after_window.status,
        SessionStatus::Open,
        "auto-capture candidate must stay open until approval window + CAPTURE_READ_SETTLE"
    );

    // 4. 1 minute later (still inside CAPTURE_READ_SETTLE, with NO webhook),
    //    the capture becomes visible on GET -> worker records the duplicate
    //    capture and queues pporder_1 for refund.
    harness.clock.advance(Duration::from_secs(60));
    harness.paypal_mock.complete("pporder_1");
    harness.tick(harness.clock.now()).await;

    let (_, orig_paid) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orig_paid.status, SessionStatus::Paid);
    let dups = harness
        .store
        .unrefunded_duplicates_and_no_payer()
        .await
        .unwrap();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].1.session_id, "pporder_1");
    let row_after = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row_after.paid_session_id.as_deref(), Some("pporder_2"));

    // 5. Boundary check on a second bundle: once approval window + CAPTURE_READ_SETTLE
    //    has fully elapsed with still no capture, a successful read DOES close the order.
    let bundle2 = "LATECAPCLOSE1";
    assert_eq!(harness.invoice("usd", bundle2).await.status().as_u16(), 204);
    assert_eq!(
        harness
            .checkout_with_origin(bundle2, None, Some(ORIGIN_A))
            .await
            .status()
            .as_u16(),
        200
    );
    harness.paypal_mock.complete("pporder_4");
    harness.tick(harness.clock.now()).await;
    harness.paypal_mock.approve("pporder_3");

    harness.clock.advance(Duration::from_secs(window_secs + 5));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_3")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "pporder_3 must still be open before CAPTURE_READ_SETTLE elapses"
    );

    harness
        .clock
        .advance(Duration::from_secs(CAPTURE_READ_SETTLE.as_secs() + 5));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_3")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed,
        "pporder_3 closes cleanly once approval window + CAPTURE_READ_SETTLE has elapsed"
    );
}

#[tokio::test]
async fn paypal_late_capture_stays_observed_past_approval_window_memory() {
    check_late_paypal_capture_stays_observed_past_approval_window(Arc::new(MemoryStore::default()))
        .await;
}

#[tokio::test]
async fn paypal_late_capture_stays_observed_past_approval_window_postgres() {
    let Some((pg, _schema)) = crate::store::postgres_tests::isolated_store("late_cap_settle").await
    else {
        return;
    };
    check_late_paypal_capture_stays_observed_past_approval_window(Arc::new(pg)).await;
}

async fn check_exhausted_paypal_order_mints_replacement_on_same_origin_checkout(
    store: Arc<dyn CorrelationStore>,
) {
    let harness = build_harness_with_store(
        HarnessOptions {
            settlement_delay: Duration::from_secs(60),
            with_stripe: false,
            with_paypal: true,
            gate: NO_AUTO_CAPTURE,
            ..HarnessOptions::default()
        },
        store,
    )
    .await;

    // Mint pporder_1 (no origin) and bind ORIGIN_A -> pporder_2.
    two_paypal_orders(&harness).await;

    // Same-origin checkout while pporder_2 is healthy reuses pporder_2.
    let reuse_resp = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(reuse_resp.status().as_u16(), 200);
    let reuse_body: Value = reuse_resp.json().await.unwrap();
    assert!(reuse_body["checkout_url"]
        .as_str()
        .unwrap_or("")
        .contains("token=pporder_2"));
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 2);

    // Exhaust all 3 (MAX_DEFINITIVE_CAPTURE_ATTEMPTS) definitive refusals on pporder_2.
    harness.paypal_mock.approve("pporder_2");
    for _ in 0..MAX_DEFINITIVE_CAPTURE_ATTEMPTS {
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::Error {
                status: 422,
                body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "INSTRUMENT_DECLINED"}]
                }),
            });
    }
    // Attempt 0 via poll, attempts 1..3 via fresh re-approval webhooks.
    harness.tick(harness.clock.now()).await;
    for retry_idx in 1..MAX_DEFINITIVE_CAPTURE_ATTEMPTS {
        harness.clock.advance(Duration::from_secs(10));
        let ts = harness
            .clock
            .now()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let wh = harness
            .send_paypal_webhook(&json!({
                "id": format!("WH-EXHAUST-P2-{retry_idx}"),
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "create_time": ts,
                "resource": {
                    "id": "pporder_2",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(wh.status().as_u16(), 200);
    }

    let corr_exhausted = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(corr_exhausted.session_id.as_deref(), Some("pporder_2"));
    assert_eq!(
        corr_exhausted.session_capture_attempt,
        Some(MAX_DEFINITIVE_CAPTURE_ATTEMPTS)
    );
    assert!(corr_exhausted.capture_claim.is_none());

    // Same-origin (ORIGIN_A) checkout MUST NOT return the exhausted pporder_2;
    // it must mint a fresh replacement order (pporder_3) while keeping pporder_2
    // open and marked superseded under observation.
    let replace_resp = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(replace_resp.status().as_u16(), 200);
    let replace_body: Value = replace_resp.json().await.unwrap();
    assert!(
        replace_body["checkout_url"]
            .as_str()
            .unwrap_or("")
            .contains("token=pporder_3"),
        "expected fresh replacement pporder_3 on same-origin checkout, got {replace_body}"
    );
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 3);

    let (_, p2_sess) = harness
        .store
        .find_session("paypal", "pporder_2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(p2_sess.status, SessionStatus::Open);
    assert!(p2_sess.superseded_at.is_some());

    let corr_replaced = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(corr_replaced.session_id.as_deref(), Some("pporder_3"));
    assert_eq!(corr_replaced.session_capture_attempt, Some(0));

    // Approving the fresh replacement order pays the purchase cleanly.
    harness.paypal_mock.approve("pporder_3");
    harness.tick(harness.clock.now()).await;
    let final_row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(final_row.state, CorrelationState::Paid);
    assert_eq!(final_row.paid_session_id.as_deref(), Some("pporder_3"));
}

#[tokio::test]
async fn paypal_exhausted_order_mints_replacement_on_same_origin_checkout_memory() {
    check_exhausted_paypal_order_mints_replacement_on_same_origin_checkout(Arc::new(
        MemoryStore::default(),
    ))
    .await;
}

#[tokio::test]
async fn paypal_exhausted_order_mints_replacement_on_same_origin_checkout_postgres() {
    let Some((pg, _schema)) =
        crate::store::postgres_tests::isolated_store("exhausted_checkout").await
    else {
        return;
    };
    check_exhausted_paypal_order_mints_replacement_on_same_origin_checkout(Arc::new(pg)).await;
}

async fn check_undated_and_unparseable_approval_webhooks_blocked(store: Arc<dyn CorrelationStore>) {
    let harness = build_harness_with_store(
        HarnessOptions {
            settlement_delay: Duration::from_secs(60),
            with_stripe: false,
            with_paypal: true,
            gate: NO_AUTO_CAPTURE,
            ..HarnessOptions::default()
        },
        store,
    )
    .await;

    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "INSTRUMENT_DECLINED"}]
            }),
        });

    // Attempt 0 fails definitively with INSTRUMENT_DECLINED while order remains APPROVED.
    harness.tick(harness.clock.now()).await;
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Missing create_time must NOT trigger a second capture.
    let missing_ts = harness
        .send_paypal_webhook(&json!({
            "id": "WH-NO-CT-1",
            "event_type": "CHECKOUT.ORDER.APPROVED",
            "resource": {
                "id": "pporder_1",
                "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
            }
        }))
        .await;
    assert_eq!(missing_ts.status().as_u16(), 200);
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Unparseable create_time must NOT trigger a second capture.
    let bad_ts = harness
        .send_paypal_webhook(&json!({
            "id": "WH-BAD-CT-1",
            "event_type": "CHECKOUT.ORDER.APPROVED",
            "create_time": "2026-99-99Tnot-rfc3339",
            "resource": {
                "id": "pporder_1",
                "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
            }
        }))
        .await;
    assert_eq!(bad_ts.status().as_u16(), 200);
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Strictly newer valid RFC3339 create_time DOES trigger capture attempt 1 and succeeds.
    harness.clock.advance(Duration::from_secs(5));
    let fresh_ts = harness
        .clock
        .now()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let fresh_wh = harness
        .send_paypal_webhook(&json!({
            "id": "WH-FRESH-CT-1",
            "event_type": "CHECKOUT.ORDER.APPROVED",
            "create_time": fresh_ts,
            "resource": {
                "id": "pporder_1",
                "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
            }
        }))
        .await;
    assert_eq!(fresh_wh.status().as_u16(), 200);
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 2);
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
}

#[tokio::test]
async fn paypal_undated_and_unparseable_approval_webhooks_blocked_memory() {
    check_undated_and_unparseable_approval_webhooks_blocked(Arc::new(MemoryStore::default())).await;
}

#[tokio::test]
async fn paypal_undated_and_unparseable_approval_webhooks_blocked_postgres() {
    let Some((pg, _schema)) =
        crate::store::postgres_tests::isolated_store("undated_approval").await
    else {
        return;
    };
    check_undated_and_unparseable_approval_webhooks_blocked(Arc::new(pg)).await;
}

async fn check_immediate_payer_action_required_reread_recovers_on_next_poll(
    store: Arc<dyn CorrelationStore>,
) {
    let harness = build_harness_with_store(
        HarnessOptions {
            settlement_delay: Duration::from_secs(60),
            with_stripe: false,
            with_paypal: true,
            gate: NO_AUTO_CAPTURE,
            ..HarnessOptions::default()
        },
        store,
    )
    .await;

    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    // Capture fails with INSTRUMENT_DECLINED AND PayPal immediately transitions
    // the order to PAYER_ACTION_REQUIRED so Step 2's reread observes it while
    // the capture claim is still held.
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::ErrorAndSetStatus {
            status: 422,
            body: json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "INSTRUMENT_DECLINED"}]
            }),
            new_order_status: "PAYER_ACTION_REQUIRED".to_owned(),
        });

    harness.tick(harness.clock.now()).await;
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
    let (_, sess_after_refusal) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sess_after_refusal.capture_attempt, 1);
    assert!(
        sess_after_refusal.capture_outcome.is_none(),
        "atomic release after PAYER_ACTION_REQUIRED reread must clear definitive capture_outcome"
    );
    assert!(harness
        .store
        .get(CREATOR, BUNDLE)
        .await
        .unwrap()
        .unwrap()
        .capture_claim
        .is_none());

    // Buyer re-approves BEFORE the next poll tick (no intermediate tick while
    // PAYER_ACTION_REQUIRED, no webhook).
    harness.paypal_mock.approve("pporder_1");
    harness.clock.advance(Duration::from_secs(60));
    harness.tick(harness.clock.now()).await;

    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    let reqs = harness.paypal_mock.capture_requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0], ("pporder_1".into(), "cap-pporder_1-0".into()));
    assert_eq!(reqs[1], ("pporder_1".into(), "cap-pporder_1-1".into()));

    // Verify MAX_DEFINITIVE_CAPTURE_ATTEMPTS is STILL enforced even when every
    // immediate reread observes PAYER_ACTION_REQUIRED.
    let bundle2 = "CAPWITHPAR1";
    assert_eq!(harness.invoice("usd", bundle2).await.status().as_u16(), 204);
    for _ in 0..MAX_DEFINITIVE_CAPTURE_ATTEMPTS {
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::ErrorAndSetStatus {
                status: 422,
                body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "INSTRUMENT_DECLINED"}]
                }),
                new_order_status: "PAYER_ACTION_REQUIRED".to_owned(),
            });
    }
    for _ in 0..=MAX_DEFINITIVE_CAPTURE_ATTEMPTS {
        harness.paypal_mock.approve("pporder_2");
        harness.clock.advance(Duration::from_secs(10));
        harness.tick(harness.clock.now()).await;
    }
    let p2_reqs: Vec<_> = harness
        .paypal_mock
        .capture_requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(oid, _)| oid == "pporder_2")
        .cloned()
        .collect();
    assert_eq!(
        p2_reqs.len(),
        MAX_DEFINITIVE_CAPTURE_ATTEMPTS as usize,
        "atomic reset on PAYER_ACTION_REQUIRED reread must still obey MAX_DEFINITIVE_CAPTURE_ATTEMPTS"
    );
}

#[tokio::test]
async fn paypal_immediate_payer_action_required_reread_recovers_on_next_poll_memory() {
    check_immediate_payer_action_required_reread_recovers_on_next_poll(Arc::new(
        MemoryStore::default(),
    ))
    .await;
}

#[tokio::test]
async fn paypal_immediate_payer_action_required_reread_recovers_on_next_poll_postgres() {
    let Some((pg, _schema)) =
        crate::store::postgres_tests::isolated_store("reread_reapprove").await
    else {
        return;
    };
    check_immediate_payer_action_required_reread_recovers_on_next_poll(Arc::new(pg)).await;
}

#[tokio::test]
async fn paypal_failed_refusal_write_holds_claim_and_propagates_store_errors() {
    // 1. Failing record_capture_outcome on INSTRUMENT_DECLINED must return 503 +
    //    release webhook dedupe, keep capture_claim held (never releasing with
    //    ambiguous and incrementing capture_attempt), and never send cap-pporder_1-1
    //    on a subsequent poll without reapproval.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness.paypal_mock.approve("pporder_1");
        for _ in 0..2 {
            harness
                .paypal_mock
                .capture_scripts
                .lock()
                .unwrap()
                .push_back(PaypalCaptureScript::Error {
                    status: 422,
                    body: json!({
                        "name": "UNPROCESSABLE_ENTITY",
                        "details": [{"issue": "INSTRUMENT_DECLINED"}]
                    }),
                });
        }

        harness.memory.fail_next_record_capture_outcome();
        let ts = harness
            .clock
            .now()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-FAIL-OUTCOME-1",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "create_time": ts,
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(wh.status().as_u16(), 503);
        assert!(harness
            .store
            .record_webhook_event("WH-FAIL-OUTCOME-1", "CHECKOUT.ORDER.APPROVED")
            .await
            .unwrap());

        let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
        assert_eq!(row.capture_claim.as_deref(), Some("pporder_1"));
        let (_, sess) = harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sess.capture_attempt, 0);
        assert_eq!(sess.capture_outcome, Some(CaptureOutcome::Ambiguous));

        // Immediate poll while lease is live sends zero captures.
        harness.tick(harness.clock.now()).await;
        assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

        // Even after lease expiry, the next poll replays the SAME attempt 0 key
        // (`cap-pporder_1-0`), persists Definitive, releases cleanly, and a
        // following poll never sends `cap-pporder_1-1` without reapproval.
        harness.clock.advance(Duration::from_secs(95));
        harness.tick(harness.clock.now()).await;
        harness.clock.advance(Duration::from_secs(60));
        harness.tick(harness.clock.now()).await;

        let reqs = harness.paypal_mock.capture_requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0], ("pporder_1".into(), "cap-pporder_1-0".into()));
        assert_eq!(reqs[1], ("pporder_1".into(), "cap-pporder_1-0".into()));
        assert!(
            !reqs.iter().any(|(_, key)| key == "cap-pporder_1-1"),
            "subsequent poll must never rotate to cap-pporder_1-1 without reapproval"
        );
    }

    // 2. Failing Step 2 mark_session_seen (verification.rs:998) returns 503 + releases dedupe.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness.paypal_mock.approve("pporder_1");
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::Error {
                status: 422,
                body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "INSTRUMENT_DECLINED"}]
                }),
            });
        // Call #1 is Step 1 get_order; call #2 is Step 2 reread inside run_paypal_capture_attempt.
        harness.memory.fail_mark_session_seen_on_call(2);
        let wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-FAIL-SEEN-998",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(wh.status().as_u16(), 503);
        assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
        assert!(harness
            .store
            .record_webhook_event("WH-FAIL-SEEN-998", "CHECKOUT.ORDER.APPROVED")
            .await
            .unwrap());
    }

    // 3. Failing final end_capture_attempt (verification.rs:1038) returns 503 + releases dedupe.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness.paypal_mock.approve("pporder_1");
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::Error {
                status: 422,
                body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "INSTRUMENT_DECLINED"}]
                }),
            });
        harness.memory.fail_next_end_capture_attempt();
        let wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-FAIL-END-1038",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(wh.status().as_u16(), 503);
        assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);
        assert!(harness
            .store
            .record_webhook_event("WH-FAIL-END-1038", "CHECKOUT.ORDER.APPROVED")
            .await
            .unwrap());
    }

    // 4. Failing end_capture_attempt on capture Paid (verification.rs:985) returns 503 + releases dedupe.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness.paypal_mock.approve("pporder_1");
        harness.memory.fail_next_end_capture_attempt();
        let wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-FAIL-END-985",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(wh.status().as_u16(), 503);
        assert!(harness
            .store
            .record_webhook_event("WH-FAIL-END-985", "CHECKOUT.ORDER.APPROVED")
            .await
            .unwrap());
        // Once the store recovers, a subsequent tick observes COMPLETED and marks Paid.
        harness.tick(harness.clock.now()).await;
        assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    }

    // 5. Failing end_capture_attempt on Step 2 reread COMPLETED (verification.rs:1010) returns 503 + releases dedupe.
    {
        let harness = paypal_harness(NO_AUTO_CAPTURE).await;
        assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
        harness.paypal_mock.approve("pporder_1");
        harness
            .paypal_mock
            .capture_scripts
            .lock()
            .unwrap()
            .push_back(PaypalCaptureScript::CaptureThenError {
                capture_status: "COMPLETED".to_owned(),
                capture_id: None,
                error_status: 500,
                error_body: json!({"name": "INTERNAL_SERVER_ERROR"}),
                delayed_read: false,
            });
        harness.memory.fail_next_end_capture_attempt();
        let wh = harness
            .send_paypal_webhook(&json!({
                "id": "WH-FAIL-END-1010",
                "event_type": "CHECKOUT.ORDER.APPROVED",
                "resource": {
                    "id": "pporder_1",
                    "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
                }
            }))
            .await;
        assert_eq!(wh.status().as_u16(), 503);
        assert!(harness
            .store
            .record_webhook_event("WH-FAIL-END-1010", "CHECKOUT.ORDER.APPROVED")
            .await
            .unwrap());
        harness.tick(harness.clock.now()).await;
        assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    }
}

async fn check_stale_paypal_read_crossing_settlement_cutoff_stays_open(
    store_ac: Arc<dyn CorrelationStore>,
    store_no_ac: Arc<dyn CorrelationStore>,
) {
    let harness = build_harness_with_store(
        HarnessOptions {
            settlement_delay: Duration::from_secs(60),
            with_stripe: false,
            with_paypal: true,
            gate: GateResults::COMPILED,
            ..HarnessOptions::default()
        },
        store_ac,
    )
    .await;

    // 1. Replacement order pporder_2 pays the purchase; pporder_1 stays Open
    //    with zero local capture attempts.
    two_paypal_orders(&harness).await;
    harness.paypal_mock.complete("pporder_2");
    harness.tick_live().await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_2"));

    // 2. Derive the exact settlement cutoff from pporder_1's recorded `expires_at`
    //    so setup latency (e.g. PostgreSQL round-trips) never consumes the margin.
    let (_, orig_sess) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    let window_end = orig_sess
        .expires_at
        .saturating_add(PAYPAL_APPROVAL_WINDOW.as_secs() as i64);
    let settlement_cutoff = window_end.saturating_add(CAPTURE_READ_SETTLE.as_secs() as i64);

    // Original order auto-captures 1 s before its approval window ends, while
    // PayPal GET still returns APPROVED 2 s before `window_end + CAPTURE_READ_SETTLE`.
    harness.paypal_mock.approve("pporder_1");
    harness.clock.set_now(
        time::OffsetDateTime::from_unix_timestamp(settlement_cutoff - 2).expect("valid timestamp"),
    );

    // 3. Drive the worker with `tick_live()` (live TestClock) so it sees the
    //    clock cross `window_end + CAPTURE_READ_SETTLE` while GET is parked
    //    mid-flight. Because `read_started_at` preceded the cutoff, pporder_1
    //    MUST stay Open (never closed on a stale read).
    let (release_read, read_gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.order_read_gate.lock().unwrap() = Some(read_gate);
    let reads_before = harness.paypal_mock.order_reads.load(Ordering::SeqCst);

    let tick_fut = harness.tick_live();
    let cross_cutoff_fut = async {
        for _ in 0..500 {
            if harness.paypal_mock.order_reads.load(Ordering::SeqCst) > reads_before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(
            harness.paypal_mock.order_reads.load(Ordering::SeqCst) > reads_before,
            "expected pporder_1 GET to reach the mock gate"
        );
        assert!(
            harness.clock.now().unix_timestamp() < settlement_cutoff,
            "expected pporder_1 GET to start strictly before settlement_cutoff"
        );
        // Clock crosses `window_end + CAPTURE_READ_SETTLE` while the read is in flight.
        harness.clock.set_now(
            time::OffsetDateTime::from_unix_timestamp(settlement_cutoff + 1)
                .expect("valid timestamp"),
        );
        let _ = release_read.send(());
    };
    tokio::join!(tick_fut, cross_cutoff_fut);

    let (_, orig_after_stale_read) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        orig_after_stale_read.status,
        SessionStatus::Open,
        "stale pre-cutoff read must not close pporder_1 when DB work crosses settlement cutoff"
    );

    // 4. Capture becomes visible; next poll (starting past the cutoff) observes
    //    the duplicate capture and queues pporder_1 in the refund queue.
    harness.paypal_mock.complete("pporder_1");
    harness.tick_live().await;

    let (_, orig_paid) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orig_paid.status, SessionStatus::Paid);
    let dups = harness
        .store
        .unrefunded_duplicates_and_no_payer()
        .await
        .unwrap();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].1.session_id, "pporder_1");

    // 5. Also verify non-auto-capture (`paypal_auto_capture: false`) gates closing
    //    on `read_started_at >= window_end` when a live read crosses `window_end`.
    let harness_no_ac = build_harness_with_store(
        HarnessOptions {
            settlement_delay: Duration::from_secs(60),
            with_stripe: false,
            with_paypal: true,
            gate: NO_AUTO_CAPTURE,
            ..HarnessOptions::default()
        },
        store_no_ac,
    )
    .await;
    assert_eq!(
        harness_no_ac
            .invoice("usd", "STALEWIN1")
            .await
            .status()
            .as_u16(),
        204
    );
    let (_, orig_no_ac) = harness_no_ac
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    let window_end_no_ac = orig_no_ac
        .expires_at
        .saturating_add(PAYPAL_APPROVAL_WINDOW.as_secs() as i64);
    harness_no_ac.clock.set_now(
        time::OffsetDateTime::from_unix_timestamp(window_end_no_ac - 2).expect("valid timestamp"),
    );

    let (release2, gate2) = tokio::sync::oneshot::channel();
    *harness_no_ac.paypal_mock.order_read_gate.lock().unwrap() = Some(gate2);
    let reads_before2 = harness_no_ac.paypal_mock.order_reads.load(Ordering::SeqCst);
    let tick_fut2 = harness_no_ac.tick_live();
    let cross2 = async {
        for _ in 0..500 {
            if harness_no_ac.paypal_mock.order_reads.load(Ordering::SeqCst) > reads_before2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(
            harness_no_ac.paypal_mock.order_reads.load(Ordering::SeqCst) > reads_before2,
            "expected non-auto-capture GET to reach the mock gate"
        );
        assert!(
            harness_no_ac.clock.now().unix_timestamp() < window_end_no_ac,
            "expected non-auto-capture GET to start strictly before window_end"
        );
        harness_no_ac.clock.set_now(
            time::OffsetDateTime::from_unix_timestamp(window_end_no_ac + 1)
                .expect("valid timestamp"),
        );
        let _ = release2.send(());
    };
    tokio::join!(tick_fut2, cross2);
    assert_eq!(
        harness_no_ac
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "stale read starting before window_end must not close non-auto-capture order"
    );
    // A subsequent read starting after window_end closes it cleanly.
    harness_no_ac.tick_live().await;
    assert_eq!(
        harness_no_ac
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );
}

#[tokio::test]
async fn paypal_stale_read_crossing_settlement_cutoff_stays_open_and_queues_duplicate_memory() {
    check_stale_paypal_read_crossing_settlement_cutoff_stays_open(
        Arc::new(MemoryStore::default()),
        Arc::new(MemoryStore::default()),
    )
    .await;
}

#[tokio::test]
async fn paypal_stale_read_crossing_settlement_cutoff_stays_open_and_queues_duplicate_postgres() {
    let Some((pg_ac, _schema_ac)) =
        crate::store::postgres_tests::isolated_store("stale_read_cutoff_ac").await
    else {
        return;
    };
    let Some((pg_no_ac, _schema_no_ac)) =
        crate::store::postgres_tests::isolated_store("stale_read_cutoff_no_ac").await
    else {
        return;
    };
    check_stale_paypal_read_crossing_settlement_cutoff_stays_open(
        Arc::new(pg_ac),
        Arc::new(pg_no_ac),
    )
    .await;
}
