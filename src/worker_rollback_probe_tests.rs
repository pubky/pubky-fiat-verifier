//! Worker legacy-repair, rollback-check, and FV-3 claim-probe tests (design §7, §8).

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;

use crate::gate::{
    GateResults, CAPTURE_READ_SETTLE, DEFAULT_PAYPAL_ORDER_TTL_SECONDS, PAYPAL_APPROVAL_WINDOW,
    WEBHOOK_REDELIVERY_HORIZON,
};
use crate::http_tests::{
    build_harness, Harness, HarnessOptions, LogCapture, PaypalCaptureScript, BUNDLE, CREATOR,
    ORIGIN_A, ORIGIN_B,
};
use crate::rollback::run_rollback_check;
use crate::store::{
    CaptureTrigger, CorrelationState, NewCorrelation, SessionObservation, SessionStatus,
};

const NO_AUTO_CAPTURE: GateResults = GateResults {
    paypal_auto_capture: false,
    decline_final: false,
    completed_order_readable: false,
    terminal_rule_enabled: false,
    redelivery_horizon: false,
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

async fn dual_harness(gate: GateResults) -> Harness {
    build_harness(HarnessOptions {
        settlement_delay: Duration::from_secs(60),
        with_stripe: true,
        with_paypal: true,
        gate,
        ..HarnessOptions::default()
    })
    .await
}

#[tokio::test]
async fn worker_adopts_polls_superseded_sessions_and_promotes_by_the_paying_session() {
    let harness = dual_harness(GateResults::COMPILED).await;
    let t0 = harness.clock.now();
    let exp = t0.unix_timestamp() + 3600;

    // 1) Bundle A: ledgerless current Stripe session (pre-ledger row).
    harness
        .store
        .insert_new(NewCorrelation {
            creator: CREATOR.into(),
            bundle_id: "adopt_a".into(),
            lock_resource: "/pub/test/adopt_a".into(),
            reader: "reader1".into(),
            asset: "usd".into(),
            amount_minor: 1999,
        })
        .await
        .unwrap();
    harness.memory.set_legacy_session_without_ledger(
        CREATOR,
        "adopt_a",
        Some("stripe"),
        "cs_adopt_1",
        "https://checkout.stripe.test/cs_adopt_1",
        exp,
        0,
        Some(ORIGIN_A),
    );
    harness.stripe_mock.sessions.lock().unwrap().insert(
        "cs_adopt_1".into(),
        json!({
            "id": "cs_adopt_1",
            "status": "open",
            "payment_status": "unpaid",
            "amount_total": 1999,
            "currency": "usd",
            "client_reference_id": format!("{CREATOR}_adopt_a"),
            "expires_at": exp,
            "url": "https://checkout.stripe.test/cs_adopt_1",
        }),
    );
    harness.stripe_mock.set_payment_status("cs_adopt_1", "paid");

    // 2) Bundle B: two PayPal orders (pporder_1 superseded, pporder_2 current unpaid).
    harness
        .store
        .insert_new(NewCorrelation {
            creator: CREATOR.into(),
            bundle_id: BUNDLE.into(),
            lock_resource: "/pub/test/adopt_b".into(),
            reader: "reader1".into(),
            asset: "usd".into(),
            amount_minor: 1999,
        })
        .await
        .unwrap();
    let r1 = harness
        .checkout_with_origin(BUNDLE, Some("paypal"), None)
        .await;
    assert_eq!(r1.status().as_u16(), 200);
    let r2 = harness
        .checkout_with_origin(BUNDLE, Some("paypal"), Some(ORIGIN_A))
        .await;
    assert_eq!(r2.status().as_u16(), 200);
    harness.paypal_mock.complete("pporder_1");

    // Tick 1: adopts cs_adopt_1, polls superseded pporder_1, marks both Paid.
    harness.tick(t0).await;
    let row_a = harness
        .store
        .get(CREATOR, "adopt_a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row_a.state, CorrelationState::Paid);
    assert_eq!(row_a.paid_session_id.as_deref(), Some("cs_adopt_1"));

    let row_b = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row_b.state, CorrelationState::Paid);
    assert_eq!(row_b.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(row_b.session_id.as_deref(), Some("pporder_1"));

    // Even if cached session_id pointed elsewhere, promotion rechecks the paying session.
    harness
        .memory
        .set_cached_session_id(CREATOR, BUNDLE, "pporder_2");
    harness.clock.advance(Duration::from_secs(700));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness
            .store
            .get(CREATOR, "adopt_a")
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Confirmed
    );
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
async fn legacy_writes_after_boot_are_recorded_not_duplicated() {
    let harness = dual_harness(GateResults::COMPILED).await;
    let t0 = harness.clock.now();
    let exp = t0.unix_timestamp() + 3600;

    harness
        .store
        .insert_new(NewCorrelation {
            creator: CREATOR.into(),
            bundle_id: BUNDLE.into(),
            lock_resource: "/pub/test/legacy_write".into(),
            reader: "reader1".into(),
            asset: "usd".into(),
            amount_minor: 1999,
        })
        .await
        .unwrap();
    harness.memory.set_legacy_session_without_ledger(
        CREATOR,
        BUNDLE,
        Some("stripe"),
        "cs_legacy_1",
        "https://checkout.stripe.test/cs_legacy_1",
        exp,
        0,
        Some(ORIGIN_A),
    );
    harness
        .memory
        .legacy_mark_paid(CREATOR, BUNDLE, true, Some("pi_cs_legacy_1"), t0);
    harness.stripe_mock.sessions.lock().unwrap().insert(
        "cs_legacy_1".into(),
        json!({
            "id": "cs_legacy_1",
            "status": "open",
            "payment_status": "unpaid",
            "amount_total": 1999,
            "currency": "usd",
            "client_reference_id": format!("{CREATOR}_{BUNDLE}"),
            "expires_at": exp,
            "url": "https://checkout.stripe.test/cs_legacy_1",
        }),
    );
    harness
        .stripe_mock
        .set_payment_status("cs_legacy_1", "paid");

    let logs = LogCapture::default();
    logs.capture(harness.tick(t0)).await;

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.paid_session_id.as_deref(), Some("cs_legacy_1"));
    assert_eq!(
        logs.count(tracing::Level::ERROR, "ALERT duplicate fiat payment"),
        0,
        "legacy write with matching payment_intent must be Recorded, not alerted as duplicate"
    );
    assert_eq!(
        logs.count(
            tracing::Level::ERROR,
            "ALERT second fiat payment on a legacy row"
        ),
        0
    );
}

#[tokio::test]
async fn post_rollback_race_row_is_repaired_to_the_session_that_paid() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let r2 = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_B))
        .await;
    assert_eq!(r2.status().as_u16(), 200);

    // Rolled-back pre-ledger code observed payment on superseded pporder_1 (ppcap_pporder_1)
    // and wrote state=Paid, payment_intent=ppcap_pporder_1, paid_session_id=NULL while
    // correlations.session_id still points to unpaid pporder_2.
    harness.paypal_mock.complete("pporder_1");
    harness.memory.legacy_mark_paid(
        CREATOR,
        BUNDLE,
        true,
        Some("ppcap_pporder_1"),
        harness.clock.now(),
    );

    let row_before = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row_before.session_id.as_deref(), Some("pporder_2"));
    assert!(row_before.paid_session_id.is_none());

    harness.tick(harness.clock.now()).await;

    let row_after = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row_after.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(
        row_after.session_id.as_deref(),
        Some("pporder_1"),
        "served session_id must be repaired to the session that actually paid"
    );
}

#[tokio::test]
async fn legacy_repair_step_pulls_non_open_ledger_sessions() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let r2 = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_B))
        .await;
    assert_eq!(r2.status().as_u16(), 200);

    // Close pporder_1 in the ledger, then simulate legacy rollback marking row Paid by ppcap_pporder_1.
    harness
        .store
        .close_session(CREATOR, BUNDLE, "paypal", "pporder_1", harness.clock.now())
        .await
        .unwrap();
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
    harness.memory.legacy_mark_paid(
        CREATOR,
        BUNDLE,
        true,
        Some("ppcap_pporder_1"),
        harness.clock.now(),
    );

    // Worker step 2 (`legacy_rows_awaiting_repair`) must pull non-open sessions too and repair!
    harness.tick(harness.clock.now()).await;
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.paid_session_id.as_deref(), Some("pporder_1"));
    assert_eq!(row.session_id.as_deref(), Some("pporder_1"));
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
}

#[tokio::test]
async fn payment_on_a_legacy_row_reversed_before_any_payment_is_alerted_for_refund() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Simulate legacy pre-ledger row reversed before any payment was recorded
    // (state = Reversed, paid_session_id = NULL, payment_intent = NULL).
    harness
        .memory
        .legacy_mark_reversed(CREATOR, BUNDLE, harness.clock.now());

    // Later, pporder_1 completes anyway.
    harness.paypal_mock.complete("pporder_1");
    let logs = LogCapture::default();
    logs.capture(harness.tick(harness.clock.now())).await;

    assert_eq!(
        logs.count(
            tracing::Level::ERROR,
            "ALERT fiat payment on a purchase reversed before any payment was recorded; refund it in the processor dashboard"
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
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Reversed);
    assert!(row.paid_session_id.is_none());
    let dups = harness
        .store
        .unrefunded_duplicates_and_no_payer()
        .await
        .unwrap();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].1.session_id, "pporder_1");
}

#[tokio::test]
async fn rollback_check_selects_the_query_form_from_the_gate_results() {
    let harness = paypal_harness(NO_AUTO_CAPTURE).await;
    let t0 = harness.clock.now();
    let old = t0 - WEBHOOK_REDELIVERY_HORIZON - Duration::from_secs(3600);
    let exp = t0.unix_timestamp() - 86_400; // well past window + settle

    // Seed two non-paying PayPal orders:
    //  - pp_decl_old: capture_seen_at + captures_final_at older than 7d, NOT refunded (declined).
    //  - pp_ref_old: capture_seen_at + captures_final_at + captures_refunded_at older than 7d.
    for (bundle, oid, refunded) in [
        ("rb_decl", "pp_decl_old", false),
        ("rb_ref", "pp_ref_old", true),
    ] {
        harness
            .store
            .insert_new(NewCorrelation {
                creator: CREATOR.into(),
                bundle_id: bundle.into(),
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
                bundle,
                "paypal",
                oid,
                "https://www.sandbox.paypal.com/checkoutnow",
                exp,
                0,
                Some(ORIGIN_A),
                old,
            )
            .await
            .unwrap();
        harness
            .store
            .mark_session_seen(
                "paypal",
                oid,
                SessionObservation {
                    capture_seen: Some(old),
                    captures_final: Some(Some(old)),
                    captures_refunded: if refunded { Some(Some(old)) } else { None },
                    rechecked_at: Some(old),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        harness.paypal_mock.orders.lock().unwrap().insert(
            oid.into(),
            json!({
                "id": oid,
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": format!("{CREATOR}_{bundle}"),
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": format!("cap_{oid}"),
                        "status": if refunded { "REFUNDED" } else { "DECLINED" },
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
    }

    let paypal = harness.processors.paypal.as_deref();

    // Form 1 (E10=false, E19=false): BOTH orders block rollback!
    let r1 = run_rollback_check(&harness.store, paypal, NO_AUTO_CAPTURE, t0)
        .await
        .unwrap();
    assert!(!r1.is_clean());
    let ids1: Vec<_> = r1
        .blocking_captures
        .iter()
        .map(|b| b.session_id.as_str())
        .collect();
    assert!(ids1.contains(&"pp_decl_old"));
    assert!(ids1.contains(&"pp_ref_old"));

    // Form 2 (E10=false, E19=true): pp_ref_old clears, pp_decl_old STILL blocks!
    let gate_e19 = GateResults {
        redelivery_horizon: true,
        ..NO_AUTO_CAPTURE
    };
    let r2 = run_rollback_check(&harness.store, paypal, gate_e19, t0)
        .await
        .unwrap();
    let ids2: Vec<_> = r2
        .blocking_captures
        .iter()
        .map(|b| b.session_id.as_str())
        .collect();
    assert!(ids2.contains(&"pp_decl_old"));
    assert!(!ids2.contains(&"pp_ref_old"));

    // Form 3 (E10=true, E19=true): BOTH clear -> clean report!
    let gate_both = GateResults {
        decline_final: true,
        redelivery_horizon: true,
        ..NO_AUTO_CAPTURE
    };
    let r3 = run_rollback_check(&harness.store, paypal, gate_both, t0)
        .await
        .unwrap();
    assert!(
        r3.is_clean(),
        "expected clean report: {}",
        r3.format_summary()
    );
}

#[tokio::test]
async fn rollback_check_reconciles_paypal_orders_the_ledger_has_not_seen() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Replace pporder_1 with pporder_2 so pporder_1 is superseded (not followed by the row).
    let r2 = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_B))
        .await;
    assert_eq!(r2.status().as_u16(), 200);
    // PayPal auto-captured superseded pporder_1, but the verifier has NEVER pulled it (`capture_seen_at = NULL`).
    harness.paypal_mock.complete("pporder_1");
    let paypal = harness.processors.paypal.as_deref();

    // 1) Inside window + CAPTURE_READ_SETTLE: refuses BEFORE issuing any HTTP read!
    let reads_before = harness.paypal_mock.order_reads.load(Ordering::SeqCst);
    let early = run_rollback_check(
        &harness.store,
        paypal,
        GateResults::COMPILED,
        harness.clock.now(),
    )
    .await
    .unwrap();
    assert!(!early.is_clean());
    assert_eq!(early.unsettled_orders.len(), 1);
    assert_eq!(early.orders_read, 0);
    assert_eq!(
        harness.paypal_mock.order_reads.load(Ordering::SeqCst),
        reads_before,
        "rollback check must not read orders still inside window + CAPTURE_READ_SETTLE"
    );

    // 2) Past window + CAPTURE_READ_SETTLE: issues GET only (zero POST /capture),
    //    records capture_seen_at, and blocks rollback!
    let settled_now = harness.clock.now()
        + Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
        + PAYPAL_APPROVAL_WINDOW
        + CAPTURE_READ_SETTLE
        + Duration::from_secs(60);
    let after = run_rollback_check(&harness.store, paypal, GateResults::COMPILED, settled_now)
        .await
        .unwrap();
    assert!(!after.is_clean());
    assert!(after.unsettled_orders.is_empty());
    assert_eq!(after.orders_read, 1);
    assert_eq!(after.blocking_captures.len(), 1);
    assert_eq!(after.blocking_captures[0].session_id, "pporder_1");
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 0);
    let (_, sess) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert!(sess.capture_seen_at.is_some());
    // Row itself is NOT marked Paid by rollback_check (read-only observation).
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .state,
        CorrelationState::Created
    );
}

#[tokio::test]
async fn rollback_check_reads_a_terminal_released_capture_before_its_recheck() {
    let terminal_on = GateResults {
        paypal_auto_capture: false,
        terminal_rule_enabled: true,
        ..NO_AUTO_CAPTURE
    };
    let harness = paypal_harness(terminal_on).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.approve("pporder_1");
    // Capture lands on PayPal, returns 500, and GET /orders lags past settle bound.
    harness
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::CaptureThenError {
            capture_status: "COMPLETED".into(),
            capture_id: Some("ppcap_late_rb_1".into()),
            error_status: 500,
            error_body: json!({"name": "INTERNAL_SERVER_ERROR"}),
            delayed_read: true,
        });
    harness.tick(harness.clock.now()).await;

    // Terminal rule releases the claim & closes pporder_1 while GET /orders is still lagging.
    harness.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + CAPTURE_READ_SETTLE
            + Duration::from_secs(120),
    );
    harness.tick(harness.clock.now()).await;
    assert!(harness
        .store
        .get(CREATOR, BUNDLE)
        .await
        .unwrap()
        .unwrap()
        .capture_claim
        .is_none());
    let (_, sess_before) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sess_before.status, SessionStatus::Closed);
    assert!(sess_before.capture_seen_at.is_none());

    // Now PayPal reveals the capture BEFORE the worker's hourly closed-order recheck runs!
    // `run_rollback_check` (even with `paypal_auto_capture: false`) must include scope (i),
    // read pporder_1, observe the capture, and block rollback!
    harness.paypal_mock.reveal_order("pporder_1");
    let report = run_rollback_check(
        &harness.store,
        harness.processors.paypal.as_deref(),
        terminal_on,
        harness.clock.now(),
    )
    .await
    .unwrap();
    assert!(!report.is_clean());
    assert_eq!(report.orders_read, 1);
    assert_eq!(report.blocking_captures.len(), 1);
    assert_eq!(report.blocking_captures[0].session_id, "pporder_1");
    let (_, sess_after) = harness
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert!(sess_after.capture_seen_at.is_some());

    // Conversely, once a closed-order recheck AFTER the settle bound sees no capture
    // (`rechecked_at` set, `capture_seen_at` NULL), rollback_check skips reading it and exits clean.
    let harness2 = paypal_harness(terminal_on).await;
    assert_eq!(harness2.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness2.paypal_mock.approve("pporder_1");
    harness2
        .paypal_mock
        .capture_scripts
        .lock()
        .unwrap()
        .push_back(PaypalCaptureScript::Error {
            status: 500,
            body: json!({"name": "INTERNAL_SERVER_ERROR"}),
        });
    harness2.tick(harness2.clock.now()).await;
    harness2.clock.advance(
        Duration::from_secs(DEFAULT_PAYPAL_ORDER_TTL_SECONDS)
            + PAYPAL_APPROVAL_WINDOW
            + CAPTURE_READ_SETTLE
            + Duration::from_secs(120),
    );
    harness2.tick(harness2.clock.now()).await;
    // Wait one recheck interval so step 6e rechecks the closed order and sets rechecked_at.
    harness2
        .clock
        .advance(crate::http_tests::WATCH.recheck_interval + Duration::from_secs(60));
    harness2.tick(harness2.clock.now()).await;
    let (_, s2) = harness2
        .store
        .find_session("paypal", "pporder_1")
        .await
        .unwrap()
        .unwrap();
    assert!(s2.rechecked_at.is_some());
    assert!(s2.capture_seen_at.is_none());

    let clean = run_rollback_check(
        &harness2.store,
        harness2.processors.paypal.as_deref(),
        terminal_on,
        harness2.clock.now(),
    )
    .await
    .unwrap();
    assert!(
        clean.is_clean(),
        "expected clean report: {}",
        clean.format_summary()
    );
    assert_eq!(clean.orders_read, 0);
}

#[test]
fn claim_probe_catalog_and_fail_closed_validation() {
    use crate::probes::{
        validate_paypal_probe_target, validate_stripe_probe_target, CLAIM_CATALOG,
    };

    // Catalog covers all 19 claims E1..=E19 with no gaps.
    let ids: Vec<&str> = CLAIM_CATALOG.iter().map(|c| c.id).collect();
    for n in 1..=19 {
        let expected = format!("E{n}");
        assert!(
            ids.contains(&expected.as_str()),
            "CLAIM_CATALOG missing {expected}"
        );
    }

    // Stripe fail-closed validation rejects live keys and non-test/non-loopback hosts.
    assert!(validate_stripe_probe_target("sk_live_abc123", "https://api.stripe.com").is_err());
    assert!(validate_stripe_probe_target("rk_live_abc123", "https://api.stripe.com").is_err());
    assert!(validate_stripe_probe_target("sk_test_abc123", "https://api.stripe.com").is_ok());
    assert!(validate_stripe_probe_target("rk_test_abc123", "http://127.0.0.1:9999").is_ok());
    assert!(validate_stripe_probe_target("sk_test_abc123", "https://evil.example.com").is_err());

    // PayPal fail-closed validation rejects production host and accepts sandbox or loopback.
    assert!(validate_paypal_probe_target("https://api-m.paypal.com").is_err());
    assert!(validate_paypal_probe_target("https://api-m.sandbox.paypal.com").is_ok());
    assert!(validate_paypal_probe_target("http://127.0.0.1:9999").is_ok());
    assert!(validate_paypal_probe_target("http://localhost:9999").is_ok());
}

#[tokio::test]
async fn claim_probes_pass_against_mock_stripe_and_mock_paypal() {
    use crate::probes::{
        run_paypal_probes, run_stripe_probes, GateSummary, PaypalProbeOptions, ProbeReport,
        ProbeStatus, StripeProbeOptions,
    };

    let harness = dual_harness(NO_AUTO_CAPTURE).await;
    let exp = harness.clock.now().unix_timestamp() + 3600;

    // Seed optional Stripe artifacts for E1 (complete session) and E12 (failed async PI).
    harness.stripe_mock.sessions.lock().unwrap().insert(
        "cs_probe_complete".into(),
        json!({
            "id": "cs_probe_complete",
            "status": "complete",
            "payment_status": "paid",
            "payment_intent": "pi_probe_complete",
            "amount_total": 1999,
            "currency": "usd",
            "client_reference_id": "probe_complete",
            "expires_at": exp,
            "url": "https://checkout.stripe.test/cs_probe_complete",
        }),
    );
    harness.stripe_mock.sessions.lock().unwrap().insert(
        "cs_probe_failed_async".into(),
        json!({
            "id": "cs_probe_failed_async",
            "status": "complete",
            "payment_status": "unpaid",
            "payment_intent": "pi_probe_failed_async",
            "amount_total": 1999,
            "currency": "usd",
            "client_reference_id": "probe_failed",
            "expires_at": exp,
            "url": "https://checkout.stripe.test/cs_probe_failed_async",
        }),
    );
    harness.stripe_mock.payment_intents.lock().unwrap().insert(
        "pi_probe_failed_async".into(),
        json!({
            "id": "pi_probe_failed_async",
            "status": "requires_payment_method",
            "last_payment_error": {"code": "payment_intent_payment_attempt_failed"}
        }),
    );

    let stripe_outcomes = run_stripe_probes(
        harness.processors.stripe.as_deref().unwrap(),
        "mockrun",
        &StripeProbeOptions {
            complete_session_id: Some("cs_probe_complete".into()),
            failed_async_session_id: Some("cs_probe_failed_async".into()),
        },
    )
    .await;
    for o in &stripe_outcomes {
        assert_ne!(
            o.status,
            ProbeStatus::Failed,
            "Stripe probe {} failed: {}",
            o.claim,
            o.detail
        );
    }
    assert!(stripe_outcomes
        .iter()
        .any(|o| o.claim == "E1" && o.status == ProbeStatus::Passed));
    assert!(stripe_outcomes
        .iter()
        .any(|o| o.claim == "E12" && o.status == ProbeStatus::Passed));

    // Seed optional PayPal artifacts:
    // - approved_instructed_order_id (E8: post-approval observation with no auto-capture)
    // - approved_order_id (E16 immediate replay & E17 specific capture visibility)
    // - completed_order_id backdated past order_ttl + PAYPAL_APPROVAL_WINDOW (E14)
    // - retention_* pre-seeded 6 h old capture replay (E16 6 h retention check)
    // - expired_order_id (E7 = 404)
    let now = harness.clock.now();
    let instructed_updated_at = (now
        - time::Duration::seconds(CAPTURE_READ_SETTLE.as_secs() as i64 + 60))
    .format(&time::format_description::well_known::Rfc3339)
    .unwrap();
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_probe_instructed_approved".into(),
        json!({
            "id": "pp_probe_instructed_approved",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": instructed_updated_at,
            "update_time": instructed_updated_at,
            "purchase_units": [{
                "custom_id": "probe_instructed_approved",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_probe_approved".into(),
        json!({
            "id": "pp_probe_approved",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "purchase_units": [{
                "custom_id": "probe_approved",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    let completed_create_time = (now
        - time::Duration::seconds(
            DEFAULT_PAYPAL_ORDER_TTL_SECONDS as i64 + PAYPAL_APPROVAL_WINDOW.as_secs() as i64 + 60,
        ))
    .format(&time::format_description::well_known::Rfc3339)
    .unwrap();
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_probe_completed".into(),
        json!({
            "id": "pp_probe_completed",
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": completed_create_time,
            "purchase_units": [{
                "custom_id": "probe_completed",
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_probe_completed",
                    "status": "COMPLETED",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        }),
    );
    let retention_create_time = (now - time::Duration::hours(6) - time::Duration::seconds(10))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let retention_order = json!({
        "id": "pp_probe_retention",
        "status": "COMPLETED",
        "intent": "CAPTURE",
        "create_time": retention_create_time,
        "purchase_units": [{
            "custom_id": "probe_retention",
            "amount": {"currency_code": "USD", "value": "19.99"},
            "payments": {"captures": [{
                "id": "ppcap_probe_retention",
                "status": "COMPLETED",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]}
        }]
    });
    harness
        .paypal_mock
        .orders
        .lock()
        .unwrap()
        .insert("pp_probe_retention".into(), retention_order.clone());
    harness
        .paypal_mock
        .capture_idempotency
        .lock()
        .unwrap()
        .insert("probe-e16-retention-req".into(), (200, retention_order));

    let paypal_outcomes = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "mockrun",
        &PaypalProbeOptions {
            approved_order_id: Some("pp_probe_approved".into()),
            approved_instructed_order_id: Some("pp_probe_instructed_approved".into()),
            approved_instructed_at: None,
            expired_order_id: Some("pp_probe_expired_404".into()),
            completed_order_id: Some("pp_probe_completed".into()),
            order_ttl_seconds: Some(DEFAULT_PAYPAL_ORDER_TTL_SECONDS),
            retention_order_id: Some("pp_probe_retention".into()),
            retention_request_id: Some("probe-e16-retention-req".into()),
            retention_expected_capture_id: Some("ppcap_probe_retention".into()),
            retention_captured_at: Some(
                now - time::Duration::hours(6) - time::Duration::seconds(1),
            ),
            settle_probe_reads: 2,
            now: Some(now),
        },
    )
    .await;
    for o in &paypal_outcomes {
        assert_ne!(
            o.status,
            ProbeStatus::Failed,
            "PayPal probe {} failed: {}",
            o.claim,
            o.detail
        );
    }
    for claim in ["E1", "E2", "E4", "E9", "E12"] {
        assert!(
            stripe_outcomes
                .iter()
                .any(|o| o.claim == claim && o.status == ProbeStatus::Passed),
            "expected Stripe claim {claim} to Pass: {stripe_outcomes:?}"
        );
    }
    for claim in ["E7", "E8", "E9", "E13", "E14", "E16", "E17"] {
        assert!(
            paypal_outcomes
                .iter()
                .any(|o| o.claim == claim && o.status == ProbeStatus::Passed),
            "expected PayPal claim {claim} to Pass: {paypal_outcomes:?}"
        );
    }

    let mut all = stripe_outcomes;
    all.extend(paypal_outcomes);
    let report = ProbeReport {
        compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
        outcomes: all,
    };
    assert!(!report.has_failures());
}

#[tokio::test]
async fn claim_probes_strictly_skip_unmet_preconditions_and_fail_processor_errors() {
    use crate::probes::{
        run_paypal_probes, run_stripe_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus,
        StripeProbeOptions,
    };

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing outcome for {claim}: {outcomes:?}"))
            .clone()
    };

    // 1. E1, E2, E4: missing complete session skips E1 and E2; empty
    //    payment_method_types skips E4 (never Passed without observing it).
    {
        let harness = dual_harness(NO_AUTO_CAPTURE).await;
        *harness
            .stripe_mock
            .omit_payment_method_types
            .lock()
            .unwrap() = true;
        let out = run_stripe_probes(
            harness.processors.stripe.as_deref().unwrap(),
            "skip-e124",
            &StripeProbeOptions::default(),
        )
        .await;
        assert_eq!(find(&out, "E1").status, ProbeStatus::Skipped);
        assert_eq!(find(&out, "E2").status, ProbeStatus::Skipped);
        assert_eq!(find(&out, "E4").status, ProbeStatus::Skipped);
        assert_eq!(find(&out, "E9").status, ProbeStatus::Passed);
    }

    // 2. E1 / E2: non-complete session is Skipped; cancellable paid PI fails E2.
    {
        let harness = dual_harness(NO_AUTO_CAPTURE).await;
        let exp = harness.clock.now().unix_timestamp() + 3600;
        harness.stripe_mock.sessions.lock().unwrap().insert(
            "cs_still_open".into(),
            json!({
                "id": "cs_still_open",
                "status": "open",
                "payment_status": "unpaid",
                "payment_intent": "pi_still_open",
                "amount_total": 1999,
                "currency": "usd",
                "expires_at": exp,
            }),
        );
        let out_open = run_stripe_probes(
            harness.processors.stripe.as_deref().unwrap(),
            "noncomplete",
            &StripeProbeOptions {
                complete_session_id: Some("cs_still_open".into()),
                failed_async_session_id: None,
            },
        )
        .await;
        assert_eq!(find(&out_open, "E1").status, ProbeStatus::Skipped);
        assert_eq!(find(&out_open, "E2").status, ProbeStatus::Skipped);

        // Now supply a complete session whose PI unexpectedly allows cancellation -> E2 MUST Fail.
        harness.stripe_mock.sessions.lock().unwrap().insert(
            "cs_paid_cancelable".into(),
            json!({
                "id": "cs_paid_cancelable",
                "status": "complete",
                "payment_status": "paid",
                "payment_intent": "pi_cancelable",
                "amount_total": 1999,
                "currency": "usd",
                "expires_at": exp,
            }),
        );
        *harness.stripe_mock.allow_pi_cancel.lock().unwrap() = true;
        let out_cancel = run_stripe_probes(
            harness.processors.stripe.as_deref().unwrap(),
            "cancelable-pi",
            &StripeProbeOptions {
                complete_session_id: Some("cs_paid_cancelable".into()),
                failed_async_session_id: None,
            },
        )
        .await;
        assert_eq!(find(&out_cancel, "E1").status, ProbeStatus::Passed);
        assert_eq!(find(&out_cancel, "E2").status, ProbeStatus::Failed);
    }

    // 3. E14: fresh order with zero captures MUST NOT pass (Skipped); completed
    //    order whose approval window has not elapsed yet MUST NOT pass (Skipped);
    //    404/transport error MUST Fail.
    {
        let harness = dual_harness(NO_AUTO_CAPTURE).await;
        let now = harness.clock.now();
        let fresh_ct = now
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        harness.paypal_mock.orders.lock().unwrap().insert(
            "pp_fresh_zero_captures".into(),
            json!({
                "id": "pp_fresh_zero_captures",
                "status": "CREATED",
                "intent": "CAPTURE",
                "create_time": fresh_ct,
                "purchase_units": [{
                    "custom_id": "fresh_zero",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        let out_fresh = run_paypal_probes(
            harness.processors.paypal.as_deref().unwrap(),
            "e14-fresh",
            &PaypalProbeOptions {
                completed_order_id: Some("pp_fresh_zero_captures".into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out_fresh, "E14").status,
            ProbeStatus::Skipped,
            "E14 must not pass on a freshly created order with zero captures"
        );
        assert!(
            find(&out_fresh, "E9").detail.contains("concurrent replay"),
            "PayPal E9 must actually run concurrent replay"
        );
        assert_eq!(
            find(&out_fresh, "E8").status,
            ProbeStatus::Skipped,
            "E8 must be Skipped until post-approval state of the instructed order is observed"
        );

        let too_recent_ct = (now - time::Duration::seconds(60))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        harness.paypal_mock.orders.lock().unwrap().insert(
            "pp_recent_completed".into(),
            json!({
                "id": "pp_recent_completed",
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "create_time": too_recent_ct,
                "purchase_units": [{
                    "custom_id": "recent",
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_recent",
                        "status": "COMPLETED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        let out_recent = run_paypal_probes(
            harness.processors.paypal.as_deref().unwrap(),
            "e14-recent",
            &PaypalProbeOptions {
                completed_order_id: Some("pp_recent_completed".into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out_recent, "E14").status,
            ProbeStatus::Skipped,
            "E14 must be Skipped when approval window has not elapsed yet"
        );

        let out_404 = run_paypal_probes(
            harness.processors.paypal.as_deref().unwrap(),
            "e14-404",
            &PaypalProbeOptions {
                completed_order_id: Some("pp_missing_completed".into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out_404, "E14").status, ProbeStatus::Failed);
    }

    // 4. E8: processor 5xx on the instructed order MUST Fail (not pass because
    //    control succeeded); 4xx refusal of processing_instruction passes E8.
    {
        let harness = dual_harness(NO_AUTO_CAPTURE).await;
        // Order of create_order calls in run_paypal_probes:
        // #1 E13 create, #2 E8 instructed, #3 E8 control, #4.. E9.
        // Put None? Actually E13 calls create_order once first, so let's seed
        // E13 success? create_errors pops from front, so test E8 via two harnesses:
        // We can verify by making E8 instructed fail on call #2? Let's just verify
        // via direct order_get_errors on approved_instructed_order_id (500) -> Failed,
        // and CREATED status on approved_instructed_order_id -> Skipped.
        harness.paypal_mock.order_get_errors.lock().unwrap().insert(
            "pp_e8_err".into(),
            (500, json!({"name": "INTERNAL_SERVER_ERROR"})),
        );
        let out_err = run_paypal_probes(
            harness.processors.paypal.as_deref().unwrap(),
            "e8-500",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some("pp_e8_err".into()),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out_err, "E8").status, ProbeStatus::Failed);

        harness.paypal_mock.orders.lock().unwrap().insert(
            "pp_e8_created".into(),
            json!({
                "id": "pp_e8_created",
                "status": "CREATED",
                "intent": "CAPTURE",
                "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
                "payment_source": {"paypal": {}},
                "purchase_units": [{
                    "custom_id": "e8_created",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        let out_unapproved = run_paypal_probes(
            harness.processors.paypal.as_deref().unwrap(),
            "e8-created",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some("pp_e8_created".into()),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out_unapproved, "E8").status, ProbeStatus::Skipped);

        // E8's instructed create_order is the first create_order call in run_paypal_probes:
        // a 500 on the instructed order must Fail even when the control (#2) succeeds.
        let harness2 = dual_harness(NO_AUTO_CAPTURE).await;
        harness2
            .paypal_mock
            .create_errors
            .lock()
            .unwrap()
            .push_back((500, json!({"name": "INTERNAL_SERVER_ERROR"})));
        let out_create_500 = run_paypal_probes(
            harness2.processors.paypal.as_deref().unwrap(),
            "e8-create-500",
            &PaypalProbeOptions::default(),
        )
        .await;
        assert_eq!(
            find(&out_create_500, "E8").status,
            ProbeStatus::Failed,
            "E8 must Fail on 500 error for instructed order even when control succeeds"
        );

        let harness3 = dual_harness(NO_AUTO_CAPTURE).await;
        harness3
            .paypal_mock
            .create_errors
            .lock()
            .unwrap()
            .push_back((
                422,
                json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{
                        "field": "/processing_instruction",
                        "issue": "INVALID_PARAMETER_VALUE"
                    }]
                }),
            ));
        let out_create_422 = run_paypal_probes(
            harness3.processors.paypal.as_deref().unwrap(),
            "e8-create-422",
            &PaypalProbeOptions::default(),
        )
        .await;
        assert_eq!(find(&out_create_422, "E8").status, ProbeStatus::Passed);
    }

    // 5. E17: prior DECLINED capture on the order MUST NOT satisfy E17 when the
    //    newly requested capture is not yet visible on GET.
    //    E16: without >= 6 h retention artifact, E16 MUST be Skipped (never Passed
    //    from immediate replay alone); with < 6 h retention timestamp, still Skipped.
    {
        let harness = dual_harness(NO_AUTO_CAPTURE).await;
        let now = harness.clock.now();
        harness.paypal_mock.orders.lock().unwrap().insert(
            "pp_prior_declined".into(),
            json!({
                "id": "pp_prior_declined",
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": "prior_declined",
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_old_declined",
                        "status": "DECLINED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        // E13 captures the unapproved control order first; script its
        // ORDER_NOT_APPROVED refusal, then script pp_prior_declined's capture to
        // add `ppcap_new_completed` while keeping GET delayed (showing only
        // `ppcap_old_declined`). E17 must Fail because the new capture ID is
        // never observed on GET!
        {
            let mut scripts = harness.paypal_mock.capture_scripts.lock().unwrap();
            scripts.push_back(PaypalCaptureScript::Error {
                status: 422,
                body: json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "ORDER_NOT_APPROVED"}]
                }),
            });
            scripts.push_back(PaypalCaptureScript::CaptureWithStatus {
                order_status: "COMPLETED".into(),
                capture_status: "COMPLETED".into(),
                capture_id: Some("ppcap_new_completed".into()),
                delayed_read: true,
                with_dispute: false,
            });
        }
        let out_e17 = run_paypal_probes(
            harness.processors.paypal.as_deref().unwrap(),
            "e17-prior-declined",
            &PaypalProbeOptions {
                approved_order_id: Some("pp_prior_declined".into()),
                settle_probe_reads: 2,
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out_e17, "E17");
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "E17 must match the newly requested capture ID, not a pre-existing declined capture: {}",
            e17.detail
        );
        assert!(e17.detail.contains("ppcap_new_completed"), "{}", e17.detail);
        assert!(
            e17.detail.contains("saw_requested_capture=false"),
            "{}",
            e17.detail
        );
        assert_eq!(
            find(&out_e17, "E16").status,
            ProbeStatus::Failed,
            "E16 must Fail when the post-replay read never shows the newly captured ID: {:?}",
            find(&out_e17, "E16")
        );

        // Clean immediate replay (with GET visible) but without >= 6 h retention
        // artifact must still report E17 Passed and E16 Skipped (never Passed).
        let harness_imm_only = dual_harness(NO_AUTO_CAPTURE).await;
        harness_imm_only.paypal_mock.orders.lock().unwrap().insert(
            "pp_imm_only_ok".into(),
            json!({
                "id": "pp_imm_only_ok",
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": "imm_only_ok",
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_old_declined",
                        "status": "DECLINED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        let out_imm_only = run_paypal_probes(
            harness_imm_only.processors.paypal.as_deref().unwrap(),
            "e16-imm-only",
            &PaypalProbeOptions {
                approved_order_id: Some("pp_imm_only_ok".into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out_imm_only, "E17").status, ProbeStatus::Passed);
        assert_eq!(
            find(&out_imm_only, "E16").status,
            ProbeStatus::Skipped,
            "E16 must not report 6 h retention Passed from an immediate replay alone"
        );

        // E16 with retention artifact < 6 h old must still be Skipped.
        let harness_short = dual_harness(NO_AUTO_CAPTURE).await;
        harness_short.paypal_mock.orders.lock().unwrap().insert(
            "pp_short_approved".into(),
            json!({
                "id": "pp_short_approved",
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": "short_approved",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        let short_ct = (now - time::Duration::hours(2) - time::Duration::seconds(30))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        harness_short.paypal_mock.orders.lock().unwrap().insert(
            "pp_short_ret".into(),
            json!({
                "id": "pp_short_ret",
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "create_time": short_ct,
                "purchase_units": [{
                    "custom_id": "short_ret",
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_short",
                        "status": "COMPLETED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        let out_short = run_paypal_probes(
            harness_short.processors.paypal.as_deref().unwrap(),
            "e16-short",
            &PaypalProbeOptions {
                approved_order_id: Some("pp_short_approved".into()),
                retention_order_id: Some("pp_short_ret".into()),
                retention_request_id: Some("short-req".into()),
                retention_expected_capture_id: Some("ppcap_short".into()),
                retention_captured_at: Some(now - time::Duration::hours(2)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out_short, "E16").status, ProbeStatus::Skipped);

        // E16 with >= 6 h retention artifact returning a DIFFERENT capture ID must Fail.
        let harness_mismatch = dual_harness(NO_AUTO_CAPTURE).await;
        harness_mismatch.paypal_mock.orders.lock().unwrap().insert(
            "pp_mm_approved".into(),
            json!({
                "id": "pp_mm_approved",
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": "mm_approved",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        let mm_ct = (now - time::Duration::hours(7) - time::Duration::seconds(30))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        harness_mismatch.paypal_mock.orders.lock().unwrap().insert(
            "pp_mm_ret".into(),
            json!({
                "id": "pp_mm_ret",
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "create_time": mm_ct,
                "purchase_units": [{
                    "custom_id": "mm_ret",
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_EXPECTED",
                        "status": "COMPLETED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        harness_mismatch
            .paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(
                "mm-req".into(),
                (
                    200,
                    json!({
                        "id": "pp_mm_ret",
                        "status": "COMPLETED",
                        "intent": "CAPTURE",
                        "purchase_units": [{
                            "custom_id": "mm_ret",
                            "amount": {"currency_code": "USD", "value": "19.99"},
                            "payments": {"captures": [{
                                "id": "ppcap_WRONG",
                                "status": "COMPLETED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            }]}
                        }]
                    }),
                ),
            );
        let out_mm = run_paypal_probes(
            harness_mismatch.processors.paypal.as_deref().unwrap(),
            "e16-mismatch",
            &PaypalProbeOptions {
                approved_order_id: Some("pp_mm_approved".into()),
                retention_order_id: Some("pp_mm_ret".into()),
                retention_request_id: Some("mm-req".into()),
                retention_expected_capture_id: Some("ppcap_EXPECTED".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out_mm, "E16").status, ProbeStatus::Failed);
    }
}

#[tokio::test]
async fn claim_probes_reject_http_429_and_unrelated_4xx_errors() {
    use crate::http_tests::{StripeCreateScript, StripeExpireScript};
    use crate::probes::{
        run_paypal_probes, run_stripe_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus,
        StripeProbeOptions,
    };

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing outcome for {claim}: {outcomes:?}"))
            .clone()
    };

    let stripe_429 = json!({"error": {"type": "rate_limit_error", "message": "Too many requests"}});
    let stripe_401 =
        json!({"error": {"type": "authentication_error", "message": "Invalid API key"}});
    let stripe_403 =
        json!({"error": {"type": "invalid_request_error", "code": "permission_denied"}});
    let stripe_param_unknown = json!({
        "error": {
            "type": "invalid_request_error",
            "code": "parameter_unknown",
            "param": "bogus_field",
            "message": "Received unknown parameter: bogus_field"
        }
    });
    let stripe_param_unknown_no_param = json!({
        "error": {
            "type": "invalid_request_error",
            "code": "parameter_unknown",
            "message": "Received unknown parameter"
        }
    });
    let paypal_429 = json!({"name": "RATE_LIMIT_REACHED", "message": "Too many requests"});
    let paypal_401 = json!({"name": "AUTHENTICATION_FAILURE"});
    let paypal_403 = json!({"name": "NOT_AUTHORIZED"});

    let seed_complete = |h: &crate::http_tests::Harness| {
        let exp = h.clock.now().unix_timestamp() + 3600;
        h.stripe_mock.sessions.lock().unwrap().insert(
            "cs_complete_429".into(),
            json!({
                "id": "cs_complete_429",
                "status": "complete",
                "payment_status": "paid",
                "payment_intent": "pi_complete_429",
                "amount_total": 1999,
                "currency": "usd",
                "expires_at": exp,
            }),
        );
    };

    // 1. Stripe E1: HTTP 429 and 400 parameter_unknown on repeat expire (call #2) must Fail E1.
    for (status, body) in [
        (429, stripe_429.clone()),
        (400, stripe_param_unknown.clone()),
        (400, stripe_param_unknown_no_param.clone()),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        seed_complete(&h);
        {
            let mut scripts = h.stripe_mock.expire_scripts.lock().unwrap();
            scripts.push_back(StripeExpireScript::Pass); // #1 open -> expired
            scripts.push_back(StripeExpireScript::Error(status, body));
            // #2 repeat expire
        }
        let out = run_stripe_probes(
            h.processors.stripe.as_deref().unwrap(),
            "e1-repeat-err",
            &StripeProbeOptions {
                complete_session_id: Some("cs_complete_429".into()),
                failed_async_session_id: None,
            },
        )
        .await;
        assert_eq!(
            find(&out, "E1").status,
            ProbeStatus::Failed,
            "E1 must Fail on repeat expire HTTP {status}: {:?}",
            find(&out, "E1")
        );
    }

    // 2. Stripe E1: HTTP 429, 401, and 400 parameter_unknown on complete-session expire (call #3) must Fail E1.
    for (status, body) in [
        (429, stripe_429.clone()),
        (401, stripe_401.clone()),
        (400, stripe_param_unknown.clone()),
        (400, stripe_param_unknown_no_param.clone()),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        seed_complete(&h);
        {
            let mut scripts = h.stripe_mock.expire_scripts.lock().unwrap();
            scripts.push_back(StripeExpireScript::Pass); // #1 open -> expired
            scripts.push_back(StripeExpireScript::Pass); // #2 repeat expire (400 invalid_request_error)
            scripts.push_back(StripeExpireScript::Error(status, body)); // #3 complete session expire
        }
        let out = run_stripe_probes(
            h.processors.stripe.as_deref().unwrap(),
            "e1-complete-err",
            &StripeProbeOptions {
                complete_session_id: Some("cs_complete_429".into()),
                failed_async_session_id: None,
            },
        )
        .await;
        assert_eq!(
            find(&out, "E1").status,
            ProbeStatus::Failed,
            "E1 must Fail on HTTP {status} for complete-session expire: {:?}",
            find(&out, "E1")
        );
    }

    // 3. Stripe E2: HTTP 429, 403, and 400 parameter_unknown on PaymentIntent cancel must Fail E2,
    //    whereas genuine 400 payment_intent_unexpected_state Passes E2.
    for (status, body, expected) in [
        (429, stripe_429.clone(), ProbeStatus::Failed),
        (403, stripe_403.clone(), ProbeStatus::Failed),
        (400, stripe_param_unknown.clone(), ProbeStatus::Failed),
        (400, stripe_param_unknown_no_param, ProbeStatus::Failed),
        (
            400,
            json!({
                "error": {
                    "type": "invalid_request_error",
                    "code": "payment_intent_unexpected_state",
                    "message": "You cannot cancel this PaymentIntent because it has a status of succeeded."
                }
            }),
            ProbeStatus::Passed,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        seed_complete(&h);
        *h.stripe_mock.cancel_pi_error.lock().unwrap() = Some((status, body));
        let out = run_stripe_probes(
            h.processors.stripe.as_deref().unwrap(),
            "e2-cancel-err",
            &StripeProbeOptions {
                complete_session_id: Some("cs_complete_429".into()),
                failed_async_session_id: None,
            },
        )
        .await;
        assert_eq!(
            find(&out, "E2").status,
            expected,
            "E2 on HTTP {status} PI cancel: {:?}",
            find(&out, "E2")
        );
    }

    // 4. Stripe E9: HTTP 429 on mismatch (call #4) must Fail E9.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        {
            let mut scripts = h.stripe_mock.create_scripts.lock().unwrap();
            scripts.push_back(StripeCreateScript::Pass); // #1 E1/E4
            scripts.push_back(StripeCreateScript::Pass); // #2 E9 seq 1
            scripts.push_back(StripeCreateScript::Pass); // #3 E9 seq 2
            scripts.push_back(StripeCreateScript::Error(429, stripe_429.clone()));
            // #4 E9 mismatch
        }
        let out = run_stripe_probes(
            h.processors.stripe.as_deref().unwrap(),
            "e9-mismatch-429",
            &StripeProbeOptions::default(),
        )
        .await;
        assert_eq!(find(&out, "E9").status, ProbeStatus::Failed);
    }

    // 5. Stripe E9: HTTP 429, 401, and 409 lock_timeout (object lock, not duplicate
    //    Idempotency-Key) on concurrent replay (call #6) must Fail E9, whereas
    //    genuine 409 idempotency_error conflict Passes E9.
    for (status, body, expected) in [
        (429, stripe_429.clone(), ProbeStatus::Failed),
        (401, stripe_401.clone(), ProbeStatus::Failed),
        (
            409,
            json!({"error": {"type": "api_error", "code": "lock_timeout"}}),
            ProbeStatus::Failed,
        ),
        (
            409,
            json!({"error": {"type": "idempotency_error", "code": "lock_timeout"}}),
            ProbeStatus::Failed,
        ),
        (
            409,
            json!({
                "error": {
                    "type": "idempotency_error",
                    "message": "There is currently another in-progress request using this Idempotency-Key."
                }
            }),
            ProbeStatus::Passed,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        {
            let mut scripts = h.stripe_mock.create_scripts.lock().unwrap();
            scripts.push_back(StripeCreateScript::Pass); // #1 E1/E4
            scripts.push_back(StripeCreateScript::Pass); // #2 E9 seq 1
            scripts.push_back(StripeCreateScript::Pass); // #3 E9 seq 2
            scripts.push_back(StripeCreateScript::Pass); // #4 E9 mismatch (400 idempotency_error)
            scripts.push_back(StripeCreateScript::Pass); // #5 E9 concurrent 1
            scripts.push_back(StripeCreateScript::Error(status, body)); // #6 E9 concurrent 2
        }
        let out = run_stripe_probes(
            h.processors.stripe.as_deref().unwrap(),
            "e9-conc-stripe",
            &StripeProbeOptions::default(),
        )
        .await;
        assert_eq!(
            find(&out, "E9").status,
            expected,
            "Stripe E9 concurrent HTTP {status}: {:?}",
            find(&out, "E9")
        );
    }

    // 6. PayPal E8: HTTP 429, 401, 403, unrelated 422, field-less INVALID_PARAMETER_VALUE,
    //    and unrelated-field INVALID_PARAMETER_VALUE on instructed create must Fail E8.
    for (status, body) in [
        (429, paypal_429.clone()),
        (401, paypal_401.clone()),
        (403, paypal_403.clone()),
        (
            422,
            json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "CURRENCY_NOT_SUPPORTED"}]
            }),
        ),
        (
            400,
            json!({
                "name": "INVALID_REQUEST",
                "details": [{"issue": "INVALID_PARAMETER_VALUE"}]
            }),
        ),
        (
            422,
            json!({
                "name": "UNPROCESSABLE_ENTITY",
                "details": [{"issue": "INVALID_PARAMETER_VALUE"}]
            }),
        ),
        (
            400,
            json!({
                "name": "INVALID_REQUEST",
                "details": [{
                    "field": "/purchase_units/0/amount/currency_code",
                    "issue": "INVALID_PARAMETER_VALUE"
                }]
            }),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock
            .create_error_on_call
            .lock()
            .unwrap()
            .insert(1, (status, body));
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "e8-paypal-err",
            &PaypalProbeOptions::default(),
        )
        .await;
        assert_eq!(
            find(&out, "E8").status,
            ProbeStatus::Failed,
            "PayPal E8 must Fail on HTTP {status}: {:?}",
            find(&out, "E8")
        );
    }

    // 7. PayPal E9: HTTP 429, 401, bare 409 CONFLICT/RESOURCE_CONFLICT, and
    //    unrelated 409 conflicts on concurrent replay (call #6) must Fail E9,
    //    whereas genuine 409 CONFLICT or RESOURCE_CONFLICT with
    //    PREVIOUS_REQUEST_IN_PROGRESS or DUPLICATE_REQUEST_ID Passes E9.
    for (status, body, expected) in [
        (429, paypal_429, ProbeStatus::Failed),
        (401, paypal_401, ProbeStatus::Failed),
        (409, json!({"name": "CONFLICT"}), ProbeStatus::Failed),
        (
            409,
            json!({"name": "RESOURCE_CONFLICT"}),
            ProbeStatus::Failed,
        ),
        (
            409,
            json!({
                "name": "CONFLICT",
                "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
            }),
            ProbeStatus::Failed,
        ),
        (
            409,
            json!({
                "name": "RESOURCE_CONFLICT",
                "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
            }),
            ProbeStatus::Failed,
        ),
        (
            409,
            json!({
                "name": "CONFLICT",
                "details": [{"issue": "PREVIOUS_REQUEST_IN_PROGRESS"}]
            }),
            ProbeStatus::Passed,
        ),
        (
            409,
            json!({
                "name": "RESOURCE_CONFLICT",
                "details": [{"issue": "PREVIOUS_REQUEST_IN_PROGRESS"}]
            }),
            ProbeStatus::Passed,
        ),
        (
            409,
            json!({
                "name": "CONFLICT",
                "details": [{"issue": "DUPLICATE_REQUEST_ID"}]
            }),
            ProbeStatus::Passed,
        ),
        (
            409,
            json!({
                "name": "RESOURCE_CONFLICT",
                "details": [{"issue": "DUPLICATE_REQUEST_ID"}]
            }),
            ProbeStatus::Passed,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        // Call order: #1 E8 with, #2 E8 without, #3 E9 seq 1, #4 E9 seq 2, #5/#6 E9 concurrent.
        h.paypal_mock
            .create_error_on_call
            .lock()
            .unwrap()
            .insert(6, (status, body));
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "e9-conc-paypal",
            &PaypalProbeOptions::default(),
        )
        .await;
        assert_eq!(
            find(&out, "E9").status,
            expected,
            "PayPal E9 concurrent HTTP {status}: {:?}",
            find(&out, "E9")
        );
    }
}

#[tokio::test]
async fn claim_probes_e8_requires_instruction_and_settle_window() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing outcome for {claim}: {outcomes:?}"))
            .clone()
    };

    let harness = dual_harness(NO_AUTO_CAPTURE).await;
    let now = harness.clock.now();
    let old_ts = (now - time::Duration::seconds(CAPTURE_READ_SETTLE.as_secs() as i64 + 30))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let fresh_ts = (now - time::Duration::seconds(120))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();

    // 1. Order marked NO_INSTRUCTION (even past CAPTURE_READ_SETTLE) -> Skipped.
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e8_no_instr".into(),
        json!({
            "id": "pp_e8_no_instr",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "NO_INSTRUCTION",
            "payment_source": {"paypal": {}},
            "create_time": old_ts,
            "update_time": old_ts,
            "purchase_units": [{
                "custom_id": "e8_no_instr",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    let out_no_instr = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "e8-no-instr",
        &PaypalProbeOptions {
            approved_instructed_order_id: Some("pp_e8_no_instr".into()),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    assert_eq!(find(&out_no_instr, "E8").status, ProbeStatus::Skipped);

    // 2. ORDER_COMPLETE_ON_PAYMENT_APPROVAL + APPROVED + 0 captures inside
    //    CAPTURE_READ_SETTLE observation window -> Skipped (inconclusive while capture may lag).
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e8_lagging".into(),
        json!({
            "id": "pp_e8_lagging",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": fresh_ts,
            "update_time": fresh_ts,
            "purchase_units": [{
                "custom_id": "e8_lagging",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    let out_early = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "e8-early",
        &PaypalProbeOptions {
            approved_instructed_order_id: Some("pp_e8_lagging".into()),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    assert_eq!(find(&out_early, "E8").status, ProbeStatus::Skipped);

    // 2b. Old create_time WITHOUT update_time or approved_instructed_at -> still Skipped.
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e8_no_update_time".into(),
        json!({
            "id": "pp_e8_no_update_time",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": old_ts,
            "purchase_units": [{
                "custom_id": "e8_no_update_time",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    let out_no_ut = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "e8-no-ut",
        &PaypalProbeOptions {
            approved_instructed_order_id: Some("pp_e8_no_update_time".into()),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    assert_eq!(find(&out_no_ut, "E8").status, ProbeStatus::Skipped);

    // 3. Same order once CAPTURE_READ_SETTLE has elapsed with still 0 captures -> Passed (false).
    let later = now + time::Duration::seconds(CAPTURE_READ_SETTLE.as_secs() as i64);
    let out_settled = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "e8-settled",
        &PaypalProbeOptions {
            approved_instructed_order_id: Some("pp_e8_lagging".into()),
            now: Some(later),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    let e8_false = find(&out_settled, "E8");
    assert_eq!(e8_false.status, ProbeStatus::Passed);
    assert!(
        e8_false.detail.contains("paypal_auto_capture=false"),
        "{}",
        e8_false.detail
    );

    // 4. Same instructed order showing COMPLETED + capture (even immediately) -> Passed (true).
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e8_autocap".into(),
        json!({
            "id": "pp_e8_autocap",
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": fresh_ts,
            "update_time": fresh_ts,
            "purchase_units": [{
                "custom_id": "e8_autocap",
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_e8_auto",
                    "status": "COMPLETED",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        }),
    );
    let out_true = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "e8-autocap",
        &PaypalProbeOptions {
            approved_instructed_order_id: Some("pp_e8_autocap".into()),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    let e8_true = find(&out_true, "E8");
    assert_eq!(e8_true.status, ProbeStatus::Passed);
    assert!(
        e8_true.detail.contains("paypal_auto_capture=true"),
        "{}",
        e8_true.detail
    );

    // 5. Non-wallet payment_source (iDEAL), missing payment_source, and intent=AUTHORIZE
    //    MUST Fail E8 (never Passed as auto_capture=true or auto_capture=false).
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e8_ideal".into(),
        json!({
            "id": "pp_e8_ideal",
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"ideal": {"country_code": "NL"}},
            "create_time": old_ts,
            "update_time": old_ts,
            "purchase_units": [{
                "custom_id": "e8_ideal",
                "amount": {"currency_code": "EUR", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ideal",
                    "status": "COMPLETED",
                    "amount": {"currency_code": "EUR", "value": "19.99"}
                }]}
            }]
        }),
    );
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e8_no_source".into(),
        json!({
            "id": "pp_e8_no_source",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "create_time": old_ts,
            "update_time": old_ts,
            "purchase_units": [{
                "custom_id": "e8_no_source",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e8_authorize".into(),
        json!({
            "id": "pp_e8_authorize",
            "status": "APPROVED",
            "intent": "AUTHORIZE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": old_ts,
            "update_time": old_ts,
            "purchase_units": [{
                "custom_id": "e8_authorize",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    for bad_id in ["pp_e8_ideal", "pp_e8_no_source", "pp_e8_authorize"] {
        let out_bad = run_paypal_probes(
            harness.processors.paypal.as_deref().unwrap(),
            "e8-bad-sample",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(bad_id.into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out_bad, "E8").status,
            ProbeStatus::Failed,
            "E8 must Fail on incompatible sample {bad_id}: {:?}",
            find(&out_bad, "E8")
        );
    }

    // 6. Overlap between E8 observation sample and E16 capture/replay samples
    //    MUST Fail before sending a single HTTP request!
    for opts in [
        PaypalProbeOptions {
            approved_instructed_order_id: Some("pp_overlap_1".into()),
            approved_order_id: Some("pp_overlap_1".into()),
            ..PaypalProbeOptions::default()
        },
        PaypalProbeOptions {
            approved_instructed_order_id: Some("pp_overlap_2".into()),
            retention_order_id: Some("pp_overlap_2".into()),
            ..PaypalProbeOptions::default()
        },
        PaypalProbeOptions {
            approved_order_id: Some("pp_overlap_3".into()),
            retention_order_id: Some("pp_overlap_3".into()),
            ..PaypalProbeOptions::default()
        },
    ] {
        let fresh_h = dual_harness(NO_AUTO_CAPTURE).await;
        let out_overlap = run_paypal_probes(
            fresh_h.processors.paypal.as_deref().unwrap(),
            "e8-overlap",
            &opts,
        )
        .await;
        assert_eq!(find(&out_overlap, "E8").status, ProbeStatus::Failed);
        assert_eq!(find(&out_overlap, "E16").status, ProbeStatus::Failed);
        assert_eq!(
            fresh_h.paypal_mock.create_calls.load(Ordering::SeqCst),
            0,
            "overlap must be rejected before sending any create_order HTTP requests"
        );
        assert_eq!(
            fresh_h.paypal_mock.order_reads.load(Ordering::SeqCst),
            0,
            "overlap must be rejected before sending any GET order HTTP requests"
        );
        assert_eq!(
            fresh_h.paypal_mock.capture_arrived.load(Ordering::SeqCst),
            0,
            "overlap must be rejected before sending any capture HTTP requests"
        );
    }
}

#[tokio::test]
async fn claim_probes_e14_honors_env_ttl_and_validates_allowed_durations() {
    use crate::probes::{
        resolve_paypal_order_ttl_seconds, run_paypal_probes_with_env_ttl,
        validate_paypal_order_ttl_seconds, PaypalProbeOptions, ProbeOutcome, ProbeStatus,
    };

    // Validation rejects 0, u64::MAX, blank/whitespace env values, and non-allowed durations;
    // accepts 3/24/48/72 h and defaults ONLY when env is absent (None).
    assert!(validate_paypal_order_ttl_seconds(0).is_err());
    assert!(validate_paypal_order_ttl_seconds(u64::MAX).is_err());
    assert!(validate_paypal_order_ttl_seconds(3600).is_err());
    assert_eq!(validate_paypal_order_ttl_seconds(10_800), Ok(10_800));
    assert_eq!(validate_paypal_order_ttl_seconds(86_400), Ok(86_400));
    assert_eq!(resolve_paypal_order_ttl_seconds(None, None), Ok(10_800));
    assert_eq!(
        resolve_paypal_order_ttl_seconds(None, Some("86400")),
        Ok(86_400)
    );
    assert!(resolve_paypal_order_ttl_seconds(None, Some("")).is_err());
    assert!(resolve_paypal_order_ttl_seconds(None, Some("   ")).is_err());
    assert!(resolve_paypal_order_ttl_seconds(None, Some("0")).is_err());
    assert!(resolve_paypal_order_ttl_seconds(None, Some("18446744073709551615")).is_err());

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing outcome for {claim}: {outcomes:?}"))
            .clone()
    };

    let harness = dual_harness(NO_AUTO_CAPTURE).await;
    let now = harness.clock.now();
    // 7-hour-old completed order: past default 6 h window (3 h + 3 h), inside 27 h window (24 h + 3 h).
    let seven_hours_ago = (now - time::Duration::hours(7))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_7h_completed".into(),
        json!({
            "id": "pp_7h_completed",
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": seven_hours_ago,
            "purchase_units": [{
                "custom_id": "7h_completed",
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_7h",
                    "status": "COMPLETED",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        }),
    );

    // With FIAT_PAYPAL_ORDER_TTL_SECONDS=86400, 7-hour-old order MUST be Skipped (matches flag).
    let out_env_24h = run_paypal_probes_with_env_ttl(
        harness.processors.paypal.as_deref().unwrap(),
        "e14-env-24h",
        &PaypalProbeOptions {
            completed_order_id: Some("pp_7h_completed".into()),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
        Some("86400"),
    )
    .await;
    assert_eq!(find(&out_env_24h, "E14").status, ProbeStatus::Skipped);

    // Same order with flag --paypal-order-ttl-seconds 86400 is also Skipped.
    let out_flag_24h = run_paypal_probes_with_env_ttl(
        harness.processors.paypal.as_deref().unwrap(),
        "e14-flag-24h",
        &PaypalProbeOptions {
            completed_order_id: Some("pp_7h_completed".into()),
            order_ttl_seconds: Some(86_400),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
        None,
    )
    .await;
    assert_eq!(find(&out_flag_24h, "E14").status, ProbeStatus::Skipped);

    // With 0, u64::MAX, empty string, or whitespace (via flag or env), E14 MUST Fail
    // (never silently default to 3h or wrap).
    for (flag, env) in [
        (Some(0), None),
        (Some(u64::MAX), None),
        (None, Some("")),
        (None, Some("   ")),
        (None, Some("0")),
        (None, Some("18446744073709551615")),
    ] {
        let out_bad = run_paypal_probes_with_env_ttl(
            harness.processors.paypal.as_deref().unwrap(),
            "e14-invalid-ttl",
            &PaypalProbeOptions {
                completed_order_id: Some("pp_7h_completed".into()),
                order_ttl_seconds: flag,
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
            env,
        )
        .await;
        assert_eq!(
            find(&out_bad, "E14").status,
            ProbeStatus::Failed,
            "E14 must Fail for invalid TTL flag={flag:?} env={env:?}"
        );
    }
}

#[tokio::test]
async fn claim_probes_e16_rejects_retention_replay_adding_second_capture() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing outcome for {claim}: {outcomes:?}"))
            .clone()
    };

    let harness = dual_harness(NO_AUTO_CAPTURE).await;
    let now = harness.clock.now();
    let seven_hours_old = (now - time::Duration::hours(7) - time::Duration::seconds(30))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_dup_approved".into(),
        json!({
            "id": "pp_dup_approved",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "purchase_units": [{
                "custom_id": "dup_approved",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    // 1. Pre-replay retention order has 1 completed capture `ppcap_orig`; replay adds a second.
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_dup_ret".into(),
        json!({
            "id": "pp_dup_ret",
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": seven_hours_old,
            "purchase_units": [{
                "custom_id": "dup_ret",
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_orig",
                    "status": "COMPLETED",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        }),
    );
    harness
        .paypal_mock
        .capture_idempotency
        .lock()
        .unwrap()
        .insert(
            "dup-ret-req".into(),
            (
                200,
                json!({
                    "id": "pp_dup_ret",
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "create_time": seven_hours_old,
                    "purchase_units": [{
                        "custom_id": "dup_ret",
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [
                            {
                                "id": "ppcap_orig",
                                "status": "COMPLETED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            },
                            {
                                "id": "ppcap_extra_2",
                                "status": "COMPLETED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            }
                        ]}
                    }]
                }),
            ),
        );

    let out_dup = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "e16-second-capture",
        &PaypalProbeOptions {
            approved_order_id: Some("pp_dup_approved".into()),
            retention_order_id: Some("pp_dup_ret".into()),
            retention_request_id: Some("dup-ret-req".into()),
            retention_expected_capture_id: Some("ppcap_orig".into()),
            retention_captured_at: Some(now - time::Duration::hours(7)),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    let e16 = find(&out_dup, "E16");
    assert_eq!(
        e16.status,
        ProbeStatus::Failed,
        "E16 must Fail when retention replay adds a second completed capture: {}",
        e16.detail
    );
    assert!(
        e16.detail.contains("ppcap_extra_2"),
        "expected detail to name extra capture: {}",
        e16.detail
    );

    // 2. Expected retention ID is DECLINED alongside a different COMPLETED capture -> MUST Fail.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock.orders.lock().unwrap().insert(
            "pp_decl_approved".into(),
            json!({
                "id": "pp_decl_approved",
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": "decl_approved",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        let decl_ret = json!({
            "id": "pp_decl_ret",
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": seven_hours_old,
            "purchase_units": [{
                "custom_id": "decl_ret",
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [
                    {
                        "id": "ppcap_declined_expected",
                        "status": "DECLINED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    },
                    {
                        "id": "ppcap_other_completed",
                        "status": "COMPLETED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }
                ]}
            }]
        });
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert("pp_decl_ret".into(), decl_ret.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert("decl-ret-req".into(), (200, decl_ret));
        let out_decl = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "e16-declined-expected",
            &PaypalProbeOptions {
                approved_order_id: Some("pp_decl_approved".into()),
                retention_order_id: Some("pp_decl_ret".into()),
                retention_request_id: Some("decl-ret-req".into()),
                retention_expected_capture_id: Some("ppcap_declined_expected".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out_decl, "E16").status,
            ProbeStatus::Failed,
            "E16 must Fail when expected retention ID is DECLINED alongside another COMPLETED capture: {:?}",
            find(&out_decl, "E16")
        );
    }

    // 3. 7-hour retention replay swaps which capture ID is COMPLETED (same capture IDs,
    //    completed count stays 1) -> MUST Fail.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock.orders.lock().unwrap().insert(
            "pp_swap_approved".into(),
            json!({
                "id": "pp_swap_approved",
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": "swap_approved",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        h.paypal_mock.orders.lock().unwrap().insert(
            "pp_swap_ret".into(),
            json!({
                "id": "pp_swap_ret",
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "create_time": seven_hours_old,
                "purchase_units": [{
                    "custom_id": "swap_ret",
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [
                        {
                            "id": "ppcap_a",
                            "status": "COMPLETED",
                            "amount": {"currency_code": "USD", "value": "19.99"}
                        },
                        {
                            "id": "ppcap_b",
                            "status": "DECLINED",
                            "amount": {"currency_code": "USD", "value": "19.99"}
                        }
                    ]}
                }]
            }),
        );
        // Replay keeps the exact same IDs `[ppcap_a, ppcap_b]` and completed count 1,
        // but swaps which capture is COMPLETED!
        h.paypal_mock.capture_idempotency.lock().unwrap().insert(
            "swap-ret-req".into(),
            (
                200,
                json!({
                    "id": "pp_swap_ret",
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "create_time": seven_hours_old,
                    "purchase_units": [{
                        "custom_id": "swap_ret",
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [
                            {
                                "id": "ppcap_a",
                                "status": "DECLINED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            },
                            {
                                "id": "ppcap_b",
                                "status": "COMPLETED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            }
                        ]}
                    }]
                }),
            ),
        );
        let out_swap = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "e16-swap-ret",
            &PaypalProbeOptions {
                approved_order_id: Some("pp_swap_approved".into()),
                retention_order_id: Some("pp_swap_ret".into()),
                retention_request_id: Some("swap-ret-req".into()),
                retention_expected_capture_id: Some("ppcap_a".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out_swap, "E16").status,
            ProbeStatus::Failed,
            "E16 must Fail when retention replay swaps which capture ID is COMPLETED: {:?}",
            find(&out_swap, "E16")
        );
    }

    // 4. Immediate replay swaps which capture ID is COMPLETED (same IDs, completed count 1) -> MUST Fail.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock.orders.lock().unwrap().insert(
            "pp_imm_swap".into(),
            json!({
                "id": "pp_imm_swap",
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": "imm_swap",
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_prior_decl",
                        "status": "DECLINED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        // Script by exact PayPal-Request-Id so the swapped capture statuses are
        // returned on the SAME-KEY immediate replay (`cap-pp_imm_swap-0`), while
        // the new request ID (`cap-pp_imm_swap-1`) receives ORDER_ALREADY_CAPTURED.
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry("cap-pp_imm_swap-0".into()).or_default();
            req0.push_back(PaypalCaptureScript::CaptureWithStatus {
                order_status: "COMPLETED".into(),
                capture_status: "COMPLETED".into(),
                capture_id: Some("ppcap_imm_new".into()),
                delayed_read: false,
                with_dispute: false,
            });
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: json!({
                    "id": "pp_imm_swap",
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": "imm_swap",
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [
                            {
                                "id": "ppcap_prior_decl",
                                "status": "COMPLETED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            },
                            {
                                "id": "ppcap_imm_new",
                                "status": "DECLINED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            }
                        ]}
                    }]
                }),
            });
        }
        let out_imm_swap = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "e16-imm-swap",
            &PaypalProbeOptions {
                approved_order_id: Some("pp_imm_swap".into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out_imm_swap, "E16");
        let imm_reqs: Vec<String> = h
            .paypal_mock
            .capture_requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(oid, _)| oid == "pp_imm_swap")
            .map(|(_, rid)| rid.clone())
            .collect();
        assert_eq!(
            imm_reqs,
            vec![
                "cap-pp_imm_swap-0".to_owned(),
                "cap-pp_imm_swap-0".to_owned(),
                "cap-pp_imm_swap-1".to_owned(),
            ],
            "E16 must issue initial + same-key replay + new-key capture in order"
        );
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "E16 must Fail when immediate replay swaps which capture ID is COMPLETED: {e16:?}",
        );
        assert!(
            e16.detail.contains("captures_match=false")
                && e16
                    .detail
                    .contains(r#"completed_ids=["ppcap_prior_decl"]/["ppcap_imm_new"]"#)
                && e16.detail.contains("ORDER_ALREADY_CAPTURED"),
            "E16 failure must come specifically from the same-key replay capture swap while new-id receives ORDER_ALREADY_CAPTURED: {}",
            e16.detail
        );
    }
}

#[tokio::test]
async fn claim_probes_e16_immediate_replay_allows_pending_to_completed_only() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use serde_json::Value;
    use time::OffsetDateTime;

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing claim {claim}"))
    };
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let eight_hours_ago = (now - time::Duration::hours(8))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let seven_hours_ago = (now - time::Duration::hours(7))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();

    // 1. Expected newly created capture C2 transitions PENDING -> COMPLETED on
    //    same-key idempotent replay (while C1 stays DECLINED and new request ID
    //    receives ORDER_ALREADY_CAPTURED). E16 must proceed to the retention
    //    sample and Pass.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock.orders.lock().unwrap().insert(
            "pp_imm_p2c".into(),
            json!({
                "id": "pp_imm_p2c",
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": "imm_p2c",
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_p2c_c1",
                        "status": "DECLINED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        let ret_order = json!({
            "id": "pp_ret_p2c",
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": eight_hours_ago,
            "purchase_units": [{
                "custom_id": "ret_p2c",
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ret_p2c",
                    "status": "COMPLETED",
                    "create_time": seven_hours_ago,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert("pp_ret_p2c".into(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert("req-ret-p2c".into(), (200, ret_order));
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry("cap-pp_imm_p2c-0".into()).or_default();
            req0.push_back(PaypalCaptureScript::CaptureWithStatus {
                order_status: "COMPLETED".into(),
                capture_status: "PENDING".into(),
                capture_id: Some("ppcap_p2c_c2".into()),
                delayed_read: false,
                with_dispute: false,
            });
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: json!({
                    "id": "pp_imm_p2c",
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": "imm_p2c",
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [
                            {
                                "id": "ppcap_p2c_c1",
                                "status": "DECLINED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            },
                            {
                                "id": "ppcap_p2c_c2",
                                "status": "COMPLETED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            }
                        ]}
                    }]
                }),
            });
        }
        {
            let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = get_scripts.entry("pp_imm_p2c".into()).or_default();
            q.push_back((
                200,
                json!({
                    "id": "pp_imm_p2c",
                    "status": "APPROVED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": "imm_p2c",
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [{
                            "id": "ppcap_p2c_c1",
                            "status": "DECLINED",
                            "amount": {"currency_code": "USD", "value": "19.99"}
                        }]}
                    }]
                }),
            ));
            q.push_back((
                200,
                json!({
                    "id": "pp_imm_p2c",
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": "imm_p2c",
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [
                            {
                                "id": "ppcap_p2c_c1",
                                "status": "DECLINED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            },
                            {
                                "id": "ppcap_p2c_c2",
                                "status": "PENDING",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            }
                        ]}
                    }]
                }),
            ));
            q.push_back((
                200,
                json!({
                    "id": "pp_imm_p2c",
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": "imm_p2c",
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [
                            {
                                "id": "ppcap_p2c_c1",
                                "status": "DECLINED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            },
                            {
                                "id": "ppcap_p2c_c2",
                                "status": "COMPLETED",
                                "amount": {"currency_code": "USD", "value": "19.99"}
                            }
                        ]}
                    }]
                }),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "e16-imm-p2c",
            &PaypalProbeOptions {
                approved_order_id: Some("pp_imm_p2c".into()),
                retention_order_id: Some("pp_ret_p2c".into()),
                retention_request_id: Some("req-ret-p2c".into()),
                retention_expected_capture_id: Some("ppcap_ret_p2c".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Passed,
            "E16 must accept PENDING -> COMPLETED for the same expected capture ID on replay and verify retention: {e16:?}"
        );
        assert!(
            e16.detail.contains("captures_match=true")
                && e16.detail.contains("ORDER_ALREADY_CAPTURED")
                && e16.detail.contains("6 h retention replay on pp_ret_p2c"),
            "unexpected E16 detail: {}",
            e16.detail
        );
    }

    // 2. Reject invalid transitions on immediate replay even when new-id gets
    //    ORDER_ALREADY_CAPTURED:
    //    - added extra capture ID
    //    - prior PENDING capture becoming COMPLETED instead of expected capture
    //    - DECLINED -> COMPLETED on expected capture
    //    - FAILED -> COMPLETED on expected capture
    //    - COMPLETED -> PENDING regression on expected capture
    struct InvalidReplayCase {
        name: &'static str,
        order_id: &'static str,
        prior_captures: Value,
        initial_status: &'static str,
        replay_captures: Value,
    }
    let cases = [
        InvalidReplayCase {
            name: "added capture on replay",
            order_id: "pp_imm_add",
            prior_captures: json!([]),
            initial_status: "PENDING",
            replay_captures: json!([
                {"id": "ppcap_exp", "status": "COMPLETED", "amount": {"currency_code": "USD", "value": "19.99"}},
                {"id": "ppcap_extra", "status": "COMPLETED", "amount": {"currency_code": "USD", "value": "19.99"}}
            ]),
        },
        InvalidReplayCase {
            name: "prior capture completes instead of expected capture",
            order_id: "pp_imm_other_complete",
            prior_captures: json!([
                {"id": "ppcap_prior_pend", "status": "PENDING", "amount": {"currency_code": "USD", "value": "19.99"}}
            ]),
            initial_status: "PENDING",
            replay_captures: json!([
                {"id": "ppcap_prior_pend", "status": "COMPLETED", "amount": {"currency_code": "USD", "value": "19.99"}},
                {"id": "ppcap_exp", "status": "PENDING", "amount": {"currency_code": "USD", "value": "19.99"}}
            ]),
        },
        InvalidReplayCase {
            name: "DECLINED -> COMPLETED on expected capture",
            order_id: "pp_imm_decl_to_comp",
            prior_captures: json!([]),
            initial_status: "DECLINED",
            replay_captures: json!([
                {"id": "ppcap_exp", "status": "COMPLETED", "amount": {"currency_code": "USD", "value": "19.99"}}
            ]),
        },
        InvalidReplayCase {
            name: "FAILED -> COMPLETED on expected capture",
            order_id: "pp_imm_fail_to_comp",
            prior_captures: json!([]),
            initial_status: "FAILED",
            replay_captures: json!([
                {"id": "ppcap_exp", "status": "COMPLETED", "amount": {"currency_code": "USD", "value": "19.99"}}
            ]),
        },
        InvalidReplayCase {
            name: "COMPLETED -> PENDING regression on expected capture",
            order_id: "pp_imm_comp_to_pend",
            prior_captures: json!([]),
            initial_status: "COMPLETED",
            replay_captures: json!([
                {"id": "ppcap_exp", "status": "PENDING", "amount": {"currency_code": "USD", "value": "19.99"}}
            ]),
        },
    ];

    for case in cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock.orders.lock().unwrap().insert(
            case.order_id.into(),
            json!({
                "id": case.order_id,
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": case.order_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": case.prior_captures}
                }]
            }),
        );
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req
                .entry(format!("cap-{}-0", case.order_id))
                .or_default();
            req0.push_back(PaypalCaptureScript::CaptureWithStatus {
                order_status: "COMPLETED".into(),
                capture_status: case.initial_status.into(),
                capture_id: Some("ppcap_exp".into()),
                delayed_read: false,
                with_dispute: false,
            });
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: json!({
                    "id": case.order_id,
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": case.order_id,
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": case.replay_captures}
                    }]
                }),
            });
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            case.order_id,
            &PaypalProbeOptions {
                approved_order_id: Some(case.order_id.into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "E16 must Fail for {}: {e16:?}",
            case.name
        );
        assert!(
            e16.detail.contains("captures_match=false")
                && e16.detail.contains("ORDER_ALREADY_CAPTURED"),
            "E16 failure for {} must be driven by immediate replay comparison: {}",
            case.name,
            e16.detail
        );
    }
}

#[tokio::test]
async fn claim_probes_e16_retention_checks_timestamps_on_replay_and_final_read() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use time::OffsetDateTime;

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing claim {claim}"))
    };
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |ts: OffsetDateTime| {
        ts.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let nine_hours_ago = fmt(now - time::Duration::hours(9));
    let eight_hours_ago = fmt(now - time::Duration::hours(8));
    let seven_hours_ago = fmt(now - time::Duration::hours(7));
    let two_mins_ago = fmt(now - time::Duration::minutes(2));

    let make_ret_order = |order_id: &str, cap_create_time: Option<&str>| {
        let mut cap = json!({
            "id": "ppcap_ret_ts",
            "status": "COMPLETED",
            "amount": {"currency_code": "USD", "value": "19.99"}
        });
        if let Some(ct) = cap_create_time {
            cap.as_object_mut()
                .unwrap()
                .insert("create_time".into(), json!(ct));
        }
        json!({
            "id": order_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": eight_hours_ago,
            "purchase_units": [{
                "custom_id": order_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [cap]}
            }]
        })
    };

    struct RetentionTsCase<'a> {
        name: &'a str,
        order_id: &'a str,
        before_cap_ct: Option<&'a str>,
        replay_cap_ct: Option<&'a str>,
        after_cap_ct: Option<&'a str>,
        expected: ProbeStatus,
    }
    let cases = [
        RetentionTsCase {
            name: "2m-old capture.create_time on replay only",
            order_id: "pp_ret_ts_replay_2m",
            before_cap_ct: None,
            replay_cap_ct: Some(&two_mins_ago),
            after_cap_ct: None,
            expected: ProbeStatus::Skipped,
        },
        RetentionTsCase {
            name: "2m-old capture.create_time on final read only",
            order_id: "pp_ret_ts_final_2m",
            before_cap_ct: None,
            replay_cap_ct: None,
            after_cap_ct: Some(&two_mins_ago),
            expected: ProbeStatus::Skipped,
        },
        RetentionTsCase {
            name: "pre-order-creation capture.create_time on replay only",
            order_id: "pp_ret_ts_replay_pre",
            before_cap_ct: None,
            replay_cap_ct: Some(&nine_hours_ago),
            after_cap_ct: None,
            expected: ProbeStatus::Failed,
        },
        RetentionTsCase {
            name: "pre-order-creation capture.create_time on final read only",
            order_id: "pp_ret_ts_final_pre",
            before_cap_ct: None,
            replay_cap_ct: None,
            after_cap_ct: Some(&nine_hours_ago),
            expected: ProbeStatus::Failed,
        },
        RetentionTsCase {
            name: "contradictory capture.create_time between initial read and replay",
            order_id: "pp_ret_ts_contradict",
            before_cap_ct: Some(&seven_hours_ago),
            replay_cap_ct: Some(&two_mins_ago),
            after_cap_ct: Some(&seven_hours_ago),
            expected: ProbeStatus::Failed,
        },
        RetentionTsCase {
            name: "unparseable capture.create_time on final read",
            order_id: "pp_ret_ts_bad_final",
            before_cap_ct: None,
            replay_cap_ct: None,
            after_cap_ct: Some("not-rfc3339"),
            expected: ProbeStatus::Failed,
        },
        RetentionTsCase {
            name: "consistent 7h-old capture.create_time on replay and final read passes",
            order_id: "pp_ret_ts_ok",
            before_cap_ct: None,
            replay_cap_ct: Some(&seven_hours_ago),
            after_cap_ct: Some(&seven_hours_ago),
            expected: ProbeStatus::Passed,
        },
    ];

    for case in cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("app_{}", case.order_id);
        let req_id = format!("req_{}", case.order_id);
        h.paypal_mock.orders.lock().unwrap().insert(
            app_id.clone(),
            json!({
                "id": app_id,
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": app_id,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        {
            let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = get_scripts.entry(case.order_id.into()).or_default();
            q.push_back((200, make_ret_order(case.order_id, case.before_cap_ct)));
            q.push_back((200, make_ret_order(case.order_id, case.after_cap_ct)));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            by_req
                .entry(req_id.clone())
                .or_default()
                .push_back(PaypalCaptureScript::Error {
                    status: 200,
                    body: make_ret_order(case.order_id, case.replay_cap_ct),
                });
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            case.order_id,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(case.order_id.into()),
                retention_request_id: Some(req_id),
                retention_expected_capture_id: Some("ppcap_ret_ts".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status, case.expected,
            "E16 retention timestamp case '{}' failed: {e16:?}",
            case.name
        );
    }
}

#[tokio::test]
async fn claim_probes_e16_rejects_multiple_new_captures_and_extra_pending_captures() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use serde_json::Value;
    use time::OffsetDateTime;

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing claim {claim}"))
    };
    let now = OffsetDateTime::parse(
        "2026-01-01T08:00:00.000Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let order_ct = "2026-01-01T00:00:00.000Z";
    let cap_ct = "2026-01-01T01:00:00.000Z";
    let ret_at =
        OffsetDateTime::parse(cap_ct, &time::format_description::well_known::Rfc3339).unwrap();

    // 1. Immediate capture returns two new PENDING captures `[A, B]` or `[B, A]`;
    //    same-key replay completes A while B stays PENDING, new key gets
    //    ORDER_ALREADY_CAPTURED, and retention sample is valid 7 h old.
    //    Both orderings must Fail E16 (and E17).
    for (order_id, initial_pair) in [
        ("pp_two_pend_ab", ["cap_a", "cap_b"]),
        ("pp_two_pend_ba", ["cap_b", "cap_a"]),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock.orders.lock().unwrap().insert(
            order_id.into(),
            json!({
                "id": order_id,
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": order_id,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        let ret_id = format!("ret_{order_id}");
        let ret_req = format!("req_{ret_id}");
        let ret_order = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": order_ct,
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ret_ok",
                    "status": "COMPLETED",
                    "create_time": cap_ct,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_order));

        let initial_captures: Vec<Value> = initial_pair
            .iter()
            .map(|id| {
                json!({
                    "id": id,
                    "status": "PENDING",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                })
            })
            .collect();
        let replay_captures = json!([
            {"id": "cap_a", "status": "COMPLETED", "amount": {"currency_code": "USD", "value": "19.99"}},
            {"id": "cap_b", "status": "PENDING", "amount": {"currency_code": "USD", "value": "19.99"}}
        ]);
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{order_id}-0")).or_default();
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: json!({
                    "id": order_id,
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": order_id,
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": initial_captures}
                    }]
                }),
            });
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: json!({
                    "id": order_id,
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": order_id,
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": replay_captures}
                    }]
                }),
            });
            by_req
                .entry(format!("cap-{order_id}-1"))
                .or_default()
                .push_back(PaypalCaptureScript::Error {
                    status: 422,
                    body: json!({
                        "name": "UNPROCESSABLE_ENTITY",
                        "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
                    }),
                });
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            order_id,
            &PaypalProbeOptions {
                approved_order_id: Some(order_id.into()),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("ppcap_ret_ok".into()),
                retention_captured_at: Some(ret_at),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "E16 must Fail when initial capture creates 2 pending captures ({order_id}): {e16:?}"
        );
        assert!(
            e16.detail.contains("returned 2 newly created captures"),
            "unexpected E16 detail for {order_id}: {}",
            e16.detail
        );
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "E17 must Fail when initial capture creates 2 pending captures ({order_id}): {e17:?}"
        );
    }

    // 2. Prior PENDING capture + 1 new COMPLETED capture must Fail E16 even
    //    when replay is identical and new key gets ORDER_ALREADY_CAPTURED.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock.orders.lock().unwrap().insert(
            "pp_prior_pend_1new".into(),
            json!({
                "id": "pp_prior_pend_1new",
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": "pp_prior_pend_1new",
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_old_pend",
                        "status": "PENDING",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        let ret_order = json!({
            "id": "ret_prior_pend",
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": order_ct,
            "purchase_units": [{
                "custom_id": "ret_prior_pend",
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ret_pp",
                    "status": "COMPLETED",
                    "create_time": cap_ct,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert("ret_prior_pend".into(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert("req-ret-prior-pend".into(), (200, ret_order));
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry("cap-pp_prior_pend_1new-0".into()).or_default();
            req0.push_back(PaypalCaptureScript::CaptureWithStatus {
                order_status: "COMPLETED".into(),
                capture_status: "COMPLETED".into(),
                capture_id: Some("ppcap_new_comp".into()),
                delayed_read: false,
                with_dispute: false,
            });
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "e16-prior-pend",
            &PaypalProbeOptions {
                approved_order_id: Some("pp_prior_pend_1new".into()),
                retention_order_id: Some("ret_prior_pend".into()),
                retention_request_id: Some("req-ret-prior-pend".into()),
                retention_expected_capture_id: Some("ppcap_ret_pp".into()),
                retention_captured_at: Some(ret_at),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "E16 must Fail when a prior PENDING capture remains alongside the new capture: {e16:?}"
        );
        assert!(
            e16.detail.contains("captures_match=false")
                && e16.detail.contains("prior_clean=false")
                && e16.detail.contains("ORDER_ALREADY_CAPTURED"),
            "unexpected E16 detail for prior pending capture: {}",
            e16.detail
        );
    }

    // 3. Retention sample: extra PENDING capture in before_ret (throughout),
    //    replay-only, or final-read-only must Fail E16; earlier DECLINED
    //    attempt alongside the sole COMPLETED capture must still Pass E16.
    let make_ret_with_captures = |order_id: &str, captures: Value| {
        json!({
            "id": order_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": order_ct,
            "purchase_units": [{
                "custom_id": order_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": captures}
            }]
        })
    };
    let sole_completed = json!([{
        "id": "ppcap_ret_sole",
        "status": "COMPLETED",
        "create_time": cap_ct,
        "amount": {"currency_code": "USD", "value": "19.99"}
    }]);
    let completed_plus_pending = json!([
        {
            "id": "ppcap_ret_sole",
            "status": "COMPLETED",
            "create_time": cap_ct,
            "amount": {"currency_code": "USD", "value": "19.99"}
        },
        {
            "id": "ppcap_ret_extra_pend",
            "status": "PENDING",
            "amount": {"currency_code": "USD", "value": "19.99"}
        }
    ]);
    let declined_plus_completed = json!([
        {
            "id": "ppcap_ret_prior_decl",
            "status": "DECLINED",
            "amount": {"currency_code": "USD", "value": "19.99"}
        },
        {
            "id": "ppcap_ret_sole",
            "status": "COMPLETED",
            "create_time": cap_ct,
            "amount": {"currency_code": "USD", "value": "19.99"}
        }
    ]);

    for (name, order_id, before_caps, replay_caps, after_caps, expected) in [
        (
            "extra PENDING present throughout retention reads",
            "pp_ret_pend_all",
            completed_plus_pending.clone(),
            completed_plus_pending.clone(),
            completed_plus_pending.clone(),
            ProbeStatus::Failed,
        ),
        (
            "extra PENDING appears on retention replay",
            "pp_ret_pend_replay",
            sole_completed.clone(),
            completed_plus_pending.clone(),
            sole_completed.clone(),
            ProbeStatus::Failed,
        ),
        (
            "extra PENDING appears on retention final read",
            "pp_ret_pend_final",
            sole_completed.clone(),
            sole_completed.clone(),
            completed_plus_pending,
            ProbeStatus::Failed,
        ),
        (
            "earlier DECLINED capture alongside sole COMPLETED capture passes",
            "pp_ret_decl_ok",
            declined_plus_completed.clone(),
            declined_plus_completed.clone(),
            declined_plus_completed,
            ProbeStatus::Passed,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("app_{order_id}");
        let req_id = format!("req_{order_id}");
        h.paypal_mock.orders.lock().unwrap().insert(
            app_id.clone(),
            json!({
                "id": app_id,
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": app_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_app_prior_decl",
                        "status": "DECLINED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(PaypalCaptureScript::CaptureWithStatus {
                order_status: "COMPLETED".into(),
                capture_status: "PENDING".into(),
                capture_id: Some("ppcap_app_new".into()),
                delayed_read: false,
                with_dispute: false,
            });
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: json!({
                    "id": app_id,
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": app_id,
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [
                            {"id": "ppcap_app_prior_decl", "status": "DECLINED", "amount": {"currency_code": "USD", "value": "19.99"}},
                            {"id": "ppcap_app_new", "status": "COMPLETED", "amount": {"currency_code": "USD", "value": "19.99"}}
                        ]}
                    }]
                }),
            });
            by_req
                .entry(req_id.clone())
                .or_default()
                .push_back(PaypalCaptureScript::Error {
                    status: 200,
                    body: make_ret_with_captures(order_id, replay_caps),
                });
        }
        {
            let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let app_q = get_scripts.entry(app_id.clone()).or_default();
            app_q.push_back((
                200,
                json!({
                    "id": app_id,
                    "status": "APPROVED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": app_id,
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [{
                            "id": "ppcap_app_prior_decl",
                            "status": "DECLINED",
                            "amount": {"currency_code": "USD", "value": "19.99"}
                        }]}
                    }]
                }),
            ));
            app_q.push_back((
                200,
                json!({
                    "id": app_id,
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": app_id,
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [
                            {"id": "ppcap_app_prior_decl", "status": "DECLINED", "amount": {"currency_code": "USD", "value": "19.99"}},
                            {"id": "ppcap_app_new", "status": "PENDING", "amount": {"currency_code": "USD", "value": "19.99"}}
                        ]}
                    }]
                }),
            ));
            app_q.push_back((
                200,
                json!({
                    "id": app_id,
                    "status": "COMPLETED",
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": app_id,
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [
                            {"id": "ppcap_app_prior_decl", "status": "DECLINED", "amount": {"currency_code": "USD", "value": "19.99"}},
                            {"id": "ppcap_app_new", "status": "COMPLETED", "amount": {"currency_code": "USD", "value": "19.99"}}
                        ]}
                    }]
                }),
            ));
            let q = get_scripts.entry(order_id.into()).or_default();
            q.push_back((200, make_ret_with_captures(order_id, before_caps)));
            q.push_back((200, make_ret_with_captures(order_id, after_caps)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            order_id,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(order_id.into()),
                retention_request_id: Some(req_id),
                retention_expected_capture_id: Some("ppcap_ret_sole".into()),
                retention_captured_at: Some(ret_at),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status, expected,
            "E16 retention case '{name}' failed: {e16:?}"
        );
        assert!(
            e16.detail.contains(order_id) && !e16.detail.contains("post-replay immediate read"),
            "E16 retention case '{name}' must reach the retention check for {order_id}: {e16:?}"
        );
    }
}

#[tokio::test]
async fn claim_probes_preserve_subsecond_rfc3339_instants_and_boundaries() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use time::OffsetDateTime;

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing claim {claim}"))
    };
    let parse_ts =
        |s: &str| OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap();
    let now = parse_ts("2026-01-01T08:00:00.000Z");

    // 1. E16 6 h boundary + sub-second equality + sub-second monotonicity.
    let make_ret = |order_id: &str, order_ct: &str, cap_ct: Option<&str>, cap_ut: Option<&str>| {
        let mut cap = json!({
            "id": "ppcap_subsec",
            "status": "COMPLETED",
            "amount": {"currency_code": "USD", "value": "19.99"}
        });
        if let Some(ct) = cap_ct {
            cap.as_object_mut()
                .unwrap()
                .insert("create_time".into(), json!(ct));
        }
        if let Some(ut) = cap_ut {
            cap.as_object_mut()
                .unwrap()
                .insert("update_time".into(), json!(ut));
        }
        json!({
            "id": order_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": order_ct,
            "purchase_units": [{
                "custom_id": order_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [cap]}
            }]
        })
    };

    struct SubsecE16Case<'a> {
        name: &'a str,
        order_id: &'a str,
        order_ct: &'a str,
        ret_at: &'a str,
        before_ct: Option<&'a str>,
        replay_ct: Option<&'a str>,
        after_ct: Option<&'a str>,
        after_ut: Option<&'a str>,
        expected: ProbeStatus,
    }
    let e16_cases = [
        SubsecE16Case {
            name: "21599.1s on initial read only -> Skipped",
            order_id: "pp_ss_init_early",
            order_ct: "2026-01-01T00:00:00.000Z",
            ret_at: "2026-01-01T01:00:00.000Z",
            before_ct: Some("2026-01-01T02:00:00.900Z"),
            replay_ct: None,
            after_ct: None,
            after_ut: None,
            expected: ProbeStatus::Skipped,
        },
        SubsecE16Case {
            name: "21599.1s on replay only -> Skipped",
            order_id: "pp_ss_replay_early",
            order_ct: "2026-01-01T00:00:00.000Z",
            ret_at: "2026-01-01T01:00:00.000Z",
            before_ct: None,
            replay_ct: Some("2026-01-01T02:00:00.900Z"),
            after_ct: None,
            after_ut: None,
            expected: ProbeStatus::Skipped,
        },
        SubsecE16Case {
            name: "21599.1s on final read only -> Skipped",
            order_id: "pp_ss_final_early",
            order_ct: "2026-01-01T00:00:00.000Z",
            ret_at: "2026-01-01T01:00:00.000Z",
            before_ct: None,
            replay_ct: None,
            after_ct: Some("2026-01-01T02:00:00.900Z"),
            after_ut: None,
            expected: ProbeStatus::Skipped,
        },
        SubsecE16Case {
            name: "exact 21600.0s boundary -> Passed",
            order_id: "pp_ss_exact_6h",
            order_ct: "2026-01-01T00:00:00.000Z",
            ret_at: "2026-01-01T02:00:00.000Z",
            before_ct: Some("2026-01-01T02:00:00.000Z"),
            replay_ct: Some("2026-01-01T02:00:00.000Z"),
            after_ct: Some("2026-01-01T02:00:00.000Z"),
            after_ut: None,
            expected: ProbeStatus::Passed,
        },
        SubsecE16Case {
            name: "distinct sub-second create_time (.100Z vs .900Z) -> Failed",
            order_id: "pp_ss_conflict",
            order_ct: "2026-01-01T00:00:00.000Z",
            ret_at: "2026-01-01T01:00:00.000Z",
            before_ct: Some("2026-01-01T01:00:00.100Z"),
            replay_ct: Some("2026-01-01T01:00:00.900Z"),
            after_ct: Some("2026-01-01T01:00:00.100Z"),
            after_ut: None,
            expected: ProbeStatus::Failed,
        },
        SubsecE16Case {
            name: "same instant across RFC3339 offsets (.100Z vs .100+00:00 vs +01:00) -> Passed",
            order_id: "pp_ss_same_instant",
            order_ct: "2026-01-01T00:00:00.000Z",
            ret_at: "2026-01-01T01:00:00.000Z",
            before_ct: Some("2026-01-01T01:00:00.100Z"),
            replay_ct: Some("2026-01-01T01:00:00.100+00:00"),
            after_ct: Some("2026-01-01T02:00:00.100+01:00"),
            after_ut: None,
            expected: ProbeStatus::Passed,
        },
        SubsecE16Case {
            name: "capture.create_time 100ms before order.create_time -> Failed",
            order_id: "pp_ss_cap_before_order",
            order_ct: "2026-01-01T01:00:00.500Z",
            ret_at: "2026-01-01T01:00:00.500Z",
            before_ct: None,
            replay_ct: Some("2026-01-01T01:00:00.400Z"),
            after_ct: None,
            after_ut: None,
            expected: ProbeStatus::Failed,
        },
        SubsecE16Case {
            name: "capture.update_time 100ms before capture.create_time -> Failed",
            order_id: "pp_ss_ut_before_ct",
            order_ct: "2026-01-01T01:00:00.000Z",
            ret_at: "2026-01-01T01:00:00.500Z",
            before_ct: Some("2026-01-01T01:00:00.500Z"),
            replay_ct: Some("2026-01-01T01:00:00.500Z"),
            after_ct: Some("2026-01-01T01:00:00.500Z"),
            after_ut: Some("2026-01-01T01:00:00.400Z"),
            expected: ProbeStatus::Failed,
        },
    ];

    for case in e16_cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("app_{}", case.order_id);
        let req_id = format!("req_{}", case.order_id);
        h.paypal_mock.orders.lock().unwrap().insert(
            app_id.clone(),
            json!({
                "id": app_id,
                "status": "APPROVED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": app_id,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        {
            let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = get_scripts.entry(case.order_id.into()).or_default();
            q.push_back((
                200,
                make_ret(case.order_id, case.order_ct, case.before_ct, None),
            ));
            q.push_back((
                200,
                make_ret(case.order_id, case.order_ct, case.after_ct, case.after_ut),
            ));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            by_req
                .entry(req_id.clone())
                .or_default()
                .push_back(PaypalCaptureScript::Error {
                    status: 200,
                    body: make_ret(case.order_id, case.order_ct, case.replay_ct, None),
                });
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            case.order_id,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(case.order_id.into()),
                retention_request_id: Some(req_id),
                retention_expected_capture_id: Some("ppcap_subsec".into()),
                retention_captured_at: Some(parse_ts(case.ret_at)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status, case.expected,
            "E16 sub-second case '{}' failed: {e16:?}",
            case.name
        );
    }

    // 2. E8 1 h (3600 s) observation boundary + sub-second monotonicity.
    for (name, order_id, order_ct, order_ut, expected) in [
        (
            "3599.1s (900ms before 1h) -> Skipped",
            "pp_e8_ss_early",
            "2026-01-01T06:00:00.000Z",
            "2026-01-01T07:00:00.900Z",
            ProbeStatus::Skipped,
        ),
        (
            "exact 3600.0s (1h) -> Passed",
            "pp_e8_ss_exact",
            "2026-01-01T06:00:00.000Z",
            "2026-01-01T07:00:00.000Z",
            ProbeStatus::Passed,
        ),
        (
            "update_time 100ms before create_time -> Failed",
            "pp_e8_ss_before",
            "2026-01-01T06:00:00.500Z",
            "2026-01-01T06:00:00.400Z",
            ProbeStatus::Failed,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock.orders.lock().unwrap().insert(
            order_id.into(),
            json!({
                "id": order_id,
                "status": "APPROVED",
                "intent": "CAPTURE",
                "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
                "payment_source": {"paypal": {}},
                "create_time": order_ct,
                "update_time": order_ut,
                "purchase_units": [{
                    "custom_id": order_id,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]
            }),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            order_id,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(order_id.into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(
            e8.status, expected,
            "E8 sub-second case '{name}' failed: {e8:?}"
        );
    }

    // 3. E14 TTL + approval window (10800s + 10800s = 21600s) boundary.
    for (name, order_id, order_ct, expected) in [
        (
            "21599.1s (900ms before window) -> Skipped",
            "pp_e14_ss_early",
            "2026-01-01T02:00:00.900Z",
            ProbeStatus::Skipped,
        ),
        (
            "exact 21600.0s window -> Passed",
            "pp_e14_ss_exact",
            "2026-01-01T02:00:00.000Z",
            ProbeStatus::Passed,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        h.paypal_mock.orders.lock().unwrap().insert(
            order_id.into(),
            json!({
                "id": order_id,
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "create_time": order_ct,
                "purchase_units": [{
                    "custom_id": order_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_e14_ss",
                        "status": "COMPLETED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            order_id,
            &PaypalProbeOptions {
                completed_order_id: Some(order_id.into()),
                order_ttl_seconds: Some(10_800),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        assert_eq!(
            e14.status, expected,
            "E14 sub-second case '{name}' failed: {e14:?}"
        );
    }
}

#[tokio::test]
async fn claim_probes_e16_checks_intervening_and_post_replay_order_reads() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use serde_json::Value;
    use time::OffsetDateTime;

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing claim {claim}"))
    };
    let now = OffsetDateTime::parse(
        "2026-01-01T08:00:00.000Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let order_ct = "2026-01-01T00:00:00.000Z";
    let cap_ct = "2026-01-01T01:00:00.000Z";
    let ret_at =
        OffsetDateTime::parse(cap_ct, &time::format_description::well_known::Rfc3339).unwrap();

    let cap = |id: &str, status: &str| {
        json!({
            "id": id,
            "status": status,
            "amount": {"currency_code": "USD", "value": "19.99"}
        })
    };
    let make_order = |order_id: &str, status: &str, captures: Vec<Value>| {
        json!({
            "id": order_id,
            "status": status,
            "intent": "CAPTURE",
            "purchase_units": [{
                "custom_id": order_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": captures}
            }]
        })
    };

    struct InterveningCase {
        name: &'static str,
        order_id: &'static str,
        captured_order_id: Option<&'static str>,
        before_caps: Vec<Value>,
        captured_caps: Vec<Value>,
        intervening_reads: Vec<Vec<Value>>,
        replayed_caps: Vec<Value>,
        post_replay_caps: Vec<Value>,
        ret_extra_caps: Vec<Value>,
        expected_e16: ProbeStatus,
        expected_e17: ProbeStatus,
    }

    let cases = [
        InterveningCase {
            name: "intervening read shows [A COMPLETED, B COMPLETED]",
            order_id: "pp_int_ab_comp",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![cap("cap_a", "COMPLETED"), cap("cap_b", "COMPLETED")]],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Failed,
        },
        InterveningCase {
            name: "intervening read shows [A COMPLETED, B PENDING]",
            order_id: "pp_int_ab_pend",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![cap("cap_a", "COMPLETED"), cap("cap_b", "PENDING")]],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Failed,
        },
        InterveningCase {
            name: "intervening read 1 shows B COMPLETED then read 2 shows A COMPLETED",
            order_id: "pp_int_b_then_a_comp",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![
                vec![cap("cap_b", "COMPLETED")],
                vec![cap("cap_a", "COMPLETED")],
            ],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Failed,
        },
        InterveningCase {
            name: "intervening read 1 shows B PENDING then read 2 shows A COMPLETED",
            order_id: "pp_int_b_then_a_pend",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![
                vec![cap("cap_b", "PENDING")],
                vec![cap("cap_a", "COMPLETED")],
            ],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Failed,
        },
        InterveningCase {
            name: "captured.id != approved_id fails both E16 and E17",
            order_id: "pp_cap_wrong_id",
            captured_order_id: Some("pp_other_order"),
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![cap("cap_a", "COMPLETED")]],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Failed,
        },
        InterveningCase {
            name: "new DECLINED capture not in prior_capture_ids on intervening read fails E16 and E17",
            order_id: "pp_int_new_decl",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![cap("cap_new_decl", "DECLINED"), cap("cap_a", "COMPLETED")]],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Failed,
        },
        InterveningCase {
            name: "new DECLINED capture on early stale intervening read before expected capture fails E16 and E17",
            order_id: "pp_int_stale_new_decl",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![
                vec![cap("cap_new_decl", "DECLINED")],
                vec![cap("cap_a", "COMPLETED")],
            ],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Failed,
        },
        InterveningCase {
            name: "captured=PENDING -> intervening=COMPLETED -> replayed=PENDING oscillation fails E16",
            order_id: "pp_int_p_c_p",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "PENDING")],
            intervening_reads: vec![vec![cap("cap_a", "COMPLETED")]],
            replayed_caps: vec![cap("cap_a", "PENDING")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Passed,
        },
        InterveningCase {
            name: "post-replay immediate read shows [A COMPLETED, B COMPLETED]",
            order_id: "pp_post_imm_ab",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![cap("cap_a", "COMPLETED")]],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED"), cap("cap_b", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Passed,
        },
        InterveningCase {
            name: "post-replay immediate read returns empty captures: [] -> E16 Failed",
            order_id: "pp_post_imm_empty",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![cap("cap_a", "COMPLETED")]],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Passed,
        },
        InterveningCase {
            name: "post-replay immediate read returns [DECLINED]-only (expected capture vanished) -> E16 Failed",
            order_id: "pp_post_imm_decl_only",
            captured_order_id: None,
            before_caps: vec![cap("cap_decl", "DECLINED")],
            captured_caps: vec![cap("cap_decl", "DECLINED"), cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![cap("cap_decl", "DECLINED"), cap("cap_a", "COMPLETED")]],
            replayed_caps: vec![cap("cap_decl", "DECLINED"), cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_decl", "DECLINED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Passed,
        },
        InterveningCase {
            name: "captured=PENDING -> replayed=COMPLETED -> after_imm=PENDING regression -> E16 Failed",
            order_id: "pp_post_imm_regress",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "PENDING")],
            intervening_reads: vec![vec![cap("cap_a", "PENDING")]],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "PENDING")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Passed,
        },
        InterveningCase {
            name: "new FAILED capture appearing on post-replay immediate read -> E16 Failed",
            order_id: "pp_post_imm_new_fail",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![cap("cap_a", "COMPLETED")]],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED"), cap("cap_new_fail", "FAILED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Passed,
        },
        InterveningCase {
            name: "dropped historical DECLINED capture on post-replay immediate read -> E16 Failed",
            order_id: "pp_post_imm_drop_hist",
            captured_order_id: None,
            before_caps: vec![cap("cap_decl", "DECLINED")],
            captured_caps: vec![cap("cap_decl", "DECLINED"), cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![cap("cap_decl", "DECLINED"), cap("cap_a", "COMPLETED")]],
            replayed_caps: vec![cap("cap_decl", "DECLINED"), cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Failed,
            expected_e17: ProbeStatus::Passed,
        },
        InterveningCase {
            name: "empty read 1 while waiting for A then read 2 shows A COMPLETED -> Passed",
            order_id: "pp_int_empty_then_a",
            captured_order_id: None,
            before_caps: vec![],
            captured_caps: vec![cap("cap_a", "COMPLETED")],
            intervening_reads: vec![vec![], vec![cap("cap_a", "COMPLETED")]],
            replayed_caps: vec![cap("cap_a", "COMPLETED")],
            post_replay_caps: vec![cap("cap_a", "COMPLETED")],
            ret_extra_caps: vec![],
            expected_e16: ProbeStatus::Passed,
            expected_e17: ProbeStatus::Passed,
        },
        InterveningCase {
            name: "read 1 shows prior DECLINED+FAILED then read 2 shows A COMPLETED (and retention has DECLINED+FAILED) -> Passed",
            order_id: "pp_int_decl_fail_ok",
            captured_order_id: None,
            before_caps: vec![cap("cap_decl", "DECLINED"), cap("cap_fail", "FAILED")],
            captured_caps: vec![
                cap("cap_decl", "DECLINED"),
                cap("cap_fail", "FAILED"),
                cap("cap_a", "PENDING"),
            ],
            intervening_reads: vec![
                vec![cap("cap_decl", "DECLINED"), cap("cap_fail", "FAILED")],
                vec![
                    cap("cap_decl", "DECLINED"),
                    cap("cap_fail", "FAILED"),
                    cap("cap_a", "COMPLETED"),
                ],
            ],
            replayed_caps: vec![
                cap("cap_decl", "DECLINED"),
                cap("cap_fail", "FAILED"),
                cap("cap_a", "COMPLETED"),
            ],
            post_replay_caps: vec![
                cap("cap_decl", "DECLINED"),
                cap("cap_fail", "FAILED"),
                cap("cap_a", "COMPLETED"),
            ],
            ret_extra_caps: vec![cap("ret_decl", "DECLINED"), cap("ret_fail", "FAILED")],
            expected_e16: ProbeStatus::Passed,
            expected_e17: ProbeStatus::Passed,
        },
    ];

    for case in cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ret_id = format!("ret_{}", case.order_id);
        let ret_req = format!("req_{ret_id}");

        let mut ret_caps = case.ret_extra_caps;
        ret_caps.push(json!({
            "id": "ppcap_ret_ok",
            "status": "COMPLETED",
            "create_time": cap_ct,
            "amount": {"currency_code": "USD", "value": "19.99"}
        }));
        let ret_order = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": order_ct,
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": ret_caps}
            }]
        });
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_order));

        // Script GET responses on approved_id in exact sequence:
        // #1 pre-capture read, #2.. intervening E17 reads, final post-replay read.
        {
            let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = get_scripts.entry(case.order_id.into()).or_default();
            q.push_back((200, make_order(case.order_id, "APPROVED", case.before_caps)));
            for read_caps in case.intervening_reads {
                let read_status = if read_caps.iter().any(|c| {
                    matches!(
                        c.get("status").and_then(|s| s.as_str()),
                        Some("COMPLETED" | "PENDING")
                    )
                }) {
                    "COMPLETED"
                } else {
                    "APPROVED"
                };
                q.push_back((200, make_order(case.order_id, read_status, read_caps)));
            }
            q.push_back((
                200,
                make_order(case.order_id, "COMPLETED", case.post_replay_caps),
            ));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req
                .entry(format!("cap-{}-0", case.order_id))
                .or_default();
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: make_order(
                    case.captured_order_id.unwrap_or(case.order_id),
                    "COMPLETED",
                    case.captured_caps,
                ),
            });
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: make_order(case.order_id, "COMPLETED", case.replayed_caps),
            });
            by_req
                .entry(format!("cap-{}-1", case.order_id))
                .or_default()
                .push_back(PaypalCaptureScript::Error {
                    status: 422,
                    body: json!({
                        "name": "UNPROCESSABLE_ENTITY",
                        "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
                    }),
                });
        }

        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            case.order_id,
            &PaypalProbeOptions {
                approved_order_id: Some(case.order_id.into()),
                settle_probe_reads: 3,
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("ppcap_ret_ok".into()),
                retention_captured_at: Some(ret_at),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e16.status, case.expected_e16,
            "E16 intervening/post-replay read case '{}' failed: {e16:?}",
            case.name
        );
        assert_eq!(
            e17.status, case.expected_e17,
            "E17 intervening/post-replay read case '{}' failed: {e17:?}",
            case.name
        );
        if case.order_id.starts_with("pp_post_imm_") {
            assert!(
                e16.detail.contains("post-replay immediate read"),
                "post-replay case '{}' must fail specifically on after_imm: {e16:?}",
                case.name
            );
        }
        if case.order_id == "pp_int_p_c_p" {
            assert!(
                e16.detail.contains("no_completed_regression=false"),
                "oscillation case '{}' must fail specifically on completed regression: {e16:?}",
                case.name
            );
        }
        if case.order_id == "pp_cap_wrong_id" {
            assert!(
                e16.detail.contains("same_order=false") && e17.detail.contains("pp_other_order"),
                "wrong captured.id case must cite mismatched order id in both E16 and E17: {e16:?} / {e17:?}"
            );
        }
    }
}

#[tokio::test]
async fn claim_probes_e16_forbids_refunded_reversed_and_unknown_second_captures_everywhere() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use serde_json::Value;
    use time::OffsetDateTime;

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing claim {claim}"))
    };
    let now = OffsetDateTime::parse(
        "2026-01-01T08:00:00.000Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let order_ct = "2026-01-01T00:00:00.000Z";
    let cap_ct = "2026-01-01T01:00:00.000Z";
    let ret_at =
        OffsetDateTime::parse(cap_ct, &time::format_description::well_known::Rfc3339).unwrap();

    let cap_with_opt_status = |id: &str, status: Option<&str>| {
        let mut obj = json!({
            "id": id,
            "amount": {"currency_code": "USD", "value": "19.99"}
        });
        if let Some(st) = status {
            obj.as_object_mut()
                .unwrap()
                .insert("status".into(), json!(st));
        }
        obj
    };
    let make_order = |order_id: &str, status: &str, create_time: Option<&str>, caps: Vec<Value>| {
        let mut obj = json!({
            "id": order_id,
            "status": status,
            "intent": "CAPTURE",
            "purchase_units": [{
                "custom_id": order_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]
        });
        if let Some(ct) = create_time {
            obj.as_object_mut()
                .unwrap()
                .insert("create_time".into(), json!(ct));
        }
        obj
    };

    #[derive(Clone, Copy, Debug)]
    enum Position {
        Before,
        Captured,
        InterveningRead,
        Replayed,
        PostReplayImmediateRead,
        BeforeRet,
        RetReplayed,
        AfterRet,
    }

    let disallowed_statuses: &[(&str, Option<&str>)] = &[
        ("partially_refunded", Some("PARTIALLY_REFUNDED")),
        ("refunded", Some("REFUNDED")),
        ("reversed", Some("REVERSED")),
        ("unknown", Some("SETTLEMENT_DISPUTED")),
        ("missing", None),
    ];
    let positions = [
        Position::Before,
        Position::Captured,
        Position::InterveningRead,
        Position::Replayed,
        Position::PostReplayImmediateRead,
        Position::BeforeRet,
        Position::RetReplayed,
        Position::AfterRet,
    ];

    for &(st_label, bad_status) in disallowed_statuses {
        for pos in positions {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!("pp_dis_{st_label}_{pos:?}").to_ascii_lowercase();
            let app_id = format!("app_{tag}");
            let ret_id = format!("ret_{tag}");
            let ret_req = format!("req_{ret_id}");

            let prior_decl = cap_with_opt_status("cap_hist", Some("DECLINED"));
            let bad_hist = cap_with_opt_status("cap_hist", bad_status);
            let bad_extra = cap_with_opt_status("cap_other", bad_status);
            let exp_cap = cap_with_opt_status("cap_exp", Some("COMPLETED"));
            let ret_sole = json!({
                "id": "ppcap_ret_exp",
                "status": "COMPLETED",
                "create_time": cap_ct,
                "amount": {"currency_code": "USD", "value": "19.99"}
            });

            // Build immediate sample responses; inject the disallowed status at
            // the targeted position only (with Before also keeping a clean
            // subsequent history to prove pre-capture read alone fails closed).
            let before_caps = match pos {
                Position::Before => vec![bad_hist.clone()],
                Position::Captured
                | Position::InterveningRead
                | Position::Replayed
                | Position::PostReplayImmediateRead => {
                    vec![prior_decl.clone()]
                }
                _ => vec![],
            };
            let captured_caps = match pos {
                Position::Captured => vec![bad_hist.clone(), exp_cap.clone()],
                Position::InterveningRead
                | Position::Replayed
                | Position::PostReplayImmediateRead => {
                    vec![prior_decl.clone(), exp_cap.clone()]
                }
                _ => vec![exp_cap.clone()],
            };
            let intervening_caps = match pos {
                Position::InterveningRead => vec![bad_hist.clone(), exp_cap.clone()],
                Position::Captured | Position::Replayed | Position::PostReplayImmediateRead => {
                    vec![prior_decl.clone(), exp_cap.clone()]
                }
                _ => vec![exp_cap.clone()],
            };
            let replayed_caps = match pos {
                Position::Replayed | Position::Captured => vec![bad_hist.clone(), exp_cap.clone()],
                Position::InterveningRead | Position::PostReplayImmediateRead => {
                    vec![prior_decl.clone(), exp_cap.clone()]
                }
                _ => vec![exp_cap.clone()],
            };
            let post_imm_caps = match pos {
                Position::PostReplayImmediateRead | Position::Captured | Position::Replayed => {
                    vec![bad_hist.clone(), exp_cap.clone()]
                }
                Position::InterveningRead => vec![prior_decl.clone(), exp_cap.clone()],
                _ => vec![exp_cap.clone()],
            };

            // Build retention sample responses.
            let before_ret_caps = match pos {
                Position::BeforeRet => vec![bad_extra.clone(), ret_sole.clone()],
                _ => vec![ret_sole.clone()],
            };
            let replay_ret_caps = match pos {
                Position::BeforeRet | Position::RetReplayed => {
                    vec![bad_extra.clone(), ret_sole.clone()]
                }
                _ => vec![ret_sole.clone()],
            };
            let after_ret_caps = match pos {
                Position::BeforeRet | Position::RetReplayed | Position::AfterRet => {
                    vec![bad_extra.clone(), ret_sole.clone()]
                }
                _ => vec![ret_sole.clone()],
            };

            {
                let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let app_q = get_scripts.entry(app_id.clone()).or_default();
                app_q.push_back((200, make_order(&app_id, "APPROVED", None, before_caps)));
                app_q.push_back((
                    200,
                    make_order(&app_id, "COMPLETED", None, intervening_caps),
                ));
                app_q.push_back((200, make_order(&app_id, "COMPLETED", None, post_imm_caps)));

                let ret_q = get_scripts.entry(ret_id.clone()).or_default();
                ret_q.push_back((
                    200,
                    make_order(&ret_id, "COMPLETED", Some(order_ct), before_ret_caps),
                ));
                ret_q.push_back((
                    200,
                    make_order(&ret_id, "COMPLETED", Some(order_ct), after_ret_caps),
                ));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
                req0.push_back(PaypalCaptureScript::Error {
                    status: 200,
                    body: make_order(&app_id, "COMPLETED", None, captured_caps),
                });
                req0.push_back(PaypalCaptureScript::Error {
                    status: 200,
                    body: make_order(&app_id, "COMPLETED", None, replayed_caps),
                });
                by_req
                    .entry(format!("cap-{app_id}-1"))
                    .or_default()
                    .push_back(PaypalCaptureScript::Error {
                        status: 422,
                        body: json!({
                            "name": "UNPROCESSABLE_ENTITY",
                            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
                        }),
                    });
                by_req
                    .entry(ret_req.clone())
                    .or_default()
                    .push_back(PaypalCaptureScript::Error {
                        status: 200,
                        body: make_order(&ret_id, "COMPLETED", Some(order_ct), replay_ret_caps),
                    });
            }

            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(app_id),
                    settle_probe_reads: 1,
                    retention_order_id: Some(ret_id),
                    retention_request_id: Some(ret_req),
                    retention_expected_capture_id: Some("ppcap_ret_exp".into()),
                    retention_captured_at: Some(ret_at),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e16 = find(&out, "E16");
            assert_eq!(
                e16.status,
                ProbeStatus::Failed,
                "E16 must Fail for disallowed status {st_label:?} ({bad_status:?}) at position {pos:?}: {e16:?}"
            );
            match pos {
                Position::Before => assert!(
                    e16.detail.contains("prior_clean=false")
                        && e16.detail.contains("captures_match=true")
                        && e16.detail.contains("intervening_reads_clean=true"),
                    "Before ({st_label:?}) must fail specifically on prior_clean: {e16:?}"
                ),
                Position::Captured => assert!(
                    e16.detail.contains("captures_match=false")
                        && e16.detail.contains("prior_clean=true")
                        && e16.detail.contains("intervening_reads_clean=true"),
                    "Captured ({st_label:?}) must fail specifically on immediate replay captures_match: {e16:?}"
                ),
                Position::InterveningRead => {
                    assert!(
                        e16.detail.contains("intervening_reads_clean=false")
                            && e16.detail.contains("prior_clean=true")
                            && e16.detail.contains("captures_match=true"),
                        "InterveningRead ({st_label:?}) must fail specifically on intervening read: {e16:?}"
                    );
                    assert_eq!(
                        find(&out, "E17").status,
                        ProbeStatus::Failed,
                        "E17 must also Fail on InterveningRead ({st_label:?})"
                    );
                }
                Position::Replayed => assert!(
                    e16.detail.contains("captures_match=false")
                        && e16.detail.contains("prior_clean=true")
                        && e16.detail.contains("intervening_reads_clean=true"),
                    "Replayed ({st_label:?}) must fail specifically on immediate replay captures_match: {e16:?}"
                ),
                Position::PostReplayImmediateRead => assert!(
                    e16.detail.contains("post-replay immediate read"),
                    "PostReplayImmediateRead ({st_label:?}) must fail specifically on after_imm: {e16:?}"
                ),
                Position::BeforeRet => assert!(
                    e16.detail.contains("pre-replay retention order"),
                    "BeforeRet ({st_label:?}) must fail specifically on before_ret: {e16:?}"
                ),
                Position::RetReplayed => assert!(
                    e16.detail.contains("6 h retention replay on"),
                    "RetReplayed ({st_label:?}) must fail specifically on ret_replayed: {e16:?}"
                ),
                Position::AfterRet => assert!(
                    e16.detail.contains("post-replay read of"),
                    "AfterRet ({st_label:?}) must fail specifically on after_ret: {e16:?}"
                ),
            }
        }
    }
}

#[tokio::test]
async fn claim_probes_e14_shared_order_cross_checks_e16_and_e8() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::Value;
    use time::OffsetDateTime;

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing claim {claim}"))
    };
    let now = OffsetDateTime::parse(
        "2026-01-01T10:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let order_ct = "2026-01-01T02:00:00Z";
    let cap_ct = "2026-01-01T03:00:00Z";
    let ret_at = now - time::Duration::hours(7);

    let make_order = |order_id: &str, status: &str, captures: Vec<Value>| {
        json!({
            "id": order_id,
            "status": status,
            "intent": "CAPTURE",
            "create_time": order_ct,
            "purchase_units": [{
                "custom_id": order_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": captures}
            }]
        })
    };
    let cap = |id: &str, status: &str, with_ct: bool| {
        let mut obj = json!({
            "id": id,
            "status": status,
            "amount": {"currency_code": "USD", "value": "19.99"}
        });
        if with_ct {
            obj.as_object_mut()
                .unwrap()
                .insert("create_time".into(), json!(cap_ct));
        }
        obj
    };

    // 1. E14 shares --paypal-retention-order with E16.
    struct SharedRetentionCase {
        name: &'static str,
        tag: &'static str,
        e14_body: Value,
        expected_e16: ProbeStatus,
        expected_e14: ProbeStatus,
    }
    let ret_sole = vec![
        cap("cap_ret_decl", "DECLINED", false),
        cap("cap_ret_r", "COMPLETED", true),
    ];
    let shared_ret_cases = [
        SharedRetentionCase {
            name: "E14 sees two completed captures [R, B] on shared retention order -> E16 Fails",
            tag: "ret_two_completed",
            e14_body: make_order(
                "pp_shared_ret_ret_two_completed",
                "COMPLETED",
                vec![
                    cap("cap_ret_decl", "DECLINED", false),
                    cap("cap_ret_r", "COMPLETED", true),
                    cap("cap_ret_b", "COMPLETED", true),
                ],
            ),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Passed,
        },
        SharedRetentionCase {
            name: "E14 sees extra PENDING capture on shared retention order -> E16 Fails",
            tag: "ret_extra_pending",
            e14_body: make_order(
                "pp_shared_ret_ret_extra_pending",
                "COMPLETED",
                vec![
                    cap("cap_ret_decl", "DECLINED", false),
                    cap("cap_ret_r", "COMPLETED", true),
                    cap("cap_ret_b", "PENDING", false),
                ],
            ),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Passed,
        },
        SharedRetentionCase {
            name: "E14 sees PARTIALLY_REFUNDED capture on shared retention order -> E16 Fails",
            tag: "ret_part_refund",
            e14_body: make_order(
                "pp_shared_ret_ret_part_refund",
                "COMPLETED",
                vec![
                    cap("cap_ret_decl", "DECLINED", false),
                    cap("cap_ret_r", "COMPLETED", true),
                    cap("cap_ret_b", "PARTIALLY_REFUNDED", false),
                ],
            ),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Passed,
        },
        SharedRetentionCase {
            name: "E14 sees empty captures [] (vanished R) on shared retention order -> E16 Fails",
            tag: "ret_vanished",
            e14_body: make_order("pp_shared_ret_ret_vanished", "COMPLETED", vec![]),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Skipped,
        },
        SharedRetentionCase {
            name: "E14 returns wrong order.id on shared retention order -> E16 and E14 Fail",
            tag: "ret_wrong_id",
            e14_body: make_order("pp_wrong_order", "COMPLETED", ret_sole.clone()),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Failed,
        },
        SharedRetentionCase {
            name: "E14 returns Shape decode error (missing amount.value) on shared retention order -> E16 and E14 Fail",
            tag: "ret_shape_err",
            e14_body: make_order(
                "pp_shared_ret_ret_shape_err",
                "COMPLETED",
                vec![
                    cap("cap_ret_decl", "DECLINED", false),
                    cap("cap_ret_r", "COMPLETED", true),
                    json!({
                        "id": "cap_ret_b",
                        "status": "COMPLETED",
                        "amount": {"currency_code": "USD"}
                    }),
                ],
            ),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Failed,
        },
        SharedRetentionCase {
            name: "clean shared retention order control -> E16 and E14 Pass",
            tag: "ret_clean_ok",
            e14_body: make_order("pp_shared_ret_ret_clean_ok", "COMPLETED", ret_sole.clone()),
            expected_e16: ProbeStatus::Passed,
            expected_e14: ProbeStatus::Passed,
        },
    ];

    for case in shared_ret_cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_app_{}", case.tag);
        let ret_id = format!("pp_shared_ret_{}", case.tag);
        let ret_req = format!("req_{ret_id}");
        let ret_clean = make_order(&ret_id, "COMPLETED", ret_sole.clone());
        let app_clean = make_order(
            &app_id,
            "COMPLETED",
            vec![cap("cap_app_a", "COMPLETED", false)],
        );

        {
            let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let app_q = get_scripts.entry(app_id.clone()).or_default();
            app_q.push_back((200, make_order(&app_id, "APPROVED", vec![])));
            app_q.push_back((200, app_clean.clone()));
            app_q.push_back((200, app_clean.clone()));

            // #1 E16 before_ret, #2 E16 after_ret, #3 E14 completed_order read
            let ret_q = get_scripts.entry(ret_id.clone()).or_default();
            ret_q.push_back((200, ret_clean.clone()));
            ret_q.push_back((200, ret_clean.clone()));
            ret_q.push_back((200, case.e14_body));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: app_clean.clone(),
            });
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: app_clean,
            });
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(PaypalCaptureScript::Error {
                    status: 422,
                    body: json!({
                        "name": "UNPROCESSABLE_ENTITY",
                        "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
                    }),
                });
            by_req
                .entry(ret_req.clone())
                .or_default()
                .push_back(PaypalCaptureScript::Error {
                    status: 200,
                    body: ret_clean,
                });
        }

        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            case.tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                settle_probe_reads: 1,
                retention_order_id: Some(ret_id.clone()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret_r".into()),
                retention_captured_at: Some(ret_at),
                completed_order_id: Some(ret_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e14 = find(&out, "E14");
        assert_eq!(
            e16.status, case.expected_e16,
            "E16 case '{}': {e16:?}",
            case.name
        );
        assert_eq!(
            e14.status, case.expected_e14,
            "E14 case '{}': {e14:?}",
            case.name
        );
        let report = ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: out,
        };
        assert_eq!(
            report.has_failures(),
            case.expected_e16 == ProbeStatus::Failed || case.expected_e14 == ProbeStatus::Failed,
            "report.has_failures() mismatch for '{}'",
            case.name
        );
        if case.expected_e16 == ProbeStatus::Failed {
            assert!(
                e16.detail.contains("later E14 read of shared"),
                "E16 failure detail for '{}' must cite shared E14 read: {e16:?}",
                case.name
            );
        }
    }

    // 2. E14 shares --paypal-approved-order with E16 (both with and without
    //    retention flags).
    struct SharedApprovedCase {
        name: &'static str,
        tag: &'static str,
        with_retention: bool,
        e14_body: Value,
        expected_e16: ProbeStatus,
        expected_e14: ProbeStatus,
    }
    let shared_app_cases = [
        SharedApprovedCase {
            name: "E14 sees two completed captures [A, B] on shared approved order -> E16 Fails",
            tag: "app_two_completed",
            with_retention: true,
            e14_body: make_order(
                "pp_shared_app_app_two_completed",
                "COMPLETED",
                vec![
                    cap("cap_app_a", "COMPLETED", false),
                    cap("cap_app_b", "COMPLETED", false),
                ],
            ),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Passed,
        },
        SharedApprovedCase {
            name: "E14 sees [A, B] on shared approved order even when E16 had no retention flags -> E16 Fails",
            tag: "app_no_ret_two_completed",
            with_retention: false,
            e14_body: make_order(
                "pp_shared_app_app_no_ret_two_completed",
                "COMPLETED",
                vec![
                    cap("cap_app_a", "COMPLETED", false),
                    cap("cap_app_b", "COMPLETED", false),
                ],
            ),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Passed,
        },
        SharedApprovedCase {
            name: "E14 sees vanished capture [] on shared approved order -> E16 Fails",
            tag: "app_vanished",
            with_retention: true,
            e14_body: make_order("pp_shared_app_app_vanished", "COMPLETED", vec![]),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Skipped,
        },
        SharedApprovedCase {
            name: "E14 sees COMPLETED -> PENDING regression on shared approved order -> E16 Fails",
            tag: "app_regress_pending",
            with_retention: true,
            e14_body: make_order(
                "pp_shared_app_app_regress_pending",
                "COMPLETED",
                vec![cap("cap_app_a", "PENDING", false)],
            ),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Passed,
        },
        SharedApprovedCase {
            name: "E14 returns wrong order.id on shared approved order -> E16 and E14 Fail",
            tag: "app_wrong_id",
            with_retention: true,
            e14_body: make_order(
                "pp_wrong_approved",
                "COMPLETED",
                vec![cap("cap_app_a", "COMPLETED", false)],
            ),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Failed,
        },
        SharedApprovedCase {
            name: "E14 returns Shape decode error (missing capture id) on shared approved order -> E16 and E14 Fail",
            tag: "app_shape_err",
            with_retention: true,
            e14_body: make_order(
                "pp_shared_app_app_shape_err",
                "COMPLETED",
                vec![
                    cap("cap_app_a", "COMPLETED", false),
                    json!({
                        "status": "COMPLETED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }),
                ],
            ),
            expected_e16: ProbeStatus::Failed,
            expected_e14: ProbeStatus::Failed,
        },
        SharedApprovedCase {
            name: "clean shared approved order control -> E16 and E14 Pass",
            tag: "app_clean_ok",
            with_retention: true,
            e14_body: make_order(
                "pp_shared_app_app_clean_ok",
                "COMPLETED",
                vec![cap("cap_app_a", "COMPLETED", false)],
            ),
            expected_e16: ProbeStatus::Passed,
            expected_e14: ProbeStatus::Passed,
        },
    ];

    for case in shared_app_cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_shared_app_{}", case.tag);
        let ret_id = format!("pp_ret_sep_{}", case.tag);
        let ret_req = format!("req_{ret_id}");
        let app_clean = make_order(
            &app_id,
            "COMPLETED",
            vec![cap("cap_app_a", "COMPLETED", false)],
        );
        let ret_clean = make_order(
            &ret_id,
            "COMPLETED",
            vec![cap("cap_ret_r", "COMPLETED", true)],
        );

        {
            let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            // #1 pre-capture, #2 E17 poll, #3 E16 after_imm, #4 E14 completed_order read
            let app_q = get_scripts.entry(app_id.clone()).or_default();
            app_q.push_back((200, make_order(&app_id, "APPROVED", vec![])));
            app_q.push_back((200, app_clean.clone()));
            app_q.push_back((200, app_clean.clone()));
            app_q.push_back((200, case.e14_body));

            if case.with_retention {
                let ret_q = get_scripts.entry(ret_id.clone()).or_default();
                ret_q.push_back((200, ret_clean.clone()));
                ret_q.push_back((200, ret_clean.clone()));
            }
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: app_clean.clone(),
            });
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: app_clean,
            });
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(PaypalCaptureScript::Error {
                    status: 422,
                    body: json!({
                        "name": "UNPROCESSABLE_ENTITY",
                        "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
                    }),
                });
            if case.with_retention {
                by_req
                    .entry(ret_req.clone())
                    .or_default()
                    .push_back(PaypalCaptureScript::Error {
                        status: 200,
                        body: ret_clean,
                    });
            }
        }

        let mut opts = PaypalProbeOptions {
            approved_order_id: Some(app_id.clone()),
            settle_probe_reads: 1,
            completed_order_id: Some(app_id),
            order_ttl_seconds: Some(3 * 3600),
            now: Some(now),
            ..PaypalProbeOptions::default()
        };
        if case.with_retention {
            opts.retention_order_id = Some(ret_id);
            opts.retention_request_id = Some(ret_req);
            opts.retention_expected_capture_id = Some("cap_ret_r".into());
            opts.retention_captured_at = Some(ret_at);
        }

        let out = run_paypal_probes(h.processors.paypal.as_deref().unwrap(), case.tag, &opts).await;
        let e16 = find(&out, "E16");
        let e14 = find(&out, "E14");
        assert_eq!(
            e16.status, case.expected_e16,
            "E16 case '{}': {e16:?}",
            case.name
        );
        assert_eq!(
            e14.status, case.expected_e14,
            "E14 case '{}': {e14:?}",
            case.name
        );
        let report = ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: out,
        };
        assert_eq!(
            report.has_failures(),
            case.expected_e16 == ProbeStatus::Failed || case.expected_e14 == ProbeStatus::Failed,
            "report.has_failures() mismatch for '{}'",
            case.name
        );
    }

    // 3. E14 shares --paypal-approved-instructed-order with E8.
    {
        // Contradiction: E8 observes APPROVED with 0 captures, then E14 sees a capture.
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_shared_inst_contradict";
        {
            let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = get_scripts.entry(inst_id.into()).or_default();
            q.push_back((
                200,
                json!({
                    "id": inst_id,
                    "status": "APPROVED",
                    "intent": "CAPTURE",
                    "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
                    "payment_source": {"paypal": {}},
                    "create_time": order_ct,
                    "update_time": cap_ct,
                    "purchase_units": [{
                        "custom_id": inst_id,
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]
                }),
            ));
            q.push_back((
                200,
                make_order(
                    inst_id,
                    "COMPLETED",
                    vec![cap("cap_inst_1", "COMPLETED", true)],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "inst_e14_contradict",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Failed);
    }
    {
        // Clean control: E8 observes auto-captured order and E14 reads the same completed order.
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_shared_inst_clean";
        let auto_cap_order = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": order_ct,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [cap("cap_inst_1", "COMPLETED", true)]}
            }]
        });
        {
            let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = get_scripts.entry(inst_id.into()).or_default();
            q.push_back((200, auto_cap_order.clone()));
            q.push_back((200, auto_cap_order));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "inst_e14_clean",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
    }
}

#[tokio::test]
async fn claim_probes_e16_e17_reject_unreadable_shape_error_on_intervening_poll() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use serde_json::Value;
    use time::OffsetDateTime;

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing claim {claim}"))
    };
    let now = OffsetDateTime::parse(
        "2026-01-01T10:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let order_ct = "2026-01-01T02:00:00Z";
    let cap_ct = "2026-01-01T03:00:00Z";
    let ret_at = now - time::Duration::hours(7);

    let make_order = |order_id: &str, status: &str, captures: Vec<Value>| {
        json!({
            "id": order_id,
            "status": status,
            "intent": "CAPTURE",
            "create_time": order_ct,
            "purchase_units": [{
                "custom_id": order_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": captures}
            }]
        })
    };
    let cap_a = json!({
        "id": "cap_a",
        "status": "COMPLETED",
        "amount": {"currency_code": "USD", "value": "19.99"}
    });
    let prior_decl = json!({
        "id": "cap_prior_decl",
        "status": "DECLINED",
        "amount": {"currency_code": "USD", "value": "19.99"}
    });

    enum FirstPollPayload {
        Json(Value),
        Raw(String),
    }
    struct ShapeCase {
        name: &'static str,
        order_id: &'static str,
        before_caps: Vec<Value>,
        clean_caps: Vec<Value>,
        first_poll: FirstPollPayload,
        expected: ProbeStatus,
    }

    let cases = [
        ShapeCase {
            name: "first poll has two COMPLETED captures with B.amount.value omitted -> E16 and E17 Fail",
            order_id: "pp_shape_missing_val",
            before_caps: vec![],
            clean_caps: vec![cap_a.clone()],
            first_poll: FirstPollPayload::Json(make_order(
                "pp_shape_missing_val",
                "COMPLETED",
                vec![
                    cap_a.clone(),
                    json!({
                        "id": "cap_b",
                        "status": "COMPLETED",
                        "amount": {"currency_code": "USD"}
                    }),
                ],
            )),
            expected: ProbeStatus::Failed,
        },
        ShapeCase {
            name: "first poll has two COMPLETED captures with B.id omitted -> E16 and E17 Fail",
            order_id: "pp_shape_missing_id",
            before_caps: vec![],
            clean_caps: vec![cap_a.clone()],
            first_poll: FirstPollPayload::Json(make_order(
                "pp_shape_missing_id",
                "COMPLETED",
                vec![
                    cap_a.clone(),
                    json!({
                        "status": "COMPLETED",
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }),
                ],
            )),
            expected: ProbeStatus::Failed,
        },
        ShapeCase {
            name: "first poll returns malformed 200 JSON -> E16 and E17 Fail",
            order_id: "pp_shape_bad_json",
            before_caps: vec![],
            clean_caps: vec![cap_a.clone()],
            first_poll: FirstPollPayload::Raw("{not valid json".to_owned()),
            expected: ProbeStatus::Failed,
        },
        ShapeCase {
            name: "clean empty first poll retries and passes both E16 and E17",
            order_id: "pp_shape_empty_retry",
            before_caps: vec![],
            clean_caps: vec![cap_a.clone()],
            first_poll: FirstPollPayload::Json(make_order(
                "pp_shape_empty_retry",
                "APPROVED",
                vec![],
            )),
            expected: ProbeStatus::Passed,
        },
        ShapeCase {
            name: "clean prior-DECLINED-only first poll retries and passes both E16 and E17",
            order_id: "pp_shape_decl_retry",
            before_caps: vec![prior_decl.clone()],
            clean_caps: vec![prior_decl.clone(), cap_a.clone()],
            first_poll: FirstPollPayload::Json(make_order(
                "pp_shape_decl_retry",
                "APPROVED",
                vec![prior_decl],
            )),
            expected: ProbeStatus::Passed,
        },
    ];

    for case in cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ret_id = format!("ret_{}", case.order_id);
        let ret_req = format!("req_{ret_id}");
        let ret_order = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": order_ct,
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ret_ok",
                    "status": "COMPLETED",
                    "create_time": cap_ct,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_order));

        let pre_order = make_order(case.order_id, "APPROVED", case.before_caps);
        let clean_order = make_order(case.order_id, "COMPLETED", case.clean_caps);
        match case.first_poll {
            FirstPollPayload::Json(poll1) => {
                let mut get_scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = get_scripts.entry(case.order_id.into()).or_default();
                q.push_back((200, pre_order));
                q.push_back((200, poll1));
                q.push_back((200, clean_order.clone()));
                q.push_back((200, clean_order.clone()));
            }
            FirstPollPayload::Raw(raw_poll1) => {
                let mut raw_scripts = h.paypal_mock.order_get_raw_scripts.lock().unwrap();
                let q = raw_scripts.entry(case.order_id.into()).or_default();
                q.push_back((200, pre_order.to_string()));
                q.push_back((200, raw_poll1));
                q.push_back((200, clean_order.to_string()));
                q.push_back((200, clean_order.to_string()));
            }
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req
                .entry(format!("cap-{}-0", case.order_id))
                .or_default();
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: clean_order.clone(),
            });
            req0.push_back(PaypalCaptureScript::Error {
                status: 200,
                body: clean_order,
            });
            by_req
                .entry(format!("cap-{}-1", case.order_id))
                .or_default()
                .push_back(PaypalCaptureScript::Error {
                    status: 422,
                    body: json!({
                        "name": "UNPROCESSABLE_ENTITY",
                        "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
                    }),
                });
        }

        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            case.order_id,
            &PaypalProbeOptions {
                approved_order_id: Some(case.order_id.into()),
                settle_probe_reads: 3,
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("ppcap_ret_ok".into()),
                retention_captured_at: Some(ret_at),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e16.status, case.expected,
            "E16 case '{}': {e16:?}",
            case.name
        );
        assert_eq!(
            e17.status, case.expected,
            "E17 case '{}': {e17:?}",
            case.name
        );
        if case.expected == ProbeStatus::Failed {
            assert!(
                e16.detail.contains("intervening_reads_clean=false")
                    && e16.detail.contains("failed to decode 2xx order payload"),
                "E16 failure for '{}' must cite intervening decode anomaly: {e16:?}",
                case.name
            );
            assert!(
                e17.detail.contains("intervening_anomalies")
                    && e17.detail.contains("failed to decode 2xx order payload"),
                "E17 failure for '{}' must cite intervening decode anomaly: {e17:?}",
                case.name
            );
        }
    }
}

#[tokio::test]
async fn claim_probes_reject_timestamps_before_order_creation() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};

    let find = |outcomes: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing outcome for {claim}: {outcomes:?}"))
            .clone()
    };

    let harness = dual_harness(NO_AUTO_CAPTURE).await;
    let now = harness.clock.now();
    let two_mins_ago = (now - time::Duration::minutes(2))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let two_hours_ago_str = (now - time::Duration::hours(2))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let seven_hours_ago_str = (now - time::Duration::hours(7))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();

    // 1. E8: 2-minute-old instructed wallet order (no update_time) with
    //    --paypal-approved-instructed-at 2 hours ago MUST Fail (never Passed).
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e8_fresh_2m".into(),
        json!({
            "id": "pp_e8_fresh_2m",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": two_mins_ago,
            "purchase_units": [{
                "custom_id": "e8_fresh_2m",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    let out_e8_backdated = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "e8-before-create",
        &PaypalProbeOptions {
            approved_instructed_order_id: Some("pp_e8_fresh_2m".into()),
            approved_instructed_at: Some(now - time::Duration::hours(2)),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    assert_eq!(
        find(&out_e8_backdated, "E8").status,
        ProbeStatus::Failed,
        "E8 must Fail when approved_instructed_at precedes order create_time: {:?}",
        find(&out_e8_backdated, "E8")
    );

    // 2. E8: order whose update_time precedes its own create_time MUST Fail.
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e8_bad_update".into(),
        json!({
            "id": "pp_e8_bad_update",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": two_mins_ago,
            "update_time": two_hours_ago_str,
            "purchase_units": [{
                "custom_id": "e8_bad_update",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    let out_e8_bad_ut = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "e8-bad-update",
        &PaypalProbeOptions {
            approved_instructed_order_id: Some("pp_e8_bad_update".into()),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    assert_eq!(
        find(&out_e8_bad_ut, "E8").status,
        ProbeStatus::Failed,
        "E8 must Fail when order update_time precedes create_time: {:?}",
        find(&out_e8_bad_ut, "E8")
    );

    // 3. E16: 2-minute-old retention order with --paypal-retention-captured-at
    //    7 hours ago MUST Fail (never Passed).
    harness.paypal_mock.orders.lock().unwrap().insert(
        "pp_e16_app_1".into(),
        json!({
            "id": "pp_e16_app_1",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "purchase_units": [{
                "custom_id": "e16_app_1",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    let ret_2m = json!({
        "id": "pp_e16_ret_2m",
        "status": "COMPLETED",
        "intent": "CAPTURE",
        "create_time": two_mins_ago,
        "purchase_units": [{
            "custom_id": "e16_ret_2m",
            "amount": {"currency_code": "USD", "value": "19.99"},
            "payments": {"captures": [{
                "id": "ppcap_ret_2m",
                "status": "COMPLETED",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]}
        }]
    });
    harness
        .paypal_mock
        .orders
        .lock()
        .unwrap()
        .insert("pp_e16_ret_2m".into(), ret_2m.clone());
    harness
        .paypal_mock
        .capture_idempotency
        .lock()
        .unwrap()
        .insert("ret-2m-req".into(), (200, ret_2m));
    let out_e16_backdated = run_paypal_probes(
        harness.processors.paypal.as_deref().unwrap(),
        "e16-before-create",
        &PaypalProbeOptions {
            approved_order_id: Some("pp_e16_app_1".into()),
            retention_order_id: Some("pp_e16_ret_2m".into()),
            retention_request_id: Some("ret-2m-req".into()),
            retention_expected_capture_id: Some("ppcap_ret_2m".into()),
            retention_captured_at: Some(now - time::Duration::hours(7)),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    assert_eq!(
        find(&out_e16_backdated, "E16").status,
        ProbeStatus::Failed,
        "E16 must Fail when retention_captured_at precedes order create_time: {:?}",
        find(&out_e16_backdated, "E16")
    );

    // 4. E16: 7-hour-old order whose capture itself was created only 2 minutes ago
    //    must not satisfy the 6 h retention wait (Skipped).
    let h2 = dual_harness(NO_AUTO_CAPTURE).await;
    h2.paypal_mock.orders.lock().unwrap().insert(
        "pp_e16_app_2".into(),
        json!({
            "id": "pp_e16_app_2",
            "status": "APPROVED",
            "intent": "CAPTURE",
            "purchase_units": [{
                "custom_id": "e16_app_2",
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        }),
    );
    let ret_recent_cap = json!({
        "id": "pp_e16_ret_recent_cap",
        "status": "COMPLETED",
        "intent": "CAPTURE",
        "create_time": seven_hours_ago_str,
        "purchase_units": [{
            "custom_id": "e16_ret_recent_cap",
            "amount": {"currency_code": "USD", "value": "19.99"},
            "payments": {"captures": [{
                "id": "ppcap_recent_cap",
                "status": "COMPLETED",
                "create_time": two_mins_ago,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]}
        }]
    });
    h2.paypal_mock
        .orders
        .lock()
        .unwrap()
        .insert("pp_e16_ret_recent_cap".into(), ret_recent_cap.clone());
    h2.paypal_mock
        .capture_idempotency
        .lock()
        .unwrap()
        .insert("ret-recent-cap-req".into(), (200, ret_recent_cap));
    let out_e16_recent_cap = run_paypal_probes(
        h2.processors.paypal.as_deref().unwrap(),
        "e16-recent-cap",
        &PaypalProbeOptions {
            approved_order_id: Some("pp_e16_app_2".into()),
            retention_order_id: Some("pp_e16_ret_recent_cap".into()),
            retention_request_id: Some("ret-recent-cap-req".into()),
            retention_expected_capture_id: Some("ppcap_recent_cap".into()),
            retention_captured_at: Some(now - time::Duration::hours(7)),
            now: Some(now),
            ..PaypalProbeOptions::default()
        },
    )
    .await;
    assert_eq!(
        find(&out_e16_recent_cap, "E16").status,
        ProbeStatus::Skipped,
        "E16 must not Pass 6 h retention when capture.create_time is only 2 minutes old: {:?}",
        find(&out_e16_recent_cap, "E16")
    );
}

#[tokio::test]
async fn worker_step_6e_rotates_reversal_checked_at_on_unavailable_closed_attempted_orders() {
    let harness = paypal_harness(GateResults::COMPILED).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let t0 = harness.clock.now();
    harness
        .store
        .claim_capture(
            CREATOR,
            BUNDLE,
            "pporder_1",
            t0,
            crate::gate::CAPTURE_LEASE,
            crate::gate::PAYPAL_APPROVAL_WINDOW,
            CaptureTrigger::Poll,
        )
        .await
        .unwrap();
    harness.clock.advance(Duration::from_secs(120));
    assert!(harness
        .memory
        .operator_release_claim(
            CREATOR,
            BUNDLE,
            "pporder_1",
            "ops",
            "ev",
            harness.clock.now()
        )
        .is_some());

    // Advance past recheck_interval so the closed-attempted order is due for step 6e,
    // and make GET /v2/checkout/orders/pporder_1 fail transiently.
    harness
        .clock
        .advance(crate::http_tests::WATCH.recheck_interval + Duration::from_secs(60));
    *harness.paypal_mock.orders_unavailable.lock().unwrap() = true;
    let reads_before = harness.paypal_mock.order_reads.load(Ordering::SeqCst);
    harness.tick(harness.clock.now()).await;
    let reads_after_first = harness.paypal_mock.order_reads.load(Ordering::SeqCst);
    assert_eq!(reads_after_first, reads_before + 1);

    // 60 s later (< recheck_interval 3600 s): reversal_checked_at rotated even on Unavailable,
    // so the order backs off instead of starving the 200-row step 6e batch.
    harness.clock.advance(Duration::from_secs(60));
    harness.tick(harness.clock.now()).await;
    assert_eq!(
        harness.paypal_mock.order_reads.load(Ordering::SeqCst),
        reads_after_first,
        "unreadable closed-attempted order must back off for recheck_interval"
    );
}

#[tokio::test]
async fn rollback_check_refuses_dangling_capture_claim_with_missing_session_row() {
    use crate::store::CorrelationStore;
    let Some((pg, _schema)) = crate::store::postgres_tests::isolated_store("rb_dangling").await
    else {
        return;
    };
    let now = time::OffsetDateTime::now_utc();
    pg.insert_new(crate::store::NewCorrelation {
        creator: CREATOR.to_owned(),
        bundle_id: "RB_DANGLE".to_owned(),
        lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
        reader: "reader".to_owned(),
        asset: "USD".to_owned(),
        amount_minor: 1999,
    })
    .await
    .unwrap();
    sqlx::query(
        "UPDATE correlations SET capture_claim = 'pp_dangling_only', capture_claimed_at = $2 \
         WHERE creator = $1 AND bundle_id = 'RB_DANGLE'",
    )
    .bind(CREATOR)
    .bind(now)
    .execute(pg.pool())
    .await
    .unwrap();

    let harness = paypal_harness(GateResults::COMPILED).await;
    let store: std::sync::Arc<dyn crate::store::CorrelationStore> = std::sync::Arc::new(pg);
    let report = run_rollback_check(
        &store,
        harness.processors.paypal.as_deref(),
        GateResults::COMPILED,
        now,
    )
    .await
    .unwrap();
    assert!(
        !report.is_clean(),
        "rollback check must fail closed when a dangling capture_claim has no ledger session row"
    );
    assert_eq!(report.active_claims.len(), 1);
    assert_eq!(report.active_claims[0].session_id, "pp_dangling_only");
}

#[tokio::test]
async fn claim_probes_round11_shared_order_timestamps_e16_cap_times_and_e8_reconciliation() {
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    let find = |res: &[ProbeOutcome], id: &str| {
        res.iter()
            .find(|r| r.claim == id)
            .unwrap_or_else(|| panic!("missing probe {id}"))
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let ok_cap_script = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured_script = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap();
    let ts = |secs: i64| {
        (now - time::Duration::seconds(secs))
            .format(&Rfc3339)
            .unwrap()
    };

    let t_8h = ts(8 * 3600);
    let t_7h30 = ts(7 * 3600 + 1800);
    let t_7h = ts(7 * 3600);
    let t_6h30 = ts(6 * 3600 + 1800);
    let t_2m = ts(120);
    let t_1m = ts(60);

    // -------------------------------------------------------------------------
    // Finding 1: Conflicting order.create_time (2m -> 8h) across ALL three shared
    // order sources + keeping 2m / omitting create_time on E14 + earlier update_time
    // preceding later create_time.
    // -------------------------------------------------------------------------

    // 1A: --paypal-approved-order == --paypal-completed-order
    //     E16 reads create_time = 2m ago; E14 reads create_time = 8h ago -> E14 & E16 Fail.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r11_imm_ct_conflict";
        let ret_id = "pp_r11_imm_ct_ret";
        let ret_req = format!("req_{ret_id}");
        let ret_order = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ret_1a",
                    "status": "COMPLETED",
                    "create_time": t_7h,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_order));

        let pre_imm = json!({
            "id": ord_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": ord_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let cap_imm_2m = json!({
            "id": ord_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": ord_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_imm_1a",
                    "status": "COMPLETED",
                    "create_time": t_1m,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        let e14_imm_8h = json!({
            "id": ord_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": ord_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_imm_1a",
                    "status": "COMPLETED",
                    "create_time": t_1m,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, pre_imm)); // before
            q.push_back((200, cap_imm_2m.clone())); // intervening #1
            q.push_back((200, cap_imm_2m.clone())); // after_imm
            q.push_back((200, e14_imm_8h)); // E14 read with conflicting 8h create_time
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm_2m.clone())); // captured
            req0.push_back(ok_cap_script(cap_imm_2m)); // replayed
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11_1a",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("ppcap_ret_1a".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // 1A-control + omitted-create_time: when E14 either keeps create_time = 2m ago OR omits
    // create_time altogether after E16 observed create_time = 2m ago, E14 stays Skipped (too recent)
    // and E16 stays Passed (CLI exits 0).
    for omit_e14_ct in [false, true] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = if omit_e14_ct {
            "pp_r11_imm_ct_omitted"
        } else {
            "pp_r11_imm_ct_kept"
        };
        let ret_id = format!("ret_{ord_id}");
        let ret_req = format!("req_{ret_id}");
        let ret_order = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ret_ctrl",
                    "status": "COMPLETED",
                    "create_time": t_7h,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_order));

        let pre_imm = json!({
            "id": ord_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": ord_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let cap_imm_2m = json!({
            "id": ord_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": ord_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_imm_ctrl",
                    "status": "COMPLETED",
                    "create_time": t_1m,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        let e14_imm = if omit_e14_ct {
            json!({
                "id": ord_id,
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "purchase_units": [{
                    "custom_id": ord_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "ppcap_imm_ctrl",
                        "status": "COMPLETED",
                        "create_time": t_1m,
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            })
        } else {
            cap_imm_2m.clone()
        };
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, pre_imm));
            q.push_back((200, cap_imm_2m.clone()));
            q.push_back((200, cap_imm_2m.clone()));
            q.push_back((200, e14_imm));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm_2m.clone()));
            req0.push_back(ok_cap_script(cap_imm_2m));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11_1a_ctrl",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("ppcap_ret_ctrl".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Skipped);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }

    // 1B: E8 --paypal-approved-instructed-order == --paypal-completed-order
    //     Read 1 create_time = 2m ago; Read 2 (E14) create_time = 8h ago -> E14 & E8 Fail.
    //     Control keeping 2m ago -> E8 Passed, E14 Skipped (CLI exits 0).
    for conflict in [true, false] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = if conflict {
            "pp_r11_e8_ct_conflict"
        } else {
            "pp_r11_e8_ct_kept"
        };
        let r1 = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_e8_1b",
                    "status": "COMPLETED",
                    "create_time": t_1m,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        let r2 = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": if conflict { &t_8h } else { &t_2m },
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_e8_1b",
                    "status": "COMPLETED",
                    "create_time": t_1m,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((200, r1));
            q.push_back((200, r2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11_1b",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        if conflict {
            assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
            assert_eq!(find(&out, "E8").status, ProbeStatus::Failed);
            assert!(has_failures(out));
        } else {
            assert_eq!(find(&out, "E14").status, ProbeStatus::Skipped);
            assert_eq!(find(&out, "E8").status, ProbeStatus::Passed);
            assert!(!has_failures(out));
        }
    }

    // 1B-cross-read-update-before-create: E8 Read 1 observes order.update_time = 7.5h ago
    // (create_time = None), E14 Read 2 supplies order.create_time = 6.5h ago -> E14 & E8 Fail.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r11_e8_ut_before_ct";
        let r1 = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "update_time": t_7h30,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_e8_ut",
                    "status": "COMPLETED",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        let r2 = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_6h30,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_e8_ut",
                    "status": "COMPLETED",
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((200, r1));
            q.push_back((200, r2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11_1b_ut",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E8").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // 1C: Too-recent skipped --paypal-retention-order == --paypal-completed-order
    //     E16 skips retention because before_ret create_time = 2m ago (< 6h);
    //     E14 reads create_time = 8h ago -> E14 & E16 MUST Fail (CLI non-zero).
    //     Control keeping 2m ago -> E14 & E16 both Skipped (CLI exits 0).
    for conflict in [true, false] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ret_id = if conflict {
            "pp_r11_ret_skip_ct_conflict"
        } else {
            "pp_r11_ret_skip_ct_kept"
        };
        let imm_id = format!("imm_{ret_id}");
        let ret_req = format!("req_{ret_id}");

        let pre_imm = json!({
            "id": imm_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let cap_imm = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_imm_1c",
                    "status": "COMPLETED",
                    "create_time": t_1m,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        let before_ret_2m = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ret_1c",
                    "status": "COMPLETED",
                    "create_time": t_1m,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        let e14_ret = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": if conflict { &t_8h } else { &t_2m },
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ret_1c",
                    "status": "COMPLETED",
                    "create_time": t_1m,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(imm_id.clone()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm.clone()));
            qi.push_back((200, cap_imm.clone()));
            let qr = scripts.entry(ret_id.into()).or_default();
            qr.push_back((200, before_ret_2m)); // E16 before_ret -> skipped as too recent (< 6h)
            qr.push_back((200, e14_ret)); // E14 read
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm.clone()));
            req0.push_back(ok_cap_script(cap_imm));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11_1c",
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("ppcap_ret_1c".into()),
                retention_captured_at: Some(now - time::Duration::seconds(90)),
                completed_order_id: Some(ret_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        if conflict {
            assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
            assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
            assert!(has_failures(out));
        } else {
            assert_eq!(find(&out, "E14").status, ProbeStatus::Skipped);
            assert_eq!(find(&out, "E16").status, ProbeStatus::Skipped);
            assert!(!has_failures(out));
        }
    }

    // -------------------------------------------------------------------------
    // Finding 2: E16 capture update_time = 7.5h ago with create_time = None across
    // before_ret, ret_replayed, and after_ret separately, then E14 supplies
    // capture create_time = 6.5h ago -> E16 MUST Fail (CLI non-zero).
    // Plus valid control (update_time = 6.5h ago, E14 create_time = 7.5h ago) -> Pass.
    // -------------------------------------------------------------------------
    #[derive(Clone, Copy)]
    enum CapUpdateSource {
        BeforeRet,
        RetReplayed,
        AfterRet,
        ValidControl,
    }
    for source in [
        CapUpdateSource::BeforeRet,
        CapUpdateSource::RetReplayed,
        CapUpdateSource::AfterRet,
        CapUpdateSource::ValidControl,
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let tag = match source {
            CapUpdateSource::BeforeRet => "before",
            CapUpdateSource::RetReplayed => "replayed",
            CapUpdateSource::AfterRet => "after",
            CapUpdateSource::ValidControl => "valid",
        };
        let imm_id = format!("pp_r11_cap_imm_{tag}");
        let ret_id = format!("pp_r11_cap_ret_{tag}");
        let ret_req = format!("req_{ret_id}");

        let pre_imm = json!({
            "id": imm_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let cap_imm = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": format!("ppcap_imm_{tag}"),
                    "status": "COMPLETED",
                    "create_time": t_1m,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        let make_ret_payload = |cap_ct: Option<&str>, cap_ut: Option<&str>| {
            let mut cap_obj = json!({
                "id": format!("ppcap_ret_{tag}"),
                "status": "COMPLETED",
                "amount": {"currency_code": "USD", "value": "19.99"}
            });
            if let Some(ct) = cap_ct {
                cap_obj["create_time"] = json!(ct);
            }
            if let Some(ut) = cap_ut {
                cap_obj["update_time"] = json!(ut);
            }
            json!({
                "id": ret_id,
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "create_time": t_8h,
                "purchase_units": [{
                    "custom_id": ret_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [cap_obj]}
                }]
            })
        };

        let before_ret = match source {
            CapUpdateSource::BeforeRet => make_ret_payload(None, Some(&t_7h30)),
            CapUpdateSource::ValidControl => make_ret_payload(None, Some(&t_6h30)),
            _ => make_ret_payload(None, None),
        };
        let ret_replayed = match source {
            CapUpdateSource::RetReplayed => make_ret_payload(None, Some(&t_7h30)),
            _ => make_ret_payload(None, None),
        };
        let after_ret = match source {
            CapUpdateSource::AfterRet => make_ret_payload(None, Some(&t_7h30)),
            _ => make_ret_payload(None, None),
        };
        let e14_ret = match source {
            CapUpdateSource::ValidControl => make_ret_payload(Some(&t_7h30), None),
            _ => make_ret_payload(Some(&t_6h30), None),
        };

        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(imm_id.clone()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm.clone()));
            qi.push_back((200, cap_imm.clone()));
            let qr = scripts.entry(ret_id.clone()).or_default();
            qr.push_back((200, before_ret));
            qr.push_back((200, after_ret));
            qr.push_back((200, e14_ret));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm.clone()));
            req0.push_back(ok_cap_script(cap_imm));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
            let rreq = by_req.entry(ret_req.clone()).or_default();
            rreq.push_back(ok_cap_script(ret_replayed));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &format!("r11_cap_{tag}"),
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id),
                retention_order_id: Some(ret_id.clone()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some(format!("ppcap_ret_{tag}")),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                completed_order_id: Some(ret_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        if matches!(source, CapUpdateSource::ValidControl) {
            assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
            assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
            assert!(!has_failures(out));
        } else {
            let e16 = find(&out, "E16");
            assert_eq!(
                e16.status,
                ProbeStatus::Failed,
                "E16 must fail when {tag} had capture update_time=7.5h and E14 supplied create_time=6.5h: {}",
                e16.detail
            );
            assert!(has_failures(out));
        }
    }

    // Finding 2 (immediate order): E16 immediate capture observed update_time = 7.5h ago with
    // create_time = None, then E14 supplies create_time = 6.5h ago -> E16 MUST Fail (CLI non-zero).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let imm_id = "pp_r11_cap_imm_ut_before_ct";
        let ret_id = "pp_r11_cap_imm_ut_ret";
        let ret_req = format!("req_{ret_id}");
        let ret_order = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ret_imm_ut",
                    "status": "COMPLETED",
                    "create_time": t_7h,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_order));

        let pre_imm = json!({
            "id": imm_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let cap_imm_ut = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_imm_ut",
                    "status": "COMPLETED",
                    "update_time": t_7h30,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        let e14_imm_ct = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_imm_ut",
                    "status": "COMPLETED",
                    "create_time": t_6h30,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(imm_id.into()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm_ut.clone()));
            qi.push_back((200, cap_imm_ut.clone()));
            qi.push_back((200, e14_imm_ct));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm_ut.clone()));
            req0.push_back(ok_cap_script(cap_imm_ut));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11_cap_imm_ut",
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id.into()),
                completed_order_id: Some(imm_id.into()),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("ppcap_ret_imm_ut".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "E16 detail: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 3: E8 shared with E14 — identical auto-capture evaluation on BOTH reads.
    // -------------------------------------------------------------------------

    // 3A: Read 1 = APPROVED, 0 captures, update_time = 7h ago (NotAutoCaptured);
    //     Read 2 = update_time = 2m ago OR status = PAYER_ACTION_REQUIRED ->
    //     E8 MUST be downgraded to Skipped and MUST NOT report paypal_auto_capture=false.
    for (tag, r2_status, r2_ut) in [
        ("recent_ut", "APPROVED", &t_2m),
        ("payer_action", "PAYER_ACTION_REQUIRED", &t_7h),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11_e8_downgrade_{tag}");
        let r1 = json!({
            "id": inst_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "update_time": t_7h,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let r2 = json!({
            "id": inst_id,
            "status": r2_status,
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "update_time": r2_ut,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, r1));
            q.push_back((200, r2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &format!("r11_3a_{tag}"),
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(
            e8.status,
            ProbeStatus::Skipped,
            "E8 must downgrade to Skipped for {tag}: {}",
            e8.detail
        );
        assert!(
            !e8.detail.contains("paypal_auto_capture=false"),
            "downgraded E8 must not report paypal_auto_capture=false for {tag}: {}",
            e8.detail
        );
        assert!(!has_failures(out));
    }

    // 3B: Two identical responses with order.status == "COMPLETED" and 1 DECLINED,
    //     FAILED, or REFUNDED capture -> E8 stays Skipped (NOT Failed, NOT Passed,
    //     zero false "lost capture"), CLI exits 0.
    for cap_status in ["DECLINED", "FAILED", "REFUNDED"] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11_e8_non_auto_{}", cap_status.to_lowercase());
        let order = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": format!("ppcap_{}", cap_status.to_lowercase()),
                    "status": cap_status,
                    "create_time": t_7h,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, order.clone()));
            q.push_back((200, order));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &format!("r11_3b_{cap_status}"),
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(
            e8.status,
            ProbeStatus::Skipped,
            "identical COMPLETED order with only {cap_status} capture must stay Skipped: {}",
            e8.detail
        );
        assert_eq!(find(&out, "E14").status, ProbeStatus::Skipped);
        assert!(!has_failures(out));
    }

    // 3C: Read 1 = valid auto-captured wallet order; Read 2 mutates payment_source to iDEAL,
    //     intent to AUTHORIZE, OR processing_instruction to NO_INSTRUCTION -> E8 Failed (CLI non-zero).
    for (tag, ps, intent, pi) in [
        (
            "ideal",
            json!({"ideal": {"country_code": "NL"}}),
            "CAPTURE",
            "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
        ),
        (
            "authorize",
            json!({"paypal": {}}),
            "AUTHORIZE",
            "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
        ),
        (
            "no_instruction",
            json!({"paypal": {}}),
            "CAPTURE",
            "NO_INSTRUCTION",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11_e8_mut_{tag}");
        let r1 = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": format!("ppcap_mut_{tag}"),
                    "status": "COMPLETED",
                    "create_time": t_7h,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        let r2 = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": intent,
            "processing_instruction": pi,
            "payment_source": ps,
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": format!("ppcap_mut_{tag}"),
                    "status": "COMPLETED",
                    "create_time": t_7h,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, r1));
            q.push_back((200, r2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &format!("r11_3c_{tag}"),
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(
            e8.status,
            ProbeStatus::Failed,
            "E8 must fail when Read 2 mutates {tag}: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // 3D: Clean identical controls:
    //   - valid auto-captured wallet order -> E8 Passed (auto_capture=true) & E14 Passed
    //   - valid 7h APPROVED 0-capture wallet order -> E8 Passed (auto_capture=false) & E14 Skipped
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r11_e8_ctrl_auto";
        let order = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [{
                    "id": "ppcap_ctrl_auto",
                    "status": "COMPLETED",
                    "create_time": t_7h,
                    "amount": {"currency_code": "USD", "value": "19.99"}
                }]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((200, order.clone()));
            q.push_back((200, order));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11_3d_auto",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Passed);
        assert!(e8.detail.contains("paypal_auto_capture=true"));
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r11_e8_ctrl_no_auto";
        let order = json!({
            "id": inst_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "update_time": t_7h,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((200, order.clone()));
            q.push_back((200, order));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11_3d_no_auto",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Passed);
        assert!(e8.detail.contains("paypal_auto_capture=false"));
        assert_eq!(find(&out, "E14").status, ProbeStatus::Skipped);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round11_adversarial_bypasses_and_timestamp_gaps() {
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    let find = |res: &[ProbeOutcome], id: &str| {
        res.iter()
            .find(|r| r.claim == id)
            .unwrap_or_else(|| panic!("missing probe {id}"))
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let ok_cap_script = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured_script = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap();
    let ts = |secs: i64| {
        (now - time::Duration::seconds(secs))
            .format(&Rfc3339)
            .unwrap()
    };

    let t_10h = ts(10 * 3600);
    let t_9h = ts(9 * 3600);
    let t_8h = ts(8 * 3600);
    let t_7h30 = ts(7 * 3600 + 1800);
    let t_7h = ts(7 * 3600);
    let t_6h30 = ts(6 * 3600 + 1800);
    let t_2m = ts(120);
    let t_1m = ts(60);

    // -------------------------------------------------------------------------
    // P1-1: Contradictory order.status with COMPLETED/PENDING capture must fail
    // both on standalone E8 read and on Read 2 status mutations.
    // -------------------------------------------------------------------------
    for (bad_status, cap_status) in [
        ("PAYER_ACTION_REQUIRED", "COMPLETED"),
        ("APPROVED", "COMPLETED"),
        ("CREATED", "COMPLETED"),
        ("VOIDED", "COMPLETED"),
        ("PAYER_ACTION_REQUIRED", "PENDING"),
    ] {
        // Standalone E8 read
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!(
            "pp_p1_1_single_{}_{}",
            bad_status.to_lowercase(),
            cap_status.to_lowercase()
        );
        h.paypal_mock.orders.lock().unwrap().insert(
            inst_id.clone(),
            json!({
                "id": inst_id,
                "status": bad_status,
                "intent": "CAPTURE",
                "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
                "payment_source": {"paypal": {}},
                "create_time": t_8h,
                "purchase_units": [{
                    "custom_id": inst_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "cap_p1_1",
                        "status": cap_status,
                        "create_time": t_7h,
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            }),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "p1_1_single",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out, "E8").status,
            ProbeStatus::Failed,
            "standalone E8 must fail on status={bad_status} with {cap_status} capture"
        );
        assert!(has_failures(out));
    }

    // Shared E8 + E14: Read 1 COMPLETED -> Read 2 mutates order.status
    for bad_status in ["PAYER_ACTION_REQUIRED", "APPROVED", "VOIDED"] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_p1_1_r2_{}", bad_status.to_lowercase());
        let make_inst = |status: &str| {
            json!({
                "id": inst_id,
                "status": status,
                "intent": "CAPTURE",
                "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
                "payment_source": {"paypal": {}},
                "create_time": t_8h,
                "purchase_units": [{
                    "custom_id": inst_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "cap_p1_1_r2",
                        "status": "COMPLETED",
                        "create_time": t_7h,
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            })
        };
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, make_inst("COMPLETED")));
            q.push_back((200, make_inst(bad_status)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "p1_1_r2",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out, "E8").status,
            ProbeStatus::Failed,
            "E8 must fail when Read 2 mutates order.status COMPLETED -> {bad_status}"
        );
        assert!(has_failures(out));
    }

    // Shared E8 (Skipped on REFUNDED) + E14: Read 1 COMPLETED -> Read 2 VOIDED must fail E8.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_p1_1_skip_voided";
        let make_ref = |status: &str| {
            json!({
                "id": inst_id,
                "status": status,
                "intent": "CAPTURE",
                "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
                "payment_source": {"paypal": {}},
                "create_time": t_8h,
                "purchase_units": [{
                    "custom_id": inst_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [{
                        "id": "cap_p1_1_ref",
                        "status": "REFUNDED",
                        "create_time": t_7h,
                        "amount": {"currency_code": "USD", "value": "19.99"}
                    }]}
                }]
            })
        };
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((200, make_ref("COMPLETED")));
            q.push_back((200, make_ref("VOIDED")));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "p1_1_skip_voided",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-2: Capture identity, status monotonicity, and per-capture timestamps
    // across E8 Read 1 and E14 Read 2 (all 6 ATK cases + extra active capture +
    // terminal status regression + clean PENDING->COMPLETED control).
    // -------------------------------------------------------------------------
    let make_e8_order = |id: &str, caps: Vec<serde_json::Value>| {
        json!({
            "id": id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]
        })
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut c = json!({
            "id": id,
            "status": status,
            "amount": {"currency_code": "USD", "value": "19.99"}
        });
        if let Some(v) = ct {
            c["create_time"] = json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = json!(v);
        }
        c
    };

    let p1_2_fail_cases: [(&str, Vec<serde_json::Value>, Vec<serde_json::Value>); 8] = [
        (
            "atk2a_swapped_cap_id",
            vec![make_cap("cap_1", "COMPLETED", Some(&t_7h), None)],
            vec![make_cap("cap_2", "COMPLETED", Some(&t_7h), None)],
        ),
        (
            "atk2b_completed_to_pending",
            vec![make_cap("cap_1", "COMPLETED", Some(&t_7h), None)],
            vec![make_cap("cap_1", "PENDING", Some(&t_7h), None)],
        ),
        (
            "atk2c_extra_completed_cap",
            vec![make_cap("cap_1", "COMPLETED", Some(&t_7h), None)],
            vec![
                make_cap("cap_1", "COMPLETED", Some(&t_7h), None),
                make_cap("cap_2", "COMPLETED", Some(&t_7h), None),
            ],
        ),
        (
            "atk3a_cap_ct_before_order_ct",
            vec![make_cap("cap_1", "COMPLETED", Some(&t_10h), None)],
            vec![make_cap("cap_1", "COMPLETED", Some(&t_10h), None)],
        ),
        (
            "atk3b_earlier_cap_ut_before_later_cap_ct",
            vec![make_cap("cap_1", "COMPLETED", None, Some(&t_7h30))],
            vec![make_cap("cap_1", "COMPLETED", Some(&t_6h30), None)],
        ),
        (
            "atk3c_unparseable_cap_ct",
            vec![make_cap("cap_1", "COMPLETED", Some("not-a-date"), None)],
            vec![make_cap("cap_1", "COMPLETED", Some("not-a-date"), None)],
        ),
        (
            "atk6a_vanished_refunded_cap_on_skipped_e8",
            vec![make_cap("cap_1", "REFUNDED", Some(&t_7h), None)],
            vec![make_cap("cap_2", "COMPLETED", Some(&t_7h), None)],
        ),
        (
            "atk6b_refunded_regressed_to_completed",
            vec![make_cap("cap_1", "REFUNDED", Some(&t_7h), None)],
            vec![make_cap("cap_1", "COMPLETED", Some(&t_7h), None)],
        ),
    ];
    for (tag, r1_caps, r2_caps) in p1_2_fail_cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_p1_2_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, make_e8_order(&inst_id, r1_caps)));
            q.push_back((200, make_e8_order(&inst_id, r2_caps)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(
            e8.status,
            ProbeStatus::Failed,
            "P1-2 case {tag} must fail E8: {}",
            e8.detail
        );
        assert!(has_failures(out), "P1-2 case {tag} must fail CLI report");
    }

    // Legitimate PENDING -> COMPLETED progression on the same capture ID passes cleanly.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_p1_2_pending_to_completed_ok";
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    inst_id,
                    vec![make_cap("cap_1", "PENDING", Some(&t_7h), None)],
                ),
            ));
            q.push_back((
                200,
                make_e8_order(
                    inst_id,
                    vec![make_cap("cap_1", "COMPLETED", Some(&t_7h), Some(&t_6h30))],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "p1_2_pend_ok",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-3: NotAutoCaptured (APPROVED, 0 captures, 7h) -> Read 2 COMPLETED with
    // REFUNDED / DECLINED / FAILED / REVERSED capture MUST Fail E8 (never Skipped).
    // -------------------------------------------------------------------------
    for cap_status in ["REFUNDED", "DECLINED", "FAILED", "REVERSED"] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_p1_3_atk5_{}", cap_status.to_lowercase());
        let r1 = json!({
            "id": inst_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "update_time": t_7h,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let r2 = make_e8_order(
            &inst_id,
            vec![make_cap("cap_late", cap_status, Some(&t_6h30), None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, r1));
            q.push_back((200, r2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "p1_3_atk5",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(
            e8.status,
            ProbeStatus::Failed,
            "P1-3 must fail E8 when 0-capture NotAutoCaptured later sees {cap_status} capture: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-4: E8 Read 1 must not swallow record_order_timestamps errors or skip
    // before timestamp checks when processing_instruction != AUTO_CAPTURE.
    // -------------------------------------------------------------------------
    for (tag, r1_ct, r1_ut) in [
        ("atk4a_garbage_ct", "garbage-ts", None),
        ("atk4b_ut_before_ct", t_8h.as_str(), Some(t_9h.as_str())),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_p1_4_{tag}");
        let mut r1 = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "NO_INSTRUCTION",
            "payment_source": {"paypal": {}},
            "create_time": r1_ct,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_4", "COMPLETED", Some(&t_7h), None)]}
            }]
        });
        if let Some(ut) = r1_ut {
            r1["update_time"] = json!(ut);
        }
        let r2 = json!({
            "id": inst_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "NO_INSTRUCTION",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "update_time": t_7h,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_4", "COMPLETED", Some(&t_7h), None)]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, r1));
            q.push_back((200, r2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out, "E8").status,
            ProbeStatus::Failed,
            "P1-4 {tag} must fail E8 even with NO_INSTRUCTION"
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-5 (ATK7): Skipped E16 retention order omitting order.create_time must
    // still fail closed when E14 supplies order.create_time > ret_at.
    // Control with order.create_time <= ret_at keeps E16 Skipped and E14 Passed.
    // -------------------------------------------------------------------------
    for bad_order_ct in [true, false] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let tag = if bad_order_ct { "fail" } else { "ok" };
        let imm_id = format!("pp_p1_5_imm_{tag}");
        let ret_id = format!("pp_p1_5_ret_{tag}");
        let ret_req = format!("req_{ret_id}");

        let pre_imm = json!({
            "id": imm_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let cap_imm = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_p1_5_imm", "COMPLETED", Some(&now.format(&time::format_description::well_known::Rfc3339).unwrap()), None)]}
            }]
        });
        let before_ret_no_ct = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_p1_5_r", "COMPLETED", None, None)]}
            }]
        });
        let e14_ret = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": if bad_order_ct { &t_7h } else { &t_9h },
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_p1_5_r", "COMPLETED", None, None)]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(imm_id.clone()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm.clone()));
            qi.push_back((200, cap_imm.clone()));
            let qr = scripts.entry(ret_id.clone()).or_default();
            qr.push_back((200, before_ret_no_ct));
            qr.push_back((200, e14_ret));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm.clone()));
            req0.push_back(ok_cap_script(cap_imm));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &format!("p1_5_{tag}"),
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id),
                retention_order_id: Some(ret_id.clone()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_p1_5_r".into()),
                retention_captured_at: Some(now - time::Duration::hours(8)),
                completed_order_id: Some(ret_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        if bad_order_ct {
            assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
            assert!(has_failures(out));
        } else {
            assert_eq!(find(&out, "E16").status, ProbeStatus::Skipped);
            assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
            assert!(!has_failures(out));
        }
    }

    // -------------------------------------------------------------------------
    // P2-1 (ATK10): Standalone E14 must validate capture timestamps
    // (cap.create_time < order.create_time, unparseable, cap.update_time < ct).
    // -------------------------------------------------------------------------
    for (tag, cap_obj) in [
        (
            "ct_before_order_ct",
            make_cap("cap_e14", "COMPLETED", Some(&t_10h), None),
        ),
        (
            "unparseable_ct",
            make_cap("cap_e14", "COMPLETED", Some("not-a-date"), None),
        ),
        (
            "ut_before_ct",
            make_cap("cap_e14", "COMPLETED", Some(&t_7h), Some(&t_7h30)),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let comp_id = format!("pp_p2_1_{tag}");
        h.paypal_mock.orders.lock().unwrap().insert(
            comp_id.clone(),
            json!({
                "id": comp_id,
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "create_time": t_8h,
                "purchase_units": [{
                    "custom_id": comp_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [cap_obj]}
                }]
            }),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                completed_order_id: Some(comp_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out, "E14").status,
            ProbeStatus::Failed,
            "P2-1 standalone E14 must fail on {tag}"
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P2-2 (ATK8): E17 must fail when imm_ts_anomalies is non-empty (e.g.
    // before had create_time = 2m, captured had conflicting create_time = 8h).
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let imm_id = "pp_p2_2_atk8";
        let pre_imm = json!({
            "id": imm_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let captured_8h = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_atk8", "COMPLETED", Some(&t_1m), None)]}
            }]
        });
        let read_2m = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_atk8", "COMPLETED", Some(&t_1m), None)]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(imm_id.into()).or_default();
            q.push_back((200, pre_imm));
            q.push_back((200, read_2m.clone()));
            q.push_back((200, read_2m.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured_8h));
            req0.push_back(ok_cap_script(read_2m));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "p2_2_atk8",
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "E17 must fail on ATK8: {}",
            e17.detail
        );
        assert!(e17.detail.contains("timestamp_anomalies"));
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P2-3 (ATK9): Backwards order.update_time (and capture.update_time) across
    // reads must fail closed.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_p2_3_order_ut_backwards";
        let r1 = json!({
            "id": inst_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "update_time": t_7h,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let r2 = json!({
            "id": inst_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "update_time": t_7h30,
            "purchase_units": [{
                "custom_id": inst_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((200, r1));
            q.push_back((200, r2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "p2_3_order_ut",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E8").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_p2_3_cap_ut_backwards";
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    inst_id,
                    vec![make_cap("cap_1", "COMPLETED", Some(&t_7h), Some(&t_6h30))],
                ),
            ));
            q.push_back((
                200,
                make_e8_order(
                    inst_id,
                    vec![make_cap("cap_1", "COMPLETED", Some(&t_7h), Some(&t_7h))],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "p2_3_cap_ut",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E8").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round11b_uniform_capture_timestamps_status_and_blank_ids() {
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    let find = |res: &[ProbeOutcome], id: &str| {
        res.iter()
            .find(|r| r.claim == id)
            .unwrap_or_else(|| panic!("missing probe {id}"))
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let ok_cap_script = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured_script = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap();
    let ts = |secs: i64| {
        (now - time::Duration::seconds(secs))
            .format(&Rfc3339)
            .unwrap()
    };

    let t_8h = ts(8 * 3600);
    let t_7h30 = ts(7 * 3600 + 1800);
    let t_7h = ts(7 * 3600);
    let t_6h30 = ts(6 * 3600 + 1800);
    let t_2m = ts(120);
    let t_1m = ts(60);

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut c = json!({
            "id": id,
            "status": status,
            "amount": {"currency_code": "USD", "value": "19.99"}
        });
        if let Some(v) = ct {
            c["create_time"] = json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = json!(v);
        }
        c
    };

    // -------------------------------------------------------------------------
    // P1-1 (NEW8): Prior DECLINED capture on shared retention order has
    // update_time = 7.5h, create_time = None across E16 reads, then E14 supplies
    // create_time = 6.5h -> BOTH E16 and E14 MUST Fail (CLI non-zero).
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let imm_id = "pp_r11b_new8_imm";
        let ret_id = "pp_r11b_new8_ret";
        let ret_req = format!("req_{ret_id}");

        let pre_imm = json!({
            "id": imm_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let cap_imm = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_imm_new8", "COMPLETED", Some(&t_7h), None)]}
            }]
        });
        let ret_e16 = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [
                    make_cap("cap_hist", "DECLINED", None, Some(&t_7h30)),
                    make_cap("cap_r_new8", "COMPLETED", Some(&t_7h), None),
                ]}
            }]
        });
        let ret_e14 = json!({
            "id": ret_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": ret_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [
                    make_cap("cap_hist", "DECLINED", Some(&t_6h30), None),
                    make_cap("cap_r_new8", "COMPLETED", Some(&t_7h), None),
                ]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(imm_id.into()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm.clone()));
            qi.push_back((200, cap_imm.clone()));
            let qr = scripts.entry(ret_id.into()).or_default();
            qr.push_back((200, ret_e16.clone())); // before_ret
            qr.push_back((200, ret_e16.clone())); // after_ret
            qr.push_back((200, ret_e14)); // E14
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm.clone()));
            req0.push_back(ok_cap_script(cap_imm));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
            by_req
                .entry(ret_req.clone())
                .or_default()
                .push_back(ok_cap_script(ret_e16));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11b_new8",
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id.into()),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_r_new8".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                completed_order_id: Some(ret_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-1 (NEW7, EDGE4, EDGE5): Prior DECLINED capture on E16 immediate order
    // with unparseable create_time, create_time < order.create_time, or
    // conflicting create_time across reads MUST Fail E16 (and E17 for before/cap).
    // -------------------------------------------------------------------------
    for (tag, order_ct, hist_ct_early, hist_ct_late, expect_e17_fail) in [
        ("new7_unparseable", &t_2m, "not-a-date", "not-a-date", true),
        ("edge4_before_order_ct", &t_2m, &t_8h, &t_8h, true),
        ("edge5_conflicting_ct", &t_2m, &t_1m, &t_2m, false),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let imm_id = format!("pp_r11b_{tag}");
        let make_imm = |status: &str, caps: Vec<serde_json::Value>| {
            json!({
                "id": imm_id,
                "status": status,
                "intent": "CAPTURE",
                "create_time": order_ct,
                "purchase_units": [{
                    "custom_id": imm_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": caps}
                }]
            })
        };
        let pre = make_imm(
            "APPROVED",
            vec![make_cap("cap_hist", "DECLINED", Some(hist_ct_early), None)],
        );
        let early_cap = make_imm(
            "COMPLETED",
            vec![
                make_cap("cap_hist", "DECLINED", Some(hist_ct_early), None),
                make_cap("cap_a", "COMPLETED", Some(&t_1m), None),
            ],
        );
        let late_cap = make_imm(
            "COMPLETED",
            vec![
                make_cap("cap_hist", "DECLINED", Some(hist_ct_late), None),
                make_cap("cap_a", "COMPLETED", Some(&t_1m), None),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(imm_id.clone()).or_default();
            q.push_back((200, pre));
            q.push_back((200, early_cap.clone())); // intervening
            q.push_back((200, late_cap.clone())); // after_imm
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(early_cap));
            req0.push_back(ok_cap_script(late_cap));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out, "E16").status,
            ProbeStatus::Failed,
            "P1-1 {tag} must fail E16"
        );
        if expect_e17_fail {
            assert_eq!(
                find(&out, "E17").status,
                ProbeStatus::Failed,
                "P1-1 {tag} must fail E17"
            );
        }
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-2 (NEW1 + duplicate multiplicity + terminal status mutation):
    // Brand-new non-active captures or extra multiplicity on Read 2 of a
    // COMPLETED / AutoCaptured E8 order MUST Fail E8 (CLI non-zero).
    // -------------------------------------------------------------------------
    let make_e8_completed = |id: &str, caps: Vec<serde_json::Value>| {
        json!({
            "id": id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]
        })
    };
    for extra_status in ["REFUNDED", "DECLINED", "FAILED", "REVERSED", "UNKNOWN_ST"] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11b_new1_{}", extra_status.to_lowercase());
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8_completed(
                    &inst_id,
                    vec![make_cap("cap_1", "COMPLETED", Some(&t_7h), None)],
                ),
            ));
            q.push_back((
                200,
                make_e8_completed(
                    &inst_id,
                    vec![
                        make_cap("cap_1", "COMPLETED", Some(&t_7h), None),
                        make_cap("cap_2", extra_status, Some(&t_6h30), None),
                    ],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11b_new1",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out, "E8").status,
            ProbeStatus::Failed,
            "P1-2 NEW1 must fail E8 when Read 2 adds brand-new {extra_status} capture"
        );
        assert!(has_failures(out));
    }

    // Extra multiplicity on Read 2 of COMPLETED E8 order ([cap_1 REFUNDED] -> [cap_1 REFUNDED, cap_1 REFUNDED])
    // and terminal status mutation ([cap_1 DECLINED] -> [cap_1 FAILED]) MUST Fail E8.
    for (tag, r1_caps, r2_caps, expected_detail) in [
        (
            "extra_multiplicity",
            vec![make_cap("cap_1", "REFUNDED", Some(&t_7h), None)],
            vec![
                make_cap("cap_1", "REFUNDED", Some(&t_7h), None),
                make_cap("cap_1", "REFUNDED", Some(&t_7h), None),
            ],
            "altered capture set/multiplicity",
        ),
        (
            "terminal_declined_to_failed",
            vec![make_cap("cap_1", "DECLINED", Some(&t_7h), None)],
            vec![make_cap("cap_1", "FAILED", Some(&t_7h), None)],
            "changed terminal/reversed capture",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11b_p1_2_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, make_e8_completed(&inst_id, r1_caps)));
            q.push_back((200, make_e8_completed(&inst_id, r2_caps)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed);
        assert!(
            e8.detail.contains(expected_detail),
            "case {tag} should fail via {expected_detail:?}, got: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-3 (NEW17, R11_P1_1 shared E14, EDGE3): Contradictory order.status
    // alongside COMPLETED/PENDING capture MUST Fail E14, E16, and E17.
    // -------------------------------------------------------------------------
    for bad_status in ["VOIDED", "PAYER_ACTION_REQUIRED", "APPROVED", "CREATED"] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let comp_id = format!("pp_r11b_new17_{}", bad_status.to_lowercase());
        h.paypal_mock.orders.lock().unwrap().insert(
            comp_id.clone(),
            json!({
                "id": comp_id,
                "status": bad_status,
                "intent": "CAPTURE",
                "create_time": t_8h,
                "purchase_units": [{
                    "custom_id": comp_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [make_cap("cap_17", "COMPLETED", Some(&t_7h), None)]}
                }]
            }),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11b_new17",
            &PaypalProbeOptions {
                completed_order_id: Some(comp_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(
            find(&out, "E14").status,
            ProbeStatus::Failed,
            "P1-3 NEW17 standalone E14 must fail on status={bad_status}"
        );
        assert!(has_failures(out));
    }

    // Shared E8 + E14 where Read 2 mutates order.status COMPLETED -> VOIDED: BOTH E8 and E14 fail.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r11b_shared_e8_e14_voided";
        let r1 = make_e8_completed(
            inst_id,
            vec![make_cap("cap_1", "COMPLETED", Some(&t_7h), None)],
        );
        let mut r2 = r1.clone();
        r2["status"] = json!("VOIDED");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((200, r1));
            q.push_back((200, r2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11b_e8_e14_voided",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // EDGE3: E16 immediate returning status = "VOIDED" with COMPLETED capture fails BOTH E16 and E17;
    // also E16 retention returning status = "VOIDED" on before_ret fails E16.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let imm_id = "pp_r11b_edge3_voided";
        let pre = json!({
            "id": imm_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let voided_cap = json!({
            "id": imm_id,
            "status": "VOIDED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_edge3", "COMPLETED", Some(&t_7h), None)]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(imm_id.into()).or_default();
            q.push_back((200, pre));
            q.push_back((200, voided_cap.clone()));
            q.push_back((200, voided_cap.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(voided_cap.clone()));
            req0.push_back(ok_cap_script(voided_cap));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11b_edge3",
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(e16.status, ProbeStatus::Failed);
        assert_eq!(e17.status, ProbeStatus::Failed);
        assert!(
            e16.detail.contains("contradictory order status"),
            "EDGE3 immediate E16 should fail on status check: {}",
            e16.detail
        );
        assert!(
            e17.detail.contains("contradictory order status"),
            "EDGE3 immediate E17 should fail on status check: {}",
            e17.detail
        );
        assert!(has_failures(out));
    }

    // Separate retention VOIDED checks after a clean immediate replay:
    // before_ret, ret_replayed, and after_ret each returning status = "VOIDED"
    // must fail E16 specifically on that retention phase's status check.
    for (phase_tag, expected_phase, before_st, replay_st, after_st) in [
        (
            "before_ret",
            "pre-replay retention read",
            "VOIDED",
            "COMPLETED",
            "COMPLETED",
        ),
        (
            "ret_replayed",
            "retention replay",
            "COMPLETED",
            "VOIDED",
            "COMPLETED",
        ),
        (
            "after_ret",
            "post-replay retention read",
            "COMPLETED",
            "COMPLETED",
            "VOIDED",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let imm_id = format!("pp_r11b_ret_voided_imm_{phase_tag}");
        let ret_id = format!("pp_r11b_ret_voided_{phase_tag}");
        let pre_imm = json!({
            "id": imm_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let cap_imm = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_2m,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap("cap_imm_ok", "COMPLETED", Some(&t_1m), None)]}
            }]
        });
        let make_ret_with_status = |st: &str| {
            json!({
                "id": ret_id,
                "status": st,
                "intent": "CAPTURE",
                "create_time": t_8h,
                "purchase_units": [{
                    "custom_id": ret_id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": [make_cap("cap_ret_v", "COMPLETED", Some(&t_7h), None)]}
                }]
            })
        };
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(imm_id.clone()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm.clone()));
            qi.push_back((200, cap_imm.clone()));
            let qr = scripts.entry(ret_id.clone()).or_default();
            qr.push_back((200, make_ret_with_status(before_st)));
            qr.push_back((200, make_ret_with_status(after_st)));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm.clone()));
            req0.push_back(ok_cap_script(cap_imm));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
            by_req
                .entry(format!("req-ret-voided-{phase_tag}"))
                .or_default()
                .push_back(ok_cap_script(make_ret_with_status(replay_st)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &format!("r11b_ret_voided_{phase_tag}"),
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(format!("req-ret-voided-{phase_tag}")),
                retention_expected_capture_id: Some("cap_ret_v".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        let e16 = find(&out, "E16");
        assert_eq!(e16.status, ProbeStatus::Failed);
        assert!(
            e16.detail.contains(expected_phase)
                && e16.detail.contains("contradictory order status"),
            "retention VOIDED ({phase_tag}) should fail at {expected_phase:?}, got: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P2-1 (NEW5, NEW6, EDGE1): Blank or whitespace capture.id MUST fail closed
    // across E8, E14, E16, and E17.
    // -------------------------------------------------------------------------
    for (tag, blank_id) in [("empty", ""), ("whitespace", "   ")] {
        // E8 + E14
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11b_blank_e8_e14_{tag}");
        let order = make_e8_completed(
            &inst_id,
            vec![make_cap(blank_id, "COMPLETED", Some(&t_7h), None)],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(inst_id.clone(), order);
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &format!("r11b_blank_e8_{tag}"),
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert!(has_failures(out));

        // E16 + E17
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let imm_id = format!("pp_r11b_blank_e16_{tag}");
        let pre = json!({
            "id": imm_id,
            "status": "APPROVED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"}
            }]
        });
        let blank_cap_order = json!({
            "id": imm_id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "create_time": t_8h,
            "purchase_units": [{
                "custom_id": imm_id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": [make_cap(blank_id, "COMPLETED", Some(&t_7h), None)]}
            }]
        });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(imm_id.clone()).or_default();
            q.push_back((200, pre));
            q.push_back((200, blank_cap_order.clone()));
            q.push_back((200, blank_cap_order.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{imm_id}-0")).or_default();
            req0.push_back(ok_cap_script(blank_cap_order.clone()));
            req0.push_back(ok_cap_script(blank_cap_order));
            by_req
                .entry(format!("cap-{imm_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &format!("r11b_blank_e16_{tag}"),
            &PaypalProbeOptions {
                approved_order_id: Some(imm_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round11c_historical_update_times_for_stale_polls_and_cached_replays() {
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    let find = |res: &[ProbeOutcome], id: &str| {
        res.iter()
            .find(|r| r.claim == id)
            .unwrap_or_else(|| panic!("missing probe {id}"))
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let ok_cap_script = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured_script = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_order = |id: &str, status: &str, ct: &str, ut: &str, caps: Vec<serde_json::Value>| {
        json!({
            "id": id,
            "status": status,
            "intent": "CAPTURE",
            "create_time": ct,
            "update_time": ut,
            "purchase_units": [{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]
        })
    };

    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |d: time::Duration| (now - d).format(&Rfc3339).unwrap();
    let t_8h = fmt(time::Duration::hours(8));
    let t_7h30 = fmt(time::Duration::minutes(7 * 60 + 30));
    let t_7h = fmt(time::Duration::hours(7));
    let t_5h = fmt(time::Duration::hours(5));
    let t_4h = fmt(time::Duration::hours(4));
    let t_3m = fmt(time::Duration::minutes(3));
    let t_2m30 = fmt(time::Duration::seconds(150));
    let t_2m = fmt(time::Duration::minutes(2));
    let t_1m55 = fmt(time::Duration::seconds(115));
    let t_1m50 = fmt(time::Duration::seconds(110));
    let t_1m30 = fmt(time::Duration::seconds(90));
    let t_1m = fmt(time::Duration::minutes(1));
    let t_30s = fmt(time::Duration::seconds(30));

    // -------------------------------------------------------------------------
    // CTRL2 (positive): Valid lagging pre-visibility E17 poll #1 returns
    // pre-capture `before` update_time (T-2m) after `captured` bumped it to
    // T-1m, then poll #2 sees the settled capture at T-1m. Must PASS E17 and
    // not fail E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_ctrl2_stale_poll_ok";
        let pre = make_order(
            app_id,
            "APPROVED",
            &t_2m,
            &t_2m,
            vec![make_cap("cap_hist", "DECLINED", Some(&t_2m), Some(&t_2m))],
        );
        let settled = make_order(
            app_id,
            "COMPLETED",
            &t_2m,
            &t_1m,
            vec![
                make_cap("cap_hist", "DECLINED", Some(&t_2m), Some(&t_2m)),
                make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, pre.clone())); // before
            q.push_back((200, pre)); // stale intervening read #1 (T-2m < captured T-1m)
            q.push_back((200, settled.clone())); // settled intervening read #2 (T-1m)
            q.push_back((200, settled.clone())); // after_imm
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(settled.clone()));
            req0.push_back(ok_cap_script(settled));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_ctrl2_ok",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                settle_probe_reads: 3,
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed, "out={out:?}");
        assert_eq!(
            find(&out, "E16").status,
            ProbeStatus::Skipped,
            "out={out:?}"
        );
        assert!(!has_failures(out));
    }

    // -------------------------------------------------------------------------
    // CTRL4 (positive): Valid 6 h cached `PayPal-Request-Id` replay returns
    // original capture update_time (T-7h) between live `before_ret` (T-4h),
    // `after_ret` (T-4h), and shared `E14` (T-4h). Must PASS E16, E17, E14.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_ctrl4_imm";
        let ret_id = "pp_r11c_ctrl4_ret";
        let pre_imm = make_order(app_id, "APPROVED", &t_2m, &t_2m, vec![]);
        let cap_imm = make_order(
            app_id,
            "COMPLETED",
            &t_2m,
            &t_1m,
            vec![make_cap("cap_imm", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let ret_live = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_4h,
            vec![
                make_cap("cap_hist", "DECLINED", Some(&t_7h30), Some(&t_7h30)),
                make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_4h)),
            ],
        );
        let ret_cached = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_7h,
            vec![
                make_cap("cap_hist", "DECLINED", Some(&t_7h30), Some(&t_7h30)),
                make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_7h)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(app_id.into()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm.clone()));
            qi.push_back((200, cap_imm.clone()));
            let qr = scripts.entry(ret_id.into()).or_default();
            qr.push_back((200, ret_live.clone())); // before_ret (T-4h)
            qr.push_back((200, ret_live.clone())); // after_ret (T-4h)
            qr.push_back((200, ret_live)); // shared E14 (T-4h)
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm.clone()));
            req0.push_back(ok_cap_script(cap_imm));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
            by_req
                .entry("req-ctrl4-ret".into())
                .or_default()
                .push_back(ok_cap_script(ret_cached)); // cached replay (T-7h)
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_ctrl4_ok",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some("req-ctrl4-ret".into()),
                retention_expected_capture_id: Some("cap_r".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                completed_order_id: Some(ret_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed, "out={out:?}");
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed, "out={out:?}");
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed, "out={out:?}");
        assert!(!has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Positive: Immediate cached `replayed` returns original `captured`
    // update_time (T-1m) after settled `intervening` saw a newer live
    // update_time (T-30s), and `after_imm` returns T-30s. Must not fail.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_imm_cached_replay_ok";
        let pre = make_order(app_id, "APPROVED", &t_2m, &t_2m, vec![]);
        let cap_t1m = make_order(
            app_id,
            "COMPLETED",
            &t_2m,
            &t_1m,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let live_t30s = make_order(
            app_id,
            "COMPLETED",
            &t_2m,
            &t_30s,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_30s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, pre)); // before (T-2m)
            q.push_back((200, live_t30s.clone())); // intervening (settled, T-30s)
            q.push_back((200, live_t30s)); // after_imm (T-30s)
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_t1m.clone())); // captured (T-1m)
            req0.push_back(ok_cap_script(cap_t1m)); // cached replay (T-1m < intervening T-30s)
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_imm_replay_ok",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed, "out={out:?}");
        assert_eq!(
            find(&out, "E16").status,
            ProbeStatus::Skipped,
            "out={out:?}"
        );
        assert!(!has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Negative 1: Stale pre-visibility E17 poll #1 returns order update_time
    // earlier than `before`'s update_time (T-2m30 < T-2m, still >= create_time
    // T-3m) -> must FAIL both E17 and E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_neg_stale_before_floor";
        let before = make_order(app_id, "APPROVED", &t_3m, &t_2m, vec![]);
        let stale_backwards = make_order(app_id, "APPROVED", &t_3m, &t_2m30, vec![]);
        let settled = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            &t_1m,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, stale_backwards));
            q.push_back((200, settled.clone()));
            q.push_back((200, settled.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(settled.clone()));
            req0.push_back(ok_cap_script(settled));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_neg_stale_floor",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                settle_probe_reads: 3,
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Negative 2: Two consecutive stale pre-visibility E17 polls regress
    // against each other (poll #1 T-1m50 -> poll #2 T-1m55) -> must FAIL E17+E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_neg_stale_regresses_stale";
        let before = make_order(app_id, "APPROVED", &t_3m, &t_2m, vec![]);
        let stale_1 = make_order(app_id, "APPROVED", &t_3m, &t_1m50, vec![]);
        let stale_2 = make_order(app_id, "APPROVED", &t_3m, &t_1m55, vec![]);
        let settled = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            &t_1m,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, stale_1));
            q.push_back((200, stale_2));
            q.push_back((200, settled.clone()));
            q.push_back((200, settled.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(settled.clone()));
            req0.push_back(ok_cap_script(settled));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_neg_stale_vs_stale",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                settle_probe_reads: 4,
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Negative 3: Stale pre-visibility E17 poll regresses prior `cap_hist`
    // update_time below `before`'s `cap_hist.update_time` -> must FAIL E17+E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_neg_stale_cap_floor";
        let before = make_order(
            app_id,
            "APPROVED",
            &t_3m,
            &t_2m,
            vec![make_cap("cap_hist", "DECLINED", Some(&t_3m), Some(&t_2m))],
        );
        let stale_bad_cap = make_order(
            app_id,
            "APPROVED",
            &t_3m,
            &t_2m,
            vec![make_cap("cap_hist", "DECLINED", Some(&t_3m), Some(&t_2m30))],
        );
        let settled = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            &t_1m,
            vec![
                make_cap("cap_hist", "DECLINED", Some(&t_3m), Some(&t_2m)),
                make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, stale_bad_cap));
            q.push_back((200, settled.clone()));
            q.push_back((200, settled.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(settled.clone()));
            req0.push_back(ok_cap_script(settled));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_neg_stale_cap",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                settle_probe_reads: 3,
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Negative 4: Settled intervening read (`expected_cap_id` visible)
    // regresses order update_time below `captured`'s T-1m -> must FAIL E17+E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_neg_settled_intervening_backwards";
        let before = make_order(app_id, "APPROVED", &t_3m, &t_2m, vec![]);
        let captured = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            &t_1m,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let settled_backwards = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            &t_1m30,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, settled_backwards));
            q.push_back((200, captured.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured.clone()));
            req0.push_back(ok_cap_script(captured));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_neg_settled_back",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Negative 5: Immediate `replayed` regresses order update_time below
    // `captured`'s T-1m (to T-1m30) -> must FAIL E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_neg_imm_replay_below_captured";
        let before = make_order(app_id, "APPROVED", &t_3m, &t_2m, vec![]);
        let captured = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            &t_1m,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let replayed_backwards = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            &t_1m30,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, captured.clone()));
            q.push_back((200, captured.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured));
            req0.push_back(ok_cap_script(replayed_backwards));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_neg_imm_rep",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Negative 6: Live `after_imm` regresses below settled `intervening`
    // (T-30s -> T-1m) -> must FAIL E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_neg_after_imm_backwards";
        let before = make_order(app_id, "APPROVED", &t_2m, &t_2m, vec![]);
        let cap_t1m = make_order(
            app_id,
            "COMPLETED",
            &t_2m,
            &t_1m,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let live_t30s = make_order(
            app_id,
            "COMPLETED",
            &t_2m,
            &t_30s,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_30s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, live_t30s)); // settled intervening T-30s
            q.push_back((200, cap_t1m.clone())); // after_imm regresses to T-1m!
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_t1m.clone()));
            req0.push_back(ok_cap_script(cap_t1m));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_neg_after_imm",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Negative 7: Live `after_ret` regresses below `before_ret`'s T-4h (to
    // T-5h) even though cached `ret_replayed` returned T-7h -> must FAIL E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_neg_after_ret_imm";
        let ret_id = "pp_r11c_neg_after_ret";
        let pre_imm = make_order(app_id, "APPROVED", &t_2m, &t_2m, vec![]);
        let cap_imm = make_order(
            app_id,
            "COMPLETED",
            &t_2m,
            &t_1m,
            vec![make_cap("cap_imm", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let ret_before = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_4h,
            vec![make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_4h))],
        );
        let ret_cached = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_7h,
            vec![make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        let ret_after_backwards = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_5h,
            vec![make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_5h))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(app_id.into()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm.clone()));
            qi.push_back((200, cap_imm.clone()));
            let qr = scripts.entry(ret_id.into()).or_default();
            qr.push_back((200, ret_before));
            qr.push_back((200, ret_after_backwards));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm.clone()));
            req0.push_back(ok_cap_script(cap_imm));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
            by_req
                .entry("req-neg-after-ret".into())
                .or_default()
                .push_back(ok_cap_script(ret_cached));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_neg_after_ret",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some("req-neg-after-ret".into()),
                retention_expected_capture_id: Some("cap_r".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Negative 8: Shared `E14` on retention order regresses below `after_ret`'s
    // T-4h (to T-5h) -> must FAIL both E14 and E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_neg_e14_ret_imm";
        let ret_id = "pp_r11c_neg_e14_ret";
        let pre_imm = make_order(app_id, "APPROVED", &t_2m, &t_2m, vec![]);
        let cap_imm = make_order(
            app_id,
            "COMPLETED",
            &t_2m,
            &t_1m,
            vec![make_cap("cap_imm", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let ret_live = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_4h,
            vec![make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_4h))],
        );
        let ret_cached = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_7h,
            vec![make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        let ret_e14_backwards = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_5h,
            vec![make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_5h))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(app_id.into()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm.clone()));
            qi.push_back((200, cap_imm.clone()));
            let qr = scripts.entry(ret_id.into()).or_default();
            qr.push_back((200, ret_live.clone())); // before_ret (T-4h)
            qr.push_back((200, ret_live)); // after_ret (T-4h)
            qr.push_back((200, ret_e14_backwards)); // E14 regresses to T-5h
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm.clone()));
            req0.push_back(ok_cap_script(cap_imm));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
            by_req
                .entry("req-neg-e14-ret".into())
                .or_default()
                .push_back(ok_cap_script(ret_cached));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_neg_e14_ret",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some("req-neg-e14-ret".into()),
                retention_expected_capture_id: Some("cap_r".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                completed_order_id: Some(ret_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Negative 9: Cached `ret_replayed` returns `cap_r.update_time` earlier
    // than `cap_r.create_time` (T-7h30 < T-7h) -> must FAIL E16 even under
    // AllowHistorical.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r11c_neg_ret_replay_ut_lt_ct_imm";
        let ret_id = "pp_r11c_neg_ret_replay_ut_lt_ct";
        let pre_imm = make_order(app_id, "APPROVED", &t_2m, &t_2m, vec![]);
        let cap_imm = make_order(
            app_id,
            "COMPLETED",
            &t_2m,
            &t_1m,
            vec![make_cap("cap_imm", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let ret_live = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_4h,
            vec![make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_4h))],
        );
        let ret_cached_bad = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            &t_7h,
            vec![make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_7h30))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(app_id.into()).or_default();
            qi.push_back((200, pre_imm));
            qi.push_back((200, cap_imm.clone()));
            qi.push_back((200, cap_imm.clone()));
            let qr = scripts.entry(ret_id.into()).or_default();
            qr.push_back((200, ret_live.clone()));
            qr.push_back((200, ret_live));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_imm.clone()));
            req0.push_back(ok_cap_script(cap_imm));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
            by_req
                .entry("req-neg-ret-ut-lt-ct".into())
                .or_default()
                .push_back(ok_cap_script(ret_cached_bad));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r11c_neg_ret_ut_lt_ct",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some("req-neg-ret-ut-lt-ct".into()),
                retention_expected_capture_id: Some("cap_r".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round11c_e8_approval_time_conflicting_statuses_and_pending_decline() {
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    let find = |res: &[ProbeOutcome], id: &str| {
        res.iter()
            .find(|r| r.claim == id)
            .unwrap_or_else(|| panic!("missing probe {id}"))
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_e8_order = |id: &str, ct: &str, caps: Vec<serde_json::Value>| {
        json!({
            "id": id,
            "status": "COMPLETED",
            "intent": "CAPTURE",
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": {"paypal": {}},
            "create_time": ct,
            "purchase_units": [{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]
        })
    };

    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |d: time::Duration| (now - d).format(&Rfc3339).unwrap();
    let t_8h = fmt(time::Duration::hours(8));
    let t_7h = fmt(time::Duration::hours(7));
    let t_6h30 = fmt(time::Duration::minutes(6 * 60 + 30));
    let t_6h = fmt(time::Duration::hours(6));
    let t_2h30 = fmt(time::Duration::minutes(150));
    let t_1h = fmt(time::Duration::hours(1));
    let t_1m = fmt(time::Duration::minutes(1));
    let approved_2m_ago = now - time::Duration::minutes(2);

    // -------------------------------------------------------------------------
    // Finding 2: E8 must NOT pass as AutoCaptured when the evidence capture
    // was created or updated BEFORE supplied --paypal-approved-instructed-at
    // (Read 1 COMPLETED ct, Read 1 PENDING ct, Read 1 update_time-only, and
    // Read 2 E14 first supplying create_time or update_time).
    // -------------------------------------------------------------------------
    for (tag, status, ct, ut) in [
        ("r1_completed_ct", "COMPLETED", Some(t_1h.as_str()), None),
        ("r1_pending_ct", "PENDING", Some(t_1h.as_str()), None),
        (
            "r1_completed_ut_only",
            "COMPLETED",
            None,
            Some(t_1h.as_str()),
        ),
        ("r1_pending_ut_only", "PENDING", None, Some(t_1h.as_str())),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11c_f2_{tag}");
        h.paypal_mock.orders.lock().unwrap().insert(
            inst_id.clone(),
            make_e8_order(&inst_id, &t_2h30, vec![make_cap("cap_old", status, ct, ut)]),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id),
                approved_instructed_at: Some(approved_2m_ago),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(has_failures(out));
    }

    // Read 1 omits capture timestamps -> Read 2 (E14) first supplies ct or ut before approval.
    for (tag, r2_ct, r2_ut) in [
        ("r2_supplies_ct", Some(t_1h.as_str()), None),
        ("r2_supplies_ut", None, Some(t_1h.as_str())),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11c_f2_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    vec![make_cap("cap_old", "COMPLETED", None, None)],
                ),
            ));
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    vec![make_cap("cap_old", "COMPLETED", r2_ct, r2_ut)],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(approved_2m_ago),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(has_failures(out));
    }

    // Valid control for Finding 2: prior DECLINED capture at T-1h + new COMPLETED capture at T-1m
    // after approval at T-2m -> E8 PASSES cleanly.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r11c_f2_prior_decline_ok";
        h.paypal_mock.orders.lock().unwrap().insert(
            inst_id.into(),
            make_e8_order(
                inst_id,
                &t_2h30,
                vec![
                    make_cap("cap_old_dec", "DECLINED", Some(&t_1h), Some(&t_1h)),
                    make_cap("cap_new_ok", "COMPLETED", Some(&t_1m), Some(&t_1m)),
                ],
            ),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_prior_decline_ok",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                approved_instructed_at: Some(approved_2m_ago),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Passed, "out={out:?}");
        assert!(!has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 3: Conflicting statuses for a single capture ID within ONE
    // response (same purchase unit or across purchase units) MUST fail E8 and
    // E14 even on separate orders.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let e8_id = "pp_r11c_f3_e8_conflict";
        let e14_id = "pp_r11c_f3_e14_conflict_multi_pu";
        h.paypal_mock.orders.lock().unwrap().insert(
            e8_id.into(),
            make_e8_order(
                e8_id,
                &t_8h,
                vec![
                    make_cap("cap_dup", "COMPLETED", Some(&t_7h), None),
                    make_cap("cap_dup", "DECLINED", Some(&t_7h), None),
                ],
            ),
        );
        h.paypal_mock.orders.lock().unwrap().insert(
            e14_id.into(),
            json!({
                "id": e14_id,
                "status": "COMPLETED",
                "intent": "CAPTURE",
                "create_time": t_8h,
                "purchase_units": [
                    {
                        "custom_id": e14_id,
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [make_cap("cap_dup2", "COMPLETED", Some(&t_7h), None)]}
                    },
                    {
                        "custom_id": e14_id,
                        "amount": {"currency_code": "USD", "value": "19.99"},
                        "payments": {"captures": [make_cap("cap_dup2", "DECLINED", Some(&t_7h), None)]}
                    }
                ]
            }),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f3_conflict",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(e8_id.into()),
                completed_order_id: Some(e14_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        let e14 = find(&out, "E14");
        assert_eq!(e8.status, ProbeStatus::Failed);
        assert!(e8.detail.contains("conflicting statuses"), "{}", e8.detail);
        assert_eq!(e14.status, ProbeStatus::Failed);
        assert!(
            e14.detail.contains("conflicting statuses"),
            "{}",
            e14.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 4: Shared E8 + E14 where PENDING capture settles to DECLINED or
    // FAILED with same ID, same create_time, and later update_time must leave
    // E8 inconclusive (Skipped, exit 0), while switched/dropped ID, REFUNDED,
    // or backwards update_time still FAIL E8.
    // -------------------------------------------------------------------------
    for terminal_status in ["DECLINED", "FAILED"] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11c_f4_pending_to_{}", terminal_status.to_lowercase());
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    vec![make_cap("cap_p", "PENDING", Some(&t_7h), Some(&t_7h))],
                ),
            ));
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    vec![make_cap("cap_p", terminal_status, Some(&t_7h), Some(&t_6h))],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f4_pending_terminal",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Skipped, "out={out:?}");
        assert_eq!(
            find(&out, "E14").status,
            ProbeStatus::Skipped,
            "out={out:?}"
        );
        assert!(!has_failures(out));
    }

    // Negative controls for Finding 4: switched ID, missing capture, REFUNDED, backwards update_time.
    for (tag, r2_caps) in [
        (
            "switched_id",
            vec![make_cap("cap_other", "DECLINED", Some(&t_7h), Some(&t_6h))],
        ),
        ("dropped_cap", vec![]),
        (
            "pending_to_refunded",
            vec![make_cap("cap_p", "REFUNDED", Some(&t_7h), Some(&t_6h))],
        ),
        (
            "backwards_ut",
            vec![make_cap("cap_p", "DECLINED", Some(&t_7h), Some(&t_6h30))],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r11c_f4_neg_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    vec![make_cap("cap_p", "PENDING", Some(&t_7h), Some(&t_6h))],
                ),
            ));
            q.push_back((200, make_e8_order(&inst_id, &t_8h, r2_caps)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Failed, "case {tag}");
        assert!(has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round13_e16_e17_reject_voided_orders_pre_capture_and_polling() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    let find = |res: &[ProbeOutcome], id: &str| {
        res.iter()
            .find(|r| r.claim == id)
            .unwrap_or_else(|| panic!("missing probe {id}"))
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_order = |id: &str, status: &str, ct: &str, ut: &str, caps: Vec<serde_json::Value>| {
        json!({
            "id": id,
            "status": status,
            "intent": "CAPTURE",
            "create_time": ct,
            "update_time": ut,
            "purchase_units": [{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]
        })
    };
    let ok_cap_script = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured_script = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::now_utc();
    let fmt = |d: time::Duration| (now - d).format(&Rfc3339).unwrap();
    let t_8h = fmt(time::Duration::hours(8));
    let t_7h = fmt(time::Duration::hours(7));
    let t_4h = fmt(time::Duration::hours(4));
    let t_3m = fmt(time::Duration::minutes(3));
    let t_2m = fmt(time::Duration::minutes(2));
    let t_90s = fmt(time::Duration::seconds(90));
    let t_1m = fmt(time::Duration::minutes(1));

    // -------------------------------------------------------------------------
    // Finding 1a & 1b: First poll returns VOIDED (empty with halfway timestamp,
    // prior DECLINED with halfway timestamp, or prior DECLINED with monotonic
    // timestamp) -> next poll shows completed payment. BOTH E16 and E17 MUST Fail.
    // -------------------------------------------------------------------------
    for (tag, prior_caps, poll1_ut) in [
        ("voided_poll_empty_halfway", vec![], t_90s.as_str()),
        (
            "voided_poll_prior_decline_halfway",
            vec![make_cap("cap_prev", "DECLINED", Some(&t_3m), Some(&t_3m))],
            t_90s.as_str(),
        ),
        (
            "voided_poll_prior_decline_monotonic",
            vec![make_cap("cap_prev", "DECLINED", Some(&t_3m), Some(&t_3m))],
            t_1m.as_str(),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13_f1_{tag}");
        let mut caps_after = prior_caps.clone();
        caps_after.push(make_cap("cap_new", "COMPLETED", Some(&t_1m), Some(&t_1m)));
        let before = make_order(&app_id, "APPROVED", &t_3m, &t_2m, prior_caps.clone());
        let captured = make_order(&app_id, "COMPLETED", &t_3m, &t_1m, caps_after.clone());
        let voided_poll = make_order(&app_id, "VOIDED", &t_3m, poll1_ut, prior_caps);
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, voided_poll)); // poll #1: VOIDED
            q.push_back((200, captured.clone())); // poll #2: COMPLETED
            q.push_back((200, captured.clone())); // post-replay read
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured.clone()));
            req0.push_back(ok_cap_script(captured));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                settle_probe_reads: 3,
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e17.detail
        );
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e17.detail.contains("VOIDED"),
            "case {tag} E17 detail should mention VOIDED: {}",
            e17.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 1c: Pre-capture read already returns VOIDED (empty OR with prior
    // DECLINED capture) -> BOTH E16 and E17 MUST Fail.
    // -------------------------------------------------------------------------
    for (tag, prior_caps) in [
        ("voided_before_empty", vec![]),
        (
            "voided_before_prior_decline",
            vec![make_cap("cap_prev", "DECLINED", Some(&t_3m), Some(&t_3m))],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13_f1_{tag}");
        let mut caps_after = prior_caps.clone();
        caps_after.push(make_cap("cap_new", "COMPLETED", Some(&t_1m), Some(&t_1m)));
        let before = make_order(&app_id, "VOIDED", &t_3m, &t_2m, prior_caps);
        let captured = make_order(&app_id, "COMPLETED", &t_3m, &t_1m, caps_after);
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, captured.clone()));
            q.push_back((200, captured.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured.clone()));
            req0.push_back(ok_cap_script(captured));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                settle_probe_reads: 3,
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e17.detail
        );
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e17.detail.contains("VOIDED"),
            "case {tag} E17 detail should mention VOIDED: {}",
            e17.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Control 1d: Stale non-voided APPROVED first poll (empty AND with prior
    // DECLINED capture) still retries and PASSES both E17 and E16 cleanly.
    // -------------------------------------------------------------------------
    for (tag, prior_caps) in [
        ("ctrl_stale_approved_empty", vec![]),
        (
            "ctrl_stale_approved_prior_decline",
            vec![make_cap("cap_prev", "DECLINED", Some(&t_3m), Some(&t_3m))],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13_f1_{tag}");
        let ret_id = format!("pp_r13_f1_ret_{tag}");
        let mut caps_after = prior_caps.clone();
        caps_after.push(make_cap("cap_new", "COMPLETED", Some(&t_1m), Some(&t_1m)));
        let before = make_order(&app_id, "APPROVED", &t_3m, &t_2m, prior_caps.clone());
        let stale_poll = make_order(&app_id, "APPROVED", &t_3m, &t_90s, prior_caps);
        let captured = make_order(&app_id, "COMPLETED", &t_3m, &t_1m, caps_after);
        let ret_before = make_order(
            &ret_id,
            "COMPLETED",
            &t_8h,
            &t_4h,
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_4h))],
        );
        let ret_cached = make_order(
            &ret_id,
            "COMPLETED",
            &t_8h,
            &t_7h,
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, stale_poll));
            q.push_back((200, captured.clone()));
            q.push_back((200, captured.clone()));
            let qr = scripts.entry(ret_id.clone()).or_default();
            qr.push_back((200, ret_before.clone()));
            qr.push_back((200, ret_before));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured.clone()));
            req0.push_back(ok_cap_script(captured));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
            by_req
                .entry(format!("ret-req-{tag}"))
                .or_default()
                .push_back(ok_cap_script(ret_cached));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                settle_probe_reads: 3,
                retention_order_id: Some(ret_id),
                retention_request_id: Some(format!("ret-req-{tag}")),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed, "case {tag}");
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed, "case {tag}");
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round13_e16_enforces_monotonicity_on_state_advancing_replay() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    let find = |res: &[ProbeOutcome], id: &str| {
        res.iter()
            .find(|r| r.claim == id)
            .unwrap_or_else(|| panic!("missing probe {id}"))
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_order =
        |id: &str, status: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut m = serde_json::Map::new();
            m.insert("id".into(), json!(id));
            m.insert("status".into(), json!(status));
            m.insert("intent".into(), json!("CAPTURE"));
            m.insert("create_time".into(), json!(ct));
            if let Some(u) = ut {
                m.insert("update_time".into(), json!(u));
            }
            m.insert(
                "purchase_units".into(),
                json!([{
                    "custom_id": id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": caps}
                }]),
            );
            serde_json::Value::Object(m)
        };
    let ok_cap_script = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured_script = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::now_utc();
    let fmt = |d: time::Duration| (now - d).format(&Rfc3339).unwrap();
    let t_8h = fmt(time::Duration::hours(8));
    let t_7h = fmt(time::Duration::hours(7));
    let t_4h = fmt(time::Duration::hours(4));
    let t_3m = fmt(time::Duration::minutes(3));
    let t_2m = fmt(time::Duration::minutes(2)); // T0: initial capture PENDING
    let t_90s = fmt(time::Duration::seconds(90)); // T0 + 30s: backdated replay COMPLETED
    let t_1m = fmt(time::Duration::minutes(1)); // T0 + 60s: later PENDING poll
    let t_30s = fmt(time::Duration::seconds(30)); // T0 + 90s: valid monotonic COMPLETED

    // -------------------------------------------------------------------------
    // Finding 2a (exact repro): initial capture PENDING at T0 -> poll PENDING
    // at T0+60s -> same-key replay advances to COMPLETED with capture update_time
    // at T0+30s (30s before the later pending poll). E16 MUST Fail.
    // -------------------------------------------------------------------------
    // Finding 2b: order-level update_time on advancing replay regresses to T0+30s
    // even when capture update_time is monotonic (T0+90s). E16 MUST Fail.
    // -------------------------------------------------------------------------
    // Finding 2c: poll bumps only order.update_time to T0+60s while PENDING
    // (capture update_time omitted on poll); advancing replay claims COMPLETED
    // with capture update_time at T0+30s. E16 MUST Fail.
    // -------------------------------------------------------------------------
    for (tag, poll_order_ut, poll_cap_ut, rep_order_ut, rep_cap_ut, expected_reason) in [
        (
            "cap_ut_before_pending_poll",
            Some(t_1m.as_str()),
            Some(t_1m.as_str()),
            Some(t_1m.as_str()),
            Some(t_90s.as_str()),
            "preceding earlier capture update_time",
        ),
        (
            "both_ut_before_pending_poll",
            Some(t_1m.as_str()),
            Some(t_1m.as_str()),
            Some(t_90s.as_str()),
            Some(t_90s.as_str()),
            "preceding earlier update_time",
        ),
        (
            "order_ut_only_before_pending_poll",
            Some(t_1m.as_str()),
            Some(t_1m.as_str()),
            Some(t_90s.as_str()),
            Some(t_30s.as_str()),
            "preceding earlier update_time",
        ),
        (
            "cap_ut_before_pending_order_ut",
            Some(t_1m.as_str()),
            None,
            Some(t_1m.as_str()),
            Some(t_90s.as_str()),
            "preceding PENDING order update_time",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13_f2_{tag}");
        let before = make_order(&app_id, "APPROVED", &t_3m, Some(&t_3m), vec![]);
        let cap_pending = make_order(
            &app_id,
            "COMPLETED",
            &t_3m,
            Some(&t_2m),
            vec![make_cap("cap_a", "PENDING", Some(&t_2m), Some(&t_2m))],
        );
        let poll_pending = make_order(
            &app_id,
            "COMPLETED",
            &t_3m,
            poll_order_ut,
            vec![make_cap("cap_a", "PENDING", Some(&t_2m), poll_cap_ut)],
        );
        let replay_completed = make_order(
            &app_id,
            "COMPLETED",
            &t_3m,
            rep_order_ut,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_2m), rep_cap_ut)],
        );
        let after_completed = make_order(
            &app_id,
            "COMPLETED",
            &t_3m,
            Some(&t_30s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_2m), Some(&t_30s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, poll_pending));
            q.push_back((200, after_completed));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_pending));
            req0.push_back(ok_cap_script(replay_completed));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e16.detail.contains(expected_reason),
            "case {tag} should fail with {expected_reason:?}, got: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 2d: Fabricated intermediate timestamp on an UNCHANGED immediate
    // replay (T0=T-2m, poll=T-1m, replay=T-90s — neither exact cached T-2m nor
    // monotonic >= T-1m) MUST Fail E16.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r13_f2_unchanged_intermediate_ts";
        let before = make_order(app_id, "APPROVED", &t_3m, Some(&t_3m), vec![]);
        let cap_t2m = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            Some(&t_2m),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_2m), Some(&t_2m))],
        );
        let poll_t1m = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            Some(&t_1m),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_2m), Some(&t_1m))],
        );
        let replay_t90s = make_order(
            app_id,
            "COMPLETED",
            &t_3m,
            Some(&t_90s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_2m), Some(&t_90s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, poll_t1m.clone()));
            q.push_back((200, poll_t1m));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_t2m));
            req0.push_back(ok_cap_script(replay_t90s));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_intermediate",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Controls 2e:
    //  - Advancing PENDING -> COMPLETED replay with monotonic update_time (T0+90s >= T0+60s)
    //  - Unchanged exact cached immediate replay (PENDING at T0 -> poll T0+60s -> replay T0)
    //  - Plus 6h retention cached replay (CTRL4)
    // Both MUST PASS E16 and E17 cleanly.
    // -------------------------------------------------------------------------
    let t_50s = fmt(time::Duration::seconds(50));
    let t_10s = fmt(time::Duration::seconds(10));
    for (tag, replay_status, replay_ut, after_status, after_ut) in [
        (
            "ctrl_advancing_monotonic",
            "COMPLETED",
            t_10s.as_str(),
            "COMPLETED",
            t_10s.as_str(),
        ),
        (
            "ctrl_unchanged_exact_cached",
            "PENDING",
            t_50s.as_str(),
            "PENDING",
            t_30s.as_str(),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13_f2_{tag}");
        let ret_id = format!("pp_r13_f2_ret_{tag}");
        let before = make_order(&app_id, "APPROVED", &t_3m, Some(&t_3m), vec![]);
        let cap_pending = make_order(
            &app_id,
            "COMPLETED",
            &t_3m,
            Some(&t_50s),
            vec![make_cap("cap_a", "PENDING", Some(&t_50s), Some(&t_50s))],
        );
        let poll_pending = make_order(
            &app_id,
            "COMPLETED",
            &t_3m,
            Some(&t_30s),
            vec![make_cap("cap_a", "PENDING", Some(&t_50s), Some(&t_30s))],
        );
        let replayed = make_order(
            &app_id,
            "COMPLETED",
            &t_3m,
            Some(replay_ut),
            vec![make_cap(
                "cap_a",
                replay_status,
                Some(&t_50s),
                Some(replay_ut),
            )],
        );
        let after_imm = make_order(
            &app_id,
            "COMPLETED",
            &t_3m,
            Some(after_ut),
            vec![make_cap(
                "cap_a",
                after_status,
                Some(&t_50s),
                Some(after_ut),
            )],
        );
        let ret_before = make_order(
            &ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_4h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_4h))],
        );
        let ret_cached = make_order(
            &ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, poll_pending));
            q.push_back((200, after_imm));
            let qr = scripts.entry(ret_id.clone()).or_default();
            qr.push_back((200, ret_before.clone()));
            qr.push_back((200, ret_before));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(cap_pending));
            req0.push_back(ok_cap_script(replayed));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
            by_req
                .entry(format!("ret-req-{tag}"))
                .or_default()
                .push_back(ok_cap_script(ret_cached));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(format!("ret-req-{tag}")),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed, "case {tag}");
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed, "case {tag}");
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round13_e8_rejects_future_approval_and_predating_order_update_time() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    let find = |res: &[ProbeOutcome], id: &str| {
        res.iter()
            .find(|r| r.claim == id)
            .unwrap_or_else(|| panic!("missing probe {id}"))
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_e8_order = |id: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!("COMPLETED"));
        m.insert("intent".into(), json!("CAPTURE"));
        m.insert(
            "processing_instruction".into(),
            json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
        );
        m.insert("payment_source".into(), json!({"paypal": {}}));
        m.insert("create_time".into(), json!(ct));
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };

    let now = time::OffsetDateTime::now_utc();
    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_2h = fmt(now - time::Duration::hours(2));
    let t_1h = fmt(now - time::Duration::hours(1));
    let t_2m = fmt(now - time::Duration::minutes(2));
    let t_1m = fmt(now - time::Duration::minutes(1));
    let approved_2m_ago = now - time::Duration::minutes(2);
    let tomorrow = now + time::Duration::hours(24);

    // -------------------------------------------------------------------------
    // Finding 3A: Future --paypal-approved-instructed-at (tomorrow) with
    // COMPLETED or PENDING capture and NO capture timestamps MUST Fail E8
    // (both with injected `now` and with real wall-clock `now: None`).
    // -------------------------------------------------------------------------
    for (tag, cap_status, order_ut, use_wall_clock) in [
        ("future_completed_no_ts", "COMPLETED", None, false),
        ("future_pending_no_ts", "PENDING", None, false),
        (
            "future_completed_wall_clock",
            "COMPLETED",
            Some(t_1m.as_str()),
            true,
        ),
        ("future_pending_wall_clock", "PENDING", None, true),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r13_f3_{tag}");
        h.paypal_mock.orders.lock().unwrap().insert(
            inst_id.clone(),
            make_e8_order(
                &inst_id,
                &t_2h,
                order_ut,
                vec![make_cap("cap_auto", cap_status, None, None)],
            ),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id),
                approved_instructed_at: Some(tomorrow),
                order_ttl_seconds: Some(3 * 3600),
                now: if use_wall_clock { None } else { Some(now) },
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            !e8.detail.contains("paypal_auto_capture=true"),
            "case {tag} must not report paypal_auto_capture=true: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 3B (Read 1): Approval 2m ago and order.update_time 1h ago with
    // capture timestamps absent -> MUST Fail E8 for COMPLETED and PENDING.
    // -------------------------------------------------------------------------
    for (tag, cap_status) in [
        ("r1_order_ut_old_completed", "COMPLETED"),
        ("r1_order_ut_old_pending", "PENDING"),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r13_f3_{tag}");
        h.paypal_mock.orders.lock().unwrap().insert(
            inst_id.clone(),
            make_e8_order(
                &inst_id,
                &t_2h,
                Some(&t_1h),
                vec![make_cap("cap_old", cap_status, None, None)],
            ),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id),
                approved_instructed_at: Some(approved_2m_ago),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            !e8.detail.contains("paypal_auto_capture=true"),
            "case {tag} must not report paypal_auto_capture=true: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 3B (E14-only Read 2): Read 1 omits order.update_time; Read 2
    // (E14) supplies order.update_time 1h ago (< approval 2m ago) -> MUST Fail E8
    // without reporting paypal_auto_capture=true (both without capture timestamps
    // and even when Read 1 carried a fresh capture create_time).
    // -------------------------------------------------------------------------
    for (tag, cap_status, cap_ct) in [
        ("r2_order_ut_old_completed_no_cap_ts", "COMPLETED", None),
        ("r2_order_ut_old_pending_no_cap_ts", "PENDING", None),
        (
            "r2_order_ut_old_completed_with_cap_ct",
            "COMPLETED",
            Some(t_1m.as_str()),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r13_f3_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    None,
                    vec![make_cap("cap_old", cap_status, cap_ct, None)],
                ),
            ));
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    Some(&t_1h),
                    vec![make_cap("cap_old", cap_status, cap_ct, None)],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(approved_2m_ago),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            !e8.detail.contains("paypal_auto_capture=true"),
            "case {tag} must not report paypal_auto_capture=true: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Edge case 3C: Valid past approval 2m ago, COMPLETED/PENDING capture with
    // NO capture timestamps AND NO order.update_time -> E8 MUST withhold
    // paypal_auto_capture=true (Skipped, not Passed).
    // -------------------------------------------------------------------------
    for (tag, cap_status) in [
        ("missing_all_post_approval_ts_completed", "COMPLETED"),
        ("missing_all_post_approval_ts_pending", "PENDING"),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r13_f3_{tag}");
        h.paypal_mock.orders.lock().unwrap().insert(
            inst_id.clone(),
            make_e8_order(
                &inst_id,
                &t_2h,
                None,
                vec![make_cap("cap_nots", cap_status, None, None)],
            ),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id),
                approved_instructed_at: Some(approved_2m_ago),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Skipped, "case {tag}: {}", e8.detail);
        assert!(
            !e8.detail.contains("paypal_auto_capture=true"),
            "case {tag} must not report paypal_auto_capture=true: {}",
            e8.detail
        );
        assert!(!has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Valid Controls 3D: order.create_time < approved_at <= order.update_time
    // (both strictly after and exact boundary, plus shared E14 read) MUST Pass
    // E8 with paypal_auto_capture=true.
    // -------------------------------------------------------------------------
    for (tag, ct, order_ut, share_e14) in [
        ("ctrl_ct_before_approved_ut_after", &t_2h, &t_1m, false),
        ("ctrl_ct_before_approved_ut_exact", &t_2h, &t_2m, false),
        ("ctrl_shared_e14_valid", &t_8h, &t_1m, true),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r13_f3_{tag}");
        let order = make_e8_order(
            &inst_id,
            ct,
            Some(order_ut),
            vec![make_cap("cap_ok", "COMPLETED", None, None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, order.clone()));
            if share_e14 {
                q.push_back((200, order));
            }
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(approved_2m_ago),
                completed_order_id: share_e14.then_some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Passed, "case {tag}: {}", e8.detail);
        assert!(
            e8.detail.contains("paypal_auto_capture=true"),
            "case {tag} should confirm paypal_auto_capture=true: {}",
            e8.detail
        );
        if share_e14 {
            assert_eq!(find(&out, "E14").status, ProbeStatus::Passed, "case {tag}");
        }
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round13b_r11e_status_allowlist_pending_symmetry_retention_future_and_e8_reconcile(
) {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeReport, ProbeStatus,
    };
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    let find = |res: &[ProbeOutcome], id: &str| {
        res.iter()
            .find(|r| r.claim == id)
            .unwrap_or_else(|| panic!("missing probe {id}"))
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_order = |id: &str,
                      status: Option<&str>,
                      ct: Option<&str>,
                      ut: Option<&str>,
                      caps: Vec<serde_json::Value>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        if let Some(st) = status {
            m.insert("status".into(), json!(st));
        }
        m.insert("intent".into(), json!("CAPTURE"));
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };
    let make_e8_order = |id: &str,
                         ct: &str,
                         ut: Option<&str>,
                         processing_instruction: Option<&str>,
                         caps: Vec<serde_json::Value>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!("COMPLETED"));
        m.insert("intent".into(), json!("CAPTURE"));
        if let Some(pi) = processing_instruction {
            m.insert("processing_instruction".into(), json!(pi));
        }
        m.insert("payment_source".into(), json!({"paypal": {}}));
        m.insert("create_time".into(), json!(ct));
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };
    let ok_cap_script = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured_script = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::now_utc();
    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_7h = fmt(now - time::Duration::hours(7));
    let t_4h = fmt(now - time::Duration::hours(4));
    let t_1h = fmt(now - time::Duration::hours(1));
    let t_3m = fmt(now - time::Duration::minutes(3));
    let t_2m = fmt(now - time::Duration::minutes(2));
    let t_90s = fmt(now - time::Duration::seconds(90));
    let t_1m = fmt(now - time::Duration::minutes(1));
    let t_30s = fmt(now - time::Duration::seconds(30));
    let approved_2m_ago = now - time::Duration::minutes(2);
    let tomorrow = now + time::Duration::hours(24);

    // -------------------------------------------------------------------------
    // P1-1 (HUNT_C & HUNT_D): Pre-visibility E17 poll with any non-APPROVED
    // status (COMPLETED with 0 captures, PAYER_ACTION_REQUIRED, CREATED, SAVED,
    // lowercase "voided", or missing status) MUST fail BOTH E16 and E17.
    // -------------------------------------------------------------------------
    for (tag, poll1_status, poll1_ut) in [
        ("hunt_c_completed_empty_halfway", Some("COMPLETED"), &t_90s),
        ("hunt_c_completed_empty_monotonic", Some("COMPLETED"), &t_1m),
        (
            "hunt_d_payer_action_required",
            Some("PAYER_ACTION_REQUIRED"),
            &t_90s,
        ),
        ("hunt_d_created", Some("CREATED"), &t_90s),
        ("hunt_d_saved", Some("SAVED"), &t_90s),
        ("hunt_d_lowercase_voided", Some("voided"), &t_90s),
        ("hunt_d_missing_status", None, &t_90s),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13b_p1_{tag}");
        let before = make_order(&app_id, Some("APPROVED"), Some(&t_3m), Some(&t_2m), vec![]);
        let poll1 = make_order(&app_id, poll1_status, Some(&t_3m), Some(poll1_ut), vec![]);
        let captured = make_order(
            &app_id,
            Some("COMPLETED"),
            Some(&t_3m),
            Some(&t_1m),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, poll1));
            q.push_back((200, captured.clone()));
            q.push_back((200, captured.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured.clone()));
            req0.push_back(ok_cap_script(captured));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                settle_probe_reads: 3,
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e17.detail
        );
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e17.detail.contains("expected APPROVED"),
            "case {tag} should require APPROVED: {}",
            e17.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-1 (HUNT_J): Pre-capture read (`before`) with any non-APPROVED status
    // (COMPLETED with 0 captures, CREATED, SAVED, PAYER_ACTION_REQUIRED,
    // lowercase "voided", or missing status) MUST fail BOTH E16 and E17.
    // -------------------------------------------------------------------------
    for (tag, before_status) in [
        ("hunt_j_before_completed_empty", Some("COMPLETED")),
        ("hunt_j_before_created", Some("CREATED")),
        ("hunt_j_before_saved", Some("SAVED")),
        ("hunt_j_before_payer_action", Some("PAYER_ACTION_REQUIRED")),
        ("hunt_j_before_lowercase_voided", Some("voided")),
        ("hunt_j_before_missing", None),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13b_p1_{tag}");
        let before = make_order(&app_id, before_status, Some(&t_3m), Some(&t_2m), vec![]);
        let captured = make_order(
            &app_id,
            Some("COMPLETED"),
            Some(&t_3m),
            Some(&t_1m),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, captured.clone()));
            q.push_back((200, captured.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured.clone()));
            req0.push_back(ok_cap_script(captured));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                settle_probe_reads: 3,
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e17.detail
        );
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e17.detail.contains("expected APPROVED"),
            "case {tag} should require APPROVED on before: {}",
            e17.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-1 audit: lowercase "voided" on captured, replayed, and post-replay
    // reads MUST fail closed (`expected COMPLETED`).
    // -------------------------------------------------------------------------
    for phase in ["captured", "replayed", "after_imm"] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13b_p1_lower_voided_{phase}");
        let before = make_order(&app_id, Some("APPROVED"), Some(&t_3m), Some(&t_2m), vec![]);
        let ok_ord = make_order(
            &app_id,
            Some("COMPLETED"),
            Some(&t_3m),
            Some(&t_1m),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let bad_ord = make_order(
            &app_id,
            Some("voided"),
            Some(&t_3m),
            Some(&t_1m),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, ok_ord.clone()));
            q.push_back((
                200,
                if phase == "after_imm" {
                    bad_ord.clone()
                } else {
                    ok_ord.clone()
                },
            ));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(if phase == "captured" {
                bad_ord.clone()
            } else {
                ok_ord.clone()
            }));
            req0.push_back(ok_cap_script(if phase == "replayed" {
                bad_ord
            } else {
                ok_ord
            }));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            phase,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                settle_probe_reads: 3,
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "phase {phase}: {}",
            e16.detail
        );
        assert!(
            e16.detail.contains("expected COMPLETED"),
            "phase {phase} should require COMPLETED: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P2-1 (HUNT_A & HUNT_B):
    // - HUNT_A: captured already carries PENDING order.ut=T-1m & cap.ut=T-2m,
    //   intervening echoes the same, replay advances to COMPLETED with cap.ut=T-90s
    //   (< T-1m) -> E16 MUST Fail.
    // - HUNT_B: captured PENDING (order.ut=T-2m, cap.ut=T-2m), intervening PENDING
    //   (order.ut=T-2m, cap.ut=T-1m), replay advances to COMPLETED with
    //   order.ut=T-90s (< T-1m), cap.ut=T-30s -> E16 MUST Fail.
    // - HUNT_B_AFTER: same where replay stays PENDING and after_imm advances to
    //   COMPLETED with order.ut=T-90s (< T-1m) -> E16 MUST Fail.
    // -------------------------------------------------------------------------
    for (
        tag,
        cap_ord_ut,
        cap_cap_ut,
        poll_status,
        poll_ord_ut,
        poll_cap_ut,
        rep_status,
        rep_ord_ut,
        rep_cap_ut,
        after_ord_ut,
        after_cap_ut,
        expected_reason,
    ) in [
        (
            "hunt_a_replay_cap_ut_before_captured_pending_order_ut",
            &t_1m,
            &t_2m,
            "PENDING",
            &t_1m,
            &t_2m,
            "COMPLETED",
            &t_1m,
            &t_90s,
            &t_30s,
            &t_30s,
            "preceding PENDING order update_time",
        ),
        (
            "hunt_a_intervening_cap_ut_before_captured_pending_order_ut",
            &t_1m,
            &t_2m,
            "COMPLETED",
            &t_1m,
            &t_90s,
            "COMPLETED",
            &t_30s,
            &t_30s,
            &t_30s,
            &t_30s,
            "preceding PENDING order update_time",
        ),
        (
            "hunt_b_replay_order_ut_before_intervening_pending_cap_ut",
            &t_2m,
            &t_2m,
            "PENDING",
            &t_2m,
            &t_1m,
            "COMPLETED",
            &t_90s,
            &t_30s,
            &t_30s,
            &t_30s,
            "preceding PENDING capture update_time",
        ),
        (
            "hunt_b_after_imm_order_ut_before_pending_cap_ut",
            &t_2m,
            &t_2m,
            "PENDING",
            &t_2m,
            &t_1m,
            "PENDING",
            &t_2m,
            &t_1m,
            &t_90s,
            &t_30s,
            "preceding PENDING capture update_time",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13b_p2_{tag}");
        let before = make_order(&app_id, Some("APPROVED"), Some(&t_3m), Some(&t_3m), vec![]);
        let captured = make_order(
            &app_id,
            Some("COMPLETED"),
            Some(&t_3m),
            Some(cap_ord_ut),
            vec![make_cap("cap_a", "PENDING", Some(&t_2m), Some(cap_cap_ut))],
        );
        let poll = make_order(
            &app_id,
            Some("COMPLETED"),
            Some(&t_3m),
            Some(poll_ord_ut),
            vec![make_cap(
                "cap_a",
                poll_status,
                Some(&t_2m),
                Some(poll_cap_ut),
            )],
        );
        let replay = make_order(
            &app_id,
            Some("COMPLETED"),
            Some(&t_3m),
            Some(rep_ord_ut),
            vec![make_cap("cap_a", rep_status, Some(&t_2m), Some(rep_cap_ut))],
        );
        let after = make_order(
            &app_id,
            Some("COMPLETED"),
            Some(&t_3m),
            Some(after_ord_ut),
            vec![make_cap(
                "cap_a",
                "COMPLETED",
                Some(&t_2m),
                Some(after_cap_ut),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, poll));
            q.push_back((200, after));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured));
            req0.push_back(ok_cap_script(replay));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e16.detail.contains(expected_reason),
            "case {tag} should fail with {expected_reason:?}, got: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P2-2 (HUNT_E): Future --paypal-retention-captured-at (tomorrow) MUST Fail
    // E16 (never silently return Skipped with a negative age), whether or not
    // before_ret carries create_time and with both injected & real wall clocks.
    // -------------------------------------------------------------------------
    for (tag, ret_ct, use_wall_clock) in [
        ("hunt_e_future_ret_with_ct", Some(t_8h.as_str()), false),
        ("hunt_e_future_ret_without_ct", None, false),
        ("hunt_e_future_ret_wall_clock", Some(t_8h.as_str()), true),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r13b_p22_imm_{tag}");
        let ret_id = format!("pp_r13b_p22_ret_{tag}");
        let before = make_order(&app_id, Some("APPROVED"), Some(&t_3m), Some(&t_2m), vec![]);
        let captured = make_order(
            &app_id,
            Some("COMPLETED"),
            Some(&t_3m),
            Some(&t_1m),
            vec![make_cap("cap_imm", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let ret_before = make_order(
            &ret_id,
            Some("COMPLETED"),
            ret_ct,
            Some(&t_4h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_4h))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, captured.clone()));
            q.push_back((200, captured.clone()));
            let qr = scripts.entry(ret_id.clone()).or_default();
            qr.push_back((200, ret_before));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap_script(captured.clone()));
            req0.push_back(ok_cap_script(captured));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured_script());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(format!("ret-req-{tag}")),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(tomorrow),
                order_ttl_seconds: Some(3 * 3600),
                now: if use_wall_clock { None } else { Some(now) },
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e16.detail.contains("--paypal-retention-captured-at")
                && e16.detail.contains("in the future"),
            "case {tag} should reject future retention timestamp: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P2-3 (HUNT_G):
    // - Positive: Read 1 verifies order.ut=T-1m >= approved_at (T-2m) with
    //   COMPLETED capture lacking capture timestamps; Read 2 (E14) returns the
    //   same COMPLETED order & capture while omitting order.update_time ->
    //   Read 1's verified order.update_time carries forward so E8 and E14 PASS.
    // - Negative controls: Read 1 is AutoCaptured (order.ut=T-1m), Read 2
    //   contradicts E8 (dropped capture, missing processing_instruction, or
    //   predating order.update_time) -> E8 MUST Fail and NEVER retain stale
    //   `paypal_auto_capture=true` in e8.detail.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r13b_p23_hunt_g_carry_forward";
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    inst_id,
                    &t_8h,
                    Some(&t_1m),
                    Some("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
                    vec![make_cap("cap_ok", "COMPLETED", None, None)],
                ),
            ));
            q.push_back((
                200,
                make_e8_order(
                    inst_id,
                    &t_8h,
                    None,
                    Some("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
                    vec![make_cap("cap_ok", "COMPLETED", None, None)],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "hunt_g_ok",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                approved_instructed_at: Some(approved_2m_ago),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Passed, "{}", e8.detail);
        assert!(
            e8.detail.contains("paypal_auto_capture=true"),
            "{}",
            e8.detail
        );
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }

    for (tag, r2_ut, r2_pi, r2_caps) in [
        (
            "r2_dropped_capture",
            Some(t_1m.as_str()),
            Some("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
            vec![],
        ),
        (
            "r2_missing_instruction",
            Some(t_1m.as_str()),
            None,
            vec![make_cap("cap_ok", "COMPLETED", None, None)],
        ),
        (
            "r2_old_order_ut",
            Some(t_1h.as_str()),
            Some("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
            vec![make_cap("cap_ok", "COMPLETED", None, None)],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r13b_p23_neg_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    Some(&t_1m),
                    Some("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
                    vec![make_cap("cap_ok", "COMPLETED", None, None)],
                ),
            ));
            q.push_back((200, make_e8_order(&inst_id, &t_8h, r2_ut, r2_pi, r2_caps)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(approved_2m_ago),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            !e8.detail.contains("paypal_auto_capture=true"),
            "failed E8 must never retain paypal_auto_capture=true ({tag}): {}",
            e8.detail
        );
        assert!(has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round14_e16_and_e8_reject_backdated_completion_when_e14_sees_it_first() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeProcessor,
        ProbeReport, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;

    let find = |out: &[ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .unwrap()
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_order =
        |id: &str, status: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut m = serde_json::Map::new();
            m.insert("id".into(), json!(id));
            m.insert("status".into(), json!(status));
            m.insert("intent".into(), json!("CAPTURE"));
            m.insert("create_time".into(), json!(ct));
            if let Some(u) = ut {
                m.insert("update_time".into(), json!(u));
            }
            m.insert(
                "purchase_units".into(),
                json!([{
                    "custom_id": id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": caps}
                }]),
            );
            serde_json::Value::Object(m)
        };
    let make_e8_order = |id: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!("COMPLETED"));
        m.insert("intent".into(), json!("CAPTURE"));
        m.insert(
            "processing_instruction".into(),
            json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
        );
        m.insert("payment_source".into(), json!({"paypal": {}}));
        m.insert("create_time".into(), json!(ct));
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_7h = fmt(now - time::Duration::hours(7));
    let t_2m = fmt(now - time::Duration::minutes(2)); // T0
    let t_90s = fmt(now - time::Duration::seconds(90)); // T0 + 30s
    let t_1m = fmt(now - time::Duration::minutes(1)); // T0 + 60s
    let t_30s = fmt(now - time::Duration::seconds(30)); // T0 + 90s

    // -------------------------------------------------------------------------
    // Finding 1A/1B/1C: Shared E16+E14 order where capture stays PENDING
    // through after_imm and E14 is the first read to observe COMPLETED.
    // Must reject backdated completion in both directions (cap_ut < pending
    // order_ut AND order_ut < pending cap_ut), including when the later PENDING
    // timestamp appears only on post-replay after_imm.
    // -------------------------------------------------------------------------
    for (
        tag,
        cap_order_ut,
        cap_cap_ut,
        poll_order_ut,
        poll_cap_ut,
        after_order_ut,
        after_cap_ut,
        e14_order_ut,
        e14_cap_ut,
        expected_err,
    ) in [
        // Exact repro: poll & after_imm bump order.update_time to T0+60s while
        // omitting cap.update_time; E14 completes with cap_ut=T0+30s, order_ut=T0+90s.
        (
            "e14_cap_ut_before_pending_order_ut",
            Some(t_2m.as_str()),
            None,
            Some(t_1m.as_str()),
            None,
            Some(t_1m.as_str()),
            None,
            Some(t_30s.as_str()),
            Some(t_90s.as_str()),
            "preceding PENDING order update_time",
        ),
        // Exact reversed repro: poll & after_imm bump cap.update_time to T0+60s
        // while omitting order.update_time; E14 completes with order_ut=T0+30s, cap_ut=T0+90s.
        (
            "e14_order_ut_before_pending_cap_ut",
            None,
            Some(t_2m.as_str()),
            None,
            Some(t_1m.as_str()),
            None,
            Some(t_1m.as_str()),
            Some(t_90s.as_str()),
            Some(t_30s.as_str()),
            "preceding PENDING capture update_time",
        ),
        // after_imm-only bump of order.update_time to T0+60s while PENDING, then
        // E14 completes with cap_ut=T0+30s.
        (
            "e14_cap_ut_before_after_imm_pending_order_ut",
            Some(t_2m.as_str()),
            None,
            Some(t_2m.as_str()),
            None,
            Some(t_1m.as_str()),
            None,
            Some(t_30s.as_str()),
            Some(t_90s.as_str()),
            "preceding PENDING order update_time",
        ),
        // after_imm-only bump of cap.update_time to T0+60s while PENDING, then
        // E14 completes with order_ut=T0+30s.
        (
            "e14_order_ut_before_after_imm_pending_cap_ut",
            None,
            Some(t_2m.as_str()),
            None,
            Some(t_2m.as_str()),
            None,
            Some(t_1m.as_str()),
            Some(t_90s.as_str()),
            Some(t_30s.as_str()),
            "preceding PENDING capture update_time",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r14_f1_{tag}");
        let ret_id = format!("pp_r14_f1_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let ret_order = make_order(
            &ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_order));

        let before = make_order(&ord_id, "APPROVED", &t_8h, None, vec![]);
        let cap_pending = make_order(
            &ord_id,
            "COMPLETED",
            &t_8h,
            cap_order_ut,
            vec![make_cap("cap_a", "PENDING", Some(&t_2m), cap_cap_ut)],
        );
        let poll_pending = make_order(
            &ord_id,
            "COMPLETED",
            &t_8h,
            poll_order_ut,
            vec![make_cap("cap_a", "PENDING", Some(&t_2m), poll_cap_ut)],
        );
        let after_pending = make_order(
            &ord_id,
            "COMPLETED",
            &t_8h,
            after_order_ut,
            vec![make_cap("cap_a", "PENDING", Some(&t_2m), after_cap_ut)],
        );
        let e14_completed = make_order(
            &ord_id,
            "COMPLETED",
            &t_8h,
            e14_order_ut,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_2m), e14_cap_ut)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, poll_pending));
            q.push_back((200, after_pending));
            q.push_back((200, e14_completed));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(cap_pending.clone()));
            req0.push_back(ok_cap(cap_pending));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e16.detail.contains(expected_err),
            "case {tag} expected {expected_err:?} in detail: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // Positive control for E16+E14: monotonic PENDING -> COMPLETED on E14
    // (both order_ut and cap_ut = T0+90s >= T0+60s) MUST pass.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14_f1_pos";
        let ret_id = "pp_r14_f1_pos_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_order = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_order.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_order));

        let t_50s = fmt(now - time::Duration::seconds(50));
        let t_10s = fmt(now - time::Duration::seconds(10));
        let before = make_order(ord_id, "APPROVED", &t_8h, None, vec![]);
        let cap_pending = make_order(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_50s),
            vec![make_cap("cap_a", "PENDING", Some(&t_50s), None)],
        );
        let poll_pending = make_order(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_30s),
            vec![make_cap("cap_a", "PENDING", Some(&t_50s), None)],
        );
        let e14_completed = make_order(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_50s), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, poll_pending.clone()));
            q.push_back((200, poll_pending));
            q.push_back((200, e14_completed));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(cap_pending.clone()));
            req0.push_back(ok_cap(cap_pending));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f1_pos",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 1D (adjacent path): Shared E8+E14 order where E8 Read 1 observes
    // PENDING at T0+60s and E14 Read 2 observes COMPLETED at T0+30s (both
    // directions) MUST fail E8 without reporting paypal_auto_capture=true.
    // -------------------------------------------------------------------------
    for (tag, r1_order_ut, r1_cap_ut, r2_order_ut, r2_cap_ut, expected_err) in [
        (
            "e8_e14_cap_ut_before_pending_order_ut",
            Some(t_1m.as_str()),
            None,
            Some(t_30s.as_str()),
            Some(t_90s.as_str()),
            "preceding PENDING order update_time",
        ),
        (
            "e8_e14_order_ut_before_pending_cap_ut",
            None,
            Some(t_1m.as_str()),
            Some(t_90s.as_str()),
            Some(t_30s.as_str()),
            "preceding PENDING capture update_time",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r14_f1_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    r1_order_ut,
                    vec![make_cap("cap_p", "PENDING", Some(&t_2m), r1_cap_ut)],
                ),
            ));
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    &t_8h,
                    r2_order_ut,
                    vec![make_cap("cap_p", "COMPLETED", Some(&t_2m), r2_cap_ut)],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(now - time::Duration::minutes(2)),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            e8.detail.contains(expected_err) && !e8.detail.contains("paypal_auto_capture="),
            "case {tag} unexpected detail: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round14_rejects_future_processor_timestamps_across_e8_e14_e16_e17() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeProcessor,
        ProbeReport, ProbeStatus, MAX_PROCESSOR_TIMESTAMP_SKEW,
    };
    use time::format_description::well_known::Rfc3339;

    let find = |out: &[ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .unwrap()
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_order = |id: &str,
                      status: &str,
                      ct: Option<&str>,
                      ut: Option<&str>,
                      caps: Vec<serde_json::Value>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert("intent".into(), json!("CAPTURE"));
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };
    let make_e8_order =
        |id: &str, ct: Option<&str>, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut m = serde_json::Map::new();
            m.insert("id".into(), json!(id));
            m.insert("status".into(), json!("COMPLETED"));
            m.insert("intent".into(), json!("CAPTURE"));
            m.insert(
                "processing_instruction".into(),
                json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
            );
            m.insert("payment_source".into(), json!({"paypal": {}}));
            if let Some(c) = ct {
                m.insert("create_time".into(), json!(c));
            }
            if let Some(u) = ut {
                m.insert("update_time".into(), json!(u));
            }
            m.insert(
                "purchase_units".into(),
                json!([{
                    "custom_id": id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": caps}
                }]),
            );
            serde_json::Value::Object(m)
        };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_7h = fmt(now - time::Duration::hours(7));
    let t_3m = fmt(now - time::Duration::minutes(3));
    let t_1m = fmt(now - time::Duration::minutes(1));
    let approved_2m_ago = now - time::Duration::minutes(2);
    let tomorrow = fmt(now + time::Duration::hours(24));
    let just_over_skew = fmt(now + MAX_PROCESSOR_TIMESTAMP_SKEW + time::Duration::seconds(1));
    let at_max_skew = fmt(now + MAX_PROCESSOR_TIMESTAMP_SKEW);

    // -------------------------------------------------------------------------
    // Finding 2A: E8 rejects future order.create_time, order.update_time,
    // capture.create_time, and capture.update_time on Read 1 (both COMPLETED
    // and PENDING) and on shared E14 Read 2.
    // -------------------------------------------------------------------------
    for (tag, cap_status, ord_ct, ord_ut, cap_ct, cap_ut) in [
        (
            "e8_completed_order_ut_tomorrow",
            "COMPLETED",
            Some(t_8h.as_str()),
            Some(tomorrow.as_str()),
            None,
            None,
        ),
        (
            "e8_pending_order_ut_tomorrow",
            "PENDING",
            Some(t_8h.as_str()),
            Some(tomorrow.as_str()),
            None,
            None,
        ),
        (
            "e8_completed_order_ut_over_skew",
            "COMPLETED",
            Some(t_8h.as_str()),
            Some(just_over_skew.as_str()),
            None,
            None,
        ),
        (
            "e8_completed_cap_ct_tomorrow",
            "COMPLETED",
            Some(t_8h.as_str()),
            Some(t_1m.as_str()),
            Some(tomorrow.as_str()),
            None,
        ),
        (
            "e8_completed_cap_ut_tomorrow",
            "COMPLETED",
            Some(t_8h.as_str()),
            Some(t_1m.as_str()),
            Some(t_1m.as_str()),
            Some(tomorrow.as_str()),
        ),
        (
            "e8_pending_cap_ct_tomorrow",
            "PENDING",
            Some(t_8h.as_str()),
            None,
            Some(tomorrow.as_str()),
            None,
        ),
        (
            "e8_order_ct_tomorrow",
            "COMPLETED",
            Some(tomorrow.as_str()),
            None,
            None,
            None,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r14_f2_{tag}");
        h.paypal_mock.orders.lock().unwrap().insert(
            inst_id.clone(),
            make_e8_order(
                &inst_id,
                ord_ct,
                ord_ut,
                vec![make_cap("cap_1", cap_status, cap_ct, cap_ut)],
            ),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id),
                approved_instructed_at: Some(approved_2m_ago),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            e8.detail.contains("future") && !e8.detail.contains("paypal_auto_capture="),
            "case {tag} unexpected detail: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // Shared E8 + E14: Read 1 clean, Read 2 injects future order/capture timestamp.
    for (tag, r2_ut, r2_cap_ct, r2_cap_ut) in [
        (
            "e8_r2_order_ut_tomorrow",
            Some(tomorrow.as_str()),
            None,
            None,
        ),
        (
            "e8_r2_cap_ct_tomorrow",
            Some(t_1m.as_str()),
            Some(tomorrow.as_str()),
            None,
        ),
        (
            "e8_r2_cap_ut_tomorrow",
            Some(t_1m.as_str()),
            Some(t_1m.as_str()),
            Some(tomorrow.as_str()),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r14_f2_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    Some(&t_8h),
                    Some(&t_1m),
                    vec![make_cap("cap_1", "COMPLETED", None, None)],
                ),
            ));
            q.push_back((
                200,
                make_e8_order(
                    &inst_id,
                    Some(&t_8h),
                    r2_ut,
                    vec![make_cap("cap_1", "COMPLETED", r2_cap_ct, r2_cap_ut)],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(approved_2m_ago),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        let e14 = find(&out, "E14");
        assert_eq!(
            e14.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e14.detail
        );
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            e8.detail.contains("future") && !e8.detail.contains("paypal_auto_capture="),
            "case {tag} unexpected E8 detail: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 2B: E14 rejects future order or capture timestamps.
    // -------------------------------------------------------------------------
    for (tag, ord_ct, ord_ut, cap_ct, cap_ut) in [
        (
            "e14_cap_ct_tomorrow",
            Some(t_8h.as_str()),
            Some(t_7h.as_str()),
            Some(tomorrow.as_str()),
            None,
        ),
        (
            "e14_cap_ut_tomorrow",
            Some(t_8h.as_str()),
            Some(t_7h.as_str()),
            Some(t_7h.as_str()),
            Some(tomorrow.as_str()),
        ),
        (
            "e14_order_ct_tomorrow",
            Some(tomorrow.as_str()),
            None,
            None,
            None,
        ),
        (
            "e14_order_ut_tomorrow",
            Some(t_8h.as_str()),
            Some(tomorrow.as_str()),
            Some(t_7h.as_str()),
            Some(t_7h.as_str()),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r14_f2_{tag}");
        h.paypal_mock.orders.lock().unwrap().insert(
            ord_id.clone(),
            make_order(
                &ord_id,
                "COMPLETED",
                ord_ct,
                ord_ut,
                vec![make_cap("cap_e14", "COMPLETED", cap_ct, cap_ut)],
            ),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        assert_eq!(
            e14.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e14.detail
        );
        assert!(e14.detail.contains("future"), "case {tag}: {}", e14.detail);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 2C: Immediate E16/E17 reject a capture created tomorrow.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r14_f2_imm_cap_tomorrow";
        let before = make_order(app_id, "APPROVED", Some(&t_3m), Some(&t_3m), vec![]);
        let captured = make_order(
            app_id,
            "COMPLETED",
            Some(&t_3m),
            Some(&t_1m),
            vec![make_cap("cap_a", "COMPLETED", Some(&tomorrow), None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, captured.clone()));
            q.push_back((200, captured.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(captured.clone()));
            req0.push_back(ok_cap(captured));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_imm_cap_tomorrow",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(find(&out, "E17").detail.contains("future"));
        assert!(find(&out, "E16").detail.contains("future"));
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 2D: E16 rejects a future update_time on ANY of the three
    // retention responses (pre-replay read, replay response, post-replay read),
    // for both order.update_time and capture.update_time.
    // -------------------------------------------------------------------------
    for (tag, bad_phase, is_order_ut) in [
        ("ret_before_order_ut_tomorrow", 0, true),
        ("ret_replay_order_ut_tomorrow", 1, true),
        ("ret_after_order_ut_tomorrow", 2, true),
        ("ret_before_cap_ut_tomorrow", 0, false),
        ("ret_replay_cap_ut_tomorrow", 1, false),
        ("ret_after_cap_ut_tomorrow", 2, false),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r14_f2_app_{tag}");
        let ret_id = format!("pp_r14_f2_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let before_app = make_order(&app_id, "APPROVED", Some(&t_3m), Some(&t_3m), vec![]);
        let cap_app = make_order(
            &app_id,
            "COMPLETED",
            Some(&t_3m),
            Some(&t_1m),
            vec![make_cap("cap_app", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let mk_ret = |phase: usize| {
            let ord_ut = if phase == bad_phase && is_order_ut {
                tomorrow.as_str()
            } else {
                t_7h.as_str()
            };
            let cap_ut = if phase == bad_phase && !is_order_ut {
                tomorrow.as_str()
            } else {
                t_7h.as_str()
            };
            make_order(
                &ret_id,
                "COMPLETED",
                Some(&t_8h),
                Some(ord_ut),
                vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(cap_ut))],
            )
        };
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qa = scripts.entry(app_id.clone()).or_default();
            qa.push_back((200, before_app));
            qa.push_back((200, cap_app.clone()));
            qa.push_back((200, cap_app.clone()));
            let qr = scripts.entry(ret_id.clone()).or_default();
            qr.push_back((200, mk_ret(0)));
            qr.push_back((200, mk_ret(2)));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(cap_app.clone()));
            req0.push_back(ok_cap(cap_app));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
            by_req
                .entry(ret_req.clone())
                .or_default()
                .push_back(ok_cap(mk_ret(1)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(ret_id.clone()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(e16.detail.contains("future"), "case {tag}: {}", e16.detail);
        if bad_phase == 0 {
            let ret_cap_calls = h
                .paypal_mock
                .capture_requests
                .lock()
                .unwrap()
                .iter()
                .filter(|(id, _)| id == &ret_id)
                .count();
            assert_eq!(
                ret_cap_calls, 0,
                "case {tag} should fail pre-replay read before replaying retention order"
            );
        }
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 2E (Positive control): processor timestamps within
    // MAX_PROCESSOR_TIMESTAMP_SKEW (boundary `now + 60s`) remain accepted across
    // E8, E16, E17, and E14 so real PayPal sandbox NTP drift does not false-fail.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r14_f2_skew_ok_e8";
        let app_id = "pp_r14_f2_skew_ok_app";
        let ret_id = "pp_r14_f2_skew_ok_ret";
        let ret_req = format!("cap-{ret_id}-0");
        h.paypal_mock.orders.lock().unwrap().insert(
            inst_id.into(),
            make_e8_order(
                inst_id,
                Some(&t_8h),
                Some(&at_max_skew),
                vec![make_cap(
                    "cap_e8",
                    "COMPLETED",
                    Some(&at_max_skew),
                    Some(&at_max_skew),
                )],
            ),
        );
        let before_app = make_order(app_id, "APPROVED", Some(&t_3m), Some(&t_3m), vec![]);
        let cap_app = make_order(
            app_id,
            "COMPLETED",
            Some(&t_3m),
            Some(&at_max_skew),
            vec![make_cap(
                "cap_app",
                "COMPLETED",
                Some(&at_max_skew),
                Some(&at_max_skew),
            )],
        );
        let ret_ord = make_order(
            ret_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&at_max_skew),
            vec![make_cap(
                "cap_ret",
                "COMPLETED",
                Some(&t_7h),
                Some(&at_max_skew),
            )],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before_app));
            q.push_back((200, cap_app.clone()));
            q.push_back((200, cap_app.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(cap_app.clone()));
            req0.push_back(ok_cap(cap_app));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_skew_ok",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                approved_instructed_at: Some(approved_2m_ago),
                approved_order_id: Some(app_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round14_requires_capture_intent_across_e16_e17_and_e14() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeProcessor,
        ProbeReport, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;

    let find = |out: &[ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .unwrap()
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };

    let make_cap = |id: &str, status: &str, ts: &str| {
        json!({
            "id": id,
            "status": status,
            "create_time": ts,
            "update_time": ts,
            "amount": {"currency_code": "USD", "value": "19.99"}
        })
    };
    let make_order = |id: &str,
                      status: &str,
                      intent: Option<&str>,
                      ct: &str,
                      ut: &str,
                      caps: Vec<serde_json::Value>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        if let Some(i) = intent {
            m.insert("intent".into(), json!(i));
        }
        m.insert("create_time".into(), json!(ct));
        m.insert("update_time".into(), json!(ut));
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_7h = fmt(now - time::Duration::hours(7));
    let t_3m = fmt(now - time::Duration::minutes(3));
    let t_1m = fmt(now - time::Duration::minutes(1));

    // -------------------------------------------------------------------------
    // Finding 3A: Immediate pre-capture read with intent=AUTHORIZE or missing
    // intent MUST fail E16 and E17 BEFORE issuing any POST /capture call.
    // -------------------------------------------------------------------------
    for (tag, intent) in [
        ("imm_before_authorize", Some("AUTHORIZE")),
        ("imm_before_missing", None),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r14_f3_{tag}");
        h.paypal_mock.orders.lock().unwrap().insert(
            app_id.clone(),
            make_order(&app_id, "APPROVED", intent, &t_3m, &t_3m, vec![]),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.clone()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        assert!(find(&out, "E16").detail.contains("intent="));
        let cap_calls = h
            .paypal_mock
            .capture_requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| id == &app_id)
            .count();
        assert_eq!(
            cap_calls, 0,
            "case {tag} must not issue POST /capture for non-CAPTURE order"
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 3B: Mid-sequence contradictory/missing intent across immediate
    // capture response, poll, replay, post-replay read, and shared E14 read.
    // -------------------------------------------------------------------------
    for (tag, cap_i, poll_i, rep_i, after_i, e14_i, expect_e17_fail, expect_e14_fail) in [
        (
            "captured_authorize",
            Some("AUTHORIZE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            true,
            false,
        ),
        (
            "poll_authorize",
            Some("CAPTURE"),
            Some("AUTHORIZE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            true,
            false,
        ),
        (
            "poll_missing_intent",
            Some("CAPTURE"),
            None,
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            true,
            false,
        ),
        (
            "replay_authorize",
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("AUTHORIZE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            false,
            false,
        ),
        (
            "after_imm_authorize",
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("AUTHORIZE"),
            Some("CAPTURE"),
            false,
            false,
        ),
        (
            "after_imm_missing_intent",
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            None,
            Some("CAPTURE"),
            false,
            false,
        ),
        (
            "shared_e14_authorize",
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("AUTHORIZE"),
            false,
            true,
        ),
        (
            "shared_e14_missing_intent",
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            None,
            false,
            true,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r14_f3_{tag}");
        let ret_id = format!("pp_r14_f3_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_order(
            &ret_id,
            "COMPLETED",
            Some("CAPTURE"),
            &t_8h,
            &t_7h,
            vec![make_cap("cap_ret", "COMPLETED", &t_7h)],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_order(&app_id, "APPROVED", Some("CAPTURE"), &t_8h, &t_8h, vec![]);
        let mk_done = |intent: Option<&str>| {
            make_order(
                &app_id,
                "COMPLETED",
                intent,
                &t_8h,
                &t_1m,
                vec![make_cap("cap_a", "COMPLETED", &t_1m)],
            )
        };
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, mk_done(poll_i)));
            q.push_back((200, mk_done(after_i)));
            q.push_back((200, mk_done(e14_i)));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(mk_done(cap_i)));
            req0.push_back(ok_cap(mk_done(rep_i)));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.clone()),
                completed_order_id: Some(app_id),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        let e14 = find(&out, "E14");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(e16.detail.contains("intent="), "case {tag}: {}", e16.detail);
        if expect_e17_fail {
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
            assert!(e17.detail.contains("intent="), "case {tag}: {}", e17.detail);
        }
        if expect_e14_fail {
            assert_eq!(
                e14.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e14.detail
            );
            assert!(e14.detail.contains("intent="), "case {tag}: {}", e14.detail);
        }
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 3C: Retention sample with AUTHORIZE or missing intent on
    // pre-replay read (must NOT replay), replay response, post-replay read, or
    // shared E14 read.
    // -------------------------------------------------------------------------
    for (tag, before_i, rep_i, after_i, e14_i, expect_zero_ret_replays) in [
        (
            "ret_before_authorize",
            Some("AUTHORIZE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            true,
        ),
        (
            "ret_before_missing",
            None,
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            true,
        ),
        (
            "ret_replay_authorize",
            Some("CAPTURE"),
            Some("AUTHORIZE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            false,
        ),
        (
            "ret_after_authorize",
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("AUTHORIZE"),
            Some("CAPTURE"),
            false,
        ),
        (
            "ret_after_missing",
            Some("CAPTURE"),
            Some("CAPTURE"),
            None,
            Some("CAPTURE"),
            false,
        ),
        (
            "ret_shared_e14_authorize",
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("CAPTURE"),
            Some("AUTHORIZE"),
            false,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r14_f3_app_{tag}");
        let ret_id = format!("pp_r14_f3_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let before_app = make_order(&app_id, "APPROVED", Some("CAPTURE"), &t_3m, &t_3m, vec![]);
        let cap_app = make_order(
            &app_id,
            "COMPLETED",
            Some("CAPTURE"),
            &t_3m,
            &t_1m,
            vec![make_cap("cap_app", "COMPLETED", &t_1m)],
        );
        let mk_ret = |intent: Option<&str>| {
            make_order(
                &ret_id,
                "COMPLETED",
                intent,
                &t_8h,
                &t_7h,
                vec![make_cap("cap_ret", "COMPLETED", &t_7h)],
            )
        };
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qa = scripts.entry(app_id.clone()).or_default();
            qa.push_back((200, before_app));
            qa.push_back((200, cap_app.clone()));
            qa.push_back((200, cap_app.clone()));
            let qr = scripts.entry(ret_id.clone()).or_default();
            qr.push_back((200, mk_ret(before_i)));
            if !expect_zero_ret_replays {
                qr.push_back((200, mk_ret(after_i)));
            }
            qr.push_back((200, mk_ret(e14_i)));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(cap_app.clone()));
            req0.push_back(ok_cap(cap_app));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
            by_req
                .entry(ret_req.clone())
                .or_default()
                .push_back(ok_cap(mk_ret(rep_i)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                completed_order_id: Some(ret_id.clone()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.clone()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(e16.detail.contains("intent="), "case {tag}: {}", e16.detail);
        if expect_zero_ret_replays {
            let ret_calls = h
                .paypal_mock
                .capture_requests
                .lock()
                .unwrap()
                .iter()
                .filter(|(id, _)| id == &ret_id)
                .count();
            assert_eq!(
                ret_calls, 0,
                "case {tag} must not replay non-CAPTURE retention order"
            );
        }
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 3D: Standalone E14 rejects intent=AUTHORIZE and missing intent.
    // -------------------------------------------------------------------------
    for (tag, intent) in [
        ("standalone_e14_authorize", Some("AUTHORIZE")),
        ("standalone_e14_missing", None),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r14_f3_{tag}");
        h.paypal_mock.orders.lock().unwrap().insert(
            ord_id.clone(),
            make_order(
                &ord_id,
                "COMPLETED",
                intent,
                &t_8h,
                &t_7h,
                vec![make_cap("cap_1", "COMPLETED", &t_7h)],
            ),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        assert_eq!(
            e14.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e14.detail
        );
        assert!(e14.detail.contains("intent="), "case {tag}: {}", e14.detail);
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Finding 3E (Positive PayPal Orders v2 control): GET reads all carry
    // intent=CAPTURE while POST /capture responses omit intent (PayPal's
    // minimal capture response shape) -> E17, E16, E14 ALL pass.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r14_f3_minimal_capture_app";
        let ret_id = "pp_r14_f3_minimal_capture_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let before_app = make_order(app_id, "APPROVED", Some("CAPTURE"), &t_8h, &t_8h, vec![]);
        let app_get_done = make_order(
            app_id,
            "COMPLETED",
            Some("CAPTURE"),
            &t_8h,
            &t_1m,
            vec![make_cap("cap_app", "COMPLETED", &t_1m)],
        );
        let app_cap_minimal = make_order(
            app_id,
            "COMPLETED",
            None,
            &t_8h,
            &t_1m,
            vec![make_cap("cap_app", "COMPLETED", &t_1m)],
        );
        let ret_get = make_order(
            ret_id,
            "COMPLETED",
            Some("CAPTURE"),
            &t_8h,
            &t_7h,
            vec![make_cap("cap_ret", "COMPLETED", &t_7h)],
        );
        let ret_cap_minimal = make_order(
            ret_id,
            "COMPLETED",
            None,
            &t_8h,
            &t_7h,
            vec![make_cap("cap_ret", "COMPLETED", &t_7h)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qa = scripts.entry(app_id.into()).or_default();
            qa.push_back((200, before_app));
            qa.push_back((200, app_get_done.clone()));
            qa.push_back((200, app_get_done.clone()));
            qa.push_back((200, app_get_done));
            let qr = scripts.entry(ret_id.into()).or_default();
            qr.push_back((200, ret_get.clone()));
            qr.push_back((200, ret_get));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(app_cap_minimal.clone()));
            req0.push_back(ok_cap(app_cap_minimal));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
            by_req
                .entry(ret_req.clone())
                .or_default()
                .push_back(ok_cap(ret_cap_minimal));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f3_minimal_capture_ok",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                completed_order_id: Some(app_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round14_failed_e8_never_reports_auto_capture_confirmed() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeProcessor,
        ProbeReport, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;

    let find = |out: &[ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .unwrap()
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };

    let make_e8_order =
        |id: &str, status: &str, ct: &str, ut: &str, caps: Vec<serde_json::Value>| {
            json!({
                "id": id,
                "status": status,
                "intent": "CAPTURE",
                "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
                "payment_source": {"paypal": {}},
                "create_time": ct,
                "update_time": ut,
                "purchase_units": [{
                    "custom_id": id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": caps}
                }]
            })
        };
    let make_cap = |id: &str, status: &str, ts: &str| {
        json!({
            "id": id,
            "status": status,
            "create_time": ts,
            "update_time": ts,
            "amount": {"currency_code": "USD", "value": "19.99"}
        })
    };

    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_2h = fmt(now - time::Duration::hours(2));
    let t_1m = fmt(now - time::Duration::minutes(1));

    // Read 1: APPROVED with 0 captures 2 h after approval (NotAutoCaptured).
    // Read 2 (E14): observes a COMPLETED, PENDING, or DECLINED capture.
    // E8 MUST Fail and its detail MUST NOT claim auto-capture or emit any
    // `paypal_auto_capture=...` gate value.
    for (tag, r2_status, r2_caps, expected_phrase) in [
        (
            "zero_to_completed",
            "COMPLETED",
            vec![make_cap("cap_late_done", "COMPLETED", &t_1m)],
            "observed a COMPLETED capture after E8 reported 0 captures",
        ),
        (
            "zero_to_pending",
            "COMPLETED",
            vec![make_cap("cap_late_pend", "PENDING", &t_1m)],
            "observed a PENDING capture after E8 reported 0 captures",
        ),
        (
            "zero_to_declined",
            "APPROVED",
            vec![make_cap("cap_late_decl", "DECLINED", &t_1m)],
            "observed 1 capture(s) after E8 reported 0 captures",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r14_f4_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8_order(&inst_id, "APPROVED", &t_8h, &t_2h, vec![]),
            ));
            q.push_back((
                200,
                make_e8_order(&inst_id, r2_status, &t_8h, &t_1m, r2_caps),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(now - time::Duration::hours(2)),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            e8.detail.contains(expected_phrase),
            "case {tag} missing expected transition message: {}",
            e8.detail
        );
        assert!(
            !e8.detail.contains("paypal_auto_capture=")
                && !e8.detail.contains("auto-captured on approval"),
            "failed E8 must never emit confirmation or gate value ({tag}): {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // Reverse contradiction: Read 1 saw COMPLETED capture (AutoCaptured), Read 2
    // saw APPROVED with 0 captures -> E8 MUST Fail with zero gate value.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r14_f4_completed_to_zero";
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((
                200,
                make_e8_order(
                    inst_id,
                    "COMPLETED",
                    &t_8h,
                    &t_2h,
                    vec![make_cap("cap_gone", "COMPLETED", &t_2h)],
                ),
            ));
            q.push_back((
                200,
                make_e8_order(inst_id, "APPROVED", &t_8h, &t_1m, vec![]),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f4_completed_to_zero",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                approved_instructed_at: Some(now - time::Duration::hours(2)),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "{}", e8.detail);
        assert!(
            !e8.detail.contains("paypal_auto_capture=")
                && !e8.detail.contains("auto-captured on approval"),
            "failed E8 must never emit confirmation or gate value: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round14b_r12a_pending_create_time_multi_pending_and_e16_downgrade_detail() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeProcessor,
        ProbeReport, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;

    let find = |out: &[ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .unwrap()
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_order =
        |id: &str, status: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut m = serde_json::Map::new();
            m.insert("id".into(), json!(id));
            m.insert("status".into(), json!(status));
            m.insert("intent".into(), json!("CAPTURE"));
            m.insert("create_time".into(), json!(ct));
            if let Some(u) = ut {
                m.insert("update_time".into(), json!(u));
            }
            m.insert(
                "purchase_units".into(),
                json!([{
                    "custom_id": id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": caps}
                }]),
            );
            serde_json::Value::Object(m)
        };
    let make_e8_order = |id: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!("COMPLETED"));
        m.insert("intent".into(), json!("CAPTURE"));
        m.insert(
            "processing_instruction".into(),
            json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
        );
        m.insert("payment_source".into(), json!({"paypal": {}}));
        m.insert("create_time".into(), json!(ct));
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };

    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_7h = fmt(now - time::Duration::hours(7));
    let t_2m = fmt(now - time::Duration::minutes(2));
    let t_90s = fmt(now - time::Duration::seconds(90));
    let t_1m = fmt(now - time::Duration::minutes(1));
    let t_30s = fmt(now - time::Duration::seconds(30));

    // -------------------------------------------------------------------------
    // P1-1 (HUNT_1A): E16 immediate — PENDING capture includes create_time=T-1m
    // and omits update_time while order.update_time=T-2m; replay (or poll)
    // settles to COMPLETED with order.update_time=T-90s < cap.create_time=T-1m.
    // -------------------------------------------------------------------------
    for (tag, complete_on_poll) in [
        ("hunt_1a_replay_order_ut_lt_pending_cap_ct", false),
        ("hunt_1a_poll_order_ut_lt_pending_cap_ct", true),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r14b_{tag}");
        let ret_id = format!("pp_r14b_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_order(
            &ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_order(&app_id, "APPROVED", &t_8h, None, vec![]);
        let pending = make_order(
            &app_id,
            "COMPLETED",
            &t_8h,
            Some(&t_2m),
            vec![make_cap("cap_a", "PENDING", Some(&t_1m), None)],
        );
        let backdated_done = make_order(
            &app_id,
            "COMPLETED",
            &t_8h,
            Some(&t_90s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_30s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((
                200,
                if complete_on_poll {
                    backdated_done.clone()
                } else {
                    pending.clone()
                },
            ));
            q.push_back((200, backdated_done.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(pending));
            req0.push_back(ok_cap(backdated_done));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e16.detail
                .contains("preceding PENDING capture update_time/create_time"),
            "case {tag} unexpected E16 detail: {}",
            e16.detail
        );
        if complete_on_poll {
            let e17 = find(&out, "E17");
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
        }
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-1 (HUNT_1B) + P2-2: Shared E16+E14 — capture stays PENDING through
    // after_imm with create_time=T-1m, update_time=None, order.update_time=T-2m;
    // E14 settles to COMPLETED with order.update_time=T-90s < T-1m (tested both
    // with and without cap.create_time echoed on E14). E16 MUST Fail AND its
    // detail MUST NOT retain contradictory retention pass confirmation text.
    // -------------------------------------------------------------------------
    for (tag, e14_cap_ct) in [
        ("hunt_1b_e14_echoes_cap_ct", Some(t_1m.as_str())),
        ("hunt_1b_e14_omits_cap_ct", None),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r14b_{tag}");
        let ret_id = format!("pp_r14b_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_order(
            &ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_order(&ord_id, "APPROVED", &t_8h, None, vec![]);
        let pending = make_order(
            &ord_id,
            "COMPLETED",
            &t_8h,
            None,
            vec![make_cap("cap_a", "PENDING", Some(&t_1m), None)],
        );
        let e14_done = make_order(
            &ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_90s),
            vec![make_cap("cap_a", "COMPLETED", e14_cap_ct, Some(&t_30s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending.clone()));
            q.push_back((200, pending.clone()));
            q.push_back((200, e14_done));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending.clone()));
            req0.push_back(ok_cap(pending));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            (e16.detail
                .contains("preceding PENDING capture update_time/create_time")
                || e16.detail.contains("preceding capture create_time"))
                && !e16
                    .detail
                    .contains("preserved order and sole completed capture")
                && !e16.detail.contains("same-id replay"),
            "case {tag} unexpected E16 detail: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P1-1 (HUNT_1C) + P2-1 (HUNT_1E): Shared E8+E14 —
    // - HUNT_1C: single PENDING capture with create_time=T-1m, update_time=None,
    //   order.update_time=T-2m -> E14 COMPLETED with order.update_time=T-90s.
    // - HUNT_1E: multi-PENDING Read 1 (c1 at T-2m, c2 at T-1m) -> E14 completes
    //   c1 (T-30s) while c2 stays PENDING (T-1m) and order.update_time=T-90s.
    // - Adjacent multi-capture: Read 1 has c1 COMPLETED (T-1m) + c2 PENDING
    //   (T-2m), order.ut=T-2m -> E14 completes c2 (T-30s) with order.ut=T-90s.
    // -------------------------------------------------------------------------
    for (tag, r1_caps, r2_caps) in [
        (
            "hunt_1c_e8_pending_cap_ct",
            vec![make_cap("c1", "PENDING", Some(&t_1m), None)],
            vec![make_cap("c1", "COMPLETED", Some(&t_1m), Some(&t_30s))],
        ),
        (
            "hunt_1e_multi_pending_ut",
            vec![
                make_cap("c1", "PENDING", Some(&t_2m), Some(&t_2m)),
                make_cap("c2", "PENDING", Some(&t_1m), Some(&t_1m)),
            ],
            vec![
                make_cap("c1", "COMPLETED", Some(&t_2m), Some(&t_30s)),
                make_cap("c2", "PENDING", Some(&t_1m), Some(&t_1m)),
            ],
        ),
        (
            "hunt_1e_multi_pending_ct_only",
            vec![
                make_cap("c1", "PENDING", Some(&t_2m), Some(&t_2m)),
                make_cap("c2", "PENDING", Some(&t_1m), None),
            ],
            vec![
                make_cap("c1", "COMPLETED", Some(&t_2m), Some(&t_30s)),
                make_cap("c2", "PENDING", Some(&t_1m), None),
            ],
        ),
        (
            "hunt_1e_completed_plus_pending",
            vec![
                make_cap("c1", "COMPLETED", Some(&t_1m), Some(&t_1m)),
                make_cap("c2", "PENDING", Some(&t_2m), Some(&t_2m)),
            ],
            vec![
                make_cap("c1", "COMPLETED", Some(&t_1m), Some(&t_1m)),
                make_cap("c2", "COMPLETED", Some(&t_2m), Some(&t_30s)),
            ],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r14b_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, make_e8_order(&inst_id, &t_8h, None, r1_caps)));
            q.push_back((200, make_e8_order(&inst_id, &t_8h, Some(&t_90s), r2_caps)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(now - time::Duration::minutes(2)),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            (e8.detail
                .contains("preceding PENDING capture update_time/create_time")
                || e8.detail.contains("preceding capture create_time"))
                && !e8.detail.contains("paypal_auto_capture="),
            "case {tag} unexpected E8 detail: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // P2-2 (HUNT_4A): Shared E14 violation on a Passed E16 retention order
    // (adds extra capture) MUST replace e16.detail instead of appending to the
    // prior "6 h retention replay ... preserved order and sole completed
    // capture" pass message.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r14b_hunt_4a_app";
        let ret_id = "pp_r14b_hunt_4a_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let before_app = make_order(app_id, "APPROVED", &t_8h, Some(&t_8h), vec![]);
        let done_app = make_order(
            app_id,
            "COMPLETED",
            &t_8h,
            Some(&t_1m),
            vec![make_cap("cap_app", "COMPLETED", Some(&t_1m), Some(&t_1m))],
        );
        let ret_clean = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        let ret_e14_second_cap = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_1m),
            vec![
                make_cap("cap_r", "COMPLETED", Some(&t_7h), Some(&t_7h)),
                make_cap("cap_r2", "COMPLETED", Some(&t_1m), Some(&t_1m)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qa = scripts.entry(app_id.into()).or_default();
            qa.push_back((200, before_app));
            qa.push_back((200, done_app.clone()));
            qa.push_back((200, done_app.clone()));
            let qr = scripts.entry(ret_id.into()).or_default();
            qr.push_back((200, ret_clean.clone()));
            qr.push_back((200, ret_clean.clone()));
            qr.push_back((200, ret_e14_second_cap));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(done_app.clone()));
            req0.push_back(ok_cap(done_app));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
            by_req
                .entry(ret_req.clone())
                .or_default()
                .push_back(ok_cap(ret_clean));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "hunt_4a_ret_downgrade",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                completed_order_id: Some(ret_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_r".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(e16.status, ProbeStatus::Failed, "{}", e16.detail);
        assert!(
            e16.detail.contains("violated E16 single-capture invariant")
                && !e16
                    .detail
                    .contains("preserved order and sole completed capture")
                && !e16.detail.contains("same-id replay"),
            "downgraded E16 detail must not retain prior pass claims: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // -------------------------------------------------------------------------
    // Positive controls: monotonic PENDING -> COMPLETED when order.update_time
    // >= max(PENDING cap create_time, update_time) passes cleanly on both
    // E16+E14 and multi-PENDING E8+E14.
    // -------------------------------------------------------------------------
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r14b_pos_e8_multi";
        let app_id = "pp_r14b_pos_app";
        let ret_id = "pp_r14b_pos_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_order(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_order(app_id, "APPROVED", &t_8h, None, vec![]);
        let pending = make_order(
            app_id,
            "COMPLETED",
            &t_8h,
            Some(&t_1m),
            vec![make_cap("cap_a", "PENDING", Some(&t_1m), None)],
        );
        let done_ok = make_order(
            app_id,
            "COMPLETED",
            &t_8h,
            Some(&t_30s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_30s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let qi = scripts.entry(inst_id.into()).or_default();
            qi.push_back((
                200,
                make_e8_order(
                    inst_id,
                    &t_8h,
                    Some(&t_1m),
                    vec![
                        make_cap("c1", "PENDING", Some(&t_2m), Some(&t_2m)),
                        make_cap("c2", "PENDING", Some(&t_1m), Some(&t_1m)),
                    ],
                ),
            ));
            qi.push_back((
                200,
                make_e8_order(
                    inst_id,
                    &t_8h,
                    Some(&t_30s),
                    vec![
                        make_cap("c1", "COMPLETED", Some(&t_2m), Some(&t_30s)),
                        make_cap("c2", "PENDING", Some(&t_1m), Some(&t_1m)),
                    ],
                ),
            ));
            let qa = scripts.entry(app_id.into()).or_default();
            qa.push_back((200, before));
            qa.push_back((200, pending.clone()));
            qa.push_back((200, done_ok.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(pending));
            req0.push_back(ok_cap(done_ok));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14b_pos",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                approved_instructed_at: Some(now - time::Duration::minutes(2)),
                approved_order_id: Some(app_id.into()),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round15_slow_responses_cannot_inflate_observation_windows() {
    use crate::gate::GateResults;
    use crate::paypal::PaypalProcessor;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeProcessor,
        ProbeReport, ProbeStatus,
    };
    use axum::{
        extract::{Path, State},
        http::{HeaderMap, StatusCode},
        routing::{get, post},
        Json, Router,
    };
    use std::collections::{HashMap, VecDeque};
    use std::sync::{Arc, Mutex};
    use time::format_description::well_known::Rfc3339;

    type DelayedReply = (
        u16,
        u64,
        Box<dyn Fn(time::OffsetDateTime) -> serde_json::Value + Send + Sync>,
    );

    struct SlowMockState {
        gets: Mutex<HashMap<String, VecDeque<DelayedReply>>>,
        caps: Mutex<HashMap<(String, String), VecDeque<DelayedReply>>>,
        created: Mutex<HashMap<String, serde_json::Value>>,
        by_req: Mutex<HashMap<String, serde_json::Value>>,
        counter: Mutex<u64>,
    }

    async fn token() -> Json<serde_json::Value> {
        Json(json!({"access_token": "tok_slow", "expires_in": 3600}))
    }
    async fn create_order(
        State(st): State<Arc<SlowMockState>>,
        headers: HeaderMap,
        Json(req): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let req_id = headers
            .get("PayPal-Request-Id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        if let Some(prev) = st.by_req.lock().unwrap().get(&req_id).cloned() {
            return (StatusCode::OK, Json(prev));
        }
        let mut c = st.counter.lock().unwrap();
        *c += 1;
        let oid = format!("pp_slow_created_{}", *c);
        drop(c);
        let now_s = time::OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
        let body = json!({
            "id": oid,
            "status": "CREATED",
            "intent": req.get("intent").cloned().unwrap_or_else(|| json!("CAPTURE")),
            "processing_instruction": req.get("processing_instruction").cloned(),
            "payment_source": req.get("payment_source").cloned(),
            "create_time": now_s,
            "purchase_units": req.get("purchase_units").cloned().unwrap_or_else(|| json!([])),
            "links": [
                {"rel": "self", "href": format!("http://127.0.0.1/v2/checkout/orders/{oid}")},
                {"rel": "payer-action", "href": format!("http://127.0.0.1/checkoutnow?token={oid}")}
            ]
        });
        st.created.lock().unwrap().insert(oid, body.clone());
        st.by_req.lock().unwrap().insert(req_id, body.clone());
        (StatusCode::OK, Json(body))
    }
    async fn get_order(
        State(st): State<Arc<SlowMockState>>,
        Path(oid): Path<String>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let arrival = time::OffsetDateTime::now_utc();
        let next = st
            .gets
            .lock()
            .unwrap()
            .get_mut(&oid)
            .and_then(VecDeque::pop_front);
        if let Some((status, delay_ms, builder)) = next {
            if delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            return (
                StatusCode::from_u16(status).unwrap(),
                Json(builder(arrival)),
            );
        }
        if let Some(o) = st.created.lock().unwrap().get(&oid).cloned() {
            return (StatusCode::OK, Json(o));
        }
        (
            StatusCode::NOT_FOUND,
            Json(json!({"name": "RESOURCE_NOT_FOUND"})),
        )
    }
    async fn capture_order(
        State(st): State<Arc<SlowMockState>>,
        Path(oid): Path<String>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let arrival = time::OffsetDateTime::now_utc();
        let req_id = headers
            .get("PayPal-Request-Id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        if st
            .created
            .lock()
            .unwrap()
            .get(&oid)
            .and_then(|o| o.get("status"))
            .and_then(|s| s.as_str())
            == Some("CREATED")
        {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(
                    json!({"name": "UNPROCESSABLE_ENTITY", "details": [{"issue": "ORDER_NOT_APPROVED"}]}),
                ),
            );
        }
        let next = st
            .caps
            .lock()
            .unwrap()
            .get_mut(&(oid, req_id))
            .and_then(VecDeque::pop_front);
        if let Some((status, delay_ms, builder)) = next {
            if delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            return (
                StatusCode::from_u16(status).unwrap(),
                Json(builder(arrival)),
            );
        }
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(
                json!({"name": "UNPROCESSABLE_ENTITY", "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]}),
            ),
        )
    }

    let spawn_client = |st: Arc<SlowMockState>| async move {
        let app = Router::new()
            .route("/v1/oauth2/token", post(token))
            .route("/v2/checkout/orders", post(create_order))
            .route("/v2/checkout/orders/{id}", get(get_order))
            .route("/v2/checkout/orders/{id}/capture", post(capture_order))
            .with_state(st);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        PaypalProcessor::new(
            reqwest::Url::parse(&format!("http://{addr}")).unwrap(),
            "slow_id".into(),
            "slow_sec".into(),
            None,
        )
    };

    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let find = |out: &[ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .unwrap()
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let make_cap = |id: &str, status: &str, ct: Option<String>, ut: Option<String>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_order = |id: &str,
                      status: &str,
                      ct: String,
                      ut: Option<String>,
                      caps: Vec<serde_json::Value>,
                      e8: bool| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert("intent".into(), json!("CAPTURE"));
        m.insert("create_time".into(), json!(ct));
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        if e8 {
            m.insert(
                "processing_instruction".into(),
                json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
            );
            m.insert("payment_source".into(), json!({"paypal": {}}));
        }
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };

    for (tag, supply_ct_on_replay) in [
        ("e16_replay_supplies_ct_slow_after_ret", true),
        ("e16_after_ret_supplies_ct_slow_after_ret", false),
    ] {
        let st = Arc::new(SlowMockState {
            gets: Mutex::new(HashMap::new()),
            caps: Mutex::new(HashMap::new()),
            created: Mutex::new(HashMap::new()),
            by_req: Mutex::new(HashMap::new()),
            counter: Mutex::new(0),
        });
        let replay_arrival: Arc<Mutex<Option<time::OffsetDateTime>>> = Arc::new(Mutex::new(None));
        let app_id = format!("app_{tag}");
        let ret_id = format!("ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let now_wall = time::OffsetDateTime::now_utc();
        let ret_at = now_wall - time::Duration::hours(7);
        let ord_ct = fmt(now_wall - time::Duration::hours(8));
        let app_cap_ts = fmt(now_wall - time::Duration::seconds(10));

        {
            let mut gets = st.gets.lock().unwrap();
            let qa = gets.entry(app_id.clone()).or_default();
            let ord_ct_c = ord_ct.clone();
            let app_c = app_id.clone();
            qa.push_back((
                200,
                0,
                Box::new(move |_| {
                    make_order(&app_c, "APPROVED", ord_ct_c.clone(), None, vec![], false)
                }),
            ));
            for _ in 0..2 {
                let ord_ct_c = ord_ct.clone();
                let app_c = app_id.clone();
                let ts = app_cap_ts.clone();
                qa.push_back((
                    200,
                    0,
                    Box::new(move |_| {
                        make_order(
                            &app_c,
                            "COMPLETED",
                            ord_ct_c.clone(),
                            Some(ts.clone()),
                            vec![make_cap(
                                "cap_a",
                                "COMPLETED",
                                Some(ts.clone()),
                                Some(ts.clone()),
                            )],
                            false,
                        )
                    }),
                ));
            }
            let qr = gets.entry(ret_id.clone()).or_default();
            let ord_ct_c = ord_ct.clone();
            let ret_c = ret_id.clone();
            qr.push_back((
                200,
                0,
                Box::new(move |_| {
                    make_order(
                        &ret_c,
                        "COMPLETED",
                        ord_ct_c.clone(),
                        None,
                        vec![make_cap("cap_r", "COMPLETED", None, None)],
                        false,
                    )
                }),
            ));
            let ord_ct_c = ord_ct.clone();
            let ret_c = ret_id.clone();
            let ra_c = replay_arrival.clone();
            qr.push_back((
                200,
                1600,
                Box::new(move |_| {
                    let cap_ct =
                        fmt(ra_c.lock().unwrap().unwrap() - time::Duration::seconds(21_599));
                    make_order(
                        &ret_c,
                        "COMPLETED",
                        ord_ct_c.clone(),
                        Some(cap_ct.clone()),
                        vec![make_cap(
                            "cap_r",
                            "COMPLETED",
                            Some(cap_ct.clone()),
                            Some(cap_ct),
                        )],
                        false,
                    )
                }),
            ));
        }
        {
            let mut caps = st.caps.lock().unwrap();
            let qa = caps
                .entry((app_id.clone(), format!("cap-{app_id}-0")))
                .or_default();
            for _ in 0..2 {
                let ord_ct_c = ord_ct.clone();
                let app_c = app_id.clone();
                let ts = app_cap_ts.clone();
                qa.push_back((
                    200,
                    0,
                    Box::new(move |_| {
                        make_order(
                            &app_c,
                            "COMPLETED",
                            ord_ct_c.clone(),
                            Some(ts.clone()),
                            vec![make_cap(
                                "cap_a",
                                "COMPLETED",
                                Some(ts.clone()),
                                Some(ts.clone()),
                            )],
                            false,
                        )
                    }),
                ));
            }
            let qr = caps.entry((ret_id.clone(), ret_req.clone())).or_default();
            let ord_ct_c = ord_ct.clone();
            let ret_c = ret_id.clone();
            let ra_c = replay_arrival.clone();
            qr.push_back((
                200,
                0,
                Box::new(move |arrival| {
                    *ra_c.lock().unwrap() = Some(arrival);
                    let cap_ct = if supply_ct_on_replay {
                        Some(fmt(arrival - time::Duration::seconds(21_599)))
                    } else {
                        None
                    };
                    make_order(
                        &ret_c,
                        "COMPLETED",
                        ord_ct_c.clone(),
                        cap_ct.clone(),
                        vec![make_cap("cap_r", "COMPLETED", cap_ct.clone(), cap_ct)],
                        false,
                    )
                }),
            ));
        }

        let client = spawn_client(st).await;
        let out = run_paypal_probes(
            &client,
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_r".into()),
                retention_captured_at: Some(ret_at),
                now: None,
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Skipped,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e16.detail.contains("is only") && e16.detail.contains("< 21600"),
            "case {tag} unexpected E16 detail: {}",
            e16.detail
        );
    }

    // F1-C: E16 retention omits capture.create_time through after_ret; shared
    // E14 delays 1.6s and supplies capture.create_time = replay_arrival - 21,599s.
    {
        let st = Arc::new(SlowMockState {
            gets: Mutex::new(HashMap::new()),
            caps: Mutex::new(HashMap::new()),
            created: Mutex::new(HashMap::new()),
            by_req: Mutex::new(HashMap::new()),
            counter: Mutex::new(0),
        });
        let replay_arrival: Arc<Mutex<Option<time::OffsetDateTime>>> = Arc::new(Mutex::new(None));
        let app_id = "app_e16_e14_slow".to_owned();
        let ret_id = "ret_e16_e14_slow".to_owned();
        let ret_req = format!("cap-{ret_id}-0");
        let now_wall = time::OffsetDateTime::now_utc();
        let ret_at = now_wall - time::Duration::hours(7);
        let ord_ct = fmt(now_wall - time::Duration::hours(8));
        let app_cap_ts = fmt(now_wall - time::Duration::seconds(10));

        {
            let mut gets = st.gets.lock().unwrap();
            let qa = gets.entry(app_id.clone()).or_default();
            let ord_ct_c = ord_ct.clone();
            let app_c = app_id.clone();
            qa.push_back((
                200,
                0,
                Box::new(move |_| {
                    make_order(&app_c, "APPROVED", ord_ct_c.clone(), None, vec![], false)
                }),
            ));
            for _ in 0..2 {
                let ord_ct_c = ord_ct.clone();
                let app_c = app_id.clone();
                let ts = app_cap_ts.clone();
                qa.push_back((
                    200,
                    0,
                    Box::new(move |_| {
                        make_order(
                            &app_c,
                            "COMPLETED",
                            ord_ct_c.clone(),
                            Some(ts.clone()),
                            vec![make_cap(
                                "cap_a",
                                "COMPLETED",
                                Some(ts.clone()),
                                Some(ts.clone()),
                            )],
                            false,
                        )
                    }),
                ));
            }
            let qr = gets.entry(ret_id.clone()).or_default();
            for _ in 0..2 {
                let ord_ct_c = ord_ct.clone();
                let ret_c = ret_id.clone();
                qr.push_back((
                    200,
                    0,
                    Box::new(move |_| {
                        make_order(
                            &ret_c,
                            "COMPLETED",
                            ord_ct_c.clone(),
                            None,
                            vec![make_cap("cap_r", "COMPLETED", None, None)],
                            false,
                        )
                    }),
                ));
            }
            let ord_ct_c = ord_ct.clone();
            let ret_c = ret_id.clone();
            let ra_c = replay_arrival.clone();
            qr.push_back((
                200,
                1600,
                Box::new(move |_| {
                    let cap_ct =
                        fmt(ra_c.lock().unwrap().unwrap() - time::Duration::seconds(21_599));
                    make_order(
                        &ret_c,
                        "COMPLETED",
                        ord_ct_c.clone(),
                        Some(cap_ct.clone()),
                        vec![make_cap(
                            "cap_r",
                            "COMPLETED",
                            Some(cap_ct.clone()),
                            Some(cap_ct),
                        )],
                        false,
                    )
                }),
            ));
        }
        {
            let mut caps = st.caps.lock().unwrap();
            let qa = caps
                .entry((app_id.clone(), format!("cap-{app_id}-0")))
                .or_default();
            for _ in 0..2 {
                let ord_ct_c = ord_ct.clone();
                let app_c = app_id.clone();
                let ts = app_cap_ts.clone();
                qa.push_back((
                    200,
                    0,
                    Box::new(move |_| {
                        make_order(
                            &app_c,
                            "COMPLETED",
                            ord_ct_c.clone(),
                            Some(ts.clone()),
                            vec![make_cap(
                                "cap_a",
                                "COMPLETED",
                                Some(ts.clone()),
                                Some(ts.clone()),
                            )],
                            false,
                        )
                    }),
                ));
            }
            let qr = caps.entry((ret_id.clone(), ret_req.clone())).or_default();
            let ord_ct_c = ord_ct.clone();
            let ret_c = ret_id.clone();
            let ra_c = replay_arrival.clone();
            qr.push_back((
                200,
                0,
                Box::new(move |arrival| {
                    *ra_c.lock().unwrap() = Some(arrival);
                    make_order(
                        &ret_c,
                        "COMPLETED",
                        ord_ct_c.clone(),
                        None,
                        vec![make_cap("cap_r", "COMPLETED", None, None)],
                        false,
                    )
                }),
            ));
        }

        let client = spawn_client(st).await;
        let out = run_paypal_probes(
            &client,
            "f1c_slow_e14_ret",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                completed_order_id: Some(ret_id.clone()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_r".into()),
                retention_captured_at: Some(ret_at),
                now: None,
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(e16.status, ProbeStatus::Failed, "{}", e16.detail);
        assert!(
            e16.detail
                .contains("younger than required retention at replay time")
                && !e16
                    .detail
                    .contains("preserved order and sole completed capture"),
            "unexpected E16 detail: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // F1-D & F1-E: Slow 1.6s GETs on E8 (empty APPROVED at 3,599s) and E14
    // (COMPLETED at 21,599s) MUST stay Skipped.
    {
        let st = Arc::new(SlowMockState {
            gets: Mutex::new(HashMap::new()),
            caps: Mutex::new(HashMap::new()),
            created: Mutex::new(HashMap::new()),
            by_req: Mutex::new(HashMap::new()),
            counter: Mutex::new(0),
        });
        let e8_id = "e8_early_slow".to_owned();
        let e14_id = "e14_early_slow".to_owned();
        {
            let mut gets = st.gets.lock().unwrap();
            let qe8 = gets.entry(e8_id.clone()).or_default();
            let e8_c = e8_id.clone();
            qe8.push_back((
                200,
                1600,
                Box::new(move |arrival| {
                    let ct = fmt(arrival - time::Duration::hours(2));
                    let ut = fmt(arrival - time::Duration::seconds(3_599));
                    make_order(&e8_c, "APPROVED", ct, Some(ut), vec![], true)
                }),
            ));
            let qe14 = gets.entry(e14_id.clone()).or_default();
            let e14_c = e14_id.clone();
            qe14.push_back((
                200,
                1600,
                Box::new(move |arrival| {
                    let ct = fmt(arrival - time::Duration::seconds(21_599));
                    let ut = fmt(arrival - time::Duration::seconds(60));
                    make_order(
                        &e14_c,
                        "COMPLETED",
                        ct,
                        Some(ut.clone()),
                        vec![make_cap("cap_e14", "COMPLETED", Some(ut.clone()), Some(ut))],
                        false,
                    )
                }),
            ));
        }

        let client = spawn_client(st).await;
        let out = run_paypal_probes(
            &client,
            "f1de_slow_e8_e14",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(e8_id),
                completed_order_id: Some(e14_id),
                order_ttl_seconds: Some(3 * 3600),
                now: None,
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        let e14 = find(&out, "E14");
        assert_eq!(e8.status, ProbeStatus::Skipped, "{}", e8.detail);
        assert!(
            !e8.detail.contains("paypal_auto_capture=false"),
            "early slow E8 must not pass: {}",
            e8.detail
        );
        assert_eq!(e14.status, ProbeStatus::Skipped, "{}", e14.detail);
        assert!(
            e14.detail.contains("approval window has not elapsed yet"),
            "early slow E14 must skip: {}",
            e14.detail
        );
    }

    // F1-D shared E8+E14: slow 1.6s shared E14 revealing order.update_time at
    // 3,599s before Read 2 started MUST downgrade E8 from Passed to Skipped.
    {
        let st = Arc::new(SlowMockState {
            gets: Mutex::new(HashMap::new()),
            caps: Mutex::new(HashMap::new()),
            created: Mutex::new(HashMap::new()),
            by_req: Mutex::new(HashMap::new()),
            counter: Mutex::new(0),
        });
        let e8_id = "e8_shared_early_slow".to_owned();
        let now_wall = time::OffsetDateTime::now_utc();
        let supplied_at = now_wall - time::Duration::seconds(3_610);
        let shared_ct = fmt(now_wall - time::Duration::hours(2));
        {
            let mut gets = st.gets.lock().unwrap();
            let qe8 = gets.entry(e8_id.clone()).or_default();
            let e8_c = e8_id.clone();
            let ct1 = shared_ct.clone();
            qe8.push_back((
                200,
                0,
                Box::new(move |_| make_order(&e8_c, "APPROVED", ct1.clone(), None, vec![], true)),
            ));
            let e8_c2 = e8_id.clone();
            let ct2 = shared_ct;
            qe8.push_back((
                200,
                1600,
                Box::new(move |arrival| {
                    let ut = fmt(arrival - time::Duration::seconds(3_599));
                    make_order(&e8_c2, "APPROVED", ct2.clone(), Some(ut), vec![], true)
                }),
            ));
        }

        let client = spawn_client(st).await;
        let out = run_paypal_probes(
            &client,
            "f1d_shared_slow_e8",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(e8_id.clone()),
                approved_instructed_at: Some(supplied_at),
                completed_order_id: Some(e8_id),
                order_ttl_seconds: Some(3 * 3600),
                now: None,
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Skipped, "{}", e8.detail);
        assert!(
            !e8.detail.contains("paypal_auto_capture="),
            "downgraded E8 must not keep gate value: {}",
            e8.detail
        );
    }

    // F1-Pos: Genuine elapsed window with a slow 1.6s response stamped at
    // response completion passes cleanly.
    {
        let st = Arc::new(SlowMockState {
            gets: Mutex::new(HashMap::new()),
            caps: Mutex::new(HashMap::new()),
            created: Mutex::new(HashMap::new()),
            by_req: Mutex::new(HashMap::new()),
            counter: Mutex::new(0),
        });
        let e14_id = "e14_valid_slow".to_owned();
        {
            let mut gets = st.gets.lock().unwrap();
            let q = gets.entry(e14_id.clone()).or_default();
            let e14_c = e14_id.clone();
            q.push_back((
                200,
                1600,
                Box::new(move |arrival| {
                    let ct = fmt(arrival - time::Duration::seconds(21_610));
                    let ut = fmt(time::OffsetDateTime::now_utc());
                    make_order(
                        &e14_c,
                        "COMPLETED",
                        ct,
                        Some(ut.clone()),
                        vec![make_cap("cap_ok", "COMPLETED", Some(ut.clone()), Some(ut))],
                        false,
                    )
                }),
            ));
        }

        let client = spawn_client(st).await;
        let out = run_paypal_probes(
            &client,
            "f1_pos_slow",
            &PaypalProbeOptions {
                completed_order_id: Some(e14_id),
                order_ttl_seconds: Some(3 * 3600),
                now: None,
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round15_e8_and_e16_symmetric_first_snapshot_floor() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeProcessor,
        ProbeReport, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;

    let find = |out: &[ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .unwrap()
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_e8 = |id: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!("COMPLETED"));
        m.insert("intent".into(), json!("CAPTURE"));
        m.insert(
            "processing_instruction".into(),
            json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
        );
        m.insert("payment_source".into(), json!({"paypal": {}}));
        m.insert("create_time".into(), json!(ct));
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };
    let make_ord =
        |id: &str, status: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut m = serde_json::Map::new();
            m.insert("id".into(), json!(id));
            m.insert("status".into(), json!(status));
            m.insert("intent".into(), json!("CAPTURE"));
            m.insert("create_time".into(), json!(ct));
            if let Some(u) = ut {
                m.insert("update_time".into(), json!(u));
            }
            m.insert(
                "purchase_units".into(),
                json!([{
                    "custom_id": id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": caps}
                }]),
            );
            serde_json::Value::Object(m)
        };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({"name": "UNPROCESSABLE_ENTITY", "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]}),
    };

    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_7h = fmt(now - time::Duration::hours(7));
    let t0 = fmt(now - time::Duration::seconds(120));
    let t30 = fmt(now - time::Duration::seconds(90));
    let t60 = fmt(now - time::Duration::seconds(60));
    let t90 = fmt(now - time::Duration::seconds(30));

    for (tag, r1_caps, r2_caps) in [
        (
            "b_pending_ct_60s",
            vec![
                make_cap("C", "PENDING", Some(&t0), Some(&t0)),
                make_cap("B", "PENDING", Some(&t60), None),
            ],
            vec![
                make_cap("C", "COMPLETED", Some(&t0), Some(&t30)),
                make_cap("B", "PENDING", Some(&t60), None),
            ],
        ),
        (
            "b_pending_ut_only_60s",
            vec![
                make_cap("C", "PENDING", Some(&t0), Some(&t0)),
                make_cap("B", "PENDING", None, Some(&t60)),
            ],
            vec![
                make_cap("C", "COMPLETED", Some(&t0), Some(&t30)),
                make_cap("B", "PENDING", None, Some(&t60)),
            ],
        ),
        (
            "reversed_list_b_before_c",
            vec![
                make_cap("B", "PENDING", Some(&t60), Some(&t60)),
                make_cap("C", "PENDING", Some(&t0), Some(&t0)),
            ],
            vec![
                make_cap("B", "PENDING", Some(&t60), Some(&t60)),
                make_cap("C", "COMPLETED", Some(&t0), Some(&t30)),
            ],
        ),
        (
            "b_already_completed_ut_60s",
            vec![
                make_cap("C", "PENDING", Some(&t0), Some(&t0)),
                make_cap("B", "COMPLETED", Some(&t0), Some(&t60)),
            ],
            vec![
                make_cap("C", "COMPLETED", Some(&t0), Some(&t30)),
                make_cap("B", "COMPLETED", Some(&t0), Some(&t60)),
            ],
        ),
        (
            "b_existed_r1_ct_revealed_r2",
            vec![
                make_cap("C", "PENDING", Some(&t0), Some(&t0)),
                make_cap("B", "PENDING", None, None),
            ],
            vec![
                make_cap("C", "COMPLETED", Some(&t0), Some(&t30)),
                make_cap("B", "PENDING", Some(&t60), None),
            ],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r15_f2_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, make_e8(&inst_id, &t_8h, None, r1_caps)));
            q.push_back((200, make_e8(&inst_id, &t_8h, Some(&t90), r2_caps)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(now - time::Duration::seconds(120)),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            e8.detail
                .contains("preceding PENDING snapshot capture update_time/create_time")
                && !e8.detail.contains("paypal_auto_capture="),
            "case {tag} unexpected E8 detail: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // Finding 2 E16 symmetry: prior DECLINED capture P at T0+60s on PENDING
    // snapshot -> A completing at T0+30s with order.ut=T0+90s MUST fail E16.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r15_f2_e16_prior_decl";
        let ret_id = "pp_r15_f2_e16_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_ord(
            app_id,
            "APPROVED",
            &t_8h,
            Some(&t0),
            vec![make_cap("P", "DECLINED", Some(&t0), Some(&t0))],
        );
        let pending = make_ord(
            app_id,
            "COMPLETED",
            &t_8h,
            Some(&t0),
            vec![
                make_cap("P", "DECLINED", Some(&t0), Some(&t60)),
                make_cap("A", "PENDING", Some(&t0), Some(&t0)),
            ],
        );
        let done_backdated = make_ord(
            app_id,
            "COMPLETED",
            &t_8h,
            Some(&t90),
            vec![
                make_cap("P", "DECLINED", Some(&t0), Some(&t60)),
                make_cap("A", "COMPLETED", Some(&t0), Some(&t30)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending.clone()));
            q.push_back((200, done_backdated.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(pending));
            req0.push_back(ok_cap(done_backdated));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_e16_sym",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(e16.status, ProbeStatus::Failed, "{}", e16.detail);
        assert!(
            e16.detail
                .contains("preceding PENDING snapshot capture update_time/create_time"),
            "unexpected E16 detail: {}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // Finding 2 positive control: subsequent Read 2 update on B at T0+60s
    // (while Read 1 only had B at T0) MUST NOT falsely fail C completing at T0+30s.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r15_f2_pos_separate_r2_update";
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((
                200,
                make_e8(
                    inst_id,
                    &t_8h,
                    Some(&t0),
                    vec![
                        make_cap("C", "PENDING", Some(&t0), Some(&t0)),
                        make_cap("B", "PENDING", Some(&t0), Some(&t0)),
                    ],
                ),
            ));
            q.push_back((
                200,
                make_e8(
                    inst_id,
                    &t_8h,
                    Some(&t90),
                    vec![
                        make_cap("C", "COMPLETED", Some(&t0), Some(&t30)),
                        make_cap("B", "PENDING", Some(&t0), Some(&t60)),
                    ],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_pos",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                approved_instructed_at: Some(now - time::Duration::seconds(120)),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round15_split_arrival_completion_before_capture_create_time() {
    use crate::gate::GateResults;
    use crate::probes::{
        run_paypal_probes, GateSummary, PaypalProbeOptions, ProbeOutcome, ProbeProcessor,
        ProbeReport, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;

    let find = |out: &[ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .unwrap()
            .clone()
    };
    let has_failures = |res: Vec<ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
            outcomes: res,
        }
        .has_failures()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!(status));
        m.insert(
            "amount".into(),
            json!({"currency_code": "USD", "value": "19.99"}),
        );
        if let Some(c) = ct {
            m.insert("create_time".into(), json!(c));
        }
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        serde_json::Value::Object(m)
    };
    let make_ord =
        |id: &str, status: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut m = serde_json::Map::new();
            m.insert("id".into(), json!(id));
            m.insert("status".into(), json!(status));
            m.insert("intent".into(), json!("CAPTURE"));
            m.insert("create_time".into(), json!(ct));
            if let Some(u) = ut {
                m.insert("update_time".into(), json!(u));
            }
            m.insert(
                "purchase_units".into(),
                json!([{
                    "custom_id": id,
                    "amount": {"currency_code": "USD", "value": "19.99"},
                    "payments": {"captures": caps}
                }]),
            );
            serde_json::Value::Object(m)
        };
    let make_e8 = |id: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
        let mut m = serde_json::Map::new();
        m.insert("id".into(), json!(id));
        m.insert("status".into(), json!("COMPLETED"));
        m.insert("intent".into(), json!("CAPTURE"));
        m.insert(
            "processing_instruction".into(),
            json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL"),
        );
        m.insert("payment_source".into(), json!({"paypal": {}}));
        m.insert("create_time".into(), json!(ct));
        if let Some(u) = ut {
            m.insert("update_time".into(), json!(u));
        }
        m.insert(
            "purchase_units".into(),
            json!([{
                "custom_id": id,
                "amount": {"currency_code": "USD", "value": "19.99"},
                "payments": {"captures": caps}
            }]),
        );
        serde_json::Value::Object(m)
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({"name": "UNPROCESSABLE_ENTITY", "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]}),
    };

    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fmt = |ts: time::OffsetDateTime| ts.format(&Rfc3339).unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_7h = fmt(now - time::Duration::hours(7));
    let t0 = fmt(now - time::Duration::seconds(120));
    let t30 = fmt(now - time::Duration::seconds(90));
    let t60 = fmt(now - time::Duration::seconds(60));
    let t90 = fmt(now - time::Duration::seconds(30));

    let split_cases = vec![
        (
            "replay_ut30_then_e14_ct60",
            ("PENDING", None, None, None),
            ("COMPLETED", Some(t30.as_str()), None, None),
            ("COMPLETED", Some(t30.as_str()), None, None),
            Some((
                "COMPLETED",
                Some(t90.as_str()),
                Some(t60.as_str()),
                Some(t90.as_str()),
            )),
        ),
        (
            "replay_ct60_then_after_ut30",
            ("PENDING", None, None, None),
            ("COMPLETED", None, Some(t60.as_str()), None),
            ("COMPLETED", Some(t30.as_str()), None, None),
            None,
        ),
        (
            "poll_ut30_then_replay_ct60",
            ("COMPLETED", Some(t30.as_str()), None, None),
            (
                "COMPLETED",
                Some(t90.as_str()),
                Some(t60.as_str()),
                Some(t90.as_str()),
            ),
            (
                "COMPLETED",
                Some(t90.as_str()),
                Some(t60.as_str()),
                Some(t90.as_str()),
            ),
            None,
        ),
        (
            "poll_ct60_then_replay_ut30",
            ("COMPLETED", None, Some(t60.as_str()), None),
            ("COMPLETED", Some(t30.as_str()), None, None),
            ("COMPLETED", Some(t30.as_str()), None, None),
            None,
        ),
        (
            "replay_ct60_then_e14_ut30",
            ("PENDING", None, None, None),
            ("COMPLETED", None, Some(t60.as_str()), None),
            ("COMPLETED", None, None, None),
            Some(("COMPLETED", Some(t30.as_str()), None, None)),
        ),
        (
            "replay_ut30_then_after_ct60",
            ("PENDING", None, None, None),
            ("COMPLETED", Some(t30.as_str()), None, None),
            (
                "COMPLETED",
                Some(t90.as_str()),
                Some(t60.as_str()),
                Some(t90.as_str()),
            ),
            None,
        ),
    ];

    for (tag, poll_s, rep_s, after_s, e14_s) in split_cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r15_f3_{tag}");
        let ret_id = format!("pp_r15_f3_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            &ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let build = |spec: (&str, Option<&str>, Option<&str>, Option<&str>)| {
            make_ord(
                &ord_id,
                "COMPLETED",
                &t_8h,
                spec.1,
                vec![make_cap("A", spec.0, spec.2, spec.3)],
            )
        };
        let before = make_ord(&ord_id, "APPROVED", &t_8h, None, vec![]);
        let captured_ord = make_ord(
            &ord_id,
            "COMPLETED",
            &t_8h,
            None,
            vec![make_cap("A", "PENDING", None, None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, build(poll_s)));
            q.push_back((200, build(after_s)));
            if let Some(e14_spec) = e14_s {
                q.push_back((200, build(e14_spec)));
            }
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(captured_ord));
            req0.push_back(ok_cap(build(rep_s)));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }

        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: e14_s.map(|_| ord_id),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e16.detail
                .contains("after earlier COMPLETED/PENDING order update_time")
                || e16.detail.contains("preceding capture create_time"),
            "case {tag} unexpected E16 detail: {}",
            e16.detail
        );
        if e14_s.is_some() {
            assert!(
                !e16.detail
                    .contains("preserved order and sole completed capture"),
                "case {tag} leaked pass detail: {}",
                e16.detail
            );
            assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        }
        assert!(has_failures(out));
    }

    // F3-F: Shared E8+E14 split arrival in both directions.
    for (tag, r1_ut, r1_ct, r2_ut, r2_ct) in [
        (
            "e8_r1_ut30_r2_ct60",
            Some(t30.as_str()),
            None,
            Some(t90.as_str()),
            Some(t60.as_str()),
        ),
        (
            "e8_r1_ct60_r2_ut30",
            None,
            Some(t60.as_str()),
            Some(t30.as_str()),
            None,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r15_f3_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8(
                    &inst_id,
                    &t_8h,
                    r1_ut,
                    vec![make_cap("c1", "COMPLETED", r1_ct, None)],
                ),
            ));
            q.push_back((
                200,
                make_e8(
                    &inst_id,
                    &t_8h,
                    r2_ut,
                    vec![make_cap("c1", "COMPLETED", r2_ct, None)],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(now - time::Duration::seconds(120)),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(!e8.detail.contains("paypal_auto_capture="), "{}", e8.detail);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // F3-Pos: Valid split arrival where PENDING/COMPLETED order.ut=T0+60s >= A.ct=T0+60s
    // (after APPROVED before order.ut=T0) passes cleanly across E16 + E17 + E14.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r15_f3_pos_split";
        let ret_id = "pp_r15_f3_pos_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_ord(ord_id, "APPROVED", &t_8h, Some(&t0), vec![]);
        let pending = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t60),
            vec![make_cap("A", "PENDING", None, None)],
        );
        let rep_done = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t60),
            vec![make_cap("A", "COMPLETED", None, None)],
        );
        let e14_ct = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t90),
            vec![make_cap("A", "COMPLETED", Some(&t60), Some(&t90))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending.clone()));
            q.push_back((200, rep_done.clone()));
            q.push_back((200, e14_ct));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending));
            req0.push_back(ok_cap(rep_done));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f3_pos",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_r13a_p1_1_pending_order_update_time_binds_capture_create_time() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use serde_json::json;

    let fmt = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = json!({ "id": id, "status": status });
        if let Some(c) = ct {
            obj["create_time"] = json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = json!(u);
        }
        obj
    };
    let make_ord =
        |id: &str, status: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut obj = json!({
                "id": id,
                "intent": "CAPTURE",
                "status": status,
                "create_time": ct,
                "purchase_units": [{ "payments": { "captures": caps } }],
            });
            if let Some(u) = ut {
                obj["update_time"] = json!(u);
            }
            obj
        };
    let make_e8 = |id: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
        let mut obj = make_ord(id, "COMPLETED", ct, ut, caps);
        obj["processing_instruction"] = json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL");
        obj["payment_source"] = json!({ "paypal": {} });
        obj
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |outcomes: &[ProbeOutcome], claim: &str| {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing outcome for {claim}"))
    };
    let has_failures =
        |outcomes: Vec<ProbeOutcome>| outcomes.iter().any(|o| o.status == ProbeStatus::Failed);

    let now = time::OffsetDateTime::parse(
        "2027-01-15T08:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_7h = fmt(now - time::Duration::hours(7));
    let t_10m = fmt(now - time::Duration::minutes(10));
    let t_5m = fmt(now - time::Duration::minutes(5));
    let t_2m = fmt(now - time::Duration::minutes(2));
    let t_1m = fmt(now - time::Duration::minutes(1));

    // A1: Single-read E8 with PENDING capture where order.ut (T-10m) < cap.ct (T-2m).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r13a_a1_e8_pending";
        h.paypal_mock.orders.lock().unwrap().insert(
            inst_id.into(),
            make_e8(
                inst_id,
                &t_8h,
                Some(&t_10m),
                vec![make_cap("c1", "PENDING", Some(&t_2m), Some(&t_2m))],
            ),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_a1",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                approved_instructed_at: Some(now - time::Duration::minutes(12)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "{}", e8.detail);
        assert!(
            e8.detail.contains("preceding capture create_time")
                && !e8.detail.contains("paypal_auto_capture="),
            "{}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // A2: Single-read E14 with PENDING capture where order.ut (T-10m) < cap.ct (T-2m).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r13a_a2_e14_pending";
        h.paypal_mock.orders.lock().unwrap().insert(
            ord_id.into(),
            make_ord(
                ord_id,
                "COMPLETED",
                &t_8h,
                Some(&t_10m),
                vec![make_cap("c1", "PENDING", Some(&t_2m), Some(&t_2m))],
            ),
        );
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_a2",
            &PaypalProbeOptions {
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        assert_eq!(e14.status, ProbeStatus::Failed, "{}", e14.detail);
        assert!(
            e14.detail.contains("preceding capture create_time"),
            "{}",
            e14.detail
        );
        assert!(has_failures(out));
    }

    // A3: Single-read E16/E17 with PENDING capture where order.ut (T-10m) < cap.ct (T-2m).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r13a_a3_e16_pending";
        let before = make_ord(ord_id, "APPROVED", &t_8h, None, vec![]);
        let pending = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_10m),
            vec![make_cap("cap_a", "PENDING", Some(&t_2m), Some(&t_2m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending.clone()));
            q.push_back((200, pending.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending.clone()));
            req0.push_back(ok_cap(pending));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_a3",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // A4: E16 PENDING capture with order.ut (T-10m) < prior DECLINED capture.ct (T-5m).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r13a_a4_pending_before_prior_ct";
        let before = make_ord(
            ord_id,
            "APPROVED",
            &t_8h,
            None,
            vec![make_cap("cap_prior", "DECLINED", Some(&t_5m), None)],
        );
        let pending = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_10m),
            vec![
                make_cap("cap_prior", "DECLINED", Some(&t_5m), None),
                make_cap("cap_a", "PENDING", None, None),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending.clone()));
            q.push_back((200, pending.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending.clone()));
            req0.push_back(ok_cap(pending));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_a4",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // ATK3A / ATK3D: Shared E8+E14 split arrival where Read 1 has PENDING with
    // order.ut=T-10m (ct=None) and Read 2 supplies ct=T-2m as PENDING or COMPLETED.
    for (tag, r2_status) in [
        ("atk3a_pending", "PENDING"),
        ("atk3d_completed", "COMPLETED"),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r13a_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((
                200,
                make_e8(
                    &inst_id,
                    &t_8h,
                    Some(&t_10m),
                    vec![make_cap("c1", "PENDING", None, None)],
                ),
            ));
            q.push_back((
                200,
                make_e8(
                    &inst_id,
                    &t_8h,
                    Some(&t_2m),
                    vec![make_cap("c1", r2_status, Some(&t_2m), Some(&t_2m))],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(now - time::Duration::minutes(12)),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            e8.detail
                .contains("after earlier COMPLETED/PENDING order update_time")
                && !e8.detail.contains("paypal_auto_capture="),
            "case {tag}: {}",
            e8.detail
        );
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert!(has_failures(out));
    }

    // ATK3B & ATK3C: Split arrival across E16 (captured PENDING order.ut=T-10m ->
    // replay/shared E14 supplies ct=T-2m as PENDING or COMPLETED).
    for (tag, replay_supplies_ct, e14_status) in [
        ("atk3b_replay_ct", true, "COMPLETED"),
        ("atk3c_e14_pending_ct", false, "PENDING"),
        ("atk3c_e14_completed_ct", false, "COMPLETED"),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r13a_{tag}");
        let ret_id = format!("pp_r13a_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            &ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_ord(&ord_id, "APPROVED", &t_8h, None, vec![]);
        let pending = make_ord(
            &ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_10m),
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let revealed = make_ord(
            &ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_2m),
            vec![make_cap("cap_a", e14_status, Some(&t_2m), Some(&t_2m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending.clone()));
            if replay_supplies_ct {
                q.push_back((200, revealed.clone()));
            } else {
                q.push_back((200, pending.clone()));
                q.push_back((200, revealed.clone()));
            }
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending.clone()));
            req0.push_back(ok_cap(if replay_supplies_ct {
                revealed
            } else {
                pending
            }));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: if replay_supplies_ct {
                    None
                } else {
                    Some(ord_id)
                },
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e16.detail
                .contains("after earlier COMPLETED/PENDING order update_time"),
            "case {tag}: {}",
            e16.detail
        );
        if !replay_supplies_ct {
            assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        }
        assert!(has_failures(out));
    }

    // Positive control: APPROVED order with order.ut=T-10m and prior DECLINED
    // capture ct=T-5m stays allowed (DECLINED excluded from active order binding),
    // and consistent PENDING (order.ut=T-2m, ct=T-2m) -> COMPLETED (order.ut=T-1m)
    // passes E16 + E17 + E14 cleanly.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r13a_p1_1_pos";
        let ret_id = "pp_r13a_p1_1_pos_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let t_now = fmt(now);
        let before = make_ord(
            ord_id,
            "APPROVED",
            &t_8h,
            Some(&t_10m),
            vec![make_cap("cap_prior", "DECLINED", Some(&t_5m), Some(&t_5m))],
        );
        let pending = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_1m),
            vec![
                make_cap("cap_prior", "DECLINED", Some(&t_5m), Some(&t_5m)),
                make_cap("cap_a", "PENDING", Some(&t_1m), Some(&t_1m)),
            ],
        );
        let completed = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_now),
            vec![
                make_cap("cap_prior", "DECLINED", Some(&t_5m), Some(&t_5m)),
                make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_now)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending.clone()));
            q.push_back((200, completed.clone()));
            q.push_back((200, completed.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending));
            req0.push_back(ok_cap(completed));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_p1_1_pos",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_r13a_p1_2_expected_create_time_and_before_prior_floor() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use serde_json::json;

    let fmt = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = json!({ "id": id, "status": status });
        if let Some(c) = ct {
            obj["create_time"] = json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = json!(u);
        }
        obj
    };
    let make_ord =
        |id: &str, status: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut obj = json!({
                "id": id,
                "intent": "CAPTURE",
                "status": status,
                "create_time": ct,
                "purchase_units": [{ "payments": { "captures": caps } }],
            });
            if let Some(u) = ut {
                obj["update_time"] = json!(u);
            }
            obj
        };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |outcomes: &[ProbeOutcome], claim: &str| {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing outcome for {claim}"))
    };
    let has_failures =
        |outcomes: Vec<ProbeOutcome>| outcomes.iter().any(|o| o.status == ProbeStatus::Failed);

    let now = time::OffsetDateTime::parse(
        "2027-01-15T08:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_7h = fmt(now - time::Duration::hours(7));
    let t_10m = fmt(now - time::Duration::minutes(10));
    let t_5m = fmt(now - time::Duration::minutes(5));
    let t_2m = fmt(now - time::Duration::minutes(2));
    let t_1m = fmt(now - time::Duration::minutes(1));

    // A8: Immediate captured response has expected.create_time (T-10m) < prior.create_time (T-5m).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r13a_a8_expected_ct";
        let before = make_ord(
            ord_id,
            "APPROVED",
            &t_8h,
            None,
            vec![make_cap("cap_prior", "DECLINED", Some(&t_5m), None)],
        );
        let done = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_2m),
            vec![
                make_cap("cap_prior", "DECLINED", Some(&t_5m), None),
                make_cap("cap_a", "COMPLETED", Some(&t_10m), Some(&t_2m)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, done.clone()));
            q.push_back((200, done.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(done.clone()));
            req0.push_back(ok_cap(done));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_a8",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(e16.status, ProbeStatus::Failed, "{}", e16.detail);
        assert_eq!(e17.status, ProbeStatus::Failed, "{}", e17.detail);
        assert!(
            e16.detail
                .contains("preceding pre-capture/prior capture timestamp"),
            "{}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // ATK1: Split-arrival E14 reveals cap_prior.create_time (T-5m) > cap_a.create_time (T-10m).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r13a_atk1_split_prior_ct";
        let ret_id = "pp_r13a_atk1_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_ord(
            ord_id,
            "APPROVED",
            &t_8h,
            None,
            vec![make_cap("cap_prior", "DECLINED", None, None)],
        );
        let done = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_2m),
            vec![
                make_cap("cap_prior", "DECLINED", None, None),
                make_cap("cap_a", "COMPLETED", Some(&t_10m), Some(&t_2m)),
            ],
        );
        let e14_reveal = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_2m),
            vec![
                make_cap("cap_prior", "DECLINED", Some(&t_5m), None),
                make_cap("cap_a", "COMPLETED", Some(&t_10m), Some(&t_2m)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, done.clone()));
            q.push_back((200, done.clone()));
            q.push_back((200, e14_reveal));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(done.clone()));
            req0.push_back(ok_cap(done));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_atk1",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(e16.status, ProbeStatus::Failed, "{}", e16.detail);
        assert!(
            e16.detail
                .contains("preceding pre-capture/prior capture timestamp")
                && !e16
                    .detail
                    .contains("preserved order and sole completed capture"),
            "{}",
            e16.detail
        );
        assert!(has_failures(out));
    }

    // ATK2 (immediate captured) and ATK2-E14 (deferred to shared E14):
    // before has cap_prior(DECLINED, ct=None, ut=T-1m); expected cap_a reports T-5m < T-1m.
    for (tag, defer_to_e14) in [("atk2_immediate", false), ("atk2_e14_deferred", true)] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r13a_{tag}");
        let ret_id = format!("pp_r13a_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            &ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_ord(
            &ord_id,
            "APPROVED",
            &t_8h,
            None,
            vec![make_cap("cap_prior", "DECLINED", None, Some(&t_1m))],
        );
        let no_ts_done = make_ord(
            &ord_id,
            "COMPLETED",
            &t_8h,
            None,
            vec![
                make_cap("cap_prior", "DECLINED", None, Some(&t_1m)),
                make_cap("cap_a", "COMPLETED", None, None),
            ],
        );
        let backdated_done = make_ord(
            &ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_5m),
            vec![
                make_cap("cap_prior", "DECLINED", None, Some(&t_1m)),
                make_cap("cap_a", "COMPLETED", Some(&t_5m), Some(&t_5m)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            if defer_to_e14 {
                q.push_back((200, no_ts_done.clone()));
                q.push_back((200, no_ts_done.clone()));
                q.push_back((200, backdated_done.clone()));
            } else {
                q.push_back((200, backdated_done.clone()));
                q.push_back((200, backdated_done.clone()));
            }
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            if defer_to_e14 {
                req0.push_back(ok_cap(no_ts_done.clone()));
                req0.push_back(ok_cap(no_ts_done));
            } else {
                req0.push_back(ok_cap(backdated_done.clone()));
                req0.push_back(ok_cap(backdated_done));
            }
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: if defer_to_e14 { Some(ord_id) } else { None },
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert!(
            e16.detail
                .contains("preceding pre-capture/prior capture timestamp"),
            "case {tag}: {}",
            e16.detail
        );
        if !defer_to_e14 {
            assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
        }
        assert!(has_failures(out));
    }

    // A5: before has cap_prior(DECLINED, ct=None, ut=T-1m); captured..after_imm
    // have cap_a(PENDING, ct=None, ut=None, order.ut=None); shared E14 completes
    // cap_a at T-5m < before_max_prior_ts (T-1m).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r13a_a5_before_ut_pending_floor";
        let ret_id = "pp_r13a_a5_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_ord(
            ord_id,
            "APPROVED",
            &t_8h,
            None,
            vec![make_cap("cap_prior", "DECLINED", None, Some(&t_1m))],
        );
        let pending = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            None,
            vec![
                make_cap("cap_prior", "DECLINED", None, None),
                make_cap("cap_a", "PENDING", None, None),
            ],
        );
        let e14_done = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_5m),
            vec![
                make_cap("cap_prior", "DECLINED", None, None),
                make_cap("cap_a", "COMPLETED", None, Some(&t_5m)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending.clone()));
            q.push_back((200, pending.clone()));
            q.push_back((200, e14_done));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending.clone()));
            req0.push_back(ok_cap(pending));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_a5",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        assert_eq!(e16.status, ProbeStatus::Failed, "{}", e16.detail);
        assert!(has_failures(out));
    }

    // Positive control: post-capture metadata update on sibling cap_prior(DECLINED)
    // from T-5m to T-1m AFTER cap_a already completed at T-2m MUST NOT falsely fail
    // because before_max_prior_ts is captured once from `before` only.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r13a_p1_2_pos";
        let ret_id = "pp_r13a_p1_2_pos_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let t_now = fmt(now);
        let before = make_ord(
            ord_id,
            "APPROVED",
            &t_8h,
            Some(&t_5m),
            vec![make_cap("cap_prior", "DECLINED", Some(&t_5m), Some(&t_5m))],
        );
        let done_initial = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_1m),
            vec![
                make_cap("cap_prior", "DECLINED", Some(&t_5m), Some(&t_5m)),
                make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m)),
            ],
        );
        let done_sibling_bumped = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_1m),
            vec![
                make_cap("cap_prior", "DECLINED", Some(&t_5m), Some(&t_now)),
                make_cap("cap_a", "COMPLETED", Some(&t_1m), Some(&t_1m)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, done_initial.clone()));
            q.push_back((200, done_sibling_bumped.clone()));
            q.push_back((200, done_sibling_bumped));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(done_initial.clone()));
            req0.push_back(ok_cap(done_initial));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_p1_2_pos",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_r13a_p2_1_e8_pending_decline_fail_and_partial_refund_floors() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeStatus};
    use serde_json::json;

    let fmt = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = json!({ "id": id, "status": status });
        if let Some(c) = ct {
            obj["create_time"] = json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = json!(u);
        }
        obj
    };
    let make_e8 = |id: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
        let mut obj = json!({
            "id": id,
            "intent": "CAPTURE",
            "status": "COMPLETED",
            "create_time": ct,
            "processing_instruction": "ORDER_COMPLETE_ON_PAYMENT_APPROVAL",
            "payment_source": { "paypal": {} },
            "purchase_units": [{ "payments": { "captures": caps } }],
        });
        if let Some(u) = ut {
            obj["update_time"] = json!(u);
        }
        obj
    };
    let find = |outcomes: &[ProbeOutcome], claim: &str| {
        outcomes
            .iter()
            .find(|o| o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing outcome for {claim}"))
    };
    let has_failures =
        |outcomes: Vec<ProbeOutcome>| outcomes.iter().any(|o| o.status == ProbeStatus::Failed);

    let now = time::OffsetDateTime::parse(
        "2027-01-15T08:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let t_8h = fmt(now - time::Duration::hours(8));
    let t_5m = fmt(now - time::Duration::minutes(5));
    let t_4m = fmt(now - time::Duration::minutes(4));
    let t_3m = fmt(now - time::Duration::minutes(3));
    let t_2m = fmt(now - time::Duration::minutes(2));
    let t_1m = fmt(now - time::Duration::minutes(1));

    // A6 (multi-capture PENDING -> DECLINED with ut=T-5m < T-2m),
    // A7 (sole-pending PENDING -> FAILED with ut=T-5m < first_order_ut=T-2m),
    // A7-snap (sole-pending PENDING -> DECLINED with ut=T-3m < first_snap_max_ts=T-2m),
    // Sibling (PARTIALLY_REFUNDED -> REFUNDED with ut=T-4m < first_order_ut=T-2m):
    // ALL MUST fail E8 closed (never Passed or Skipped).
    for (tag, r1_ut, r1_caps, r2_ut, r2_caps, expected_substr) in [
        (
            "a6_multi_pending_to_declined",
            Some(t_2m.as_str()),
            vec![
                make_cap("c1", "COMPLETED", Some(&t_5m), Some(&t_2m)),
                make_cap("c2", "PENDING", None, None),
            ],
            Some(t_2m.as_str()),
            vec![
                make_cap("c1", "COMPLETED", Some(&t_5m), Some(&t_2m)),
                make_cap("c2", "DECLINED", None, Some(&t_5m)),
            ],
            "reported DECLINED with update_time",
        ),
        (
            "a7_sole_pending_to_failed",
            Some(t_2m.as_str()),
            vec![make_cap("c1", "PENDING", None, None)],
            Some(t_2m.as_str()),
            vec![make_cap("c1", "FAILED", None, Some(&t_5m))],
            "reported FAILED with update_time",
        ),
        (
            "a7_snap_floor_pending_to_declined",
            None,
            vec![
                make_cap("c0", "DECLINED", Some(&t_5m), Some(&t_2m)),
                make_cap("c1", "PENDING", None, None),
            ],
            None,
            vec![
                make_cap("c0", "DECLINED", Some(&t_5m), Some(&t_2m)),
                make_cap("c1", "DECLINED", None, Some(&t_3m)),
            ],
            "reported DECLINED with update_time",
        ),
        (
            "sibling_partial_refund_to_refunded",
            Some(t_2m.as_str()),
            vec![
                make_cap("c1", "COMPLETED", Some(&t_5m), Some(&t_2m)),
                make_cap("c2", "PARTIALLY_REFUNDED", Some(&t_5m), None),
            ],
            Some(t_2m.as_str()),
            vec![
                make_cap("c1", "COMPLETED", Some(&t_5m), Some(&t_2m)),
                make_cap("c2", "REFUNDED", Some(&t_5m), Some(&t_4m)),
            ],
            "reported REFUNDED with update_time",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = format!("pp_r13a_{tag}");
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.clone()).or_default();
            q.push_back((200, make_e8(&inst_id, &t_8h, r1_ut, r1_caps)));
            q.push_back((200, make_e8(&inst_id, &t_8h, r2_ut, r2_caps)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.clone()),
                approved_instructed_at: Some(now - time::Duration::minutes(10)),
                completed_order_id: Some(inst_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "case {tag}: {}", e8.detail);
        assert!(
            e8.detail.contains(expected_substr) && !e8.detail.contains("paypal_auto_capture="),
            "case {tag}: {}",
            e8.detail
        );
        assert!(has_failures(out));
    }

    // Positive control 1: Valid multi-capture PENDING -> DECLINED with ut=T-1m >= T-2m
    // (and unchanged order.ut=T-2m) passes E8 cleanly.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r13a_p2_1_pos_multi_declined";
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((
                200,
                make_e8(
                    inst_id,
                    &t_8h,
                    Some(&t_2m),
                    vec![
                        make_cap("c1", "COMPLETED", Some(&t_5m), Some(&t_2m)),
                        make_cap("c2", "PENDING", Some(&t_2m), Some(&t_2m)),
                    ],
                ),
            ));
            q.push_back((
                200,
                make_e8(
                    inst_id,
                    &t_8h,
                    Some(&t_2m),
                    vec![
                        make_cap("c1", "COMPLETED", Some(&t_5m), Some(&t_2m)),
                        make_cap("c2", "DECLINED", Some(&t_2m), Some(&t_1m)),
                    ],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_p2_1_pos_multi",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                approved_instructed_at: Some(now - time::Duration::minutes(10)),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }

    // Positive control 2: Valid sole-pending PENDING -> FAILED with ut=T-1m >= T-2m
    // cleanly downgrades E8 to Skipped (not Failed).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = "pp_r13a_p2_1_pos_sole_failed";
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(inst_id.into()).or_default();
            q.push_back((
                200,
                make_e8(
                    inst_id,
                    &t_8h,
                    Some(&t_2m),
                    vec![make_cap("c1", "PENDING", Some(&t_2m), Some(&t_2m))],
                ),
            ));
            q.push_back((
                200,
                make_e8(
                    inst_id,
                    &t_8h,
                    Some(&t_2m),
                    vec![make_cap("c1", "FAILED", Some(&t_2m), Some(&t_1m))],
                ),
            ));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r13a_p2_1_pos_sole",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                approved_instructed_at: Some(now - time::Duration::minutes(10)),
                completed_order_id: Some(inst_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E8").status, ProbeStatus::Skipped);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Skipped);
        assert!(!has_failures(out));
    }
}

/// Round 16 Finding 1 regression: E17 must never report millisecond visibility
/// lag (or exit 0) when the immediate capture already existed before
/// `POST /capture` started beyond the 60 s clock-skew allowance — whether the
/// old `create_time`, `update_time`, or active `order.update_time` appears on
/// the capture response, poll, immediate replay, post-replay read, or shared
/// E14 read — while keeping payments within the 60 s skew allowance and the
/// separate 6 h retention sample unaffected.
#[tokio::test]
async fn claim_probes_round16_e17_rejects_preexisting_immediate_capture_across_all_reads() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeReport, ProbeStatus};
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |ts: OffsetDateTime| ts.format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(now - TimeDuration::hours(8));
    let t_7h = fmt(now - TimeDuration::hours(7));
    let t_1h = fmt(now - TimeDuration::hours(1));
    let t_10m = fmt(now - TimeDuration::minutes(10));
    let t_61s = fmt(now - TimeDuration::seconds(61));
    let t_60s = fmt(now - TimeDuration::seconds(60));
    let t_10s = fmt(now - TimeDuration::seconds(10));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            obj["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            obj["update_time"] = serde_json::json!(v);
        }
        obj
    };
    let make_ord =
        |id: &str, status: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut obj = serde_json::json!({
                "id": id,
                "status": status,
                "intent": "CAPTURE",
                "create_time": ct,
                "purchase_units": [{
                    "reference_id": "default",
                    "amount": { "currency_code": "USD", "value": "19.99" },
                    "payments": { "captures": caps }
                }]
            });
            if let Some(v) = ut {
                obj["update_time"] = serde_json::json!(v);
            }
            obj
        };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[crate::probes::ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing {claim}"))
            .clone()
    };
    let has_failures = |out: Vec<crate::probes::ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: crate::probes::GateSummary::from(
                crate::gate::GateResults::COMPILED,
            ),
            outcomes: out,
        }
        .has_failures()
    };

    // Matrix: 5 arrival phases x 3 timestamp fields (10 minutes old).
    #[derive(Clone, Copy)]
    enum Phase {
        Captured,
        Poll,
        Replay,
        AfterImm,
        SharedE14,
    }
    #[derive(Clone, Copy)]
    enum TimestampField {
        CaptureCreate,
        CaptureUpdate,
        ActiveOrderUpdate,
    }

    for (phase_name, phase) in [
        ("captured", Phase::Captured),
        ("poll", Phase::Poll),
        ("replay", Phase::Replay),
        ("after_imm", Phase::AfterImm),
        ("shared_e14", Phase::SharedE14),
    ] {
        for (field_name, field) in [
            ("ct", TimestampField::CaptureCreate),
            ("ut", TimestampField::CaptureUpdate),
            ("order_ut", TimestampField::ActiveOrderUpdate),
        ] {
            let tag = format!("{phase_name}_{field_name}");
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let ord_id = format!("pp_r16_f1_{tag}");
            let ret_id = format!("pp_r16_f1_ret_{tag}");
            let ret_req = format!("cap-{ret_id}-0");
            let ret_ord = make_ord(
                &ret_id,
                "COMPLETED",
                &t_8h,
                Some(&t_7h),
                vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
            );
            h.paypal_mock
                .orders
                .lock()
                .unwrap()
                .insert(ret_id.clone(), ret_ord.clone());
            h.paypal_mock
                .capture_idempotency
                .lock()
                .unwrap()
                .insert(ret_req.clone(), (200, ret_ord));

            let before = make_ord(&ord_id, "APPROVED", &t_8h, Some(&t_1h), vec![]);
            let bare_ut = match field {
                TimestampField::ActiveOrderUpdate => None,
                TimestampField::CaptureCreate | TimestampField::CaptureUpdate => {
                    Some(t_10s.as_str())
                }
            };
            let bare = make_ord(
                &ord_id,
                "COMPLETED",
                &t_8h,
                bare_ut,
                vec![make_cap("cap_old", "COMPLETED", None, None)],
            );
            let old = match field {
                TimestampField::CaptureCreate => make_ord(
                    &ord_id,
                    "COMPLETED",
                    &t_8h,
                    Some(&t_10s),
                    vec![make_cap("cap_old", "COMPLETED", Some(&t_10m), None)],
                ),
                TimestampField::CaptureUpdate => make_ord(
                    &ord_id,
                    "COMPLETED",
                    &t_8h,
                    Some(&t_10s),
                    vec![make_cap("cap_old", "COMPLETED", None, Some(&t_10m))],
                ),
                TimestampField::ActiveOrderUpdate => make_ord(
                    &ord_id,
                    "COMPLETED",
                    &t_8h,
                    Some(&t_10m),
                    vec![make_cap("cap_old", "COMPLETED", None, None)],
                ),
            };

            let (cap_resp, poll_resp, replay_resp, after_resp, e14_resp) = match phase {
                Phase::Captured => (&old, &old, &old, &old, &old),
                Phase::Poll => (&bare, &old, &old, &old, &old),
                Phase::Replay => (&bare, &bare, &old, &old, &old),
                Phase::AfterImm => (&bare, &bare, &bare, &old, &old),
                Phase::SharedE14 => (&bare, &bare, &bare, &bare, &old),
            };

            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, poll_resp.clone()));
                q.push_back((200, after_resp.clone()));
                if matches!(phase, Phase::SharedE14) {
                    q.push_back((200, e14_resp.clone()));
                }
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(cap_resp.clone()));
                req0.push_back(ok_cap(replay_resp.clone()));
                by_req
                    .entry(format!("cap-{ord_id}-1"))
                    .or_default()
                    .push_back(already_captured());
            }

            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: matches!(phase, Phase::SharedE14).then_some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    retention_order_id: Some(ret_id),
                    retention_request_id: Some(ret_req),
                    retention_expected_capture_id: Some("cap_ret".into()),
                    retention_captured_at: Some(now - TimeDuration::hours(7)),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;

            let e17 = find(&out, "E17");
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: expected E17 Failed, got {:?}: {}",
                e17.status,
                e17.detail
            );
            assert!(
                e17.detail
                    .contains("predating immediate capture request start"),
                "case {tag}: unexpected E17 detail: {}",
                e17.detail
            );
            assert!(
                !e17.detail.contains("observed_lag_ms")
                    && !e17.detail.contains("saw_requested_capture=true"),
                "case {tag}: stale pass text remained in E17 detail: {}",
                e17.detail
            );
            assert!(
                has_failures(out),
                "case {tag}: report must fail closed (exit 1)"
            );
        }
    }

    // Shared E14 must still invalidate E17 on a 10-minute-old capture even when
    // E16 already failed on an unrelated replay HTTP 500 error.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r16_f1_e14_after_replay_500";
        let before = make_ord(ord_id, "APPROVED", &t_8h, Some(&t_1h), vec![]);
        let bare = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_10s),
            vec![make_cap("cap_old", "COMPLETED", None, None)],
        );
        let old = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_10s),
            vec![make_cap("cap_old", "COMPLETED", Some(&t_10m), Some(&t_10m))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, bare.clone()));
            q.push_back((200, old));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(bare));
            req0.push_back(PaypalCaptureScript::Error {
                status: 500,
                body: serde_json::json!({"name": "INTERNAL_SERVER_ERROR", "message": "boom"}),
            });
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r16_f1_e14_500",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(e16.status, ProbeStatus::Failed);
        assert_eq!(e17.status, ProbeStatus::Failed, "{}", e17.detail);
        assert!(
            e17.detail
                .contains("predating immediate capture request start")
                && !e17.detail.contains("observed_lag_ms"),
            "{}",
            e17.detail
        );
        assert!(has_failures(out));
    }

    // Skew boundary: 61 s before capture_started_at fails E17; 60 s before
    // capture_started_at passes E17 and E16 (including a 7 h-old retention
    // sample, verifying the 6 h retention path is unaffected).
    for (tag, ts, expect_pass) in [("skew_61s", &t_61s, false), ("skew_60s", &t_60s, true)] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r16_f1_{tag}");
        let ret_id = format!("pp_r16_f1_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            &ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.clone(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let before = make_ord(&ord_id, "APPROVED", &t_8h, Some(&t_1h), vec![]);
        let done = make_ord(
            &ord_id,
            "COMPLETED",
            &t_8h,
            Some(ts),
            vec![make_cap("cap_fresh", "COMPLETED", Some(ts), Some(ts))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, done.clone()));
            q.push_back((200, done.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(done.clone()));
            req0.push_back(ok_cap(done));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                retention_order_id: Some(ret_id),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - TimeDuration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e16.status,
            ProbeStatus::Passed,
            "case {tag}: {}",
            e16.detail
        );
        if expect_pass {
            assert_eq!(
                e17.status,
                ProbeStatus::Passed,
                "case {tag}: {}",
                e17.detail
            );
            assert!(!has_failures(out), "case {tag}");
        } else {
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
            assert!(
                e17.detail
                    .contains("predating immediate capture request start")
                    && !e17.detail.contains("observed_lag_ms"),
                "case {tag}: {}",
                e17.detail
            );
            assert!(has_failures(out), "case {tag}");
        }
    }
}

/// Round 16 Finding 2 regression: whenever a later read (`replayed`,
/// `after_imm` matched or mismatched, or shared `E14`) invalidates the timing
/// of the immediate capture used for E17's lag measurement, E17 must be
/// revised from `Passed` to `Failed` with no stale `observed_lag_ms` pass text
/// surviving — while unrelated E16 failures (replay HTTP error, missing
/// `ORDER_ALREADY_CAPTURED`, duplicate/different capture id, status/intent
/// mismatch with valid timestamps, or retention `< 6 h`/failure) stay confined
/// to E16 and leave a valid E17 `Passed`.
#[tokio::test]
async fn claim_probes_round16_e17_revises_on_later_read_timing_invalidation() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeReport, ProbeStatus};
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |ts: OffsetDateTime| ts.format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(now - TimeDuration::hours(8));
    let t_7h = fmt(now - TimeDuration::hours(7));
    let t_5h = fmt(now - TimeDuration::hours(5));
    let t_40s = fmt(now - TimeDuration::seconds(40));
    let t_25s = fmt(now - TimeDuration::seconds(25));
    let t_20s = fmt(now - TimeDuration::seconds(20));
    let t_15s = fmt(now - TimeDuration::seconds(15));
    let t_10s = fmt(now - TimeDuration::seconds(10));
    let t_5s = fmt(now - TimeDuration::seconds(5));
    let t_future = fmt(now + TimeDuration::seconds(120));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            obj["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            obj["update_time"] = serde_json::json!(v);
        }
        obj
    };
    let make_ord = |id: &str,
                    status: &str,
                    intent: &str,
                    ct: &str,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut obj = serde_json::json!({
            "id": id,
            "status": status,
            "intent": intent,
            "create_time": ct,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }]
        });
        if let Some(v) = ut {
            obj["update_time"] = serde_json::json!(v);
        }
        obj
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[crate::probes::ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing {claim}"))
            .clone()
    };
    let has_failures = |out: Vec<crate::probes::ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: crate::probes::GateSummary::from(
                crate::gate::GateResults::COMPILED,
            ),
            outcomes: out,
        }
        .has_failures()
    };

    #[derive(Clone, Copy)]
    enum LatePhase {
        Replay,
        AfterImm,
        SharedE14,
    }
    #[derive(Clone, Copy)]
    enum TimingBug {
        PriorBeforeFloor,
        OrderUtBeforeCreateTime,
        CaptureUtBeforeCreateTime,
        ContradictoryCreateTime,
        FutureClockSkew,
        PendingToCompletedBackdated,
        PendingToDeclinedBackdated,
    }

    // Part A: Every payment-timing invalidation across Replay, AfterImm, and
    // SharedE14 revises E17 from Passed -> Failed with no stale pass text.
    for (phase_name, phase) in [
        ("replay", LatePhase::Replay),
        ("after_imm", LatePhase::AfterImm),
        ("shared_e14", LatePhase::SharedE14),
    ] {
        for (bug_name, bug, expected_substr) in [
            (
                "prior_floor",
                TimingBug::PriorBeforeFloor,
                "preceding pre-capture/prior capture timestamp",
            ),
            (
                "order_ut_lt_ct",
                TimingBug::OrderUtBeforeCreateTime,
                "after earlier COMPLETED/PENDING order update_time",
            ),
            (
                "cap_ut_lt_ct",
                TimingBug::CaptureUtBeforeCreateTime,
                "after earlier capture update_time",
            ),
            (
                "ct_conflict",
                TimingBug::ContradictoryCreateTime,
                "contradictory create_time",
            ),
            (
                "future_skew",
                TimingBug::FutureClockSkew,
                "future update_time",
            ),
            (
                "pending_to_completed_backdated",
                TimingBug::PendingToCompletedBackdated,
                "preceding PENDING order update_time",
            ),
            (
                "pending_to_declined_backdated",
                TimingBug::PendingToDeclinedBackdated,
                "preceding PENDING order update_time",
            ),
        ] {
            let tag = format!("{phase_name}_{bug_name}");
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let ord_id = format!("pp_r16_f2_{tag}");

            let (before, clean_initial, bad_late) = match bug {
                TimingBug::PriorBeforeFloor => {
                    // Exact Round 16 Finding 2 repro: prior decline updated 20s
                    // ago; capture+poll omit timestamps; later read dates A to
                    // 40s ago.
                    let p_decl = make_cap("P", "DECLINED", None, Some(&t_20s));
                    (
                        make_ord(
                            &ord_id,
                            "APPROVED",
                            "CAPTURE",
                            &t_8h,
                            Some(&t_20s),
                            vec![p_decl.clone()],
                        ),
                        make_ord(
                            &ord_id,
                            "COMPLETED",
                            "CAPTURE",
                            &t_8h,
                            Some(&t_10s),
                            vec![p_decl.clone(), make_cap("A", "COMPLETED", None, None)],
                        ),
                        make_ord(
                            &ord_id,
                            "COMPLETED",
                            "CAPTURE",
                            &t_8h,
                            Some(&t_10s),
                            vec![
                                p_decl,
                                make_cap("A", "COMPLETED", Some(&t_40s), Some(&t_10s)),
                            ],
                        ),
                    )
                }
                TimingBug::OrderUtBeforeCreateTime => {
                    // Line 1321 split: captured+poll show PENDING at order.ut=T-20s
                    // with no create_time; later read supplies create_time=T-10s.
                    (
                        make_ord(&ord_id, "APPROVED", "CAPTURE", &t_8h, Some(&t_25s), vec![]),
                        make_ord(
                            &ord_id,
                            "COMPLETED",
                            "CAPTURE",
                            &t_8h,
                            Some(&t_20s),
                            vec![make_cap("A", "PENDING", None, None)],
                        ),
                        make_ord(
                            &ord_id,
                            "COMPLETED",
                            "CAPTURE",
                            &t_8h,
                            Some(&t_10s),
                            vec![make_cap("A", "COMPLETED", Some(&t_10s), Some(&t_10s))],
                        ),
                    )
                }
                TimingBug::CaptureUtBeforeCreateTime => (
                    make_ord(&ord_id, "APPROVED", "CAPTURE", &t_8h, Some(&t_25s), vec![]),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_15s),
                        vec![make_cap("A", "COMPLETED", None, Some(&t_20s))],
                    ),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_10s),
                        vec![make_cap("A", "COMPLETED", Some(&t_10s), Some(&t_10s))],
                    ),
                ),
                TimingBug::ContradictoryCreateTime => (
                    make_ord(&ord_id, "APPROVED", "CAPTURE", &t_8h, Some(&t_25s), vec![]),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_15s),
                        vec![make_cap("A", "COMPLETED", Some(&t_20s), Some(&t_15s))],
                    ),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_10s),
                        vec![make_cap("A", "COMPLETED", Some(&t_25s), Some(&t_10s))],
                    ),
                ),
                TimingBug::FutureClockSkew => (
                    make_ord(&ord_id, "APPROVED", "CAPTURE", &t_8h, Some(&t_25s), vec![]),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_15s),
                        vec![make_cap("A", "COMPLETED", Some(&t_15s), Some(&t_15s))],
                    ),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_10s),
                        vec![make_cap("A", "COMPLETED", Some(&t_15s), Some(&t_future))],
                    ),
                ),
                TimingBug::PendingToCompletedBackdated => (
                    make_ord(&ord_id, "APPROVED", "CAPTURE", &t_8h, Some(&t_25s), vec![]),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_15s),
                        vec![make_cap("A", "PENDING", Some(&t_20s), Some(&t_20s))],
                    ),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_10s),
                        vec![make_cap("A", "COMPLETED", Some(&t_20s), Some(&t_20s))],
                    ),
                ),
                TimingBug::PendingToDeclinedBackdated => (
                    make_ord(&ord_id, "APPROVED", "CAPTURE", &t_8h, Some(&t_25s), vec![]),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_15s),
                        vec![make_cap("A", "PENDING", Some(&t_20s), Some(&t_20s))],
                    ),
                    make_ord(
                        &ord_id,
                        "COMPLETED",
                        "CAPTURE",
                        &t_8h,
                        Some(&t_10s),
                        vec![make_cap("A", "DECLINED", Some(&t_20s), Some(&t_20s))],
                    ),
                ),
            };

            let (replay_resp, after_resp, e14_resp) = match phase {
                LatePhase::Replay => (&bad_late, &bad_late, &bad_late),
                LatePhase::AfterImm => (&clean_initial, &bad_late, &bad_late),
                LatePhase::SharedE14 => (&clean_initial, &clean_initial, &bad_late),
            };
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, clean_initial.clone()));
                if !matches!(phase, LatePhase::Replay) {
                    q.push_back((200, after_resp.clone()));
                }
                if matches!(phase, LatePhase::SharedE14) {
                    q.push_back((200, e14_resp.clone()));
                }
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(clean_initial.clone()));
                req0.push_back(ok_cap(replay_resp.clone()));
                by_req
                    .entry(format!("cap-{ord_id}-1"))
                    .or_default()
                    .push_back(already_captured());
            }

            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: matches!(phase, LatePhase::SharedE14).then_some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;

            let e16 = find(&out, "E16");
            let e17 = find(&out, "E17");
            assert_eq!(
                e16.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e16.detail
            );
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
            assert!(
                e17.detail.contains(expected_substr),
                "case {tag}: expected {expected_substr:?} in E17 detail, got {}",
                e17.detail
            );
            assert!(
                !e17.detail.contains("observed_lag_ms")
                    && !e17.detail.contains("saw_requested_capture=true"),
                "case {tag}: stale pass text remained in E17 detail: {}",
                e17.detail
            );
            assert!(has_failures(out), "case {tag}");
        }
    }

    // Part B: Post-replay mismatched snapshot that ALSO introduces a timing
    // violation on `A` must invalidate E17 as well as E16.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r16_f2_after_mismatch_timing";
        let p_decl = make_cap("P", "DECLINED", None, Some(&t_20s));
        let before = make_ord(
            ord_id,
            "APPROVED",
            "CAPTURE",
            &t_8h,
            Some(&t_20s),
            vec![p_decl.clone()],
        );
        let clean = make_ord(
            ord_id,
            "COMPLETED",
            "CAPTURE",
            &t_8h,
            Some(&t_10s),
            vec![p_decl.clone(), make_cap("A", "COMPLETED", None, None)],
        );
        let mismatched_bad_timing = make_ord(
            ord_id,
            "COMPLETED",
            "CAPTURE",
            &t_8h,
            Some(&t_5s),
            vec![
                p_decl,
                make_cap("A", "COMPLETED", Some(&t_40s), Some(&t_10s)),
                make_cap("B", "COMPLETED", Some(&t_5s), Some(&t_5s)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, clean.clone()));
            q.push_back((200, mismatched_bad_timing));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(clean.clone()));
            req0.push_back(ok_cap(clean));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r16_f2_mismatch_bad_ts",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(e16.status, ProbeStatus::Failed);
        assert_eq!(e17.status, ProbeStatus::Failed, "{}", e17.detail);
        assert!(
            e17.detail
                .contains("preceding pre-capture/prior capture timestamp")
                && !e17.detail.contains("observed_lag_ms"),
            "{}",
            e17.detail
        );
        assert!(has_failures(out));
    }

    // Part C: Unrelated E16 failures MUST stay confined to E16 and MUST NOT
    // clobber a valid E17 Passed outcome.
    #[derive(Clone, Copy)]
    enum UnrelatedE16 {
        ReplayHttp500,
        SecondNotAlreadyCaptured,
        ReplayDuplicateCapture,
        ReplayDifferentCaptureId,
        ReplayStatusRegression,
        ReplayNonCaptureIntent,
        ReplayWrongOrderStatus,
        AfterImmDuplicateCapture,
        RetentionUnderSixHours,
        RetentionReplayHttp500,
        SharedE14DuplicateCapture,
    }
    for (tag, case, expected_e16_status) in [
        (
            "replay_500",
            UnrelatedE16::ReplayHttp500,
            ProbeStatus::Failed,
        ),
        (
            "second_201",
            UnrelatedE16::SecondNotAlreadyCaptured,
            ProbeStatus::Failed,
        ),
        (
            "replay_dup_cap",
            UnrelatedE16::ReplayDuplicateCapture,
            ProbeStatus::Failed,
        ),
        (
            "replay_diff_cap_id",
            UnrelatedE16::ReplayDifferentCaptureId,
            ProbeStatus::Failed,
        ),
        (
            "replay_status_regress",
            UnrelatedE16::ReplayStatusRegression,
            ProbeStatus::Failed,
        ),
        (
            "replay_bad_intent",
            UnrelatedE16::ReplayNonCaptureIntent,
            ProbeStatus::Failed,
        ),
        (
            "replay_bad_order_status",
            UnrelatedE16::ReplayWrongOrderStatus,
            ProbeStatus::Failed,
        ),
        (
            "after_dup_cap",
            UnrelatedE16::AfterImmDuplicateCapture,
            ProbeStatus::Failed,
        ),
        (
            "ret_under_6h",
            UnrelatedE16::RetentionUnderSixHours,
            ProbeStatus::Skipped,
        ),
        (
            "ret_replay_500",
            UnrelatedE16::RetentionReplayHttp500,
            ProbeStatus::Failed,
        ),
        (
            "e14_dup_cap",
            UnrelatedE16::SharedE14DuplicateCapture,
            ProbeStatus::Failed,
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r16_unrel_{tag}");
        let ret_id = format!("pp_r16_unrel_ret_{tag}");
        let ret_req = format!("cap-{ret_id}-0");

        let before = make_ord(&ord_id, "APPROVED", "CAPTURE", &t_8h, Some(&t_20s), vec![]);
        let valid_a = make_cap("A", "COMPLETED", Some(&t_10s), Some(&t_10s));
        let valid_ord = make_ord(
            &ord_id,
            "COMPLETED",
            "CAPTURE",
            &t_8h,
            Some(&t_10s),
            vec![valid_a.clone()],
        );
        let dup_ord = make_ord(
            &ord_id,
            "COMPLETED",
            "CAPTURE",
            &t_8h,
            Some(&t_5s),
            vec![
                valid_a.clone(),
                make_cap("B", "COMPLETED", Some(&t_5s), Some(&t_5s)),
            ],
        );

        let (replay_res, second_res, after_opt, e14_opt, ret_cfg) = match case {
            UnrelatedE16::ReplayHttp500 => (
                PaypalCaptureScript::Error {
                    status: 500,
                    body: serde_json::json!({"name": "INTERNAL_SERVER_ERROR"}),
                },
                already_captured(),
                None,
                None,
                None,
            ),
            UnrelatedE16::SecondNotAlreadyCaptured => (
                ok_cap(valid_ord.clone()),
                ok_cap(valid_ord.clone()),
                None,
                None,
                None,
            ),
            UnrelatedE16::ReplayDuplicateCapture => (
                ok_cap(dup_ord.clone()),
                already_captured(),
                None,
                None,
                None,
            ),
            UnrelatedE16::ReplayDifferentCaptureId => (
                ok_cap(make_ord(
                    &ord_id,
                    "COMPLETED",
                    "CAPTURE",
                    &t_8h,
                    Some(&t_5s),
                    vec![make_cap("B", "COMPLETED", Some(&t_5s), Some(&t_5s))],
                )),
                already_captured(),
                None,
                None,
                None,
            ),
            // Equal timestamp (`t_10s`) isolates pure E16 status regression
            // (`COMPLETED` -> `PENDING`) without creating a timing contradiction
            // (`PENDING` dated strictly after `COMPLETED`).
            UnrelatedE16::ReplayStatusRegression => (
                ok_cap(make_ord(
                    &ord_id,
                    "COMPLETED",
                    "CAPTURE",
                    &t_8h,
                    Some(&t_10s),
                    vec![make_cap("A", "PENDING", Some(&t_10s), Some(&t_10s))],
                )),
                already_captured(),
                None,
                None,
                None,
            ),
            UnrelatedE16::ReplayNonCaptureIntent => (
                ok_cap(make_ord(
                    &ord_id,
                    "COMPLETED",
                    "AUTHORIZE",
                    &t_8h,
                    Some(&t_10s),
                    vec![valid_a.clone()],
                )),
                already_captured(),
                None,
                None,
                None,
            ),
            UnrelatedE16::ReplayWrongOrderStatus => (
                ok_cap(make_ord(
                    &ord_id,
                    "APPROVED",
                    "CAPTURE",
                    &t_8h,
                    Some(&t_10s),
                    vec![valid_a.clone()],
                )),
                already_captured(),
                None,
                None,
                None,
            ),
            UnrelatedE16::AfterImmDuplicateCapture => (
                ok_cap(valid_ord.clone()),
                already_captured(),
                Some(dup_ord.clone()),
                None,
                None,
            ),
            UnrelatedE16::RetentionUnderSixHours => {
                let ret_ord = make_ord(
                    &ret_id,
                    "COMPLETED",
                    "CAPTURE",
                    &t_5h,
                    Some(&t_5h),
                    vec![make_cap("cap_ret", "COMPLETED", Some(&t_5h), Some(&t_5h))],
                );
                h.paypal_mock
                    .orders
                    .lock()
                    .unwrap()
                    .insert(ret_id.clone(), ret_ord.clone());
                h.paypal_mock
                    .capture_idempotency
                    .lock()
                    .unwrap()
                    .insert(ret_req.clone(), (200, ret_ord));
                (
                    ok_cap(valid_ord.clone()),
                    already_captured(),
                    Some(valid_ord.clone()),
                    None,
                    Some((
                        ret_id.clone(),
                        ret_req.clone(),
                        now - TimeDuration::hours(5),
                    )),
                )
            }
            UnrelatedE16::RetentionReplayHttp500 => {
                let ret_ord = make_ord(
                    &ret_id,
                    "COMPLETED",
                    "CAPTURE",
                    &t_8h,
                    Some(&t_7h),
                    vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
                );
                h.paypal_mock
                    .orders
                    .lock()
                    .unwrap()
                    .insert(ret_id.clone(), ret_ord);
                h.paypal_mock
                    .capture_scripts_by_request_id
                    .lock()
                    .unwrap()
                    .entry(ret_req.clone())
                    .or_default()
                    .push_back(PaypalCaptureScript::Error {
                        status: 500,
                        body: serde_json::json!({"name": "INTERNAL_SERVER_ERROR"}),
                    });
                (
                    ok_cap(valid_ord.clone()),
                    already_captured(),
                    Some(valid_ord.clone()),
                    None,
                    Some((
                        ret_id.clone(),
                        ret_req.clone(),
                        now - TimeDuration::hours(7),
                    )),
                )
            }
            UnrelatedE16::SharedE14DuplicateCapture => (
                ok_cap(valid_ord.clone()),
                already_captured(),
                Some(valid_ord.clone()),
                Some(dup_ord.clone()),
                None,
            ),
        };

        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, valid_ord.clone()));
            if let Some(after) = after_opt {
                q.push_back((200, after));
            }
            if let Some(e14) = &e14_opt {
                q.push_back((200, e14.clone()));
            }
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(valid_ord));
            req0.push_back(replay_res);
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(second_res);
        }

        let mut opts = PaypalProbeOptions {
            approved_order_id: Some(ord_id.clone()),
            completed_order_id: e14_opt.is_some().then_some(ord_id),
            order_ttl_seconds: Some(3 * 3600),
            now: Some(now),
            ..PaypalProbeOptions::default()
        };
        if let Some((rid, rreq, rcap_at)) = ret_cfg {
            opts.retention_order_id = Some(rid);
            opts.retention_request_id = Some(rreq);
            opts.retention_expected_capture_id = Some("cap_ret".into());
            opts.retention_captured_at = Some(rcap_at);
        }

        let out = run_paypal_probes(h.processors.paypal.as_deref().unwrap(), tag, &opts).await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e16.status, expected_e16_status,
            "case {tag}: E16={}",
            e16.detail
        );
        assert_eq!(
            e17.status,
            ProbeStatus::Passed,
            "case {tag}: unrelated E16 failure must not clobber E17: {}",
            e17.detail
        );
    }
}

/// Round 16b (`r14a` P1-1 & P2-1) regression:
/// - P1-1: any post-capture read (`replayed`, `after_imm` matched/mismatched,
///   or shared `E14`) returning `order.status == "COMPLETED"` with
///   `order.update_time < capture_started_at - 60s` (or `< prior_floor`) must
///   fail E17 closed with no stale `observed_lag_ms` pass text even when
///   capture timestamps are omitted and `expected_cap_id` is `DECLINED`,
///   `FAILED`, `REFUNDED`, `PARTIALLY_REFUNDED`, `REVERSED`, or absent.
/// - P2-1: `after_imm`'s mismatched branch must commit validated
///   `order_times`, `imm_cap_times`, `latest_pending_*`, and
///   `order_capture_times` so a later shared `E14` read contradicting
///   `after_imm`'s `create_time` (`Z2`) or regressing `update_time` (`Z11`)
///   fails both `E14` and `E17` without causing false positives on valid
///   monotonic reads after a duplicate-capture mismatch.
#[tokio::test]
async fn claim_probes_round16b_r14a_completed_order_ut_and_after_mismatch_commit() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeReport, ProbeStatus};
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |ts: OffsetDateTime| ts.format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(now - TimeDuration::hours(8));
    let t_7h = fmt(now - TimeDuration::hours(7));
    let t_1h = fmt(now - TimeDuration::hours(1));
    let t_15m = fmt(now - TimeDuration::minutes(15));
    let t_10m = fmt(now - TimeDuration::minutes(10));
    let t_60s = fmt(now - TimeDuration::seconds(60));
    let t_40s = fmt(now - TimeDuration::seconds(40));
    let t_20s = fmt(now - TimeDuration::seconds(20));
    let t_10s = fmt(now - TimeDuration::seconds(10));
    let t_8s = fmt(now - TimeDuration::seconds(8));
    let t_5s = fmt(now - TimeDuration::seconds(5));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            obj["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            obj["update_time"] = serde_json::json!(v);
        }
        obj
    };
    let make_ord =
        |id: &str, status: &str, ct: &str, ut: Option<&str>, caps: Vec<serde_json::Value>| {
            let mut obj = serde_json::json!({
                "id": id,
                "status": status,
                "intent": "CAPTURE",
                "create_time": ct,
                "purchase_units": [{
                    "reference_id": "default",
                    "amount": { "currency_code": "USD", "value": "19.99" },
                    "payments": { "captures": caps }
                }]
            });
            if let Some(v) = ut {
                obj["update_time"] = serde_json::json!(v);
            }
            obj
        };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[crate::probes::ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing {claim}"))
            .clone()
    };
    let has_failures = |out: Vec<crate::probes::ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: crate::probes::GateSummary::from(
                crate::gate::GateResults::COMPILED,
            ),
            outcomes: out,
        }
        .has_failures()
    };

    // P1-1: Z1A (shared E14), Z1B (replayed), Z1C (after_imm mismatched) across
    // all non-active capture statuses plus absent expected capture.
    #[derive(Clone, Copy)]
    enum Z1Phase {
        SharedE14,
        Replayed,
        AfterImmMismatch,
    }
    for (phase_name, phase) in [
        ("z1a_e14", Z1Phase::SharedE14),
        ("z1b_replay", Z1Phase::Replayed),
        ("z1c_after_imm", Z1Phase::AfterImmMismatch),
    ] {
        for status_opt in [
            Some("REFUNDED"),
            Some("PARTIALLY_REFUNDED"),
            Some("DECLINED"),
            Some("FAILED"),
            Some("REVERSED"),
            None,
        ] {
            let st_label = status_opt.unwrap_or("absent");
            let tag = format!("{phase_name}_{st_label}");
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let ord_id = format!("pp_r14a_{tag}");

            let before = make_ord(&ord_id, "APPROVED", &t_8h, Some(&t_15m), vec![]);
            let init_cap_status = match phase {
                Z1Phase::SharedE14 => "COMPLETED",
                Z1Phase::Replayed | Z1Phase::AfterImmMismatch => "PENDING",
            };
            let initial = make_ord(
                &ord_id,
                "COMPLETED",
                &t_8h,
                None,
                vec![make_cap("cap_a", init_cap_status, None, None)],
            );
            let old_caps = match status_opt {
                Some(st) => vec![make_cap("cap_a", st, None, None)],
                None => vec![],
            };
            let old_completed = make_ord(&ord_id, "COMPLETED", &t_8h, Some(&t_10m), old_caps);

            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, initial.clone()));
                match phase {
                    Z1Phase::SharedE14 => {
                        q.push_back((200, initial.clone()));
                        q.push_back((200, old_completed.clone()));
                    }
                    Z1Phase::Replayed => {}
                    Z1Phase::AfterImmMismatch => {
                        q.push_back((200, old_completed.clone()));
                    }
                }
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(initial.clone()));
                req0.push_back(ok_cap(match phase {
                    Z1Phase::Replayed => old_completed,
                    Z1Phase::SharedE14 | Z1Phase::AfterImmMismatch => initial,
                }));
                by_req
                    .entry(format!("cap-{ord_id}-1"))
                    .or_default()
                    .push_back(already_captured());
            }

            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: matches!(phase, Z1Phase::SharedE14).then_some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;

            let e16 = find(&out, "E16");
            let e17 = find(&out, "E17");
            assert_eq!(
                e16.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e16.detail
            );
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
            assert!(
                e17.detail
                    .contains("predating immediate capture request start"),
                "case {tag}: unexpected E17 detail: {}",
                e17.detail
            );
            assert!(
                !e17.detail.contains("observed_lag_ms")
                    && !e17.detail.contains("saw_requested_capture=true"),
                "case {tag}: stale pass text remained in E17 detail: {}",
                e17.detail
            );
            assert!(has_failures(out), "case {tag}");
        }
    }

    // Sibling prior_floor check on COMPLETED order when before omitted order.ut
    // (only prior DECLINED P had ut=T-20s) and shared E14 reports REFUNDED cap_a
    // with COMPLETED order.ut=T-40s (< T-20s, within 60s skew).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14a_sibling_prior_floor_refunded";
        let p_decl = make_cap("P", "DECLINED", None, Some(&t_20s));
        let before = make_ord(ord_id, "APPROVED", &t_8h, None, vec![p_decl.clone()]);
        let initial = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            None,
            vec![p_decl.clone(), make_cap("cap_a", "COMPLETED", None, None)],
        );
        let e14_backdated = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_40s),
            vec![p_decl, make_cap("cap_a", "REFUNDED", None, None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, initial.clone()));
            q.push_back((200, initial.clone()));
            q.push_back((200, e14_backdated));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(initial.clone()));
            req0.push_back(ok_cap(initial));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14a_prior_floor_refunded",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(e16.status, ProbeStatus::Failed);
        assert_eq!(e17.status, ProbeStatus::Failed, "{}", e17.detail);
        assert!(
            e17.detail
                .contains("preceding pre-capture/prior capture timestamp")
                && !e17.detail.contains("observed_lag_ms"),
            "{}",
            e17.detail
        );
        assert!(has_failures(out));
    }

    // P2-1: Z2 (contradictory cap_a.create_time) & Z11 (backwards order.ut /
    // cap_a.ut) across after_imm mismatched -> shared E14 must fail BOTH E14
    // and E17 (with no stale observed_lag_ms).
    for (
        tag,
        init_ord_ut,
        init_cap_ct,
        init_cap_ut,
        after_ord_ut,
        after_cap_ct,
        after_cap_ut,
        e14_ord_ut,
        e14_cap_ct,
        e14_cap_ut,
        expected_substr,
    ) in [
        (
            "z2_order_and_ct_conflict",
            Some(t_10s.as_str()),
            None,
            None,
            Some(t_5s.as_str()),
            Some(t_10s.as_str()),
            Some(t_10s.as_str()),
            Some(t_10s.as_str()),
            Some(t_20s.as_str()),
            Some(t_10s.as_str()),
            "preceding earlier update_time",
        ),
        (
            "z2_pure_ct_conflict",
            Some(t_10s.as_str()),
            None,
            None,
            Some(t_5s.as_str()),
            Some(t_10s.as_str()),
            Some(t_10s.as_str()),
            Some(t_5s.as_str()),
            Some(t_20s.as_str()),
            Some(t_10s.as_str()),
            "contradictory create_time",
        ),
        (
            "z11_order_ut_regression",
            Some(t_10s.as_str()),
            Some(t_10s.as_str()),
            Some(t_10s.as_str()),
            Some(t_5s.as_str()),
            Some(t_10s.as_str()),
            Some(t_5s.as_str()),
            Some(t_8s.as_str()),
            Some(t_10s.as_str()),
            Some(t_8s.as_str()),
            "preceding earlier update_time",
        ),
        (
            "z11_pure_cap_ut_regression",
            Some(t_10s.as_str()),
            Some(t_10s.as_str()),
            Some(t_10s.as_str()),
            Some(t_5s.as_str()),
            Some(t_10s.as_str()),
            Some(t_5s.as_str()),
            Some(t_5s.as_str()),
            Some(t_10s.as_str()),
            Some(t_8s.as_str()),
            "preceding earlier capture update_time",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r14a_{tag}");
        let before = make_ord(&ord_id, "APPROVED", &t_8h, Some(&t_20s), vec![]);
        let initial = make_ord(
            &ord_id,
            "COMPLETED",
            &t_8h,
            init_ord_ut,
            vec![make_cap("cap_a", "COMPLETED", init_cap_ct, init_cap_ut)],
        );
        let after_mismatch = make_ord(
            &ord_id,
            "COMPLETED",
            &t_8h,
            after_ord_ut,
            vec![
                make_cap("cap_a", "COMPLETED", after_cap_ct, after_cap_ut),
                make_cap("cap_b", "COMPLETED", Some(&t_5s), Some(&t_5s)),
            ],
        );
        let e14_bad = make_ord(
            &ord_id,
            "COMPLETED",
            &t_8h,
            e14_ord_ut,
            vec![make_cap("cap_a", "COMPLETED", e14_cap_ct, e14_cap_ut)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, initial.clone()));
            q.push_back((200, after_mismatch));
            q.push_back((200, e14_bad));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(initial.clone()));
            req0.push_back(ok_cap(initial));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e14.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e14.detail
        );
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e17.detail
        );
        assert!(
            e17.detail.contains(expected_substr)
                && !e17.detail.contains("observed_lag_ms")
                && !e17.detail.contains("saw_requested_capture=true"),
            "case {tag}: unexpected E17 detail: {}",
            e17.detail
        );
        assert!(has_failures(out), "case {tag}");
    }

    // Positive control 1 (P2-1): after_imm mismatched with extra duplicate cap_b
    // followed by a valid monotonic shared E14 read keeps E17 Passed and E14
    // Passed while confining the duplicate-capture failure to E16.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14a_pos_after_dup_valid_e14";
        let before = make_ord(ord_id, "APPROVED", &t_8h, Some(&t_20s), vec![]);
        let initial = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
        );
        let after_dup = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_5s),
            vec![
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_5s)),
                make_cap("cap_b", "COMPLETED", Some(&t_5s), Some(&t_5s)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, initial.clone()));
            q.push_back((200, after_dup.clone()));
            q.push_back((200, after_dup));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(initial.clone()));
            req0.push_back(ok_cap(initial));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14a_pos_dup_valid_e14",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
    }

    // Positive control 2 (P1-1): stale pre-visibility APPROVED poll carrying
    // order.ut=T-1h followed by a fresh COMPLETED poll (order.ut=T-10s) plus
    // 7h retention sample passes E16 + E17 cleanly with zero failures; and a
    // COMPLETED order with order.ut=T-60s (at exact skew boundary) and REFUNDED
    // capture on shared E14 keeps E17 Passed.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14a_pos_stale_approved_poll";
        let ret_id = "pp_r14a_pos_stale_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            ret_id,
            "COMPLETED",
            &t_8h,
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let stale_approved = make_ord(ord_id, "APPROVED", &t_8h, Some(&t_1h), vec![]);
        let fresh_done = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, stale_approved.clone()));
            q.push_back((200, stale_approved));
            q.push_back((200, fresh_done.clone()));
            q.push_back((200, fresh_done.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(fresh_done.clone()));
            req0.push_back(ok_cap(fresh_done));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14a_pos_stale_poll",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                settle_probe_reads: 3,
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - TimeDuration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }

    // Positive control 3 (P1-1 boundary): COMPLETED order with order.ut=T-60s
    // (exact skew boundary) and REFUNDED capture on shared E14 keeps E17 Passed.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14a_pos_refunded_60s";
        let before = make_ord(ord_id, "APPROVED", &t_8h, Some(&t_15m), vec![]);
        let initial = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            None,
            vec![make_cap("cap_a", "COMPLETED", None, None)],
        );
        let refunded_at_60s = make_ord(
            ord_id,
            "COMPLETED",
            &t_8h,
            Some(&t_60s),
            vec![make_cap("cap_a", "REFUNDED", None, None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, initial.clone()));
            q.push_back((200, initial.clone()));
            q.push_back((200, refunded_at_60s));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(initial.clone()));
            req0.push_back(ok_cap(initial));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14a_pos_60s_refunded",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
    }
}

/// Round 16c (`r14b` P2-1 & P2-2) regression:
/// - P2-1: post-capture reads with omitted (`None`) or non-`COMPLETED`
///   (`VOIDED`, `APPROVED`) `order.status` that contain `expected_cap_id` in a
///   non-active status (`REFUNDED`, `PARTIALLY_REFUNDED`, `DECLINED`) with
///   omitted capture timestamps must still enforce `order.update_time` against
///   both `capture_started_at - 60s` and `prior_floor`, while stale
///   pre-visibility `APPROVED` polls (without `expected_cap_id`) and
///   in-allowance `order.update_time`s stay unaffected.
/// - P2-2: both `after_imm` branches (matched and mismatched) must commit
///   `order_times` and `order_capture_times` whenever `record_order_timestamps`
///   / `record_all_order_capture_timestamps` succeed, eliminating `C1B2`
///   (`E17=failed` vs `E14=passed` contradiction) and `ADV_C1A` (discarded
///   `order.create_time`/`order.update_time` allowing fabricated `E14=passed`).
#[tokio::test]
async fn claim_probes_round16c_r14b_non_completed_order_status_and_after_imm_commit() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeReport, ProbeStatus};
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |ts: OffsetDateTime| ts.format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(now - TimeDuration::hours(8));
    let t_7h = fmt(now - TimeDuration::hours(7));
    let t_1h = fmt(now - TimeDuration::hours(1));
    let t_15m = fmt(now - TimeDuration::minutes(15));
    let t_10m = fmt(now - TimeDuration::minutes(10));
    let t_55s = fmt(now - TimeDuration::seconds(55));
    let t_40s = fmt(now - TimeDuration::seconds(40));
    let t_30s = fmt(now - TimeDuration::seconds(30));
    let t_20s = fmt(now - TimeDuration::seconds(20));
    let t_15s = fmt(now - TimeDuration::seconds(15));
    let t_10s = fmt(now - TimeDuration::seconds(10));
    let t_5s = fmt(now - TimeDuration::seconds(5));
    let t_2s = fmt(now - TimeDuration::seconds(2));
    let t_1s = fmt(now - TimeDuration::seconds(1));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            obj["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            obj["update_time"] = serde_json::json!(v);
        }
        obj
    };
    let make_ord = |id: &str,
                    status: Option<&str>,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut obj = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }]
        });
        if let Some(v) = status {
            obj["status"] = serde_json::json!(v);
        }
        if let Some(v) = ct {
            obj["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            obj["update_time"] = serde_json::json!(v);
        }
        obj
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 200, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[crate::probes::ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.claim == claim)
            .unwrap_or_else(|| panic!("missing {claim}"))
            .clone()
    };
    let has_failures = |out: Vec<crate::probes::ProbeOutcome>| {
        ProbeReport {
            compiled_gate_defaults: crate::probes::GateSummary::from(
                crate::gate::GateResults::COMPILED,
            ),
            outcomes: out,
        }
        .has_failures()
    };

    // P2-1: Omitted (`None`), `VOIDED`, and `APPROVED` order.status with
    // `expected_cap_id` present as REFUNDED / PARTIALLY_REFUNDED / DECLINED and
    // order.update_time = T-10m across replayed, after_imm mismatched, and
    // shared E14 must fail E17 closed with no stale observed_lag_ms.
    #[derive(Clone, Copy)]
    enum Phase {
        SharedE14,
        Replayed,
        AfterImmMismatch,
    }
    for (phase_name, phase) in [
        ("e14", Phase::SharedE14),
        ("replay", Phase::Replayed),
        ("after_imm", Phase::AfterImmMismatch),
    ] {
        for (ord_st_label, ord_st) in [
            ("none", None),
            ("voided", Some("VOIDED")),
            ("approved", Some("APPROVED")),
        ] {
            for cap_st in ["REFUNDED", "PARTIALLY_REFUNDED", "DECLINED"] {
                let tag = format!("{phase_name}_{ord_st_label}_{cap_st}");
                let h = dual_harness(NO_AUTO_CAPTURE).await;
                let ord_id = format!("pp_r14b_p21_{tag}");

                let before = make_ord(&ord_id, Some("APPROVED"), Some(&t_8h), Some(&t_15m), vec![]);
                let init = make_ord(
                    &ord_id,
                    Some("COMPLETED"),
                    Some(&t_8h),
                    None,
                    vec![make_cap("cap_a", "COMPLETED", None, None)],
                );
                let old_non_completed = make_ord(
                    &ord_id,
                    ord_st,
                    Some(&t_8h),
                    Some(&t_10m),
                    vec![make_cap("cap_a", cap_st, None, None)],
                );
                {
                    let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                    let q = scripts.entry(ord_id.clone()).or_default();
                    q.push_back((200, before));
                    q.push_back((200, init.clone()));
                    match phase {
                        Phase::SharedE14 => {
                            q.push_back((200, init.clone()));
                            q.push_back((200, old_non_completed.clone()));
                        }
                        Phase::Replayed => {}
                        Phase::AfterImmMismatch => {
                            q.push_back((200, old_non_completed.clone()));
                        }
                    }
                }
                {
                    let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                    let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                    req0.push_back(ok_cap(init.clone()));
                    req0.push_back(ok_cap(match phase {
                        Phase::Replayed => old_non_completed,
                        Phase::SharedE14 | Phase::AfterImmMismatch => init,
                    }));
                    by_req
                        .entry(format!("cap-{ord_id}-1"))
                        .or_default()
                        .push_back(already_captured());
                }
                let out = run_paypal_probes(
                    h.processors.paypal.as_deref().unwrap(),
                    &tag,
                    &PaypalProbeOptions {
                        approved_order_id: Some(ord_id.clone()),
                        completed_order_id: matches!(phase, Phase::SharedE14).then_some(ord_id),
                        order_ttl_seconds: Some(3 * 3600),
                        now: Some(now),
                        ..PaypalProbeOptions::default()
                    },
                )
                .await;
                let e16 = find(&out, "E16");
                let e17 = find(&out, "E17");
                assert_eq!(
                    e16.status,
                    ProbeStatus::Failed,
                    "case {tag}: {}",
                    e16.detail
                );
                assert_eq!(
                    e17.status,
                    ProbeStatus::Failed,
                    "case {tag}: {}",
                    e17.detail
                );
                assert!(
                    e17.detail
                        .contains("predating immediate capture request start")
                        && !e17.detail.contains("observed_lag_ms")
                        && !e17.detail.contains("saw_requested_capture=true"),
                    "case {tag}: unexpected E17 detail: {}",
                    e17.detail
                );
                assert!(has_failures(out), "case {tag}");
            }
        }
    }

    // P2-1 prior_floor: omitted order.status (None) with cap_a=REFUNDED and
    // order.update_time = T-40s < prior_floor (T-20s) on shared E14 must fail
    // E17 closed with no stale observed_lag_ms.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14b_p21_prior_floor_ordst_none";
        let p_decl = make_cap("P", "DECLINED", None, Some(&t_20s));
        let before = make_ord(
            ord_id,
            Some("APPROVED"),
            Some(&t_8h),
            None,
            vec![p_decl.clone()],
        );
        let init = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            None,
            vec![p_decl.clone(), make_cap("cap_a", "COMPLETED", None, None)],
        );
        let e14_backdated = make_ord(
            ord_id,
            None,
            Some(&t_8h),
            Some(&t_40s),
            vec![p_decl, make_cap("cap_a", "REFUNDED", None, None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, init.clone()));
            q.push_back((200, init.clone()));
            q.push_back((200, e14_backdated));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(init.clone()));
            req0.push_back(ok_cap(init));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14b_prior_floor_none",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Failed, "{}", e17.detail);
        assert!(
            e17.detail
                .contains("preceding pre-capture/prior capture timestamp")
                && !e17.detail.contains("observed_lag_ms"),
            "{}",
            e17.detail
        );
        assert!(has_failures(out));
    }

    // P2-2 C1B2 (matched after_imm): after_imm reveals cap_a.ct = T-30s
    // (failing prior_floor against P.ut = T-20s), then shared E14 returns
    // contradictory cap_a.ct = T-5s. BOTH E14 and E17 must fail (never E14
    // Passed alongside E17 Failed citing contradictory E14 create_time).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14b_c1b2";
        let p_decl = make_cap("P", "DECLINED", None, Some(&t_20s));
        let before = make_ord(
            ord_id,
            Some("APPROVED"),
            Some(&t_8h),
            None,
            vec![p_decl.clone()],
        );
        let init = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            None,
            vec![p_decl.clone(), make_cap("cap_a", "COMPLETED", None, None)],
        );
        let after_prior_fail = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            Some(&t_5s),
            vec![
                p_decl.clone(),
                make_cap("cap_a", "COMPLETED", Some(&t_30s), Some(&t_5s)),
            ],
        );
        let e14_contradict = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            Some(&t_5s),
            vec![
                p_decl,
                make_cap("cap_a", "COMPLETED", Some(&t_5s), Some(&t_5s)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, init.clone()));
            q.push_back((200, after_prior_fail));
            q.push_back((200, e14_contradict));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(init.clone()));
            req0.push_back(ok_cap(init));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14b_c1b2",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(e14.status, ProbeStatus::Failed, "C1B2 E14: {}", e14.detail);
        assert!(
            e14.detail.contains("contradictory create_time"),
            "{}",
            e14.detail
        );
        assert_eq!(e16.status, ProbeStatus::Failed, "C1B2 E16: {}", e16.detail);
        assert_eq!(e17.status, ProbeStatus::Failed, "C1B2 E17: {}", e17.detail);
        assert!(!e17.detail.contains("observed_lag_ms"), "{}", e17.detail);
        assert!(has_failures(out));
    }

    // P2-2 ADV_C1A (mismatched after_imm): earlier reads omit order.ct/ut;
    // after_imm records valid order.ct=T-1h & order.ut=T-5s while failing
    // record_all_order_capture_timestamps on malformed duplicate cap_b
    // (ut=T-2s < ct=T-1s); shared E14 then fabricates order.ct=T-8h and
    // regresses order.ut=T-10s. E14 MUST fail (order_times was committed).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14b_adv_c1a";
        let before = make_ord(ord_id, Some("APPROVED"), None, None, vec![]);
        let init = make_ord(
            ord_id,
            Some("COMPLETED"),
            None,
            None,
            vec![make_cap("cap_a", "COMPLETED", None, None)],
        );
        let after_bad_cap_b = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_1h),
            Some(&t_5s),
            vec![
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)),
                make_cap("cap_b", "COMPLETED", Some(&t_1s), Some(&t_2s)),
            ],
        );
        let e14_lie = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, init.clone()));
            q.push_back((200, after_bad_cap_b));
            q.push_back((200, e14_lie));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(init.clone()));
            req0.push_back(ok_cap(init));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14b_adv_c1a",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e14.status,
            ProbeStatus::Failed,
            "ADV_C1A E14: {}",
            e14.detail
        );
        assert!(
            e14.detail.contains("contradictory create_time"),
            "{}",
            e14.detail
        );
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "ADV_C1A E16: {}",
            e16.detail
        );
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "ADV_C1A E17: {}",
            e17.detail
        );
        assert!(!e17.detail.contains("observed_lag_ms"), "{}", e17.detail);
        assert!(has_failures(out));
    }

    // P2-2 C1B3 (independent capture recording when record_order_timestamps
    // fails on after_imm): after_imm regresses order.ut (T-15s < T-10s) while
    // first supplying valid cap_a.ct = T-10s; shared E14 then returns valid
    // order.ut = T-5s with contradictory cap_a.ct = T-20s -> E14 MUST fail.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14b_c1b3";
        let before = make_ord(ord_id, Some("APPROVED"), Some(&t_8h), Some(&t_20s), vec![]);
        let init = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", None, None)],
        );
        let after_reg_ord_ut = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            Some(&t_15s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_15s), Some(&t_10s))],
        );
        let e14_contradict_ct = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            Some(&t_5s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, init.clone()));
            q.push_back((200, after_reg_ord_ut));
            q.push_back((200, e14_contradict_ct));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(init.clone()));
            req0.push_back(ok_cap(init));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14b_c1b3",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(e14.status, ProbeStatus::Failed, "C1B3 E14: {}", e14.detail);
        assert!(
            e14.detail.contains("contradictory create_time"),
            "{}",
            e14.detail
        );
        assert_eq!(e16.status, ProbeStatus::Failed);
        assert_eq!(e17.status, ProbeStatus::Failed);
        assert!(!e17.detail.contains("observed_lag_ms"), "{}", e17.detail);
        assert!(has_failures(out));
    }

    // Positive controls:
    // 1. Non-COMPLETED order.status (None / VOIDED) with REFUNDED cap_a and
    //    order.ut = T-55s (within 60s skew allowance) keeps E17 Passed while
    //    confining the mismatch to E16.
    for (tag, ord_st) in [("pos_none_55s", None), ("pos_voided_55s", Some("VOIDED"))] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r14b_{tag}");
        let before = make_ord(&ord_id, Some("APPROVED"), Some(&t_8h), Some(&t_15m), vec![]);
        let init = make_ord(
            &ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", None, None)],
        );
        let e14_ok_timing = make_ord(
            &ord_id,
            ord_st,
            Some(&t_8h),
            Some(&t_55s),
            vec![make_cap("cap_a", "REFUNDED", None, None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, init.clone()));
            q.push_back((200, init.clone()));
            q.push_back((200, e14_ok_timing));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(init.clone()));
            req0.push_back(ok_cap(init));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed, "case {tag}");
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed, "case {tag}");
    }

    // 2. Stale pre-visibility APPROVED poll (omits expected_cap_id, order.ut =
    //    T-1h) followed by fresh COMPLETED poll + 7h retention passes cleanly.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r14b_pos_stale_approved";
        let ret_id = "pp_r14b_pos_ret";
        let ret_req = format!("cap-{ret_id}-0");
        let ret_ord = make_ord(
            ret_id,
            Some("COMPLETED"),
            Some(&t_8h),
            Some(&t_7h),
            vec![make_cap("cap_ret", "COMPLETED", Some(&t_7h), Some(&t_7h))],
        );
        h.paypal_mock
            .orders
            .lock()
            .unwrap()
            .insert(ret_id.into(), ret_ord.clone());
        h.paypal_mock
            .capture_idempotency
            .lock()
            .unwrap()
            .insert(ret_req.clone(), (200, ret_ord));

        let stale = make_ord(ord_id, Some("APPROVED"), Some(&t_8h), Some(&t_1h), vec![]);
        let fresh = make_ord(
            ord_id,
            Some("COMPLETED"),
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, stale.clone()));
            q.push_back((200, stale));
            q.push_back((200, fresh.clone()));
            q.push_back((200, fresh.clone()));
            q.push_back((200, fresh.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(fresh.clone()));
            req0.push_back(ok_cap(fresh));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r14b_pos_full",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                settle_probe_reads: 3,
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some(ret_req),
                retention_expected_capture_id: Some("cap_ret".into()),
                retention_captured_at: Some(now - TimeDuration::hours(7)),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert!(!has_failures(out));
    }
}

#[tokio::test]
async fn claim_probes_round17_finding1_second_capture_2xx_validates_and_retains_timestamps() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |t: OffsetDateTime| t.format(&Rfc3339).expect("rfc3339");
    let t_9h = fmt(now - TimeDuration::hours(9));
    let t_8h = fmt(now - TimeDuration::hours(8));
    let t_10m = fmt(now - TimeDuration::minutes(10));
    let t_20s = fmt(now - TimeDuration::seconds(20));
    let t_10s = fmt(now - TimeDuration::seconds(10));
    let t_7s = fmt(now - TimeDuration::seconds(7));
    let t_5s = fmt(now - TimeDuration::seconds(5));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(c) = ct {
            obj["create_time"] = serde_json::json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = serde_json::json!(u);
        }
        obj
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut obj = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(c) = ct {
            obj["create_time"] = serde_json::json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = serde_json::json!(u);
        }
        obj
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let find = |outcomes: &[ProbeOutcome], claim: &str| {
        outcomes
            .iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim}"))
    };

    // 1A/1B: Empty APPROVED order; captured, poll, and replayed return cap_a
    // without dates; cap-{id}-1 unexpectedly returns 201 for the same order ID
    // with stale cap_a.create_time, stale cap_a.update_time, or stale
    // order.update_time (10m old) -> E16 and E17 MUST both fail.
    for (tag, second_ord_fn) in [
        (
            "stale_cap_ct",
            Box::new(|ord_id: &str| {
                make_ord(
                    ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    None,
                    vec![make_cap("cap_a", "COMPLETED", Some(&t_10m), None)],
                )
            }) as Box<dyn Fn(&str) -> serde_json::Value>,
        ),
        (
            "stale_cap_ut",
            Box::new(|ord_id: &str| {
                make_ord(
                    ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    None,
                    vec![make_cap("cap_a", "COMPLETED", None, Some(&t_10m))],
                )
            }),
        ),
        (
            "stale_order_ut",
            Box::new(|ord_id: &str| {
                make_ord(
                    ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    Some(&t_10m),
                    vec![make_cap("cap_a", "COMPLETED", None, None)],
                )
            }),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r17_f1_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let undated = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", None, None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, undated.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(undated.clone()));
            req0.push_back(ok_cap(undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_ord_fn(&ord_id)));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e17.detail
        );
        assert!(
            !e17.detail.contains("observed_lag_ms"),
            "case {tag}: {}",
            e17.detail
        );
    }

    // 1C: cap-{id}-1 unexpectedly returns 201 first supplying valid dates
    // (cap_a.create_time, order.create_time, or order.update_time), then shared
    // E14 contradicts that date -> E14, E16, and E17 MUST ALL fail.
    for (tag, init_ord_ct, second_ord, e14_ord) in [
        (
            "cap_ct_contradiction",
            Some(t_8h.as_str()),
            make_ord(
                "pp_r17_f1_e14_cap_ct_contradiction",
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
            ),
            make_ord(
                "pp_r17_f1_e14_cap_ct_contradiction",
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s))],
            ),
        ),
        (
            "order_ct_contradiction",
            None,
            make_ord(
                "pp_r17_f1_e14_order_ct_contradiction",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
            ),
            make_ord(
                "pp_r17_f1_e14_order_ct_contradiction",
                "COMPLETED",
                Some(&t_9h),
                Some(&t_10s),
                vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
            ),
        ),
        (
            "order_ut_regression",
            Some(t_8h.as_str()),
            make_ord(
                "pp_r17_f1_e14_order_ut_regression",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_5s),
                vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
            ),
            make_ord(
                "pp_r17_f1_e14_order_ut_regression",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
            ),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r17_f1_e14_{tag}");
        let before = make_ord(&ord_id, "APPROVED", init_ord_ct, None, vec![]);
        let undated = make_ord(
            &ord_id,
            "COMPLETED",
            init_ord_ct,
            None,
            vec![make_cap("cap_a", "COMPLETED", None, None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, undated.clone()));
            q.push_back((200, e14_ord));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(undated.clone()));
            req0.push_back(ok_cap(undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_ord));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed, "case {tag}");
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed, "case {tag}");
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed, "case {tag}");
    }

    // 1D (Finding 1 + 3 + 4 interaction): cap-{id}-1 returns 201 with valid
    // cap_a (ct=T-10s) + malformed sibling cap_b (ct=T-5s, ut=T-7s).
    // If shared E14 agrees on cap_a (T-10s), E17 stays Passed (only E16 fails);
    // if shared E14 contradicts cap_a (T-20s), E14 and E17 MUST both fail.
    for (tag, e14_a_ct, expect_e17_fail) in [
        ("second_sibling_bad_e14_agrees", &t_10s, false),
        ("second_sibling_bad_e14_contradicts", &t_20s, true),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r17_f1_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let undated = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", None, None)],
        );
        let second_ord = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_5s),
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_5s), Some(&t_7s)),
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)),
            ],
        );
        let e14_ord = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_5s),
            vec![make_cap("cap_a", "COMPLETED", Some(e14_a_ct), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, undated.clone()));
            q.push_back((200, e14_ord));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(undated.clone()));
            req0.push_back(ok_cap(undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_ord));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed, "case {tag}");
        if expect_e17_fail {
            assert_eq!(find(&out, "E14").status, ProbeStatus::Failed, "case {tag}");
            assert_eq!(find(&out, "E17").status, ProbeStatus::Failed, "case {tag}");
        } else {
            assert_eq!(find(&out, "E14").status, ProbeStatus::Passed, "case {tag}");
            assert_eq!(find(&out, "E17").status, ProbeStatus::Passed, "case {tag}");
        }
    }

    // 1E (Positive control): Unexpected 201 on cap-{id}-1 with consistent
    // timestamps (including a consistent duplicate cap_b) fails ONLY E16;
    // E17 and E14 stay Passed.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r17_f1_pos_consistent_201";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let consistent = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
        );
        let second_consistent = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_5s),
            vec![
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)),
                make_cap("cap_b", "COMPLETED", Some(&t_5s), Some(&t_5s)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, consistent.clone()));
            q.push_back((200, second_consistent.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(consistent.clone()));
            req0.push_back(ok_cap(consistent));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_consistent));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f1_pos",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert!(find(&out, "E16").detail.contains("unexpected 2xx"));
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
    }
}

#[tokio::test]
async fn claim_probes_round17_finding2_any_status_order_update_time_vs_capture_create_time() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |t: OffsetDateTime| t.format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(now - TimeDuration::hours(8));
    let t_40s = fmt(now - TimeDuration::seconds(40));
    let t_20s = fmt(now - TimeDuration::seconds(20));
    let t_15s = fmt(now - TimeDuration::seconds(15));
    let t_10s = fmt(now - TimeDuration::seconds(10));
    let t_5s = fmt(now - TimeDuration::seconds(5));

    let make_cap = |id: &str, status: Option<&str>, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = serde_json::json!({
            "id": id,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(st) = status {
            obj["status"] = serde_json::json!(st);
        }
        if let Some(c) = ct {
            obj["create_time"] = serde_json::json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = serde_json::json!(u);
        }
        obj
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut obj = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(c) = ct {
            obj["create_time"] = serde_json::json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = serde_json::json!(u);
        }
        obj
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |outcomes: &[ProbeOutcome], claim: &str| {
        outcomes
            .iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim}"))
    };

    let non_active_statuses: [(&str, Option<&str>); 6] = [
        ("refunded", Some("REFUNDED")),
        ("partially_refunded", Some("PARTIALLY_REFUNDED")),
        ("reversed", Some("REVERSED")),
        ("declined", Some("DECLINED")),
        ("failed", Some("FAILED")),
        ("absent_status", None),
    ];

    // 2A (Forward arrival order: cap_a.ct = T-10s on captured, order.ut = T-40s
    // with non-active cap_a on shared E14, replayed, second, or after_imm).
    for (st_tag, cap_status) in non_active_statuses {
        for phase in ["e14", "replayed", "second", "after_imm"] {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!("fwd_{phase}_{st_tag}");
            let ord_id = format!("pp_r17_f2_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let init = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_10s),
                    Some(&t_10s),
                )],
            );
            let early_non_active = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_40s),
                vec![make_cap("cap_a", cap_status, None, None)],
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, init.clone()));
                if phase == "after_imm" {
                    q.push_back((200, early_non_active.clone()));
                } else if phase == "e14" {
                    q.push_back((200, init.clone()));
                    q.push_back((200, early_non_active.clone()));
                }
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(init.clone()));
                if phase == "replayed" {
                    req0.push_back(ok_cap(early_non_active.clone()));
                } else {
                    req0.push_back(ok_cap(init));
                }
                let req1 = by_req.entry(format!("cap-{ord_id}-1")).or_default();
                if phase == "second" {
                    req1.push_back(ok_cap(early_non_active));
                } else {
                    req1.push_back(already_captured());
                }
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: (phase == "e14").then_some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e16 = find(&out, "E16");
            let e17 = find(&out, "E17");
            assert_eq!(
                e16.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e16.detail
            );
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
            assert!(
                !e17.detail.contains("observed_lag_ms"),
                "case {tag}: {}",
                e17.detail
            );
        }
    }

    // 2B (Reverse arrival order: order.ut = T-40s arrives FIRST on replayed or
    // second with cap_a in any non-active status and order status APPROVED, and
    // cap_a.create_time = T-10s arrives LAST on shared E14 with monotonic
    // order.ut = T-10s -> E17 MUST FAIL for every status).
    for (st_tag, cap_status) in non_active_statuses {
        for early_phase in ["replayed", "second"] {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!("rev_{early_phase}_{st_tag}");
            let ord_id = format!("pp_r17_f2_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let undated = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", Some("COMPLETED"), None, None)],
            );
            let early_non_active = make_ord(
                &ord_id,
                "APPROVED",
                Some(&t_8h),
                Some(&t_40s),
                vec![make_cap("cap_a", cap_status, None, None)],
            );
            let e14_late_ct = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_10s),
                    Some(&t_10s),
                )],
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, undated.clone()));
                q.push_back((200, e14_late_ct));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(undated.clone()));
                if early_phase == "replayed" {
                    req0.push_back(ok_cap(early_non_active.clone()));
                } else {
                    req0.push_back(ok_cap(undated));
                }
                let req1 = by_req.entry(format!("cap-{ord_id}-1")).or_default();
                if early_phase == "second" {
                    req1.push_back(ok_cap(early_non_active));
                } else {
                    req1.push_back(already_captured());
                }
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e17 = find(&out, "E17");
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
            assert!(
                !e17.detail.contains("observed_lag_ms"),
                "case {tag}: {}",
                e17.detail
            );
        }
    }

    // 2C: Sibling status-gating paths:
    //   (i) PENDING at order.ut=T-10s (cap ct=T-20s, ut=T-20s) -> REFUNDED at
    //       ut=T-15s (valid cap/order dates on their own, violating ONLY the
    //       PENDING order.ut settlement floor) fails E17.
    //  (ii) Prior capture P undated on before, cap_a(REFUNDED) with order.ut=T-40s
    //       on replayed, then shared E14 reveals P.create_time=T-20s (> T-40s)
    //       with cap_a undated -> fails E17 strictly on earliest_any_status_order_ut.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r17_f2_pending_to_refunded";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let pending = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap(
                "cap_a",
                Some("PENDING"),
                Some(&t_20s),
                Some(&t_20s),
            )],
        );
        let refunded_backdated = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap(
                "cap_a",
                Some("REFUNDED"),
                Some(&t_20s),
                Some(&t_15s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending.clone()));
            q.push_back((200, pending.clone()));
            q.push_back((200, refunded_backdated));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending.clone()));
            req0.push_back(ok_cap(pending));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_pending_refunded",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
    }
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r17_f2_prior_floor_refunded";
        let before = make_ord(
            ord_id,
            "APPROVED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_p", Some("DECLINED"), None, None)],
        );
        let init = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![
                make_cap("cap_p", Some("DECLINED"), None, None),
                make_cap("cap_a", Some("COMPLETED"), None, None),
            ],
        );
        let replayed_refunded = make_ord(
            ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_40s),
            vec![
                make_cap("cap_p", Some("DECLINED"), None, None),
                make_cap("cap_a", Some("REFUNDED"), None, None),
            ],
        );
        let e14_late_prior = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![
                make_cap("cap_p", Some("DECLINED"), Some(&t_20s), Some(&t_20s)),
                make_cap("cap_a", Some("COMPLETED"), None, None),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, init.clone()));
            q.push_back((200, e14_late_prior));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(init));
            req0.push_back(ok_cap(replayed_refunded));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_prior_floor_refunded",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
    }

    // 2D (Positive control): cap_a created at T-10s and refunded AFTER creation
    // at T-5s (order.ut = T-5s >= T-10s) -> timing is consistent so E17 stays
    // Passed while E16 fails because cap_a is no longer COMPLETED on E14.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r17_f2_pos_refund_after_creation";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let init = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_10s),
                Some(&t_10s),
            )],
        );
        let e14_refunded_later = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_5s),
            vec![make_cap(
                "cap_a",
                Some("REFUNDED"),
                Some(&t_10s),
                Some(&t_5s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, init.clone()));
            q.push_back((200, init.clone()));
            q.push_back((200, e14_refunded_later));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(init.clone()));
            req0.push_back(ok_cap(init));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_pos",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
    }
}

#[tokio::test]
async fn claim_probes_round17_finding3_independent_per_capture_timestamp_retention() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |t: OffsetDateTime| t.format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(now - TimeDuration::hours(8));
    let t_20s = fmt(now - TimeDuration::seconds(20));
    let t_10s = fmt(now - TimeDuration::seconds(10));
    let t_8s = fmt(now - TimeDuration::seconds(8));
    let t_7s = fmt(now - TimeDuration::seconds(7));
    let t_5s = fmt(now - TimeDuration::seconds(5));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(c) = ct {
            obj["create_time"] = serde_json::json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = serde_json::json!(u);
        }
        obj
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut obj = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(c) = ct {
            obj["create_time"] = serde_json::json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = serde_json::json!(u);
        }
        obj
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |outcomes: &[ProbeOutcome], claim: &str| {
        outcomes
            .iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim}"))
    };

    // 3A & 3B: Valid cap_a (ct=T-10s) alongside malformed sibling cap_b
    // (ct=T-5s, ut=T-7s) in BOTH array orders [A, B] and [B, A], across
    // after_imm, replayed, poll, and initial capture -> shared E14 later dating
    // cap_a to T-20s MUST FAIL E14 (and E17).
    for phase in ["after_imm", "replayed", "poll", "captured"] {
        for b_first in [false, true] {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let ord_tag = if b_first { "ba" } else { "ab" };
            let tag = format!("{phase}_{ord_tag}");
            let ord_id = format!("pp_r17_f3_{tag}");
            let cap_a_10s = make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s));
            let cap_b_bad = make_cap("cap_b", "DECLINED", Some(&t_5s), Some(&t_7s));
            let mixed_caps = if b_first {
                vec![cap_b_bad, cap_a_10s]
            } else {
                vec![cap_a_10s, cap_b_bad]
            };
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let undated = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", "COMPLETED", None, None)],
            );
            let mixed = make_ord(&ord_id, "COMPLETED", Some(&t_8h), None, mixed_caps);
            let e14_lie = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s))],
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                if phase == "poll" {
                    q.push_back((200, mixed.clone()));
                } else if phase != "captured" {
                    q.push_back((200, undated.clone()));
                }
                if phase == "after_imm" {
                    q.push_back((200, mixed.clone()));
                }
                q.push_back((200, e14_lie));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                if phase == "captured" {
                    req0.push_back(ok_cap(mixed.clone()));
                } else {
                    req0.push_back(ok_cap(undated.clone()));
                }
                if phase == "replayed" {
                    req0.push_back(ok_cap(mixed));
                } else {
                    req0.push_back(ok_cap(undated));
                }
                by_req
                    .entry(format!("cap-{ord_id}-1"))
                    .or_default()
                    .push_back(already_captured());
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e14 = find(&out, "E14");
            let e16 = find(&out, "E16");
            let e17 = find(&out, "E17");
            assert_eq!(
                e14.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e14.detail
            );
            assert!(
                e14.detail.contains("contradictory create_time"),
                "case {tag}: {}",
                e14.detail
            );
            assert_eq!(
                e16.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e16.detail
            );
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
        }
    }

    // 3C: Blank ID or conflicting statuses on B placed BEFORE valid A on
    // after_imm still commits A's create_time=T-10s so E14 lying T-20s fails
    // BOTH E14 and E17.
    for (tag, bad_prefix) in [
        (
            "blank_id_before_a",
            vec![make_cap("", "DECLINED", None, None)],
        ),
        (
            "conflicting_status_before_a",
            vec![
                make_cap("cap_b", "DECLINED", None, None),
                make_cap("cap_b", "FAILED", None, None),
            ],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r17_f3_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let undated = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", None, None)],
        );
        let mut after_caps = bad_prefix;
        after_caps.push(make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)));
        let after_ord = make_ord(&ord_id, "COMPLETED", Some(&t_8h), None, after_caps);
        let e14_lie = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, undated.clone()));
            q.push_back((200, after_ord));
            q.push_back((200, e14_lie));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(undated.clone()));
            req0.push_back(ok_cap(undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed, "case {tag}");
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed, "case {tag}");
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed, "case {tag}");
    }

    // 3D: after_imm has valid PENDING cap_a (ut=T-5s) alongside malformed B
    // (ct=T-5s, ut=T-7s); shared E14 later shows COMPLETED cap_a with backdated
    // ut=T-8s -> E14, E16, and E17 MUST ALL FAIL.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r17_f3_pending_sibling_bad";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let init_pending = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", Some(&t_10s), None)],
        );
        let after_pending_plus_bad_b = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_5s),
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_5s), Some(&t_7s)),
                make_cap("cap_a", "PENDING", Some(&t_10s), Some(&t_5s)),
            ],
        );
        let e14_backdated_completed = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_5s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_8s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, init_pending.clone()));
            q.push_back((200, after_pending_plus_bad_b));
            q.push_back((200, e14_backdated_completed));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(init_pending.clone()));
            req0.push_back(ok_cap(init_pending));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f3_pending_sibling",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
    }
}

#[tokio::test]
async fn claim_probes_round17_finding4_unrelated_shape_and_status_errors_do_not_fail_e17() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |t: OffsetDateTime| t.format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(now - TimeDuration::hours(8));
    let t_20m = fmt(now - TimeDuration::minutes(20));
    let t_10m = fmt(now - TimeDuration::minutes(10));
    let t_20s = fmt(now - TimeDuration::seconds(20));
    let t_10s = fmt(now - TimeDuration::seconds(10));
    let t_7s = fmt(now - TimeDuration::seconds(7));
    let t_5s = fmt(now - TimeDuration::seconds(5));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut obj = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(c) = ct {
            obj["create_time"] = serde_json::json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = serde_json::json!(u);
        }
        obj
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut obj = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(c) = ct {
            obj["create_time"] = serde_json::json!(c);
        }
        if let Some(u) = ut {
            obj["update_time"] = serde_json::json!(u);
        }
        obj
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |outcomes: &[ProbeOutcome], claim: &str| {
        outcomes
            .iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim}"))
    };

    // 4A/4B/4C: After clean capture and poll for cap_a, returning same valid
    // cap_a plus (i) conflicting statuses on unrelated cap_b (DECLINED/FAILED),
    // (ii) blank capture ID, or (iii) malformed timestamps on unrelated cap_b
    // MUST fail E16 (and E14 when on E14, without mislabeling shape errors as
    // "conflicting timestamps"), while leaving E17 Passed!
    for (variant, extra_caps, is_shape_err) in [
        (
            "conflicting_b_status",
            vec![
                make_cap("cap_b", "DECLINED", None, None),
                make_cap("cap_b", "FAILED", None, None),
            ],
            true,
        ),
        (
            "blank_id",
            vec![make_cap("   ", "DECLINED", None, None)],
            true,
        ),
        (
            "unrelated_b_bad_ts",
            vec![make_cap("cap_b", "DECLINED", Some(&t_5s), Some(&t_7s))],
            false,
        ),
    ] {
        for phase in ["replayed", "second", "after_imm", "e14"] {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!("{phase}_{variant}");
            let ord_id = format!("pp_r17_f4_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let clean = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
            );
            let mut mutated_caps = vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))];
            mutated_caps.extend(extra_caps.clone());
            let mutated = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                mutated_caps,
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, clean.clone()));
                if phase == "after_imm" {
                    q.push_back((200, mutated.clone()));
                } else if phase == "e14" {
                    q.push_back((200, clean.clone()));
                    q.push_back((200, mutated.clone()));
                }
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(clean.clone()));
                if phase == "replayed" {
                    req0.push_back(ok_cap(mutated.clone()));
                } else {
                    req0.push_back(ok_cap(clean));
                }
                let req1 = by_req.entry(format!("cap-{ord_id}-1")).or_default();
                if phase == "second" {
                    req1.push_back(ok_cap(mutated));
                } else {
                    req1.push_back(already_captured());
                }
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: (phase == "e14").then_some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e16 = find(&out, "E16");
            let e17 = find(&out, "E17");
            assert_eq!(
                e16.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e16.detail
            );
            assert_eq!(
                e17.status,
                ProbeStatus::Passed,
                "case {tag}: {}",
                e17.detail
            );
            if phase == "e14" {
                let e14 = find(&out, "E14");
                assert_eq!(
                    e14.status,
                    ProbeStatus::Failed,
                    "case {tag}: {}",
                    e14.detail
                );
                if is_shape_err {
                    assert!(
                        !e16.detail.contains("conflicting timestamps"),
                        "case {tag} should not mislabel shape error as timestamp conflict: {}",
                        e16.detail
                    );
                }
            }
        }
    }

    // 4D (Negative controls): Shape error on B or blank ID NEVER masks a real
    // timing contradiction on measured cap_a or prior capture cap_p!
    for (tag, phase, caps_mut) in [
        (
            "conflicting_b_plus_bad_a_replayed",
            "replayed",
            vec![
                make_cap("cap_b", "DECLINED", None, None),
                make_cap("cap_b", "FAILED", None, None),
                make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s)),
            ],
        ),
        (
            "conflicting_b_plus_bad_a_e14",
            "e14",
            vec![
                make_cap("cap_b", "DECLINED", None, None),
                make_cap("cap_b", "FAILED", None, None),
                make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s)),
            ],
        ),
        (
            "blank_id_plus_stale_a_e14",
            "e14",
            vec![
                make_cap("", "DECLINED", None, None),
                make_cap("cap_a", "COMPLETED", Some(&t_10m), Some(&t_10m)),
            ],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r17_f4_neg_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let a_init_ct = if tag.contains("stale_a") {
            None
        } else {
            Some(t_10s.as_str())
        };
        let clean = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", a_init_ct, a_init_ct)],
        );
        let bad = make_ord(&ord_id, "COMPLETED", Some(&t_8h), None, caps_mut);
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, clean.clone()));
            if phase == "e14" {
                q.push_back((200, clean.clone()));
                q.push_back((200, bad.clone()));
            }
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(clean.clone()));
            if phase == "replayed" {
                req0.push_back(ok_cap(bad));
            } else {
                req0.push_back(ok_cap(clean));
            }
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: (phase == "e14").then_some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed, "case {tag}");
        assert!(
            !find(&out, "E17").detail.contains("observed_lag_ms"),
            "case {tag}: {}",
            find(&out, "E17").detail
        );
    }

    // Prior capture cap_p timing contradiction alongside unrelated conflicting B
    // MUST still fail E17.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r17_f4_neg_prior_p_contradiction";
        let before = make_ord(
            ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_10m),
            vec![make_cap("cap_p", "DECLINED", Some(&t_10m), Some(&t_10m))],
        );
        let clean = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![
                make_cap("cap_p", "DECLINED", Some(&t_10m), Some(&t_10m)),
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)),
            ],
        );
        let e14_bad_prior = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![
                make_cap("cap_b", "DECLINED", None, None),
                make_cap("cap_b", "FAILED", None, None),
                make_cap("cap_p", "DECLINED", Some(&t_20m), Some(&t_10m)),
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, clean.clone()));
            q.push_back((200, clean.clone()));
            q.push_back((200, e14_bad_prior));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(clean.clone()));
            req0.push_back(ok_cap(clean));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f4_neg_prior",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Failed);
    }
}

/// Regression tests for `r15a` Finding M1 (plus the symmetric `before`
/// pre-capture `intent != CAPTURE` early return):
///
/// 1. `before_ret` with disallowed sibling malformed capture `[B(ut<ct), A]`
///    still commits `A`'s `create_time` into `order_capture_times` so shared
///    `E14` contradicting `A.create_time` fails both `E16` and `E14`.
/// 2. `before_ret` with blank capture ID (`status: None`) before valid `A`
///    still commits `A`'s `create_time` so shared `E14` fails both `E16` and `E14`.
/// 3. `before_ret` with `intent = "AUTHORIZE"` and valid `A` still commits
///    `A`'s `create_time` so shared `E14` fails both `E16` and `E14`.
/// 4. `before_ret` with `A` shown as `REFUNDED` and `order.ut = T-7h30m < A.ct = T-7h`
///    (and also with `A.ct = None`) preserves `A`'s baseline so shared `E14`
///    fails whether `E14` contradicts `A.ct` (`T-6h30m`) or keeps `A.ct = T-7h`.
/// 5. `before` (`--paypal-approved-order O --paypal-completed-order O`) with
///    `intent = "AUTHORIZE"` still records order and capture timestamps so
///    shared `E14` contradicting `cap_a.create_time` fails `E14`, `E16`, `E17`.
/// 6. Positive control: clean retention + shared `E14` passes `E14`, `E16`, `E17`.
#[tokio::test]
async fn paypal_r15a_m1_before_ret_and_before_early_exits_preserve_capture_timestamps() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::OffsetDateTime;

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: time::Duration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(time::Duration::hours(8));
    let t_7h30m = fmt(time::Duration::hours(7) + time::Duration::minutes(30));
    let t_7h = fmt(time::Duration::hours(7));
    let t_6h30m = fmt(time::Duration::hours(6) + time::Duration::minutes(30));
    let t_6h = fmt(time::Duration::hours(6));
    let t_2m = fmt(time::Duration::minutes(2));
    let t_10s = fmt(time::Duration::seconds(10));

    let make_cap = |id: &str, status: Option<&str>, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(s) = status {
            c["status"] = serde_json::json!(s);
        }
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    intent: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": intent,
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };

    let seed_clean_immediate = |h: &Harness, app_id: &str| {
        let app_before = make_ord(
            app_id,
            "CAPTURE",
            "APPROVED",
            Some(&t_2m),
            Some(&t_2m),
            vec![],
        );
        let app_done = make_ord(
            app_id,
            "CAPTURE",
            "COMPLETED",
            Some(&t_2m),
            Some(&t_10s),
            vec![make_cap(
                "cap_imm",
                Some("COMPLETED"),
                Some(&t_10s),
                Some(&t_10s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.to_owned()).or_default();
            q.push_back((200, app_before));
            q.push_back((200, app_done.clone()));
            q.push_back((200, app_done.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(app_done.clone()));
            req0.push_back(ok_cap(app_done));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
    };

    // Cases 1..=4c: all `before_ret` early-exit paths with shared `E14` on `ret_id`.
    let ret_cases: Vec<(&str, serde_json::Value, serde_json::Value, &str)> = vec![
        (
            "m1_case1_sibling_malformed_before_a",
            make_ord(
                "pp_r15a_ret_1",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_7h),
                vec![
                    make_cap("cap_b", Some("COMPLETED"), Some(&t_7h), Some(&t_7h30m)),
                    make_cap("cap_a", Some("COMPLETED"), Some(&t_7h), Some(&t_7h)),
                ],
            ),
            make_ord(
                "pp_r15a_ret_1",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_6h),
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_6h30m),
                    Some(&t_6h),
                )],
            ),
            "contradictory create_time",
        ),
        (
            "m1_case2_blank_id_before_a",
            make_ord(
                "pp_r15a_ret_2",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_7h),
                vec![
                    make_cap("", None, None, None),
                    make_cap("cap_a", Some("COMPLETED"), Some(&t_7h), Some(&t_7h)),
                ],
            ),
            make_ord(
                "pp_r15a_ret_2",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_6h),
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_6h30m),
                    Some(&t_6h),
                )],
            ),
            "contradictory create_time",
        ),
        (
            "m1_case3_intent_authorize",
            make_ord(
                "pp_r15a_ret_3",
                "AUTHORIZE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_7h),
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_7h),
                    Some(&t_7h),
                )],
            ),
            make_ord(
                "pp_r15a_ret_3",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_6h),
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_6h30m),
                    Some(&t_6h),
                )],
            ),
            "contradictory create_time",
        ),
        (
            "m1_case4a_refunded_early_order_ut_e14_contradicts_ct",
            make_ord(
                "pp_r15a_ret_4a",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_7h30m),
                vec![make_cap(
                    "cap_a",
                    Some("REFUNDED"),
                    Some(&t_7h),
                    Some(&t_7h),
                )],
            ),
            make_ord(
                "pp_r15a_ret_4a",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_6h),
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_6h30m),
                    Some(&t_6h),
                )],
            ),
            "contradictory create_time",
        ),
        (
            "m1_case4b_refunded_early_order_ut_e14_keeps_ct",
            make_ord(
                "pp_r15a_ret_4b",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_7h30m),
                vec![make_cap(
                    "cap_a",
                    Some("REFUNDED"),
                    Some(&t_7h),
                    Some(&t_7h),
                )],
            ),
            make_ord(
                "pp_r15a_ret_4b",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_6h),
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_7h),
                    Some(&t_6h),
                )],
            ),
            "REFUNDED/PARTIALLY_REFUNDED/REVERSED order update_time",
        ),
        (
            "m1_case4c_refunded_early_order_ut_no_ct_on_before_ret",
            make_ord(
                "pp_r15a_ret_4c",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_7h30m),
                vec![make_cap("cap_a", Some("REFUNDED"), None, None)],
            ),
            make_ord(
                "pp_r15a_ret_4c",
                "CAPTURE",
                "COMPLETED",
                Some(&t_8h),
                Some(&t_6h),
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_7h),
                    Some(&t_6h),
                )],
            ),
            "REFUNDED/PARTIALLY_REFUNDED/REVERSED order update_time",
        ),
    ];

    for (tag, before_ret, e14_body, expected_e14_substr) in ret_cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r15a_app_{tag}");
        let ret_id = before_ret["id"].as_str().unwrap().to_owned();
        seed_clean_immediate(&h, &app_id);
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ret_id.clone()).or_default();
            q.push_back((200, before_ret));
            q.push_back((200, e14_body));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(ret_id.clone()),
                retention_request_id: Some(format!("req-{tag}")),
                retention_expected_capture_id: Some("cap_a".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                completed_order_id: Some(ret_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(
            e16.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e16.detail
        );
        assert_eq!(
            e14.status,
            ProbeStatus::Failed,
            "case {tag}: {}",
            e14.detail
        );
        assert!(
            e14.detail.contains(expected_e14_substr),
            "case {tag}: expected {expected_e14_substr:?} in E14 detail={:?}",
            e14.detail
        );
        assert_eq!(
            e17.status,
            ProbeStatus::Passed,
            "case {tag}: {}",
            e17.detail
        );
    }

    // Case 5: symmetric `before` pre-capture read with `intent = "AUTHORIZE"`
    // on `--paypal-approved-order O --paypal-completed-order O` still records
    // order & capture timestamps so shared `E14` contradicting `cap_a.ct` fails.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r15a_before_authorize";
        let before = make_ord(
            ord_id,
            "AUTHORIZE",
            "APPROVED",
            Some(&t_8h),
            Some(&t_7h),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_7h),
                Some(&t_7h),
            )],
        );
        let e14_lie = make_ord(
            ord_id,
            "CAPTURE",
            "COMPLETED",
            Some(&t_8h),
            Some(&t_6h),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_6h30m),
                Some(&t_6h),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, e14_lie));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "before_authorize",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(e16.status, ProbeStatus::Failed, "{}", e16.detail);
        assert_eq!(e17.status, ProbeStatus::Failed, "{}", e17.detail);
        assert_eq!(e14.status, ProbeStatus::Failed, "{}", e14.detail);
        assert!(
            e14.detail.contains("contradictory create_time"),
            "{}",
            e14.detail
        );
    }

    // Positive control: clean retention + shared E14 passes E14, E16, and E17.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = "pp_r15a_app_ok";
        let ret_id = "pp_r15a_ret_ok";
        seed_clean_immediate(&h, app_id);
        let ret_clean = make_ord(
            ret_id,
            "CAPTURE",
            "COMPLETED",
            Some(&t_8h),
            Some(&t_7h),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_7h),
                Some(&t_7h),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ret_id.into()).or_default();
            q.push_back((200, ret_clean.clone())); // before_ret
            q.push_back((200, ret_clean.clone())); // after_ret
            q.push_back((200, ret_clean.clone())); // E14
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            by_req
                .entry("req-r15a-ok".into())
                .or_default()
                .push_back(ok_cap(ret_clean));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "r15a_pos",
            &PaypalProbeOptions {
                approved_order_id: Some(app_id.into()),
                retention_order_id: Some(ret_id.into()),
                retention_request_id: Some("req-r15a-ok".into()),
                retention_expected_capture_id: Some("cap_a".into()),
                retention_captured_at: Some(now - time::Duration::hours(7)),
                completed_order_id: Some(ret_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed, "out={out:?}");
        assert_eq!(find(&out, "E16").status, ProbeStatus::Passed, "out={out:?}");
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed, "out={out:?}");
        assert!(
            out.iter().all(|o| o.status != ProbeStatus::Failed),
            "out={out:?}"
        );
    }
}

/// Round 18 Finding 1 regression test:
/// - Duplicate entries for the same capture ID with differing `update_time`s
///   within one response MUST fail identically in both `[early, late]` and
///   `[late, early]` orders across E14 standalone, E8 standalone (never
///   reporting `paypal_auto_capture=true`), and shared E14/E16/E17.
/// - Duplicate entries for the same capture ID with differing `create_time`s
///   on `replayed`, `second`, or `after_imm` MUST fail in both entry orders and
///   taint that capture ID so a later shared E14 read cannot accept whichever
///   `create_time` appeared first, while preserving valid timestamps for other
///   capture IDs in the same response.
/// - Unrelated capture `cap_b` having conflicting timestamps does NOT fail E17.
#[tokio::test]
async fn claim_probes_round18_finding1_duplicate_capture_dates_order_independent_and_tainted() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(TimeDuration::hours(8));
    let t_7h = fmt(TimeDuration::hours(7));
    let t_6h59m50s = fmt(TimeDuration::hours(7) - TimeDuration::seconds(10));
    let t_30m = fmt(TimeDuration::minutes(30));
    let t_25m = fmt(TimeDuration::minutes(25));
    let t_2m = fmt(TimeDuration::minutes(2));
    let t_20s = fmt(TimeDuration::seconds(20));
    let t_10s = fmt(TimeDuration::seconds(10));
    let t_5s = fmt(TimeDuration::seconds(5));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };

    // 1A: E14 standalone with duplicate COMPLETED entries differing by 10s in update_time
    // must fail in BOTH [early, late] and [late, early] orders.
    for reversed in [false, true] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = if reversed {
            "pp_r18_f1_e14_rev"
        } else {
            "pp_r18_f1_e14_fwd"
        };
        let early = make_cap("cap_a", "COMPLETED", Some(&t_7h), Some(&t_7h));
        let late = make_cap("cap_a", "COMPLETED", Some(&t_7h), Some(&t_6h59m50s));
        let caps = if reversed {
            vec![late, early]
        } else {
            vec![early, late]
        };
        let ord = make_ord(ord_id, "COMPLETED", Some(&t_8h), Some(&t_6h59m50s), caps);
        h.paypal_mock
            .order_get_scripts
            .lock()
            .unwrap()
            .entry(ord_id.into())
            .or_default()
            .push_back((200, ord));
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            ord_id,
            &PaypalProbeOptions {
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        assert_eq!(e14.status, ProbeStatus::Failed, "{ord_id}: {}", e14.detail);
        assert!(
            e14.detail
                .contains("conflicting update_time values within one response"),
            "{ord_id}: {}",
            e14.detail
        );
    }

    // 1B: E8 standalone with duplicate COMPLETED entries differing by 10s in update_time
    // must fail in BOTH orders and never report paypal_auto_capture=true.
    for reversed in [false, true] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let inst_id = if reversed {
            "pp_r18_f1_e8_rev"
        } else {
            "pp_r18_f1_e8_fwd"
        };
        let early = make_cap("cap_a", "COMPLETED", Some(&t_7h), Some(&t_7h));
        let late = make_cap("cap_a", "COMPLETED", Some(&t_7h), Some(&t_6h59m50s));
        let caps = if reversed {
            vec![late, early]
        } else {
            vec![early, late]
        };
        let mut ord = make_ord(inst_id, "COMPLETED", Some(&t_8h), Some(&t_6h59m50s), caps);
        ord["processing_instruction"] = serde_json::json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL");
        ord["payment_source"] = serde_json::json!({ "paypal": {} });
        h.paypal_mock
            .order_get_scripts
            .lock()
            .unwrap()
            .entry(inst_id.into())
            .or_default()
            .push_back((200, ord));
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            inst_id,
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(inst_id.into()),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e8 = find(&out, "E8");
        assert_eq!(e8.status, ProbeStatus::Failed, "{inst_id}: {}", e8.detail);
        assert!(
            !e8.detail.contains("paypal_auto_capture=true"),
            "{inst_id}: {}",
            e8.detail
        );
        assert!(
            e8.detail
                .contains("conflicting update_time values within one response"),
            "{inst_id}: {}",
            e8.detail
        );
    }

    // 1C: Shared E14 read on an immediate order with duplicate COMPLETED entries
    // differing in update_time must fail E14, E16, and E17 in BOTH orders.
    for reversed in [false, true] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = if reversed {
            "pp_r18_f1_shared_rev"
        } else {
            "pp_r18_f1_shared_fwd"
        };
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), Some(&t_2m), vec![]);
        let clean = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
        );
        let early = make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s));
        let late = make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_5s));
        let e14_dup = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_5s),
            if reversed {
                vec![late, early]
            } else {
                vec![early, late]
            },
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, clean.clone()));
            q.push_back((200, clean.clone()));
            q.push_back((200, e14_dup));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(clean.clone()));
            req0.push_back(ok_cap(clean));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            ord_id,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e16 = find(&out, "E16");
        let e17 = find(&out, "E17");
        assert_eq!(e14.status, ProbeStatus::Failed, "{ord_id}: {}", e14.detail);
        assert!(
            e14.detail
                .contains("conflicting update_time values within one response"),
            "{ord_id}: {}",
            e14.detail
        );
        assert_eq!(e16.status, ProbeStatus::Failed, "{ord_id}: {}", e16.detail);
        assert_eq!(e17.status, ProbeStatus::Failed, "{ord_id}: {}", e17.detail);
        assert!(
            e17.detail
                .contains("conflicting update_time values within one response"),
            "{ord_id}: {}",
            e17.detail
        );
    }

    // 1D: Duplicate entries with conflicting create_time on replayed / second /
    // after_imm must taint cap_a so shared E14 fails whether E14 picks the first
    // OR the second create_time, in BOTH entry orders — while preserving valid
    // dates for independent sibling capture cap_c.
    for phase in ["replayed", "second", "after_imm"] {
        for reversed in [false, true] {
            for e14_picks_early in [true, false] {
                let h = dual_harness(NO_AUTO_CAPTURE).await;
                let tag = format!(
                    "{phase}_{}_{}",
                    if reversed { "rev" } else { "fwd" },
                    if e14_picks_early { "early" } else { "late" }
                );
                let ord_id = format!("pp_r18_f1_ct_{tag}");
                let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
                let undated = make_ord(
                    &ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    None,
                    vec![make_cap("cap_a", "COMPLETED", None, None)],
                );
                let c_early = make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s));
                let c_late = make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s));
                let cap_c = make_cap("cap_c", "DECLINED", Some(&t_30m), Some(&t_30m));
                let dup_ord = make_ord(
                    &ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    Some(&t_10s),
                    if reversed {
                        vec![c_late, c_early, cap_c]
                    } else {
                        vec![c_early, c_late, cap_c]
                    },
                );
                let chosen_ct = if e14_picks_early { &t_20s } else { &t_10s };
                let e14_pick = make_ord(
                    &ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    Some(&t_10s),
                    vec![make_cap(
                        "cap_a",
                        "COMPLETED",
                        Some(chosen_ct),
                        Some(&t_10s),
                    )],
                );
                {
                    let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                    let q = scripts.entry(ord_id.clone()).or_default();
                    q.push_back((200, before));
                    q.push_back((200, undated.clone()));
                    if phase == "after_imm" {
                        q.push_back((200, dup_ord.clone()));
                    }
                    q.push_back((200, e14_pick));
                }
                {
                    let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                    let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                    req0.push_back(ok_cap(undated.clone()));
                    if phase == "replayed" {
                        req0.push_back(ok_cap(dup_ord.clone()));
                    } else {
                        req0.push_back(ok_cap(undated));
                    }
                    let req1 = by_req.entry(format!("cap-{ord_id}-1")).or_default();
                    if phase == "second" {
                        req1.push_back(ok_cap(dup_ord));
                    } else {
                        req1.push_back(already_captured());
                    }
                }
                let out = run_paypal_probes(
                    h.processors.paypal.as_deref().unwrap(),
                    &tag,
                    &PaypalProbeOptions {
                        approved_order_id: Some(ord_id.clone()),
                        completed_order_id: Some(ord_id),
                        order_ttl_seconds: Some(3 * 3600),
                        now: Some(now),
                        ..PaypalProbeOptions::default()
                    },
                )
                .await;
                let e14 = find(&out, "E14");
                let e17 = find(&out, "E17");
                assert_eq!(
                    e14.status,
                    ProbeStatus::Failed,
                    "case {tag}: {}",
                    e14.detail
                );
                assert!(
                    e14.detail
                        .contains("conflicting create_time values within one response"),
                    "case {tag}: {}",
                    e14.detail
                );
                assert_eq!(
                    e17.status,
                    ProbeStatus::Failed,
                    "case {tag}: {}",
                    e17.detail
                );
            }
        }
    }

    // 1D sibling check: when cap_a has conflicting create_time values on replayed,
    // independent sibling cap_c's valid create_time (T-30m) is still preserved so
    // E14 contradicting cap_c's create_time (T-25m) still fails E14 on cap_c.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r18_f1_preserve_sibling_c";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let undated = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", None, None)],
        );
        let replayed_mixed = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![
                make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s)),
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)),
                make_cap("cap_c", "DECLINED", Some(&t_30m), Some(&t_30m)),
            ],
        );
        let e14_lie_c = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_c", "COMPLETED", Some(&t_25m), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, undated.clone()));
            q.push_back((200, e14_lie_c));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(undated));
            req0.push_back(ok_cap(replayed_mixed));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "preserve_c",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        assert_eq!(e14.status, ProbeStatus::Failed, "{}", e14.detail);
        assert!(
            e14.detail.contains("contradictory create_time"),
            "{}",
            e14.detail
        );
    }

    // 1E (Positive isolation): conflicting dates on unrelated capture cap_b on
    // replayed must fail E16 while leaving E17 Passed (and clean E14 without cap_b Passed).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r18_f1_unrelated_b";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), Some(&t_2m), vec![]);
        let clean = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
        );
        let replayed_bad_b = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_20s), Some(&t_10s)),
                make_cap("cap_b", "DECLINED", Some(&t_10s), Some(&t_10s)),
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, clean.clone()));
            q.push_back((200, clean.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(clean));
            req0.push_back(ok_cap(replayed_bad_b));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "unrelated_b",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed);
    }
}

/// Round 18 Finding 2 regression test:
/// - When `expected_cap_id` is listed twice with conflicting statuses
///   `[DECLINED, PENDING]` (PENDING second) OR `[PENDING, DECLINED]` (PENDING
///   first) on `second`, `replayed`, `after_imm`, or `intervening`,
///   `record_pending_timestamps` MUST record `latest_pending_order_ut` in BOTH
///   orders so a backdated completion on shared E14 fails E17 identically.
/// - Consistent non-backdated completion on `[DECLINED, PENDING]` fails E16
///   only while keeping E17 Passed.
/// - Conflicting `[DECLINED, PENDING]` on an unrelated capture `cap_b` leaves
///   E17 unaffected.
#[tokio::test]
async fn claim_probes_round18_finding2_pending_second_entry_still_enforces_e17_floor() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(TimeDuration::hours(8));
    let t_20s = fmt(TimeDuration::seconds(20));
    let t_10s = fmt(TimeDuration::seconds(10));
    let t_5s = fmt(TimeDuration::seconds(5));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };

    // 2A: Across second, replayed, after_imm, and intervening poll, BOTH
    // [DECLINED, PENDING] and [PENDING, DECLINED] must record order.ut=T-10s
    // so E14 completing at T-20s fails E17 identically.
    for phase in ["second", "replayed", "after_imm", "intervening"] {
        for declined_first in [true, false] {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!("{phase}_{}", if declined_first { "dp" } else { "pd" });
            let ord_id = format!("pp_r18_f2_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let pending_undated = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", "PENDING", None, None)],
            );
            let d = make_cap("cap_a", "DECLINED", None, None);
            let p = make_cap("cap_a", "PENDING", None, None);
            let dup_pending = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                if declined_first {
                    vec![d, p]
                } else {
                    vec![p, d]
                },
            );
            let e14_backdated = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s))],
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                if phase == "intervening" {
                    q.push_back((200, dup_pending.clone()));
                } else {
                    q.push_back((200, pending_undated.clone()));
                }
                if phase == "after_imm" {
                    q.push_back((200, dup_pending.clone()));
                }
                q.push_back((200, e14_backdated));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(pending_undated.clone()));
                if phase == "replayed" {
                    req0.push_back(ok_cap(dup_pending.clone()));
                } else {
                    req0.push_back(ok_cap(pending_undated));
                }
                let req1 = by_req.entry(format!("cap-{ord_id}-1")).or_default();
                if phase == "second" {
                    req1.push_back(ok_cap(dup_pending));
                } else {
                    req1.push_back(already_captured());
                }
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e16 = find(&out, "E16");
            let e17 = find(&out, "E17");
            assert_eq!(
                e16.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e16.detail
            );
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
            assert!(
                e17.detail.contains("later E14 read")
                    && e17.detail.contains("preceding PENDING order update_time"),
                "case {tag}: {}",
                e17.detail
            );
        }
    }

    // 2B (Positive control): [DECLINED, PENDING] on second at order.ut=T-20s
    // followed by non-backdated E14 completion at T-10s fails E16 only while
    // keeping E17 Passed.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r18_f2_pos_non_backdated";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let pending_undated = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let second_dp = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_20s),
            vec![
                make_cap("cap_a", "DECLINED", None, None),
                make_cap("cap_a", "PENDING", None, None),
            ],
        );
        let e14_consistent = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending_undated.clone()));
            q.push_back((200, e14_consistent));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending_undated.clone()));
            req0.push_back(ok_cap(pending_undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_dp));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_pos",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
    }

    // 2C (Unrelated capture isolation): [DECLINED, PENDING] on unrelated cap_b
    // on second leaves E17 Passed while failing E16.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r18_f2_unrelated_b";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let clean = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
        );
        let second_unrelated_dp = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_5s),
            vec![
                make_cap("cap_b", "DECLINED", None, None),
                make_cap("cap_b", "PENDING", None, None),
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)),
            ],
        );
        let e14_clean = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_5s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, clean.clone()));
            q.push_back((200, e14_clean));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(clean.clone()));
            req0.push_back(ok_cap(clean));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_unrelated_dp));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f2_unrelated_b",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
    }
}

/// Round 18 Finding 3 regression test:
/// - E14 MUST enforce `earliest_any_status_order_ut` whenever it relies on a
///   `COMPLETED` or `PENDING` capture as evidence, regardless of whether an
///   earlier response (`before_ret`, `replayed`, `second`, `after_imm`, or E8
///   Read 1) showed that capture ID as `FAILED`, `DECLINED`, or omitted status,
///   and in BOTH arrival orders (capture `create_time` first supplied on E14
///   OR already supplied on the earlier read).
/// - Positive control: a prior capture that STAYS `DECLINED` alongside an
///   active `COMPLETED` capture continues to pass E14 cleanly.
#[tokio::test]
async fn claim_probes_round18_finding3_e14_enforces_earliest_any_status_order_ut() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(TimeDuration::hours(8));
    let t_7h30m = fmt(TimeDuration::hours(7) + TimeDuration::minutes(30));
    let t_7h = fmt(TimeDuration::hours(7));
    let t_6h = fmt(TimeDuration::hours(6));
    let t_2m = fmt(TimeDuration::minutes(2));
    let t_20s = fmt(TimeDuration::seconds(20));
    let t_10s = fmt(TimeDuration::seconds(10));

    let make_cap = |id: &str, status: Option<&str>, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(s) = status {
            c["status"] = serde_json::json!(s);
        }
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };
    let seed_clean_immediate = |h: &Harness, app_id: &str| {
        let app_before = make_ord(app_id, "APPROVED", Some(&t_2m), Some(&t_2m), vec![]);
        let app_done = make_ord(
            app_id,
            "COMPLETED",
            Some(&t_2m),
            Some(&t_10s),
            vec![make_cap(
                "cap_imm",
                Some("COMPLETED"),
                Some(&t_10s),
                Some(&t_10s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.to_owned()).or_default();
            q.push_back((200, app_before));
            q.push_back((200, app_done.clone()));
            q.push_back((200, app_done.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(app_done.clone()));
            req0.push_back(ok_cap(app_done));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
    };

    // 3A: Retention `before_ret` -> shared E14 across FAILED / DECLINED / None
    // status, for both COMPLETED and PENDING E14 evidence, and both arrival orders
    // (create_time first on E14 vs create_time already on before_ret).
    for (st_label, earlier_status) in [
        ("failed", Some("FAILED")),
        ("declined", Some("DECLINED")),
        ("none", None),
    ] {
        for e14_status in ["COMPLETED", "PENDING"] {
            for ct_on_before_ret in [false, true] {
                let h = dual_harness(NO_AUTO_CAPTURE).await;
                let tag = format!(
                    "ret_{st_label}_{e14_status}_{}",
                    if ct_on_before_ret { "ct1" } else { "ct2" }
                );
                let app_id = format!("pp_r18_f3_app_{tag}");
                let ret_id = format!("pp_r18_f3_ret_{tag}");
                seed_clean_immediate(&h, &app_id);
                let before_ret = make_ord(
                    &ret_id,
                    "COMPLETED",
                    Some(&t_8h),
                    Some(&t_7h30m),
                    vec![make_cap(
                        "cap_r",
                        earlier_status,
                        ct_on_before_ret.then_some(t_7h.as_str()),
                        ct_on_before_ret.then_some(t_7h.as_str()),
                    )],
                );
                let e14_ord = make_ord(
                    &ret_id,
                    "COMPLETED",
                    Some(&t_8h),
                    Some(&t_6h),
                    vec![make_cap(
                        "cap_r",
                        Some(e14_status),
                        Some(&t_7h),
                        Some(&t_6h),
                    )],
                );
                {
                    let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                    let q = scripts.entry(ret_id.clone()).or_default();
                    q.push_back((200, before_ret));
                    q.push_back((200, e14_ord));
                }
                let out = run_paypal_probes(
                    h.processors.paypal.as_deref().unwrap(),
                    &tag,
                    &PaypalProbeOptions {
                        approved_order_id: Some(app_id),
                        retention_order_id: Some(ret_id.clone()),
                        retention_request_id: Some(format!("req-{tag}")),
                        retention_expected_capture_id: Some("cap_r".into()),
                        retention_captured_at: Some(now - TimeDuration::hours(7)),
                        completed_order_id: Some(ret_id),
                        order_ttl_seconds: Some(3 * 3600),
                        now: Some(now),
                        ..PaypalProbeOptions::default()
                    },
                )
                .await;
                let e14 = find(&out, "E14");
                let e16 = find(&out, "E16");
                assert_eq!(
                    e14.status,
                    ProbeStatus::Failed,
                    "case {tag}: {}",
                    e14.detail
                );
                assert!(
                    e14.detail.contains("that already contained capture cap_r"),
                    "case {tag}: {}",
                    e14.detail
                );
                assert_eq!(
                    e16.status,
                    ProbeStatus::Failed,
                    "case {tag}: {}",
                    e16.detail
                );
            }
        }
    }

    // 3B: Immediate replayed / second / after_imm showing cap_a undated as
    // FAILED / DECLINED / None at order.ut=T-20s -> shared E14 completing at
    // create_time=T-10s must fail BOTH E14 and E17.
    for phase in ["replayed", "second", "after_imm"] {
        for (st_label, earlier_status) in [
            ("failed", Some("FAILED")),
            ("declined", Some("DECLINED")),
            ("none", None),
        ] {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!("imm_{phase}_{st_label}");
            let ord_id = format!("pp_r18_f3_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let undated = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", Some("COMPLETED"), None, None)],
            );
            let earlier_non_active = make_ord(
                &ord_id,
                "APPROVED",
                Some(&t_8h),
                Some(&t_20s),
                vec![make_cap("cap_a", earlier_status, None, None)],
            );
            let e14_late = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                vec![make_cap(
                    "cap_a",
                    Some("COMPLETED"),
                    Some(&t_10s),
                    Some(&t_10s),
                )],
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, undated.clone()));
                if phase == "after_imm" {
                    q.push_back((200, earlier_non_active.clone()));
                }
                q.push_back((200, e14_late));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(undated.clone()));
                if phase == "replayed" {
                    req0.push_back(ok_cap(earlier_non_active.clone()));
                } else {
                    req0.push_back(ok_cap(undated));
                }
                let req1 = by_req.entry(format!("cap-{ord_id}-1")).or_default();
                if phase == "second" {
                    req1.push_back(ok_cap(earlier_non_active));
                } else {
                    req1.push_back(already_captured());
                }
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e14 = find(&out, "E14");
            let e17 = find(&out, "E17");
            assert_eq!(
                e14.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e14.detail
            );
            assert!(
                e14.detail.contains("that already contained capture cap_a"),
                "case {tag}: {}",
                e14.detail
            );
            assert_eq!(
                e17.status,
                ProbeStatus::Failed,
                "case {tag}: {}",
                e17.detail
            );
        }
    }

    // 3C: E8 Read 1 showing cap_a undated as FAILED at order.ut=T-7h30m ->
    // shared E14 showing cap_a COMPLETED at create_time=T-7h must fail E14 and E8.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r18_f3_e8_shared";
        let mut read1 = make_ord(
            ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_7h30m),
            vec![make_cap("cap_a", Some("FAILED"), None, None)],
        );
        read1["processing_instruction"] = serde_json::json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL");
        read1["payment_source"] = serde_json::json!({ "paypal": {} });
        let mut read2 = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_6h),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_7h),
                Some(&t_6h),
            )],
        );
        read2["processing_instruction"] = serde_json::json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL");
        read2["payment_source"] = serde_json::json!({ "paypal": {} });
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, read1));
            q.push_back((200, read2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f3_e8",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e8 = find(&out, "E8");
        assert_eq!(e14.status, ProbeStatus::Failed, "{}", e14.detail);
        assert!(
            e14.detail.contains("that already contained capture cap_a"),
            "{}",
            e14.detail
        );
        assert_eq!(e8.status, ProbeStatus::Failed, "{}", e8.detail);
    }

    // 3D (Positive control): prior capture that STAYS DECLINED with ct=T-7h on
    // APPROVED order.ut=T-7h30m alongside active COMPLETED cap_a(ct=T-7h) passes E14.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r18_f3_pos_declined_stays_declined";
        let e8_read1 = make_ord(
            ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_7h30m),
            vec![make_cap(
                "cap_p",
                Some("DECLINED"),
                Some(&t_7h),
                Some(&t_7h),
            )],
        );
        let e14_read2 = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_6h),
            vec![
                make_cap("cap_p", Some("DECLINED"), Some(&t_7h), Some(&t_7h)),
                make_cap("cap_a", Some("COMPLETED"), Some(&t_7h), Some(&t_6h)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, e8_read1));
            q.push_back((200, e14_read2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "f3_pos",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed, "out={out:?}");
    }
}

/// Adversarial review (`r16a`) M1 regression test:
/// - Single-entry capture timestamp errors (unparseable `create_time` or
///   `update_time`, `ct < order.ct`, `ut < order.ct`, future `ct`/`ut`, and
///   monotonicity regression) on `before_ret`, E8 Read 1, `replayed`, or
///   `second` MUST still preserve valid `order.update_time` floors
///   (`earliest_active_order_ut`, `earliest_post_capture_order_ut`,
///   `earliest_any_status_order_ut`) and any valid sibling capture/order
///   timestamp so a subsequent shared `E14` read cannot pass on contradictory
///   dates.
/// - Timing errors on an unrelated capture on `replayed` still preserve that
///   capture's `order.update_time` floor for shared `E14` without failing `E17`.
#[tokio::test]
async fn claim_probes_r16a_m1_single_entry_capture_errors_preserve_floors() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_future = (now + TimeDuration::minutes(10))
        .format(&Rfc3339)
        .expect("rfc3339");
    let t_9h = fmt(TimeDuration::hours(9));
    let t_8h = fmt(TimeDuration::hours(8));
    let t_7h30m = fmt(TimeDuration::hours(7) + TimeDuration::minutes(30));
    let t_7h = fmt(TimeDuration::hours(7));
    let t_6h = fmt(TimeDuration::hours(6));
    let t_2m = fmt(TimeDuration::minutes(2));
    let t_40s = fmt(TimeDuration::seconds(40));
    let t_30s = fmt(TimeDuration::seconds(30));
    let t_25s = fmt(TimeDuration::seconds(25));
    let t_20s = fmt(TimeDuration::seconds(20));
    let t_10s = fmt(TimeDuration::seconds(10));

    let make_cap = |id: &str, status: Option<&str>, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(s) = status {
            c["status"] = serde_json::json!(s);
        }
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };
    let seed_clean_immediate = |h: &Harness, app_id: &str| {
        let app_before = make_ord(app_id, "APPROVED", Some(&t_2m), Some(&t_2m), vec![]);
        let app_done = make_ord(
            app_id,
            "COMPLETED",
            Some(&t_2m),
            Some(&t_10s),
            vec![make_cap(
                "cap_imm",
                Some("COMPLETED"),
                Some(&t_10s),
                Some(&t_10s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.to_owned()).or_default();
            q.push_back((200, app_before));
            q.push_back((200, app_done.clone()));
            q.push_back((200, app_done.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(app_done.clone()));
            req0.push_back(ok_cap(app_done));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
    };

    // M1A: Every single-entry capture timestamp failure mode at order.ut = T-7h30m
    // on both `before_ret -> shared E14` and `E8 Read 1 -> shared E14` must preserve
    // `earliest_*_order_ut` so E14 fails on cap_r(COMPLETED, ct=T-7h, ut=T-6h).
    let single_entry_cases = [
        (
            "unparseable_ct",
            Some("COMPLETED"),
            Some("not-a-date"),
            None,
            "earlier COMPLETED/PENDING order update_time",
        ),
        (
            "unparseable_ut_failed",
            Some("FAILED"),
            None,
            Some("not-a-date"),
            "that already contained capture cap_r",
        ),
        (
            "valid_ct_unparseable_ut",
            Some("COMPLETED"),
            Some(t_7h.as_str()),
            Some("not-a-date"),
            "earlier COMPLETED/PENDING order update_time",
        ),
        (
            "ct_lt_order_ct",
            Some("COMPLETED"),
            Some(t_9h.as_str()),
            Some(t_7h30m.as_str()),
            "after earlier capture update_time",
        ),
        (
            "ut_lt_order_ct",
            Some("FAILED"),
            None,
            Some(t_9h.as_str()),
            "that already contained capture cap_r",
        ),
        (
            "future_ut",
            Some("FAILED"),
            None,
            Some(t_future.as_str()),
            "that already contained capture cap_r",
        ),
        (
            "future_ct",
            Some("COMPLETED"),
            Some(t_future.as_str()),
            Some(t_7h30m.as_str()),
            "after earlier capture update_time",
        ),
    ];
    for (case_name, r1_status, r1_ct, r1_ut, expected_e14_substr) in single_entry_cases {
        // 1. before_ret -> shared E14
        {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let app_id = format!("pp_r16a_m1a_ret_app_{case_name}");
            let ret_id = format!("pp_r16a_m1a_ret_{case_name}");
            seed_clean_immediate(&h, &app_id);
            let before_ret = make_ord(
                &ret_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_7h30m),
                vec![make_cap("cap_r", r1_status, r1_ct, r1_ut)],
            );
            let e14_ord = make_ord(
                &ret_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_6h),
                vec![make_cap(
                    "cap_r",
                    Some("COMPLETED"),
                    Some(&t_7h),
                    Some(&t_6h),
                )],
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ret_id.clone()).or_default();
                q.push_back((200, before_ret));
                q.push_back((200, e14_ord));
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                case_name,
                &PaypalProbeOptions {
                    approved_order_id: Some(app_id),
                    retention_order_id: Some(ret_id.clone()),
                    retention_request_id: Some(format!("req-r16a-{case_name}")),
                    retention_expected_capture_id: Some("cap_r".into()),
                    retention_captured_at: Some(now - TimeDuration::hours(7)),
                    completed_order_id: Some(ret_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e14 = find(&out, "E14");
            let e16 = find(&out, "E16");
            assert_eq!(
                e14.status,
                ProbeStatus::Failed,
                "ret {case_name}: {}",
                e14.detail
            );
            assert!(
                e14.detail.contains("E14 completed order read")
                    && e14.detail.contains(expected_e14_substr),
                "ret {case_name}: {}",
                e14.detail
            );
            assert_eq!(
                e16.status,
                ProbeStatus::Failed,
                "ret {case_name}: {}",
                e16.detail
            );
        }

        // 2. E8 Read 1 -> shared E14
        {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let ord_id = format!("pp_r16a_m1a_e8_{case_name}");
            let r1_ord_status = if r1_status == Some("COMPLETED") {
                "COMPLETED"
            } else {
                "APPROVED"
            };
            let mut read1 = make_ord(
                &ord_id,
                r1_ord_status,
                Some(&t_8h),
                Some(&t_7h30m),
                vec![make_cap("cap_r", r1_status, r1_ct, r1_ut)],
            );
            read1["processing_instruction"] =
                serde_json::json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL");
            read1["payment_source"] = serde_json::json!({ "paypal": {} });
            let mut read2 = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_6h),
                vec![make_cap(
                    "cap_r",
                    Some("COMPLETED"),
                    Some(&t_7h),
                    Some(&t_6h),
                )],
            );
            read2["processing_instruction"] =
                serde_json::json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL");
            read2["payment_source"] = serde_json::json!({ "paypal": {} });
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, read1));
                q.push_back((200, read2));
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                case_name,
                &PaypalProbeOptions {
                    approved_instructed_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e14 = find(&out, "E14");
            let e8 = find(&out, "E8");
            assert_eq!(
                e14.status,
                ProbeStatus::Failed,
                "e8 {case_name}: {}",
                e14.detail
            );
            assert!(
                e14.detail.contains("E14 completed order read")
                    && e14.detail.contains(expected_e14_substr),
                "e8 {case_name}: {}",
                e14.detail
            );
            assert_eq!(
                e8.status,
                ProbeStatus::Failed,
                "e8 {case_name}: {}",
                e8.detail
            );
        }
    }

    // M1B: Monotonicity regression on `second` (`ut=T-30s < prev_latest=T-20s`)
    // MUST still commit `earliest_active_order_ut = T-40s` so shared `E14`
    // reporting `cap_a.create_time = T-25s` (<= earliest_update_time T-20s, but
    // > earliest_active_order_ut T-40s) fails E14 and E17.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r16a_m1b_monotonicity_regression";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let captured = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", Some("COMPLETED"), None, Some(&t_20s))],
        );
        let second_regress = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_40s),
            vec![make_cap("cap_a", Some("COMPLETED"), None, Some(&t_30s))],
        );
        let e14_late = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_25s),
                Some(&t_10s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, captured.clone()));
            q.push_back((200, e14_late));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(captured.clone()));
            req0.push_back(ok_cap(captured));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_regress));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "m1b_mono",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e17 = find(&out, "E17");
        assert_eq!(e14.status, ProbeStatus::Failed, "m1b: {}", e14.detail);
        assert!(
            e14.detail
                .contains("earlier COMPLETED/PENDING order update_time"),
            "m1b: {}",
            e14.detail
        );
        assert_eq!(e17.status, ProbeStatus::Failed, "m1b: {}", e17.detail);
    }

    // M1C: Even when `order.update_time` is omitted (`None`), a single capture
    // with one valid field and one invalid sibling field on `before_ret` must
    // preserve the valid field so shared `E14` fails on contradictory dates.
    let sibling_field_cases = [
        (
            "valid_ct_unparseable_ut",
            Some(t_7h30m.as_str()),
            Some("not-a-date"),
            "contradictory create_time",
        ),
        (
            "valid_ct_ut_lt_order_ct",
            Some(t_7h30m.as_str()),
            Some(t_9h.as_str()),
            "contradictory create_time",
        ),
        (
            "unparseable_ct_valid_ut",
            Some("not-a-date"),
            Some(t_7h30m.as_str()),
            "after earlier capture update_time",
        ),
        (
            "ct_lt_order_ct_valid_ut",
            Some(t_9h.as_str()),
            Some(t_7h30m.as_str()),
            "after earlier capture update_time",
        ),
    ];
    for (case_name, r1_ct, r1_ut, expected_e14_substr) in sibling_field_cases {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r16a_m1c_app_{case_name}");
        let ret_id = format!("pp_r16a_m1c_ret_{case_name}");
        seed_clean_immediate(&h, &app_id);
        let before_ret = make_ord(
            &ret_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_r", Some("COMPLETED"), r1_ct, r1_ut)],
        );
        let e14_ord = make_ord(
            &ret_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_6h),
            vec![make_cap(
                "cap_r",
                Some("COMPLETED"),
                Some(&t_7h),
                Some(&t_6h),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ret_id.clone()).or_default();
            q.push_back((200, before_ret));
            q.push_back((200, e14_ord));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            case_name,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(ret_id.clone()),
                retention_request_id: Some(format!("req-m1c-{case_name}")),
                retention_expected_capture_id: Some("cap_r".into()),
                retention_captured_at: Some(now - TimeDuration::hours(7)),
                completed_order_id: Some(ret_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        assert_eq!(
            e14.status,
            ProbeStatus::Failed,
            "m1c {case_name}: {}",
            e14.detail
        );
        assert!(
            e14.detail.contains(expected_e14_substr),
            "m1c {case_name}: {}",
            e14.detail
        );
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
    }

    // M1D: Valid order.create_time or order.update_time on `before_ret` is also
    // retained when the sibling order timestamp field is unparseable.
    for (case_name, r1_oct, r1_out, r2_oct, expected_substr) in [
        (
            "valid_order_ct_bad_ut",
            Some(t_8h.as_str()),
            Some("not-a-date"),
            Some(t_9h.as_str()),
            "contradictory create_time",
        ),
        (
            "bad_order_ct_valid_ut",
            Some("not-a-date"),
            Some(t_7h30m.as_str()),
            Some(t_7h.as_str()),
            "after earlier update_time",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let app_id = format!("pp_r16a_m1d_app_{case_name}");
        let ret_id = format!("pp_r16a_m1d_ret_{case_name}");
        seed_clean_immediate(&h, &app_id);
        let before_ret = make_ord(
            &ret_id,
            "COMPLETED",
            r1_oct,
            r1_out,
            vec![make_cap(
                "cap_r",
                Some("COMPLETED"),
                Some(&t_7h),
                Some(&t_7h),
            )],
        );
        let e14_ord = make_ord(
            &ret_id,
            "COMPLETED",
            r2_oct,
            Some(&t_6h),
            vec![make_cap(
                "cap_r",
                Some("COMPLETED"),
                Some(&t_7h),
                Some(&t_6h),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ret_id.clone()).or_default();
            q.push_back((200, before_ret));
            q.push_back((200, e14_ord));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            case_name,
            &PaypalProbeOptions {
                approved_order_id: Some(app_id),
                retention_order_id: Some(ret_id.clone()),
                retention_request_id: Some(format!("req-m1d-{case_name}")),
                retention_expected_capture_id: Some("cap_r".into()),
                retention_captured_at: Some(now - TimeDuration::hours(7)),
                completed_order_id: Some(ret_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        assert_eq!(
            e14.status,
            ProbeStatus::Failed,
            "m1d {case_name}: {}",
            e14.detail
        );
        assert!(
            e14.detail.contains(expected_substr),
            "m1d {case_name}: {}",
            e14.detail
        );
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
    }

    // M1E: Unrelated capture `cap_r(FAILED, ut="not-a-date")` on `replayed` at
    // `order.ut=T-20s` preserves `earliest_any_status_order_ut` so shared `E14`
    // fails on `cap_r(COMPLETED, ct=T-10s)` while `E17` stays Passed.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r16a_m1e_unrelated_replayed";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), Some(&t_2m), vec![]);
        let captured = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_20s),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_20s),
                Some(&t_20s),
            )],
        );
        let replayed = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_20s),
            vec![
                make_cap("cap_a", Some("COMPLETED"), Some(&t_20s), Some(&t_20s)),
                make_cap("cap_r", Some("FAILED"), None, Some("not-a-date")),
            ],
        );
        let e14_ord = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![
                make_cap("cap_a", Some("COMPLETED"), Some(&t_20s), Some(&t_10s)),
                make_cap("cap_r", Some("COMPLETED"), Some(&t_10s), Some(&t_10s)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, captured.clone()));
            q.push_back((200, e14_ord));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(captured));
            req0.push_back(ok_cap(replayed));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "m1e_unrelated",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        assert_eq!(e14.status, ProbeStatus::Failed, "m1e: {}", e14.detail);
        assert!(
            e14.detail.contains("that already contained capture cap_r"),
            "m1e: {}",
            e14.detail
        );
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed);
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed);
    }
}

/// Adversarial review (`r16a`) M2 regression test:
/// - `earliest_any_status_order_ut` MUST also be enforced when a capture is
///   observed in a post-capture status (`REFUNDED`, `PARTIALLY_REFUNDED`, or
///   `REVERSED`) on `E14`, after an earlier response (`before_ret` or E8 Read 1)
///   already listed that capture ID as `FAILED`, `DECLINED`, or omitted status,
///   in both arrival orders (`ct` first on E14 vs `ct` already on Read 1).
/// - Positive controls: `REFUNDED` with `ct <= earlier order.ut` and `DECLINED`
///   staying `DECLINED` both continue to pass `E14`.
#[tokio::test]
async fn claim_probes_r16a_m2_post_capture_statuses_enforce_earliest_any_status_order_ut() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(TimeDuration::hours(8));
    let t_7h30m = fmt(TimeDuration::hours(7) + TimeDuration::minutes(30));
    let t_7h = fmt(TimeDuration::hours(7));
    let t_6h = fmt(TimeDuration::hours(6));
    let t_2m = fmt(TimeDuration::minutes(2));
    let t_10s = fmt(TimeDuration::seconds(10));

    let make_cap = |id: &str, status: Option<&str>, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(s) = status {
            c["status"] = serde_json::json!(s);
        }
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };
    let seed_clean_immediate = |h: &Harness, app_id: &str| {
        let app_before = make_ord(app_id, "APPROVED", Some(&t_2m), Some(&t_2m), vec![]);
        let app_done = make_ord(
            app_id,
            "COMPLETED",
            Some(&t_2m),
            Some(&t_10s),
            vec![make_cap(
                "cap_imm",
                Some("COMPLETED"),
                Some(&t_10s),
                Some(&t_10s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(app_id.to_owned()).or_default();
            q.push_back((200, app_before));
            q.push_back((200, app_done.clone()));
            q.push_back((200, app_done.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{app_id}-0")).or_default();
            req0.push_back(ok_cap(app_done.clone()));
            req0.push_back(ok_cap(app_done));
            by_req
                .entry(format!("cap-{app_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
    };

    // M2A: FAILED / DECLINED / None on Read 1 (both `before_ret` and `E8 Read 1`)
    // -> REFUNDED / PARTIALLY_REFUNDED / REVERSED on shared E14 with ct=T-7h >
    // earlier order.ut=T-7h30m, in BOTH arrival orders.
    for (st_label, earlier_status) in [
        ("failed", Some("FAILED")),
        ("declined", Some("DECLINED")),
        ("none", None),
    ] {
        for post_status in ["REFUNDED", "PARTIALLY_REFUNDED", "REVERSED"] {
            for ct_on_read1 in [false, true] {
                let tag = format!(
                    "{st_label}_{post_status}_{}",
                    if ct_on_read1 { "ct1" } else { "ct2" }
                );
                // 1. E8 Read 1 -> shared E14
                {
                    let h = dual_harness(NO_AUTO_CAPTURE).await;
                    let ord_id = format!("pp_r16a_m2_e8_{tag}");
                    let mut read1 = make_ord(
                        &ord_id,
                        "APPROVED",
                        Some(&t_8h),
                        Some(&t_7h30m),
                        vec![make_cap(
                            "cap_r",
                            earlier_status,
                            ct_on_read1.then_some(t_7h.as_str()),
                            ct_on_read1.then_some(t_7h.as_str()),
                        )],
                    );
                    read1["processing_instruction"] =
                        serde_json::json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL");
                    read1["payment_source"] = serde_json::json!({ "paypal": {} });
                    let mut read2 = make_ord(
                        &ord_id,
                        "COMPLETED",
                        Some(&t_8h),
                        Some(&t_6h),
                        vec![
                            make_cap("cap_r", Some(post_status), Some(&t_7h), Some(&t_6h)),
                            make_cap("cap_s", Some("COMPLETED"), Some(&t_7h), Some(&t_6h)),
                        ],
                    );
                    read2["processing_instruction"] =
                        serde_json::json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL");
                    read2["payment_source"] = serde_json::json!({ "paypal": {} });
                    {
                        let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                        let q = scripts.entry(ord_id.clone()).or_default();
                        q.push_back((200, read1));
                        q.push_back((200, read2));
                    }
                    let out = run_paypal_probes(
                        h.processors.paypal.as_deref().unwrap(),
                        &tag,
                        &PaypalProbeOptions {
                            approved_instructed_order_id: Some(ord_id.clone()),
                            completed_order_id: Some(ord_id),
                            order_ttl_seconds: Some(3 * 3600),
                            now: Some(now),
                            ..PaypalProbeOptions::default()
                        },
                    )
                    .await;
                    let e14 = find(&out, "E14");
                    let e8 = find(&out, "E8");
                    assert_eq!(e14.status, ProbeStatus::Failed, "e8 {tag}: {}", e14.detail);
                    assert!(
                        e14.detail.contains("that already contained capture cap_r"),
                        "e8 {tag}: {}",
                        e14.detail
                    );
                    assert_eq!(e8.status, ProbeStatus::Failed, "e8 {tag}: {}", e8.detail);
                }

                // 2. before_ret -> shared E14
                {
                    let h = dual_harness(NO_AUTO_CAPTURE).await;
                    let app_id = format!("pp_r16a_m2_ret_app_{tag}");
                    let ret_id = format!("pp_r16a_m2_ret_{tag}");
                    seed_clean_immediate(&h, &app_id);
                    let before_ret = make_ord(
                        &ret_id,
                        "COMPLETED",
                        Some(&t_8h),
                        Some(&t_7h30m),
                        vec![make_cap(
                            "cap_r",
                            earlier_status,
                            ct_on_read1.then_some(t_7h.as_str()),
                            ct_on_read1.then_some(t_7h.as_str()),
                        )],
                    );
                    let e14_ord = make_ord(
                        &ret_id,
                        "COMPLETED",
                        Some(&t_8h),
                        Some(&t_6h),
                        vec![
                            make_cap("cap_r", Some(post_status), Some(&t_7h), Some(&t_6h)),
                            make_cap("cap_s", Some("COMPLETED"), Some(&t_7h), Some(&t_6h)),
                        ],
                    );
                    {
                        let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                        let q = scripts.entry(ret_id.clone()).or_default();
                        q.push_back((200, before_ret));
                        q.push_back((200, e14_ord));
                    }
                    let out = run_paypal_probes(
                        h.processors.paypal.as_deref().unwrap(),
                        &tag,
                        &PaypalProbeOptions {
                            approved_order_id: Some(app_id),
                            retention_order_id: Some(ret_id.clone()),
                            retention_request_id: Some(format!("req-m2-{tag}")),
                            retention_expected_capture_id: Some("cap_s".into()),
                            retention_captured_at: Some(now - TimeDuration::hours(7)),
                            completed_order_id: Some(ret_id),
                            order_ttl_seconds: Some(3 * 3600),
                            now: Some(now),
                            ..PaypalProbeOptions::default()
                        },
                    )
                    .await;
                    let e14 = find(&out, "E14");
                    let e16 = find(&out, "E16");
                    assert_eq!(e14.status, ProbeStatus::Failed, "ret {tag}: {}", e14.detail);
                    assert!(
                        e14.detail.contains("that already contained capture cap_r"),
                        "ret {tag}: {}",
                        e14.detail
                    );
                    assert_eq!(e16.status, ProbeStatus::Failed, "ret {tag}: {}", e16.detail);
                }
            }
        }
    }

    // M2B (Positive controls):
    //   1. REFUNDED capture whose create_time (T-7h30m) <= earlier order.ut (T-7h30m) passes E14.
    //   2. DECLINED capture staying DECLINED with create_time (T-7h) > earlier order.ut (T-7h30m) passes E14.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r16a_m2_pos_refunded_valid_ct";
        let read1 = make_ord(
            ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_7h30m),
            vec![make_cap("cap_r", Some("FAILED"), None, None)],
        );
        let read2 = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_6h),
            vec![
                make_cap("cap_r", Some("REFUNDED"), Some(&t_7h30m), Some(&t_6h)),
                make_cap("cap_s", Some("COMPLETED"), Some(&t_7h), Some(&t_6h)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, read1));
            q.push_back((200, read2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "m2_pos_ref",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed, "out={out:?}");
    }
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r16a_m2_pos_declined_stays_declined";
        let read1 = make_ord(
            ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_7h30m),
            vec![make_cap(
                "cap_p",
                Some("DECLINED"),
                Some(&t_7h),
                Some(&t_7h),
            )],
        );
        let read2 = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_6h),
            vec![
                make_cap("cap_p", Some("DECLINED"), Some(&t_7h), Some(&t_7h)),
                make_cap("cap_s", Some("COMPLETED"), Some(&t_7h), Some(&t_6h)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, read1));
            q.push_back((200, read2));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "m2_pos_decl",
            &PaypalProbeOptions {
                approved_instructed_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed, "out={out:?}");
    }
}

/// Round 19 Finding 1 regression test:
/// - When a capture or order timestamp is rejected on an earlier read (e.g.,
///   `create_time` after an earlier `order.update_time` on `replayed` with
///   `FAILED` / `DECLINED` / `None` / `COMPLETED` / `REFUNDED`, or backwards
///   `update_time`, or `order.create_time` after earlier `order.update_time`),
///   persisting `prior_conflict_err` MUST prevent a subsequent shared E14 read
///   from erasing the conflict by shifting to a different or omitted date.
/// - Positive control: consistent valid dates on `replayed` / `second` / E14
///   continue to pass E14 and E17 cleanly.
#[tokio::test]
async fn claim_probes_round19_finding1_rejected_timestamps_persist_across_reads() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(TimeDuration::hours(8));
    let t_30s = fmt(TimeDuration::seconds(30));
    let t_25s = fmt(TimeDuration::seconds(25));
    let t_20s = fmt(TimeDuration::seconds(20));
    let t_10s = fmt(TimeDuration::seconds(10));

    let make_cap = |id: &str, status: Option<&str>, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(s) = status {
            c["status"] = serde_json::json!(s);
        }
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let find = |out: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };

    // 1A: Exact repro and all replay/new-key combinations:
    // capture/poll show cap_a COMPLETED undated -> replayed lists cap_a with
    // status in {FAILED, DECLINED, None, COMPLETED, REFUNDED} at order.ut=T-20s
    // -> second (HTTP 201) lists cap_a as {COMPLETED, REFUNDED} with ct=T-10s
    // (rejected by E17) -> shared E14 shifts cap_a ct to T-30s (or omits ct)
    // and MUST STILL FAIL E14, E16, and E17.
    for (rep_label, rep_status, expected_reason) in [
        (
            "failed",
            Some("FAILED"),
            "that already contained capture cap_a",
        ),
        (
            "declined",
            Some("DECLINED"),
            "that already contained capture cap_a",
        ),
        ("none", None, "that already contained capture cap_a"),
        (
            "completed",
            Some("COMPLETED"),
            "earlier COMPLETED/PENDING order update_time",
        ),
        (
            "refunded",
            Some("REFUNDED"),
            "earlier REFUNDED/PARTIALLY_REFUNDED/REVERSED order update_time",
        ),
    ] {
        for second_status in ["COMPLETED", "REFUNDED"] {
            for e14_ct in [Some(t_30s.as_str()), None] {
                let h = dual_harness(NO_AUTO_CAPTURE).await;
                let tag = format!(
                    "{rep_label}_{second_status}_{}",
                    if e14_ct.is_some() {
                        "shifted"
                    } else {
                        "omitted"
                    }
                );
                let ord_id = format!("pp_r19_f1_{tag}");
                let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
                let undated = make_ord(
                    &ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    None,
                    vec![make_cap("cap_a", Some("COMPLETED"), None, None)],
                );
                let replayed = make_ord(
                    &ord_id,
                    if matches!(rep_status, Some("COMPLETED")) {
                        "COMPLETED"
                    } else {
                        "APPROVED"
                    },
                    Some(&t_8h),
                    Some(&t_20s),
                    vec![make_cap("cap_a", rep_status, None, None)],
                );
                let second = make_ord(
                    &ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    Some(&t_10s),
                    vec![make_cap(
                        "cap_a",
                        Some(second_status),
                        Some(&t_10s),
                        Some(&t_10s),
                    )],
                );
                let e14_shifted = make_ord(
                    &ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    Some(&t_10s),
                    vec![make_cap("cap_a", Some("COMPLETED"), e14_ct, Some(&t_10s))],
                );
                {
                    let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                    let q = scripts.entry(ord_id.clone()).or_default();
                    q.push_back((200, before));
                    q.push_back((200, undated.clone()));
                    q.push_back((200, e14_shifted));
                }
                {
                    let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                    let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                    req0.push_back(ok_cap(undated));
                    req0.push_back(ok_cap(replayed));
                    by_req
                        .entry(format!("cap-{ord_id}-1"))
                        .or_default()
                        .push_back(ok_cap(second));
                }
                let out = run_paypal_probes(
                    h.processors.paypal.as_deref().unwrap(),
                    &tag,
                    &PaypalProbeOptions {
                        approved_order_id: Some(ord_id.clone()),
                        completed_order_id: Some(ord_id),
                        order_ttl_seconds: Some(3 * 3600),
                        now: Some(now),
                        ..PaypalProbeOptions::default()
                    },
                )
                .await;
                let e14 = find(&out, "E14");
                let e16 = find(&out, "E16");
                let e17 = find(&out, "E17");
                assert_eq!(e14.status, ProbeStatus::Failed, "{tag}: {}", e14.detail);
                assert!(
                    e14.detail.contains(expected_reason),
                    "{tag}: {}",
                    e14.detail
                );
                assert_eq!(e16.status, ProbeStatus::Failed, "{tag}: {}", e16.detail);
                assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
            }
        }
    }

    // 1B: Symmetric capture `update_time` rejection persisted across reads:
    // `second` regresses cap_a update_time to T-25s (< earlier T-20s), then
    // shared E14 shifts update_time forward to T-10s -> E14 and E17 MUST fail.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r19_f1_cap_ut_persist";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let clean = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_20s),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_30s),
                Some(&t_20s),
            )],
        );
        let second_regress_ut = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_20s),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_30s),
                Some(&t_25s),
            )],
        );
        let e14_clean_ut = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_30s),
                Some(&t_10s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, clean.clone()));
            q.push_back((200, e14_clean_ut));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(clean.clone()));
            req0.push_back(ok_cap(clean));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_regress_ut));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "cap_ut_persist",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e17 = find(&out, "E17");
        assert_eq!(e14.status, ProbeStatus::Failed, "{}", e14.detail);
        assert!(
            e14.detail.contains("preceding earlier capture update_time"),
            "{}",
            e14.detail
        );
        assert_eq!(e17.status, ProbeStatus::Failed, "{}", e17.detail);
    }

    // 1C: Symmetric `record_order_timestamps` rejection persisted across reads:
    // replayed has order.ct=None, order.ut=T-20s -> second supplies order.ct=T-10s
    // (rejected because T-10s > T-20s) -> shared E14 shifts order.ct=T-8h and
    // MUST STILL FAIL E14 and E17.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r19_f1_order_ct_persist";
        let before = make_ord(ord_id, "APPROVED", None, None, vec![]);
        let undated = make_ord(
            ord_id,
            "COMPLETED",
            None,
            None,
            vec![make_cap("cap_a", Some("COMPLETED"), None, None)],
        );
        let replayed = make_ord(
            ord_id,
            "COMPLETED",
            None,
            Some(&t_20s),
            vec![make_cap("cap_a", Some("COMPLETED"), None, None)],
        );
        let second_bad_order_ct = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_10s),
            Some(&t_10s),
            vec![make_cap("cap_a", Some("COMPLETED"), None, None)],
        );
        let e14_shifted_order_ct = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_30s),
                Some(&t_10s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, undated.clone()));
            q.push_back((200, e14_shifted_order_ct));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(undated));
            req0.push_back(ok_cap(replayed));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_bad_order_ct));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "order_ct_persist",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e14 = find(&out, "E14");
        let e17 = find(&out, "E17");
        assert_eq!(e14.status, ProbeStatus::Failed, "{}", e14.detail);
        assert!(
            e14.detail.contains("after earlier update_time"),
            "{}",
            e14.detail
        );
        assert_eq!(e17.status, ProbeStatus::Failed, "{}", e17.detail);
    }

    // 1D (Positive control): consistent valid dates (cap_a ct=T-30s <= order.ut=T-20s
    // on second and E14) keep E14 and E17 Passed (only E16 fails on second 201).
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = "pp_r19_f1_pos_consistent";
        let before = make_ord(ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let undated = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", Some("COMPLETED"), None, None)],
        );
        let replayed = make_ord(
            ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_20s),
            vec![make_cap("cap_a", Some("FAILED"), None, None)],
        );
        let second_consistent = make_ord(
            ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap(
                "cap_a",
                Some("COMPLETED"),
                Some(&t_30s),
                Some(&t_10s),
            )],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.into()).or_default();
            q.push_back((200, before));
            q.push_back((200, undated.clone()));
            q.push_back((200, second_consistent.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(undated));
            req0.push_back(ok_cap(replayed));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_consistent));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            "pos_consistent",
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.into()),
                completed_order_id: Some(ord_id.into()),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        assert_eq!(find(&out, "E14").status, ProbeStatus::Passed, "{out:?}");
        assert_eq!(find(&out, "E16").status, ProbeStatus::Failed, "{out:?}");
        assert_eq!(find(&out, "E17").status, ProbeStatus::Passed, "{out:?}");
    }
}

/// Round 19 Finding 2 regression test:
/// - When capture/poll/replay/post-replay showed `cap_a` as `PENDING` without
///   dates and the shared E14 order read lists `cap_a` twice (once `PENDING`
///   and once `COMPLETED` / `REFUNDED` / `PARTIALLY_REFUNDED` / `REVERSED` /
///   `DECLINED` / `FAILED`) at `ct=T-30s, ut=T-20s` while `order.ut=T-10s`,
///   `check_shared_order_timing_against_e17` MUST record the shared read's
///   pending timestamps before checking settlement and fail E17 in BOTH entry
///   orders.
/// - Positive control: with equal update times (`cap_a.ut = T-10s == order.ut`),
///   the status conflict alone MUST fail E14/E16 while leaving E17 Passed.
#[tokio::test]
async fn claim_probes_round19_finding2_shared_e14_pending_and_settled_enforces_floor() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_8h = fmt(TimeDuration::hours(8));
    let t_30s = fmt(TimeDuration::seconds(30));
    let t_20s = fmt(TimeDuration::seconds(20));
    let t_10s = fmt(TimeDuration::seconds(10));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };

    // 2A: Backdated settlement on shared E14 (cap ut=T-20s < order.ut=T-10s)
    // fails E14, E16, and E17 across all settled statuses in BOTH entry orders.
    for settled_status in [
        "COMPLETED",
        "REFUNDED",
        "PARTIALLY_REFUNDED",
        "REVERSED",
        "DECLINED",
        "FAILED",
    ] {
        for pending_first in [true, false] {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!(
                "backdated_{settled_status}_{}",
                if pending_first { "ps" } else { "sp" }
            );
            let ord_id = format!("pp_r19_f2_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let pending_undated = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", "PENDING", None, None)],
            );
            let p = make_cap("cap_a", "PENDING", Some(&t_30s), Some(&t_20s));
            let s = make_cap("cap_a", settled_status, Some(&t_30s), Some(&t_20s));
            let e14_backdated = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                if pending_first {
                    vec![p, s]
                } else {
                    vec![s, p]
                },
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, pending_undated.clone()));
                q.push_back((200, pending_undated.clone()));
                q.push_back((200, e14_backdated));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(pending_undated.clone()));
                req0.push_back(ok_cap(pending_undated));
                by_req
                    .entry(format!("cap-{ord_id}-1"))
                    .or_default()
                    .push_back(already_captured());
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e14 = find(&out, "E14");
            let e16 = find(&out, "E16");
            let e17 = find(&out, "E17");
            assert_eq!(e14.status, ProbeStatus::Failed, "{tag}: {}", e14.detail);
            assert_eq!(e16.status, ProbeStatus::Failed, "{tag}: {}", e16.detail);
            assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
            assert!(
                e17.detail.contains("later E14 read")
                    && e17.detail.contains("preceding PENDING order update_time"),
                "{tag}: {}",
                e17.detail
            );
        }
    }

    // 2B (Positive control): equal update times (cap.ut = T-10s == order.ut = T-10s)
    // leave E17 Passed in BOTH entry orders while failing E14 and E16 on status conflict.
    for settled_status in ["COMPLETED", "REFUNDED", "DECLINED"] {
        for pending_first in [true, false] {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!(
                "equal_ut_{settled_status}_{}",
                if pending_first { "ps" } else { "sp" }
            );
            let ord_id = format!("pp_r19_f2_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let pending_undated = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", "PENDING", None, None)],
            );
            let p = make_cap("cap_a", "PENDING", Some(&t_30s), Some(&t_10s));
            let s = make_cap("cap_a", settled_status, Some(&t_30s), Some(&t_10s));
            let e14_equal = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                Some(&t_10s),
                if pending_first {
                    vec![p, s]
                } else {
                    vec![s, p]
                },
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, pending_undated.clone()));
                q.push_back((200, pending_undated.clone()));
                q.push_back((200, e14_equal));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(pending_undated.clone()));
                req0.push_back(ok_cap(pending_undated));
                by_req
                    .entry(format!("cap-{ord_id}-1"))
                    .or_default()
                    .push_back(already_captured());
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            assert_eq!(find(&out, "E14").status, ProbeStatus::Failed, "{tag}");
            assert_eq!(find(&out, "E16").status, ProbeStatus::Failed, "{tag}");
            assert_eq!(
                find(&out, "E17").status,
                ProbeStatus::Passed,
                "{tag}: {}",
                find(&out, "E17").detail
            );
        }
    }

    // 2C: Shared E14 with order.ut=None, [PENDING, COMPLETED] cap_a at T-20s,
    // and unrelated cap_b(DECLINED, ct=T-10s, ut="not-a-date") fails E17 on the
    // validated snapshot capture floor, while non-backdated cap_a(ut=T-10s) keeps E17 Passed.
    for backdated in [true, false] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let tag = if backdated {
            "e14_cap_b_backdated"
        } else {
            "e14_cap_b_valid"
        };
        let ord_id = format!("pp_r19_f2_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let pending_undated = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let cap_a_ut = if backdated { &t_20s } else { &t_10s };
        let e14_ord = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![
                make_cap("cap_a", "PENDING", Some(&t_30s), Some(cap_a_ut)),
                make_cap("cap_a", "COMPLETED", Some(&t_30s), Some(cap_a_ut)),
                make_cap("cap_b", "DECLINED", Some(&t_10s), Some("not-a-date")),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending_undated.clone()));
            q.push_back((200, pending_undated.clone()));
            q.push_back((200, e14_ord));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending_undated.clone()));
            req0.push_back(ok_cap(pending_undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        if backdated {
            assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
            assert!(
                e17.detail
                    .contains("preceding PENDING snapshot capture update_time/create_time"),
                "{tag}: {}",
                e17.detail
            );
        } else {
            assert_eq!(e17.status, ProbeStatus::Passed, "{tag}: {}", e17.detail);
        }
    }
}

/// Round 19 Finding 3 regression test:
/// - A malformed date on another payment `cap_b` (unparseable `update_time`
///   with valid `create_time`, OR reversed: unparseable `create_time` with
///   valid `update_time`) MUST NOT discard `cap_b`'s valid date from the
///   pending floor across `second`, `replayed`, `after_imm`, and `intervening`
///   (including when a `DECLINED` copy of `cap_a` precedes the `PENDING` copy,
///   when `cap_b` is duplicated with one malformed copy, or when the sibling
///   order timestamp field is malformed).
/// - Positive control: a malformed or future field on unrelated `cap_b` alone
///   MUST leave E17 Passed when `cap_a` completes later (non-backdated).
#[tokio::test]
async fn claim_probes_round19_finding3_pending_uses_individually_validated_dates() {
    use crate::probes::{
        run_paypal_probes, PaypalProbeOptions, ProbeOutcome, ProbeProcessor, ProbeStatus,
    };
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_future = (now + TimeDuration::minutes(10))
        .format(&Rfc3339)
        .expect("rfc3339");
    let t_8h = fmt(TimeDuration::hours(8));
    let t_2m = fmt(TimeDuration::minutes(2));
    let t_30s = fmt(TimeDuration::seconds(30));
    let t_20s = fmt(TimeDuration::seconds(20));
    let t_10s = fmt(TimeDuration::seconds(10));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{ "issue": "ORDER_ALREADY_CAPTURED" }]
        }),
    };
    let find = |out: &[ProbeOutcome], claim: &str| -> ProbeOutcome {
        out.iter()
            .find(|o| o.claim == claim && o.processor == ProbeProcessor::Paypal)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };

    // 3A: Across second, replayed, after_imm, and intervening poll, both field
    // directions on cap_b AND both single PENDING and [DECLINED, PENDING] on
    // cap_a MUST retain cap_b's valid T-10s floor so E14 completing at T-20s
    // fails E17 on `preceding PENDING snapshot capture update_time/create_time`.
    for phase in ["second", "replayed", "after_imm", "intervening"] {
        for (dir_label, b_ct, b_ut) in [
            ("bad_ut", Some(t_10s.as_str()), Some("not-a-date")),
            ("bad_ct", Some("not-a-date"), Some(t_10s.as_str())),
        ] {
            for declined_copy_first in [false, true] {
                let h = dual_harness(NO_AUTO_CAPTURE).await;
                let tag = format!(
                    "{phase}_{dir_label}_{}",
                    if declined_copy_first { "dp" } else { "single" }
                );
                let ord_id = format!("pp_r19_f3_{tag}");
                let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
                let pending_undated = make_ord(
                    &ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    None,
                    vec![make_cap("cap_a", "PENDING", None, None)],
                );
                let mut pending_caps = Vec::new();
                if declined_copy_first {
                    pending_caps.push(make_cap("cap_a", "DECLINED", None, None));
                }
                pending_caps.push(make_cap("cap_a", "PENDING", None, None));
                pending_caps.push(make_cap("cap_b", "DECLINED", b_ct, b_ut));
                let pending_with_b =
                    make_ord(&ord_id, "COMPLETED", Some(&t_8h), None, pending_caps);
                let e14_backdated = make_ord(
                    &ord_id,
                    "COMPLETED",
                    Some(&t_8h),
                    None,
                    vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s))],
                );
                {
                    let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                    let q = scripts.entry(ord_id.clone()).or_default();
                    q.push_back((200, before));
                    if phase == "intervening" {
                        q.push_back((200, pending_with_b.clone()));
                    } else {
                        q.push_back((200, pending_undated.clone()));
                    }
                    if phase == "after_imm" {
                        q.push_back((200, pending_with_b.clone()));
                    }
                    q.push_back((200, e14_backdated));
                }
                {
                    let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                    let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                    req0.push_back(ok_cap(pending_undated.clone()));
                    if phase == "replayed" {
                        req0.push_back(ok_cap(pending_with_b.clone()));
                    } else {
                        req0.push_back(ok_cap(pending_undated));
                    }
                    let req1 = by_req.entry(format!("cap-{ord_id}-1")).or_default();
                    if phase == "second" {
                        req1.push_back(ok_cap(pending_with_b));
                    } else {
                        req1.push_back(already_captured());
                    }
                }
                let out = run_paypal_probes(
                    h.processors.paypal.as_deref().unwrap(),
                    &tag,
                    &PaypalProbeOptions {
                        approved_order_id: Some(ord_id.clone()),
                        completed_order_id: Some(ord_id),
                        order_ttl_seconds: Some(3 * 3600),
                        now: Some(now),
                        ..PaypalProbeOptions::default()
                    },
                )
                .await;
                let e17 = find(&out, "E17");
                assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
                assert!(
                    e17.detail.contains("later E14 read")
                        && e17
                            .detail
                            .contains("preceding PENDING snapshot capture update_time/create_time"),
                    "{tag}: {}",
                    e17.detail
                );
            }
        }
    }

    // 3B: Symmetric order-level malformed sibling date on a pending response
    // still retains the valid order timestamp field for `record_pending_timestamps`.
    for (dir_label, ord_ct, ord_ut, expected_floor_substr) in [
        (
            "bad_order_ct_valid_ut",
            Some("not-a-date"),
            Some(t_10s.as_str()),
            "preceding PENDING order update_time",
        ),
        (
            "valid_order_ct_bad_ut",
            Some(t_10s.as_str()),
            Some("not-a-date"),
            "preceding PENDING snapshot capture update_time/create_time",
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r19_f3_ord_{dir_label}");
        let before = make_ord(&ord_id, "APPROVED", None, None, vec![]);
        let pending_undated = make_ord(
            &ord_id,
            "COMPLETED",
            None,
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let second_half_bad_ord = make_ord(
            &ord_id,
            "COMPLETED",
            ord_ct,
            ord_ut,
            vec![
                make_cap("cap_a", "PENDING", Some(&t_20s), Some(&t_20s)),
                make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s)),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending_undated.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending_undated.clone()));
            req0.push_back(ok_cap(pending_undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_half_bad_ord));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            dir_label,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(
            e17.status,
            ProbeStatus::Failed,
            "{dir_label}: {}",
            e17.detail
        );
        assert!(
            e17.detail.contains("new-id capture response")
                && e17.detail.contains(expected_floor_substr),
            "{dir_label}: {}",
            e17.detail
        );
    }

    // 3C: Duplicate cap_b with one malformed copy OR two valid disagreeing
    // dates (create_time or update_time, in BOTH entry orders) retains every
    // individually validated timestamp (so the later valid date T-10s enforces
    // the pending floor against E14 completing cap_a at T-20s). Each case keeps
    // the other timestamp dimension <= T-30s (or None) so losing the tested
    // dimension causes the test to fail.
    for (tag, cap_b_entries) in [
        (
            "dup_b_bad_ut_sibling_fwd",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some("not-a-date")),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_10s)),
            ],
        ),
        (
            "dup_b_bad_ut_sibling_rev",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_10s)),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some("not-a-date")),
            ],
        ),
        (
            "dup_b_mixed_ct_malformed_fwd",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
                make_cap("cap_b", "DECLINED", Some("not-a-date"), None),
            ],
        ),
        (
            "dup_b_mixed_ct_malformed_rev",
            vec![
                make_cap("cap_b", "DECLINED", Some("not-a-date"), None),
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
            ],
        ),
        (
            "dup_b_bad_ct_valid_ut_fwd",
            vec![
                make_cap("cap_b", "DECLINED", Some("not-a-date"), Some(&t_10s)),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_30s)),
            ],
        ),
        (
            "dup_b_bad_ct_valid_ut_rev",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_30s)),
                make_cap("cap_b", "DECLINED", Some("not-a-date"), Some(&t_10s)),
            ],
        ),
        (
            "dup_b_conflict_ct_fwd",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), None),
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
            ],
        ),
        (
            "dup_b_conflict_ct_rev",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
                make_cap("cap_b", "DECLINED", Some(&t_30s), None),
            ],
        ),
        (
            "dup_b_conflict_ut_fwd",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_30s)),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_10s)),
            ],
        ),
        (
            "dup_b_conflict_ut_rev",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_10s)),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_30s)),
            ],
        ),
        (
            "dup_b_conflict_ut_no_ct_fwd",
            vec![
                make_cap("cap_b", "DECLINED", None, Some(&t_30s)),
                make_cap("cap_b", "DECLINED", None, Some(&t_10s)),
            ],
        ),
        (
            "dup_b_conflict_ut_no_ct_rev",
            vec![
                make_cap("cap_b", "DECLINED", None, Some(&t_10s)),
                make_cap("cap_b", "DECLINED", None, Some(&t_30s)),
            ],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r19_f3_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let pending_undated = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let mut caps = vec![make_cap("cap_a", "PENDING", None, None)];
        caps.extend(cap_b_entries);
        let second_dup_b = make_ord(&ord_id, "COMPLETED", Some(&t_8h), None, caps);
        let e14_backdated = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending_undated.clone()));
            q.push_back((200, e14_backdated));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending_undated.clone()));
            req0.push_back(ok_cap(pending_undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_dup_b));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
        assert!(
            e17.detail.contains("later E14 read")
                && e17
                    .detail
                    .contains("preceding PENDING snapshot capture update_time/create_time"),
            "{tag}: {}",
            e17.detail
        );
    }

    // 3D (Positive control): malformed or future field on unrelated cap_b alone
    // MUST leave E17 Passed when cap_a completes later (non-backdated: T-10s >= T-20s).
    for (tag, b_ct, b_ut) in [
        ("pos_bad_ut", Some(t_20s.as_str()), Some("not-a-date")),
        ("pos_bad_ct", Some("not-a-date"), Some(t_20s.as_str())),
        (
            "pos_future_ct_valid_ut",
            Some(t_future.as_str()),
            Some(t_20s.as_str()),
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r19_f3_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let pending_undated = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let second_with_b = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_b", "DECLINED", b_ct, b_ut),
            ],
        );
        let e14_valid = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_10s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending_undated.clone()));
            q.push_back((200, e14_valid));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending_undated.clone()));
            req0.push_back(ok_cap(pending_undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_with_b));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Passed, "{tag}: {}", e17.detail);
    }

    // 3D-dup (Positive control): duplicated sibling cap_b with one valid date
    // (T-30s) and one future date (T+10m) in BOTH entry orders MUST reject the
    // future date in scratch validation so cap_a completing legitimately at
    // T-20s keeps E17 Passed.
    for (tag, cap_b_entries) in [
        (
            "pos_dup_b_future_ct_fwd",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), None),
                make_cap("cap_b", "DECLINED", Some(&t_future), None),
            ],
        ),
        (
            "pos_dup_b_future_ct_rev",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_future), None),
                make_cap("cap_b", "DECLINED", Some(&t_30s), None),
            ],
        ),
        (
            "pos_dup_b_future_ut_fwd",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_30s)),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_future)),
            ],
        ),
        (
            "pos_dup_b_future_ut_rev",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_future)),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_30s)),
            ],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r19_f3_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let pending_undated = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let mut caps = vec![make_cap("cap_a", "PENDING", None, None)];
        caps.extend(cap_b_entries);
        let second_dup_b = make_ord(&ord_id, "COMPLETED", Some(&t_8h), None, caps);
        let e14_valid = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending_undated.clone()));
            q.push_back((200, e14_valid));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending_undated.clone()));
            req0.push_back(ok_cap(pending_undated));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_dup_b));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Passed, "{tag}: {}", e17.detail);
    }

    // 3E (Symmetric `validated_update_time_floors_by_id` / `stale_poll_cap_uts`):
    // Pre-visibility intervening poll #1 duplicating prior capture cap_p with
    // conflicting valid update_times [T-30s, T-10s] (both orders) MUST commit
    // max(T-10s) to `stale_poll_cap_uts` so pre-visibility poll #2 regressing
    // cap_p to T-20s reports a fresh direct monotonicity regression on poll #2.
    for reversed in [false, true] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let tag = if reversed {
            "stale_poll_dup_floor_rev"
        } else {
            "stale_poll_dup_floor_fwd"
        };
        let ord_id = format!("pp_r19_f3_{tag}");
        let before = make_ord(
            &ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_2m),
            vec![make_cap("cap_p", "DECLINED", Some(&t_2m), Some(&t_2m))],
        );
        let captured = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![
                make_cap("cap_p", "DECLINED", Some(&t_2m), Some(&t_10s)),
                make_cap("cap_a", "COMPLETED", Some(&t_10s), Some(&t_10s)),
            ],
        );
        let p_early = make_cap("cap_p", "DECLINED", Some(&t_2m), Some(&t_30s));
        let p_late = make_cap("cap_p", "DECLINED", Some(&t_2m), Some(&t_10s));
        let poll1_dup_p = make_ord(
            &ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_2m),
            if reversed {
                vec![p_late, p_early]
            } else {
                vec![p_early, p_late]
            },
        );
        let poll2_regress_p = make_ord(
            &ord_id,
            "APPROVED",
            Some(&t_8h),
            Some(&t_2m),
            vec![make_cap("cap_p", "DECLINED", Some(&t_2m), Some(&t_20s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, poll1_dup_p));
            q.push_back((200, poll2_regress_p));
            q.push_back((200, captured.clone()));
            q.push_back((200, captured.clone()));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(captured.clone()));
            req0.push_back(ok_cap(captured));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                settle_probe_reads: 3,
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
        assert!(
            e17.detail.contains("intervening read #2 of capture cap_p")
                && e17
                    .detail
                    .contains("preceding earlier pre-capture/capture update_time"),
            "{tag}: {}",
            e17.detail
        );
    }
}

/// Round 20 Finding 1 (`pullrequestreview-6418093718`): when a sibling capture
/// `cap_b` is observed (even undated) alongside a `PENDING` `expected_cap_id`
/// (`cap_a`) on any response (`captured`, `intervening`, `replayed`, `second`,
/// `after_imm`), its individually validated `create_time` revealed on a later
/// response (including via malformed sibling fields or duplicated entries) MUST
/// bound `cap_a`'s settlement from below across all settled statuses and both
/// payment/order timestamp fields, while a later `update_time` alone on `cap_b`
/// (or an invalid/future `create_time` or an unseen new capture `cap_c`) stays
/// allowed.
#[tokio::test]
async fn claim_probes_round20_finding1_later_sibling_create_time_enforces_e17_floor() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeProcessor, ProbeStatus};
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_future = (now + TimeDuration::minutes(10))
        .format(&Rfc3339)
        .expect("rfc3339");
    let t_8h = fmt(TimeDuration::hours(8));
    let t_30s = fmt(TimeDuration::seconds(30));
    let t_20s = fmt(TimeDuration::seconds(20));
    let t_10s = fmt(TimeDuration::seconds(10));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };
    let find = |out: &[crate::probes::ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.processor == ProbeProcessor::Paypal && o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };

    // 1A: Undated (cap_a PENDING, cap_b DECLINED) where cap_b is NOT in
    // pre-capture `before` (`prior_capture_ids`) observed on each reachable
    // post-poll response (`replayed`, `second`, `after_imm`) -> shared E14
    // later dates cap_a settled at T-20s and cap_b created at T-10s -> E17 MUST Fail.
    for pending_phase in ["replayed", "second", "after_imm"] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let tag = format!("f1_phase_{pending_phase}");
        let ord_id = format!("pp_r20_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let pending_only_a = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let pending_with_undated_b = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_b", "DECLINED", None, None),
            ],
        );
        let e14_settled_and_b_ct = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![
                make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s)),
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending_only_a.clone()));
            if pending_phase == "after_imm" {
                q.push_back((200, pending_with_undated_b.clone()));
            }
            q.push_back((200, e14_settled_and_b_ct));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending_only_a.clone()));
            req0.push_back(ok_cap(if pending_phase == "replayed" {
                pending_with_undated_b.clone()
            } else {
                pending_only_a
            }));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(if pending_phase == "second" {
                    ok_cap(pending_with_undated_b)
                } else {
                    already_captured()
                });
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
        assert!(
            e17.detail.contains("later E14 read")
                && e17
                    .detail
                    .contains("preceding PENDING snapshot capture update_time/create_time"),
            "{tag}: {}",
            e17.detail
        );
    }

    // 1A-mid: Non-E14 settlement arrival paths:
    // - `second`: same-key replay sees undated non-prior (cap_a PENDING, cap_b
    //   DECLINED) -> new-id `second` settles cap_a at T-20s and reveals cap_b
    //   create_time = T-10s -> E17 MUST Fail.
    // - `after_imm`: `before`/`captured`/`poll`/`replayed` see undated (cap_a
    //   PENDING, cap_b DECLINED) (`replay_ok == true`) -> `after_imm` settles
    //   cap_a at T-20s and reveals cap_b create_time = T-10s -> E17 MUST Fail.
    for reveal_phase in ["second", "after_imm"] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let tag = format!("f1_reveal_{reveal_phase}");
        let ord_id = format!("pp_r20_{tag}");
        let before = make_ord(
            &ord_id,
            "APPROVED",
            Some(&t_8h),
            None,
            if reveal_phase == "after_imm" {
                vec![make_cap("cap_b", "DECLINED", None, None)]
            } else {
                vec![]
            },
        );
        let pending_only_a = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let pending_with_undated_b = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_b", "DECLINED", None, None),
            ],
        );
        let settled_with_b_ct = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![
                make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s)),
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
            ],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((
                200,
                if reveal_phase == "after_imm" {
                    pending_with_undated_b.clone()
                } else {
                    pending_only_a.clone()
                },
            ));
            if reveal_phase == "after_imm" {
                q.push_back((200, settled_with_b_ct.clone()));
            }
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(if reveal_phase == "after_imm" {
                pending_with_undated_b.clone()
            } else {
                pending_only_a
            }));
            req0.push_back(ok_cap(pending_with_undated_b));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(if reveal_phase == "second" {
                    ok_cap(settled_with_b_ct)
                } else {
                    already_captured()
                });
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
        assert!(
            e17.detail
                .contains("preceding PENDING snapshot capture update_time/create_time"),
            "{tag}: {}",
            e17.detail
        );
    }

    // 1B: All settled statuses for cap_a (COMPLETED, REFUNDED,
    // PARTIALLY_REFUNDED, REVERSED, DECLINED, FAILED) AND both payment-ut and
    // order-ut settlement timestamp sources MUST Fail E17 when B's create_time
    // = T-10s arrives later on shared E14.
    for settled_status in [
        "COMPLETED",
        "REFUNDED",
        "PARTIALLY_REFUNDED",
        "REVERSED",
        "DECLINED",
        "FAILED",
    ] {
        for use_order_ut in [false, true] {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!(
                "f1_status_{}_{}",
                settled_status.to_lowercase(),
                if use_order_ut { "ord_ut" } else { "cap_ut" }
            );
            let ord_id = format!("pp_r20_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let pending_only_a = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![make_cap("cap_a", "PENDING", None, None)],
            );
            let second_with_b = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![
                    make_cap("cap_a", "PENDING", None, None),
                    make_cap("cap_b", "DECLINED", None, None),
                ],
            );
            let e14_settled = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                use_order_ut.then_some(t_20s.as_str()),
                vec![
                    make_cap(
                        "cap_a",
                        settled_status,
                        None,
                        (!use_order_ut).then_some(t_20s.as_str()),
                    ),
                    make_cap("cap_b", "DECLINED", Some(&t_10s), None),
                ],
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, pending_only_a.clone()));
                q.push_back((200, e14_settled));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(pending_only_a.clone()));
                req0.push_back(ok_cap(pending_only_a));
                by_req
                    .entry(format!("cap-{ord_id}-1"))
                    .or_default()
                    .push_back(ok_cap(second_with_b));
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e17 = find(&out, "E17");
            assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
            let expected_substr = if use_order_ut {
                "preceding PENDING capture update_time/create_time"
            } else {
                "preceding PENDING snapshot capture update_time/create_time"
            };
            assert!(
                e17.detail.contains("later E14 read") && e17.detail.contains(expected_substr),
                "{tag}: {}",
                e17.detail
            );
        }
    }

    // 1C: Later-arriving cap_b create_time with malformed sibling update_time
    // OR duplicated cap_b entries (both entry orders) still enforces the floor.
    for (tag, b_entries) in [
        (
            "later_b_bad_ut_valid_ct",
            vec![make_cap(
                "cap_b",
                "DECLINED",
                Some(&t_10s),
                Some("not-a-date"),
            )],
        ),
        (
            "later_b_dup_ct_fwd",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), None),
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
            ],
        ),
        (
            "later_b_dup_ct_rev",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
                make_cap("cap_b", "DECLINED", Some(&t_30s), None),
            ],
        ),
        (
            "later_b_dup_malformed_ct_fwd",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
                make_cap("cap_b", "DECLINED", Some("not-a-date"), None),
            ],
        ),
        (
            "later_b_dup_malformed_ct_rev",
            vec![
                make_cap("cap_b", "DECLINED", Some("not-a-date"), None),
                make_cap("cap_b", "DECLINED", Some(&t_10s), None),
            ],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r20_f1_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let pending_only_a = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let second_with_b = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_b", "DECLINED", None, None),
            ],
        );
        let mut e14_caps = vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s))];
        e14_caps.extend(b_entries);
        let e14 = make_ord(&ord_id, "COMPLETED", Some(&t_8h), None, e14_caps);
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending_only_a.clone()));
            q.push_back((200, e14));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending_only_a.clone()));
            req0.push_back(ok_cap(pending_only_a));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_with_b));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
        assert!(
            e17.detail.contains("later E14 read")
                && e17
                    .detail
                    .contains("preceding PENDING snapshot capture update_time/create_time"),
            "{tag}: {}",
            e17.detail
        );
    }

    // 1D: Positive controls — later update_time alone on cap_b, equal
    // create_time, invalid/future create_time on cap_b, and a brand-new unseen
    // capture cap_c created at T-10s MUST all keep E17 Passed.
    for (tag, extra_e14_caps) in [
        (
            "pos_later_b_ut_only",
            vec![make_cap("cap_b", "DECLINED", None, Some(&t_10s))],
        ),
        (
            "pos_later_b_old_ct_new_ut",
            vec![make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_10s))],
        ),
        (
            "pos_later_b_equal_ct",
            vec![make_cap("cap_b", "DECLINED", Some(&t_20s), Some(&t_10s))],
        ),
        (
            "pos_later_b_future_ct",
            vec![make_cap("cap_b", "DECLINED", Some(&t_future), None)],
        ),
        (
            "pos_later_b_dup_valid_and_future_ct",
            vec![
                make_cap("cap_b", "DECLINED", Some(&t_30s), None),
                make_cap("cap_b", "DECLINED", Some(&t_future), None),
            ],
        ),
        (
            "pos_later_b_bad_ct",
            vec![make_cap("cap_b", "DECLINED", Some("not-a-date"), None)],
        ),
        (
            "pos_unseen_cap_c_created_later",
            vec![make_cap("cap_c", "DECLINED", Some(&t_10s), Some(&t_10s))],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r20_f1_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let pending_only_a = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        let second_with_b = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_b", "DECLINED", None, None),
            ],
        );
        let mut e14_caps = vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s))];
        e14_caps.extend(extra_e14_caps);
        let e14 = make_ord(&ord_id, "COMPLETED", Some(&t_8h), None, e14_caps);
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, pending_only_a.clone()));
            q.push_back((200, e14));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(pending_only_a.clone()));
            req0.push_back(ok_cap(pending_only_a));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(ok_cap(second_with_b));
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Passed, "{tag}: {}", e17.detail);
    }
}

/// Round 20 Finding 2 (`pullrequestreview-6418093718`): once `expected_cap_id`
/// has been observed settled (COMPLETED / REFUNDED / PARTIALLY_REFUNDED /
/// REVERSED / DECLINED / FAILED) at T-20s on any read (`captured` or `poll`),
/// a later response (`intervening`, `replayed`, `second`, `after_imm`, or
/// shared `E14`) showing `expected_cap_id` `PENDING` dated strictly after T-20s
/// (at T-10s via `order.update_time`, `capture.update_time`, sibling capture
/// timestamps, or a later-dated sibling `create_time` cross-interacting with
/// Finding 1) MUST fail E17, while older (`T-30s`) or equal (`T-20s`) pending
/// snapshots keep E17 Passed.
#[tokio::test]
async fn claim_probes_round20_finding2_later_pending_after_known_settlement_fails_e17() {
    use crate::probes::{run_paypal_probes, PaypalProbeOptions, ProbeProcessor, ProbeStatus};
    use time::format_description::well_known::Rfc3339;
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanos");
    let fmt = |d: TimeDuration| (now - d).format(&Rfc3339).expect("rfc3339");
    let t_future = (now + TimeDuration::minutes(10))
        .format(&Rfc3339)
        .expect("rfc3339");
    let t_8h = fmt(TimeDuration::hours(8));
    let t_30s = fmt(TimeDuration::seconds(30));
    let t_20s = fmt(TimeDuration::seconds(20));
    let t_10s = fmt(TimeDuration::seconds(10));

    let make_cap = |id: &str, status: &str, ct: Option<&str>, ut: Option<&str>| {
        let mut c = serde_json::json!({
            "id": id,
            "status": status,
            "amount": { "currency_code": "USD", "value": "19.99" },
        });
        if let Some(v) = ct {
            c["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            c["update_time"] = serde_json::json!(v);
        }
        c
    };
    let make_ord = |id: &str,
                    status: &str,
                    ct: Option<&str>,
                    ut: Option<&str>,
                    caps: Vec<serde_json::Value>| {
        let mut o = serde_json::json!({
            "id": id,
            "intent": "CAPTURE",
            "status": status,
            "purchase_units": [{
                "reference_id": "default",
                "amount": { "currency_code": "USD", "value": "19.99" },
                "payments": { "captures": caps }
            }],
        });
        if let Some(v) = ct {
            o["create_time"] = serde_json::json!(v);
        }
        if let Some(v) = ut {
            o["update_time"] = serde_json::json!(v);
        }
        o
    };
    let ok_cap = |body: serde_json::Value| PaypalCaptureScript::Error { status: 201, body };
    let already_captured = || PaypalCaptureScript::Error {
        status: 422,
        body: serde_json::json!({
            "name": "UNPROCESSABLE_ENTITY",
            "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
        }),
    };
    let find = |out: &[crate::probes::ProbeOutcome], claim: &str| {
        out.iter()
            .find(|o| o.processor == ProbeProcessor::Paypal && o.claim == claim)
            .cloned()
            .unwrap_or_else(|| panic!("missing PayPal {claim} in {out:?}"))
    };

    // 2A: All five later-pending response paths (intervening after captured,
    // replayed, second, after_imm, and shared E14 including mixed
    // [PENDING, COMPLETED] / [COMPLETED, PENDING] with omitted payment dates).
    for (tag, pending_phase, mixed_order) in [
        ("f2_path_intervening", "intervening", None),
        ("f2_path_replayed", "replayed", None),
        ("f2_path_second", "second", None),
        ("f2_path_after_imm", "after_imm", None),
        ("f2_path_e14_single_pending", "e14", None),
        ("f2_path_e14_mixed_pc", "e14", Some(false)),
        ("f2_path_e14_mixed_cp", "e14", Some(true)),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r20_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let settled_t20 = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_20s), Some(&t_20s))],
        );
        let pending_caps = match mixed_order {
            None => vec![make_cap("cap_a", "PENDING", None, None)],
            Some(false) => vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_a", "COMPLETED", None, None),
            ],
            Some(true) => vec![
                make_cap("cap_a", "COMPLETED", None, None),
                make_cap("cap_a", "PENDING", None, None),
            ],
        };
        let later_pending_t10 = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            pending_caps,
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((
                200,
                if pending_phase == "intervening" {
                    later_pending_t10.clone()
                } else {
                    settled_t20.clone()
                },
            ));
            if pending_phase == "after_imm" {
                q.push_back((200, later_pending_t10.clone()));
            } else if pending_phase == "e14" {
                q.push_back((200, settled_t20.clone()));
                q.push_back((200, later_pending_t10.clone()));
            }
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(settled_t20.clone()));
            req0.push_back(ok_cap(if pending_phase == "replayed" {
                later_pending_t10.clone()
            } else {
                settled_t20
            }));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(if pending_phase == "second" {
                    ok_cap(later_pending_t10)
                } else {
                    already_captured()
                });
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: (pending_phase == "e14").then_some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
        assert!(
            e17.detail.contains("preceding PENDING order update_time"),
            "{tag}: {}",
            e17.detail
        );
    }

    // 2B: All 4 cross-field combinations of (settled source) x (pending source),
    // including swapped order & payment fields and duplicated/malformed sibling
    // capture on the later pending E14 read.
    struct FieldCombo<'a> {
        tag: &'a str,
        settled_ord_ut: Option<&'a str>,
        settled_cap_ut: Option<&'a str>,
        e14_ord_ut: Option<&'a str>,
        e14_caps: Vec<serde_json::Value>,
        expected_substr: &'a str,
    }
    let field_combos = [
        FieldCombo {
            tag: "settled_cap_vs_pending_ord",
            settled_ord_ut: None,
            settled_cap_ut: Some(t_20s.as_str()),
            e14_ord_ut: Some(t_10s.as_str()),
            e14_caps: vec![make_cap("cap_a", "PENDING", None, None)],
            expected_substr: "preceding PENDING order update_time",
        },
        FieldCombo {
            tag: "settled_ord_vs_pending_cap",
            settled_ord_ut: Some(t_20s.as_str()),
            settled_cap_ut: None,
            e14_ord_ut: None,
            e14_caps: vec![make_cap("cap_a", "PENDING", None, Some(&t_10s))],
            expected_substr: "preceding PENDING capture update_time/create_time",
        },
        FieldCombo {
            tag: "settled_ord_vs_pending_ord",
            settled_ord_ut: Some(t_20s.as_str()),
            settled_cap_ut: None,
            e14_ord_ut: Some(t_10s.as_str()),
            e14_caps: vec![make_cap("cap_a", "PENDING", None, None)],
            expected_substr: "preceding PENDING order update_time",
        },
        FieldCombo {
            tag: "settled_cap_vs_pending_cap",
            settled_ord_ut: None,
            settled_cap_ut: Some(t_20s.as_str()),
            e14_ord_ut: None,
            e14_caps: vec![make_cap("cap_a", "PENDING", None, Some(&t_10s))],
            expected_substr: "preceding PENDING snapshot capture update_time/create_time",
        },
        FieldCombo {
            tag: "settled_cap_vs_pending_dup_sibling_fwd",
            settled_ord_ut: None,
            settled_cap_ut: Some(t_20s.as_str()),
            e14_ord_ut: None,
            e14_caps: vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some("not-a-date")),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_10s)),
            ],
            expected_substr: "preceding PENDING snapshot capture update_time/create_time",
        },
        FieldCombo {
            tag: "settled_cap_vs_pending_dup_sibling_rev",
            settled_ord_ut: None,
            settled_cap_ut: Some(t_20s.as_str()),
            e14_ord_ut: None,
            e14_caps: vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_10s)),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some("not-a-date")),
            ],
            expected_substr: "preceding PENDING snapshot capture update_time/create_time",
        },
    ];
    for FieldCombo {
        tag,
        settled_ord_ut,
        settled_cap_ut,
        e14_ord_ut,
        e14_caps,
        expected_substr,
    } in field_combos
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r20_f2_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let settled = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            settled_ord_ut,
            vec![make_cap("cap_a", "COMPLETED", None, settled_cap_ut)],
        );
        let e14_pending = make_ord(&ord_id, "COMPLETED", Some(&t_8h), e14_ord_ut, e14_caps);
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, settled.clone()));
            q.push_back((200, settled.clone()));
            q.push_back((200, e14_pending));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(settled.clone()));
            req0.push_back(ok_cap(settled));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
        assert!(
            e17.detail.contains("later E14 read") && e17.detail.contains(expected_substr),
            "{tag}: {}",
            e17.detail
        );
    }

    // 2C: All settled statuses observed on poll #1 at T-20s -> later shared
    // E14 showing cap_a PENDING at T-10s -> E17 MUST Fail.
    for settled_status in [
        "COMPLETED",
        "REFUNDED",
        "PARTIALLY_REFUNDED",
        "REVERSED",
        "DECLINED",
        "FAILED",
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let tag = format!("f2_settled_{}", settled_status.to_lowercase());
        let ord_id = format!("pp_r20_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let settled = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", settled_status, None, Some(&t_20s))],
        );
        let e14_pending = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_10s),
            vec![make_cap("cap_a", "PENDING", None, None)],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, settled.clone()));
            if settled_status == "COMPLETED" {
                q.push_back((200, settled.clone()));
            }
            q.push_back((200, e14_pending));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(settled.clone()));
            req0.push_back(ok_cap(settled));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            &tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
        assert!(
            e17.detail.contains("later E14 read")
                && e17.detail.contains("preceding PENDING order update_time"),
            "{tag}: {}",
            e17.detail
        );
    }

    // 2D: Cross-interaction of Finding 1 + Finding 2 (both arrival orders):
    // - Forward chain: poll #1 settles A at T-20s -> second shows A PENDING +
    //   B DECLINED (both undated) -> shared E14 reveals B create_time = T-10s
    //   (with A undated on E14) -> E17 MUST Fail.
    // - Reverse chain: poll #1 settles A at T-20s AND shows B with ct = T-10s
    //   -> shared E14 shows A PENDING + B DECLINED (both undated) -> E17 MUST Fail.
    for use_order_ut in [false, true] {
        // Forward 3-read chain
        {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!(
                "f2_x_f1_fwd_{}",
                if use_order_ut { "ord_ut" } else { "cap_ut" }
            );
            let ord_id = format!("pp_r20_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let settled = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                use_order_ut.then_some(t_20s.as_str()),
                vec![make_cap(
                    "cap_a",
                    "COMPLETED",
                    None,
                    (!use_order_ut).then_some(t_20s.as_str()),
                )],
            );
            let second_pending_b = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![
                    make_cap("cap_a", "PENDING", None, None),
                    make_cap("cap_b", "DECLINED", None, None),
                ],
            );
            let e14_b_ct_only = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![
                    make_cap("cap_a", "COMPLETED", None, None),
                    make_cap("cap_b", "DECLINED", Some(&t_10s), None),
                ],
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, settled.clone()));
                q.push_back((200, e14_b_ct_only));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(settled.clone()));
                req0.push_back(ok_cap(settled));
                by_req
                    .entry(format!("cap-{ord_id}-1"))
                    .or_default()
                    .push_back(ok_cap(second_pending_b));
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e17 = find(&out, "E17");
            assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
            let expected_substr = if use_order_ut {
                "preceding PENDING capture update_time/create_time"
            } else {
                "preceding PENDING snapshot capture update_time/create_time"
            };
            assert!(
                e17.detail.contains("later E14 read") && e17.detail.contains(expected_substr),
                "{tag}: {}",
                e17.detail
            );
        }

        // Reverse chain: captured/poll #1 settles A at T-20s, second reveals
        // B with ct = T-10s (while A is settled), then shared E14 reveals
        // A PENDING + B undated -> E17 MUST Fail.
        {
            let h = dual_harness(NO_AUTO_CAPTURE).await;
            let tag = format!(
                "f2_x_f1_rev_{}",
                if use_order_ut { "ord_ut" } else { "cap_ut" }
            );
            let ord_id = format!("pp_r20_{tag}");
            let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
            let settled_only_a = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                use_order_ut.then_some(t_20s.as_str()),
                vec![make_cap(
                    "cap_a",
                    "COMPLETED",
                    None,
                    (!use_order_ut).then_some(t_20s.as_str()),
                )],
            );
            let second_settled_with_b_ct = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                use_order_ut.then_some(t_20s.as_str()),
                vec![
                    make_cap(
                        "cap_a",
                        "COMPLETED",
                        None,
                        (!use_order_ut).then_some(t_20s.as_str()),
                    ),
                    make_cap("cap_b", "DECLINED", Some(&t_10s), None),
                ],
            );
            let e14_pending_undated_b = make_ord(
                &ord_id,
                "COMPLETED",
                Some(&t_8h),
                None,
                vec![
                    make_cap("cap_a", "PENDING", None, None),
                    make_cap("cap_b", "DECLINED", None, None),
                ],
            );
            {
                let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
                let q = scripts.entry(ord_id.clone()).or_default();
                q.push_back((200, before));
                q.push_back((200, settled_only_a.clone()));
                q.push_back((200, e14_pending_undated_b));
            }
            {
                let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
                let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
                req0.push_back(ok_cap(settled_only_a.clone()));
                req0.push_back(ok_cap(settled_only_a));
                by_req
                    .entry(format!("cap-{ord_id}-1"))
                    .or_default()
                    .push_back(ok_cap(second_settled_with_b_ct));
            }
            let out = run_paypal_probes(
                h.processors.paypal.as_deref().unwrap(),
                &tag,
                &PaypalProbeOptions {
                    approved_order_id: Some(ord_id.clone()),
                    completed_order_id: Some(ord_id),
                    order_ttl_seconds: Some(3 * 3600),
                    now: Some(now),
                    ..PaypalProbeOptions::default()
                },
            )
            .await;
            let e17 = find(&out, "E17");
            assert_eq!(e17.status, ProbeStatus::Failed, "{tag}: {}", e17.detail);
            let expected_substr = if use_order_ut {
                "preceding PENDING capture update_time/create_time"
            } else {
                "preceding PENDING snapshot capture update_time/create_time"
            };
            assert!(
                e17.detail.contains("later E14 read") && e17.detail.contains(expected_substr),
                "{tag}: {}",
                e17.detail
            );
        }
    }

    // 2E: Positive controls — older (T-30s) or equal (T-20s) PENDING snapshot
    // (on shared E14 or exact cached replay) and invalid/future sibling dates
    // on a later PENDING snapshot MUST keep E17 Passed.
    for (tag, e14_ord_ut, e14_caps) in [
        (
            "pos_older_pending_ord_ut",
            Some(t_30s.as_str()),
            vec![make_cap("cap_a", "PENDING", None, None)],
        ),
        (
            "pos_equal_pending_ord_ut",
            Some(t_20s.as_str()),
            vec![make_cap("cap_a", "PENDING", None, None)],
        ),
        (
            "pos_equal_pending_mixed_pc",
            Some(t_20s.as_str()),
            vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_a", "COMPLETED", None, None),
            ],
        ),
        (
            "pos_older_pending_sibling_plus_future",
            None,
            vec![
                make_cap("cap_a", "PENDING", None, None),
                make_cap("cap_b", "DECLINED", Some(&t_30s), Some(&t_future)),
            ],
        ),
    ] {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let ord_id = format!("pp_r20_f2_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let settled = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            None,
            vec![make_cap("cap_a", "COMPLETED", Some(&t_30s), Some(&t_20s))],
        );
        let e14_pending = make_ord(&ord_id, "COMPLETED", Some(&t_8h), e14_ord_ut, e14_caps);
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, settled.clone()));
            q.push_back((200, settled.clone()));
            q.push_back((200, e14_pending));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(settled.clone()));
            req0.push_back(ok_cap(settled));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id.clone()),
                completed_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Passed, "{tag}: {}", e17.detail);
    }

    // 2E-cached: Exact cached replay returning older PENDING snapshot (T-30s)
    // after poll #1 observed COMPLETED (T-20s) MUST keep E17 Passed.
    {
        let h = dual_harness(NO_AUTO_CAPTURE).await;
        let tag = "pos_cached_replay_older_pending";
        let ord_id = format!("pp_r20_f2_{tag}");
        let before = make_ord(&ord_id, "APPROVED", Some(&t_8h), None, vec![]);
        let captured_pending = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_30s),
            vec![make_cap("cap_a", "PENDING", Some(&t_30s), Some(&t_30s))],
        );
        let poll_completed = make_ord(
            &ord_id,
            "COMPLETED",
            Some(&t_8h),
            Some(&t_20s),
            vec![make_cap("cap_a", "COMPLETED", Some(&t_30s), Some(&t_20s))],
        );
        {
            let mut scripts = h.paypal_mock.order_get_scripts.lock().unwrap();
            let q = scripts.entry(ord_id.clone()).or_default();
            q.push_back((200, before));
            q.push_back((200, poll_completed));
        }
        {
            let mut by_req = h.paypal_mock.capture_scripts_by_request_id.lock().unwrap();
            let req0 = by_req.entry(format!("cap-{ord_id}-0")).or_default();
            req0.push_back(ok_cap(captured_pending.clone()));
            req0.push_back(ok_cap(captured_pending));
            by_req
                .entry(format!("cap-{ord_id}-1"))
                .or_default()
                .push_back(already_captured());
        }
        let out = run_paypal_probes(
            h.processors.paypal.as_deref().unwrap(),
            tag,
            &PaypalProbeOptions {
                approved_order_id: Some(ord_id),
                order_ttl_seconds: Some(3 * 3600),
                now: Some(now),
                ..PaypalProbeOptions::default()
            },
        )
        .await;
        let e17 = find(&out, "E17");
        assert_eq!(e17.status, ProbeStatus::Passed, "{tag}: {}", e17.detail);
    }
}
