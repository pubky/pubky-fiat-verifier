//! Handler-level tests: the full router against an in-memory store, mock
//! Stripe and PayPal APIs, and a mock Paykit Server. Signatures are real
//! ed25519 over canonical JSON — exactly what the Lock Server sends. The
//! mock PayPal verification postback really verifies: it recomputes an HMAC
//! over the transmission fields plus a digest of the exact forwarded event
//! bytes, so a tampered body or a wrong signature yields FAILURE.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use time::OffsetDateTime;
use tokio::net::TcpListener;

use crate::gate::{CaptureOutcome, Clock, GateResults, DEFAULT_PAYPAL_ORDER_TTL_SECONDS};
use crate::http::{router, AppState, CheckoutDbGate, RefusalLog, StatusPullCache};
use crate::lock_fetch::{CriterionSource, LockCriterion, LockFetchError};
use crate::paypal::PaypalProcessor;
use crate::proxy::PaykitProxy;
use crate::rate_limit::TokenBucket;
use crate::store::memory::MemoryStore;
use crate::store::{
    CaptureClaim, CaptureTrigger, Correlation, CorrelationState, CorrelationStore, InsertOutcome,
    NewCorrelation, OperatorAuditEntry, ReversalOutcome, SessionObservation, SessionPaid,
    SessionRecord, SessionStatus, StoreError,
};
use crate::stripe::StripeProcessor;
use crate::verification::{ProcessorKind, Processors, PullContext};
use crate::worker::ReversalWatch;

pub(crate) const CREATOR: &str = "pubkytkrq8zmwb8a3m9k15csu3q17qmfgqnp9dskbrg9uq1rydpyxp7qy";
pub(crate) const READER: &str = "pubky7ir1ttte48bcp4zjychjyscicrwi1j34mtt91ptsafdbjmr8g9eo";
pub(crate) const BUNDLE: &str = "000G40R40M30E209185GR38E1W";
pub(crate) const WEBHOOK_SECRET: &str = "whsec_unit_test";
pub(crate) const PAYPAL_WEBHOOK_ID: &str = "WH-UNIT-TEST";
/// Shared secret of the mock verification scheme (stands in for PayPal's
/// cert-based transmission signature, which only PayPal can produce).
const PAYPAL_MOCK_VERIFY_KEY: &str = "paypal_mock_transmission_key";
/// Allowlisted buyer return origins used by the harness.
pub(crate) const ORIGIN_A: &str = "https://shop.pubky.app";
pub(crate) const ORIGIN_B: &str = "https://staging-shop.vercel.app";

/// Controllable clock shared by the router, mocks, and tests.
/// Tracks an offset from wall-clock UTC so both real `tokio::time::sleep`
/// tests and deterministic `advance(...)` jumps work seamlessly.
#[derive(Clone)]
pub(crate) struct TestClock(Arc<Mutex<time::Duration>>);

impl Default for TestClock {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(time::Duration::ZERO)))
    }
}

impl TestClock {
    pub(crate) fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc() + *self.0.lock().unwrap()
    }

    pub(crate) fn advance(&self, by: Duration) {
        let mut guard = self.0.lock().unwrap();
        *guard += time::Duration::try_from(by).expect("duration fits time::Duration");
    }

    pub(crate) fn set_now(&self, target: OffsetDateTime) {
        let mut guard = self.0.lock().unwrap();
        *guard = target - OffsetDateTime::now_utc();
    }
}

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        TestClock::now(self)
    }
}

/// Deterministic frozen clock that stays fixed until explicitly advanced or set.
#[derive(Clone)]
pub(crate) struct FrozenClock(Arc<Mutex<OffsetDateTime>>);

impl FrozenClock {
    pub(crate) fn new(at: OffsetDateTime) -> Self {
        Self(Arc::new(Mutex::new(at)))
    }

    pub(crate) fn advance(&self, by: Duration) {
        let mut guard = self.0.lock().unwrap();
        *guard += time::Duration::try_from(by).expect("duration fits time::Duration");
    }

    pub(crate) fn set_now(&self, target: OffsetDateTime) {
        *self.0.lock().unwrap() = target;
    }
}

impl Clock for FrozenClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

/// Parallel-safe tracing event collector for asserting ALERT/WARN log emissions.
#[derive(Clone, Default)]
pub(crate) struct LogCapture {
    entries: Arc<Mutex<Vec<(tracing::Level, String)>>>,
}

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        self.0.push_str(&format!("{}={value:?}", field.name()));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        self.0.push_str(&format!("{}={value}", field.name()));
    }
}

struct CaptureLayer(Arc<Mutex<Vec<(tracing::Level, String)>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CaptureLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = MessageVisitor(String::new());
        event.record(&mut visitor);
        self.0
            .lock()
            .unwrap()
            .push((*event.metadata().level(), visitor.0));
    }
}

impl LogCapture {
    pub(crate) fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync {
        use tracing_subscriber::layer::SubscriberExt;
        tracing_subscriber::registry().with(CaptureLayer(self.entries.clone()))
    }

    pub(crate) async fn capture<F: std::future::Future>(&self, fut: F) -> F::Output {
        use tracing::instrument::WithSubscriber;
        fut.with_subscriber(self.subscriber()).await
    }

    pub(crate) fn count(&self, level: tracing::Level, needle: &str) -> usize {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .filter(|(lvl, msg)| *lvl == level && msg.contains(needle))
            .count()
    }
}

fn locks_key() -> SigningKey {
    SigningKey::from_bytes(&[9_u8; 32])
}

fn sign(key: &SigningKey, body: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(key.sign(body).to_bytes())
}

fn canonical(value: &Value) -> Vec<u8> {
    serde_json_canonicalizer::to_vec(value).unwrap()
}

struct StaticCriteria(Mutex<std::collections::HashMap<String, LockCriterion>>);

#[async_trait]
impl CriterionSource for StaticCriteria {
    async fn criterion(&self, lock_resource: &str) -> Result<LockCriterion, LockFetchError> {
        self.0
            .lock()
            .unwrap()
            .get(lock_resource)
            .cloned()
            .ok_or(LockFetchError::NotFound)
    }
}

// -- mock Stripe -------------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) enum StripeExpireScript {
    Pass,
    Error(u16, Value),
    /// Expires the session on Stripe first, then returns an error (lost response).
    ExpireThenError(u16, Value),
}

#[derive(Clone, Debug)]
pub(crate) enum StripeCreateScript {
    Pass,
    /// Saves a 500 keyed by Idempotency-Key so retries with the same key replay 500.
    Saved500,
    /// Returns a one-shot HTTP error without saving.
    Error(u16, Value),
}

#[derive(Clone)]
pub(crate) struct AdvancingClock {
    pub(crate) clock: FrozenClock,
    pub(crate) step: Duration,
    pub(crate) only_sessions: Option<std::collections::HashSet<String>>,
}

#[derive(Clone, Default)]
pub(crate) struct MockStripe {
    pub(crate) clock: TestClock,
    /// (idempotency_key, form_body) per create call.
    pub(crate) creates: Arc<Mutex<Vec<(String, String)>>>,
    /// session id -> session object returned by retrieve.
    pub(crate) sessions: Arc<Mutex<HashMap<String, Value>>>,
    pub(crate) charges: Arc<Mutex<HashMap<String, Value>>>,
    /// Explicit PaymentIntent objects overriding the synthetic succeeded default.
    pub(crate) payment_intents: Arc<Mutex<HashMap<String, Value>>>,
    /// When set, PaymentIntent reads answer 503 (processor outage).
    pub(crate) payment_intents_unavailable: Arc<Mutex<bool>>,
    /// Specific PaymentIntent ids that answer 503.
    pub(crate) failing_payment_intents: Arc<Mutex<std::collections::HashSet<String>>>,
    /// Specific PaymentIntent ids that return 200 OK with `latest_charge: null`.
    pub(crate) intents_without_charge: Arc<Mutex<std::collections::HashSet<String>>>,
    /// When set, Checkout Session reads answer 503.
    pub(crate) sessions_unavailable: Arc<Mutex<bool>>,
    pub(crate) counter: Arc<Mutex<u32>>,
    /// Incremented when a create call ARRIVES (before any gate), so tests
    /// can wait for an in-flight mint without sleeps.
    pub(crate) create_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// One-shot gate: when armed, the next create call blocks until the
    /// test releases it (deterministic race windows, no sleeps).
    pub(crate) create_gate: Arc<Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
    /// Scripted create errors (popped in FIFO order).
    pub(crate) create_scripts: Arc<Mutex<VecDeque<StripeCreateScript>>>,
    /// Idempotency keys for which Stripe saved a 500 response (E9).
    pub(crate) saved_500_keys: Arc<Mutex<std::collections::HashSet<String>>>,
    /// Checkout Session retrieve calls received.
    pub(crate) session_reads: Arc<std::sync::atomic::AtomicUsize>,
    /// Session ids retrieved via `GET /v1/checkout/sessions/:id`.
    pub(crate) session_read_ids: Arc<Mutex<Vec<String>>>,
    /// Optional deterministic clock advanced on every session retrieve to
    /// simulate slow processor pulls without sleeps.
    pub(crate) session_read_clock: Arc<Mutex<Option<AdvancingClock>>>,
    /// One-shot gate on `GET /v1/checkout/sessions/:id` (for deterministic in-flight pull tests).
    pub(crate) session_read_gate: Arc<Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
    /// Session IDs sent to `POST /v1/checkout/sessions/:id/expire`.
    pub(crate) expire_calls: Arc<Mutex<Vec<String>>>,
    /// Incremented when an expire call ARRIVES (before any gate).
    pub(crate) expire_arrived: Arc<std::sync::atomic::AtomicUsize>,
    /// One-shot gate for `expire`.
    pub(crate) expire_gate: Arc<Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
    /// Scripted expire errors (popped in FIFO order).
    pub(crate) expire_scripts: Arc<Mutex<VecDeque<StripeExpireScript>>>,
    /// When set, the next session created carries no `expires_at`.
    pub(crate) omit_next_expires_at: Arc<Mutex<bool>>,
    /// When set, created sessions omit `payment_method_types` (for E4 Skip tests).
    pub(crate) omit_payment_method_types: Arc<Mutex<bool>>,
    /// When set, `POST /v1/payment_intents/:id/cancel` succeeds instead of refusing with 400 (for E2 Fail tests).
    pub(crate) allow_pi_cancel: Arc<Mutex<bool>>,
    /// One-shot scripted error for `POST /v1/payment_intents/:id/cancel` (e.g. HTTP 429 / 401).
    pub(crate) cancel_pi_error: Arc<Mutex<Option<(u16, Value)>>>,
}

impl MockStripe {
    /// Marking a session paid also creates its PaymentIntent (`pi_<session>`)
    /// and succeeded charge (`ch_<session>`), as Stripe does.
    pub(crate) fn set_payment_status(&self, session_id: &str, payment_status: &str) {
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions.get_mut(session_id).unwrap();
        session["payment_status"] = json!(payment_status);
        if payment_status == "paid" {
            session["status"] = json!("complete");
            session["payment_intent"] = json!(format!("pi_{session_id}"));
            let charge_id = format!("ch_{session_id}");
            self.charges.lock().unwrap().insert(
                charge_id.clone(),
                json!({
                    "id": charge_id,
                    "object": "charge",
                    "status": "succeeded",
                    "amount": session["amount_total"].clone(),
                    "amount_refunded": 0,
                    "refunded": false,
                    "disputed": false,
                    "payment_intent": format!("pi_{session_id}"),
                }),
            );
        }
    }

    /// Sets a session's lifecycle `status` (`open`, `complete`, `expired`).
    pub(crate) fn set_session_status(&self, session_id: &str, status: &str) {
        self.sessions.lock().unwrap().get_mut(session_id).unwrap()["status"] = json!(status);
    }

    /// Sets a session `complete` + `unpaid` with an explicit PaymentIntent state (E12 / C2).
    pub(crate) fn set_complete_unpaid_pi(
        &self,
        session_id: &str,
        pi_status: &str,
        last_payment_error: Option<Value>,
    ) {
        let pi_id = format!("pi_{session_id}");
        {
            let mut sessions = self.sessions.lock().unwrap();
            let session = sessions.get_mut(session_id).unwrap();
            session["status"] = json!("complete");
            session["payment_status"] = json!("unpaid");
            session["payment_intent"] = json!(pi_id);
        }
        let mut pi = json!({
            "id": pi_id,
            "object": "payment_intent",
            "status": pi_status,
            "latest_charge": Value::Null,
        });
        if let Some(err) = last_payment_error {
            pi["last_payment_error"] = err;
        }
        self.payment_intents.lock().unwrap().insert(pi_id, pi);
    }

    /// Sets a session `complete` + `unpaid` with explicit PaymentIntent status
    /// and optional expanded `latest_charge` status.
    pub(crate) fn set_complete_unpaid_pi_with_charge(
        &self,
        session_id: &str,
        pi_status: &str,
        last_payment_error: Option<Value>,
        charge_status: Option<&str>,
    ) {
        let pi_id = format!("pi_{session_id}");
        let amount = {
            let mut sessions = self.sessions.lock().unwrap();
            let session = sessions.get_mut(session_id).unwrap();
            session["status"] = json!("complete");
            session["payment_status"] = json!("unpaid");
            session["payment_intent"] = json!(pi_id);
            session["amount_total"].clone()
        };
        let latest_charge = if let Some(status) = charge_status {
            let cid = format!("ch_{session_id}");
            let charge = json!({
                "id": cid,
                "object": "charge",
                "status": status,
                "amount": amount,
                "amount_refunded": 0,
                "refunded": false,
                "disputed": false,
                "payment_intent": pi_id,
            });
            self.charges.lock().unwrap().insert(cid, charge.clone());
            charge
        } else {
            Value::Null
        };
        let mut pi = json!({
            "id": pi_id,
            "object": "payment_intent",
            "status": pi_status,
            "latest_charge": latest_charge,
        });
        if let Some(err) = last_payment_error {
            pi["last_payment_error"] = err;
        }
        self.payment_intents.lock().unwrap().insert(pi_id, pi);
    }

    /// A refund of `amount` minor units against the session's charge. The
    /// session itself keeps `payment_status: paid`, exactly like Stripe.
    pub(crate) fn refund(&self, session_id: &str, amount: i64) {
        let mut charges = self.charges.lock().unwrap();
        let charge = charges.get_mut(&format!("ch_{session_id}")).unwrap();
        let refunded = charge["amount_refunded"].as_i64().unwrap() + amount;
        charge["amount_refunded"] = json!(refunded);
        charge["refunded"] = json!(Some(refunded) == charge["amount"].as_i64());
    }

    /// A dispute (chargeback) against the session's charge; returns the
    /// dispute object Stripe would put in a `charge.dispute.created` event.
    pub(crate) fn dispute(&self, session_id: &str) -> Value {
        let charge_id = format!("ch_{session_id}");
        self.charges.lock().unwrap().get_mut(&charge_id).unwrap()["disputed"] = json!(true);
        json!({
            "id": format!("dp_{session_id}"),
            "object": "dispute",
            "charge": charge_id,
            "payment_intent": format!("pi_{session_id}"),
            "status": "needs_response",
        })
    }

    pub(crate) fn set_expires_at(&self, session_id: &str, expires_at: i64) {
        self.sessions.lock().unwrap().get_mut(session_id).unwrap()["expires_at"] =
            json!(expires_at);
    }

    pub(crate) fn fail_payment_intent_reads(&self, fail: bool) {
        *self.payment_intents_unavailable.lock().unwrap() = fail;
    }

    pub(crate) fn fail_session_reads(&self, fail: bool) {
        *self.sessions_unavailable.lock().unwrap() = fail;
    }
}

async fn mock_create_session(
    State(mock): State<MockStripe>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    mock.create_calls
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let gate = mock.create_gate.lock().unwrap().take();
    if let Some(gate) = gate {
        let _ = gate.await;
    }
    let idempotency = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    if mock.saved_500_keys.lock().unwrap().contains(&idempotency) {
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": {"type": "api_error", "message": "replayed saved 500"}})),
        )
            .into_response();
    }
    if let Some(script) = mock.create_scripts.lock().unwrap().pop_front() {
        match script {
            StripeCreateScript::Pass => {}
            StripeCreateScript::Saved500 => {
                mock.saved_500_keys.lock().unwrap().insert(idempotency);
                return (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": {"type": "api_error", "message": "saved 500"}})),
                )
                    .into_response();
            }
            StripeCreateScript::Error(status, body) => {
                return (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    Json(body),
                )
                    .into_response();
            }
        }
    }
    let form = String::from_utf8(body.to_vec()).unwrap();
    let mut creates = mock.creates.lock().unwrap();
    // Stripe idempotency: hold `creates` across check-and-insert so concurrent
    // same-key requests (e.g. E9 probe) never race to mint two sessions.
    for (index, (key, first_form)) in creates.iter().enumerate() {
        if *key == idempotency {
            if *first_form != form {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    Json(json!({"error": {
                        "type": "idempotency_error",
                        "message": "Keys for idempotent requests can only be used with the same parameters they were first used with.",
                    }})),
                )
                    .into_response();
            }
            let id = format!("cs_test_{}", index + 1);
            let session = mock.sessions.lock().unwrap().get(&id).cloned().unwrap();
            return Json(session).into_response();
        }
    }
    let mut counter = mock.counter.lock().unwrap();
    *counter += 1;
    let id = format!("cs_test_{}", *counter);
    let amount: i64 = form
        .split('&')
        .find_map(|pair| pair.strip_prefix("line_items%5B0%5D%5Bprice_data%5D%5Bunit_amount%5D="))
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut session = json!({
        "id": id,
        "object": "checkout.session",
        "url": format!("https://checkout.stripe.test/c/pay/{id}"),
        "status": "open",
        "payment_status": "unpaid",
        "payment_method_types": ["card"],
        "amount_total": amount,
        "currency": "usd",
        "expires_at": mock.clock.now().unix_timestamp() + 86_400,
        "client_reference_id": format!("{CREATOR}_{BUNDLE}"),
        "livemode": false
    });
    if *mock.omit_payment_method_types.lock().unwrap() {
        session["payment_method_types"] = json!([]);
    }
    if std::mem::take(&mut *mock.omit_next_expires_at.lock().unwrap()) {
        session.as_object_mut().unwrap().remove("expires_at");
    }
    mock.sessions
        .lock()
        .unwrap()
        .insert(id.clone(), session.clone());
    creates.push((idempotency, form));
    Json(session).into_response()
}

async fn mock_expire_session(
    State(mock): State<MockStripe>,
    Path(id): Path<String>,
) -> axum::response::Response {
    mock.expire_arrived
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let gate = mock.expire_gate.lock().unwrap().take();
    if let Some(gate) = gate {
        let _ = gate.await;
    }
    mock.expire_calls.lock().unwrap().push(id.clone());
    if let Some(script) = mock.expire_scripts.lock().unwrap().pop_front() {
        match script {
            StripeExpireScript::Pass => {}
            StripeExpireScript::Error(status, body) => {
                return (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    Json(body),
                )
                    .into_response();
            }
            StripeExpireScript::ExpireThenError(status, body) => {
                if let Some(session) = mock.sessions.lock().unwrap().get_mut(&id) {
                    if session["status"] == json!("open") {
                        session["status"] = json!("expired");
                    }
                }
                return (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    Json(body),
                )
                    .into_response();
            }
        }
    }
    let mut sessions = mock.sessions.lock().unwrap();
    let Some(session) = sessions.get_mut(&id) else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(json!({"error": {"type": "invalid_request_error"}})),
        )
            .into_response();
    };
    if session["status"] != json!("open") {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({"error": {
                "type": "invalid_request_error",
                "message": "This Checkout Session is no longer open."
            }})),
        )
            .into_response();
    }
    session["status"] = json!("expired");
    Json(session.clone()).into_response()
}

async fn mock_get_session(
    State(mock): State<MockStripe>,
    Path(id): Path<String>,
) -> axum::response::Response {
    mock.session_reads
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    mock.session_read_ids.lock().unwrap().push(id.clone());
    if let Some(adv) = mock.session_read_clock.lock().unwrap().clone() {
        if adv
            .only_sessions
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&id))
        {
            adv.clock.advance(adv.step);
        }
    }
    let gate = mock.session_read_gate.lock().unwrap().take();
    if let Some(gate) = gate {
        let _ = gate.await;
    }
    if *mock.sessions_unavailable.lock().unwrap() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": {"type": "api_error"}})),
        )
            .into_response();
    }
    match mock.sessions.lock().unwrap().get(&id) {
        Some(session) => Json(session.clone()).into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(json!({"error": {"type": "invalid_request_error"}})),
        )
            .into_response(),
    }
}

/// `GET /v1/payment_intents/:id`. Like Stripe, `latest_charge` is only the
/// charge id unless the request asks for `expand[]=latest_charge`.
async fn mock_get_payment_intent(
    State(mock): State<MockStripe>,
    Path(id): Path<String>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> axum::response::Response {
    if *mock.payment_intents_unavailable.lock().unwrap()
        || mock.failing_payment_intents.lock().unwrap().contains(&id)
    {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": {"type": "api_error"}})),
        )
            .into_response();
    }
    if mock.intents_without_charge.lock().unwrap().contains(&id) {
        return Json(json!({
            "id": id,
            "object": "payment_intent",
            "status": "processing",
            "latest_charge": null,
        }))
        .into_response();
    }
    if let Some(pi) = mock.payment_intents.lock().unwrap().get(&id).cloned() {
        return Json(pi).into_response();
    }
    let Some(session_id) = id.strip_prefix("pi_") else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(json!({"error": {"type": "invalid_request_error"}})),
        )
            .into_response();
    };
    let charge_id = format!("ch_{session_id}");
    let Some(charge) = mock.charges.lock().unwrap().get(&charge_id).cloned() else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            Json(json!({"error": {"type": "invalid_request_error"}})),
        )
            .into_response();
    };
    let expanded = query
        .unwrap_or_default()
        .split('&')
        .any(|pair| pair == "expand%5B%5D=latest_charge" || pair == "expand[]=latest_charge");
    Json(json!({
        "id": id,
        "object": "payment_intent",
        "status": "succeeded",
        "latest_charge": if expanded { charge } else { json!(charge_id) },
    }))
    .into_response()
}

async fn mock_cancel_payment_intent(
    State(mock): State<MockStripe>,
    Path(id): Path<String>,
) -> axum::response::Response {
    if *mock.payment_intents_unavailable.lock().unwrap() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": {"type": "api_error"}})),
        )
            .into_response();
    }
    if let Some((status, err_body)) = mock.cancel_pi_error.lock().unwrap().take() {
        return (
            axum::http::StatusCode::from_u16(status).unwrap(),
            Json(err_body),
        )
            .into_response();
    }
    if *mock.allow_pi_cancel.lock().unwrap() {
        return Json(json!({
            "id": id,
            "object": "payment_intent",
            "status": "canceled",
        }))
        .into_response();
    }
    (
        axum::http::StatusCode::BAD_REQUEST,
        Json(json!({"error": {
            "type": "invalid_request_error",
            "message": "You cannot cancel a PaymentIntent created by Checkout."
        }})),
    )
        .into_response()
}

async fn mock_get_charge(
    State(mock): State<MockStripe>,
    Path(id): Path<String>,
) -> axum::response::Response {
    match mock.charges.lock().unwrap().get(&id) {
        Some(charge) => Json(charge.clone()).into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(json!({"error": {"type": "invalid_request_error"}})),
        )
            .into_response(),
    }
}

// -- mock PayPal ---------------------------------------------------------------

/// The mock transmission signature: HMAC-SHA256 over
/// `{transmission_id}|{transmission_time}|{webhook_id}|{sha256(event_bytes)}`.
/// The verify endpoint recomputes it from the postback's own fields and the
/// exact forwarded `webhook_event` bytes, so tampering is really detected.
pub(crate) fn paypal_mock_signature(
    transmission_id: &str,
    transmission_time: &str,
    webhook_id: &str,
    event_bytes: &[u8],
) -> String {
    use sha2::Digest;
    let digest = hex::encode(Sha256::digest(event_bytes));
    let mut mac = Hmac::<Sha256>::new_from_slice(PAYPAL_MOCK_VERIFY_KEY.as_bytes()).unwrap();
    mac.update(format!("{transmission_id}|{transmission_time}|{webhook_id}|{digest}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[derive(Clone, Debug)]
pub(crate) enum PaypalCaptureScript {
    /// Return an HTTP error without mutating the order.
    Error { status: u16, body: Value },
    /// Mutate the order's `status` (e.g. to `PAYER_ACTION_REQUIRED`) and return
    /// an HTTP error so the Step 2 immediate reread observes the new status.
    ErrorAndSetStatus {
        status: u16,
        body: Value,
        new_order_status: String,
    },
    /// Create a capture on the order (status e.g. COMPLETED/PENDING/DECLINED),
    /// optionally lagging GET /orders, then return an error (lost response).
    CaptureThenError {
        capture_status: String,
        capture_id: Option<String>,
        error_status: u16,
        error_body: Value,
        delayed_read: bool,
    },
    /// Succeed with a capture in the specified status (and optional read lag).
    CaptureWithStatus {
        order_status: String,
        capture_status: String,
        capture_id: Option<String>,
        delayed_read: bool,
        with_dispute: bool,
    },
    /// Sleep `Duration` before running normal capture (for deadline tests).
    Delay(Duration),
}

type ScriptedHttpResponse = (u16, Value);
type ScriptedRawHttpResponse = (u16, String);
pub(crate) type DisputeListHook = Box<dyn FnOnce(&MockPaypal) + Send>;

#[derive(Clone, Default)]
pub(crate) struct MockPaypal {
    pub(crate) clock: TestClock,
    /// (paypal_request_id, body) per create-order call.
    pub(crate) creates: Arc<Mutex<Vec<(String, String)>>>,
    /// order id -> order object returned by retrieve.
    pub(crate) orders: Arc<Mutex<HashMap<String, Value>>>,
    /// Optional stale view returned by `GET /v2/checkout/orders/:id` to simulate read lag.
    pub(crate) delayed_orders: Arc<Mutex<HashMap<String, Value>>>,
    /// Per-order scripted error for `GET /v2/checkout/orders/:id`.
    pub(crate) order_get_errors: Arc<Mutex<HashMap<String, ScriptedHttpResponse>>>,
    /// Per-order FIFO scripted responses for `GET /v2/checkout/orders/:id`.
    pub(crate) order_get_scripts: Arc<Mutex<HashMap<String, VecDeque<ScriptedHttpResponse>>>>,
    /// Per-order FIFO scripted raw text responses for `GET /v2/checkout/orders/:id`
    /// (consulted before `order_get_scripts` so tests can inject malformed 2xx JSON).
    pub(crate) order_get_raw_scripts:
        Arc<Mutex<HashMap<String, VecDeque<ScriptedRawHttpResponse>>>>,
    /// When set, all `GET /v2/checkout/orders/:id` answer 503.
    pub(crate) orders_unavailable: Arc<Mutex<bool>>,
    /// Count of `GET /v2/checkout/orders/:id` calls.
    pub(crate) order_reads: Arc<std::sync::atomic::AtomicUsize>,
    /// Order ids requested via `GET /v2/checkout/orders/:id`.
    pub(crate) get_order_calls: Arc<Mutex<Vec<String>>>,
    /// One-shot gate on `GET /v2/checkout/orders/:id` (for deterministic in-flight pull tests).
    pub(crate) order_read_gate: Arc<Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
    /// One-shot hook fired when `GET /v1/customer/disputes` runs, allowing
    /// tests to advance a simulated clock and mutate capture state mid-pull.
    pub(crate) on_next_dispute_list: Arc<Mutex<Option<DisputeListHook>>>,
    /// When set, `POST /v1/oauth2/token` answers 503.
    pub(crate) token_unavailable: Arc<Mutex<bool>>,
    /// capture id -> capture object (GET /v2/payments/captures/:id).
    pub(crate) captures: Arc<Mutex<HashMap<String, Value>>>,
    /// dispute id -> dispute object (GET /v1/customer/disputes/:id).
    pub(crate) disputes: Arc<Mutex<HashMap<String, Value>>>,
    /// When set, the dispute list answers 503 (processor outage).
    pub(crate) disputes_unavailable: Arc<Mutex<bool>>,
    pub(crate) capture_calls: Arc<Mutex<u32>>,
    /// `(order_id, paypal_request_id)` recorded on every capture call.
    pub(crate) capture_requests: Arc<Mutex<Vec<(String, String)>>>,
    /// Saved capture responses keyed by `PayPal-Request-Id` (cleared by `expire_capture_request_ids`).
    pub(crate) capture_idempotency: Arc<Mutex<HashMap<String, (u16, Value)>>>,
    /// Incremented when a capture call ARRIVES (before any gate).
    pub(crate) capture_arrived: Arc<std::sync::atomic::AtomicUsize>,
    /// One-shot gate for `POST /v2/checkout/orders/:id/capture`.
    pub(crate) capture_gate: Arc<Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
    /// Scripted capture behaviors (FIFO).
    pub(crate) capture_scripts: Arc<Mutex<VecDeque<PaypalCaptureScript>>>,
    /// Scripted capture behaviors keyed by `PayPal-Request-Id` (FIFO per key,
    /// consulted before `capture_idempotency` so tests can script mutated same-key
    /// replays without affecting other request IDs).
    pub(crate) capture_scripts_by_request_id:
        Arc<Mutex<HashMap<String, VecDeque<PaypalCaptureScript>>>>,
    /// Scripted create-order error (FIFO).
    pub(crate) create_errors: Arc<Mutex<VecDeque<(u16, Value)>>>,
    /// Scripted create-order error keyed by 1-indexed `create_calls` number.
    pub(crate) create_error_on_call: Arc<Mutex<HashMap<usize, (u16, Value)>>>,
    pub(crate) counter: Arc<Mutex<u32>>,
    /// Incremented when a create-order call ARRIVES (before any gate).
    pub(crate) create_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// One-shot gate: when armed, the next create-order call blocks until
    /// the test releases it (deterministic race windows, no sleeps).
    pub(crate) create_gate: Arc<Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
    /// When set, the next order created carries no `create_time`.
    pub(crate) omit_next_create_time: Arc<Mutex<bool>>,
    /// Seconds added to the next created order's `create_time` (a
    /// processor clock ahead of ours).
    pub(crate) next_create_time_ahead: Arc<Mutex<i64>>,
    /// When set, `create_gate` waits for the next call that creates an
    /// order and lets request-id replays through.
    pub(crate) create_gate_skips_replays: Arc<Mutex<bool>>,
}

impl MockPaypal {
    /// Moves an order's `create_time` `by` into the past.
    pub(crate) fn backdate(&self, order_id: &str, by: Duration) {
        let mut orders = self.orders.lock().unwrap();
        let order = orders.get_mut(order_id).unwrap();
        let created = OffsetDateTime::parse(
            order["create_time"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        order["create_time"] = json!((created - by)
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap());
    }

    pub(crate) fn created_at(&self, order_id: &str) -> i64 {
        OffsetDateTime::parse(
            self.orders.lock().unwrap()[order_id]["create_time"]
                .as_str()
                .unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
        .unix_timestamp()
    }

    pub(crate) fn approve(&self, order_id: &str) {
        let mut orders = self.orders.lock().unwrap();
        orders.get_mut(order_id).unwrap()["status"] = json!("APPROVED");
    }

    pub(crate) fn set_order_status(&self, order_id: &str, status: &str) {
        self.orders.lock().unwrap().get_mut(order_id).unwrap()["status"] = json!(status);
    }

    pub(crate) fn delete_order(&self, order_id: &str) {
        self.orders.lock().unwrap().remove(order_id);
        self.delayed_orders.lock().unwrap().remove(order_id);
    }

    pub(crate) fn reveal_order(&self, order_id: &str) {
        self.delayed_orders.lock().unwrap().remove(order_id);
    }

    pub(crate) fn expire_capture_request_ids(&self) {
        self.capture_idempotency.lock().unwrap().clear();
    }

    /// Appends a capture directly onto an order (and into `captures`).
    pub(crate) fn push_capture(
        &self,
        order_id: &str,
        capture_id: &str,
        status: &str,
        order_status: Option<&str>,
    ) {
        let capture = {
            let mut orders = self.orders.lock().unwrap();
            let order = orders.get_mut(order_id).unwrap();
            if let Some(os) = order_status {
                order["status"] = json!(os);
            }
            let capture = json!({
                "id": capture_id,
                "status": status,
                "amount": order["purchase_units"][0]["amount"].clone(),
                "custom_id": order["purchase_units"][0]["custom_id"].clone(),
            });
            let captures_arr = order["purchase_units"][0]
                .as_object_mut()
                .unwrap()
                .entry("payments")
                .or_insert_with(|| json!({"captures": []}))
                .as_object_mut()
                .unwrap()
                .entry("captures")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .unwrap();
            captures_arr.push(capture.clone());
            capture
        };
        self.captures
            .lock()
            .unwrap()
            .insert(capture_id.to_owned(), capture);
    }

    /// Simulates PayPal's auto-capture (ORDER_COMPLETE_ON_PAYMENT_APPROVAL):
    /// the order jumps straight to COMPLETED with a COMPLETED capture.
    pub(crate) fn complete(&self, order_id: &str) {
        let capture = {
            let mut orders = self.orders.lock().unwrap();
            let order = orders.get_mut(order_id).unwrap();
            order["status"] = json!("COMPLETED");
            let capture = json!({
                "id": format!("ppcap_{order_id}"),
                "status": "COMPLETED",
                "amount": order["purchase_units"][0]["amount"].clone(),
                "custom_id": order["purchase_units"][0]["custom_id"].clone(),
            });
            order["purchase_units"][0]["payments"] = json!({"captures": [capture.clone()]});
            capture
        };
        self.captures
            .lock()
            .unwrap()
            .insert(capture["id"].as_str().unwrap().to_owned(), capture);
    }

    pub(crate) fn set_capture_amount(&self, order_id: &str, value: &str) {
        let capture_id = format!("ppcap_{order_id}");
        {
            let mut orders = self.orders.lock().unwrap();
            let order = orders.get_mut(order_id).unwrap();
            order["purchase_units"][0]["payments"]["captures"][0]["amount"]["value"] = json!(value);
        }
        let mut captures = self.captures.lock().unwrap();
        captures.get_mut(&capture_id).unwrap()["amount"]["value"] = json!(value);
    }

    /// Changes the capture's status everywhere PayPal reports it: the
    /// standalone capture and the copy embedded in the order.
    pub(crate) fn set_capture_status(&self, order_id: &str, status: &str) {
        self.set_named_capture_status(order_id, &format!("ppcap_{order_id}"), status);
    }

    pub(crate) fn set_named_capture_status(&self, order_id: &str, capture_id: &str, status: &str) {
        if let Some(order) = self.orders.lock().unwrap().get_mut(order_id) {
            if let Some(arr) = order["purchase_units"][0]["payments"]["captures"].as_array_mut() {
                for cap in arr {
                    if cap["id"] == json!(capture_id) {
                        cap["status"] = json!(status);
                    }
                }
            }
        }
        if let Some(cap) = self.captures.lock().unwrap().get_mut(capture_id) {
            cap["status"] = json!(status);
        }
    }

    pub(crate) fn set_dispute(&self, dispute_id: &str, capture_id: &str) {
        self.disputes.lock().unwrap().insert(
            dispute_id.to_owned(),
            json!({
                "dispute_id": dispute_id,
                "status": "OPEN",
                "disputed_transactions": [{"seller_transaction_id": capture_id}],
            }),
        );
    }
}

async fn mock_paypal_token(State(mock): State<MockPaypal>) -> axum::response::Response {
    if *mock.token_unavailable.lock().unwrap() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "temporarily_unavailable"})),
        )
            .into_response();
    }
    Json(json!({
        "access_token": "mock_paypal_token",
        "token_type": "Bearer",
        "expires_in": 3600,
    }))
    .into_response()
}

async fn mock_paypal_create_order(
    State(mock): State<MockPaypal>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let call_num = mock
        .create_calls
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    let request_id = headers
        .get("paypal-request-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let replay = mock
        .creates
        .lock()
        .unwrap()
        .iter()
        .any(|(key, _)| *key == request_id);
    if !(replay && *mock.create_gate_skips_replays.lock().unwrap()) {
        let gate = mock.create_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            let _ = gate.await;
        }
    }
    if let Some((status, err_body)) = mock.create_error_on_call.lock().unwrap().remove(&call_num) {
        return (
            axum::http::StatusCode::from_u16(status).unwrap(),
            Json(err_body),
        )
            .into_response();
    }
    if let Some((status, err_body)) = mock.create_errors.lock().unwrap().pop_front() {
        return (
            axum::http::StatusCode::from_u16(status).unwrap(),
            Json(err_body),
        )
            .into_response();
    }
    let body_text = String::from_utf8(body.to_vec()).unwrap();
    let mut creates = mock.creates.lock().unwrap();
    // PayPal-Request-Id idempotency: hold `creates` across check-and-insert so
    // concurrent same-id requests (e.g. E9 probe) never race to mint two orders.
    for (index, (key, _)) in creates.iter().enumerate() {
        if *key == request_id {
            let id = format!("pporder_{}", index + 1);
            let order = mock.orders.lock().unwrap().get(&id).cloned().unwrap();
            return Json(order).into_response();
        }
    }
    let parsed: Value = serde_json::from_str(&body_text).unwrap();
    let mut counter = mock.counter.lock().unwrap();
    *counter += 1;
    let id = format!("pporder_{}", *counter);
    let mut order = json!({
        "id": id,
        "status": "CREATED",
        "intent": parsed["intent"],
        "processing_instruction": parsed["processing_instruction"],
        "payment_source": parsed["payment_source"],
        "create_time": (mock.clock.now()
            + time::Duration::seconds(std::mem::take(
                &mut *mock.next_create_time_ahead.lock().unwrap()
            )))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
        "purchase_units": [{
            "custom_id": parsed["purchase_units"][0]["custom_id"],
            "amount": parsed["purchase_units"][0]["amount"],
        }],
        "links": [
            {"rel": "self",
             "href": format!("https://api.sandbox.paypal.test/v2/checkout/orders/{id}")},
            {"rel": "payer-action",
             "href": format!("https://sandbox.paypal.test/checkoutnow?token={id}")}
        ]
    });
    if std::mem::take(&mut *mock.omit_next_create_time.lock().unwrap()) {
        order.as_object_mut().unwrap().remove("create_time");
    }
    mock.orders
        .lock()
        .unwrap()
        .insert(id.clone(), order.clone());
    creates.push((request_id, body_text));
    Json(order).into_response()
}

async fn mock_paypal_get_order(
    State(mock): State<MockPaypal>,
    Path(id): Path<String>,
) -> axum::response::Response {
    mock.order_reads
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    mock.get_order_calls.lock().unwrap().push(id.clone());
    let gate = mock.order_read_gate.lock().unwrap().take();
    if let Some(gate) = gate {
        let _ = gate.await;
    }
    if *mock.orders_unavailable.lock().unwrap() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"name": "INTERNAL_SERVICE_ERROR"})),
        )
            .into_response();
    }
    if let Some((status, body)) = mock.order_get_errors.lock().unwrap().get(&id).cloned() {
        return (
            axum::http::StatusCode::from_u16(status).unwrap(),
            Json(body),
        )
            .into_response();
    }
    if let Some((status, raw_body)) = mock
        .order_get_raw_scripts
        .lock()
        .unwrap()
        .get_mut(&id)
        .and_then(VecDeque::pop_front)
    {
        return (axum::http::StatusCode::from_u16(status).unwrap(), raw_body).into_response();
    }
    if let Some((status, body)) = mock
        .order_get_scripts
        .lock()
        .unwrap()
        .get_mut(&id)
        .and_then(VecDeque::pop_front)
    {
        return (
            axum::http::StatusCode::from_u16(status).unwrap(),
            Json(body),
        )
            .into_response();
    }
    if let Some(delayed) = mock.delayed_orders.lock().unwrap().get(&id).cloned() {
        return Json(delayed).into_response();
    }
    match mock.orders.lock().unwrap().get(&id) {
        Some(order) => Json(order.clone()).into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(json!({"name": "RESOURCE_NOT_FOUND"})),
        )
            .into_response(),
    }
}

async fn mock_paypal_capture_order(
    State(mock): State<MockPaypal>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> axum::response::Response {
    mock.capture_arrived
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let gate = mock.capture_gate.lock().unwrap().take();
    if let Some(gate) = gate {
        let _ = gate.await;
    }
    let request_id = headers
        .get("paypal-request-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    mock.capture_requests
        .lock()
        .unwrap()
        .push((id.clone(), request_id.clone()));

    let keyed_script = if !request_id.is_empty() {
        mock.capture_scripts_by_request_id
            .lock()
            .unwrap()
            .get_mut(&request_id)
            .and_then(VecDeque::pop_front)
    } else {
        None
    };

    if keyed_script.is_none() && !request_id.is_empty() {
        if let Some((status, body)) = mock
            .capture_idempotency
            .lock()
            .unwrap()
            .get(&request_id)
            .cloned()
        {
            return (
                axum::http::StatusCode::from_u16(status).unwrap(),
                Json(body),
            )
                .into_response();
        }
    }

    let script = keyed_script.or_else(|| mock.capture_scripts.lock().unwrap().pop_front());
    if let Some(PaypalCaptureScript::Delay(dur)) = script {
        tokio::time::sleep(dur).await;
    } else if let Some(script) = script {
        match script {
            PaypalCaptureScript::Error { status, body } => {
                *mock.capture_calls.lock().unwrap() += 1;
                return (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    Json(body),
                )
                    .into_response();
            }
            PaypalCaptureScript::ErrorAndSetStatus {
                status,
                body,
                new_order_status,
            } => {
                *mock.capture_calls.lock().unwrap() += 1;
                mock.set_order_status(&id, &new_order_status);
                return (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    Json(body),
                )
                    .into_response();
            }
            PaypalCaptureScript::CaptureThenError {
                capture_status,
                capture_id,
                error_status,
                error_body,
                delayed_read,
            } => {
                *mock.capture_calls.lock().unwrap() += 1;
                let cap_id = capture_id.unwrap_or_else(|| format!("ppcap_{id}"));
                let stale = mock.orders.lock().unwrap().get(&id).cloned();
                if delayed_read {
                    if let Some(stale) = stale {
                        mock.delayed_orders
                            .lock()
                            .unwrap()
                            .insert(id.clone(), stale);
                    }
                }
                let os = if capture_status == "COMPLETED" || capture_status == "PENDING" {
                    Some("COMPLETED")
                } else {
                    None
                };
                mock.push_capture(&id, &cap_id, &capture_status, os);
                return (
                    axum::http::StatusCode::from_u16(error_status).unwrap(),
                    Json(error_body),
                )
                    .into_response();
            }
            PaypalCaptureScript::CaptureWithStatus {
                order_status,
                capture_status,
                capture_id,
                delayed_read,
                with_dispute,
            } => {
                *mock.capture_calls.lock().unwrap() += 1;
                let cap_id = capture_id.unwrap_or_else(|| format!("ppcap_{id}"));
                let stale = mock.orders.lock().unwrap().get(&id).cloned();
                if delayed_read {
                    if let Some(stale) = stale {
                        mock.delayed_orders
                            .lock()
                            .unwrap()
                            .insert(id.clone(), stale);
                    }
                }
                mock.push_capture(&id, &cap_id, &capture_status, Some(&order_status));
                if with_dispute {
                    mock.set_dispute(&format!("PP-D-{cap_id}"), &cap_id);
                }
                let resp = mock.orders.lock().unwrap().get(&id).cloned().unwrap();
                if !request_id.is_empty() {
                    mock.capture_idempotency
                        .lock()
                        .unwrap()
                        .insert(request_id, (200, resp.clone()));
                }
                return Json(resp).into_response();
            }
            PaypalCaptureScript::Delay(_) => unreachable!(),
        }
    }

    let capture = {
        let mut orders = mock.orders.lock().unwrap();
        let Some(order) = orders.get_mut(&id) else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({"name": "RESOURCE_NOT_FOUND"})),
            )
                .into_response();
        };
        if order["status"] == json!("COMPLETED") {
            return (
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "name": "UNPROCESSABLE_ENTITY",
                    "details": [{"issue": "ORDER_ALREADY_CAPTURED"}]
                })),
            )
                .into_response();
        }
        if order["status"] != json!("APPROVED") {
            return (
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"name": "UNPROCESSABLE_ENTITY",
                            "details": [{"issue": "ORDER_NOT_APPROVED"}]})),
            )
                .into_response();
        }
        *mock.capture_calls.lock().unwrap() += 1;
        order["status"] = json!("COMPLETED");
        let capture = json!({
            "id": format!("ppcap_{id}"),
            "status": "COMPLETED",
            "amount": order["purchase_units"][0]["amount"].clone(),
            "custom_id": order["purchase_units"][0]["custom_id"].clone(),
        });
        let captures_arr = order["purchase_units"][0]
            .as_object_mut()
            .unwrap()
            .entry("payments")
            .or_insert_with(|| json!({"captures": []}))
            .as_object_mut()
            .unwrap()
            .entry("captures")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .unwrap();
        captures_arr.push(capture.clone());
        let response = order.clone();
        mock.captures
            .lock()
            .unwrap()
            .insert(capture["id"].as_str().unwrap().to_owned(), capture);
        response
    };
    if !request_id.is_empty() {
        mock.capture_idempotency
            .lock()
            .unwrap()
            .insert(request_id, (200, capture.clone()));
    }
    Json(capture).into_response()
}

async fn mock_paypal_get_capture(
    State(mock): State<MockPaypal>,
    Path(id): Path<String>,
) -> axum::response::Response {
    match mock.captures.lock().unwrap().get(&id) {
        Some(capture) => Json(capture.clone()).into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(json!({"name": "RESOURCE_NOT_FOUND"})),
        )
            .into_response(),
    }
}

async fn mock_paypal_get_dispute(
    State(mock): State<MockPaypal>,
    Path(id): Path<String>,
) -> axum::response::Response {
    match mock.disputes.lock().unwrap().get(&id) {
        Some(dispute) => Json(dispute.clone()).into_response(),
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(json!({"name": "RESOURCE_NOT_FOUND"})),
        )
            .into_response(),
    }
}

/// `GET /v1/customer/disputes?disputed_transaction_id=...`: summaries of
/// the disputes naming that capture.
async fn mock_paypal_list_disputes(
    State(mock): State<MockPaypal>,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    if let Some(hook) = mock.on_next_dispute_list.lock().unwrap().take() {
        hook(&mock);
    }
    if *mock.disputes_unavailable.lock().unwrap() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"name": "INTERNAL_SERVICE_ERROR"})),
        )
            .into_response();
    }
    let Some(capture_id) = query.get("disputed_transaction_id") else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({"name": "INVALID_REQUEST"})),
        )
            .into_response();
    };
    let items: Vec<Value> = mock
        .disputes
        .lock()
        .unwrap()
        .values()
        .filter(|dispute| {
            dispute["disputed_transactions"]
                .as_array()
                .is_some_and(|transactions| {
                    transactions
                        .iter()
                        .any(|t| t["seller_transaction_id"] == json!(capture_id))
                })
        })
        .map(|dispute| json!({"dispute_id": dispute["dispute_id"], "status": dispute["status"]}))
        .collect();
    Json(json!({"items": items, "links": []})).into_response()
}

/// Really verifies: recomputes the mock transmission signature from the
/// postback's own fields and the exact bytes of the forwarded event.
async fn mock_paypal_verify_webhook(body: Bytes) -> axum::response::Response {
    #[derive(serde::Deserialize)]
    struct Postback {
        transmission_id: String,
        transmission_sig: String,
        transmission_time: String,
        webhook_id: String,
        webhook_event: Box<serde_json::value::RawValue>,
    }
    let Ok(postback) = serde_json::from_slice::<Postback>(&body) else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({"name": "INVALID_REQUEST"})),
        )
            .into_response();
    };
    let expected = paypal_mock_signature(
        &postback.transmission_id,
        &postback.transmission_time,
        &postback.webhook_id,
        postback.webhook_event.get().as_bytes(),
    );
    let status =
        if postback.webhook_id == PAYPAL_WEBHOOK_ID && postback.transmission_sig == expected {
            "SUCCESS"
        } else {
            "FAILURE"
        };
    Json(json!({"verification_status": status})).into_response()
}

// -- mock Paykit Server -------------------------------------------------------

/// (path, forwarded signature header, forwarded raw body)
type CapturedForward = (String, Option<String>, Vec<u8>);

#[derive(Clone, Default)]
pub(crate) struct MockPaykit {
    pub(crate) requests: Arc<Mutex<Vec<CapturedForward>>>,
}

async fn mock_paykit_invoices(
    State(mock): State<MockPaykit>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    mock.requests.lock().unwrap().push((
        "/invoices".into(),
        headers
            .get("x-paykit-signature")
            .map(|value| value.to_str().unwrap().to_owned()),
        body.to_vec(),
    ));
    axum::http::StatusCode::NO_CONTENT
}

async fn mock_paykit_status(
    State(mock): State<MockPaykit>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    mock.requests.lock().unwrap().push((
        "/transactions/status".into(),
        headers
            .get("x-paykit-signature")
            .map(|value| value.to_str().unwrap().to_owned()),
        body.to_vec(),
    ));
    Json(json!({"status": "detected", "confirmations": 0, "amount_matched": true}))
}

// -- harness -------------------------------------------------------------------

pub(crate) struct Harness {
    pub(crate) base: String,
    pub(crate) store: Arc<dyn CorrelationStore>,
    pub(crate) memory: Arc<MemoryStore>,
    pub(crate) processors: Arc<Processors>,
    pub(crate) stripe_mock: MockStripe,
    pub(crate) paypal_mock: MockPaypal,
    pub(crate) paykit_mock: MockPaykit,
    pub(crate) http: reqwest::Client,
    pub(crate) settlement_delay: Duration,
    pub(crate) clock: TestClock,
    pub(crate) app: Arc<AppState>,
}

#[derive(Clone, Copy)]
pub(crate) struct HarnessOptions {
    pub(crate) settlement_delay: Duration,
    pub(crate) with_stripe: bool,
    pub(crate) with_paypal: bool,
    pub(crate) paypal_webhook_id: bool,
    /// (permits, wait) of the checkout store-call gate.
    pub(crate) checkout_db_gate: (usize, Duration),
    /// (rate per second, burst) of the checkout-session limiter.
    pub(crate) checkout_bucket: (u64, u64),
    pub(crate) status_pull_freshness: Duration,
    /// (rate per second, burst) of the status processor-pull limiter.
    pub(crate) status_pull_bucket: (u64, u64),
    /// (rate per second, burst) of the pull budget reserved for confirmed
    /// polls and promotion.
    pub(crate) settlement_pull_bucket: (u64, u64),
    pub(crate) gate: GateResults,
    pub(crate) pull_ctx: Option<PullContext>,
    pub(crate) paypal_order_ttl_seconds: i64,
}

impl Default for HarnessOptions {
    fn default() -> Self {
        Self {
            settlement_delay: Duration::from_secs(300),
            with_stripe: true,
            with_paypal: false,
            paypal_webhook_id: true,
            checkout_db_gate: (4, Duration::from_secs(2)),
            checkout_bucket: (100, 100),
            status_pull_freshness: Duration::from_secs(15),
            status_pull_bucket: (1000, 1000),
            settlement_pull_bucket: (1000, 1000),
            gate: GateResults::COMPILED,
            pull_ctx: None,
            paypal_order_ttl_seconds: DEFAULT_PAYPAL_ORDER_TTL_SECONDS as i64,
        }
    }
}

pub(crate) async fn spawn(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

pub(crate) async fn build_harness(options: HarnessOptions) -> Harness {
    build_harness_with_stores(options, None).await
}

/// `store` replaces the in-memory store the router and worker use, and also
/// serves /checkout-sessions; the `memory` handle then stays empty.
pub(crate) async fn build_harness_with_store(
    options: HarnessOptions,
    store: Arc<dyn CorrelationStore>,
) -> Harness {
    build_harness_with_stores(options, Some((store.clone(), store))).await
}

/// `stores` is (main store, checkout store), replacing the in-memory store.
pub(crate) async fn build_harness_with_stores(
    options: HarnessOptions,
    stores: Option<(Arc<dyn CorrelationStore>, Arc<dyn CorrelationStore>)>,
) -> Harness {
    let clock = TestClock::default();
    let stripe_mock = MockStripe {
        clock: clock.clone(),
        ..MockStripe::default()
    };
    let stripe_url = spawn(
        Router::new()
            .route("/v1/checkout/sessions", post(mock_create_session))
            .route("/v1/checkout/sessions/{id}", get(mock_get_session))
            .route(
                "/v1/checkout/sessions/{id}/expire",
                post(mock_expire_session),
            )
            .route("/v1/charges/{id}", get(mock_get_charge))
            .route("/v1/payment_intents/{id}", get(mock_get_payment_intent))
            .route(
                "/v1/payment_intents/{id}/cancel",
                post(mock_cancel_payment_intent),
            )
            .with_state(stripe_mock.clone()),
    )
    .await;

    let paypal_mock = MockPaypal {
        clock: clock.clone(),
        ..MockPaypal::default()
    };
    let paypal_url = spawn(
        Router::new()
            .route("/v1/oauth2/token", post(mock_paypal_token))
            .route("/v2/checkout/orders", post(mock_paypal_create_order))
            .route("/v2/checkout/orders/{id}", get(mock_paypal_get_order))
            .route(
                "/v2/checkout/orders/{id}/capture",
                post(mock_paypal_capture_order),
            )
            .route("/v2/payments/captures/{id}", get(mock_paypal_get_capture))
            .route("/v1/customer/disputes", get(mock_paypal_list_disputes))
            .route("/v1/customer/disputes/{id}", get(mock_paypal_get_dispute))
            .route(
                "/v1/notifications/verify-webhook-signature",
                post(mock_paypal_verify_webhook),
            )
            .with_state(paypal_mock.clone()),
    )
    .await;

    let paykit_mock = MockPaykit::default();
    let paykit_url = spawn(
        Router::new()
            .route("/invoices", post(mock_paykit_invoices))
            .route("/transactions/status", post(mock_paykit_status))
            .with_state(paykit_mock.clone()),
    )
    .await;

    let mut criteria = std::collections::HashMap::new();
    criteria.insert(
        format!("{CREATOR}/pub/locks.app/usd.json"),
        LockCriterion {
            asset: "USD".into(),
            amount: "1999".into(),
            recipient_pubky: CREATOR.into(),
        },
    );
    criteria.insert(
        format!("{CREATOR}/pub/locks.app/btc.json"),
        LockCriterion {
            asset: "BTC".into(),
            amount: "15000".into(),
            recipient_pubky: CREATOR.into(),
        },
    );
    criteria.insert(
        format!("{CREATOR}/pub/locks.app/eur.json"),
        LockCriterion {
            asset: "EUR".into(),
            amount: "500".into(),
            recipient_pubky: CREATOR.into(),
        },
    );
    // Lock Server-stored locks carry the recipient as bare z32 (no `pubky`
    // prefix), while the addressed resource uses the prefixed app key.
    criteria.insert(
        format!("{CREATOR}/pub/locks.app/usdbare.json"),
        LockCriterion {
            asset: "USD".into(),
            amount: "1999".into(),
            recipient_pubky: CREATOR.strip_prefix("pubky").unwrap().into(),
        },
    );

    let memory = Arc::new(MemoryStore::default());
    let (store, checkout_store): (Arc<dyn CorrelationStore>, Arc<dyn CorrelationStore>) =
        stores.unwrap_or_else(|| (memory.clone(), memory.clone()));
    let processors = Arc::new(Processors {
        stripe: options.with_stripe.then(|| {
            Arc::new(StripeProcessor::new(
                url::Url::parse(&stripe_url).unwrap(),
                "sk_test_unit".into(),
                Some(WEBHOOK_SECRET.into()),
            ))
        }),
        paypal: options.with_paypal.then(|| {
            Arc::new(PaypalProcessor::new(
                url::Url::parse(&paypal_url).unwrap(),
                "paypal_client_unit".into(),
                "paypal_secret_unit".into(),
                options
                    .paypal_webhook_id
                    .then(|| PAYPAL_WEBHOOK_ID.to_owned()),
            ))
        }),
    });
    let default_processor = processors
        .sole_configured()
        .unwrap_or(ProcessorKind::Stripe);
    let mut pull_ctx = options.pull_ctx.unwrap_or_else(PullContext::production);
    pull_ctx.gate = options.gate;
    let state = Arc::new(AppState {
        trusted_key: locks_key().verifying_key(),
        store: store.clone(),
        checkout_store,
        processors: processors.clone(),
        default_processor,
        criterion_source: Arc::new(StaticCriteria(Mutex::new(criteria))),
        proxy: Arc::new(PaykitProxy::new(url::Url::parse(&paykit_url).unwrap())),
        settlement_delay: options.settlement_delay,
        synthesized_confirmations: 1,
        allowed_assets: vec!["USD".into()],
        checkout_success_url: "https://app.test/success".into(),
        checkout_cancel_url: "https://app.test/cancel".into(),
        buyer_return_origins: vec![ORIGIN_A.into(), ORIGIN_B.into()],
        paypal_order_ttl_seconds: options.paypal_order_ttl_seconds,
        clock: Arc::new(clock.clone()),
        pull_ctx,
        checkout_db_gate: CheckoutDbGate::new(
            options.checkout_db_gate.0,
            options.checkout_db_gate.1,
        ),
        checkout_limiter: TokenBucket::new(options.checkout_bucket.0, options.checkout_bucket.1),
        status_pull_cache: StatusPullCache::default(),
        status_pull_freshness: options.status_pull_freshness,
        status_pull_limiter: TokenBucket::new(
            options.status_pull_bucket.0,
            options.status_pull_bucket.1,
        ),
        settlement_pull_limiter: TokenBucket::new(
            options.settlement_pull_bucket.0,
            options.settlement_pull_bucket.1,
        ),
        pull_budget_refusals: RefusalLog::default(),
    });
    let base = spawn(router(state.clone())).await;
    Harness {
        app: state,
        base,
        store,
        memory,
        processors,
        stripe_mock,
        paypal_mock,
        paykit_mock,
        http: reqwest::Client::new(),
        settlement_delay: options.settlement_delay,
        clock,
    }
}

pub(crate) async fn harness_with_delay(settlement_delay: Duration) -> Harness {
    build_harness(HarnessOptions {
        settlement_delay,
        ..HarnessOptions::default()
    })
    .await
}

pub(crate) async fn harness() -> Harness {
    build_harness(HarnessOptions::default()).await
}

pub(crate) async fn harness_paypal_only(settlement_delay: Duration) -> Harness {
    build_harness(HarnessOptions {
        settlement_delay,
        with_stripe: false,
        with_paypal: true,
        ..HarnessOptions::default()
    })
    .await
}

pub(crate) async fn harness_dual(settlement_delay: Duration) -> Harness {
    build_harness(HarnessOptions {
        settlement_delay,
        with_stripe: true,
        with_paypal: true,
        ..HarnessOptions::default()
    })
    .await
}

/// The reversal watch the worker tests run with.
pub(crate) const WATCH: ReversalWatch = ReversalWatch {
    window: Duration::from_secs(180 * 86_400),
    recheck_interval: Duration::from_secs(43_200),
    failure_backoff_base: crate::worker::DEFAULT_REVERSAL_FAILURE_BACKOFF_BASE,
    failure_backoff_max: crate::worker::DEFAULT_REVERSAL_FAILURE_BACKOFF_MAX,
};

impl Harness {
    /// One poll-worker pass at `now`.
    pub(crate) async fn tick(&self, now: OffsetDateTime) {
        let fixed = crate::gate::FixedClock(now);
        crate::worker::tick(
            &self.store,
            &self.processors,
            self.app.pull_ctx,
            self.settlement_delay,
            WATCH,
            &fixed,
        )
        .await;
    }

    /// One poll-worker pass using a caller-supplied watch and clock.
    pub(crate) async fn tick_with_watch(
        &self,
        watch: ReversalWatch,
        clock: &dyn crate::gate::Clock,
    ) {
        crate::worker::tick(
            &self.store,
            &self.processors,
            self.app.pull_ctx,
            self.settlement_delay,
            watch,
            clock,
        )
        .await;
    }

    /// One poll-worker pass using the harness's live `TestClock` (reads fresh
    /// timestamps across processor HTTP calls).
    pub(crate) async fn tick_live(&self) {
        crate::worker::tick(
            &self.store,
            &self.processors,
            self.app.pull_ctx,
            self.settlement_delay,
            WATCH,
            &self.clock,
        )
        .await;
    }

    pub(crate) async fn state(&self, bundle: &str) -> CorrelationState {
        self.store
            .get(CREATOR, bundle)
            .await
            .unwrap()
            .unwrap()
            .state
    }

    pub(crate) async fn signed_post(&self, path: &str, body: &[u8]) -> reqwest::Response {
        self.http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .header("x-paykit-signature", sign(&locks_key(), body))
            .body(body.to_vec())
            .send()
            .await
            .unwrap()
    }

    pub(crate) async fn invoice(&self, lock: &str, bundle: &str) -> reqwest::Response {
        let body = canonical(&json!({
            "bundle_id": bundle,
            "lock_resource": format!("{CREATOR}/pub/locks.app/{lock}.json"),
            "reader": READER,
        }));
        self.signed_post("/invoices", &body).await
    }

    pub(crate) async fn status(&self, bundle: &str) -> Value {
        let body = canonical(&json!({"bundle_id": bundle, "creator": CREATOR}));
        self.signed_post("/transactions/status", &body)
            .await
            .json()
            .await
            .unwrap()
    }

    fn webhook_signature(&self, timestamp: i64, payload: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(WEBHOOK_SECRET.as_bytes()).unwrap();
        mac.update(timestamp.to_string().as_bytes());
        mac.update(b".");
        mac.update(payload);
        format!(
            "t={timestamp},v1={}",
            hex::encode(mac.finalize().into_bytes())
        )
    }

    pub(crate) async fn send_webhook(&self, event: &Value) -> reqwest::Response {
        let payload = serde_json::to_vec(event).unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.http
            .post(format!("{}/webhooks/stripe", self.base))
            .header("stripe-signature", self.webhook_signature(now, &payload))
            .body(payload)
            .send()
            .await
            .unwrap()
    }

    /// Delivers a PayPal webhook whose transmission signature covers
    /// `signed_over` — pass the payload itself for a valid delivery, or
    /// different bytes to simulate tampering.
    pub(crate) async fn send_paypal_webhook_signed_over(
        &self,
        payload: Vec<u8>,
        signed_over: &[u8],
    ) -> reqwest::Response {
        use sha2::Digest;
        let transmission_id = format!("tx-{}", hex::encode(&Sha256::digest(&payload)[..6]));
        let transmission_time = "2026-08-22T00:00:00Z";
        let signature = paypal_mock_signature(
            &transmission_id,
            transmission_time,
            PAYPAL_WEBHOOK_ID,
            signed_over,
        );
        self.http
            .post(format!("{}/webhooks/paypal", self.base))
            .header("paypal-transmission-id", transmission_id)
            .header("paypal-transmission-time", transmission_time)
            .header("paypal-transmission-sig", signature)
            .header(
                "paypal-cert-url",
                "https://api.sandbox.paypal.test/cert.pem",
            )
            .header("paypal-auth-algo", "SHA256withRSA")
            .body(payload)
            .send()
            .await
            .unwrap()
    }

    pub(crate) async fn send_paypal_webhook(&self, event: &Value) -> reqwest::Response {
        let payload = serde_json::to_vec(event).unwrap();
        let signed_over = payload.clone();
        self.send_paypal_webhook_signed_over(payload, &signed_over)
            .await
    }

    pub(crate) async fn checkout(
        &self,
        bundle: &str,
        processor: Option<&str>,
    ) -> reqwest::Response {
        self.checkout_with_origin(bundle, processor, None).await
    }

    pub(crate) async fn checkout_with_origin(
        &self,
        bundle: &str,
        processor: Option<&str>,
        return_origin: Option<&str>,
    ) -> reqwest::Response {
        let mut body = json!({"creator": CREATOR, "bundle_id": bundle});
        if let Some(processor) = processor {
            body["processor"] = json!(processor);
        }
        if let Some(origin) = return_origin {
            body["return_origin"] = json!(origin);
        }
        self.http
            .post(format!("{}/checkout-sessions", self.base))
            .json(&body)
            .send()
            .await
            .unwrap()
    }
}

// -- tests ----------------------------------------------------------------------

#[tokio::test]
async fn btc_invoice_is_proxied_verbatim_with_original_signature() {
    let harness = harness().await;
    let body = canonical(&json!({
        "bundle_id": BUNDLE,
        "lock_resource": format!("{CREATOR}/pub/locks.app/btc.json"),
        "reader": READER,
    }));
    let signature = sign(&locks_key(), &body);
    let response = harness.signed_post("/invoices", &body).await;
    assert_eq!(response.status().as_u16(), 204);

    let requests = harness.paykit_mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let (path, forwarded_signature, forwarded_body) = &requests[0];
    assert_eq!(path, "/invoices");
    assert_eq!(forwarded_signature.as_deref(), Some(signature.as_str()));
    assert_eq!(forwarded_body, &body);
}

#[tokio::test]
async fn unknown_status_is_proxied_to_paykit() {
    let harness = harness().await;
    let status = harness.status("UNKNOWNBUNDLE1").await;
    assert_eq!(status["status"], "detected");
    let requests = harness.paykit_mock.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, "/transactions/status");
}

#[tokio::test]
async fn unsigned_and_garbage_signed_requests_are_rejected() {
    let harness = harness().await;
    let body = canonical(&json!({
        "bundle_id": BUNDLE,
        "lock_resource": format!("{CREATOR}/pub/locks.app/usd.json"),
        "reader": READER,
    }));
    let unsigned = harness
        .http
        .post(format!("{}/invoices", harness.base))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(unsigned.status().as_u16(), 401);

    let garbage = harness
        .http
        .post(format!("{}/invoices", harness.base))
        .header("x-paykit-signature", URL_SAFE_NO_PAD.encode([0_u8; 64]))
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(garbage.status().as_u16(), 401);
    assert!(harness.paykit_mock.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn usd_invoice_creates_idempotent_checkout_session() {
    let harness = harness().await;
    let first = harness.invoice("usd", BUNDLE).await;
    assert_eq!(first.status().as_u16(), 204);

    // Exact replay: same identity, same terms -> 204, no second session.
    let replay = harness.invoice("usd", BUNDLE).await;
    assert_eq!(replay.status().as_u16(), 204);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);

    let (idempotency_key, form) = harness.stripe_mock.creates.lock().unwrap()[0].clone();
    assert!(idempotency_key.starts_with("fiatv3-"));
    assert!(form.contains("mode=payment"));
    assert!(form.contains("unit_amount%5D=1999"));
    assert!(form.contains("currency%5D=usd"));

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
    assert_eq!(row.session_id.as_deref(), Some("cs_test_1"));
    assert_eq!(row.amount_minor, 1999);
    // Nothing was proxied to the Paykit Server on the fiat path.
    assert!(harness.paykit_mock.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn same_bundle_with_different_terms_conflicts() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // Same (creator, bundle_id) bound to a different reader -> 409, mirroring
    // paykit-server's invoice-binding conflict semantics.
    let conflicting = canonical(&json!({
        "bundle_id": BUNDLE,
        "lock_resource": format!("{CREATOR}/pub/locks.app/usd.json"),
        "reader": CREATOR,
    }));
    let response = harness.signed_post("/invoices", &conflicting).await;
    assert_eq!(response.status().as_u16(), 409);
}

#[tokio::test]
async fn bare_z32_recipient_matches_prefixed_creator() {
    let harness = harness().await;
    let response = harness.invoice("usdbare", BUNDLE).await;
    assert_eq!(response.status().as_u16(), 204);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
}

#[tokio::test]
async fn disallowed_fiat_asset_fails_the_submission() {
    let harness = harness().await;
    let response = harness.invoice("eur", BUNDLE).await;
    assert_eq!(response.status().as_u16(), 400);
}

#[tokio::test]
async fn fiat_status_reports_undetected_until_the_pull_says_paid() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let status = harness.status(BUNDLE).await;
    assert_eq!(
        status,
        json!({"status": "undetected", "confirmations": 0, "amount_matched": false})
    );
}

#[tokio::test]
async fn webhook_hint_is_overruled_by_unpaid_pull() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    // A webhook claims completion, but the API still says unpaid.
    // The pull wins: nothing moves.
    let event = json!({
        "id": "evt_lying_1",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": "cs_test_1",
            "client_reference_id": format!("{CREATOR}_{BUNDLE}"),
            "payment_status": "paid"
        }}
    });
    let response = harness.send_webhook(&event).await;
    assert_eq!(response.status().as_u16(), 200);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
    let status = harness.status(BUNDLE).await;
    assert_eq!(status["status"], "undetected");
}

#[tokio::test]
async fn paid_pull_detects_then_settlement_delay_confirms() {
    let harness = harness_with_delay(Duration::from_secs(2)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    // Payment happens at the processor; webhook arrives; the pull verifies.
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    let event = json!({
        "id": "evt_real_1",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": "cs_test_1",
            "client_reference_id": format!("{CREATOR}_{BUNDLE}")
        }}
    });
    assert_eq!(harness.send_webhook(&event).await.status().as_u16(), 200);

    // Inside the settlement delay: detected, never confirmed.
    let status = harness.status(BUNDLE).await;
    assert_eq!(
        status,
        json!({"status": "detected", "confirmations": 0, "amount_matched": true})
    );

    // After the delay: the status call re-pulls and promotes.
    tokio::time::sleep(harness.settlement_delay + Duration::from_millis(200)).await;
    let status = harness.status(BUNDLE).await;
    assert_eq!(
        status,
        json!({"status": "confirmed", "confirmations": 1, "amount_matched": true})
    );
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Confirmed);
}

#[tokio::test]
async fn duplicate_webhook_events_are_deduplicated() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let event = json!({
        "id": "evt_dup",
        "type": "checkout.session.completed",
        "data": {"object": {"id": "cs_test_1",
            "client_reference_id": format!("{CREATOR}_{BUNDLE}")}}
    });
    let first: Value = harness.send_webhook(&event).await.json().await.unwrap();
    assert_eq!(first, json!({"received": true}));
    let second: Value = harness.send_webhook(&event).await.json().await.unwrap();
    assert_eq!(second, json!({"received": true, "duplicate": true}));
}

#[tokio::test]
async fn webhook_with_bad_signature_is_rejected() {
    let harness = harness().await;
    let payload = serde_json::to_vec(&json!({"id": "evt_x", "type": "t"})).unwrap();
    let response = harness
        .http
        .post(format!("{}/webhooks/stripe", harness.base))
        .header("stripe-signature", "t=1,v1=deadbeef")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);
}

#[tokio::test]
async fn detection_works_without_webhooks_via_status_poll() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    // No webhook at all: the Lock Server's own status poll triggers the pull.
    let status = harness.status(BUNDLE).await;
    assert_eq!(status["status"], "detected");
    assert_eq!(status["amount_matched"], true);
}

#[tokio::test]
async fn amount_mismatch_is_reported_and_never_promotes() {
    let harness = harness_with_delay(Duration::from_secs(0)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    {
        let mut sessions = harness.stripe_mock.sessions.lock().unwrap();
        let session = sessions.get_mut("cs_test_1").unwrap();
        session["amount_total"] = json!(1); // paid the wrong amount
    }
    let status = harness.status(BUNDLE).await;
    assert_eq!(
        status,
        json!({"status": "detected", "confirmations": 0, "amount_matched": false})
    );
    // Even with a zero delay it must not confirm.
    let status = harness.status(BUNDLE).await;
    assert_eq!(status["status"], "detected");
    assert_eq!(status["amount_matched"], false);
}

#[tokio::test]
async fn checkout_sessions_returns_url_and_reminting_only_after_expiry() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let fetch = || async {
        harness
            .http
            .post(format!("{}/checkout-sessions", harness.base))
            .json(&json!({"creator": CREATOR, "bundle_id": BUNDLE}))
            .send()
            .await
            .unwrap()
    };
    let first: Value = fetch().await.json().await.unwrap();
    assert_eq!(
        first["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_1"
    );
    assert_eq!(first["processor"], "stripe");

    // Same live session on repeat.
    let repeat: Value = fetch().await.json().await.unwrap();
    assert_eq!(repeat["checkout_url"], first["checkout_url"]);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);

    // Force expiry -> replacement is minted with a new idempotency key.
    harness
        .store
        .record_session(
            CREATOR,
            BUNDLE,
            "stripe",
            "cs_test_1",
            first["checkout_url"].as_str().unwrap(),
            1,
            1,
            None,
            harness.clock.now(),
        )
        .await
        .unwrap();
    let reminted: Value = fetch().await.json().await.unwrap();
    assert_eq!(
        reminted["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn checkout_sessions_unknown_bundle_is_404_and_paid_conflicts() {
    let harness = harness_with_delay(Duration::from_secs(600)).await;
    let unknown = harness
        .http
        .post(format!("{}/checkout-sessions", harness.base))
        .json(&json!({"creator": CREATOR, "bundle_id": "NOPE1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status().as_u16(), 404);

    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    let _ = harness.status(BUNDLE).await; // detection pull
    let paid = harness
        .http
        .post(format!("{}/checkout-sessions", harness.base))
        .json(&json!({"creator": CREATOR, "bundle_id": BUNDLE}))
        .send()
        .await
        .unwrap();
    assert_eq!(paid.status().as_u16(), 409);
}

#[tokio::test]
async fn verified_reversal_blocks_promotion() {
    let harness = harness_with_delay(Duration::from_secs(0)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    let status = harness.status(BUNDLE).await; // detect + record payment_intent
                                               // Zero delay: this status call would normally promote on its next poll.
    assert!(status["status"] == "confirmed" || status["status"] == "detected");

    // Reset to a paid-but-not-yet-confirmed shape for the reversal test.
    let harness = harness_with_delay(Duration::from_secs(600)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    let _ = harness.status(BUNDLE).await; // detected; payment_intent = pi_cs_test_1
    harness.stripe_mock.charges.lock().unwrap().insert(
        "ch_reversed".into(),
        json!({"id": "ch_reversed", "refunded": true, "disputed": false,
               "payment_intent": "pi_cs_test_1"}),
    );
    let event = json!({
        "id": "evt_reversal",
        "type": "charge.refunded",
        "data": {"object": {"id": "ch_reversed"}}
    });
    assert_eq!(harness.send_webhook(&event).await.status().as_u16(), 200);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Reversed);
    let status = harness.status(BUNDLE).await;
    assert_eq!(status["status"], "undetected");
}

#[tokio::test]
async fn health_reports_ok() {
    let harness = harness().await;
    let health: Value = harness
        .http
        .get(format!("{}/health", harness.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["stripe_enabled"], true);
    assert_eq!(health["paypal_enabled"], false);
    assert_eq!(health["paypal_webhook_configured"], false);
    assert_eq!(health["default_processor"], "stripe");
}

// -- PayPal leg -------------------------------------------------------------------

#[tokio::test]
async fn paypal_only_invoice_mints_order_eagerly_and_idempotently() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    // Exact replay: same identity, same terms -> 204, no second order.
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 1);

    let (request_id, body) = harness.paypal_mock.creates.lock().unwrap()[0].clone();
    assert!(request_id.starts_with("fiatv3-"));
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["intent"], "CAPTURE");
    // Pre-gate default (`paypal_auto_capture = true`) keeps sending the instruction
    // until FV-3 sandbox settles C10.
    assert_eq!(
        body["processing_instruction"],
        "ORDER_COMPLETE_ON_PAYMENT_APPROVAL"
    );
    assert_eq!(
        body["purchase_units"][0]["custom_id"],
        format!("{CREATOR}_{BUNDLE}")
    );
    assert_eq!(body["purchase_units"][0]["amount"]["currency_code"], "USD");
    assert_eq!(body["purchase_units"][0]["amount"]["value"], "19.99");

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
    assert_eq!(row.processor.as_deref(), Some("paypal"));
    assert_eq!(row.session_id.as_deref(), Some("pporder_1"));

    let checkout: Value = harness.checkout(BUNDLE, None).await.json().await.unwrap();
    assert_eq!(checkout["processor"], "paypal");
    assert_eq!(
        checkout["checkout_url"],
        "https://sandbox.paypal.test/checkoutnow?token=pporder_1"
    );
}

#[tokio::test]
async fn dual_processor_invoice_defers_mint_and_checkout_binds_default() {
    let harness = harness_dual(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    // Both processors configured: no session yet, the buyer chooses.
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert!(row.session_id.is_none());
    assert!(row.processor.is_none());
    assert!(harness.stripe_mock.creates.lock().unwrap().is_empty());
    assert!(harness.paypal_mock.creates.lock().unwrap().is_empty());

    // No processor named -> deployment default (stripe).
    let checkout: Value = harness.checkout(BUNDLE, None).await.json().await.unwrap();
    assert_eq!(checkout["processor"], "stripe");
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.processor.as_deref(), Some("stripe"));

    // The binding is permanent: asking for paypal afterwards conflicts.
    let switched = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(switched.status().as_u16(), 409);

    // Asking for the bound processor returns the same live session.
    let repeat: Value = harness
        .checkout(BUNDLE, Some("stripe"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(repeat["checkout_url"], checkout["checkout_url"]);
}

#[tokio::test]
async fn dual_processor_checkout_can_choose_paypal() {
    let harness = harness_dual(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let checkout: Value = harness
        .checkout(BUNDLE, Some("paypal"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(checkout["processor"], "paypal");
    assert_eq!(
        checkout["checkout_url"],
        "https://sandbox.paypal.test/checkoutnow?token=pporder_1"
    );
    assert!(harness.stripe_mock.creates.lock().unwrap().is_empty());

    // Idempotent repeat, and stripe is now a conflicting choice.
    let repeat: Value = harness
        .checkout(BUNDLE, Some("paypal"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(repeat["checkout_url"], checkout["checkout_url"]);
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 1);
    assert_eq!(
        harness
            .checkout(BUNDLE, Some("stripe"))
            .await
            .status()
            .as_u16(),
        409
    );
}

#[tokio::test]
async fn checkout_rejects_unknown_processor_value() {
    let harness = harness_dual(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let response = harness.checkout(BUNDLE, Some("venmo")).await;
    assert_eq!(response.status().as_u16(), 400);
}

#[tokio::test]
async fn paypal_full_lifecycle_approval_webhook_capture_then_settlement() {
    let harness = harness_paypal_only(Duration::from_secs(2)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    // Buyer approves at PayPal; the auto-capture has not landed yet, so the
    // pull observes APPROVED and captures explicitly (capture-on-approval).
    harness.paypal_mock.approve("pporder_1");
    let event = json!({
        "id": "WH-EVT-APPROVED-1",
        "event_type": "CHECKOUT.ORDER.APPROVED",
        "resource": {
            "id": "pporder_1",
            "status": "APPROVED",
            "purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]
        }
    });
    assert_eq!(
        harness.send_paypal_webhook(&event).await.status().as_u16(),
        200
    );
    assert_eq!(*harness.paypal_mock.capture_calls.lock().unwrap(), 1);

    // Inside the settlement delay: detected, never confirmed.
    let status = harness.status(BUNDLE).await;
    assert_eq!(
        status,
        json!({"status": "detected", "confirmations": 0, "amount_matched": true})
    );
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
    assert_eq!(row.payment_intent.as_deref(), Some("ppcap_pporder_1"));

    // After the delay: the status call re-pulls and promotes.
    tokio::time::sleep(harness.settlement_delay + Duration::from_millis(200)).await;
    let status = harness.status(BUNDLE).await;
    assert_eq!(
        status,
        json!({"status": "confirmed", "confirmations": 1, "amount_matched": true})
    );
}

#[tokio::test]
async fn paypal_detection_works_without_webhooks_via_status_poll() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    // PayPal auto-captured on approval; no webhook at all: the Lock Server's
    // own status poll triggers the pull.
    harness.paypal_mock.complete("pporder_1");
    let status = harness.status(BUNDLE).await;
    assert_eq!(status["status"], "detected");
    assert_eq!(status["amount_matched"], true);
}

#[tokio::test]
async fn paypal_webhook_hint_is_overruled_by_unpaid_pull() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    // A webhook claims a completed capture, but the order pull still says
    // CREATED. The pull wins: nothing moves.
    let event = json!({
        "id": "WH-EVT-LIE-1",
        "event_type": "PAYMENT.CAPTURE.COMPLETED",
        "resource": {
            "id": "ppcap_pporder_1",
            "status": "COMPLETED",
            "custom_id": format!("{CREATOR}_{BUNDLE}")
        }
    });
    assert_eq!(
        harness.send_paypal_webhook(&event).await.status().as_u16(),
        200
    );
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
    assert_eq!(harness.status(BUNDLE).await["status"], "undetected");
}

#[tokio::test]
async fn paypal_webhook_with_wrong_signature_is_rejected() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");

    let payload = serde_json::to_vec(&json!({
        "id": "WH-EVT-BADSIG",
        "event_type": "PAYMENT.CAPTURE.COMPLETED",
        "resource": {"custom_id": format!("{CREATOR}_{BUNDLE}")}
    }))
    .unwrap();
    let response = harness
        .http
        .post(format!("{}/webhooks/paypal", harness.base))
        .header("paypal-transmission-id", "tx-forged")
        .header("paypal-transmission-time", "2026-08-22T00:00:00Z")
        .header("paypal-transmission-sig", "deadbeef")
        .header(
            "paypal-cert-url",
            "https://api.sandbox.paypal.test/cert.pem",
        )
        .header("paypal-auth-algo", "SHA256withRSA")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);
    // A rejected webhook schedules nothing: state is untouched even though
    // the order is genuinely paid (the next verified pull will catch it).
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
}

#[tokio::test]
async fn paypal_webhook_with_tampered_body_fails_postback_verification() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let genuine = serde_json::to_vec(&json!({
        "id": "WH-EVT-TAMPER",
        "event_type": "PAYMENT.CAPTURE.COMPLETED",
        "resource": {"custom_id": format!("{CREATOR}_{BUNDLE}")}
    }))
    .unwrap();
    let tampered = serde_json::to_vec(&json!({
        "id": "WH-EVT-TAMPER",
        "event_type": "PAYMENT.CAPTURE.COMPLETED",
        "resource": {"custom_id": format!("{CREATOR}_OTHERBUNDLE1")}
    }))
    .unwrap();
    // Signature covers the genuine bytes; the delivered body differs.
    let response = harness
        .send_paypal_webhook_signed_over(tampered, &genuine)
        .await;
    assert_eq!(response.status().as_u16(), 401);
}

#[tokio::test]
async fn paypal_webhook_fails_closed_without_configuration() {
    // Stripe-only deployment: the PayPal webhook path answers 503.
    let harness = harness().await;
    let response = harness
        .http
        .post(format!("{}/webhooks/paypal", harness.base))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 503);

    // PayPal configured but no webhook id: also 503 (poll-only detection).
    let harness = build_harness(HarnessOptions {
        with_stripe: false,
        with_paypal: true,
        paypal_webhook_id: false,
        ..HarnessOptions::default()
    })
    .await;
    let response = harness
        .http
        .post(format!("{}/webhooks/paypal", harness.base))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 503);
}

#[tokio::test]
async fn paypal_amount_mismatch_is_reported_and_never_promotes() {
    let harness = harness_paypal_only(Duration::from_secs(0)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");
    harness.paypal_mock.set_capture_amount("pporder_1", "0.01");

    let status = harness.status(BUNDLE).await;
    assert_eq!(
        status,
        json!({"status": "detected", "confirmations": 0, "amount_matched": false})
    );
    // Even with a zero delay it must not confirm.
    let status = harness.status(BUNDLE).await;
    assert_eq!(status["status"], "detected");
    assert_eq!(status["amount_matched"], false);
}

#[tokio::test]
async fn paypal_refund_reversal_blocks_promotion() {
    let harness = harness_paypal_only(Duration::from_secs(600)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");
    let _ = harness.status(BUNDLE).await; // detected; payment ref = ppcap_pporder_1
    harness
        .paypal_mock
        .set_capture_status("pporder_1", "REFUNDED");

    // The refund event's resource is the refund, linking up to the capture.
    let event = json!({
        "id": "WH-EVT-REFUND-1",
        "event_type": "PAYMENT.CAPTURE.REFUNDED",
        "resource": {
            "id": "pprefund_1",
            "status": "COMPLETED",
            "links": [
                {"rel": "up",
                 "href": "https://api.sandbox.paypal.test/v2/payments/captures/ppcap_pporder_1"}
            ]
        }
    });
    assert_eq!(
        harness.send_paypal_webhook(&event).await.status().as_u16(),
        200
    );

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Reversed);
    assert_eq!(harness.status(BUNDLE).await["status"], "undetected");
}

#[tokio::test]
async fn paypal_reversal_webhook_not_corroborated_by_pull_is_ignored() {
    let harness = harness_paypal_only(Duration::from_secs(600)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");
    let _ = harness.status(BUNDLE).await; // detected

    // Refund webhook, but the capture pull still says COMPLETED: ignored.
    let event = json!({
        "id": "WH-EVT-REFUND-FAKE",
        "event_type": "PAYMENT.CAPTURE.REFUNDED",
        "resource": {
            "id": "pprefund_x",
            "links": [
                {"rel": "up",
                 "href": "https://api.sandbox.paypal.test/v2/payments/captures/ppcap_pporder_1"}
            ]
        }
    });
    assert_eq!(
        harness.send_paypal_webhook(&event).await.status().as_u16(),
        200
    );
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Paid);
}

#[tokio::test]
async fn paypal_dispute_marks_correlation_reversed() {
    let harness = harness_paypal_only(Duration::from_secs(600)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");
    let _ = harness.status(BUNDLE).await; // detected; payment ref persisted
    harness.paypal_mock.set_dispute("PP-D-1", "ppcap_pporder_1");

    let event = json!({
        "id": "WH-EVT-DISPUTE-1",
        "event_type": "CUSTOMER.DISPUTE.CREATED",
        "resource": {
            "dispute_id": "PP-D-1",
            "disputed_transactions": [{"seller_transaction_id": "ppcap_pporder_1"}]
        }
    });
    assert_eq!(
        harness.send_paypal_webhook(&event).await.status().as_u16(),
        200
    );

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Reversed);
    assert_eq!(harness.status(BUNDLE).await["status"], "undetected");
}

#[tokio::test]
async fn paypal_duplicate_webhook_events_are_deduplicated() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let event = json!({
        "id": "WH-EVT-DUP",
        "event_type": "CHECKOUT.ORDER.APPROVED",
        "resource": {"purchase_units": [{"custom_id": format!("{CREATOR}_{BUNDLE}")}]}
    });
    let first: Value = harness
        .send_paypal_webhook(&event)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(first, json!({"received": true}));
    let second: Value = harness
        .send_paypal_webhook(&event)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(second, json!({"received": true, "duplicate": true}));
}

#[tokio::test]
async fn paypal_checkout_remints_on_the_same_processor_after_expiry() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let first: Value = harness.checkout(BUNDLE, None).await.json().await.unwrap();

    // Force expiry -> replacement is minted, still on paypal.
    harness
        .store
        .record_session(
            CREATOR,
            BUNDLE,
            "paypal",
            "pporder_1",
            first["checkout_url"].as_str().unwrap(),
            1,
            1,
            None,
            harness.clock.now(),
        )
        .await
        .unwrap();
    let reminted: Value = harness.checkout(BUNDLE, None).await.json().await.unwrap();
    assert_eq!(reminted["processor"], "paypal");
    assert_eq!(
        reminted["checkout_url"],
        "https://sandbox.paypal.test/checkoutnow?token=pporder_2"
    );
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn paypal_health_reports_processor_flags() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    let health: Value = harness
        .http
        .get(format!("{}/health", harness.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["stripe_enabled"], false);
    assert_eq!(health["paypal_enabled"], true);
    assert_eq!(health["paypal_webhook_configured"], true);
    assert_eq!(health["default_processor"], "paypal");
}

// -- buyer return origins -----------------------------------------------------

#[tokio::test]
async fn stripe_checkout_with_allowlisted_origin_derives_return_urls() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let checkout = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await;
    assert_eq!(checkout.status().as_u16(), 200);

    // Stripe received the server-side derived URLs (form-encoded).
    // [0] is the eager fallback mint at invoice time.
    let form = harness.stripe_mock.creates.lock().unwrap()[1].1.clone();
    assert!(
        form.contains("success_url=https%3A%2F%2Fshop.pubky.app%2Fmarketplace%3Fcheckout%3Dreturn"),
        "form was: {form}"
    );
    assert!(
        form.contains("cancel_url=https%3A%2F%2Fshop.pubky.app%2Fmarketplace%3Fcheckout%3Dcancel"),
        "form was: {form}"
    );

    // The origin is persisted alongside the session.
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_A));
}

#[tokio::test]
async fn paypal_checkout_with_allowlisted_origin_derives_return_urls() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let checkout = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_B))
        .await;
    assert_eq!(checkout.status().as_u16(), 200);

    let creates = harness.paypal_mock.creates.lock().unwrap();
    let (_, body) = &creates[1]; // [0] is the eager fallback mint
    let body: Value = serde_json::from_str(body).unwrap();
    let context = &body["payment_source"]["paypal"]["experience_context"];
    assert_eq!(
        context["return_url"],
        format!("{ORIGIN_B}/marketplace?checkout=return")
    );
    assert_eq!(
        context["cancel_url"],
        format!("{ORIGIN_B}/marketplace?checkout=cancel")
    );
}

#[tokio::test]
async fn checkout_rejects_origins_off_the_allowlist() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    for origin in [
        "https://unknown-shop.example.com", // unknown origin
        "https://shop.pubky.app.evil.com",  // lookalike host
        "http://shop.pubky.app",            // not https
        "https://shop.pubky.app/marketplace?checkout=return", // full URL, not an origin
        "https://shop.pubky.app/",          // trailing slash is not exact
    ] {
        let response = harness
            .checkout_with_origin(BUNDLE, None, Some(origin))
            .await;
        assert_eq!(response.status().as_u16(), 400, "origin: {origin}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"]["code"], "invalid_return_origin");
    }
    // Nothing was minted or bound by the rejected requests.
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin, None);
}

#[tokio::test]
async fn checkout_without_origin_uses_the_static_fallback_urls() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let checkout = harness.checkout(BUNDLE, None).await;
    assert_eq!(checkout.status().as_u16(), 200);

    let creates = harness.stripe_mock.creates.lock().unwrap();
    assert_eq!(creates.len(), 1); // the eager mint, no re-mint
    let (_, form) = &creates[0];
    assert!(form.contains("success_url=https%3A%2F%2Fapp.test%2Fsuccess"));
    assert!(form.contains("cancel_url=https%3A%2F%2Fapp.test%2Fcancel"));
}

#[tokio::test]
async fn bound_origin_is_persistent_and_immutable() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    // Bind ORIGIN_A.
    let first: Value = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await
        .json()
        .await
        .unwrap();
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_A));

    // A different origin conflicts; the same origin returns the live session.
    let switched = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_B))
        .await;
    assert_eq!(switched.status().as_u16(), 409);
    let repeat: Value = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(repeat["checkout_url"], first["checkout_url"]);

    // Force expiry, then re-fetch WITHOUT an origin: the re-mint keeps the
    // bound origin — a later request can never change it back. (The direct
    // write must name the bound origin: the conditional persist rejects an
    // origin-less write over an origin-bound row.)
    harness
        .store
        .record_session(
            CREATOR,
            BUNDLE,
            "stripe",
            "cs_test_2",
            first["checkout_url"].as_str().unwrap(),
            1,
            2,
            Some(ORIGIN_A),
            harness.clock.now(),
        )
        .await
        .unwrap();
    let reminted: Value = harness.checkout(BUNDLE, None).await.json().await.unwrap();
    assert_eq!(
        reminted["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_3"
    );
    let form = harness
        .stripe_mock
        .creates
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .1
        .clone();
    assert!(
        form.contains("success_url=https%3A%2F%2Fshop.pubky.app%2Fmarketplace%3Fcheckout%3Dreturn"),
        "form was: {form}"
    );
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_A));
}

/// Polls until `expected` create calls have ARRIVED at the mock (they may
/// still be parked on the one-shot gate) — no fixed sleeps in race tests.
pub(crate) async fn wait_for_create_calls(calls: &std::sync::atomic::AtomicUsize, expected: usize) {
    for _ in 0..1000 {
        if calls.load(std::sync::atomic::Ordering::SeqCst) >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("timed out waiting for {expected} create calls");
}

/// Fires a bare (no processor, no origin) checkout request in the
/// background: the race loser in the concurrent-binding tests below.
pub(crate) fn spawn_plain_checkout(base: &str) -> tokio::task::JoinHandle<reqwest::Response> {
    let url = format!("{base}/checkout-sessions");
    tokio::spawn(async move {
        reqwest::Client::new()
            .post(url)
            .json(&json!({"creator": CREATOR, "bundle_id": BUNDLE}))
            .send()
            .await
            .unwrap()
    })
}

// Regression: a no-origin mint that read the row before a concurrent
// origin-A mint persisted must never clobber the A binding with its
// static-fallback session. Under C3, because the winning session's bound
// origin (A) differs from the loser's effective origin (None), the loser
// gets 409 `invoice_conflict` instead of being served another origin's URLs.
#[tokio::test]
async fn stripe_concurrent_fallback_mint_cannot_clobber_an_origin_binding() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    // Force expiry so both racers decide to mint (row still origin-less).
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert!(
        harness
            .store
            .record_session(
                CREATOR,
                BUNDLE,
                "stripe",
                row.session_id.as_deref().unwrap(),
                row.checkout_url.as_deref().unwrap(),
                1,
                1,
                None,
                harness.clock.now(),
            )
            .await
            .unwrap(),
        "origin-less write onto an unbound row must apply"
    );

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let loser = spawn_plain_checkout(&harness.base);
    wait_for_create_calls(&harness.stripe_mock.create_calls, 2).await;

    // The winner mints with ORIGIN_A and persists first, binding A.
    let winner: Value = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        winner["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );
    let winner_form = harness.stripe_mock.creates.lock().unwrap()[1].1.clone();
    assert!(
        winner_form
            .contains("success_url=https%3A%2F%2Fshop.pubky.app%2Fmarketplace%3Fcheckout%3Dreturn"),
        "form was: {winner_form}"
    );

    // The loser's fallback-URL mint now persists last — loses and gets 409 (C3).
    release.send(()).unwrap();
    let loser_response = loser.await.unwrap();
    assert_eq!(loser_response.status().as_u16(), 409);
    let loser_body: Value = loser_response.json().await.unwrap();
    assert_eq!(loser_body["error"]["code"], "invoice_conflict");

    // The loser's mint really carried the static fallback URLs — it was
    // minted against them, yet never persisted and never served.
    let loser_form = harness.stripe_mock.creates.lock().unwrap()[2].1.clone();
    assert!(
        loser_form.contains("success_url=https%3A%2F%2Fapp.test%2Fsuccess"),
        "form was: {loser_form}"
    );

    // Invariant: return_origin=A can only ever coexist with A-derived URLs.
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_A));
    assert_eq!(
        row.checkout_url.as_deref(),
        Some("https://checkout.stripe.test/c/pay/cs_test_2")
    );
    assert_eq!(row.session_id.as_deref(), Some("cs_test_2"));
}

// Same interleaving, but the winning session has already expired when the
// loser re-reads: nothing valid to serve, so the loser gets (b), a 409
// `invoice_conflict` — never its own fallback-URL session.
#[tokio::test]
async fn stripe_concurrent_fallback_mint_over_expired_binding_conflicts() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    harness
        .store
        .record_session(
            CREATOR,
            BUNDLE,
            "stripe",
            row.session_id.as_deref().unwrap(),
            row.checkout_url.as_deref().unwrap(),
            1,
            1,
            None,
            harness.clock.now(),
        )
        .await
        .unwrap();

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let loser = spawn_plain_checkout(&harness.base);
    wait_for_create_calls(&harness.stripe_mock.create_calls, 2).await;

    let winner: Value = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await
        .json()
        .await
        .unwrap();

    // Expire the just-bound session before the loser's persist lands.
    assert!(
        harness
            .store
            .record_session(
                CREATOR,
                BUNDLE,
                "stripe",
                "cs_test_2",
                winner["checkout_url"].as_str().unwrap(),
                1,
                2,
                Some(ORIGIN_A),
                harness.clock.now(),
            )
            .await
            .unwrap(),
        "a write naming the bound origin must apply"
    );

    release.send(()).unwrap();
    let loser_response = loser.await.unwrap();
    assert_eq!(loser_response.status().as_u16(), 409);
    let body: Value = loser_response.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invoice_conflict");

    // The row is untouched by the loser: still A-bound with A-derived URLs.
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_A));
    assert_eq!(
        row.checkout_url.as_deref(),
        Some("https://checkout.stripe.test/c/pay/cs_test_2")
    );
}

// Same race on the PayPal leg: the gated loser's fallback-URL order mints
// last, loses the conditional persist, and gets 409 under C3 because the
// winning order's bound origin (A) differs from the loser's effective origin.
#[tokio::test]
async fn paypal_concurrent_fallback_mint_cannot_clobber_an_origin_binding() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    harness
        .store
        .record_session(
            CREATOR,
            BUNDLE,
            "paypal",
            row.session_id.as_deref().unwrap(),
            row.checkout_url.as_deref().unwrap(),
            1,
            1,
            None,
            harness.clock.now(),
        )
        .await
        .unwrap();

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.create_gate.lock().unwrap() = Some(gate);
    let loser = spawn_plain_checkout(&harness.base);
    wait_for_create_calls(&harness.paypal_mock.create_calls, 2).await;

    let winner: Value = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        winner["checkout_url"],
        "https://sandbox.paypal.test/checkoutnow?token=pporder_2"
    );
    let winner_body: Value =
        serde_json::from_str(&harness.paypal_mock.creates.lock().unwrap()[1].1).unwrap();
    assert_eq!(
        winner_body["payment_source"]["paypal"]["experience_context"]["return_url"],
        format!("{ORIGIN_A}/marketplace?checkout=return")
    );

    release.send(()).unwrap();
    let loser_response = loser.await.unwrap();
    assert_eq!(loser_response.status().as_u16(), 409);
    let loser_body: Value = loser_response.json().await.unwrap();
    assert_eq!(loser_body["error"]["code"], "invoice_conflict");

    // The loser's minted order carried the static fallback URLs.
    let loser_mint: Value =
        serde_json::from_str(&harness.paypal_mock.creates.lock().unwrap()[2].1).unwrap();
    assert_eq!(
        loser_mint["payment_source"]["paypal"]["experience_context"]["return_url"],
        "https://app.test/success"
    );

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_A));
    assert_eq!(
        row.checkout_url.as_deref(),
        Some("https://sandbox.paypal.test/checkoutnow?token=pporder_2")
    );
    assert_eq!(row.session_id.as_deref(), Some("pporder_2"));
}

// Regression guard: a plain sequential no-origin re-fetch on an A-bound
// correlation keeps returning the A session (never reverts to fallback).
#[tokio::test]
async fn no_origin_refetch_on_bound_correlation_returns_the_bound_session() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let first: Value = harness
        .checkout_with_origin(BUNDLE, None, Some(ORIGIN_A))
        .await
        .json()
        .await
        .unwrap();
    let refetch = harness.checkout(BUNDLE, None).await;
    assert_eq!(refetch.status().as_u16(), 200);
    let refetch: Value = refetch.json().await.unwrap();
    assert_eq!(refetch["checkout_url"], first["checkout_url"]);

    // No re-mint: eager + A-binding mint only.
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 2);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_A));
}

// -- reversal hardening ---------------------------------------------------------

/// Invoice, pay, detect and confirm a Stripe purchase through the poll
/// worker alone (no webhooks); returns the confirmation time.
async fn confirm_stripe_purchase(harness: &Harness) -> OffsetDateTime {
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    let paid_at = OffsetDateTime::now_utc();
    harness.tick(paid_at).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    let confirmed_at = paid_at + harness.settlement_delay;
    harness.tick(confirmed_at).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
    confirmed_at
}

/// Same through PayPal.
async fn confirm_paypal_purchase(harness: &Harness) -> OffsetDateTime {
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");
    let paid_at = OffsetDateTime::now_utc();
    harness.tick(paid_at).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    let confirmed_at = paid_at + harness.settlement_delay;
    harness.tick(confirmed_at).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
    confirmed_at
}

#[tokio::test]
async fn refund_inside_settlement_delay_blocks_confirmation_without_a_webhook() {
    let harness = harness_with_delay(Duration::from_secs(1)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    assert_eq!(harness.status(BUNDLE).await["status"], "detected");

    // Full refund; the session still says `paid` and no webhook arrives.
    harness.stripe_mock.refund("cs_test_1", 1999);
    tokio::time::sleep(harness.settlement_delay + Duration::from_millis(200)).await;
    assert_eq!(
        harness.status(BUNDLE).await,
        json!({"status": "undetected", "confirmations": 0, "amount_matched": false})
    );
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert!(!harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
}

#[tokio::test]
async fn partial_refund_blocks_worker_promotion() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    let paid_at = OffsetDateTime::now_utc();
    harness.tick(paid_at).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);

    harness.stripe_mock.refund("cs_test_1", 500);
    harness.tick(paid_at + harness.settlement_delay).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
}

#[tokio::test]
async fn dispute_before_detection_never_marks_paid() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    harness.stripe_mock.dispute("cs_test_1");
    assert_eq!(harness.status(BUNDLE).await["status"], "undetected");
    // C6: a reversal seen before any payment leaves the row `created` with
    // `reversal_seen_at` set and marks only that session `reversed`.
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.state, CorrelationState::Created);
    assert!(row.reversal_seen_at.is_some());
    assert_eq!(
        harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        crate::store::SessionStatus::Reversed
    );
    // FV-4 b: checkout refuses to mint a new session after a reversal seen before detection.
    assert_eq!(harness.checkout(BUNDLE, None).await.status().as_u16(), 409);
}

#[tokio::test]
async fn confirmed_status_is_rechecked_and_a_later_refund_withdraws_it() {
    let harness = build_harness(HarnessOptions {
        status_pull_freshness: Duration::ZERO,
        ..HarnessOptions::default()
    })
    .await;
    confirm_stripe_purchase(&harness).await;
    assert_eq!(
        harness.status(BUNDLE).await,
        json!({"status": "confirmed", "confirmations": 1, "amount_matched": true})
    );

    harness.stripe_mock.refund("cs_test_1", 1999);
    assert_eq!(
        harness.status(BUNDLE).await,
        json!({"status": "undetected", "confirmations": 0, "amount_matched": false})
    );
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    let meta = harness.memory.meta(CREATOR, BUNDLE);
    assert!(meta.reversed_after_confirm);
    assert!(meta.reversed_at.is_some());
}

#[tokio::test]
async fn confirmed_status_holds_at_detected_while_stripe_is_unreadable() {
    let harness = harness().await;
    confirm_stripe_purchase(&harness).await;
    harness.stripe_mock.fail_payment_intent_reads(true);
    assert_eq!(
        harness.status(BUNDLE).await,
        json!({"status": "detected", "confirmations": 0, "amount_matched": true})
    );
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
    harness.stripe_mock.fail_payment_intent_reads(false);
    assert_eq!(harness.status(BUNDLE).await["status"], "confirmed");
}

#[tokio::test]
async fn worker_reconciles_a_dispute_after_confirm_whose_webhook_was_lost() {
    let harness = harness().await;
    let confirmed_at = confirm_stripe_purchase(&harness).await;
    harness.stripe_mock.dispute("cs_test_1");

    // The confirming pull counts as the first check; the next one is due a
    // recheck interval later.
    harness.tick(confirmed_at + WATCH.recheck_interval).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
}

#[tokio::test]
async fn reversal_watch_respects_the_recheck_interval() {
    let harness = harness().await;
    let confirmed_at = confirm_stripe_purchase(&harness).await;
    let checked_at = harness.memory.meta(CREATOR, BUNDLE).reversal_checked_at;
    assert_eq!(checked_at, Some(confirmed_at));

    // Refunded later; a pass inside the recheck interval leaves the row.
    harness.stripe_mock.refund("cs_test_1", 1999);
    harness.tick(confirmed_at + Duration::from_secs(60)).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);

    // The next pass after the interval finds the refund.
    harness.tick(confirmed_at + WATCH.recheck_interval).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
}

#[tokio::test]
async fn reversal_watch_stops_after_the_window() {
    let harness = harness().await;
    let confirmed_at = confirm_stripe_purchase(&harness).await;
    harness.stripe_mock.refund("cs_test_1", 1999);
    harness
        .tick(confirmed_at + WATCH.window + Duration::from_secs(1))
        .await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).reversal_checked_at,
        Some(confirmed_at)
    );
}

#[tokio::test]
async fn reversal_watch_catches_stripe_refund_at_max_accepted_recheck_interval() {
    let day = 86_400u64;
    let poll = 60u64;
    assert!(crate::config::reversal_recheck_interval(day - 1, day, poll).is_err());
    assert!(crate::config::reversal_recheck_interval(day - poll + 1, day, poll).is_err());
    let max_recheck = crate::config::reversal_recheck_interval(day - poll, day, poll).unwrap();
    assert_eq!(max_recheck, Duration::from_secs(86_340));
    let watch = crate::worker::ReversalWatch::new(Duration::from_secs(day), max_recheck);

    // Phase 30s plus boundary phases 0s and 59s.
    for phase in [30u64, 0, 59] {
        let harness = harness().await;
        let confirmed_at = confirm_stripe_purchase(&harness).await;
        harness.stripe_mock.refund("cs_test_1", 1999);
        let reads_after_confirm = harness
            .stripe_mock
            .session_reads
            .load(std::sync::atomic::Ordering::SeqCst);

        let mut detected_at = None;
        for elapsed in (phase..=day + poll).step_by(poll as usize) {
            let now = confirmed_at + Duration::from_secs(elapsed);
            let fixed = crate::gate::FixedClock(now);
            harness.tick_with_watch(watch, &fixed).await;
            if harness.state(BUNDLE).await == CorrelationState::Reversed {
                detected_at = Some(elapsed);
                break;
            }
        }
        let detected = detected_at.unwrap_or_else(|| {
            panic!("phase={phase}s must detect refunded Stripe session before 1-day watch expires")
        });
        assert!(
            (86_340..=day).contains(&detected),
            "phase={phase}s should detect refund inside [86340, 86400], got {detected}s"
        );
        if phase == 30 {
            assert_eq!(detected, 86_370);
        }
        assert!(
            harness
                .stripe_mock
                .session_reads
                .load(std::sync::atomic::Ordering::SeqCst)
                > reads_after_confirm
        );
        assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
    }
}

#[tokio::test]
async fn reversal_watch_uses_tick_start_for_expiry_with_advancing_open_poll_memory() {
    let day = 86_400u64;
    let poll = 60u64;
    let max_recheck = crate::config::reversal_recheck_interval(day - poll, day, poll).unwrap();
    let watch = crate::worker::ReversalWatch::new(Duration::from_secs(day), max_recheck);

    let harness = harness().await;
    let confirmed_at = confirm_stripe_purchase(&harness).await;
    harness.stripe_mock.refund("cs_test_1", 1999);

    // Add an unrelated live open Stripe checkout (`cs_test_2`) that step 3
    // will pull before step 5 (watch_confirmed) runs.
    assert_eq!(
        harness.invoice("usd", "OPENCHECK").await.status().as_u16(),
        204
    );
    let live_exp = (confirmed_at + Duration::from_secs(2 * day)).unix_timestamp();
    harness
        .store
        .record_session(
            CREATOR,
            "OPENCHECK",
            "stripe",
            "cs_test_2",
            "https://checkout.stripe.test/c/pay/cs_test_2",
            live_exp,
            2,
            None,
            confirmed_at,
        )
        .await
        .unwrap();
    harness
        .stripe_mock
        .sessions
        .lock()
        .unwrap()
        .get_mut("cs_test_2")
        .unwrap()["expires_at"] = json!(live_exp);

    // Tick at 86,339s (1s before the 86,340s recheck interval): open checkout is
    // polled, confirmed row is too early.
    harness.stripe_mock.session_read_ids.lock().unwrap().clear();
    let early_clock = crate::gate::FixedClock(confirmed_at + Duration::from_secs(86_339));
    harness.tick_with_watch(watch, &early_clock).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).reversal_checked_at,
        Some(confirmed_at)
    );
    assert!(
        !harness
            .stripe_mock
            .session_read_ids
            .lock()
            .unwrap()
            .iter()
            .any(|id| id == "cs_test_1"),
        "confirmed session must not be read before recheck interval elapses"
    );

    // Next tick starts at 86,399s (1s before watch expiry). Polling OPENCHECK
    // advances the clock by 2s to 86,401s before step 5 runs. Because watch
    // expiry uses tick_started_at (86,399s), BUNDLE is still checked and reversed.
    harness.stripe_mock.session_read_ids.lock().unwrap().clear();
    let clock = FrozenClock::new(confirmed_at + Duration::from_secs(86_399));
    *harness.stripe_mock.session_read_clock.lock().unwrap() = Some(AdvancingClock {
        clock: clock.clone(),
        step: Duration::from_secs(2),
        only_sessions: None,
    });
    harness.tick_with_watch(watch, &clock).await;
    *harness.stripe_mock.session_read_clock.lock().unwrap() = None;

    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).reversed_at,
        Some(confirmed_at + Duration::from_secs(86_403)),
        "reversal write must record post-pull completion time, not tick start"
    );
    let (_, open_sess) = harness
        .store
        .find_session("stripe", "cs_test_2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        open_sess.last_polled_at,
        Some(confirmed_at + Duration::from_secs(86_401)),
        "open-poll write must record post-pull completion time"
    );
    let read_ids = harness.stripe_mock.session_read_ids.lock().unwrap().clone();
    assert!(read_ids.iter().any(|id| id == "cs_test_2"));
    assert!(read_ids.iter().any(|id| id == "cs_test_1"));
    assert_eq!(clock.now(), confirmed_at + Duration::from_secs(86_403));

    // A tick that STARTS after watch expiry (86,401s) still excludes expired rows.
    let expired_harness = build_harness(HarnessOptions::default()).await;
    let expired_confirmed_at = confirm_stripe_purchase(&expired_harness).await;
    expired_harness.stripe_mock.refund("cs_test_1", 1999);
    expired_harness
        .stripe_mock
        .session_read_ids
        .lock()
        .unwrap()
        .clear();
    let expired_clock = crate::gate::FixedClock(expired_confirmed_at + Duration::from_secs(86_401));
    expired_harness.tick_with_watch(watch, &expired_clock).await;
    assert_eq!(
        expired_harness.state(BUNDLE).await,
        CorrelationState::Confirmed
    );
    assert!(expired_harness
        .stripe_mock
        .session_read_ids
        .lock()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn reversal_watch_uses_tick_start_for_expiry_with_advancing_open_poll_postgres() {
    let Some((pg_store, _schema)) = crate::store::postgres_tests::isolated_store("revtick").await
    else {
        return;
    };
    let pool = pg_store.pool().clone();
    let store: Arc<dyn CorrelationStore> = Arc::new(pg_store);
    let harness = build_harness_with_store(HarnessOptions::default(), store.clone()).await;

    let day = 86_400u64;
    let poll = 60u64;
    let max_recheck = crate::config::reversal_recheck_interval(day - poll, day, poll).unwrap();
    let watch = crate::worker::ReversalWatch::new(Duration::from_secs(day), max_recheck);

    let confirmed_at = OffsetDateTime::from_unix_timestamp(
        OffsetDateTime::now_utc().unix_timestamp() + 400 * 86_400,
    )
    .unwrap();
    let live_exp = (confirmed_at + Duration::from_secs(2 * day)).unix_timestamp();

    let insert_stripe_row = |bundle: &str, sid: &str, paid: bool, refunded: bool| {
        let store = store.clone();
        let stripe_mock = harness.stripe_mock.clone();
        let bundle = bundle.to_owned();
        let sid = sid.to_owned();
        async move {
            assert_eq!(
                store
                    .insert_new(crate::store::NewCorrelation {
                        creator: CREATOR.to_owned(),
                        bundle_id: bundle.clone(),
                        lock_resource: format!("{CREATOR}/pub/locks.app/{bundle}.json"),
                        reader: READER.to_owned(),
                        asset: "USD".to_owned(),
                        amount_minor: 1999,
                    })
                    .await
                    .unwrap(),
                crate::store::InsertOutcome::Inserted
            );
            assert!(store
                .record_session(
                    CREATOR,
                    &bundle,
                    "stripe",
                    &sid,
                    &format!("https://checkout.stripe.test/c/pay/{sid}"),
                    live_exp,
                    1,
                    None,
                    confirmed_at - Duration::from_secs(600),
                )
                .await
                .unwrap());
            let pi = format!("pi_{sid}");
            let ch = format!("ch_{sid}");
            stripe_mock.sessions.lock().unwrap().insert(
                sid.clone(),
                json!({
                    "id": sid,
                    "object": "checkout.session",
                    "status": if paid { "complete" } else { "open" },
                    "payment_status": if paid { "paid" } else { "unpaid" },
                    "payment_intent": pi,
                    "amount_total": 1999,
                    "currency": "usd",
                    "expires_at": live_exp,
                }),
            );
            stripe_mock.charges.lock().unwrap().insert(
                ch.clone(),
                json!({
                    "id": ch,
                    "object": "charge",
                    "status": "succeeded",
                    "amount": 1999,
                    "amount_refunded": if refunded { 1999 } else { 0 },
                    "refunded": refunded,
                    "disputed": false,
                    "payment_intent": pi,
                }),
            );
        }
    };

    insert_stripe_row("CONFIRMEDPG", "cs_pg_confirmed", true, true).await;
    store
        .mark_session_paid(
            CREATOR,
            "CONFIRMEDPG",
            "stripe",
            "cs_pg_confirmed",
            true,
            Some("pi_cs_pg_confirmed"),
            confirmed_at - Duration::from_secs(300),
        )
        .await
        .unwrap();
    assert!(store
        .mark_confirmed(CREATOR, "CONFIRMEDPG", "cs_pg_confirmed", confirmed_at)
        .await
        .unwrap());
    insert_stripe_row("OPENPG", "cs_pg_open", false, false).await;

    // Tick at 86,339s (1s before recheck interval): open checkout is polled;
    // confirmed row is untouched in Postgres.
    harness.stripe_mock.session_read_ids.lock().unwrap().clear();
    let early_clock = crate::gate::FixedClock(confirmed_at + Duration::from_secs(86_339));
    harness.tick_with_watch(watch, &early_clock).await;
    let (state_early, checked_early): (String, Option<OffsetDateTime>) = sqlx::query_as(
        "SELECT state, reversal_checked_at FROM correlations WHERE creator = $1 AND bundle_id = $2",
    )
    .bind(CREATOR)
    .bind("CONFIRMEDPG")
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state_early, "confirmed");
    assert_eq!(checked_early, Some(confirmed_at));
    assert!(!harness
        .stripe_mock
        .session_read_ids
        .lock()
        .unwrap()
        .iter()
        .any(|id| id == "cs_pg_confirmed"));

    // Tick starts at 86,399s (59s offset). Polling OPENPG advances the clock
    // by 2s to 86,401s before step 5 runs. Postgres must still select
    // CONFIRMEDPG using tick_started_at (86,399s) and reverse it.
    harness.stripe_mock.session_read_ids.lock().unwrap().clear();
    let clock = FrozenClock::new(confirmed_at + Duration::from_secs(86_399));
    *harness.stripe_mock.session_read_clock.lock().unwrap() = Some(AdvancingClock {
        clock: clock.clone(),
        step: Duration::from_secs(2),
        only_sessions: Some(
            ["cs_pg_open".to_owned(), "cs_pg_confirmed".to_owned()]
                .into_iter()
                .collect(),
        ),
    });
    harness.tick_with_watch(watch, &clock).await;
    *harness.stripe_mock.session_read_clock.lock().unwrap() = None;

    let (state_after, reversed_after_confirm, reversed_at): (String, bool, Option<OffsetDateTime>) =
        sqlx::query_as(
            "SELECT state, reversed_after_confirm, reversed_at FROM correlations WHERE creator = $1 AND bundle_id = $2",
        )
        .bind(CREATOR)
        .bind("CONFIRMEDPG")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state_after, "reversed");
    assert!(reversed_after_confirm);
    assert_eq!(
        reversed_at,
        Some(confirmed_at + Duration::from_secs(86_403)),
        "Postgres reversal write must record post-pull completion time, not tick start"
    );
    let open_polled_at: Option<OffsetDateTime> = sqlx::query_scalar(
        "SELECT last_polled_at FROM checkout_sessions WHERE processor = 'stripe' AND session_id = 'cs_pg_open'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        open_polled_at,
        Some(confirmed_at + Duration::from_secs(86_401))
    );
    let read_ids = harness.stripe_mock.session_read_ids.lock().unwrap().clone();
    assert!(read_ids.iter().any(|id| id == "cs_pg_open"));
    assert!(read_ids.iter().any(|id| id == "cs_pg_confirmed"));

    // A tick that STARTS after watch expiry (86,401s) still excludes expired rows in Postgres.
    insert_stripe_row("EXPIREDPG", "cs_pg_expired", true, true).await;
    store
        .mark_session_paid(
            CREATOR,
            "EXPIREDPG",
            "stripe",
            "cs_pg_expired",
            true,
            Some("pi_cs_pg_expired"),
            confirmed_at - Duration::from_secs(300),
        )
        .await
        .unwrap();
    assert!(store
        .mark_confirmed(CREATOR, "EXPIREDPG", "cs_pg_expired", confirmed_at)
        .await
        .unwrap());
    harness.stripe_mock.session_read_ids.lock().unwrap().clear();
    let expired_clock = crate::gate::FixedClock(confirmed_at + Duration::from_secs(86_401));
    harness.tick_with_watch(watch, &expired_clock).await;
    let (expired_state, expired_rev): (String, bool) = sqlx::query_as(
        "SELECT state, reversed_after_confirm FROM correlations WHERE creator = $1 AND bundle_id = $2",
    )
    .bind(CREATOR)
    .bind("EXPIREDPG")
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(expired_state, "confirmed");
    assert!(!expired_rev);
    assert!(!harness
        .stripe_mock
        .session_read_ids
        .lock()
        .unwrap()
        .iter()
        .any(|id| id == "cs_pg_expired"));
}

#[tokio::test]
async fn reversal_watch_backs_off_unavailable_rows_and_recovers() {
    let harness = harness().await;
    let confirmed_at = confirm_stripe_purchase(&harness).await;
    harness.stripe_mock.fail_payment_intent_reads(true);
    let due = confirmed_at + WATCH.recheck_interval;
    harness.tick(due).await;
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).reversal_checked_at,
        Some(confirmed_at),
        "an unanswered check is not recorded as a successful check"
    );
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).reversal_retry_after,
        Some(due + WATCH.failure_backoff_base),
        "first failure schedules retry after base backoff"
    );
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .reversal_failures,
        1
    );

    // 60 seconds later is still inside the 120s backoff window: must not retry yet.
    let reads_after_first_fail = harness
        .stripe_mock
        .session_reads
        .load(std::sync::atomic::Ordering::SeqCst);
    harness.tick(due + Duration::from_secs(60)).await;
    assert_eq!(
        harness
            .stripe_mock
            .session_reads
            .load(std::sync::atomic::Ordering::SeqCst),
        reads_after_first_fail,
        "backed-off row must not be hammered every 60s"
    );

    // At due + 120s it retries; a second failure doubles backoff to 240s.
    let second_attempt = due + WATCH.failure_backoff_base;
    harness.tick(second_attempt).await;
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).reversal_retry_after,
        Some(second_attempt + WATCH.failure_backoff_base * 2),
        "second failure doubles retry backoff"
    );
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .reversal_failures,
        2
    );

    // Once the processor recovers and the backoff elapses, a clean check resets
    // failure state and a later refund is detected on schedule.
    harness.stripe_mock.fail_payment_intent_reads(false);
    let third_attempt = second_attempt + WATCH.failure_backoff_base * 2;
    harness.tick(third_attempt).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).reversal_checked_at,
        Some(third_attempt)
    );
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).reversal_retry_after,
        None
    );
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .reversal_failures,
        0
    );

    harness.stripe_mock.dispute("cs_test_1");
    harness.tick(third_attempt + WATCH.recheck_interval).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
}

#[tokio::test]
async fn reversal_watch_backoff_prevents_failing_rows_from_starving_healthy_rows() {
    let harness = harness().await;
    let now = harness.clock.now();
    let failing_count = crate::store::REVERSAL_CHECK_BATCH_LIMIT + 5;

    for idx in 0..failing_count {
        let bundle = format!("FAIL_{idx:03}");
        let sid = format!("cs_missing_{idx}");
        harness
            .store
            .insert_new(crate::store::NewCorrelation {
                creator: CREATOR.to_owned(),
                bundle_id: bundle.clone(),
                lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
                reader: READER.to_owned(),
                asset: "USD".to_owned(),
                amount_minor: 1999,
            })
            .await
            .unwrap();
        // Session ID is absent from MockStripe so reads return 404 -> Unavailable.
        assert!(harness
            .store
            .record_session(
                CREATOR,
                &bundle,
                "stripe",
                &sid,
                "https://checkout.stripe.test/missing",
                now.unix_timestamp() + 3600,
                1,
                None,
                now - Duration::from_secs(600),
            )
            .await
            .unwrap());
        harness
            .store
            .mark_session_paid(
                CREATOR,
                &bundle,
                "stripe",
                &sid,
                true,
                Some(&format!("pi_missing_{idx}")),
                now,
            )
            .await
            .unwrap();
        assert!(harness
            .store
            .mark_confirmed(CREATOR, &bundle, &sid, now)
            .await
            .unwrap());
    }

    // Add a healthy confirmed row right after the failing rows and refund it.
    let confirmed_at = confirm_stripe_purchase(&harness).await;
    harness.stripe_mock.refund("cs_test_1", 1999);

    let due = confirmed_at + WATCH.recheck_interval + Duration::from_secs(1);
    // Tick 1 hits the first batch of failing rows and backs them off by 120s.
    harness.tick(due).await;
    // Tick 2 (60s later) skips the backed-off failing rows and checks HEALTHY.
    harness.tick(due + Duration::from_secs(60)).await;
    assert_eq!(
        harness.state(BUNDLE).await,
        CorrelationState::Reversed,
        "healthy confirmed row must not be starved by failing rows"
    );
    assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
}

#[tokio::test]
async fn reversal_webhook_remains_immediate_during_worker_backoff() {
    let harness = harness().await;
    let confirmed_at = confirm_stripe_purchase(&harness).await;
    harness.stripe_mock.fail_payment_intent_reads(true);
    let due = confirmed_at + WATCH.recheck_interval;
    harness.tick(due).await;
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).reversal_retry_after,
        Some(due + WATCH.failure_backoff_base)
    );

    // Webhook arrives immediately while the worker row is backed off.
    harness.stripe_mock.fail_payment_intent_reads(false);
    harness.stripe_mock.refund("cs_test_1", 1999);
    let event = json!({
        "id": "evt_refund_during_backoff",
        "type": "charge.refunded",
        "data": {"object": {"id": "ch_cs_test_1", "object": "charge"}}
    });
    assert_eq!(harness.send_webhook(&event).await.status().as_u16(), 200);
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
}

#[tokio::test]
async fn open_poll_does_not_starve_behind_200_abandoned_or_live_checkouts() {
    let harness = harness().await;
    let now = harness.clock.now();
    let expired_at = now.unix_timestamp() - 48 * 3600;
    let live_expires_at = now.unix_timestamp() + 3600;

    // 205 abandoned checkouts expired well past the 24h grace window.
    for idx in 0..205 {
        let bundle = format!("OLD_ABANDONED_{idx:03}");
        let session_id = format!("cs_abandoned_{idx}");
        harness.stripe_mock.sessions.lock().unwrap().insert(
            session_id.clone(),
            json!({
                "id": session_id,
                "url": "https://checkout.stripe.test/abandoned",
                "status": "expired",
                "payment_status": "unpaid",
                "amount_total": 1999,
                "currency": "usd",
                "expires_at": expired_at,
            }),
        );
        harness
            .store
            .insert_new(crate::store::NewCorrelation {
                creator: CREATOR.to_owned(),
                bundle_id: bundle.clone(),
                lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
                reader: READER.to_owned(),
                asset: "USD".to_owned(),
                amount_minor: 1999,
            })
            .await
            .unwrap();
        assert!(harness
            .store
            .record_session(
                CREATOR,
                &bundle,
                "stripe",
                &session_id,
                "https://checkout.stripe.test/abandoned",
                expired_at,
                1,
                None,
                now - Duration::from_secs(48 * 3600),
            )
            .await
            .unwrap());
    }

    // 210 live open checkouts.
    for idx in 0..210 {
        let bundle = format!("LIVE_OPEN_{idx:03}");
        let session_id = format!("cs_live_open_{idx}");
        harness.stripe_mock.sessions.lock().unwrap().insert(
            session_id.clone(),
            json!({
                "id": session_id,
                "url": "https://checkout.stripe.test/live",
                "status": "open",
                "payment_status": "unpaid",
                "amount_total": 1999,
                "currency": "usd",
                "expires_at": live_expires_at,
            }),
        );
        harness
            .store
            .insert_new(crate::store::NewCorrelation {
                creator: CREATOR.to_owned(),
                bundle_id: bundle.clone(),
                lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
                reader: READER.to_owned(),
                asset: "USD".to_owned(),
                amount_minor: 1999,
            })
            .await
            .unwrap();
        assert!(harness
            .store
            .record_session(
                CREATOR,
                &bundle,
                "stripe",
                &session_id,
                "https://checkout.stripe.test/live",
                live_expires_at,
                1,
                None,
                now - Duration::from_secs(600) + Duration::from_millis(idx as u64),
            )
            .await
            .unwrap());
    }

    // Newest checkout #211 is paid at Stripe (lost webhook).
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");

    // Tick 1 polls the first 200 live checkouts and advances their last_polled_at;
    // Tick 2 polls the remaining 11 including BUNDLE.
    let poll_now = now + Duration::from_secs(1);
    harness.tick(poll_now).await;
    harness.tick(poll_now + Duration::from_secs(60)).await;
    assert_eq!(
        harness.state(BUNDLE).await,
        CorrelationState::Paid,
        "newer checkout must be polled via round-robin and never starved"
    );

    // Paid row promotes cleanly once settlement_delay elapses.
    harness
        .tick(poll_now + Duration::from_secs(60) + harness.settlement_delay)
        .await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
}

#[tokio::test]
async fn worker_created_checkouts_are_not_starved_by_200_persistent_paid_rows() {
    let harness = harness().await;
    let now = harness.clock.now();
    let live_expires_at = now.unix_timestamp() + 3600;

    // 200 persistent paid rows (amount_matched = false never promotes).
    for idx in 0..200 {
        let bundle = format!("MISMATCH_PAID_{idx:03}");
        let session_id = format!("cs_mismatch_{idx}");
        harness.stripe_mock.sessions.lock().unwrap().insert(
            session_id.clone(),
            json!({
                "id": session_id,
                "url": "https://checkout.stripe.test/mismatch",
                "status": "complete",
                "payment_status": "paid",
                "payment_intent": format!("pi_{session_id}"),
                "amount_total": 999,
                "currency": "usd",
                "expires_at": live_expires_at,
            }),
        );
        harness.stripe_mock.charges.lock().unwrap().insert(
            format!("ch_{session_id}"),
            json!({
                "id": format!("ch_{session_id}"),
                "object": "charge",
                "status": "succeeded",
                "amount": 999,
                "amount_refunded": 0,
                "refunded": false,
                "disputed": false,
                "payment_intent": format!("pi_{session_id}"),
            }),
        );
        harness
            .store
            .insert_new(crate::store::NewCorrelation {
                creator: CREATOR.to_owned(),
                bundle_id: bundle.clone(),
                lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
                reader: READER.to_owned(),
                asset: "USD".to_owned(),
                amount_minor: 1999,
            })
            .await
            .unwrap();
        assert!(harness
            .store
            .record_session(
                CREATOR,
                &bundle,
                "stripe",
                &session_id,
                "https://checkout.stripe.test/mismatch",
                live_expires_at,
                1,
                None,
                now - Duration::from_secs(600),
            )
            .await
            .unwrap());
        harness
            .store
            .mark_session_paid(
                CREATOR,
                &bundle,
                "stripe",
                &session_id,
                false,
                Some(&format!("pi_{session_id}")),
                now,
            )
            .await
            .unwrap();
    }

    // One live created checkout paid at Stripe whose webhook was lost.
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");

    // On the very first tick, open sessions run in their own pass and detect BUNDLE.
    harness.tick(now).await;
    assert_eq!(
        harness.state(BUNDLE).await,
        CorrelationState::Paid,
        "200 persistent paid rows must never starve a live created checkout"
    );
}

#[tokio::test]
async fn worker_recovers_paid_checkout_after_processor_outage_past_expiry_grace() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let expires_at = harness
        .store
        .get(CREATOR, BUNDLE)
        .await
        .unwrap()
        .unwrap()
        .checkout_expires_at
        .unwrap();
    let grace_end = OffsetDateTime::from_unix_timestamp(expires_at).unwrap()
        + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE;

    // Buyer paid before expiry, webhook lost, Stripe PaymentIntent reads fail
    // across the entire expiry + 24h grace window.
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    harness.stripe_mock.fail_payment_intent_reads(true);

    // During active grace window: pull returns Unavailable; stays created & open.
    harness.tick(grace_end - Duration::from_secs(3600)).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Created);
    assert_eq!(
        harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open
    );

    // Past 24h grace cutoff while outage persists: aged tail polls once and
    // records last_polled_at without closing the unverified session.
    let after_grace = grace_end + Duration::from_secs(60);
    harness.tick(after_grace).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Created);
    let (_, sess_after) = harness
        .store
        .find_session("stripe", "cs_test_1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sess_after.status, SessionStatus::Open);
    assert_eq!(sess_after.last_polled_at, Some(after_grace));

    // 60s later is inside the 12h aged recheck interval: no hammering.
    let reads_before = harness
        .stripe_mock
        .session_reads
        .load(std::sync::atomic::Ordering::SeqCst);
    harness.tick(after_grace + Duration::from_secs(60)).await;
    assert_eq!(
        harness
            .stripe_mock
            .session_reads
            .load(std::sync::atomic::Ordering::SeqCst),
        reads_before,
        "aged tail must pace retries at AGED_OPEN_RECHECK_INTERVAL"
    );

    // 12 hours later Stripe recovers; aged tail detects payment and promotes it.
    harness.stripe_mock.fail_payment_intent_reads(false);
    let recovery_tick = after_grace + crate::worker::AGED_OPEN_RECHECK_INTERVAL;
    harness.tick(recovery_tick).await;
    assert_eq!(
        harness.state(BUNDLE).await,
        CorrelationState::Paid,
        "paid checkout must be recovered after outage past 24h expiry grace"
    );
    harness.tick(recovery_tick + harness.settlement_delay).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
}

#[tokio::test]
async fn worker_retires_expired_checkouts_only_after_terminal_unpaid_verification() {
    let harness = harness().await;

    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let expires_at = harness
        .store
        .get(CREATOR, BUNDLE)
        .await
        .unwrap()
        .unwrap()
        .checkout_expires_at
        .unwrap();
    let grace_end = OffsetDateTime::from_unix_timestamp(expires_at).unwrap()
        + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE;

    // While Stripe still reports `status: "open"`, the session is NOT terminally
    // unpaid and must stay Open in the aged tail.
    let first_post_grace = grace_end + Duration::from_secs(60);
    harness.tick(first_post_grace).await;
    assert_eq!(
        harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "non-terminal open session must not close"
    );

    // Once Stripe marks the session terminally `status: "expired"` + `payment_status: "unpaid"`,
    // the next 12h aged-tail poll closes and retires it.
    harness
        .stripe_mock
        .set_session_status("cs_test_1", "expired");
    let verify_time = first_post_grace + crate::worker::AGED_OPEN_RECHECK_INTERVAL;
    harness.tick(verify_time).await;
    assert_eq!(
        harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed
    );

    // Subsequent ticks (even 24h later) perform zero reads for the closed session.
    let reads_after_verify = harness
        .stripe_mock
        .session_reads
        .load(std::sync::atomic::Ordering::SeqCst);
    harness
        .tick(verify_time + Duration::from_secs(86_400))
        .await;
    assert_eq!(
        harness
            .stripe_mock
            .session_reads
            .load(std::sync::atomic::Ordering::SeqCst),
        reads_after_verify,
        "terminally closed expired session must stay retired"
    );
}

#[tokio::test]
async fn worker_keeps_pending_stripe_async_and_pending_charge_in_aged_tail_until_settled() {
    let harness = harness().await;

    // Checkout 1: Stripe async payment submitted (`status: "complete"`, `payment_status: "unpaid"`).
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let expires_at = harness
        .store
        .get(CREATOR, BUNDLE)
        .await
        .unwrap()
        .unwrap()
        .checkout_expires_at
        .unwrap();
    harness.stripe_mock.set_complete_unpaid_pi_with_charge(
        "cs_test_1",
        "processing",
        None,
        Some("pending"),
    );

    // Checkout 2: Stripe `payment_status: "paid"` but charge is still `"pending"`.
    assert_eq!(
        harness
            .invoice("usd", "PENDINGCHARGE")
            .await
            .status()
            .as_u16(),
        204
    );
    harness.stripe_mock.set_payment_status("cs_test_2", "paid");
    harness
        .stripe_mock
        .charges
        .lock()
        .unwrap()
        .get_mut("ch_cs_test_2")
        .unwrap()["status"] = json!("pending");

    let grace_end = OffsetDateTime::from_unix_timestamp(expires_at).unwrap()
        + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE;
    let first_post_grace = grace_end + Duration::from_secs(60);

    // First post-grace pull observes pending states on both sessions: neither may close.
    harness.tick(first_post_grace).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Created);
    assert_eq!(
        harness.state("PENDINGCHARGE").await,
        CorrelationState::Created
    );
    assert_eq!(
        harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "async Stripe complete+unpaid session must stay Open"
    );
    assert_eq!(
        harness
            .store
            .find_session("stripe", "cs_test_2")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "pending Stripe charge must stay Open"
    );

    // 12 hours later both payments clear at Stripe (webhooks lost); aged tail
    // detects both as Paid and the next tick promotes both to Confirmed.
    harness
        .stripe_mock
        .payment_intents
        .lock()
        .unwrap()
        .remove("pi_cs_test_1");
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    harness
        .stripe_mock
        .charges
        .lock()
        .unwrap()
        .get_mut("ch_cs_test_2")
        .unwrap()["status"] = json!("succeeded");
    let settled_tick = first_post_grace + crate::worker::AGED_OPEN_RECHECK_INTERVAL;
    harness.tick(settled_tick).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    assert_eq!(harness.state("PENDINGCHARGE").await, CorrelationState::Paid);

    harness.tick(settled_tick + harness.settlement_delay).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
    assert_eq!(
        harness.state("PENDINGCHARGE").await,
        CorrelationState::Confirmed
    );
}

#[tokio::test]
async fn worker_retires_failed_stripe_async_charge_without_horizon_alert() {
    let harness = harness().await;

    for bundle in [
        "ASYNCFAIL",
        "ASYNCPEND",
        "ASYNCLATEFAIL",
        "ASYNCNOCHG",
        "ASYNCUNAVAIL",
        "ASYNCNOSTATUS",
    ] {
        assert_eq!(harness.invoice("usd", bundle).await.status().as_u16(), 204);
    }

    let expires_at = harness
        .store
        .get(CREATOR, "ASYNCFAIL")
        .await
        .unwrap()
        .unwrap()
        .checkout_expires_at
        .unwrap();
    let grace_end = OffsetDateTime::from_unix_timestamp(expires_at).unwrap()
        + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE;

    // 1: failed async payment (`requires_payment_method` + failed charge)
    harness.stripe_mock.set_complete_unpaid_pi_with_charge(
        "cs_test_1",
        "requires_payment_method",
        None,
        Some("failed"),
    );
    // 2: still processing (`processing` + pending charge)
    harness.stripe_mock.set_complete_unpaid_pi_with_charge(
        "cs_test_2",
        "processing",
        None,
        Some("pending"),
    );
    // 3: starts pending, transitions to failed 12h later
    harness.stripe_mock.set_complete_unpaid_pi_with_charge(
        "cs_test_3",
        "processing",
        None,
        Some("pending"),
    );
    // 4: processing with `latest_charge: null`
    {
        let mut sessions = harness.stripe_mock.sessions.lock().unwrap();
        let s4 = sessions.get_mut("cs_test_4").unwrap();
        s4["status"] = json!("complete");
        s4["payment_status"] = json!("unpaid");
        s4["payment_intent"] = json!("pi_cs_test_4");
    }
    harness
        .stripe_mock
        .intents_without_charge
        .lock()
        .unwrap()
        .insert("pi_cs_test_4".to_owned());
    // 5: PaymentIntent read returns 503
    {
        let mut sessions = harness.stripe_mock.sessions.lock().unwrap();
        let s5 = sessions.get_mut("cs_test_5").unwrap();
        s5["status"] = json!("complete");
        s5["payment_status"] = json!("unpaid");
        s5["payment_intent"] = json!("pi_cs_test_5");
    }
    harness
        .stripe_mock
        .failing_payment_intents
        .lock()
        .unwrap()
        .insert("pi_cs_test_5".to_owned());
    // 6: PaymentIntent omits `status` field but carries failed `latest_charge`
    {
        let mut sessions = harness.stripe_mock.sessions.lock().unwrap();
        let s6 = sessions.get_mut("cs_test_6").unwrap();
        s6["status"] = json!("complete");
        s6["payment_status"] = json!("unpaid");
        s6["payment_intent"] = json!("pi_cs_test_6");
    }
    harness.stripe_mock.payment_intents.lock().unwrap().insert(
        "pi_cs_test_6".to_owned(),
        json!({
            "id": "pi_cs_test_6",
            "object": "payment_intent",
            "latest_charge": {
                "id": "ch_cs_test_6",
                "object": "charge",
                "status": "failed",
                "amount": 1999,
                "amount_refunded": 0,
                "refunded": false,
                "disputed": false,
                "payment_intent": "pi_cs_test_6",
            }
        }),
    );

    // First post-grace tick: failed async charges close immediately; pending,
    // missing-charge, and unavailable intents remain Open in the aged tail.
    let first_post_grace = grace_end + Duration::from_secs(60);
    harness.tick(first_post_grace).await;
    for sid in ["cs_test_1", "cs_test_6"] {
        assert_eq!(
            harness
                .store
                .find_session("stripe", sid)
                .await
                .unwrap()
                .unwrap()
                .1
                .status,
            SessionStatus::Closed,
            "{sid} failed charge on complete+unpaid Stripe session must close"
        );
    }
    for sid in ["cs_test_2", "cs_test_3", "cs_test_4", "cs_test_5"] {
        assert_eq!(
            harness
                .store
                .find_session("stripe", sid)
                .await
                .unwrap()
                .unwrap()
                .1
                .status,
            SessionStatus::Open,
            "{sid} must stay Open in the aged reconciliation tail"
        );
    }

    // 12 hours later: ASYNCLATEFAIL transitions from pending to failed.
    harness.stripe_mock.set_complete_unpaid_pi_with_charge(
        "cs_test_3",
        "requires_payment_method",
        None,
        Some("failed"),
    );
    harness.stripe_mock.session_read_ids.lock().unwrap().clear();
    let mid_tail = first_post_grace + crate::worker::AGED_OPEN_RECHECK_INTERVAL;
    harness.tick(mid_tail).await;
    let mid_reads = harness.stripe_mock.session_read_ids.lock().unwrap().clone();
    assert!(
        !mid_reads.iter().any(|id| id == "cs_test_1"),
        "closed failed async session must not be re-polled"
    );
    assert_eq!(
        harness
            .store
            .find_session("stripe", "cs_test_3")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed,
        "async session whose pending charge later fails must close cleanly"
    );

    // Past the 30-day horizon: closed failed-charge sessions must NOT emit a
    // horizon ALERT; still-open sessions MUST all be alerted.
    let horizon_tick =
        grace_end + crate::worker::AGED_OPEN_RECONCILIATION_HORIZON + Duration::from_secs(60);
    harness.tick(horizon_tick).await;
    for sid in ["cs_test_1", "cs_test_3", "cs_test_6"] {
        assert!(
            !harness.memory.is_aged_alerted("stripe", sid),
            "closed failed Stripe async session {sid} must not emit a horizon ALERT"
        );
    }
    for sid in ["cs_test_2", "cs_test_4", "cs_test_5"] {
        assert!(
            harness.memory.is_aged_alerted("stripe", sid),
            "unverified Stripe async session {sid} must emit a horizon ALERT"
        );
    }
}

#[tokio::test]
async fn worker_timestamps_each_row_observation_with_advancing_clock() {
    // Part A: slow earlier active pulls must not backdate paid_at or consume
    // the settlement delay on subsequent active or aged checkouts.
    let delay = Duration::from_secs(300);
    let harness = harness_with_delay(delay).await;
    let base = harness.clock.now();

    for idx in 0..16 {
        let bundle = format!("SLOW{idx:02}");
        assert_eq!(harness.invoice("usd", &bundle).await.status().as_u16(), 204);
        let sid = format!("cs_test_{}", idx + 1);
        harness.memory.set_session_minted_at(
            "stripe",
            &sid,
            base - Duration::from_secs(1000 - idx as u64),
        );
    }
    assert_eq!(
        harness.invoice("usd", "LATEPAID").await.status().as_u16(),
        204
    );
    harness
        .memory
        .set_session_minted_at("stripe", "cs_test_17", base - Duration::from_secs(500));
    harness.stripe_mock.set_payment_status("cs_test_17", "paid");

    assert_eq!(
        harness.invoice("usd", "AGEDLATE").await.status().as_u16(),
        204
    );
    let aged_exp = (base - crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE - Duration::from_secs(3600))
        .unix_timestamp();
    harness
        .store
        .record_session(
            CREATOR,
            "AGEDLATE",
            "stripe",
            "cs_test_18_aged",
            "https://checkout.stripe.test/c/pay/cs_test_18_aged",
            aged_exp,
            2,
            None,
            base - Duration::from_secs(48 * 3600),
        )
        .await
        .unwrap();
    // Close the superseded attempt 1 so only the aged session runs in the aged tail.
    harness
        .store
        .close_session(CREATOR, "AGEDLATE", "stripe", "cs_test_18", base)
        .await
        .unwrap();
    harness.stripe_mock.sessions.lock().unwrap().insert(
        "cs_test_18_aged".to_owned(),
        json!({
            "id": "cs_test_18_aged",
            "object": "checkout.session",
            "status": "complete",
            "payment_status": "paid",
            "payment_intent": "pi_cs_test_18_aged",
            "amount_total": 1999,
            "currency": "usd",
            "expires_at": aged_exp,
        }),
    );
    harness.stripe_mock.charges.lock().unwrap().insert(
        "ch_cs_test_18_aged".to_owned(),
        json!({
            "id": "ch_cs_test_18_aged",
            "object": "charge",
            "status": "succeeded",
            "amount": 1999,
            "amount_refunded": 0,
            "refunded": false,
            "disputed": false,
            "payment_intent": "pi_cs_test_18_aged",
        }),
    );

    let clock = FrozenClock::new(base);
    *harness.stripe_mock.session_read_clock.lock().unwrap() = Some(AdvancingClock {
        clock: clock.clone(),
        step: Duration::from_secs(20),
        only_sessions: None,
    });
    harness.tick_with_watch(WATCH, &clock).await;
    *harness.stripe_mock.session_read_clock.lock().unwrap() = None;

    // Step 3 runs 16 unpaid active pulls (320s) + LATEPAID (340s) + AGEDLATE (360s);
    // Step 4 re-pulls LATEPAID (+20s) and AGEDLATE (+20s) but neither is past delay yet!
    let late_paid = harness
        .store
        .get(CREATOR, "LATEPAID")
        .await
        .unwrap()
        .unwrap();
    let aged_paid = harness
        .store
        .get(CREATOR, "AGEDLATE")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(late_paid.state, CorrelationState::Paid);
    assert_eq!(aged_paid.state, CorrelationState::Paid);
    assert_eq!(
        late_paid.paid_at,
        Some(base + Duration::from_secs(340)),
        "LATEPAID paid_at must reflect post-pull observation time, not batch start"
    );
    assert_eq!(
        aged_paid.paid_at,
        Some(base + Duration::from_secs(360)),
        "AGEDLATE paid_at must reflect post-pull observation time, not batch start"
    );
    // At base + 341s (> base + 300s settlement_delay), LATEPAID was observed
    // only 1s ago, so report() must hold at Detected instead of promoting.
    assert!(
        matches!(
            crate::state::report(&late_paid, base + Duration::from_secs(341), delay, 6),
            crate::state::Report::Immediate(crate::wire::TransactionStatus {
                status: crate::wire::StatusKind::Detected,
                ..
            })
        ),
        "slow earlier pulls must not consume the settlement delay"
    );
    harness.tick(base + Duration::from_secs(660)).await;
    assert_eq!(harness.state("LATEPAID").await, CorrelationState::Confirmed);
    assert_eq!(harness.state("AGEDLATE").await, CorrelationState::Confirmed);

    // Part B: slow earlier reversal checks must not consume the retry backoff
    // of a later Unavailable check.
    let rev_harness = harness_with_delay(delay).await;
    let t_confirm = base;
    for idx in 0..8 {
        let bundle = if idx < 7 {
            format!("REV{idx:02}")
        } else {
            "REVFAIL".to_owned()
        };
        assert_eq!(
            rev_harness.invoice("usd", &bundle).await.status().as_u16(),
            204
        );
        let sid = format!("cs_test_{}", idx + 1);
        rev_harness.stripe_mock.set_payment_status(&sid, "paid");
        rev_harness
            .store
            .mark_session_paid(
                CREATOR,
                &bundle,
                "stripe",
                &sid,
                true,
                Some(&format!("pi_{sid}")),
                t_confirm,
            )
            .await
            .unwrap();
        assert!(rev_harness
            .store
            .mark_confirmed(CREATOR, &bundle, &sid, t_confirm)
            .await
            .unwrap());
        rev_harness
            .store
            .mark_reversal_checked(
                CREATOR,
                &bundle,
                t_confirm + Duration::from_secs(idx as u64 + 1),
            )
            .await
            .unwrap();
    }
    rev_harness
        .stripe_mock
        .failing_payment_intents
        .lock()
        .unwrap()
        .insert("pi_cs_test_8".to_owned());

    let t_watch = t_confirm + WATCH.recheck_interval + Duration::from_secs(60);
    let rev_clock = FrozenClock::new(t_watch);
    *rev_harness.stripe_mock.session_read_clock.lock().unwrap() = Some(AdvancingClock {
        clock: rev_clock.clone(),
        step: Duration::from_secs(20),
        only_sessions: None,
    });
    rev_harness.tick_with_watch(WATCH, &rev_clock).await;
    *rev_harness.stripe_mock.session_read_clock.lock().unwrap() = None;

    // 7 healthy checks take 140s (> 120s base backoff); REVFAIL fails at +160s.
    assert_eq!(
        rev_harness
            .memory
            .meta(CREATOR, "REV06")
            .reversal_checked_at,
        Some(t_watch + Duration::from_secs(140))
    );
    let rev_fail_meta = rev_harness.memory.meta(CREATOR, "REVFAIL");
    assert_eq!(
        rev_fail_meta.reversal_failed_at,
        Some(t_watch + Duration::from_secs(160)),
        "reversal_failed_at must record when the pull failed, not batch start"
    );
    assert_eq!(
        rev_fail_meta.reversal_retry_after,
        Some(t_watch + Duration::from_secs(280)),
        "reversal_retry_after must grant the full 120s backoff from failure time"
    );

    let before_retry = t_watch + Duration::from_secs(200);
    let due_early = rev_harness
        .store
        .confirmed_due_for_reversal_check(
            before_retry - WATCH.window,
            before_retry - WATCH.recheck_interval,
            before_retry,
        )
        .await
        .unwrap();
    assert!(
        !due_early.iter().any(|row| row.bundle_id == "REVFAIL"),
        "REVFAIL must remain in backoff before observed_at + 120s"
    );

    let at_retry = t_watch + Duration::from_secs(280);
    let due_now = rev_harness
        .store
        .confirmed_due_for_reversal_check(
            at_retry - WATCH.window,
            at_retry - WATCH.recheck_interval,
            at_retry,
        )
        .await
        .unwrap();
    assert!(
        due_now.iter().any(|row| row.bundle_id == "REVFAIL"),
        "REVFAIL must become due once the full 120s backoff elapses"
    );
}

#[tokio::test]
async fn worker_does_not_confirm_paypal_payment_refunded_during_pre_deadline_dispute_lookup() {
    let delay = Duration::from_secs(300);
    let harness = harness_paypal_only(delay).await;

    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");

    let t_paid = harness.clock.now();
    harness.tick(t_paid).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    assert_eq!(
        harness
            .store
            .get(CREATOR, BUNDLE)
            .await
            .unwrap()
            .unwrap()
            .paid_at,
        Some(t_paid)
    );

    // Pull starts at second 295 (before the 300s settlement deadline), reads
    // the COMPLETED capture, and while the dispute lookup runs the capture is
    // refunded (at second 298) and the lookup completes at second 305.
    let clock = FrozenClock::new(t_paid + Duration::from_secs(295));
    let clock_for_hook = clock.clone();
    *harness.paypal_mock.on_next_dispute_list.lock().unwrap() = Some(Box::new(move |mock| {
        mock.set_capture_status("pporder_1", "REFUNDED");
        clock_for_hook.set_now(t_paid + Duration::from_secs(305));
    }));

    harness.tick_with_watch(WATCH, &clock).await;
    assert_eq!(
        harness.state(BUNDLE).await,
        CorrelationState::Paid,
        "a pull started before the settlement deadline must not confirm on a pre-deadline capture"
    );
    assert!(
        !harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm,
        "row must not have been confirmed before the refund"
    );
    assert_eq!(
        harness.memory.meta(CREATOR, BUNDLE).last_polled_at,
        Some(t_paid + Duration::from_secs(305)),
        "post-pull completion timestamp must still be written to last_polled_at"
    );

    // The next tick pulls fresh after the refund and reverses cleanly before confirmation.
    harness.tick(t_paid + Duration::from_secs(365)).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert!(
        !harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm,
        "refund inside settlement delay must reverse before confirmation, not after"
    );
}

#[tokio::test]
async fn worker_keeps_pending_paypal_capture_and_payer_action_until_settled_and_retires_voided() {
    // Configure 72-hour PayPal order TTL to cover PayPal's maximum merchant approval window.
    let harness = build_harness(HarnessOptions {
        settlement_delay: Duration::from_secs(300),
        with_stripe: false,
        with_paypal: true,
        paypal_order_ttl_seconds: 259_200,
        ..Default::default()
    })
    .await;

    // Order 1: PayPal COMPLETED order with a PENDING capture.
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");
    harness
        .paypal_mock
        .set_capture_status("pporder_1", "PENDING");
    let expires_at = harness
        .store
        .get(CREATOR, BUNDLE)
        .await
        .unwrap()
        .unwrap()
        .checkout_expires_at
        .unwrap();

    // Order 2: PayPal PAYER_ACTION_REQUIRED with no captures stays Open
    // while inside its configured TTL + approval window + settle cutoff.
    assert_eq!(
        harness
            .invoice("usd", "PAYERACTION")
            .await
            .status()
            .as_u16(),
        204
    );
    harness
        .paypal_mock
        .set_order_status("pporder_2", "PAYER_ACTION_REQUIRED");

    // Order 3: PayPal VOIDED (terminal non-payable).
    assert_eq!(
        harness
            .invoice("usd", "VOIDEDORDER")
            .await
            .status()
            .as_u16(),
        204
    );
    harness.paypal_mock.set_order_status("pporder_3", "VOIDED");

    let expires_dt = OffsetDateTime::from_unix_timestamp(expires_at).unwrap();
    let before_window_end =
        expires_dt + crate::gate::PAYPAL_APPROVAL_WINDOW - Duration::from_secs(60);
    harness.tick(before_window_end).await;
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
        "PayPal PENDING capture must stay Open"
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
        SessionStatus::Open,
        "PayPal PAYER_ACTION_REQUIRED must stay Open inside approval window"
    );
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
        "PayPal VOIDED order must close immediately"
    );

    // Past 24h post-expiry grace: PENDING capture stays Open in the aged tail,
    // while PAYER_ACTION_REQUIRED closes once past window + settle.
    let first_post_grace =
        expires_dt + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE + Duration::from_secs(60);
    harness.tick(first_post_grace).await;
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
        "PayPal PENDING capture must stay Open in the aged tail"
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
        SessionStatus::Closed,
        "capture-free PAYER_ACTION_REQUIRED must close once past configured window + settle"
    );

    // 12 hours later the PENDING capture clears to COMPLETED; aged tail detects
    // payment and promotes to Confirmed.
    harness
        .paypal_mock
        .set_capture_status("pporder_1", "COMPLETED");
    let settled_tick = first_post_grace + crate::worker::AGED_OPEN_RECHECK_INTERVAL;
    harness.tick(settled_tick).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
    harness.tick(settled_tick + harness.settlement_delay).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
}

#[tokio::test]
async fn worker_retires_abandoned_paypal_orders_after_window_without_horizon_alert() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;

    for bundle in [
        "PPCREATED",
        "PPPAYERACT",
        "PPSAVED",
        "PPPENDING",
        "PPUNKNOWN",
        "PPWITHCAP",
        "PPNOCREATE",
    ] {
        assert_eq!(harness.invoice("usd", bundle).await.status().as_u16(), 204);
    }

    let expires_at = harness
        .store
        .get(CREATOR, "PPCREATED")
        .await
        .unwrap()
        .unwrap()
        .checkout_expires_at
        .unwrap();
    let expires_dt = OffsetDateTime::from_unix_timestamp(expires_at).unwrap();
    let grace_end = expires_dt + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE;

    // pporder_1: CREATED, no captures
    // pporder_2: PAYER_ACTION_REQUIRED, no captures
    // pporder_3: SAVED, no captures
    // pporder_4: COMPLETED with PENDING capture
    // pporder_5: unrecognized status, no captures
    // pporder_6: PAYER_ACTION_REQUIRED carrying a PENDING capture (fail-safe)
    // pporder_7: CREATED, no captures, missing create_time on GET response
    harness.paypal_mock.complete("pporder_4");
    harness
        .paypal_mock
        .set_capture_status("pporder_4", "PENDING");
    harness.paypal_mock.complete("pporder_6");
    harness
        .paypal_mock
        .set_capture_status("pporder_6", "PENDING");
    {
        let mut orders = harness.paypal_mock.orders.lock().unwrap();
        orders.get_mut("pporder_2").unwrap()["status"] = json!("PAYER_ACTION_REQUIRED");
        orders.get_mut("pporder_3").unwrap()["status"] = json!("SAVED");
        orders.get_mut("pporder_5").unwrap()["status"] = json!("UNEXPECTED_STATUS");
        orders.get_mut("pporder_6").unwrap()["status"] = json!("PAYER_ACTION_REQUIRED");
        orders
            .get_mut("pporder_7")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("create_time");
    }

    // Inside configured approval window: capture-free unapproved orders stay Open.
    let before_window = expires_dt + crate::gate::PAYPAL_APPROVAL_WINDOW - Duration::from_secs(60);
    harness.tick(before_window).await;
    for id in ["pporder_1", "pporder_2", "pporder_3", "pporder_7"] {
        assert_eq!(
            harness
                .store
                .find_session("paypal", id)
                .await
                .unwrap()
                .unwrap()
                .1
                .status,
            SessionStatus::Open,
            "{id} must stay Open inside configured approval window"
        );
    }

    // Past configured window + CAPTURE_READ_SETTLE: capture-free abandoned orders
    // close cleanly while pending captures, unknown statuses, and capture-bearing
    // unapproved orders stay Open in the 30-day aged tail.
    let after_window = expires_dt
        + crate::gate::PAYPAL_APPROVAL_WINDOW
        + crate::gate::CAPTURE_READ_SETTLE
        + Duration::from_secs(60);
    harness.tick(after_window).await;
    for id in ["pporder_1", "pporder_2", "pporder_3", "pporder_7"] {
        assert_eq!(
            harness
                .store
                .find_session("paypal", id)
                .await
                .unwrap()
                .unwrap()
                .1
                .status,
            SessionStatus::Closed,
            "{id} must close past configured approval window + settle"
        );
    }
    for id in ["pporder_4", "pporder_5", "pporder_6"] {
        assert_eq!(
            harness
                .store
                .find_session("paypal", id)
                .await
                .unwrap()
                .unwrap()
                .1
                .status,
            SessionStatus::Open,
            "{id} must stay Open in the aged reconciliation tail"
        );
    }

    // Simulate PayPal later purging old unapproved orders (404) after closing.
    // Closed unattempted orders must never be re-polled during the 30-day tail.
    {
        let mut orders = harness.paypal_mock.orders.lock().unwrap();
        for id in ["pporder_1", "pporder_2", "pporder_3", "pporder_7"] {
            orders.remove(id);
        }
    }
    harness.paypal_mock.get_order_calls.lock().unwrap().clear();
    let mid_tail = grace_end + Duration::from_secs(60);
    harness.tick(mid_tail).await;
    let mid_tail_calls = harness.paypal_mock.get_order_calls.lock().unwrap().clone();
    for id in ["pporder_1", "pporder_2", "pporder_3", "pporder_7"] {
        assert!(
            !mid_tail_calls.iter().any(|called| called == id),
            "closed abandoned PayPal order {id} must not be re-polled"
        );
    }
    for id in ["pporder_4", "pporder_5", "pporder_6"] {
        assert!(
            mid_tail_calls.iter().any(|called| called == id),
            "unverified PayPal order {id} must stay in the 12h aged tail"
        );
    }

    // Past the 30-day reconciliation horizon: closed abandoned orders must NOT
    // emit a horizon ALERT, while pending-capture, unknown-status, and
    // capture-bearing unapproved orders MUST all be alerted.
    let horizon_tick =
        grace_end + crate::worker::AGED_OPEN_RECONCILIATION_HORIZON + Duration::from_secs(60);
    harness.tick(horizon_tick).await;
    for id in ["pporder_1", "pporder_2", "pporder_3", "pporder_7"] {
        assert!(
            !harness.memory.is_aged_alerted("paypal", id),
            "closed PayPal checkout {id} must not emit a horizon ALERT"
        );
    }
    for id in ["pporder_4", "pporder_5", "pporder_6"] {
        assert!(
            harness.memory.is_aged_alerted("paypal", id),
            "unverified PayPal checkout {id} must emit a horizon ALERT"
        );
    }
}

#[tokio::test]
async fn worker_catches_late_paypal_capture_within_72h_approval_window_without_webhook() {
    // Merchant configured with 72h PayPal order TTL (`FIAT_PAYPAL_ORDER_TTL_SECONDS=259200`).
    let harness = build_harness(HarnessOptions {
        settlement_delay: Duration::from_secs(300),
        with_stripe: false,
        with_paypal: true,
        paypal_order_ttl_seconds: 259_200,
        ..Default::default()
    })
    .await;

    for bundle in ["PPLATE30", "PPLATE70", "PPREMINT", "PPABANDON"] {
        assert_eq!(harness.invoice("usd", bundle).await.status().as_u16(), 204);
    }

    let order_created = harness.clock.now();
    let expires_at = harness
        .store
        .get(CREATOR, "PPLATE30")
        .await
        .unwrap()
        .unwrap()
        .checkout_expires_at
        .unwrap();
    let expires_dt = OffsetDateTime::from_unix_timestamp(expires_at).unwrap();
    let grace_end = expires_dt + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE;

    // PPREMINT simulates an invoice created days earlier whose PayPal session
    // was just re-minted: its row created_at is > 96h old even at hour 27.
    harness.memory.set_created_at(
        CREATOR,
        "PPREMINT",
        order_created - Duration::from_secs(100 * 3600),
    );

    // Hour 27: all four orders are still inside the 72h TTL and remain Open.
    let hour_27 = order_created + Duration::from_secs(27 * 3600);
    harness.tick(hour_27).await;
    for (bundle, id) in [
        ("PPLATE30", "pporder_1"),
        ("PPLATE70", "pporder_2"),
        ("PPREMINT", "pporder_3"),
        ("PPABANDON", "pporder_4"),
    ] {
        assert_eq!(harness.state(bundle).await, CorrelationState::Created);
        assert_eq!(
            harness
                .store
                .find_session("paypal", id)
                .await
                .unwrap()
                .unwrap()
                .1
                .status,
            SessionStatus::Open
        );
    }

    // Hour 30: buyer completes PPLATE30 and PPREMINT with no webhook.
    harness.paypal_mock.complete("pporder_1");
    harness.paypal_mock.complete("pporder_3");
    let hour_39 = order_created + Duration::from_secs(39 * 3600);
    harness.tick(hour_39).await;
    assert_eq!(harness.state("PPLATE30").await, CorrelationState::Paid);
    assert_eq!(harness.state("PPREMINT").await, CorrelationState::Paid);
    assert_eq!(harness.state("PPLATE70").await, CorrelationState::Created);
    harness.tick(hour_39 + harness.settlement_delay).await;
    assert_eq!(harness.state("PPLATE30").await, CorrelationState::Confirmed);
    assert_eq!(harness.state("PPREMINT").await, CorrelationState::Confirmed);

    // Hour 70: buyer completes PPLATE70 near the end of the 72h merchant
    // approval window with no webhook.
    harness.paypal_mock.complete("pporder_2");
    let hour_71 = order_created + Duration::from_secs(71 * 3600);
    harness.tick(hour_71).await;
    assert_eq!(harness.state("PPLATE70").await, CorrelationState::Paid);
    harness.tick(hour_71 + harness.settlement_delay).await;
    assert_eq!(harness.state("PPLATE70").await, CorrelationState::Confirmed);

    // Past 72h TTL + 3h approval window + 1h settle (hour 77): PPABANDON closes
    // cleanly, is never re-polled, and raises no 30-day horizon ALERT.
    let hour_77 = expires_dt
        + crate::gate::PAYPAL_APPROVAL_WINDOW
        + crate::gate::CAPTURE_READ_SETTLE
        + Duration::from_secs(60);
    harness.tick(hour_77).await;
    assert_eq!(
        harness
            .store
            .find_session("paypal", "pporder_4")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed,
        "abandoned 72h PayPal order must close after configured TTL + approval + settle"
    );
    harness.paypal_mock.get_order_calls.lock().unwrap().clear();
    harness.tick(grace_end + Duration::from_secs(60)).await;
    assert!(!harness
        .paypal_mock
        .get_order_calls
        .lock()
        .unwrap()
        .iter()
        .any(|id| id == "pporder_4"));
    let horizon_tick =
        grace_end + crate::worker::AGED_OPEN_RECONCILIATION_HORIZON + Duration::from_secs(60);
    harness.tick(horizon_tick).await;
    assert!(!harness.memory.is_aged_alerted("paypal", "pporder_4"));
}

#[tokio::test]
async fn worker_fails_safe_on_unknown_stripe_payment_status_and_paypal_voided_capture_status() {
    // Stripe: expired session with unknown or missing payment_status must stay
    // Open, while expired + no_payment_required closes cleanly.
    let stripe_harness = harness().await;
    for bundle in ["STRUNK", "STRNONE", "STRNPR"] {
        assert_eq!(
            stripe_harness
                .invoice("usd", bundle)
                .await
                .status()
                .as_u16(),
            204
        );
    }
    let stripe_exp = stripe_harness
        .store
        .get(CREATOR, "STRUNK")
        .await
        .unwrap()
        .unwrap()
        .checkout_expires_at
        .unwrap();
    {
        let mut sessions = stripe_harness.stripe_mock.sessions.lock().unwrap();
        let unk = sessions.get_mut("cs_test_1").unwrap();
        unk["status"] = json!("expired");
        unk["payment_status"] = json!("processing_unknown");

        let none = sessions.get_mut("cs_test_2").unwrap();
        none["status"] = json!("expired");
        none.as_object_mut().unwrap().remove("payment_status");

        let npr = sessions.get_mut("cs_test_3").unwrap();
        npr["status"] = json!("expired");
        npr["payment_status"] = json!("no_payment_required");
    }
    let stripe_tick = OffsetDateTime::from_unix_timestamp(stripe_exp).unwrap()
        + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
        + Duration::from_secs(60);
    stripe_harness.tick(stripe_tick).await;
    assert_eq!(
        stripe_harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "expired Stripe session with unknown payment_status must stay Open"
    );
    assert_eq!(
        stripe_harness
            .store
            .find_session("stripe", "cs_test_2")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "expired Stripe session missing payment_status must stay Open"
    );
    assert_eq!(
        stripe_harness
            .store
            .find_session("stripe", "cs_test_3")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed,
        "expired Stripe session with no_payment_required must close"
    );

    // PayPal: VOIDED order carrying an unrecognized capture status must stay
    // Open, while VOIDED with only a DECLINED capture closes.
    let pp_harness = harness_paypal_only(Duration::from_secs(300)).await;
    for bundle in ["PPVOIDUNK", "PPVOIDDEC"] {
        assert_eq!(
            pp_harness.invoice("usd", bundle).await.status().as_u16(),
            204
        );
    }
    let pp_exp = pp_harness
        .store
        .get(CREATOR, "PPVOIDUNK")
        .await
        .unwrap()
        .unwrap()
        .checkout_expires_at
        .unwrap();
    pp_harness.paypal_mock.complete("pporder_1");
    pp_harness
        .paypal_mock
        .set_capture_status("pporder_1", "PARTIALLY_COMPLETED");
    pp_harness.paypal_mock.complete("pporder_2");
    pp_harness
        .paypal_mock
        .set_capture_status("pporder_2", "DECLINED");
    {
        let mut orders = pp_harness.paypal_mock.orders.lock().unwrap();
        orders.get_mut("pporder_1").unwrap()["status"] = json!("VOIDED");
        orders.get_mut("pporder_2").unwrap()["status"] = json!("VOIDED");
    }
    let pp_tick = OffsetDateTime::from_unix_timestamp(pp_exp).unwrap()
        + crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
        + Duration::from_secs(60);
    pp_harness.tick(pp_tick).await;
    assert_eq!(
        pp_harness
            .store
            .find_session("paypal", "pporder_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Open,
        "PayPal VOIDED order with unrecognized capture status must stay Open"
    );
    assert_eq!(
        pp_harness
            .store
            .find_session("paypal", "pporder_2")
            .await
            .unwrap()
            .unwrap()
            .1
            .status,
        SessionStatus::Closed,
        "PayPal VOIDED order with only DECLINED capture must close"
    );
}

#[tokio::test]
async fn worker_anti_churn_fairness_state_guard_and_horizon_alerting() {
    let harness = harness().await;
    let base = harness.clock.now();

    // S6-R2-2: mark_session_paid resets correlations.last_polled_at = NULL and
    // stale mark_session_polled on a paid session is ignored.
    assert_eq!(
        harness
            .invoice("usd", "STATEGUARD1")
            .await
            .status()
            .as_u16(),
        204
    );
    harness
        .store
        .mark_session_paid(
            CREATOR,
            "STATEGUARD1",
            "stripe",
            "cs_test_1",
            true,
            Some("pi_sg1"),
            base,
        )
        .await
        .unwrap();
    harness
        .store
        .mark_session_polled("stripe", "cs_test_1", base + Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        harness.memory.meta(CREATOR, "STATEGUARD1").last_polled_at,
        None
    );
    assert_eq!(
        harness
            .store
            .find_session("stripe", "cs_test_1")
            .await
            .unwrap()
            .unwrap()
            .1
            .last_polled_at,
        None
    );

    // S6-R2-3a: older active checkout polled at base - 5m sorts ahead of 210
    // brand-new NULL-polled arrivals at base.
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness
        .memory
        .set_session_minted_at("stripe", "cs_test_2", base - Duration::from_secs(600));
    harness
        .store
        .mark_session_polled("stripe", "cs_test_2", base - Duration::from_secs(300))
        .await
        .unwrap();
    harness.stripe_mock.set_payment_status("cs_test_2", "paid");

    let live_expires_at = base.unix_timestamp() + 3600;
    for idx in 0..210 {
        let bundle = format!("CHURN_{idx:03}");
        let sid = format!("cs_churn_{idx}");
        harness.stripe_mock.sessions.lock().unwrap().insert(
            sid.clone(),
            json!({
                "id": sid,
                "url": "https://checkout.stripe.test/churn",
                "status": "open",
                "payment_status": "unpaid",
                "amount_total": 1999,
                "currency": "usd",
                "expires_at": live_expires_at,
            }),
        );
        harness
            .store
            .insert_new(crate::store::NewCorrelation {
                creator: CREATOR.to_owned(),
                bundle_id: bundle.clone(),
                lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
                reader: READER.to_owned(),
                asset: "USD".to_owned(),
                amount_minor: 1999,
            })
            .await
            .unwrap();
        assert!(harness
            .store
            .record_session(
                CREATOR,
                &bundle,
                "stripe",
                &sid,
                "https://checkout.stripe.test/churn",
                live_expires_at,
                1,
                None,
                base,
            )
            .await
            .unwrap());
    }

    // S6-R2-3b: 15 unverified sessions past the 30d horizon all get marked alerted.
    let past_horizon_exp = (base
        - crate::worker::OPEN_CHECKOUT_EXPIRED_GRACE
        - crate::worker::AGED_OPEN_RECONCILIATION_HORIZON
        - Duration::from_secs(3600))
    .unix_timestamp();
    for idx in 0..15 {
        let bundle = format!("DROPALERT_{idx:02}");
        harness
            .store
            .insert_new(crate::store::NewCorrelation {
                creator: CREATOR.to_owned(),
                bundle_id: bundle.clone(),
                lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
                reader: READER.to_owned(),
                asset: "USD".to_owned(),
                amount_minor: 1999,
            })
            .await
            .unwrap();
        assert!(harness
            .store
            .record_session(
                CREATOR,
                &bundle,
                "stripe",
                &format!("cs_drop_{idx}"),
                "https://checkout.stripe.test/drop",
                past_horizon_exp,
                1,
                None,
                base - Duration::from_secs(40 * 86_400),
            )
            .await
            .unwrap());
    }

    let tick_time = base + Duration::from_secs(1);
    harness.tick(tick_time).await;
    assert_eq!(
        harness.state(BUNDLE).await,
        CorrelationState::Paid,
        "older active checkout must not be starved by 210 brand-new arrivals"
    );
    for idx in 0..15 {
        let sid = format!("cs_drop_{idx}");
        assert!(
            harness.memory.is_aged_alerted("stripe", &sid),
            "every unverified session past the 30d horizon must be alerted ({sid})"
        );
    }
}

#[tokio::test]
async fn refund_webhook_after_confirm_reverses_the_row() {
    let harness = harness().await;
    confirm_stripe_purchase(&harness).await;
    harness.stripe_mock.refund("cs_test_1", 1999);
    let event = json!({
        "id": "evt_refund_after_confirm",
        "type": "charge.refunded",
        "data": {"object": {"id": "ch_cs_test_1", "object": "charge"}}
    });
    assert_eq!(harness.send_webhook(&event).await.status().as_u16(), 200);
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
}

#[tokio::test]
async fn dispute_webhook_resolves_the_charge_from_the_dispute_object() {
    let harness = harness_with_delay(Duration::from_secs(600)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    assert_eq!(harness.status(BUNDLE).await["status"], "detected");

    let dispute = harness.stripe_mock.dispute("cs_test_1");
    let event = json!({
        "id": "evt_dispute_1",
        "type": "charge.dispute.created",
        "data": {"object": dispute}
    });
    assert_eq!(harness.send_webhook(&event).await.status().as_u16(), 200);
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert!(!harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
}

#[tokio::test]
async fn reversal_webhook_that_fails_transiently_is_processed_on_redelivery() {
    let harness = harness_with_delay(Duration::from_secs(600)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    assert_eq!(harness.status(BUNDLE).await["status"], "detected");

    // The charge pull fails (Stripe answers 404 for a charge it has not
    // propagated yet): 503, and the event id is released.
    let event = json!({
        "id": "evt_refund_retry",
        "type": "charge.refunded",
        "data": {"object": {"id": "ch_late", "object": "charge"}}
    });
    assert_eq!(harness.send_webhook(&event).await.status().as_u16(), 503);
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);

    harness.stripe_mock.charges.lock().unwrap().insert(
        "ch_late".into(),
        json!({"id": "ch_late", "status": "succeeded", "refunded": true,
               "amount_refunded": 1999, "disputed": false,
               "payment_intent": "pi_cs_test_1"}),
    );
    let redelivery = harness.send_webhook(&event).await;
    assert_eq!(redelivery.status().as_u16(), 200);
    let body: Value = redelivery.json().await.unwrap();
    assert_eq!(body, json!({"received": true}));
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);

    // Once processed, the id deduplicates as before.
    let again: Value = harness.send_webhook(&event).await.json().await.unwrap();
    assert_eq!(again, json!({"received": true, "duplicate": true}));
}

#[tokio::test]
async fn paypal_refund_after_confirm_is_reconciled_without_a_webhook() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    let confirmed_at = confirm_paypal_purchase(&harness).await;
    assert_eq!(harness.status(BUNDLE).await["status"], "confirmed");

    harness
        .paypal_mock
        .set_capture_status("pporder_1", "PARTIALLY_REFUNDED");
    harness.tick(confirmed_at + WATCH.recheck_interval).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
    assert!(harness.memory.meta(CREATOR, BUNDLE).reversed_after_confirm);
    assert_eq!(harness.status(BUNDLE).await["status"], "undetected");
}

#[tokio::test]
async fn paypal_dispute_is_found_by_the_pull_before_confirmation() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");
    let paid_at = OffsetDateTime::now_utc();
    harness.tick(paid_at).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);

    // An open dispute leaves the capture COMPLETED; no webhook arrives.
    harness.paypal_mock.set_dispute("PP-D-9", "ppcap_pporder_1");
    harness.tick(paid_at + harness.settlement_delay).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
}

#[tokio::test]
async fn paypal_dispute_lookup_outage_holds_confirmation() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.paypal_mock.complete("pporder_1");
    let paid_at = OffsetDateTime::now_utc();
    harness.tick(paid_at).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);

    *harness.paypal_mock.disputes_unavailable.lock().unwrap() = true;
    harness.tick(paid_at + harness.settlement_delay).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);

    *harness.paypal_mock.disputes_unavailable.lock().unwrap() = false;
    harness.tick(paid_at + harness.settlement_delay).await;
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
}

// -- checkout budget, processor binding and status pull sharing --------------------

#[tokio::test]
async fn malformed_checkout_bodies_do_not_spend_the_checkout_budget() {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        checkout_db_gate: (1, Duration::from_millis(50)),
        checkout_bucket: (0, 1),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let reads = harness.memory.get_calls();
    {
        // Every gate permit is held: a rejected body that reached the gate
        // would answer 503 instead of 400.
        let semaphore = harness.app.checkout_db_gate.semaphore();
        let _held = semaphore.acquire().await.unwrap();
        for _ in 0..3 {
            let junk = harness
                .http
                .post(format!("{}/checkout-sessions", harness.base))
                .header("content-type", "application/json")
                .body("not json")
                .send()
                .await
                .unwrap();
            assert_eq!(junk.status().as_u16(), 400);
        }
        assert_eq!(
            harness
                .checkout(BUNDLE, Some("bitcoin"))
                .await
                .status()
                .as_u16(),
            400
        );
        assert_eq!(
            harness
                .checkout_with_origin(BUNDLE, Some("stripe"), Some("https://unlisted.example"))
                .await
                .status()
                .as_u16(),
            400
        );
    }
    assert_eq!(harness.memory.get_calls(), reads);

    let buyer = harness.checkout(BUNDLE, Some("stripe")).await;
    assert_eq!(
        buyer.status().as_u16(),
        200,
        "the only mint token must still be available"
    );
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
}

async fn checkout_request(base: &str, bundle: &str) -> u16 {
    reqwest::Client::new()
        .post(format!("{base}/checkout-sessions"))
        .json(&json!({"creator": CREATOR, "bundle_id": bundle, "processor": "stripe"}))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn unknown_bundle_lookups_cannot_lock_out_a_live_session_reuse() {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        checkout_bucket: (0, 1),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    let first = harness.checkout(BUNDLE, Some("stripe")).await;
    assert_eq!(first.status().as_u16(), 200);
    let first: Value = first.json().await.unwrap();

    // Waves of 50 concurrent lookups keep the test under the local listen
    // backlog while still contending for the four permits.
    for wave in 0..6 {
        let mut burst = tokio::task::JoinSet::new();
        for index in 0..50 {
            let base = harness.base.clone();
            let bundle = format!("UNKNOWNBUNDLE{wave}X{index}");
            burst.spawn(async move { checkout_request(&base, &bundle).await });
        }
        while let Some(status) = burst.join_next().await {
            assert_eq!(status.unwrap(), 404);
        }
    }

    let reused = harness.checkout(BUNDLE, Some("stripe")).await;
    assert_eq!(
        reused.status().as_u16(),
        200,
        "unknown-bundle traffic must not lock out a buyer"
    );
    let reused: Value = reused.json().await.unwrap();
    assert_eq!(reused["checkout_url"], first["checkout_url"]);
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
    assert_eq!(harness.app.checkout_db_gate.available_permits(), 4);
}

#[tokio::test]
async fn checkout_lookups_beyond_the_concurrency_wait_get_503_without_a_store_call() {
    let harness = build_harness(HarnessOptions {
        checkout_db_gate: (2, Duration::from_millis(50)),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    {
        let semaphore = harness.app.checkout_db_gate.semaphore();
        let _held = semaphore.acquire_many(2).await.unwrap();
        let reads = harness.memory.get_calls();
        for bundle in [BUNDLE, "UNKNOWNBUNDLE1"] {
            let busy = harness.checkout(bundle, Some("stripe")).await;
            assert_eq!(busy.status().as_u16(), 503);
            assert_eq!(
                busy.headers()
                    .get("retry-after")
                    .and_then(|value| value.to_str().ok()),
                Some("1")
            );
            let body: Value = busy.json().await.unwrap();
            assert_eq!(body["error"]["code"], "busy");
        }
        assert_eq!(
            harness.memory.get_calls(),
            reads,
            "a request refused by the gate must not read the store"
        );

        assert_eq!(
            harness.status(BUNDLE).await["status"],
            "undetected",
            "status requests do not pass through the checkout gate"
        );
        assert_eq!(
            harness
                .invoice("usd", "OTHERBUNDLE1")
                .await
                .status()
                .as_u16(),
            204,
            "invoices and their eager mint do not pass through the checkout gate"
        );
        assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 2);
    }

    let buyer = harness.checkout(BUNDLE, Some("stripe")).await;
    assert_eq!(buyer.status().as_u16(), 200);
}

#[tokio::test]
async fn checkout_gate_permits_are_free_while_a_mint_waits_on_the_processor() {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        checkout_db_gate: (1, Duration::from_millis(50)),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let base = harness.base.clone();
    let buyer = tokio::spawn(async move { checkout_request(&base, BUNDLE).await });
    wait_for_create_calls(&harness.stripe_mock.create_calls, 1).await;

    assert_eq!(
        harness.app.checkout_db_gate.available_permits(),
        1,
        "no permit may be held across the processor call"
    );
    assert_eq!(
        harness
            .checkout("UNKNOWNBUNDLE1", Some("stripe"))
            .await
            .status()
            .as_u16(),
        404
    );

    release.send(()).unwrap();
    assert_eq!(buyer.await.unwrap(), 200);
    assert_eq!(harness.app.checkout_db_gate.available_permits(), 1);
}

/// The processor session exists, but the persist cannot get a gate permit:
/// the buyer gets 503 with `Retry-After`, the row keeps its attempt, and the
/// retry gets the same processor session back instead of a second one.
async fn a_timed_out_session_persist_is_retried_with_the_same_session(processor: &str) {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        checkout_db_gate: (1, Duration::from_millis(50)),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let (release, gate) = tokio::sync::oneshot::channel();
    let create_calls = match processor {
        "stripe" => {
            *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
            harness.stripe_mock.create_calls.clone()
        }
        _ => {
            *harness.paypal_mock.create_gate.lock().unwrap() = Some(gate);
            harness.paypal_mock.create_calls.clone()
        }
    };
    let url = format!("{}/checkout-sessions", harness.base);
    let body = json!({"creator": CREATOR, "bundle_id": BUNDLE, "processor": processor});
    let buyer = {
        let body = body.clone();
        tokio::spawn(async move {
            reqwest::Client::new()
                .post(url)
                .json(&body)
                .send()
                .await
                .unwrap()
        })
    };
    wait_for_create_calls(&create_calls, 1).await;

    let held = harness
        .app
        .checkout_db_gate
        .semaphore()
        .acquire_owned()
        .await
        .unwrap();
    release.send(()).unwrap();
    let busy = buyer.await.unwrap();
    assert_eq!(busy.status().as_u16(), 503);
    assert_eq!(
        busy.headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    drop(held);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id, None);
    assert_eq!(row.session_attempt, 0);

    let retry = harness.checkout(BUNDLE, Some(processor)).await;
    assert_eq!(retry.status().as_u16(), 200);
    let retry: Value = retry.json().await.unwrap();
    assert_eq!(retry["processor"], processor);
    assert_eq!(create_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    let creates = match processor {
        "stripe" => harness.stripe_mock.creates.lock().unwrap().clone(),
        _ => harness.paypal_mock.creates.lock().unwrap().clone(),
    };
    assert_eq!(
        creates.len(),
        1,
        "the retry must reuse the processor session, not create a second one"
    );
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_attempt, 1);
    let expected_session = match processor {
        "stripe" => "cs_test_1",
        _ => "pporder_1",
    };
    assert_eq!(row.session_id.as_deref(), Some(expected_session));
}

#[tokio::test]
async fn a_timed_out_stripe_session_persist_is_retried_with_the_same_session() {
    a_timed_out_session_persist_is_retried_with_the_same_session("stripe").await;
}

#[tokio::test]
async fn a_timed_out_paypal_order_persist_is_retried_with_the_same_order() {
    a_timed_out_session_persist_is_retried_with_the_same_session("paypal").await;
}

#[tokio::test]
async fn a_lost_race_re_read_beyond_the_wait_gets_503_without_a_store_call() {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        checkout_db_gate: (1, Duration::from_millis(50)),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let base = harness.base.clone();
    let stripe_buyer = tokio::spawn(async move {
        reqwest::Client::new()
            .post(format!("{base}/checkout-sessions"))
            .json(&json!({"creator": CREATOR, "bundle_id": BUNDLE, "processor": "stripe"}))
            .send()
            .await
            .unwrap()
    });
    wait_for_create_calls(&harness.stripe_mock.create_calls, 1).await;
    let paypal = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(paypal.status().as_u16(), 200);

    // The Stripe persist loses to the PayPal binding and pauses inside the
    // store call, holding the only permit. A waiter queued now gets that
    // permit next, so the re-read that follows has to wait.
    let (reached, resume) = harness.memory.pause_next_record_session();
    release.send(()).unwrap();
    reached.await.unwrap();
    let semaphore = harness.app.checkout_db_gate.semaphore();
    let mut queued = Box::pin(semaphore.acquire_owned());
    let pending = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(queued.as_mut(), cx).is_pending())
    })
    .await;
    assert!(pending);
    let reads = harness.memory.get_calls();
    resume.send(()).unwrap();
    let held = queued.await.unwrap();

    let busy = stripe_buyer.await.unwrap();
    assert_eq!(busy.status().as_u16(), 503);
    assert_eq!(
        busy.headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        harness.memory.get_calls(),
        reads,
        "a timed-out re-read must not read the store"
    );
    drop(held);

    let bound = harness.checkout(BUNDLE, None).await;
    assert_eq!(bound.status().as_u16(), 200);
    let bound: Value = bound.json().await.unwrap();
    assert_eq!(bound["processor"], "paypal");
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn concurrent_checkouts_on_different_processors_bind_one_processor() {
    let harness = harness_dual(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let stripe_url = format!("{}/checkout-sessions", harness.base);
    let stripe_buyer = tokio::spawn(async move {
        reqwest::Client::new()
            .post(stripe_url)
            .json(&json!({"creator": CREATOR, "bundle_id": BUNDLE, "processor": "stripe"}))
            .send()
            .await
            .unwrap()
    });
    wait_for_create_calls(&harness.stripe_mock.create_calls, 1).await;

    let paypal = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(paypal.status().as_u16(), 200);
    let paypal: Value = paypal.json().await.unwrap();
    assert_eq!(paypal["processor"], "paypal");

    release.send(()).unwrap();
    let stripe = stripe_buyer.await.unwrap();
    let stripe_status = stripe.status().as_u16();
    let stripe_body: Value = stripe.json().await.unwrap_or(Value::Null);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(
        row.processor.as_deref(),
        Some("paypal"),
        "the first persisted binding must not be overwritten"
    );
    assert!(
        stripe_status == 409 || stripe_body["processor"] == "paypal",
        "the losing buyer gets a conflict or the bound session, got {stripe_status} {stripe_body}"
    );
}

#[tokio::test]
async fn repeated_status_polls_of_a_confirmed_purchase_share_one_processor_pull() {
    let harness = harness().await;
    confirm_stripe_purchase(&harness).await;

    let before = harness
        .stripe_mock
        .session_reads
        .load(std::sync::atomic::Ordering::SeqCst);
    for _ in 0..5 {
        assert_eq!(
            harness.status(BUNDLE).await,
            json!({"status": "confirmed", "confirmations": 1, "amount_matched": true})
        );
    }
    let reads = harness
        .stripe_mock
        .session_reads
        .load(std::sync::atomic::Ordering::SeqCst)
        - before;
    assert!(
        reads <= 1,
        "five status polls inside one cache window made {reads} Checkout Session reads"
    );
}

#[tokio::test]
async fn reused_and_rejected_checkouts_do_not_spend_the_checkout_budget() {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        checkout_bucket: (0, 2),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    assert_eq!(
        harness
            .invoice("usd", "OTHERBUNDLE1")
            .await
            .status()
            .as_u16(),
        204
    );

    let first = harness.checkout(BUNDLE, Some("stripe")).await;
    assert_eq!(first.status().as_u16(), 200);
    let first: Value = first.json().await.unwrap();
    for _ in 0..3 {
        let reused = harness.checkout(BUNDLE, Some("stripe")).await;
        assert_eq!(reused.status().as_u16(), 200);
        let reused: Value = reused.json().await.unwrap();
        assert_eq!(reused["checkout_url"], first["checkout_url"]);
    }
    assert_eq!(
        harness
            .checkout(BUNDLE, Some("paypal"))
            .await
            .status()
            .as_u16(),
        409
    );
    assert_eq!(
        harness
            .checkout("UNKNOWNBUNDLE1", Some("stripe"))
            .await
            .status()
            .as_u16(),
        404
    );
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);

    let other = harness.checkout("OTHERBUNDLE1", Some("stripe")).await;
    assert_eq!(
        other.status().as_u16(),
        200,
        "the second mint token must still be available"
    );
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_mint_over_the_checkout_budget_is_rate_limited() {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        checkout_bucket: (0, 1),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    assert_eq!(
        harness
            .invoice("usd", "OTHERBUNDLE1")
            .await
            .status()
            .as_u16(),
        204
    );

    assert_eq!(
        harness
            .checkout(BUNDLE, Some("stripe"))
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        harness
            .checkout("OTHERBUNDLE1", Some("stripe"))
            .await
            .status()
            .as_u16(),
        429
    );
    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn status_poll_with_an_empty_pull_budget_holds_a_confirmed_purchase_at_detected() {
    let harness = build_harness(HarnessOptions {
        status_pull_freshness: Duration::ZERO,
        status_pull_bucket: (0, 1),
        settlement_pull_bucket: (0, 0),
        ..HarnessOptions::default()
    })
    .await;
    confirm_stripe_purchase(&harness).await;
    assert_eq!(harness.status(BUNDLE).await["status"], "confirmed");

    let before = harness
        .stripe_mock
        .session_reads
        .load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        harness.status(BUNDLE).await,
        json!({"status": "detected", "confirmations": 0, "amount_matched": true})
    );
    assert_eq!(
        harness
            .stripe_mock
            .session_reads
            .load(std::sync::atomic::Ordering::SeqCst),
        before
    );
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
}

#[tokio::test]
async fn status_poll_with_an_empty_pull_budget_does_not_advance_a_created_purchase() {
    let harness = build_harness(HarnessOptions {
        status_pull_bucket: (0, 0),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");

    let before = harness
        .stripe_mock
        .session_reads
        .load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        harness.status(BUNDLE).await,
        json!({"status": "undetected", "confirmations": 0, "amount_matched": false})
    );
    assert_eq!(
        harness
            .stripe_mock
            .session_reads
            .load(std::sync::atomic::Ordering::SeqCst),
        before
    );
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Created);
}

#[tokio::test]
async fn a_refund_seen_after_the_freshness_window_flips_the_status() {
    let harness = harness().await;
    confirm_stripe_purchase(&harness).await;
    assert_eq!(harness.status(BUNDLE).await["status"], "confirmed");

    harness.stripe_mock.refund("cs_test_1", 1999);
    assert_eq!(harness.status(BUNDLE).await["status"], "confirmed");
    harness
        .app
        .status_pull_cache
        .age_entries(harness.app.status_pull_freshness);
    assert_eq!(harness.status(BUNDLE).await["status"], "undetected");
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Reversed);
}

/// Delegates to `inner`, but writes a reversal immediately before every
/// promotion: the interleaving in which a webhook or the poll worker records
/// a refund between a clean promotion pull and the `paid -> confirmed`
/// update.
macro_rules! impl_delegating_store {
    ($ty:ty, $on_call:expr, { $($custom:item)* }) => {
        #[async_trait]
        impl CorrelationStore for $ty {
            $($custom)*
            async fn insert_new(&self, new: NewCorrelation) -> Result<InsertOutcome, StoreError> {
            ($on_call)(self, "insert_new");
            self.inner.insert_new(new).await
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
            ($on_call)(self, "record_session");
            self.inner
                .record_session(
                    creator,
                    bundle_id,
                    processor,
                    session_id,
                    checkout_url,
                    checkout_expires_at,
                    session_attempt,
                    return_origin,
                    now,
                )
                .await
        }
        async fn adopt_current_session(
            &self,
            creator: &str,
            bundle_id: &str,
            now: OffsetDateTime,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "adopt_current_session");
            self.inner
                .adopt_current_session(creator, bundle_id, now)
                .await
        }
        async fn unadopted_correlations(
            &self,
            limit: i64,
        ) -> Result<Vec<(String, String)>, StoreError> {
            ($on_call)(self, "unadopted_correlations");
            self.inner.unadopted_correlations(limit).await
        }
        async fn legacy_rows_awaiting_repair(
            &self,
            warned_before: OffsetDateTime,
            limit: i64,
        ) -> Result<Vec<Correlation>, StoreError> {
            ($on_call)(self, "legacy_rows_awaiting_repair");
            self.inner
                .legacy_rows_awaiting_repair(warned_before, limit)
                .await
        }
        async fn mark_legacy_repair_warned(
            &self,
            creator: &str,
            bundle_id: &str,
            at: OffsetDateTime,
        ) -> Result<bool, StoreError> {
            ($on_call)(self, "mark_legacy_repair_warned");
            self.inner
                .mark_legacy_repair_warned(creator, bundle_id, at)
                .await
        }
        async fn mark_legacy_row_reversed(
            &self,
            creator: &str,
            bundle_id: &str,
            reversed_at: OffsetDateTime,
        ) -> Result<ReversalOutcome, StoreError> {
            ($on_call)(self, "mark_legacy_row_reversed");
            self.inner
                .mark_legacy_row_reversed(creator, bundle_id, reversed_at)
                .await
        }
        async fn skip_session_attempt(
            &self,
            creator: &str,
            bundle_id: &str,
            session_attempt: i32,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "skip_session_attempt");
            self.inner
                .skip_session_attempt(creator, bundle_id, session_attempt)
                .await
        }
        async fn bump_mint_nonce(
            &self,
            creator: &str,
            bundle_id: &str,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "bump_mint_nonce");
            self.inner.bump_mint_nonce(creator, bundle_id).await
        }
        async fn begin_retire(
            &self,
            creator: &str,
            bundle_id: &str,
            processor: &str,
            session_id: &str,
            at: OffsetDateTime,
        ) -> Result<bool, StoreError> {
            ($on_call)(self, "begin_retire");
            self.inner
                .begin_retire(creator, bundle_id, processor, session_id, at)
                .await
        }
        async fn end_retire(
            &self,
            creator: &str,
            bundle_id: &str,
            processor: &str,
            session_id: &str,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "end_retire");
            self.inner
                .end_retire(creator, bundle_id, processor, session_id)
                .await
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
            ($on_call)(self, "mark_session_paid");
            self.inner
                .mark_session_paid(
                    creator,
                    bundle_id,
                    processor,
                    session_id,
                    amount_matched,
                    reference,
                    paid_at,
                )
                .await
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
            ($on_call)(self, "mark_reversed");
            self.inner
                .mark_reversed(
                    creator,
                    bundle_id,
                    processor,
                    session_id,
                    reference,
                    reversed_at,
                )
                .await
        }
        async fn close_session(
            &self,
            creator: &str,
            bundle_id: &str,
            processor: &str,
            session_id: &str,
            at: OffsetDateTime,
        ) -> Result<bool, StoreError> {
            ($on_call)(self, "close_session");
            self.inner
                .close_session(creator, bundle_id, processor, session_id, at)
                .await
        }
        async fn mark_session_unresolved(
            &self,
            creator: &str,
            bundle_id: &str,
            processor: &str,
            session_id: &str,
        ) -> Result<bool, StoreError> {
            ($on_call)(self, "mark_session_unresolved");
            self.inner
                .mark_session_unresolved(creator, bundle_id, processor, session_id)
                .await
        }
        async fn mark_session_seen(
            &self,
            processor: &str,
            session_id: &str,
            observation: SessionObservation,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "mark_session_seen");
            self.inner
                .mark_session_seen(processor, session_id, observation)
                .await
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
            ($on_call)(self, "claim_capture");
            self.inner
                .claim_capture(
                    creator,
                    bundle_id,
                    session_id,
                    now,
                    lease_duration,
                    approval_window,
                    trigger,
                )
                .await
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
            ($on_call)(self, "record_capture_outcome");
            self.inner
                .record_capture_outcome(
                    creator,
                    bundle_id,
                    session_id,
                    lease_token,
                    outcome,
                    known_capture_id,
                    now,
                )
                .await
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
            ($on_call)(self, "end_capture_attempt");
            self.inner
                .end_capture_attempt(
                    creator,
                    bundle_id,
                    session_id,
                    lease_token,
                    release_claim,
                    reset_definitive_outcome,
                    now,
                )
                .await
        }
        async fn release_claim_outside_attempt(
            &self,
            creator: &str,
            bundle_id: &str,
            session_id: &str,
            close_order: bool,
            now: OffsetDateTime,
        ) -> Result<bool, StoreError> {
            ($on_call)(self, "release_claim_outside_attempt");
            self.inner
                .release_claim_outside_attempt(creator, bundle_id, session_id, close_order, now)
                .await
        }
        async fn open_sessions(
            &self,
            expired_before_unix: i64,
            limit: i64,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "open_sessions");
            self.inner.open_sessions(expired_before_unix, limit).await
        }
        async fn aged_unverified_open_sessions(
            &self,
            window: crate::store::OpenPollWindow,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "aged_unverified_open_sessions");
            self.inner.aged_unverified_open_sessions(window).await
        }
        async fn alert_expired_unverified_horizon(
            &self,
            window: crate::store::OpenPollWindow,
            alerted_at: OffsetDateTime,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "alert_expired_unverified_horizon");
            self.inner
                .alert_expired_unverified_horizon(window, alerted_at)
                .await
        }
        async fn mark_session_polled(
            &self,
            processor: &str,
            session_id: &str,
            polled_at: OffsetDateTime,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "mark_session_polled");
            self.inner
                .mark_session_polled(processor, session_id, polled_at)
                .await
        }
        async fn paid_correlations(&self, limit: i64) -> Result<Vec<Correlation>, StoreError> {
            ($on_call)(self, "paid_correlations");
            self.inner.paid_correlations(limit).await
        }
        async fn mark_paid_polled(
            &self,
            creator: &str,
            bundle_id: &str,
            polled_at: OffsetDateTime,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "mark_paid_polled");
            self.inner
                .mark_paid_polled(creator, bundle_id, polled_at)
                .await
        }
        async fn sessions_for(
            &self,
            creator: &str,
            bundle_id: &str,
        ) -> Result<Vec<SessionRecord>, StoreError> {
            ($on_call)(self, "sessions_for");
            self.inner.sessions_for(creator, bundle_id).await
        }
        async fn find_by_payment_reference(
            &self,
            reference: &str,
        ) -> Result<Option<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "find_by_payment_reference");
            self.inner.find_by_payment_reference(reference).await
        }
        async fn find_legacy_by_payment_intent(
            &self,
            payment_intent: &str,
        ) -> Result<Option<Correlation>, StoreError> {
            ($on_call)(self, "find_legacy_by_payment_intent");
            self.inner.find_legacy_by_payment_intent(payment_intent).await
        }
        async fn find_session(
            &self,
            processor: &str,
            session_id: &str,
        ) -> Result<Option<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "find_session");
            self.inner.find_session(processor, session_id).await
        }
        async fn record_webhook_event(
            &self,
            event_id: &str,
            event_type: &str,
        ) -> Result<bool, StoreError> {
            ($on_call)(self, "record_webhook_event");
            self.inner.record_webhook_event(event_id, event_type).await
        }
        async fn forget_webhook_event(&self, event_id: &str) -> Result<(), StoreError> {
            ($on_call)(self, "forget_webhook_event");
            self.inner.forget_webhook_event(event_id).await
        }
        async fn confirmed_due_for_reversal_check(
            &self,
            confirmed_after: OffsetDateTime,
            checked_before: OffsetDateTime,
            now: OffsetDateTime,
        ) -> Result<Vec<Correlation>, StoreError> {
            ($on_call)(self, "confirmed_due_for_reversal_check");
            self.inner
                .confirmed_due_for_reversal_check(confirmed_after, checked_before, now)
                .await
        }
        async fn mark_reversal_checked(
            &self,
            creator: &str,
            bundle_id: &str,
            checked_at: OffsetDateTime,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "mark_reversal_checked");
            self.inner
                .mark_reversal_checked(creator, bundle_id, checked_at)
                .await
        }
        async fn mark_reversal_check_failed(
            &self,
            creator: &str,
            bundle_id: &str,
            failed_at: OffsetDateTime,
            retry_after: OffsetDateTime,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "mark_reversal_check_failed");
            self.inner
                .mark_reversal_check_failed(creator, bundle_id, failed_at, retry_after)
                .await
        }
        async fn duplicates_due_for_reversal_check(
            &self,
            paid_after: OffsetDateTime,
            checked_before: OffsetDateTime,
            limit: i64,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "duplicates_due_for_reversal_check");
            self.inner
                .duplicates_due_for_reversal_check(paid_after, checked_before, limit)
                .await
        }
        async fn duplicates_past_watch_window_unalerted(
            &self,
            paid_before: OffsetDateTime,
            limit: i64,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "duplicates_past_watch_window_unalerted");
            self.inner
                .duplicates_past_watch_window_unalerted(paid_before, limit)
                .await
        }
        async fn mark_duplicate_watch_alerted(
            &self,
            processor: &str,
            session_id: &str,
            at: OffsetDateTime,
        ) -> Result<bool, StoreError> {
            ($on_call)(self, "mark_duplicate_watch_alerted");
            self.inner
                .mark_duplicate_watch_alerted(processor, session_id, at)
                .await
        }
        async fn mark_session_reversal_checked(
            &self,
            processor: &str,
            session_id: &str,
            checked_at: OffsetDateTime,
        ) -> Result<(), StoreError> {
            ($on_call)(self, "mark_session_reversal_checked");
            self.inner
                .mark_session_reversal_checked(processor, session_id, checked_at)
                .await
        }
        async fn unresolved_due_for_recheck(
            &self,
            checked_before: OffsetDateTime,
            limit: i64,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "unresolved_due_for_recheck");
            self.inner
                .unresolved_due_for_recheck(checked_before, limit)
                .await
        }
        async fn closed_attempted_due_for_recheck(
            &self,
            closed_after: OffsetDateTime,
            checked_before: OffsetDateTime,
            limit: i64,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "closed_attempted_due_for_recheck");
            self.inner
                .closed_attempted_due_for_recheck(closed_after, checked_before, limit)
                .await
        }
        async fn stuck_capture_claims(
            &self,
            now: OffsetDateTime,
            settle_offset: Duration,
            limit: i64,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "stuck_capture_claims");
            self.inner
                .stuck_capture_claims(now, settle_offset, limit)
                .await
        }
        async fn unlogged_operator_releases(
            &self,
            limit: i64,
        ) -> Result<Vec<OperatorAuditEntry>, StoreError> {
            ($on_call)(self, "unlogged_operator_releases");
            self.inner.unlogged_operator_releases(limit).await
        }
        async fn mark_operator_audit_logged(
            &self,
            id: i64,
            at: OffsetDateTime,
        ) -> Result<bool, StoreError> {
            ($on_call)(self, "mark_operator_audit_logged");
            self.inner.mark_operator_audit_logged(id, at).await
        }
        async fn active_capture_claims(
            &self,
        ) -> Result<Vec<(Correlation, Option<SessionRecord>)>, StoreError> {
            ($on_call)(self, "active_capture_claims");
            self.inner.active_capture_claims().await
        }
        async fn rollback_reconcile_scope(
            &self,
            gate: GateResults,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "rollback_reconcile_scope");
            self.inner.rollback_reconcile_scope(gate).await
        }
        async fn rollback_precondition_query_a(
            &self,
            gate: GateResults,
            now: OffsetDateTime,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "rollback_precondition_query_a");
            self.inner.rollback_precondition_query_a(gate, now).await
        }
        async fn legacy_no_payer_reversed_rows(&self) -> Result<Vec<Correlation>, StoreError> {
            ($on_call)(self, "legacy_no_payer_reversed_rows");
            self.inner.legacy_no_payer_reversed_rows().await
        }
        async fn unrefunded_duplicates_and_no_payer(
            &self,
        ) -> Result<Vec<(Correlation, SessionRecord)>, StoreError> {
            ($on_call)(self, "unrefunded_duplicates_and_no_payer");
            self.inner.unrefunded_duplicates_and_no_payer().await
        }
        async fn healthy(&self) -> bool {
            ($on_call)(self, "healthy");
            self.inner.healthy().await
        }
        }
    };
}

struct ReversalBeforeConfirm {
    inner: Arc<dyn CorrelationStore>,
}

impl_delegating_store!(
    ReversalBeforeConfirm,
    |_this: &Self, _name: &'static str| {},
    {
        async fn get(
            &self,
            creator: &str,
            bundle_id: &str,
        ) -> Result<Option<Correlation>, StoreError> {
            self.inner.get(creator, bundle_id).await
        }
        async fn mark_confirmed(
            &self,
            creator: &str,
            bundle_id: &str,
            session_id: &str,
            confirmed_at: OffsetDateTime,
        ) -> Result<bool, StoreError> {
            self.inner
                .mark_reversed(
                    creator,
                    bundle_id,
                    "stripe",
                    session_id,
                    &format!("pi_{session_id}"),
                    confirmed_at,
                )
                .await?;
            self.inner
                .mark_confirmed(creator, bundle_id, session_id, confirmed_at)
                .await
        }
    }
);

/// A Stripe purchase recorded paid long enough ago that the next status
/// request is due for promotion.
async fn paid_past_settlement_delay(harness: &Harness, bundle: &str) {
    assert_eq!(harness.invoice("usd", bundle).await.status().as_u16(), 204);
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    let paid_at = harness.clock.now() - harness.settlement_delay - Duration::from_secs(60);
    harness
        .store
        .mark_session_paid(
            CREATOR,
            bundle,
            "stripe",
            "cs_test_1",
            true,
            Some("pi_cs_test_1"),
            paid_at,
        )
        .await
        .unwrap();
    assert_eq!(harness.state(bundle).await, CorrelationState::Paid);
}

async fn reversal_between_promotion_pull_and_update_is_never_confirmed(
    inner: Arc<dyn CorrelationStore>,
    bundle: &str,
) {
    let store: Arc<dyn CorrelationStore> = Arc::new(ReversalBeforeConfirm { inner });
    let harness = build_harness_with_store(HarnessOptions::default(), store).await;
    paid_past_settlement_delay(&harness, bundle).await;

    assert_eq!(
        harness.status(bundle).await,
        json!({"status": "undetected", "confirmations": 0, "amount_matched": false})
    );
    assert_eq!(harness.state(bundle).await, CorrelationState::Reversed);
    assert_eq!(harness.status(bundle).await["status"], "undetected");
}

#[tokio::test]
async fn a_reversal_written_during_promotion_is_never_confirmed_memory_store() {
    reversal_between_promotion_pull_and_update_is_never_confirmed(
        Arc::new(MemoryStore::default()),
        BUNDLE,
    )
    .await;
}

#[tokio::test]
async fn a_reversal_written_during_promotion_is_never_confirmed_postgres_store() {
    let Some((store, _schema)) = crate::store::postgres_tests::isolated_store("promo_race").await
    else {
        return;
    };
    let bundle = format!(
        "PROMOTIONRACE{}",
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    reversal_between_promotion_pull_and_update_is_never_confirmed(Arc::new(store), &bundle).await;
}

#[tokio::test]
async fn open_unpaid_sessions_cannot_starve_promotion_of_a_paid_purchase() {
    let harness = build_harness(HarnessOptions {
        status_pull_bucket: (0, 1),
        settlement_pull_bucket: (0, 1),
        ..HarnessOptions::default()
    })
    .await;
    paid_past_settlement_delay(&harness, BUNDLE).await;
    for bundle in ["UNPAIDBUNDLE1", "UNPAIDBUNDLE2"] {
        assert_eq!(harness.invoice("usd", bundle).await.status().as_u16(), 204);
    }

    let reads = || {
        harness
            .stripe_mock
            .session_reads
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before = reads();
    assert_eq!(
        harness.status("UNPAIDBUNDLE1").await["status"],
        "undetected"
    );
    assert_eq!(reads(), before + 1);
    // The shared budget is now empty: further detection polls skip the pull.
    assert_eq!(
        harness.status("UNPAIDBUNDLE2").await["status"],
        "undetected"
    );
    assert_eq!(reads(), before + 1);

    assert_eq!(
        harness.status(BUNDLE).await,
        json!({"status": "confirmed", "confirmations": 1, "amount_matched": true})
    );
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Confirmed);
}

#[tokio::test]
async fn promotion_with_an_empty_pull_budget_holds_a_paid_purchase_at_detected() {
    let harness = build_harness(HarnessOptions {
        status_pull_bucket: (0, 0),
        settlement_pull_bucket: (0, 0),
        ..HarnessOptions::default()
    })
    .await;
    paid_past_settlement_delay(&harness, BUNDLE).await;

    let before = harness
        .stripe_mock
        .session_reads
        .load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        harness.status(BUNDLE).await,
        json!({"status": "detected", "confirmations": 0, "amount_matched": true})
    );
    assert_eq!(
        harness
            .stripe_mock
            .session_reads
            .load(std::sync::atomic::Ordering::SeqCst),
        before
    );
    assert_eq!(harness.state(BUNDLE).await, CorrelationState::Paid);
}

/// Writes a Stripe-bound row straight into the store, as one left behind by
/// a deployment that had Stripe configured.
async fn stripe_row(harness: &Harness, bundle: &str, state: CorrelationState) {
    assert_eq!(
        harness
            .store
            .insert_new(NewCorrelation {
                creator: CREATOR.to_owned(),
                bundle_id: bundle.to_owned(),
                lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
                reader: READER.to_owned(),
                asset: "USD".to_owned(),
                amount_minor: 1999,
            })
            .await
            .unwrap(),
        InsertOutcome::Inserted
    );
    let expires_at = harness.clock.now().unix_timestamp() + 3600;
    let sid = format!("cs_{bundle}");
    assert!(harness
        .store
        .record_session(
            CREATOR,
            bundle,
            "stripe",
            &sid,
            "https://checkout.stripe.com/c/pay/disabled",
            expires_at,
            1,
            None,
            harness.clock.now(),
        )
        .await
        .unwrap());
    if state == CorrelationState::Created {
        return;
    }
    let paid_at = harness.clock.now() - harness.settlement_delay - Duration::from_secs(60);
    harness
        .store
        .mark_session_paid(
            CREATOR,
            bundle,
            "stripe",
            &sid,
            true,
            Some(&format!("pi_{bundle}")),
            paid_at,
        )
        .await
        .unwrap();
    if state == CorrelationState::Confirmed {
        assert!(harness
            .store
            .mark_confirmed(CREATOR, bundle, &sid, harness.clock.now())
            .await
            .unwrap());
    }
    assert_eq!(harness.state(bundle).await, state);
}

#[tokio::test]
async fn polls_of_a_disabled_processor_leave_the_pull_budget_to_the_enabled_one() {
    let harness = build_harness(HarnessOptions {
        with_stripe: false,
        with_paypal: true,
        status_pull_freshness: Duration::ZERO,
        status_pull_bucket: (0, 1),
        settlement_pull_bucket: (0, 1),
        ..HarnessOptions::default()
    })
    .await;
    confirm_paypal_purchase(&harness).await;
    assert_eq!(
        harness
            .invoice("usd", "PAYPALPROMOTE1")
            .await
            .status()
            .as_u16(),
        204
    );
    harness.paypal_mock.complete("pporder_2");
    let paid_at = harness.clock.now() - harness.settlement_delay - Duration::from_secs(60);
    harness
        .store
        .mark_session_paid(
            CREATOR,
            "PAYPALPROMOTE1",
            "paypal",
            "pporder_2",
            true,
            Some("ppcap_pporder_2"),
            paid_at,
        )
        .await
        .unwrap();

    stripe_row(&harness, "STRIPECONFIRMED1", CorrelationState::Confirmed).await;
    stripe_row(&harness, "STRIPEPROMOTE1", CorrelationState::Paid).await;
    stripe_row(&harness, "STRIPECREATED1", CorrelationState::Created).await;
    let held = json!({"status": "detected", "confirmations": 0, "amount_matched": true});
    assert_eq!(harness.status("STRIPECONFIRMED1").await, held);
    assert_eq!(harness.status("STRIPEPROMOTE1").await, held);
    assert_eq!(
        harness.status("STRIPECREATED1").await,
        json!({"status": "undetected", "confirmations": 0, "amount_matched": false})
    );

    let confirmed = json!({"status": "confirmed", "confirmations": 1, "amount_matched": true});
    assert_eq!(
        harness.status(BUNDLE).await,
        confirmed,
        "the confirmed PayPal purchase must still be re-pulled"
    );
    assert_eq!(
        harness.status("PAYPALPROMOTE1").await,
        confirmed,
        "the due PayPal purchase must still be promoted"
    );
    assert_eq!(
        harness.state("PAYPALPROMOTE1").await,
        CorrelationState::Confirmed
    );
}

/// The Postgres store, except that a read of a `HOLD` bundle runs on a pool
/// connection it keeps until `release` turns true: a slow checkout lookup.
struct HoldingReads {
    inner: Arc<crate::store::PostgresStore>,
    held: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
    release: tokio::sync::watch::Receiver<bool>,
}

impl_delegating_store!(HoldingReads, |_this: &Self, _name: &'static str| {}, {
    async fn get(&self, creator: &str, bundle_id: &str) -> Result<Option<Correlation>, StoreError> {
        use std::sync::atomic::Ordering;
        if !bundle_id.starts_with("HOLD") {
            return self.inner.get(creator, bundle_id).await;
        }
        let store_error = |error: sqlx::Error| StoreError::Failed(error.to_string());
        let mut connection = self.inner.pool().acquire().await.map_err(store_error)?;
        let now_held = self.held.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now_held, Ordering::SeqCst);
        let mut release = self.release.clone();
        let _ = release.wait_for(|released| *released).await;
        let row = sqlx::query("SELECT 1 FROM correlations WHERE creator = $1 AND bundle_id = $2")
            .bind(creator)
            .bind(bundle_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(store_error)?;
        self.held.fetch_sub(1, Ordering::SeqCst);
        assert!(row.is_none(), "HOLD bundles are never invoiced");
        Ok(None)
    }
    async fn mark_confirmed(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        confirmed_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        self.inner
            .mark_confirmed(creator, bundle_id, session_id, confirmed_at)
            .await
    }
});

#[tokio::test]
async fn saturated_checkout_leaves_status_polls_answering_postgres_store() {
    use std::sync::atomic::Ordering;
    let Some(stores) = crate::store::postgres_tests::stores().await else {
        return;
    };
    let concurrency = crate::store::postgres_tests::TEST_CHECKOUT_POOL.connections as usize;
    let (release, release_rx) = tokio::sync::watch::channel(false);
    let holding = Arc::new(HoldingReads {
        inner: Arc::new(stores.checkout),
        held: std::sync::atomic::AtomicUsize::new(0),
        peak: std::sync::atomic::AtomicUsize::new(0),
        release: release_rx,
    });
    assert_eq!(
        holding.inner.pool().options().get_max_connections() as usize,
        concurrency
    );
    let harness = build_harness_with_stores(
        HarnessOptions {
            checkout_db_gate: (concurrency, Duration::from_secs(10)),
            ..HarnessOptions::default()
        },
        Some((Arc::new(stores.main), holding.clone())),
    )
    .await;
    let run = OffsetDateTime::now_utc().unix_timestamp_nanos();
    let bundle = format!("HEADROOM{run}");
    assert_eq!(harness.invoice("usd", &bundle).await.status().as_u16(), 204);

    let mut flood = tokio::task::JoinSet::new();
    for index in 0..crate::store::STORE_POOL_SIZE * 2 {
        let base = harness.base.clone();
        flood.spawn(async move { checkout_request(&base, &format!("HOLD{run}X{index}")).await });
    }
    for _ in 0..5000 {
        if holding.held.load(Ordering::SeqCst) >= concurrency {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(holding.held.load(Ordering::SeqCst), concurrency);
    // Room for any lookup that slipped past the gate to take a connection.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(holding.peak.load(Ordering::SeqCst), concurrency);

    let status = tokio::time::timeout(Duration::from_secs(10), harness.status(&bundle))
        .await
        .expect("a status poll must still get a connection");
    assert_eq!(status["status"], "undetected");
    let other = format!("HEADROOMOTHER{run}");
    let invoice = tokio::time::timeout(Duration::from_secs(10), harness.invoice("usd", &other))
        .await
        .expect("an invoice write must still get a connection");
    assert_eq!(invoice.status().as_u16(), 204);

    release.send(true).unwrap();
    while let Some(status) = flood.join_next().await {
        assert_eq!(status.unwrap(), 404);
    }
    assert_eq!(holding.peak.load(Ordering::SeqCst), concurrency);
}

#[tokio::test]
async fn checkout_connections_still_returning_never_take_status_or_webhook_connections() {
    // A pool timeout well above connection setup time, so the pool's cap,
    // not the clock, decides how many connections the loop below gets.
    let checkout = crate::store::CheckoutPool {
        connections: 4,
        acquire_timeout: Duration::from_secs(3),
    };
    let Some(stores) = crate::store::postgres_tests::stores_with(checkout).await else {
        return;
    };
    let checkout_connections = checkout.connections;
    let checkout_pool = stores.checkout.pool().clone();
    let main_pool = stores.main.pool().clone();
    let harness = build_harness_with_stores(
        HarnessOptions {
            checkout_db_gate: (checkout_connections as usize, Duration::from_secs(2)),
            ..HarnessOptions::default()
        },
        Some((Arc::new(stores.main), Arc::new(stores.checkout))),
    )
    .await;
    let run = OffsetDateTime::now_utc().unix_timestamp_nanos();
    let bundle = format!("RETURNING{run}");
    assert_eq!(harness.invoice("usd", &bundle).await.status().as_u16(), 204);

    // To its pool, a connection SQLx is still returning (ping before
    // release) is a checked-out connection. Take every one checkout's pool
    // will hand out, as if all of them were mid-return at once.
    let mut returning = Vec::new();
    for _ in 0..crate::store::STORE_POOL_SIZE {
        match checkout_pool.acquire().await {
            Ok(connection) => returning.push(connection),
            Err(sqlx::Error::PoolTimedOut) => break,
            Err(error) => panic!("checkout pool acquire failed: {error}"),
        }
    }

    let status = tokio::time::timeout(Duration::from_secs(10), harness.status(&bundle))
        .await
        .expect("a status poll must still get a connection");
    assert_eq!(status["status"], "undetected");
    let other = format!("RETURNINGOTHER{run}");
    let invoice = tokio::time::timeout(Duration::from_secs(10), harness.invoice("usd", &other))
        .await
        .expect("an invoice write must still get a connection");
    assert_eq!(invoice.status().as_u16(), 204);
    let event = json!({
        "id": format!("evt_returning_{run}"),
        "type": "checkout.session.completed",
        "data": {"object": {"id": "cs_test_1",
            "client_reference_id": format!("{CREATOR}_{bundle}")}}
    });
    let webhook = tokio::time::timeout(Duration::from_secs(10), harness.send_webhook(&event))
        .await
        .expect("a webhook must still get a connection");
    assert_eq!(webhook.status().as_u16(), 200);
    assert_eq!(returning.len(), checkout_connections as usize);

    let busy = harness.checkout(&format!("RETURNINGNONE{run}"), None).await;
    assert_eq!(busy.status().as_u16(), 503);
    assert_eq!(
        busy.headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        harness.app.checkout_db_gate.available_permits(),
        checkout_connections as usize,
        "the checkout pool, not the gate, refused the call"
    );

    drop(returning);
    let after_release = harness.checkout(&format!("RETURNINGNONE{run}"), None).await;
    assert_eq!(after_release.status().as_u16(), 404);
    assert!(checkout_pool.size() <= checkout_connections);
    assert!(main_pool.size() <= crate::store::STORE_POOL_SIZE - checkout_connections);
}

/// Starts a checkout whose processor call completes while every gate
/// permit is held, so the persist gets 503 busy after the processor
/// session exists. The row keeps `session_attempt` 0 and no session.
async fn checkout_with_a_timed_out_persist(
    harness: &Harness,
    processor: &str,
    return_origin: Option<&str>,
) {
    let (release, gate) = tokio::sync::oneshot::channel();
    let create_calls = match processor {
        "stripe" => {
            *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
            harness.stripe_mock.create_calls.clone()
        }
        _ => {
            *harness.paypal_mock.create_gate.lock().unwrap() = Some(gate);
            harness.paypal_mock.create_calls.clone()
        }
    };
    let before = create_calls.load(std::sync::atomic::Ordering::SeqCst);
    let url = format!("{}/checkout-sessions", harness.base);
    let mut body = json!({"creator": CREATOR, "bundle_id": BUNDLE, "processor": processor});
    if let Some(origin) = return_origin {
        body["return_origin"] = json!(origin);
    }
    let buyer = tokio::spawn(async move {
        reqwest::Client::new()
            .post(url)
            .json(&body)
            .send()
            .await
            .unwrap()
    });
    wait_for_create_calls(&create_calls, before + 1).await;
    let held = harness
        .app
        .checkout_db_gate
        .semaphore()
        .acquire_many_owned(harness.app.checkout_db_gate.available_permits() as u32)
        .await
        .unwrap();
    release.send(()).unwrap();
    let busy = buyer.await.unwrap();
    assert_eq!(busy.status().as_u16(), 503);
    assert_eq!(
        busy.headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    drop(held);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id, None);
    assert_eq!(row.return_origin, None);
    assert_eq!(row.session_attempt, 0);
}

async fn harness_with_both_processors_and_a_short_gate() -> Harness {
    let harness = build_harness(HarnessOptions {
        with_paypal: true,
        checkout_db_gate: (1, Duration::from_millis(50)),
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    harness
}

fn expires_at(response: &Value) -> i64 {
    response["expires_at"].as_i64().unwrap()
}

#[tokio::test]
async fn a_four_hour_old_replayed_paypal_order_is_never_served() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    checkout_with_a_timed_out_persist(&harness, "paypal", None).await;
    harness
        .paypal_mock
        .backdate("pporder_1", Duration::from_secs(4 * 3600));

    let retry = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(retry.status().as_u16(), 200);
    let retry: Value = retry.json().await.unwrap();
    assert_eq!(
        retry["checkout_url"],
        "https://sandbox.paypal.test/checkoutnow?token=pporder_2"
    );
    let now = OffsetDateTime::now_utc().unix_timestamp();
    assert!((expires_at(&retry) - (now + 3 * 3600)).abs() <= 5);
    assert_eq!(
        harness
            .paypal_mock
            .create_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        3,
        "attempt 1 replayed, then attempt 2 created"
    );
    let creates = harness.paypal_mock.creates.lock().unwrap().clone();
    assert_eq!(creates.len(), 2);
    assert_ne!(creates[0].0, creates[1].0);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id.as_deref(), Some("pporder_2"));
    assert_eq!(row.session_attempt, 2);
    assert_eq!(row.checkout_expires_at, Some(expires_at(&retry)));
}

#[tokio::test]
async fn a_replayed_paypal_order_keeps_its_original_expiry() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    checkout_with_a_timed_out_persist(&harness, "paypal", None).await;
    harness
        .paypal_mock
        .backdate("pporder_1", Duration::from_secs(3600));

    let retry = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(retry.status().as_u16(), 200);
    let retry: Value = retry.json().await.unwrap();
    assert_eq!(
        retry["checkout_url"],
        "https://sandbox.paypal.test/checkoutnow?token=pporder_1"
    );
    assert_eq!(
        expires_at(&retry),
        harness.paypal_mock.created_at("pporder_1") + 3 * 3600
    );
    let now = OffsetDateTime::now_utc().unix_timestamp();
    assert!((expires_at(&retry) - (now + 2 * 3600)).abs() <= 5);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id.as_deref(), Some("pporder_1"));
    assert_eq!(row.session_attempt, 1);
    assert_eq!(row.checkout_expires_at, Some(expires_at(&retry)));
}

#[tokio::test]
async fn an_expired_replayed_stripe_session_is_never_served() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    checkout_with_a_timed_out_persist(&harness, "stripe", None).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    harness.stripe_mock.set_expires_at("cs_test_1", now - 60);

    let retry = harness.checkout(BUNDLE, Some("stripe")).await;
    assert_eq!(retry.status().as_u16(), 200);
    let retry: Value = retry.json().await.unwrap();
    assert_eq!(
        retry["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id.as_deref(), Some("cs_test_2"));
    assert_eq!(row.session_attempt, 2);
}

#[tokio::test]
async fn a_skipped_attempt_survives_a_second_persist_timeout() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    checkout_with_a_timed_out_persist(&harness, "paypal", None).await;
    harness
        .paypal_mock
        .backdate("pporder_1", Duration::from_secs(4 * 3600));

    *harness
        .paypal_mock
        .create_gate_skips_replays
        .lock()
        .unwrap() = true;
    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.create_gate.lock().unwrap() = Some(gate);
    let url = format!("{}/checkout-sessions", harness.base);
    let buyer = tokio::spawn(async move {
        reqwest::Client::new()
            .post(url)
            .json(&json!({"creator": CREATOR, "bundle_id": BUNDLE, "processor": "paypal"}))
            .send()
            .await
            .unwrap()
    });
    wait_for_create_calls(&harness.paypal_mock.create_calls, 3).await;
    let held = harness
        .app
        .checkout_db_gate
        .semaphore()
        .acquire_owned()
        .await
        .unwrap();
    release.send(()).unwrap();
    assert_eq!(buyer.await.unwrap().status().as_u16(), 503);
    drop(held);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id, None);
    assert_eq!(row.session_attempt, 1, "the expired attempt stays skipped");

    let retry = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(retry.status().as_u16(), 200);
    let retry: Value = retry.json().await.unwrap();
    assert_eq!(
        retry["checkout_url"],
        "https://sandbox.paypal.test/checkoutnow?token=pporder_2"
    );
    assert_eq!(
        harness
            .paypal_mock
            .create_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        4,
        "the retry starts at attempt 2 and never replays attempt 1 again"
    );
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 2);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id.as_deref(), Some("pporder_2"));
    assert_eq!(row.session_attempt, 2);
}

#[tokio::test]
async fn a_second_expired_replay_answers_busy_without_persisting() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    checkout_with_a_timed_out_persist(&harness, "paypal", None).await;
    harness
        .paypal_mock
        .backdate("pporder_1", Duration::from_secs(4 * 3600));

    // A buyer reads attempt 0 and stalls in the processor call while a
    // second buyer skips attempt 1 and persists attempt 2.
    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.create_gate.lock().unwrap() = Some(gate);
    let url = format!("{}/checkout-sessions", harness.base);
    let stalled = tokio::spawn(async move {
        reqwest::Client::new()
            .post(url)
            .json(&json!({"creator": CREATOR, "bundle_id": BUNDLE, "processor": "paypal"}))
            .send()
            .await
            .unwrap()
    });
    wait_for_create_calls(&harness.paypal_mock.create_calls, 2).await;
    let second = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(second.status().as_u16(), 200);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id.as_deref(), Some("pporder_2"));
    assert_eq!(row.session_attempt, 2);

    harness
        .paypal_mock
        .backdate("pporder_2", Duration::from_secs(4 * 3600));
    release.send(()).unwrap();
    let stalled = stalled.await.unwrap();
    assert_eq!(stalled.status().as_u16(), 503);
    assert_eq!(
        stalled
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    let after = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(format!("{row:?}"), format!("{after:?}"));
    assert_eq!(harness.paypal_mock.creates.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_paypal_order_without_create_time_is_not_persisted() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    *harness.paypal_mock.omit_next_create_time.lock().unwrap() = true;
    let response = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(response.status().as_u16(), 503);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id, None);
    assert_eq!(row.processor, None);
}

#[tokio::test]
async fn a_stripe_retry_from_another_origin_after_a_persist_timeout_mints_for_that_origin() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    checkout_with_a_timed_out_persist(&harness, "stripe", Some(ORIGIN_A)).await;

    let retry = harness
        .checkout_with_origin(BUNDLE, Some("stripe"), Some(ORIGIN_B))
        .await;
    assert_eq!(retry.status().as_u16(), 200);
    let retry: Value = retry.json().await.unwrap();
    assert_eq!(
        retry["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );
    let creates = harness.stripe_mock.creates.lock().unwrap().clone();
    assert_eq!(creates.len(), 2);
    assert_ne!(creates[0].0, creates[1].0);
    let encoded_b = ORIGIN_B.replace(':', "%3A").replace('/', "%2F");
    assert!(creates[1].1.contains(&format!(
        "success_url={encoded_b}%2Fmarketplace%3Fcheckout%3Dreturn"
    )));
    assert!(creates[1].1.contains(&format!(
        "cancel_url={encoded_b}%2Fmarketplace%3Fcheckout%3Dcancel"
    )));
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_B));
    assert_eq!(row.session_id.as_deref(), Some("cs_test_2"));

    let first_origin = harness
        .checkout_with_origin(BUNDLE, Some("stripe"), Some(ORIGIN_A))
        .await;
    assert_eq!(first_origin.status().as_u16(), 409);
}

#[tokio::test]
async fn a_paypal_retry_from_another_origin_after_a_persist_timeout_never_replays_the_first_order()
{
    let harness = harness_with_both_processors_and_a_short_gate().await;
    checkout_with_a_timed_out_persist(&harness, "paypal", Some(ORIGIN_A)).await;

    let retry = harness
        .checkout_with_origin(BUNDLE, Some("paypal"), Some(ORIGIN_B))
        .await;
    assert_eq!(retry.status().as_u16(), 200);
    let retry: Value = retry.json().await.unwrap();
    assert_eq!(
        retry["checkout_url"],
        "https://sandbox.paypal.test/checkoutnow?token=pporder_2"
    );
    let creates = harness.paypal_mock.creates.lock().unwrap().clone();
    assert_eq!(creates.len(), 2);
    assert_ne!(creates[0].0, creates[1].0);
    let body: Value = serde_json::from_str(&creates[1].1).unwrap();
    let context = &body["payment_source"]["paypal"]["experience_context"];
    assert_eq!(
        context["return_url"],
        format!("{ORIGIN_B}/marketplace?checkout=return")
    );
    assert_eq!(
        context["cancel_url"],
        format!("{ORIGIN_B}/marketplace?checkout=cancel")
    );
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_B));
    assert_eq!(row.session_id.as_deref(), Some("pporder_2"));
}

/// Two checkouts straddle the 60 s slack of a replayed, never-persisted
/// Stripe session. The first sees it live and persists late;
/// the second sees it expired, skips attempt 1 and persists attempt 2. The
/// late persist of attempt 1 must not replace attempt 2's session.
#[tokio::test]
async fn a_late_persist_of_an_older_attempt_never_replaces_a_newer_session() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    checkout_with_a_timed_out_persist(&harness, "stripe", None).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let before = harness
        .stripe_mock
        .create_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    let url = format!("{}/checkout-sessions", harness.base);
    let first = tokio::spawn(async move {
        reqwest::Client::new()
            .post(url)
            .json(&json!({"creator": CREATOR, "bundle_id": BUNDLE, "processor": "stripe"}))
            .send()
            .await
            .unwrap()
    });
    wait_for_create_calls(&harness.stripe_mock.create_calls, before + 1).await;

    harness.stripe_mock.set_expires_at("cs_test_1", now + 30);
    let second = harness.checkout(BUNDLE, Some("stripe")).await;
    assert_eq!(second.status().as_u16(), 200);
    let second: Value = second.json().await.unwrap();
    assert_eq!(
        second["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );

    harness.stripe_mock.set_expires_at("cs_test_1", now + 90);
    release.send(()).unwrap();
    let first = first.await.unwrap();
    assert_eq!(first.status().as_u16(), 200);
    let first: Value = first.json().await.unwrap();
    assert_eq!(
        first["checkout_url"], second["checkout_url"],
        "the late buyer is served the newer session"
    );

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(
        (row.session_id.as_deref(), row.session_attempt),
        (Some("cs_test_2"), 2),
        "first buyer was served {}",
        first["checkout_url"]
    );
    harness.stripe_mock.set_payment_status("cs_test_2", "paid");
    assert_eq!(harness.status(BUNDLE).await["status"], "detected");
}

/// A slow origin-A mint reads attempt 0 and is still inside its processor
/// call while a fallback checkout persists attempt 1 and an origin-A
/// checkout re-mints attempt 2. Its late persist of attempt 1 loses and it
/// is served the newer session.
#[tokio::test]
async fn a_slow_origin_mint_never_replaces_a_newer_session_for_that_origin() {
    let harness = harness_with_both_processors_and_a_short_gate().await;

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let url = format!("{}/checkout-sessions", harness.base);
    let slow = tokio::spawn(async move {
        reqwest::Client::new()
            .post(url)
            .json(&json!({
                "creator": CREATOR,
                "bundle_id": BUNDLE,
                "processor": "stripe",
                "return_origin": ORIGIN_A,
            }))
            .send()
            .await
            .unwrap()
    });
    wait_for_create_calls(&harness.stripe_mock.create_calls, 1).await;

    let legacy = harness.checkout(BUNDLE, Some("stripe")).await;
    assert_eq!(legacy.status().as_u16(), 200);
    let fresh = harness
        .checkout_with_origin(BUNDLE, Some("stripe"), Some(ORIGIN_A))
        .await;
    assert_eq!(fresh.status().as_u16(), 200);
    let fresh: Value = fresh.json().await.unwrap();
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_attempt, 2);
    assert_eq!(row.return_origin.as_deref(), Some(ORIGIN_A));

    release.send(()).unwrap();
    let slow = slow.await.unwrap();
    assert_eq!(slow.status().as_u16(), 200);
    let slow: Value = slow.json().await.unwrap();
    assert_eq!(slow["checkout_url"], fresh["checkout_url"]);

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(
        (row.checkout_url.as_deref(), row.session_attempt),
        (fresh["checkout_url"].as_str(), 2),
        "slow origin-A buyer was served {}; newer origin-A buyer holds {}",
        slow["checkout_url"],
        fresh["checkout_url"]
    );
}

#[tokio::test]
async fn a_paypal_create_time_ahead_of_our_clock_never_extends_the_expiry() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    *harness.paypal_mock.next_create_time_ahead.lock().unwrap() = 2 * 3600;
    let response = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(response.status().as_u16(), 200);
    let response: Value = response.json().await.unwrap();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    assert!(harness.paypal_mock.created_at("pporder_1") > now + 3600);
    assert!(
        expires_at(&response) <= now + 3 * 3600,
        "expiry {} runs past now + 3 h ({})",
        expires_at(&response),
        now + 3 * 3600
    );
    assert!(expires_at(&response) >= now + 3 * 3600 - 5);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.checkout_expires_at, Some(expires_at(&response)));
}

#[tokio::test]
async fn a_stripe_session_without_expires_at_is_not_persisted() {
    let harness = harness_with_both_processors_and_a_short_gate().await;
    *harness.stripe_mock.omit_next_expires_at.lock().unwrap() = true;
    let response = harness.checkout(BUNDLE, Some("stripe")).await;
    assert_eq!(response.status().as_u16(), 503);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id, None);
    assert_eq!(row.processor, None);
    assert_eq!(row.checkout_expires_at, None);
}

/// A store that records each call it receives before delegating.
struct RecordingStore {
    inner: Arc<MemoryStore>,
    calls: Mutex<Vec<&'static str>>,
}

impl RecordingStore {
    fn new(inner: Arc<MemoryStore>) -> Self {
        Self {
            inner,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }

    fn take(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

impl_delegating_store!(
    RecordingStore,
    |this: &Self, name: &'static str| this.record(name),
    {
        async fn get(
            &self,
            creator: &str,
            bundle_id: &str,
        ) -> Result<Option<Correlation>, StoreError> {
            self.record("get");
            self.inner.get(creator, bundle_id).await
        }
        async fn mark_confirmed(
            &self,
            creator: &str,
            bundle_id: &str,
            session_id: &str,
            confirmed_at: OffsetDateTime,
        ) -> Result<bool, StoreError> {
            self.record("mark_confirmed");
            self.inner
                .mark_confirmed(creator, bundle_id, session_id, confirmed_at)
                .await
        }
    }
);

/// Every store call a checkout makes, including the persist, the skip of
/// an expired replayed attempt and the re-read after a lost race, runs on
/// the checkout store and never on the store status polls and webhooks
/// use.
#[tokio::test]
async fn checkout_persists_skips_and_re_reads_only_on_the_checkout_store() {
    let rows = Arc::new(MemoryStore::default());
    let main = Arc::new(RecordingStore::new(rows.clone()));
    let checkout = Arc::new(RecordingStore::new(rows.clone()));
    let harness = build_harness_with_stores(
        HarnessOptions {
            with_paypal: true,
            checkout_db_gate: (1, Duration::from_millis(50)),
            ..HarnessOptions::default()
        },
        Some((main.clone(), checkout.clone())),
    )
    .await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    assert_eq!(
        harness.invoice("usd", "ROUTE2").await.status().as_u16(),
        204
    );
    checkout_with_a_timed_out_persist(&harness, "paypal", None).await;
    harness
        .paypal_mock
        .backdate("pporder_1", Duration::from_secs(4 * 3600));
    main.take();
    checkout.take();

    // The retry skips the expired replayed attempt and persists the next.
    let retry = harness.checkout(BUNDLE, Some("paypal")).await;
    assert_eq!(retry.status().as_u16(), 200);
    let calls = checkout.take();
    assert!(calls.contains(&"skip_session_attempt"), "{calls:?}");
    assert!(calls.contains(&"record_session"), "{calls:?}");
    assert_eq!(main.take(), Vec::<&str>::new());

    // A Stripe mint loses the binding race to a PayPal persist and re-reads
    // the winner.
    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let url = format!("{}/checkout-sessions", harness.base);
    let slow = tokio::spawn(async move {
        reqwest::Client::new()
            .post(url)
            .json(&json!({"creator": CREATOR, "bundle_id": "ROUTE2", "processor": "stripe"}))
            .send()
            .await
            .unwrap()
    });
    wait_for_create_calls(&harness.stripe_mock.create_calls, 1).await;
    let winner = harness.checkout("ROUTE2", Some("paypal")).await;
    assert_eq!(winner.status().as_u16(), 200);
    let winner: Value = winner.json().await.unwrap();
    checkout.take();
    release.send(()).unwrap();
    let slow = slow.await.unwrap();
    assert_eq!(slow.status().as_u16(), 200);
    let slow: Value = slow.json().await.unwrap();
    assert_eq!(slow["checkout_url"], winner["checkout_url"]);
    assert_eq!(checkout.take(), vec!["record_session", "get"]);
    assert_eq!(main.take(), Vec::<&str>::new());
}

/// Fires an origin-A checkout request in the background: it parks on the
/// mock's create gate after reading the row.
pub(crate) fn spawn_origin_checkout(base: &str) -> tokio::task::JoinHandle<reqwest::Response> {
    let url = format!("{base}/checkout-sessions");
    tokio::spawn(async move {
        reqwest::Client::new()
            .post(url)
            .json(&json!({"creator": CREATOR, "bundle_id": BUNDLE, "return_origin": ORIGIN_A}))
            .send()
            .await
            .unwrap()
    })
}

/// Expires the eager attempt-1 session so the next checkouts re-mint at
/// attempt 2 while the row has no bound origin.
pub(crate) async fn expire_eager_session(harness: &Harness, processor: &str) {
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert!(harness
        .store
        .record_session(
            CREATOR,
            BUNDLE,
            processor,
            row.session_id.as_deref().unwrap(),
            row.checkout_url.as_deref().unwrap(),
            1,
            1,
            None,
            harness.clock.now(),
        )
        .await
        .unwrap());
}

// Regression: an origin-A mint that read the row before a concurrent
// no-origin mint persisted shares attempt 2 under a distinct key (the key
// covers the redirect URLs). The no-origin buyer is served first; the
// origin-A persist at the same attempt must lose instead of replacing the
// served session, and under C3 gets 409 because the winner's origin (None)
// differs from the loser's effective origin (ORIGIN_A).
#[tokio::test]
async fn stripe_equal_attempt_persist_never_replaces_a_served_session() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    expire_eager_session(&harness, "stripe").await;

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let origin_buyer = spawn_origin_checkout(&harness.base);
    wait_for_create_calls(&harness.stripe_mock.create_calls, 2).await;

    let plain = harness.checkout(BUNDLE, None).await;
    assert_eq!(plain.status().as_u16(), 200);
    let plain: Value = plain.json().await.unwrap();
    assert_eq!(
        plain["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );

    release.send(()).unwrap();
    let origin_response = origin_buyer.await.unwrap();
    assert_eq!(origin_response.status().as_u16(), 409);
    let origin_body: Value = origin_response.json().await.unwrap();
    assert_eq!(origin_body["error"]["code"], "invoice_conflict");

    // The origin-A mint really happened, with A-derived URLs, and was
    // never persisted or served.
    let creates = harness.stripe_mock.creates.lock().unwrap().clone();
    assert_eq!(creates.len(), 3);
    assert!(
        creates[2]
            .1
            .contains("success_url=https%3A%2F%2Fshop.pubky.app%2Fmarketplace%3Fcheckout%3Dreturn"),
        "form was: {}",
        creates[2].1
    );

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id.as_deref(), Some("cs_test_2"));
    assert_eq!(row.session_attempt, 2);
    assert_eq!(row.return_origin, None);
}

// Same interleaving on the PayPal leg: the served order is never replaced
// by the origin-A order minted at the same attempt, and C3 answers 409.
#[tokio::test]
async fn paypal_equal_attempt_persist_never_replaces_a_served_order() {
    let harness = harness_paypal_only(Duration::from_secs(300)).await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    expire_eager_session(&harness, "paypal").await;

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.paypal_mock.create_gate.lock().unwrap() = Some(gate);
    let origin_buyer = spawn_origin_checkout(&harness.base);
    wait_for_create_calls(&harness.paypal_mock.create_calls, 2).await;

    let plain = harness.checkout(BUNDLE, None).await;
    assert_eq!(plain.status().as_u16(), 200);
    let plain: Value = plain.json().await.unwrap();
    assert_eq!(
        plain["checkout_url"],
        "https://sandbox.paypal.test/checkoutnow?token=pporder_2"
    );

    release.send(()).unwrap();
    let origin_response = origin_buyer.await.unwrap();
    assert_eq!(origin_response.status().as_u16(), 409);
    let origin_body: Value = origin_response.json().await.unwrap();
    assert_eq!(origin_body["error"]["code"], "invoice_conflict");

    let origin_mint: Value =
        serde_json::from_str(&harness.paypal_mock.creates.lock().unwrap()[2].1).unwrap();
    assert_eq!(
        origin_mint["payment_source"]["paypal"]["experience_context"]["return_url"],
        format!("{ORIGIN_A}/marketplace?checkout=return")
    );

    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id.as_deref(), Some("pporder_2"));
    assert_eq!(row.session_attempt, 2);
    assert_eq!(row.return_origin, None);
}

// Two concurrent no-origin checkouts at the same attempt share one key, so
// the processor returns one session to both. The second persist names the
// same session and still applies; both buyers get it.
#[tokio::test]
async fn same_key_concurrent_replay_persists_idempotently() {
    let harness = harness().await;
    assert_eq!(harness.invoice("usd", BUNDLE).await.status().as_u16(), 204);
    expire_eager_session(&harness, "stripe").await;

    let (release, gate) = tokio::sync::oneshot::channel();
    *harness.stripe_mock.create_gate.lock().unwrap() = Some(gate);
    let parked = spawn_plain_checkout(&harness.base);
    wait_for_create_calls(&harness.stripe_mock.create_calls, 2).await;

    let first = harness.checkout(BUNDLE, None).await;
    assert_eq!(first.status().as_u16(), 200);
    let first: Value = first.json().await.unwrap();
    assert_eq!(
        first["checkout_url"],
        "https://checkout.stripe.test/c/pay/cs_test_2"
    );

    // Expire the persisted copy so only an applied re-persist (fresh
    // expiry) lets the replaying request serve the session itself.
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    let live_expiry = row.checkout_expires_at.unwrap();
    assert!(harness
        .store
        .record_session(
            CREATOR,
            BUNDLE,
            "stripe",
            "cs_test_2",
            first["checkout_url"].as_str().unwrap(),
            1,
            2,
            None,
            harness.clock.now(),
        )
        .await
        .unwrap());

    release.send(()).unwrap();
    let replay = parked.await.unwrap();
    assert_eq!(replay.status().as_u16(), 200);
    let replay: Value = replay.json().await.unwrap();
    assert_eq!(replay["checkout_url"], first["checkout_url"]);

    assert_eq!(harness.stripe_mock.creates.lock().unwrap().len(), 2);
    let row = harness.store.get(CREATOR, BUNDLE).await.unwrap().unwrap();
    assert_eq!(row.session_id.as_deref(), Some("cs_test_2"));
    assert_eq!(row.session_attempt, 2);
    assert_eq!(row.checkout_expires_at, Some(live_expiry));
}

#[tokio::test]
async fn worker_rotates_unadoptable_paid_and_confirmed_rows_without_pinning_batches() {
    let harness = harness().await;
    let base =
        OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp()).unwrap();

    // 1. Seed an unadoptable legacy `paid` row (no checkout_sessions row, NULL url/expiry)
    //    older than a healthy `paid` row so it sorts FIRST in paid_correlations.
    harness
        .store
        .insert_new(NewCorrelation {
            creator: CREATOR.into(),
            bundle_id: "BADPAID".into(),
            lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
            reader: READER.into(),
            asset: "USD".into(),
            amount_minor: 1999,
        })
        .await
        .unwrap();
    harness
        .memory
        .set_created_at(CREATOR, "BADPAID", base - Duration::from_secs(7200));
    harness.memory.set_unadoptable_legacy_session(
        CREATOR,
        "BADPAID",
        Some("stripe"),
        "cs_missing_paid",
    );
    harness.memory.legacy_mark_paid(
        CREATOR,
        "BADPAID",
        true,
        Some("pi_missing_paid"),
        base - Duration::from_secs(3600),
    );

    // Healthy paid row behind BAD_PAID.
    assert_eq!(
        harness.invoice("usd", "GOODPAID").await.status().as_u16(),
        204
    );
    harness.stripe_mock.set_payment_status("cs_test_1", "paid");
    harness
        .store
        .mark_session_paid(
            CREATOR,
            "GOODPAID",
            "stripe",
            "cs_test_1",
            true,
            Some("pi_cs_test_1"),
            base - Duration::from_secs(600),
        )
        .await
        .unwrap();

    // 2. Seed an unadoptable legacy `confirmed` row (no checkout_sessions row)
    //    older than a healthy `confirmed` row so it sorts FIRST in reversal watch.
    harness
        .store
        .insert_new(NewCorrelation {
            creator: CREATOR.into(),
            bundle_id: "BADCONF".into(),
            lock_resource: format!("{CREATOR}/pub/locks.app/usd.json"),
            reader: READER.into(),
            asset: "USD".into(),
            amount_minor: 1999,
        })
        .await
        .unwrap();
    harness
        .memory
        .set_created_at(CREATOR, "BADCONF", base - Duration::from_secs(7200));
    harness.memory.set_unadoptable_legacy_session(
        CREATOR,
        "BADCONF",
        Some("stripe"),
        "cs_missing_conf",
    );
    harness.memory.legacy_mark_paid(
        CREATOR,
        "BADCONF",
        true,
        Some("pi_missing_conf"),
        base - Duration::from_secs(86_400 + 600),
    );
    harness
        .memory
        .legacy_mark_confirmed(CREATOR, "BADCONF", base - Duration::from_secs(86_400));

    // Healthy confirmed row that has been refunded at Stripe.
    assert_eq!(
        harness.invoice("usd", "GOODCONF").await.status().as_u16(),
        204
    );
    harness.stripe_mock.set_payment_status("cs_test_2", "paid");
    harness
        .store
        .mark_session_paid(
            CREATOR,
            "GOODCONF",
            "stripe",
            "cs_test_2",
            true,
            Some("pi_cs_test_2"),
            base - Duration::from_secs(86_400),
        )
        .await
        .unwrap();
    harness
        .store
        .mark_confirmed(
            CREATOR,
            "GOODCONF",
            "cs_test_2",
            base - Duration::from_secs(86_400),
        )
        .await
        .unwrap();
    harness.stripe_mock.refund("cs_test_2", 1999);

    // Unadoptable rows must NOT appear in unadopted_correlations.
    assert!(harness
        .store
        .unadopted_correlations(50)
        .await
        .unwrap()
        .is_empty());

    let tick_time = base + Duration::from_secs(10);
    harness.tick(tick_time).await;

    // BAD_PAID must have its poll cursor rotated so it no longer pins batch head.
    assert!(
        harness
            .memory
            .meta(CREATOR, "BADPAID")
            .last_polled_at
            .is_some_and(|t| t >= tick_time),
        "unadoptable paid row must advance last_polled_at via mark_paid_polled"
    );
    assert_eq!(harness.state("GOODPAID").await, CorrelationState::Confirmed);

    // BAD_CONF must enter exponential retry backoff (leaving regular reversal quota).
    let bad_conf = harness
        .store
        .get(CREATOR, "BADCONF")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bad_conf.reversal_failures, 1);
    assert!(
        harness
            .memory
            .meta(CREATOR, "BADCONF")
            .reversal_retry_after
            .is_some_and(|t| t > tick_time),
        "unadoptable confirmed row must enter retry backoff instead of pinning regular quota"
    );
    // Healthy confirmed row still got watched and reversed.
    assert_eq!(harness.state("GOODCONF").await, CorrelationState::Reversed);
}
