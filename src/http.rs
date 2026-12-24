//! HTTP surface.
//!
//! Impersonated Paykit wire contract (Lock Server–facing, signed):
//!   POST /invoices              — dispatch by criterion asset
//!   POST /transactions/status   — BTC forwarded, fiat answered locally
//!
//! Gateway-native surface:
//!   POST /checkout-sessions     — buyer fetches the hosted checkout URL
//!                                 (and picks the processor when unbound)
//!   POST /webhooks/stripe       — processor hints (verified, deduped, then
//!   POST /webhooks/paypal         superseded by an API pull)
//!   GET  /health

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::VerifyingKey;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::auth::{parse_canonical_strict, verify_signature, SIGNATURE_HEADER};
use crate::error::ApiError;
use crate::gate::Clock;
use crate::lock_fetch::{CriterionSource, LockFetchError};
use crate::paypal::{
    is_declined_or_failed_capture_status, is_reversed_capture_status, WebhookHeaders,
};
use crate::proxy::PaykitProxy;
use crate::rate_limit::TokenBucket;
use crate::state::{report, Report};
use crate::store::{
    CaptureTrigger, Correlation, CorrelationState, CorrelationStore, InsertOutcome, NewCorrelation,
    ReversalOutcome, SessionStatus, StoreError,
};
use crate::stripe::{client_reference, idempotency_key, StripeProcessor};
use crate::verification::{
    apply_session_pull, apply_session_reversal, bound_processor, promote_if_still_paid,
    pull_and_apply_session, pull_and_apply_session_with_trigger, pull_session, ProcessorKind,
    Processors, PullContext, PullOutcome,
};
use crate::wire::{
    parse_lock_resource, validate_id, CheckoutSessionRequest, CheckoutSessionResponse,
    InvoiceRequest, StatusRequest,
};

const MAX_BODY_BYTES: usize = 65_536;
const WEBHOOK_TOLERANCE: Duration = Duration::from_secs(300);
/// A checkout session this close to expiry is replaced rather than returned.
const SESSION_EXPIRY_SLACK_SECONDS: i64 = 60;
const MAX_STATUS_PULL_CACHE_ENTRIES: usize = 10_000;

type StatusPullKey = (String, String, String);

/// Recent processor observations shared by status polls of the same session.
#[derive(Default)]
pub struct StatusPullCache {
    entries: Mutex<HashMap<StatusPullKey, (PullOutcome, Instant)>>,
}

impl StatusPullCache {
    fn key(creator: &str, bundle_id: &str, session_id: &str) -> StatusPullKey {
        (
            creator.to_owned(),
            bundle_id.to_owned(),
            session_id.to_owned(),
        )
    }

    fn get(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        freshness: Duration,
    ) -> Option<PullOutcome> {
        if freshness.is_zero() {
            return None;
        }
        let key = Self::key(creator, bundle_id, session_id);
        let mut entries = self.entries.lock().expect("status pull cache mutex");
        let (outcome, pulled_at) = entries.get(&key).copied()?;
        if Instant::now().saturating_duration_since(pulled_at) < freshness {
            Some(outcome)
        } else {
            entries.remove(&key);
            None
        }
    }

    /// `pulled_at` is taken before the pull starts, so an observation never
    /// outlives the window by the pull's own duration.
    fn insert(
        &self,
        creator: &str,
        bundle_id: &str,
        session_id: &str,
        outcome: PullOutcome,
        pulled_at: Instant,
        freshness: Duration,
    ) {
        if freshness.is_zero() || !matches!(outcome, PullOutcome::Paid { .. } | PullOutcome::Unpaid)
        {
            return;
        }
        let key = Self::key(creator, bundle_id, session_id);
        let now = Instant::now();
        let mut entries = self.entries.lock().expect("status pull cache mutex");
        entries.retain(|_, (_, at)| now.saturating_duration_since(*at) < freshness);
        if now.saturating_duration_since(pulled_at) >= freshness {
            return;
        }
        if entries.len() < MAX_STATUS_PULL_CACHE_ENTRIES || entries.contains_key(&key) {
            entries.insert(key, (outcome, pulled_at));
        }
    }

    /// Makes every cached observation `by` older.
    #[cfg(test)]
    pub fn age_entries(&self, by: Duration) {
        let mut entries = self.entries.lock().expect("status pull cache mutex");
        for (_, pulled_at) in entries.values_mut() {
            *pulled_at = pulled_at
                .checked_sub(by)
                .expect("test clock offset stays within the monotonic clock range");
        }
    }
}

pub struct AppState {
    pub trusted_key: VerifyingKey,
    pub store: Arc<dyn CorrelationStore>,
    /// The store /checkout-sessions uses. In production it is its own pool
    /// of `FIAT_CHECKOUT_LOOKUP_CONCURRENCY` connections, so checkout never
    /// holds a connection that status polls, webhooks, invoices or the
    /// worker need, not even one SQLx is still returning.
    pub checkout_store: Arc<dyn CorrelationStore>,
    pub processors: Arc<Processors>,
    /// Effective default for unbound checkout requests naming no processor:
    /// the sole configured processor, or `FIAT_DEFAULT_PROCESSOR` when both
    /// are configured.
    pub default_processor: ProcessorKind,
    pub criterion_source: Arc<dyn CriterionSource>,
    pub proxy: Arc<PaykitProxy>,
    pub settlement_delay: Duration,
    pub synthesized_confirmations: u32,
    pub allowed_assets: Vec<String>,
    /// Static fallback redirect targets (legacy single-shop mode), used when
    /// no return origin is bound to the correlation.
    pub checkout_success_url: String,
    pub checkout_cancel_url: String,
    /// Exact `https://` origins a checkout request may name as
    /// `return_origin` (canonical `url::Url` serializations).
    pub buyer_return_origins: Vec<String>,
    /// Bounds how long /checkout-sessions waits to run a store call on
    /// `checkout_store`; that store's own pool bounds its connections.
    pub checkout_db_gate: CheckoutDbGate,
    /// Charged only when a checkout request mints a new session.
    pub checkout_limiter: TokenBucket,
    pub status_pull_cache: StatusPullCache,
    pub status_pull_freshness: Duration,
    /// Charged only by real processor pulls initiated by status requests.
    pub status_pull_limiter: TokenBucket,
    /// Reserved for status pulls that can serve or grant `confirmed`
    /// (confirmed rows and promotion), which fall back to
    /// `status_pull_limiter` once it is empty. Pulls of `created` rows never
    /// draw from it, so open unpaid sessions cannot starve settlement.
    pub settlement_pull_limiter: TokenBucket,
    pub pull_budget_refusals: RefusalLog,
    pub clock: Arc<dyn Clock>,
    pub pull_ctx: PullContext,
    /// Boot-validated PayPal redirect window (`FIAT_PAYPAL_ORDER_TTL_SECONDS`, E6).
    pub paypal_order_ttl_seconds: i64,
}

/// Admission for the store calls of /checkout-sessions: each call holds one
/// permit only while it runs, and never across a processor call. Waiters are
/// served in arrival order. Permits are released on drop, so a request whose
/// handler stops early never leaks one. A permit is released when the store
/// future returns, before SQLx has returned its connection, so the gate
/// bounds waiting, not connections: those are bounded by the checkout
/// store's pool, whose acquire timeout adds at most one more wait.
pub struct CheckoutDbGate {
    permits: Arc<tokio::sync::Semaphore>,
    wait: Duration,
}

impl CheckoutDbGate {
    pub fn new(concurrency: usize, wait: Duration) -> Self {
        Self {
            permits: Arc::new(tokio::sync::Semaphore::new(concurrency)),
            wait,
        }
    }

    /// Runs `call` under a permit. When none frees up within the wait,
    /// `call` is never started and the request gets `ApiError::Busy`; so
    /// does a call whose store found no free pooled connection in time.
    #[allow(clippy::result_large_err)]
    async fn run<F, T>(&self, call: impl FnOnce() -> F) -> Result<Result<T, StoreError>, Response>
    where
        F: std::future::Future<Output = Result<T, StoreError>>,
    {
        let permit = match tokio::time::timeout(self.wait, self.permits.acquire()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) | Err(_) => return Err(ApiError::Busy.into_response()),
        };
        let output = call().await;
        drop(permit);
        match output {
            Err(StoreError::Busy) => Err(ApiError::Busy.into_response()),
            output => Ok(output),
        }
    }

    #[cfg(test)]
    pub fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }

    #[cfg(test)]
    pub fn semaphore(&self) -> Arc<tokio::sync::Semaphore> {
        self.permits.clone()
    }
}

/// Which route a session mint serves, and so which store and admission its
/// store calls use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MintRoute {
    /// /checkout-sessions: `checkout_store`, under `checkout_db_gate`.
    Checkout,
    /// The eager mint on /invoices: the main store, ungated.
    Invoice,
}

/// Runs a store call of the session mint on the store its route uses.
#[allow(clippy::result_large_err)]
async fn mint_store_call<'a, F, T>(
    state: &'a AppState,
    route: MintRoute,
    call: impl FnOnce(&'a dyn CorrelationStore) -> F,
) -> Result<Result<T, StoreError>, Response>
where
    F: std::future::Future<Output = Result<T, StoreError>>,
{
    match route {
        MintRoute::Checkout => {
            state
                .checkout_db_gate
                .run(|| call(state.checkout_store.as_ref()))
                .await
        }
        MintRoute::Invoice => Ok(call(state.store.as_ref()).await),
    }
}

/// Which status pull is asking for outbound budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusPullPurpose {
    /// Payment detection for a `created` row.
    Detection,
    /// Re-checking a `confirmed` row, or promoting a `paid` one.
    Settlement,
}

impl StatusPullPurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Detection => "detection",
            Self::Settlement => "settlement",
        }
    }
}

const REFUSAL_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// Counts status pulls refused for budget and logs at most one warning per
/// interval, so a sustained shortfall stays visible without flooding logs.
#[derive(Default)]
pub struct RefusalLog {
    inner: Mutex<RefusalCounts>,
}

#[derive(Default)]
struct RefusalCounts {
    last_warning: Option<Instant>,
    detection: u64,
    settlement: u64,
}

impl RefusalLog {
    fn record(&self, purpose: StatusPullPurpose) {
        let mut counts = self.inner.lock().expect("refusal log mutex");
        match purpose {
            StatusPullPurpose::Detection => counts.detection += 1,
            StatusPullPurpose::Settlement => counts.settlement += 1,
        }
        let now = Instant::now();
        if counts
            .last_warning
            .is_some_and(|last| now.saturating_duration_since(last) < REFUSAL_WARNING_INTERVAL)
        {
            return;
        }
        tracing::warn!(
            purpose = purpose.as_str(),
            refused_detection = counts.detection,
            refused_settlement = counts.settlement,
            "status processor pull refused: outbound pull budget is empty"
        );
        counts.last_warning = Some(now);
        counts.detection = 0;
        counts.settlement = 0;
    }
}

/// Spends outbound budget for one status-initiated processor pull.
fn take_status_pull(state: &AppState, purpose: StatusPullPurpose) -> bool {
    let granted = match purpose {
        StatusPullPurpose::Detection => state.status_pull_limiter.try_take(),
        StatusPullPurpose::Settlement => {
            state.settlement_pull_limiter.try_take() || state.status_pull_limiter.try_take()
        }
    };
    if !granted {
        state.pull_budget_refusals.record(purpose);
    }
    granted
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/invoices", post(create_invoice))
        .route("/transactions/status", post(transaction_status))
        .route("/checkout-sessions", post(checkout_session))
        .route("/webhooks/stripe", post(stripe_webhook))
        .route("/webhooks/paypal", post(paypal_webhook))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

/// Strips the optional `pubky` app-key prefix, leaving the bare z-base-32 key.
fn normalized_z32(key: &str) -> &str {
    key.strip_prefix("pubky").unwrap_or(key)
}

fn signature_string(headers: &HeaderMap) -> Result<String, ApiError> {
    headers
        .get(SIGNATURE_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .ok_or(ApiError::InvalidSignature)
}

async fn create_invoice(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    if let Err(error) = verify_signature(&state.trusted_key, &headers, &raw_body) {
        return error.into_response();
    }
    let request: InvoiceRequest = match parse_canonical_strict(&raw_body) {
        Ok(request) => request,
        Err(error) => return error.into_response(),
    };
    if validate_id(&request.bundle_id).is_err() || request.reader.is_empty() {
        return ApiError::InvalidRequest.into_response();
    }
    let (creator, _path) = match parse_lock_resource(&request.lock_resource) {
        Ok(parts) => parts,
        Err(error) => return error.into_response(),
    };

    let criterion = match state
        .criterion_source
        .criterion(&request.lock_resource)
        .await
    {
        Ok(criterion) => criterion,
        Err(LockFetchError::NotFound) => return ApiError::LockNotFound.into_response(),
        Err(LockFetchError::Unavailable) => return ApiError::Unavailable.into_response(),
        Err(LockFetchError::Invalid) => return ApiError::InvalidRequest.into_response(),
    };

    if criterion.asset == "BTC" {
        tracing::info!(
            bundle_id = %request.bundle_id,
            lock_resource = %request.lock_resource,
            "dispatch: BTC criterion, proxying invoice to paykit-server"
        );
        let signature = match signature_string(&headers) {
            Ok(signature) => signature,
            Err(error) => return error.into_response(),
        };
        return state.proxy.forward("invoices", &signature, raw_body).await;
    }

    // Fiat path.
    if !state
        .allowed_assets
        .iter()
        .any(|asset| asset == &criterion.asset)
    {
        tracing::warn!(
            asset = %criterion.asset,
            bundle_id = %request.bundle_id,
            "criterion asset is not enabled on this gateway"
        );
        return ApiError::InvalidRequest.into_response();
    }
    // v1 policy: the payment recipient is the lock creator. Locks enforces
    // this at lock creation; re-checked here as processor-drift defense.
    // Stored locks may carry the recipient as bare z32 while the addressed
    // resource uses the pubky-prefixed app key, so compare normalized forms.
    if normalized_z32(&criterion.recipient_pubky) != normalized_z32(creator) {
        return ApiError::InvalidRequest.into_response();
    }
    let amount_minor: i64 = match criterion.amount.parse::<i64>() {
        Ok(amount) if amount > 0 => amount,
        _ => return ApiError::InvalidRequest.into_response(),
    };
    if !state.processors.any_configured() {
        tracing::error!(
            bundle_id = %request.bundle_id,
            "fiat invoice refused: no processor configured (fail-closed)"
        );
        return ApiError::Unavailable.into_response();
    }
    // Eager invoice-time minting only when the processor choice is forced
    // (exactly one configured). With both configured the mint waits for the
    // buyer's /checkout-sessions call, which carries the processor choice.
    let eager = state.processors.sole_configured();

    let outcome = match state
        .store
        .insert_new(NewCorrelation {
            creator: creator.to_owned(),
            bundle_id: request.bundle_id.clone(),
            lock_resource: request.lock_resource.clone(),
            reader: request.reader.clone(),
            asset: criterion.asset.clone(),
            amount_minor,
        })
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::error!(%error, "correlation insert failed");
            return ApiError::Unavailable.into_response();
        }
    };

    match outcome {
        InsertOutcome::Conflict => {
            tracing::warn!(
                creator,
                bundle_id = %request.bundle_id,
                "invoice conflict: identity already bound to different terms"
            );
            ApiError::InvoiceConflict.into_response()
        }
        InsertOutcome::ExactReplay => {
            let existing = match state.store.get(creator, &request.bundle_id).await {
                Ok(Some(existing)) => existing,
                _ => return ApiError::Unavailable.into_response(),
            };
            let Some(kind) = eager else {
                return StatusCode::NO_CONTENT.into_response();
            };
            if existing.session_id.is_some() {
                return StatusCode::NO_CONTENT.into_response();
            }
            // Earlier attempt persisted the row but died before the session
            // existed: idempotently create it now.
            match mint_session(
                &state,
                MintRoute::Invoice,
                kind,
                creator,
                &request.bundle_id,
                &criterion.asset,
                amount_minor,
                existing.session_attempt + 1,
                existing.mint_nonce,
                None,
            )
            .await
            {
                Ok(_) => StatusCode::NO_CONTENT.into_response(),
                Err(response) => response,
            }
        }
        InsertOutcome::Inserted => {
            let Some(kind) = eager else {
                tracing::info!(
                    creator,
                    bundle_id = %request.bundle_id,
                    asset = %criterion.asset,
                    amount_minor,
                    "fiat invoice created; session mint deferred to checkout (both processors configured)"
                );
                return StatusCode::NO_CONTENT.into_response();
            };
            match mint_session(
                &state,
                MintRoute::Invoice,
                kind,
                creator,
                &request.bundle_id,
                &criterion.asset,
                amount_minor,
                1,
                0,
                None,
            )
            .await
            {
                Ok(_) => {
                    tracing::info!(
                        creator,
                        bundle_id = %request.bundle_id,
                        asset = %criterion.asset,
                        amount_minor,
                        processor = kind.as_str(),
                        "fiat invoice created with checkout session"
                    );
                    StatusCode::NO_CONTENT.into_response()
                }
                Err(response) => response,
            }
        }
    }
}

/// The redirect targets a session is minted with: derived server-side from
/// the bound buyer return origin, or the static fallback URLs (legacy
/// single-shop mode) when no origin is bound.
fn return_urls(state: &AppState, return_origin: Option<&str>) -> (String, String) {
    match return_origin {
        Some(origin) => (
            format!("{origin}/marketplace?checkout=return"),
            format!("{origin}/marketplace?checkout=cancel"),
        ),
        None => (
            state.checkout_success_url.clone(),
            state.checkout_cancel_url.clone(),
        ),
    }
}

/// A session or order the processor returned for one mint attempt.
struct MintedSession {
    kind: ProcessorKind,
    session_id: String,
    checkout_url: String,
    expires_at: i64,
}

/// Creates a processor session and persists it. Store calls go where
/// `route` says, never across the processor call. When a store call cannot
/// be admitted after the processor session exists, the row keeps its
/// previous `session_attempt`, so a retry with the same redirect URLs
/// reuses the same idempotency key and gets the same processor session
/// back. A replay of such an attempt that is already expired was never
/// served: it is skipped (the skip is persisted) and the next attempt is
/// minted once. A second expired session answers 503 busy.
/// Whether a correlation's current session is safe to serve directly (C3).
fn is_reusable_session(correlation: &Correlation, now_unix: i64) -> bool {
    let paypal_exhausted = bound_processor(correlation) == Some(ProcessorKind::Paypal)
        && correlation
            .session_capture_attempt
            .is_some_and(|attempts| attempts >= crate::gate::MAX_DEFINITIVE_CAPTURE_ATTEMPTS);
    correlation.state == CorrelationState::Created
        && correlation.session_status == Some(SessionStatus::Open)
        && correlation.retiring_at.is_none()
        && !paypal_exhausted
        && correlation.checkout_url.is_some()
        && correlation
            .checkout_expires_at
            .is_some_and(|exp| exp > now_unix + SESSION_EXPIRY_SLACK_SECONDS)
}

#[allow(clippy::too_many_arguments, clippy::result_large_err)]
async fn mint_session(
    state: &Arc<AppState>,
    route: MintRoute,
    kind: ProcessorKind,
    creator: &str,
    bundle_id: &str,
    asset: &str,
    amount_minor: i64,
    first_attempt: i32,
    mint_nonce: i32,
    return_origin: Option<&str>,
) -> Result<CheckoutSessionResponse, Response> {
    let (success_url, cancel_url) = return_urls(state, return_origin);
    let mut attempt = first_attempt;
    let minted = loop {
        let key = idempotency_key(
            creator,
            bundle_id,
            attempt,
            mint_nonce,
            return_origin,
            &success_url,
            &cancel_url,
        );
        let minted = match create_processor_session(
            state,
            kind,
            creator,
            bundle_id,
            asset,
            amount_minor,
            &key,
            &success_url,
            &cancel_url,
        )
        .await
        {
            Ok(minted) => minted,
            Err(CreateSessionError::Transient) => {
                // C8 / claim E9: rotate the mint nonce after a 5xx or transport
                // create error so Stripe does not replay a saved 500 for 24 h.
                if let Ok(Err(error)) = mint_store_call(state, route, |store| {
                    store.bump_mint_nonce(creator, bundle_id)
                })
                .await
                {
                    tracing::error!(%error, creator, bundle_id, "failed to bump mint nonce");
                }
                return Err(ApiError::Unavailable.into_response());
            }
            Err(CreateSessionError::NonTransient) => {
                // 4xx (including 409 concurrent idempotency conflict) or shape error:
                // keep the nonce so the concurrent owner's key is undisturbed (C8).
                return Err(ApiError::Unavailable.into_response());
            }
        };
        let now_unix = state.clock.now().unix_timestamp();
        if minted.expires_at > now_unix + SESSION_EXPIRY_SLACK_SECONDS {
            break minted;
        }
        tracing::warn!(
            processor = kind.as_str(),
            creator,
            bundle_id,
            attempt,
            session_id = %minted.session_id,
            expires_at = minted.expires_at,
            "processor replayed an expired session this row never persisted; skipping its attempt"
        );
        if attempt != first_attempt {
            return Err(ApiError::Busy.into_response());
        }
        mint_store_call(state, route, |store| {
            store.skip_session_attempt(creator, bundle_id, attempt)
        })
        .await?
        .map_err(|error| {
            tracing::error!(%error, "failed to record the skipped session attempt");
            ApiError::Unavailable.into_response()
        })?;
        attempt += 1;
    };
    let now = state.clock.now();
    let persisted = mint_store_call(state, route, |store| {
        store.record_session(
            creator,
            bundle_id,
            minted.kind.as_str(),
            &minted.session_id,
            &minted.checkout_url,
            minted.expires_at,
            attempt,
            return_origin,
            now,
        )
    })
    .await?
    .map_err(|error| {
        tracing::error!(%error, processor = minted.kind.as_str(), "failed to persist checkout session");
        ApiError::Unavailable.into_response()
    })?;
    if !persisted {
        return persisted_session_after_lost_race(state, route, creator, bundle_id, return_origin)
            .await;
    }
    Ok(CheckoutSessionResponse {
        checkout_url: minted.checkout_url,
        processor: minted.kind.as_str(),
        expires_at: minted.expires_at,
    })
}

enum CreateSessionError {
    /// 5xx or transport failure: bump `mint_nonce` before answering 503 (C8).
    Transient,
    /// 4xx (e.g. 409 concurrent conflict) or unconfigured/shape error: keep nonce.
    NonTransient,
}

#[allow(clippy::too_many_arguments)]
async fn create_processor_session(
    state: &AppState,
    kind: ProcessorKind,
    creator: &str,
    bundle_id: &str,
    asset: &str,
    amount_minor: i64,
    idempotency_key: &str,
    success_url: &str,
    cancel_url: &str,
) -> Result<MintedSession, CreateSessionError> {
    match kind {
        ProcessorKind::Stripe => {
            let Some(stripe) = state.processors.stripe.as_ref() else {
                return Err(CreateSessionError::NonTransient);
            };
            let session = stripe
                .create_checkout_session(
                    &client_reference(creator, bundle_id),
                    idempotency_key,
                    amount_minor,
                    &asset.to_ascii_lowercase(),
                    "Marketplace listing (Locks entitlement)",
                    success_url,
                    cancel_url,
                )
                .await
                .map_err(|error| {
                    tracing::error!(%error, creator, bundle_id, "stripe checkout session creation failed");
                    if error.is_transient_create_error() {
                        CreateSessionError::Transient
                    } else {
                        CreateSessionError::NonTransient
                    }
                })?;
            let (Some(checkout_url), Some(expires_at)) = (session.url.clone(), session.expires_at)
            else {
                tracing::error!(session_id = %session.id, "created checkout session has no url or expiry");
                return Err(CreateSessionError::NonTransient);
            };
            Ok(MintedSession {
                kind,
                session_id: session.id,
                checkout_url,
                expires_at,
            })
        }
        ProcessorKind::Paypal => {
            let Some(paypal) = state.processors.paypal.as_ref() else {
                return Err(CreateSessionError::NonTransient);
            };
            let order = paypal
                .create_order_with_instruction(
                    &client_reference(creator, bundle_id),
                    idempotency_key,
                    amount_minor,
                    asset,
                    "Marketplace listing (Locks entitlement)",
                    success_url,
                    cancel_url,
                    state.pull_ctx.gate.paypal_auto_capture,
                )
                .await
                .map_err(|error| {
                    tracing::error!(%error, creator, bundle_id, "paypal order creation failed");
                    if error.is_transient_create_error() {
                        CreateSessionError::Transient
                    } else {
                        CreateSessionError::NonTransient
                    }
                })?;
            let approval_url = order.approval_url().map(str::to_owned).ok_or_else(|| {
                tracing::error!(order_id = %order.id, "created paypal order has no approval link");
                CreateSessionError::NonTransient
            })?;
            let created_at = order.created_at_unix().ok_or_else(|| {
                tracing::error!(order_id = %order.id, "created paypal order has no readable create_time");
                CreateSessionError::NonTransient
            })?;
            let now_unix = state.clock.now().unix_timestamp();
            Ok(MintedSession {
                kind,
                session_id: order.id,
                checkout_url: approval_url,
                expires_at: created_at.min(now_unix) + state.paypal_order_ttl_seconds,
            })
        }
    }
}

/// The conditional persist of a just-minted session lost the race (C3). Serves
/// the winning session only if it is reusable (`open`, not `retiring`, live)
/// AND its `return_origin` equals the request's effective origin; otherwise 409.
#[allow(clippy::result_large_err)]
async fn persisted_session_after_lost_race(
    state: &Arc<AppState>,
    route: MintRoute,
    creator: &str,
    bundle_id: &str,
    effective_origin: Option<&str>,
) -> Result<CheckoutSessionResponse, Response> {
    let correlation =
        match mint_store_call(state, route, |store| store.get(creator, bundle_id)).await? {
            Ok(Some(correlation)) => correlation,
            Ok(None) => return Err(ApiError::InvoiceConflict.into_response()),
            Err(error) => {
                tracing::error!(%error, "correlation re-read failed");
                return Err(ApiError::Unavailable.into_response());
            }
        };
    let now_unix = state.clock.now().unix_timestamp();
    if correlation.reversal_seen_at.is_none()
        && is_reusable_session(&correlation, now_unix)
        && correlation.return_origin.as_deref() == effective_origin
    {
        if let (Some(bound), Some(url), Some(expires_at)) = (
            bound_processor(&correlation),
            correlation.checkout_url.clone(),
            correlation.checkout_expires_at,
        ) {
            return Ok(CheckoutSessionResponse {
                checkout_url: url,
                processor: bound.as_str(),
                expires_at,
            });
        }
    }
    Err(ApiError::InvoiceConflict.into_response())
}

/// Whether a pull of this row would call a processor. A row bound to a
/// processor this deployment does not configure is answered without a call,
/// so it must never spend outbound budget meant for the configured rails.
fn pull_reaches_processor(state: &AppState, correlation: &Correlation) -> bool {
    bound_processor(correlation).is_some_and(|kind| state.processors.is_configured(kind))
}

/// Returns a fresh cached observation for `target_session_id`, or spends the
/// outbound budget on a real pull. `None` means no pull happened: the row's
/// processor is not configured, the session is missing from the ledger, or
/// the budget prevented the pull.
async fn pull_for_status(
    state: &Arc<AppState>,
    correlation: &Correlation,
    target_session_id: &str,
    purpose: StatusPullPurpose,
) -> Option<PullOutcome> {
    if !pull_reaches_processor(state, correlation) {
        return None;
    }
    if let Some(outcome) = state.status_pull_cache.get(
        &correlation.creator,
        &correlation.bundle_id,
        target_session_id,
        state.status_pull_freshness,
    ) {
        return Some(outcome);
    }
    let kind = bound_processor(correlation)?;
    let session = match state
        .store
        .find_session(kind.as_str(), target_session_id)
        .await
    {
        Ok(Some((_, session))) => session,
        _ => return None,
    };
    if !take_status_pull(state, purpose) {
        return None;
    }
    let pulled_at = Instant::now();
    let outcome = pull_and_apply_session(
        &state.store,
        &state.processors,
        state.pull_ctx,
        correlation,
        &session,
        state.clock.as_ref(),
    )
    .await;
    state.status_pull_cache.insert(
        &correlation.creator,
        &correlation.bundle_id,
        target_session_id,
        outcome,
        pulled_at,
        state.status_pull_freshness,
    );
    Some(outcome)
}

async fn transaction_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    if let Err(error) = verify_signature(&state.trusted_key, &headers, &raw_body) {
        return error.into_response();
    }
    let request: StatusRequest = match parse_canonical_strict(&raw_body) {
        Ok(request) => request,
        Err(error) => return error.into_response(),
    };
    if validate_id(&request.bundle_id).is_err() || request.creator.is_empty() {
        return ApiError::InvalidRequest.into_response();
    }

    let correlation = match state.store.get(&request.creator, &request.bundle_id).await {
        Ok(correlation) => correlation,
        Err(error) => {
            tracing::error!(%error, "correlation lookup failed");
            return ApiError::Unavailable.into_response();
        }
    };

    let correlation = match correlation {
        None => {
            let signature = match signature_string(&headers) {
                Ok(signature) => signature,
                Err(error) => return error.into_response(),
            };
            return state
                .proxy
                .forward("transactions/status", &signature, raw_body)
                .await;
        }
        Some(correlation) if correlation.asset == "BTC" => {
            let signature = match signature_string(&headers) {
                Ok(signature) => signature,
                Err(error) => return error.into_response(),
            };
            return state
                .proxy
                .forward("transactions/status", &signature, raw_body)
                .await;
        }
        Some(correlation) => correlation,
    };

    let now = state.clock.now();

    // Adopt a ledgerless current session before status pulls if needed.
    let correlation = if correlation.session_id.is_some() && correlation.session_status.is_none() {
        let _ = state
            .store
            .adopt_current_session(&correlation.creator, &correlation.bundle_id, now)
            .await;
        match state.store.get(&request.creator, &request.bundle_id).await {
            Ok(Some(refreshed)) => refreshed,
            _ => correlation,
        }
    } else {
        correlation
    };

    // Opportunistic detection pull on `created` rows only while the current
    // session is `open` or `unresolved`. A `closed`, `paid`, or `reversed`
    // current session skips the pull and spends no budget token (§4.5, P3-4).
    let correlation = if correlation.state == CorrelationState::Created {
        if let (Some(current_sid), Some(SessionStatus::Open | SessionStatus::Unresolved)) = (
            correlation.session_id.as_deref(),
            correlation.session_status,
        ) {
            if pull_for_status(
                &state,
                &correlation,
                current_sid,
                StatusPullPurpose::Detection,
            )
            .await
            .is_some()
            {
                match state.store.get(&request.creator, &request.bundle_id).await {
                    Ok(Some(refreshed)) => refreshed,
                    _ => correlation,
                }
            } else {
                correlation
            }
        } else {
            correlation
        }
    } else {
        correlation
    };

    let confirmed = crate::wire::TransactionStatus {
        status: crate::wire::StatusKind::Confirmed,
        confirmations: state.synthesized_confirmations,
        amount_matched: true,
    };
    let undetected = crate::wire::TransactionStatus {
        status: crate::wire::StatusKind::Undetected,
        confirmations: 0,
        amount_matched: false,
    };
    let status = if correlation.state == CorrelationState::Confirmed {
        // Re-check the paying session (`paid_session_id`, falling back to
        // `session_id` on an unrepaired legacy row, §4.5).
        let target_sid = correlation
            .paid_session_id
            .as_deref()
            .or(correlation.session_id.as_deref());
        let recheck = match target_sid {
            Some(sid) => {
                pull_for_status(&state, &correlation, sid, StatusPullPurpose::Settlement).await
            }
            None => None,
        };
        match recheck {
            Some(PullOutcome::Paid {
                amount_matched: true,
            }) => confirmed,
            Some(PullOutcome::Reversed) => undetected,
            Some(
                PullOutcome::Paid { .. }
                | PullOutcome::Duplicate
                | PullOutcome::Unpaid
                | PullOutcome::Unavailable
                | PullOutcome::StoreError,
            )
            | None => crate::wire::TransactionStatus {
                status: crate::wire::StatusKind::Detected,
                confirmations: 0,
                amount_matched: correlation.amount_matched,
            },
        }
    } else {
        match report(
            &correlation,
            now,
            state.settlement_delay,
            state.synthesized_confirmations,
        ) {
            Report::Immediate(status) => status,
            Report::PromotionDue { fallback } => {
                let promoted = if pull_reaches_processor(&state, &correlation)
                    && take_status_pull(&state, StatusPullPurpose::Settlement)
                {
                    promote_if_still_paid(
                        &state.store,
                        &state.processors,
                        state.pull_ctx,
                        &correlation,
                        state.clock.as_ref(),
                    )
                    .await
                } else {
                    false
                };
                if promoted {
                    confirmed
                } else {
                    match state.store.get(&request.creator, &request.bundle_id).await {
                        Ok(Some(refreshed)) if refreshed.state == CorrelationState::Reversed => {
                            undetected
                        }
                        _ => fallback,
                    }
                }
            }
        }
    };
    Json(status).into_response()
}

/// Pulls a Stripe session after a retire refusal or paid/active observation,
/// applies the result, clears `retiring_at`, and rejects replacement with 409.
#[allow(clippy::result_large_err)]
async fn pull_and_reject_retire(
    state: &Arc<AppState>,
    correlation: &Correlation,
    session_id: &str,
) -> Result<(), Response> {
    if let Ok(Ok(Some((_, session_rec)))) = state
        .checkout_db_gate
        .run(|| {
            state
                .checkout_store
                .find_session(ProcessorKind::Stripe.as_str(), session_id)
        })
        .await
    {
        let pulled = pull_session(
            &state.processors,
            &state.checkout_store,
            state.pull_ctx,
            correlation,
            &session_rec,
            state.clock.as_ref(),
        )
        .await;
        let apply_now = state.clock.now();
        let _ = state
            .checkout_db_gate
            .run(|| async {
                let _ = apply_session_pull(
                    &state.checkout_store,
                    correlation,
                    &session_rec,
                    pulled,
                    apply_now,
                )
                .await;
                Ok(())
            })
            .await;
    }
    let _ = state
        .checkout_db_gate
        .run(|| {
            state.checkout_store.end_retire(
                &correlation.creator,
                &correlation.bundle_id,
                ProcessorKind::Stripe.as_str(),
                session_id,
            )
        })
        .await;
    Err(ApiError::InvoiceConflict.into_response())
}

/// Retires an open Stripe Checkout Session before minting its replacement
/// (FV-1 a, §4.4 steps 1–6, C1, C2, C7a). Processor calls hold no DB gate permit.
#[allow(clippy::result_large_err)]
async fn retire_stripe_session(
    state: &Arc<AppState>,
    correlation: &Correlation,
    session_id: &str,
    now: OffsetDateTime,
) -> Result<(), Response> {
    let Some(stripe) = state.processors.stripe.as_ref() else {
        return Err(ApiError::Unavailable.into_response());
    };
    // Step 1: mark retiring_at before calling Stripe so a lost response or crash
    // cannot lead to reusing this URL.
    let marked = state
        .checkout_db_gate
        .run(|| {
            state.checkout_store.begin_retire(
                &correlation.creator,
                &correlation.bundle_id,
                ProcessorKind::Stripe.as_str(),
                session_id,
                now,
            )
        })
        .await?
        .map_err(|error| {
            tracing::error!(%error, session_id, "failed to mark stripe session retiring");
            ApiError::Unavailable.into_response()
        })?;
    if !marked {
        // Re-read under checkout_db_gate: proceed only if the row is still
        // created with no reversal seen and this session is already closed;
        // otherwise refuse replacement with 409 (FV-4 b / FV-1 a).
        let fresh = state
            .checkout_db_gate
            .run(|| {
                state
                    .checkout_store
                    .find_session(ProcessorKind::Stripe.as_str(), session_id)
            })
            .await?
            .map_err(|error| {
                tracing::error!(%error, session_id, "failed to re-read stripe session after begin_retire");
                ApiError::Unavailable.into_response()
            })?;
        match fresh {
            Some((corr, sess))
                if corr.state == CorrelationState::Created
                    && corr.reversal_seen_at.is_none()
                    && sess.status == SessionStatus::Closed =>
            {
                return Ok(());
            }
            _ => return Err(ApiError::InvoiceConflict.into_response()),
        }
    }

    // Step 2 & 3: call Stripe expire_session; on 4xx refusal, read the session.
    let inspect_session = match stripe.expire_session(session_id).await {
        Ok(session) => session,
        Err(error) if error.is_client_error() => {
            // Step 4: 4xx API refusal — read the session to decide.
            tracing::info!(%error, session_id, "stripe expire refused (4xx); reading session");
            match stripe.retrieve_session(session_id).await {
                Ok(session) => session,
                Err(read_err) => {
                    tracing::warn!(%read_err, session_id, "stripe read after refused expire failed");
                    return Err(ApiError::Unavailable.into_response());
                }
            }
        }
        Err(error) => {
            // Step 5: transport or 5xx — answer 503 and keep retiring_at set.
            tracing::warn!(%error, session_id, "stripe expire failed transiently");
            return Err(ApiError::Unavailable.into_response());
        }
    };

    match inspect_session.status.as_deref() {
        Some("expired") => match inspect_session.payment_status.as_deref() {
            Some("unpaid" | "no_payment_required") => {
                let close_now = state.clock.now();
                state
                    .checkout_db_gate
                    .run(|| {
                        state.checkout_store.close_session(
                            &correlation.creator,
                            &correlation.bundle_id,
                            ProcessorKind::Stripe.as_str(),
                            session_id,
                            close_now,
                        )
                    })
                    .await?
                    .map_err(|error| {
                        tracing::error!(%error, session_id, "failed to close expired stripe session");
                        ApiError::Unavailable.into_response()
                    })?;
                Ok(())
            }
            Some("paid") => pull_and_reject_retire(state, correlation, session_id).await,
            other => {
                tracing::warn!(
                    session_id,
                    payment_status = other.unwrap_or("<missing>"),
                    "stripe expired session has missing or unrecognized payment_status; failing closed"
                );
                Err(ApiError::Unavailable.into_response())
            }
        },
        Some("complete") => match inspect_session.payment_status.as_deref() {
            Some("unpaid" | "no_payment_required") => {
                // Unpaid complete session: read PaymentIntent to distinguish failed
                // async payment (close & mint) from processing/initial (C2, E12).
                if let Some(pi_id) = inspect_session.payment_intent.as_deref() {
                    let intent = match stripe.retrieve_payment_intent(pi_id).await {
                        Ok(intent) => intent,
                        Err(error) => {
                            tracing::warn!(%error, pi_id, "stripe PI pull failed during retire");
                            return Err(ApiError::Unavailable.into_response());
                        }
                    };
                    let reversed = intent
                        .latest_charge
                        .as_ref()
                        .is_some_and(|charge| charge.is_reversed());
                    if !reversed && intent.is_failed_async_payment() {
                        let close_now = state.clock.now();
                        state
                            .checkout_db_gate
                            .run(|| {
                                state.checkout_store.close_session(
                                    &correlation.creator,
                                    &correlation.bundle_id,
                                    ProcessorKind::Stripe.as_str(),
                                    session_id,
                                    close_now,
                                )
                            })
                            .await?
                            .map_err(|error| {
                                tracing::error!(%error, session_id, "failed to close failed-async stripe session");
                                ApiError::Unavailable.into_response()
                            })?;
                        return Ok(());
                    }
                }
                pull_and_reject_retire(state, correlation, session_id).await
            }
            Some("paid") => pull_and_reject_retire(state, correlation, session_id).await,
            other => {
                tracing::warn!(
                    session_id,
                    payment_status = other.unwrap_or("<missing>"),
                    "stripe complete session has missing or unrecognized payment_status; failing closed"
                );
                Err(ApiError::Unavailable.into_response())
            }
        },
        Some("open") => {
            let _ = state
                .checkout_db_gate
                .run(|| {
                    state.checkout_store.end_retire(
                        &correlation.creator,
                        &correlation.bundle_id,
                        ProcessorKind::Stripe.as_str(),
                        session_id,
                    )
                })
                .await;
            Err(ApiError::Unavailable.into_response())
        }
        _ => Err(ApiError::Unavailable.into_response()),
    }
}

async fn checkout_session(
    State(state): State<Arc<AppState>>,
    body: Result<Json<CheckoutSessionRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(request)) = body else {
        return ApiError::InvalidRequest.into_response();
    };
    if validate_id(&request.bundle_id).is_err() || request.creator.is_empty() {
        return ApiError::InvalidRequest.into_response();
    }
    let requested = match request.processor.as_deref() {
        None => None,
        Some(value) => match ProcessorKind::parse(value) {
            Some(kind) => Some(kind),
            None => return ApiError::InvalidRequest.into_response(),
        },
    };
    let requested_origin = match request.return_origin.as_deref() {
        None => None,
        Some(value) => match crate::config::parse_return_origin(value) {
            Some(origin)
                if state
                    .buyer_return_origins
                    .iter()
                    .any(|allowed| allowed == &origin) =>
            {
                Some(origin)
            }
            _ => return ApiError::InvalidReturnOrigin.into_response(),
        },
    };
    if !state.processors.any_configured() {
        return ApiError::Unavailable.into_response();
    }
    let lookup = match state
        .checkout_db_gate
        .run(|| {
            state
                .checkout_store
                .get(&request.creator, &request.bundle_id)
        })
        .await
    {
        Ok(lookup) => lookup,
        Err(busy) => return busy,
    };
    let mut correlation = match lookup {
        Ok(Some(correlation)) if correlation.asset != "BTC" => correlation,
        Ok(_) => return ApiError::NotFound.into_response(),
        Err(error) => {
            tracing::error!(%error, "correlation lookup failed");
            return ApiError::Unavailable.into_response();
        }
    };

    let now = state.clock.now();
    // Adopt a ledgerless current session before making any decision (§4.4, §4.7).
    if correlation.session_id.is_some() && correlation.session_status.is_none() {
        match state
            .checkout_db_gate
            .run(|| {
                state.checkout_store.adopt_current_session(
                    &request.creator,
                    &request.bundle_id,
                    now,
                )
            })
            .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                tracing::error!(%error, "failed to adopt legacy current session");
                return ApiError::Unavailable.into_response();
            }
            Err(busy) => return busy,
        }
        let refreshed = match state
            .checkout_db_gate
            .run(|| {
                state
                    .checkout_store
                    .get(&request.creator, &request.bundle_id)
            })
            .await
        {
            Ok(Ok(Some(corr))) => corr,
            Ok(Ok(None)) => return ApiError::NotFound.into_response(),
            Ok(Err(error)) => {
                tracing::error!(%error, "correlation re-lookup after adoption failed");
                return ApiError::Unavailable.into_response();
            }
            Err(busy) => return busy,
        };
        correlation = refreshed;
    }
    if correlation.session_id.is_some() && correlation.session_status.is_none() {
        tracing::error!(
            creator = %request.creator,
            bundle_id = %request.bundle_id,
            "current session still missing ledger status after adoption; failing closed"
        );
        return ApiError::Unavailable.into_response();
    }

    if correlation.state != CorrelationState::Created {
        return ApiError::InvoiceConflict.into_response();
    }
    if let (Some(bound), Some(requested)) = (&correlation.return_origin, &requested_origin) {
        if bound != requested {
            return ApiError::InvoiceConflict.into_response();
        }
    }
    let origin = correlation.return_origin.clone().or(requested_origin);
    let now_unix = now.unix_timestamp();
    let kind = match bound_processor(&correlation) {
        Some(bound) => {
            if requested.is_some_and(|requested| requested != bound) {
                return ApiError::InvoiceConflict.into_response();
            }
            // C3: reuse only if open, not retiring, matching effective origin, and live.
            if correlation.return_origin == origin && is_reusable_session(&correlation, now_unix) {
                return Json(CheckoutSessionResponse {
                    checkout_url: correlation.checkout_url.clone().unwrap(),
                    processor: bound.as_str(),
                    expires_at: correlation.checkout_expires_at.unwrap(),
                })
                .into_response();
            }
            bound
        }
        None => requested.unwrap_or(state.default_processor),
    };
    // FV-4 b (chosen): refuse to mint once a reversal has been seen on a
    // session of this `created` row (an existing reusable session was served above).
    if correlation.reversal_seen_at.is_some() {
        return ApiError::InvoiceConflict.into_response();
    }
    if !state.processors.is_configured(kind) {
        return ApiError::Unavailable.into_response();
    }
    // C7e: spend the mint token before retire/mint so a retire that mints nothing
    // still accounts for its outbound processor calls.
    if !state.checkout_limiter.try_take() {
        return ApiError::RateLimited.into_response();
    }
    // FV-1 a (§4.4): retire an open Stripe session before minting a replacement.
    if kind == ProcessorKind::Stripe && correlation.session_status == Some(SessionStatus::Open) {
        if let Some(old_session_id) = correlation.session_id.as_deref() {
            if let Err(response) =
                retire_stripe_session(&state, &correlation, old_session_id, now).await
            {
                return response;
            }
        }
    }
    match mint_session(
        &state,
        MintRoute::Checkout,
        kind,
        &request.creator,
        &request.bundle_id,
        &correlation.asset,
        correlation.amount_minor,
        correlation.session_attempt + 1,
        correlation.mint_nonce,
        origin.as_deref(),
    )
    .await
    {
        Ok(response) => Json(response).into_response(),
        Err(response) => response,
    }
}

async fn stripe_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let Some(stripe) = state.processors.stripe.as_ref() else {
        return ApiError::Unavailable.into_response();
    };
    let Some(webhook_secret) = stripe.webhook_secret.as_deref() else {
        tracing::warn!("webhook received but STRIPE_WEBHOOK_SECRET is not configured");
        return ApiError::Unavailable.into_response();
    };
    let Some(signature) = headers
        .get("stripe-signature")
        .and_then(|value| value.to_str().ok())
    else {
        return ApiError::InvalidSignature.into_response();
    };
    let now_unix = state.clock.now().unix_timestamp();
    if let Err(error) = StripeProcessor::verify_webhook(
        webhook_secret,
        signature,
        &raw_body,
        now_unix,
        WEBHOOK_TOLERANCE,
    ) {
        tracing::warn!(%error, "stripe webhook signature rejected");
        return ApiError::InvalidSignature.into_response();
    }

    let event: Value = match serde_json::from_slice(&raw_body) {
        Ok(event) => event,
        Err(_) => return ApiError::InvalidRequest.into_response(),
    };
    let (Some(event_id), Some(event_type)) = (
        event.get("id").and_then(Value::as_str),
        event.get("type").and_then(Value::as_str),
    ) else {
        return ApiError::InvalidRequest.into_response();
    };
    match state.store.record_webhook_event(event_id, event_type).await {
        Ok(true) => {}
        Ok(false) => return Json(json!({"received": true, "duplicate": true})).into_response(),
        Err(error) => {
            tracing::error!(%error, "webhook dedupe persistence failed");
            return ApiError::Unavailable.into_response();
        }
    }
    let object = event
        .pointer("/data/object")
        .cloned()
        .unwrap_or(Value::Null);
    tracing::info!(event_id, event_type, "stripe webhook accepted (hint only)");

    match handle_stripe_event(&state, stripe, event_id, event_type, &object).await {
        Ok(()) => Json(json!({"received": true})).into_response(),
        Err(Transient) => release_webhook_event(&state, event_id).await,
    }
}

/// A webhook whose processing failed for a reason a redelivery can fix
/// (processor or store unavailable).
struct Transient;

/// Forgets the event id and answers 503, so the processor's retry is
/// processed rather than deduplicated. The reversal watch in the poll
/// worker covers the case where the processor stops retrying.
async fn release_webhook_event(state: &Arc<AppState>, event_id: &str) -> Response {
    if let Err(error) = state.store.forget_webhook_event(event_id).await {
        tracing::error!(%error, event_id, "failed to release webhook event for redelivery");
    }
    ApiError::Unavailable.into_response()
}

/// Pulls the session named by a completion webhook (whatever its ledger status),
/// then every other `open` or `unresolved` session of the correlation (§4.5).
async fn pull_named_and_open_sessions(
    state: &Arc<AppState>,
    processor: &str,
    creator: &str,
    bundle_id: &str,
    named_session_id: Option<&str>,
    named_trigger: CaptureTrigger,
) -> Result<(), Transient> {
    let correlation = match state.store.get(creator, bundle_id).await {
        Ok(Some(correlation)) => correlation,
        Ok(None) => return Ok(()),
        Err(error) => {
            tracing::error!(%error, "correlation lookup failed");
            return Err(Transient);
        }
    };
    if correlation.session_id.is_some() && correlation.session_status.is_none() {
        if let Err(error) = state
            .store
            .adopt_current_session(creator, bundle_id, state.clock.now())
            .await
        {
            tracing::error!(%error, "failed to adopt legacy current session");
            return Err(Transient);
        }
    }

    let mut pulled_named: Option<String> = None;
    if let Some(named_id) = named_session_id {
        match state.store.find_session(processor, named_id).await {
            Ok(Some((corr, session))) if corr.creator == creator && corr.bundle_id == bundle_id => {
                let outcome = pull_and_apply_session_with_trigger(
                    &state.store,
                    &state.processors,
                    state.pull_ctx,
                    &corr,
                    &session,
                    named_trigger,
                    state.clock.as_ref(),
                )
                .await;
                if matches!(outcome, PullOutcome::Unavailable | PullOutcome::StoreError) {
                    return Err(Transient);
                }
                pulled_named = Some(session.session_id);
            }
            Ok(_) => {}
            Err(error) => {
                tracing::error!(%error, "named session lookup failed");
                return Err(Transient);
            }
        }
    }

    let sessions = match state.store.sessions_for(creator, bundle_id).await {
        Ok(sessions) => sessions,
        Err(error) => {
            tracing::error!(%error, "sessions_for lookup failed");
            return Err(Transient);
        }
    };
    for session in sessions {
        if session.processor != processor {
            continue;
        }
        if pulled_named.as_deref() == Some(session.session_id.as_str()) {
            continue;
        }
        if !matches!(
            session.status,
            SessionStatus::Open | SessionStatus::Unresolved
        ) {
            continue;
        }
        let corr = match state.store.get(creator, bundle_id).await {
            Ok(Some(corr)) => corr,
            Ok(None) => break,
            Err(error) => {
                tracing::error!(%error, "correlation refresh failed");
                return Err(Transient);
            }
        };
        let outcome = pull_and_apply_session(
            &state.store,
            &state.processors,
            state.pull_ctx,
            &corr,
            &session,
            state.clock.as_ref(),
        )
        .await;
        match outcome {
            PullOutcome::StoreError => return Err(Transient),
            PullOutcome::Unavailable => {
                if let Some(named_id) = pulled_named.as_deref() {
                    tracing::warn!(
                        processor,
                        creator,
                        bundle_id,
                        named_session_id = named_id,
                        sibling_session_id = %session.session_id,
                        "sibling session unavailable during webhook pull after named session succeeded; leaving to poll worker"
                    );
                    continue;
                }
                return Err(Transient);
            }
            PullOutcome::Paid { .. }
            | PullOutcome::Duplicate
            | PullOutcome::Unpaid
            | PullOutcome::Reversed => {}
        }
    }
    Ok(())
}

/// Reconciles a verified reversal whose `payment_reference` matched an
/// unrepaired legacy `correlations.payment_intent` row (`paid_session_id IS NULL`).
///
/// Never assumes `corr.session_id` owns `payment_reference`: pulls all ledger
/// sessions for the correlation so the actual paying session is attributed (and
/// any other paying session is preserved as a duplicate), and falls back to
/// reversing only the correlation row if no ledger session holds the payment.
async fn reconcile_legacy_reversal(
    state: &Arc<AppState>,
    processor: &str,
    corr: &Correlation,
    payment_reference: &str,
) -> Result<(), Transient> {
    if corr.session_id.is_some() && corr.session_status.is_none() {
        if let Err(error) = state
            .store
            .adopt_current_session(&corr.creator, &corr.bundle_id, state.clock.now())
            .await
        {
            tracing::error!(%error, "failed to adopt legacy current session during reversal");
            return Err(Transient);
        }
    }

    let mut sessions = match state
        .store
        .sessions_for(&corr.creator, &corr.bundle_id)
        .await
    {
        Ok(sessions) => sessions,
        Err(error) => {
            tracing::error!(%error, "sessions_for lookup failed during legacy reversal");
            return Err(Transient);
        }
    };
    sessions.retain(|s| s.processor == processor);
    sessions.sort_by_key(|s| corr.session_id.as_deref() != Some(s.session_id.as_str()));

    for session in sessions {
        let fresh_corr = match state.store.get(&corr.creator, &corr.bundle_id).await {
            Ok(Some(c)) => c,
            Ok(None) => return Ok(()),
            Err(error) => {
                tracing::error!(%error, "correlation refresh failed during legacy reversal");
                return Err(Transient);
            }
        };
        let outcome = pull_and_apply_session(
            &state.store,
            &state.processors,
            state.pull_ctx,
            &fresh_corr,
            &session,
            state.clock.as_ref(),
        )
        .await;
        if matches!(outcome, PullOutcome::Unavailable | PullOutcome::StoreError) {
            return Err(Transient);
        }
    }

    match state
        .store
        .find_by_payment_reference(payment_reference)
        .await
    {
        Ok(Some((found_corr, sess))) => {
            if let Err(error) = apply_session_reversal(
                &state.store,
                &found_corr.creator,
                &found_corr.bundle_id,
                &sess.processor,
                &sess.session_id,
                payment_reference,
                state.clock.now(),
            )
            .await
            {
                tracing::error!(%error, "failed to persist resolved legacy reversal");
                return Err(Transient);
            }
            return Ok(());
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(%error, "payment_reference lookup failed after legacy pull");
            return Err(Transient);
        }
    }

    match state
        .store
        .mark_legacy_row_reversed(&corr.creator, &corr.bundle_id, state.clock.now())
        .await
    {
        Ok(ReversalOutcome::ReversedAfterConfirm) => {
            tracing::error!(
                creator = %corr.creator,
                bundle_id = %corr.bundle_id,
                processor,
                payment_reference,
                "ALERT fiat payment reversed after confirmation"
            );
        }
        Ok(_) => {}
        Err(error) => {
            tracing::error!(%error, "failed to mark legacy correlation reversed");
            return Err(Transient);
        }
    }
    Ok(())
}

async fn handle_stripe_event(
    state: &Arc<AppState>,
    stripe: &Arc<StripeProcessor>,
    event_id: &str,
    event_type: &str,
    object: &Value,
) -> Result<(), Transient> {
    match event_type {
        "checkout.session.completed"
        | "checkout.session.async_payment_succeeded"
        | "checkout.session.async_payment_failed" => {
            let named_session_id = object.get("id").and_then(Value::as_str);
            let target = if let Some(reference) =
                object.get("client_reference_id").and_then(Value::as_str)
            {
                match reference.split_once('_') {
                    Some((creator, bundle_id)) => Some((creator.to_owned(), bundle_id.to_owned())),
                    None => {
                        tracing::warn!(event_id, reference, "unparseable client_reference_id");
                        return Ok(());
                    }
                }
            } else if let Some(sid) = named_session_id {
                match state.store.find_session("stripe", sid).await {
                    Ok(Some((corr, _))) => Some((corr.creator, corr.bundle_id)),
                    Ok(None) => None,
                    Err(error) => {
                        tracing::error!(%error, "named stripe session lookup failed");
                        return Err(Transient);
                    }
                }
            } else {
                None
            };
            let Some((creator, bundle_id)) = target else {
                tracing::warn!(
                    event_id,
                    "stripe completion webhook names no known correlation"
                );
                return Ok(());
            };
            pull_named_and_open_sessions(
                state,
                ProcessorKind::Stripe.as_str(),
                &creator,
                &bundle_id,
                named_session_id,
                CaptureTrigger::Poll,
            )
            .await?;
        }
        "charge.refunded" | "charge.dispute.created" => {
            let charge_id = if event_type == "charge.refunded" {
                object.get("id")
            } else {
                object.get("charge")
            };
            let Some(charge_id) = charge_id.and_then(Value::as_str) else {
                tracing::warn!(event_id, event_type, "reversal event names no charge");
                return Ok(());
            };
            let charge = match stripe.retrieve_charge(charge_id).await {
                Ok(charge) => charge,
                Err(error) => {
                    tracing::error!(%error, charge_id, "charge pull failed");
                    return Err(Transient);
                }
            };
            if !charge.is_reversed() {
                tracing::warn!(
                    charge_id,
                    "reversal webhook not corroborated by charge pull; ignored"
                );
                return Ok(());
            }
            let Some(payment_intent) = charge.payment_intent.as_deref() else {
                tracing::warn!(charge_id, "reversed charge carries no payment intent");
                return Ok(());
            };
            match state.store.find_by_payment_reference(payment_intent).await {
                Ok(Some((corr, sess))) => {
                    if let Err(error) = apply_session_reversal(
                        &state.store,
                        &corr.creator,
                        &corr.bundle_id,
                        &sess.processor,
                        &sess.session_id,
                        payment_intent,
                        state.clock.now(),
                    )
                    .await
                    {
                        tracing::error!(%error, "failed to persist reversal");
                        return Err(Transient);
                    }
                }
                Ok(None) => match state
                    .store
                    .find_legacy_by_payment_intent(payment_intent)
                    .await
                {
                    Ok(Some(corr)) => {
                        reconcile_legacy_reversal(
                            state,
                            ProcessorKind::Stripe.as_str(),
                            &corr,
                            payment_intent,
                        )
                        .await?;
                    }
                    Ok(None) => {
                        tracing::warn!(charge_id, "reversal for a charge with no known correlation")
                    }
                    Err(error) => {
                        tracing::error!(%error, "legacy payment_intent lookup failed");
                        return Err(Transient);
                    }
                },
                Err(error) => {
                    tracing::error!(%error, "lookup failed");
                    return Err(Transient);
                }
            }
        }
        other => {
            tracing::debug!(event_type = other, "ignoring unhandled webhook event type");
        }
    }
    Ok(())
}

/// Extracts the capture id a reversal event refers to: the `up` link when
/// the resource is a refund, or the resource's own id when it is a capture.
fn reversal_capture_id(resource: &Value) -> Option<String> {
    if let Some(links) = resource.get("links").and_then(Value::as_array) {
        for link in links {
            if link.get("rel").and_then(Value::as_str) == Some("up") {
                if let Some(href) = link.get("href").and_then(Value::as_str) {
                    if let Some((_, id)) = href.rsplit_once("/captures/") {
                        if !id.is_empty() {
                            return Some(id.to_owned());
                        }
                    }
                }
            }
        }
    }
    resource
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Reversal routing for a verified PayPal refund/reversal or dispute capture
/// (C4, §4.5): resolves the capture id through the ledger FIRST, falling back
/// to `custom_id` open-order pulls only if the capture id is not yet recorded.
async fn route_paypal_capture_reversal(
    state: &Arc<AppState>,
    capture_id: &str,
    custom_id: Option<&str>,
    named_order_id: Option<&str>,
) -> Result<(), Transient> {
    match state.store.find_by_payment_reference(capture_id).await {
        Ok(Some((corr, sess))) => {
            if let Err(error) = apply_session_reversal(
                &state.store,
                &corr.creator,
                &corr.bundle_id,
                &sess.processor,
                &sess.session_id,
                capture_id,
                state.clock.now(),
            )
            .await
            {
                tracing::error!(%error, "failed to persist paypal reversal");
                return Err(Transient);
            }
            return Ok(());
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(%error, "paypal payment_reference lookup failed");
            return Err(Transient);
        }
    }

    match state.store.find_legacy_by_payment_intent(capture_id).await {
        Ok(Some(corr)) => {
            return reconcile_legacy_reversal(
                state,
                ProcessorKind::Paypal.as_str(),
                &corr,
                capture_id,
            )
            .await;
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(%error, "legacy paypal lookup failed");
            return Err(Transient);
        }
    }

    if let Some((creator, bundle_id)) = custom_id.and_then(|id| id.split_once('_')) {
        return pull_named_and_open_sessions(
            state,
            ProcessorKind::Paypal.as_str(),
            creator,
            bundle_id,
            named_order_id,
            CaptureTrigger::Poll,
        )
        .await;
    }

    tracing::warn!(
        capture_id,
        "reversal for a capture with no known correlation"
    );
    Ok(())
}

async fn paypal_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let Some(paypal) = state.processors.paypal.as_ref() else {
        return ApiError::Unavailable.into_response();
    };
    let Some(webhook_id) = paypal.webhook_id.as_deref() else {
        tracing::warn!("webhook received but PAYPAL_WEBHOOK_ID is not configured");
        return ApiError::Unavailable.into_response();
    };
    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let (
        Some(transmission_id),
        Some(transmission_time),
        Some(transmission_sig),
        Some(cert_url),
        Some(auth_algo),
    ) = (
        header("paypal-transmission-id"),
        header("paypal-transmission-time"),
        header("paypal-transmission-sig"),
        header("paypal-cert-url"),
        header("paypal-auth-algo"),
    )
    else {
        return ApiError::InvalidSignature.into_response();
    };
    match paypal
        .verify_webhook(
            webhook_id,
            &WebhookHeaders {
                transmission_id,
                transmission_time,
                transmission_sig,
                cert_url,
                auth_algo,
            },
            &raw_body,
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("paypal webhook signature rejected by verification API");
            return ApiError::InvalidSignature.into_response();
        }
        Err(error) => {
            // Verification unreachable: fail closed, PayPal will retry.
            tracing::warn!(%error, "paypal webhook verification unavailable");
            return ApiError::Unavailable.into_response();
        }
    }

    let event: Value = match serde_json::from_slice(&raw_body) {
        Ok(event) => event,
        Err(_) => return ApiError::InvalidRequest.into_response(),
    };
    let (Some(event_id), Some(event_type)) = (
        event.get("id").and_then(Value::as_str),
        event.get("event_type").and_then(Value::as_str),
    ) else {
        return ApiError::InvalidRequest.into_response();
    };
    match state.store.record_webhook_event(event_id, event_type).await {
        Ok(true) => {}
        Ok(false) => return Json(json!({"received": true, "duplicate": true})).into_response(),
        Err(error) => {
            tracing::error!(%error, "webhook dedupe persistence failed");
            return ApiError::Unavailable.into_response();
        }
    }
    let resource = event.get("resource").cloned().unwrap_or(Value::Null);
    let event_time = event
        .get("create_time")
        .and_then(Value::as_str)
        .and_then(|ts| {
            OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339).ok()
        });
    tracing::info!(event_id, event_type, "paypal webhook accepted (hint only)");

    match handle_paypal_event(&state, paypal, event_id, event_type, event_time, &resource).await {
        Ok(()) => Json(json!({"received": true})).into_response(),
        Err(Transient) => release_webhook_event(&state, event_id).await,
    }
}

async fn handle_paypal_event(
    state: &Arc<AppState>,
    paypal: &Arc<crate::paypal::PaypalProcessor>,
    event_id: &str,
    event_type: &str,
    event_time: Option<OffsetDateTime>,
    resource: &Value,
) -> Result<(), Transient> {
    match event_type {
        "CHECKOUT.ORDER.APPROVED"
        | "CHECKOUT.ORDER.COMPLETED"
        | "PAYMENT.CAPTURE.COMPLETED"
        | "PAYMENT.CAPTURE.PENDING" => {
            // E18: order events carry `resource.id`; capture events carry
            // `supplementary_data.related_ids.order_id`.
            let named_order_id = if event_type.starts_with("CHECKOUT.ORDER.") {
                resource.get("id").and_then(Value::as_str)
            } else {
                resource
                    .pointer("/supplementary_data/related_ids/order_id")
                    .and_then(Value::as_str)
            };
            let reference = resource
                .get("custom_id")
                .and_then(Value::as_str)
                .or_else(|| {
                    resource
                        .pointer("/purchase_units/0/custom_id")
                        .and_then(Value::as_str)
                });
            let target = if let Some((creator, bundle_id)) =
                reference.and_then(|value| value.split_once('_'))
            {
                Some((creator.to_owned(), bundle_id.to_owned()))
            } else if let Some(order_id) = named_order_id {
                match state.store.find_session("paypal", order_id).await {
                    Ok(Some((corr, _))) => Some((corr.creator, corr.bundle_id)),
                    Ok(None) => None,
                    Err(error) => {
                        tracing::error!(%error, "named paypal order lookup failed");
                        return Err(Transient);
                    }
                }
            } else {
                None
            };
            let Some((creator, bundle_id)) = target else {
                tracing::warn!(
                    event_id,
                    "paypal event carries no parseable custom_id or known order_id"
                );
                return Ok(());
            };
            let named_trigger = if event_type == "CHECKOUT.ORDER.APPROVED" {
                CaptureTrigger::Reapproval { event_time }
            } else {
                CaptureTrigger::Poll
            };
            pull_named_and_open_sessions(
                state,
                ProcessorKind::Paypal.as_str(),
                &creator,
                &bundle_id,
                named_order_id,
                named_trigger,
            )
            .await?;
        }
        "PAYMENT.CAPTURE.REFUNDED" | "PAYMENT.CAPTURE.REVERSED" | "PAYMENT.CAPTURE.DENIED" => {
            let Some(capture_id) = reversal_capture_id(resource) else {
                tracing::warn!(event_id, event_type, "reversal event names no capture");
                return Ok(());
            };
            let named_order_id = resource
                .pointer("/supplementary_data/related_ids/order_id")
                .and_then(Value::as_str);
            match paypal.retrieve_capture(&capture_id).await {
                Ok(capture) if is_reversed_capture_status(capture.status.as_deref()) => {
                    route_paypal_capture_reversal(
                        state,
                        &capture.id,
                        capture.custom_id.as_deref(),
                        named_order_id,
                    )
                    .await?;
                }
                Ok(capture) if is_declined_or_failed_capture_status(capture.status.as_deref()) => {
                    // C5: a DECLINED or FAILED capture never reverses the row;
                    // pull the order through the §4.6 claim rules instead.
                    if let Some((creator, bundle_id)) = capture
                        .custom_id
                        .as_deref()
                        .and_then(|id| id.split_once('_'))
                    {
                        pull_named_and_open_sessions(
                            state,
                            ProcessorKind::Paypal.as_str(),
                            creator,
                            bundle_id,
                            named_order_id,
                            CaptureTrigger::Poll,
                        )
                        .await?;
                    } else if let Some(order_id) = named_order_id {
                        match state.store.find_session("paypal", order_id).await {
                            Ok(Some((corr, sess))) => {
                                let outcome = pull_and_apply_session(
                                    &state.store,
                                    &state.processors,
                                    state.pull_ctx,
                                    &corr,
                                    &sess,
                                    state.clock.as_ref(),
                                )
                                .await;
                                if matches!(
                                    outcome,
                                    PullOutcome::Unavailable | PullOutcome::StoreError
                                ) {
                                    return Err(Transient);
                                }
                            }
                            Ok(None) => {}
                            Err(error) => {
                                tracing::error!(%error, order_id, "named paypal order lookup failed");
                                return Err(Transient);
                            }
                        }
                    }
                }
                Ok(_) => tracing::warn!(
                    capture_id,
                    "reversal webhook not corroborated by capture pull; ignored"
                ),
                Err(error) => {
                    tracing::error!(%error, capture_id, "capture pull failed");
                    return Err(Transient);
                }
            }
        }
        "CUSTOMER.DISPUTE.CREATED" => {
            let Some(dispute_id) = resource.get("dispute_id").and_then(Value::as_str) else {
                tracing::warn!(event_id, "dispute event names no dispute");
                return Ok(());
            };
            match paypal.retrieve_dispute(dispute_id).await {
                Ok(dispute) => {
                    for transaction in &dispute.disputed_transactions {
                        if let Some(capture_id) = transaction.seller_transaction_id.as_deref() {
                            route_paypal_capture_reversal(state, capture_id, None, None).await?;
                        }
                    }
                }
                Err(error) => {
                    tracing::error!(%error, dispute_id, "dispute pull failed");
                    return Err(Transient);
                }
            }
        }
        other => {
            tracing::debug!(event_type = other, "ignoring unhandled webhook event type");
        }
    }
    Ok(())
}

async fn health(State(state): State<Arc<AppState>>) -> Response {
    let db_healthy = state.store.healthy().await;
    let body = json!({
        "status": if db_healthy { "ok" } else { "degraded" },
        "database": db_healthy,
        "stripe_enabled": state.processors.stripe.is_some(),
        "stripe_webhook_configured": state
            .processors
            .stripe
            .as_ref()
            .is_some_and(|stripe| stripe.webhook_secret.is_some()),
        "paypal_enabled": state.processors.paypal.is_some(),
        "paypal_webhook_configured": state
            .processors
            .paypal
            .as_ref()
            .is_some_and(|paypal| paypal.webhook_id.is_some()),
        "default_processor": state.default_processor.as_str(),
        "version": env!("CARGO_PKG_VERSION"),
    });
    let status = if db_healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_observations_age_from_when_the_pull_started() {
        let freshness = Duration::from_secs(15);
        let paid = PullOutcome::Paid {
            amount_matched: true,
        };
        let cache = StatusPullCache::default();
        let started = Instant::now() - Duration::from_secs(10);

        cache.insert("pubkycreator", "BUNDLE", "cs_1", paid, started, freshness);
        assert_eq!(
            cache.get("pubkycreator", "BUNDLE", "cs_1", freshness),
            Some(paid)
        );
        // Keyed by session_id: a different session of the same purchase does not hit.
        assert_eq!(cache.get("pubkycreator", "BUNDLE", "cs_2", freshness), None);
        cache.age_entries(Duration::from_secs(5));
        assert_eq!(cache.get("pubkycreator", "BUNDLE", "cs_1", freshness), None);

        let expired_by_the_pull = Instant::now() - freshness;
        cache.insert(
            "pubkycreator",
            "BUNDLE",
            "cs_2",
            paid,
            expired_by_the_pull,
            freshness,
        );
        assert_eq!(cache.get("pubkycreator", "BUNDLE", "cs_2", freshness), None);
    }
}
