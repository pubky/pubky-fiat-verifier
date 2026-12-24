//! PayPal processor plugin (sandbox). Mirrors the Stripe plugin's three
//! responsibilities (design §3.3):
//!
//! 1. `create_order` — Orders v2 `intent=CAPTURE` with the verification
//!    task's reference as `custom_id` and a `PayPal-Request-Id` derived from
//!    the same idempotency key Stripe uses, so replays mint no duplicates.
//!    `processing_instruction=ORDER_COMPLETE_ON_PAYMENT_APPROVAL` asks PayPal
//!    to capture on approval; the pull additionally captures explicitly if it
//!    ever observes a still-`APPROVED` order (belt and braces).
//! 2. `retrieve_*` — the API pull. Pulled state is the ONLY thing that
//!    advances a correlation; webhooks merely schedule pulls.
//! 3. `verify_webhook` — PayPal's postback verification API
//!    (`POST /v1/notifications/verify-webhook-signature`) over the exact raw
//!    body. Unlike Stripe there is no local HMAC: PayPal itself attests the
//!    transmission, which requires `PAYPAL_WEBHOOK_ID` to be configured.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use time::OffsetDateTime;
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum PaypalError {
    #[error("paypal request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("paypal returned status {status}: {body}")]
    Api { status: u16, body: String },
    #[error("paypal response was not the expected shape: {0}")]
    Shape(String),
    #[error("webhook body is not valid JSON")]
    InvalidWebhookBody,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaypalErrorDetail {
    pub issue: Option<String>,
    pub field: Option<String>,
}

impl PaypalError {
    /// Claim E7 / E14: missing or expired order returns HTTP 404.
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Api { status: 404, .. })
    }

    /// 5xx or transport error on create: rotate the per-row mint nonce (C8).
    pub fn is_transient_create_error(&self) -> bool {
        matches!(self, Self::Http(_)) || matches!(self, Self::Api { status, .. } if *status >= 500)
    }

    /// Extracts PayPal's top-level `name` and `details[].issue` values from an
    /// API error body (claim E13).
    pub fn error_names(&self) -> (Option<String>, Vec<String>) {
        let Self::Api { body, .. } = self else {
            return (None, Vec::new());
        };
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) else {
            return (None, Vec::new());
        };
        let name = parsed
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let issues = parsed
            .get("details")
            .and_then(serde_json::Value::as_array)
            .map(|details| {
                details
                    .iter()
                    .filter_map(|detail| {
                        detail
                            .get("issue")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    })
                    .collect()
            })
            .unwrap_or_default();
        (name, issues)
    }

    /// Extracts `(http_status, name, details)` from a PayPal API error body so
    /// probes match specific refusals/conflicts and reject unrelated 4xx errors
    /// such as HTTP 429 rate limits.
    pub fn error_details(&self) -> (Option<u16>, Option<String>, Vec<PaypalErrorDetail>) {
        let Self::Api { status, body } = self else {
            return (None, None, Vec::new());
        };
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) else {
            return (Some(*status), None, Vec::new());
        };
        let name = parsed
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let details = parsed
            .get("details")
            .and_then(serde_json::Value::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .map(|detail| PaypalErrorDetail {
                        issue: detail
                            .get("issue")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned),
                        field: detail
                            .get("field")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned),
                    })
                    .collect()
            })
            .unwrap_or_default();
        (Some(*status), name, details)
    }
}

/// Classifies a PayPal capture error by PayPal error name (`name`,
/// `details[].issue`), never by HTTP status class alone (design §4.6 step 1,
/// claim E13).
pub fn classify_capture_error(error: &PaypalError) -> crate::gate::CaptureOutcome {
    use crate::gate::{
        CaptureOutcome, DEFINITIVE_CAPTURE_REFUSALS, PERMANENTLY_AMBIGUOUS_CAPTURE_ERRORS,
    };
    let PaypalError::Api { status, .. } = error else {
        return CaptureOutcome::Ambiguous;
    };
    // 401, 403 (including token-endpoint failures), 429, and 5xx say nothing
    // about whether a capture landed.
    if *status == 401 || *status == 403 || *status == 429 || *status >= 500 {
        return CaptureOutcome::Ambiguous;
    }
    let (name, issues) = error.error_names();
    if name
        .as_deref()
        .is_some_and(|n| PERMANENTLY_AMBIGUOUS_CAPTURE_ERRORS.contains(&n))
        || issues
            .iter()
            .any(|issue| PERMANENTLY_AMBIGUOUS_CAPTURE_ERRORS.contains(&issue.as_str()))
    {
        return CaptureOutcome::Ambiguous;
    }
    if !issues.is_empty() {
        if issues
            .iter()
            .all(|issue| DEFINITIVE_CAPTURE_REFUSALS.contains(&issue.as_str()))
        {
            return CaptureOutcome::Definitive;
        }
        return CaptureOutcome::Ambiguous;
    }
    if name
        .as_deref()
        .is_some_and(|n| DEFINITIVE_CAPTURE_REFUSALS.contains(&n))
    {
        return CaptureOutcome::Definitive;
    }
    CaptureOutcome::Ambiguous
}

#[derive(Clone, Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Link {
    pub rel: String,
    pub href: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Amount {
    pub currency_code: String,
    pub value: String,
}

/// A capture inside `purchase_units[].payments.captures[]`, or the standalone
/// object from `GET /v2/payments/captures/:id`.
#[derive(Clone, Debug, Deserialize)]
pub struct Capture {
    pub id: String,
    pub status: Option<String>,
    pub amount: Option<Amount>,
    pub custom_id: Option<String>,
    /// RFC 3339 capture creation time when returned by PayPal.
    #[serde(default)]
    pub create_time: Option<String>,
    /// RFC 3339 capture last update time when returned by PayPal.
    #[serde(default)]
    pub update_time: Option<String>,
}

impl Capture {
    pub fn created_at(&self) -> Option<OffsetDateTime> {
        let create_time = self.create_time.as_deref()?;
        OffsetDateTime::parse(create_time, &time::format_description::well_known::Rfc3339).ok()
    }

    pub fn created_at_unix(&self) -> Option<i64> {
        self.created_at().map(OffsetDateTime::unix_timestamp)
    }

    pub fn updated_at(&self) -> Option<OffsetDateTime> {
        let update_time = self.update_time.as_deref()?;
        OffsetDateTime::parse(update_time, &time::format_description::well_known::Rfc3339).ok()
    }

    pub fn updated_at_unix(&self) -> Option<i64> {
        self.updated_at().map(OffsetDateTime::unix_timestamp)
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Payments {
    #[serde(default)]
    pub captures: Vec<Capture>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PurchaseUnit {
    pub payments: Option<Payments>,
}

/// The Orders v2 fields the verifier consumes
/// (<https://developer.paypal.com/docs/api/orders/v2/>).
#[derive(Clone, Debug, Deserialize)]
pub struct Order {
    pub id: String,
    /// `CREATED` | `SAVED` | `APPROVED` | `VOIDED` | `COMPLETED` |
    /// `PAYER_ACTION_REQUIRED`. `COMPLETED` alone is not payment — the
    /// capture object's own status must also be `COMPLETED`.
    pub status: Option<String>,
    /// `CAPTURE` | `AUTHORIZE` (claim E8 requires `CAPTURE`).
    #[serde(default)]
    pub intent: Option<String>,
    /// `ORDER_COMPLETE_ON_PAYMENT_APPROVAL` | `NO_INSTRUCTION` (claim E8).
    #[serde(default)]
    pub processing_instruction: Option<String>,
    /// Orders v2 `payment_source` object (claim E8 requires `payment_source.paypal`).
    #[serde(default)]
    pub payment_source: Option<serde_json::Value>,
    /// RFC 3339 creation time. A `PayPal-Request-Id` replay is assumed to
    /// return the original order with its original value; that has not yet
    /// been confirmed against the PayPal sandbox.
    #[serde(default)]
    pub create_time: Option<String>,
    /// RFC 3339 last update time (updated by PayPal when the buyer approves).
    #[serde(default)]
    pub update_time: Option<String>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub purchase_units: Vec<PurchaseUnit>,
}

impl Order {
    /// True iff `payment_source` exclusively identifies a PayPal wallet
    /// (`payment_source.paypal` is an object and no other payment source keys exist).
    pub fn is_paypal_wallet_payment_source(&self) -> bool {
        let Some(obj) = self
            .payment_source
            .as_ref()
            .and_then(serde_json::Value::as_object)
        else {
            return false;
        };
        obj.len() == 1 && obj.get("paypal").is_some_and(serde_json::Value::is_object)
    }

    pub fn created_at(&self) -> Option<OffsetDateTime> {
        let create_time = self.create_time.as_deref()?;
        OffsetDateTime::parse(create_time, &time::format_description::well_known::Rfc3339).ok()
    }

    pub fn created_at_unix(&self) -> Option<i64> {
        self.created_at().map(OffsetDateTime::unix_timestamp)
    }

    pub fn updated_at(&self) -> Option<OffsetDateTime> {
        let update_time = self.update_time.as_deref()?;
        OffsetDateTime::parse(update_time, &time::format_description::well_known::Rfc3339).ok()
    }

    pub fn updated_at_unix(&self) -> Option<i64> {
        self.updated_at().map(OffsetDateTime::unix_timestamp)
    }

    /// The buyer's hosted approval URL: `payer-action` (payment_source
    /// integrations) with `approve` as the legacy fallback.
    pub fn approval_url(&self) -> Option<&str> {
        self.links
            .iter()
            .find(|link| link.rel == "payer-action")
            .or_else(|| self.links.iter().find(|link| link.rel == "approve"))
            .map(|link| link.href.as_str())
    }

    /// Every capture nested under `purchase_units[].payments.captures[]`.
    pub fn all_captures(&self) -> impl Iterator<Item = &Capture> {
        self.purchase_units
            .iter()
            .filter_map(|unit| unit.payments.as_ref())
            .flat_map(|payments| payments.captures.iter())
    }

    pub fn has_any_capture(&self) -> bool {
        self.all_captures().next().is_some()
    }

    /// The first capture whose own status is `COMPLETED`.
    pub fn completed_capture(&self) -> Option<&Capture> {
        self.all_captures()
            .find(|capture| capture.status.as_deref() == Some("COMPLETED"))
    }

    /// The first capture whose own status is `PENDING` (claim E15).
    pub fn pending_capture(&self) -> Option<&Capture> {
        self.all_captures()
            .find(|capture| capture.status.as_deref() == Some("PENDING"))
    }

    /// The first capture PayPal reports as refunded (fully or partially) or
    /// reversed. A refund moves the capture out of `COMPLETED`, so without
    /// this check a refunded order would simply read as "not paid".
    pub fn reversed_capture(&self) -> Option<&Capture> {
        self.all_captures()
            .find(|capture| is_reversed_capture_status(capture.status.as_deref()))
    }

    /// Whether the order carries any `DECLINED` or `FAILED` capture (claims
    /// E10, E15).
    pub fn has_declined_or_failed_capture(&self) -> bool {
        self.all_captures()
            .any(|capture| is_declined_or_failed_capture_status(capture.status.as_deref()))
    }

    pub fn capture_by_id(&self, capture_id: &str) -> Option<&Capture> {
        self.all_captures().find(|capture| capture.id == capture_id)
    }

    /// Primary capture id to record as `known_capture_id` after a 2xx capture
    /// response (§4.6 step 1).
    pub fn primary_capture_id(&self) -> Option<&str> {
        self.completed_capture()
            .or_else(|| self.pending_capture())
            .or_else(|| self.reversed_capture())
            .or_else(|| self.all_captures().next())
            .map(|capture| capture.id.as_str())
    }

    /// True iff the order carries at least one capture and every capture is
    /// fully `REFUNDED`, `DECLINED`, or `FAILED` (§4.1, §4.7).
    pub fn all_captures_final(&self) -> bool {
        let mut saw_any = false;
        for capture in self.all_captures() {
            saw_any = true;
            if !matches!(
                capture.status.as_deref(),
                Some("REFUNDED" | "DECLINED" | "FAILED")
            ) {
                return false;
            }
        }
        saw_any
    }

    /// True iff the order carries at least one capture and every capture is
    /// fully `REFUNDED` (§4.1, §4.7 fail-safe while E10/E15 are unconfirmed).
    pub fn all_captures_fully_refunded(&self) -> bool {
        let mut saw_any = false;
        for capture in self.all_captures() {
            saw_any = true;
            if capture.status.as_deref() != Some("REFUNDED") {
                return false;
            }
        }
        saw_any
    }

    /// True if any capture on the order is still `PENDING` (for example eCheck
    /// or review clearing). Such an order is non-terminal and must stay in
    /// background reconciliation.
    pub fn has_pending_capture(&self) -> bool {
        self.pending_capture().is_some()
    }

    /// True if the order carries at least one capture and every capture is in
    /// a terminal failure state (`DECLINED` or `FAILED`).
    pub fn has_only_terminal_failed_captures(&self) -> bool {
        let mut count = 0usize;
        let mut all_failed = true;
        for capture in self.all_captures() {
            count += 1;
            if !is_declined_or_failed_capture_status(capture.status.as_deref()) {
                all_failed = false;
            }
        }
        count > 0 && all_failed
    }
}

/// Capture statuses that mean the money went back to the buyer.
pub fn is_reversed_capture_status(status: Option<&str>) -> bool {
    matches!(status, Some("REFUNDED" | "PARTIALLY_REFUNDED" | "REVERSED"))
}

/// Capture statuses that mean the capture never completed (C5, claims E10/E15).
pub fn is_declined_or_failed_capture_status(status: Option<&str>) -> bool {
    matches!(status, Some("DECLINED" | "FAILED"))
}

/// `GET /v1/customer/disputes?disputed_transaction_id=...` — summary items;
/// only their existence matters.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct DisputeList {
    #[serde(default)]
    pub items: Vec<DisputeSummary>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DisputeSummary {
    pub dispute_id: String,
}

/// `GET /v1/customer/disputes/:id` — only the transaction linkage is needed.
#[derive(Clone, Debug, Deserialize)]
pub struct Dispute {
    #[serde(default)]
    pub disputed_transactions: Vec<DisputedTransaction>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DisputedTransaction {
    /// The seller-side transaction id, i.e. the capture id.
    pub seller_transaction_id: Option<String>,
}

/// The five headers PayPal sends with every webhook delivery.
pub struct WebhookHeaders<'a> {
    pub transmission_id: &'a str,
    pub transmission_time: &'a str,
    pub transmission_sig: &'a str,
    pub cert_url: &'a str,
    pub auth_algo: &'a str,
}

#[derive(Serialize)]
struct VerifyRequest<'a> {
    auth_algo: &'a str,
    cert_url: &'a str,
    transmission_id: &'a str,
    transmission_sig: &'a str,
    transmission_time: &'a str,
    webhook_id: &'a str,
    webhook_event: &'a RawValue,
}

#[derive(Deserialize)]
struct VerifyResponse {
    verification_status: String,
}

pub struct PaypalProcessor {
    http: reqwest::Client,
    api_base: Url,
    client_id: String,
    client_secret: String,
    /// Webhook id from the PayPal developer dashboard. Optional: without it
    /// the webhook endpoint fails closed and payment observation relies on
    /// the API poll — exactly like Stripe without its webhook secret.
    pub webhook_id: Option<String>,
    token: tokio::sync::Mutex<Option<(String, i64)>>,
}

/// Access tokens are refreshed this many seconds before their expiry.
const TOKEN_REFRESH_SLACK_SECONDS: i64 = 60;

impl PaypalProcessor {
    pub fn new(
        api_base: Url,
        client_id: String,
        client_secret: String,
        webhook_id: Option<String>,
    ) -> Self {
        Self {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(20))
                .build()
                .expect("static reqwest client configuration"),
            api_base,
            client_id,
            client_secret,
            webhook_id,
            token: tokio::sync::Mutex::new(None),
        }
    }

    fn endpoint(&self, path: &str) -> Url {
        let mut url = self.api_base.clone();
        url.set_path(path);
        url
    }

    /// Client-credentials OAuth2 token, cached until shortly before expiry.
    async fn access_token(&self) -> Result<String, PaypalError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut cache = self.token.lock().await;
        if let Some((token, expires_at)) = cache.as_ref() {
            if *expires_at > now + TOKEN_REFRESH_SLACK_SECONDS {
                return Ok(token.clone());
            }
        }
        let response = self
            .http
            .post(self.endpoint("/v1/oauth2/token"))
            .basic_auth(&self.client_id, Some(&self.client_secret))
            .form(&[("grant_type", "client_credentials")])
            .send()
            .await?;
        let token: TokenResponse = Self::parse(response).await?;
        *cache = Some((token.access_token.clone(), now + token.expires_in));
        Ok(token.access_token)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_order(
        &self,
        reference: &str,
        request_id: &str,
        amount_minor: i64,
        asset: &str,
        description: &str,
        return_url: &str,
        cancel_url: &str,
    ) -> Result<Order, PaypalError> {
        self.create_order_with_instruction(
            reference,
            request_id,
            amount_minor,
            asset,
            description,
            return_url,
            cancel_url,
            true,
        )
        .await
    }

    /// Creates an Orders v2 order, optionally sending
    /// `processing_instruction: ORDER_COMPLETE_ON_PAYMENT_APPROVAL` (C10,
    /// claim E8). Production uses the pre-gate default until the FV-3 sandbox
    /// run settles C10; the claim probe harness calls both forms directly.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_order_with_instruction(
        &self,
        reference: &str,
        request_id: &str,
        amount_minor: i64,
        asset: &str,
        description: &str,
        return_url: &str,
        cancel_url: &str,
        include_processing_instruction: bool,
    ) -> Result<Order, PaypalError> {
        let token = self.access_token().await?;
        let mut body = serde_json::json!({
            "intent": "CAPTURE",
            "purchase_units": [{
                "custom_id": reference,
                "description": description,
                "amount": {
                    "currency_code": asset,
                    "value": minor_to_decimal(asset, amount_minor),
                },
            }],
            "payment_source": {
                "paypal": {
                    "experience_context": {
                        "return_url": return_url,
                        "cancel_url": cancel_url,
                        "user_action": "PAY_NOW",
                        "shipping_preference": "NO_SHIPPING",
                    },
                },
            },
        });
        if include_processing_instruction {
            body["processing_instruction"] =
                serde_json::json!("ORDER_COMPLETE_ON_PAYMENT_APPROVAL");
        }
        let response = self
            .http
            .post(self.endpoint("/v2/checkout/orders"))
            .bearer_auth(token)
            .header("PayPal-Request-Id", request_id)
            .header("Prefer", "return=representation")
            .json(&body)
            .send()
            .await?;
        Self::parse(response).await
    }

    pub async fn retrieve_order(&self, order_id: &str) -> Result<Order, PaypalError> {
        let token = self.access_token().await?;
        let response = self
            .http
            .get(self.endpoint(&format!("/v2/checkout/orders/{order_id}")))
            .bearer_auth(token)
            .send()
            .await?;
        Self::parse(response).await
    }

    /// Explicit capture of an approved order, called only through the per-row
    /// capture claim (§4.6, C9).
    pub async fn capture_order(
        &self,
        order_id: &str,
        request_id: &str,
    ) -> Result<Order, PaypalError> {
        self.capture_order_with_mock_response(order_id, request_id, None)
            .await
    }

    /// Captures an order with an optional PayPal sandbox negative-testing
    /// `PayPal-Mock-Response` header (for E10/E13/E15 sandbox claim probes).
    pub async fn capture_order_with_mock_response(
        &self,
        order_id: &str,
        request_id: &str,
        mock_application_code: Option<&str>,
    ) -> Result<Order, PaypalError> {
        let token = self.access_token().await?;
        let mut request = self
            .http
            .post(self.endpoint(&format!("/v2/checkout/orders/{order_id}/capture")))
            .bearer_auth(token)
            .header("PayPal-Request-Id", request_id)
            .header("Prefer", "return=representation")
            .json(&serde_json::json!({}));
        if let Some(code) = mock_application_code {
            request = request.header(
                "PayPal-Mock-Response",
                serde_json::json!({"mock_application_codes": code}).to_string(),
            );
        }
        let response = request.send().await?;
        Self::parse(response).await
    }

    pub async fn retrieve_capture(&self, capture_id: &str) -> Result<Capture, PaypalError> {
        let token = self.access_token().await?;
        let response = self
            .http
            .get(self.endpoint(&format!("/v2/payments/captures/{capture_id}")))
            .bearer_auth(token)
            .send()
            .await?;
        Self::parse(response).await
    }

    pub async fn retrieve_dispute(&self, dispute_id: &str) -> Result<Dispute, PaypalError> {
        let token = self.access_token().await?;
        let response = self
            .http
            .get(self.endpoint(&format!("/v1/customer/disputes/{dispute_id}")))
            .bearer_auth(token)
            .send()
            .await?;
        Self::parse(response).await
    }

    /// Disputes PayPal holds against one capture, in any state.
    pub async fn disputes_for_capture(&self, capture_id: &str) -> Result<DisputeList, PaypalError> {
        let token = self.access_token().await?;
        let response = self
            .http
            .get(self.endpoint("/v1/customer/disputes"))
            .query(&[("disputed_transaction_id", capture_id)])
            .bearer_auth(token)
            .send()
            .await?;
        Self::parse(response).await
    }

    /// Verifies a webhook delivery via PayPal's postback API. The exact raw
    /// body is forwarded byte-for-byte (`RawValue`), because the signature
    /// covers the transmitted bytes, not a re-serialization.
    pub async fn verify_webhook(
        &self,
        webhook_id: &str,
        headers: &WebhookHeaders<'_>,
        raw_body: &[u8],
    ) -> Result<bool, PaypalError> {
        let raw_event = std::str::from_utf8(raw_body)
            .ok()
            .and_then(|body| RawValue::from_string(body.to_owned()).ok())
            .ok_or(PaypalError::InvalidWebhookBody)?;
        let token = self.access_token().await?;
        let response = self
            .http
            .post(self.endpoint("/v1/notifications/verify-webhook-signature"))
            .bearer_auth(token)
            .json(&VerifyRequest {
                auth_algo: headers.auth_algo,
                cert_url: headers.cert_url,
                transmission_id: headers.transmission_id,
                transmission_sig: headers.transmission_sig,
                transmission_time: headers.transmission_time,
                webhook_id,
                webhook_event: &raw_event,
            })
            .send()
            .await?;
        let verdict: VerifyResponse = Self::parse(response).await?;
        Ok(verdict.verification_status == "SUCCESS")
    }

    async fn parse<T: serde::de::DeserializeOwned>(
        response: reqwest::Response,
    ) -> Result<T, PaypalError> {
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(PaypalError::Api {
                status: status.as_u16(),
                body: body.chars().take(2000).collect(),
            });
        }
        serde_json::from_str(&body).map_err(|error| PaypalError::Shape(error.to_string()))
    }
}

/// ISO 4217 currencies without a minor unit (the Stripe zero-decimal list);
/// everything else is treated as exponent-2, which covers every currency in
/// `FIAT_ALLOWED_ASSETS`' expected range.
const ZERO_DECIMAL_ASSETS: &[&str] = &[
    "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "MGA", "PYG", "RWF", "UGX", "VND", "VUV",
    "XAF", "XOF", "XPF",
];

/// Criterion minor units → PayPal decimal string (`1999` USD → `"19.99"`).
pub fn minor_to_decimal(asset: &str, minor: i64) -> String {
    if ZERO_DECIMAL_ASSETS.contains(&asset) {
        minor.to_string()
    } else {
        format!("{}.{:02}", minor / 100, minor % 100)
    }
}

/// PayPal decimal string → minor units, strict: rejects malformed values and
/// fractional amounts of zero-decimal currencies rather than rounding.
pub fn decimal_to_minor(asset: &str, value: &str) -> Option<i64> {
    let (whole, frac) = match value.split_once('.') {
        Some((whole, frac)) => (whole, frac),
        None => (value, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: i64 = whole.parse().ok()?;
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if ZERO_DECIMAL_ASSETS.contains(&asset) {
        if frac.bytes().any(|b| b != b'0') {
            return None;
        }
        return Some(whole);
    }
    if frac.len() > 2 {
        return None;
    }
    let frac_value: i64 = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<2}").parse().ok()?
    };
    whole.checked_mul(100)?.checked_add(frac_value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_order_creation_time() {
        use serde_json::{json, Value};
        let order = |create_time: Value| -> Order {
            serde_json::from_value(json!({
                "id": "ORDER1",
                "status": "CREATED",
                "create_time": create_time,
            }))
            .unwrap()
        };
        assert_eq!(
            order(json!("2026-11-24T10:00:00Z")).created_at_unix(),
            Some(1_795_514_400)
        );
        assert_eq!(order(json!("yesterday")).created_at_unix(), None);
        assert_eq!(order(Value::Null).created_at_unix(), None);
    }

    #[test]
    fn converts_minor_units_to_paypal_decimal() {
        assert_eq!(minor_to_decimal("USD", 1999), "19.99");
        assert_eq!(minor_to_decimal("USD", 100), "1.00");
        assert_eq!(minor_to_decimal("USD", 5), "0.05");
        assert_eq!(minor_to_decimal("JPY", 500), "500");
    }

    #[test]
    fn converts_paypal_decimal_to_minor_units() {
        assert_eq!(decimal_to_minor("USD", "19.99"), Some(1999));
        assert_eq!(decimal_to_minor("USD", "19.9"), Some(1990));
        assert_eq!(decimal_to_minor("USD", "19"), Some(1900));
        assert_eq!(decimal_to_minor("USD", "0.05"), Some(5));
        assert_eq!(decimal_to_minor("JPY", "500"), Some(500));
        assert_eq!(decimal_to_minor("JPY", "500.00"), Some(500));
    }

    #[test]
    fn rejects_malformed_decimal_amounts() {
        assert_eq!(decimal_to_minor("USD", ""), None);
        assert_eq!(decimal_to_minor("USD", "19.999"), None);
        assert_eq!(decimal_to_minor("USD", "-1.00"), None);
        assert_eq!(decimal_to_minor("USD", "1,00"), None);
        assert_eq!(decimal_to_minor("USD", ".99"), None);
        assert_eq!(decimal_to_minor("JPY", "500.50"), None);
    }

    #[test]
    fn round_trip_matches_the_criterion() {
        for minor in [1, 99, 100, 1999, 123_456_789] {
            assert_eq!(
                decimal_to_minor("USD", &minor_to_decimal("USD", minor)),
                Some(minor)
            );
        }
    }

    #[test]
    fn approval_url_prefers_payer_action() {
        let order: Order = serde_json::from_value(serde_json::json!({
            "id": "ORD1",
            "status": "CREATED",
            "links": [
                {"rel": "self", "href": "https://api.sandbox.paypal.com/v2/checkout/orders/ORD1"},
                {"rel": "approve", "href": "https://sandbox.paypal.com/approve"},
                {"rel": "payer-action", "href": "https://sandbox.paypal.com/payer-action"}
            ]
        }))
        .unwrap();
        assert_eq!(
            order.approval_url(),
            Some("https://sandbox.paypal.com/payer-action")
        );
    }

    #[test]
    fn completed_capture_requires_capture_level_completed() {
        let order: Order = serde_json::from_value(serde_json::json!({
            "id": "ORD1",
            "status": "COMPLETED",
            "purchase_units": [{
                "custom_id": "creator_bundle",
                "payments": {"captures": [
                    {"id": "CAP1", "status": "PENDING"},
                    {"id": "CAP2", "status": "COMPLETED",
                     "amount": {"currency_code": "USD", "value": "19.99"}}
                ]}
            }]
        }))
        .unwrap();
        assert_eq!(order.completed_capture().unwrap().id, "CAP2");
    }

    #[test]
    fn refunded_capture_is_a_reversal_not_a_payment() {
        for status in ["REFUNDED", "PARTIALLY_REFUNDED", "REVERSED"] {
            let order: Order = serde_json::from_value(serde_json::json!({
                "id": "ORD1",
                "status": "COMPLETED",
                "purchase_units": [{
                    "payments": {"captures": [
                        {"id": "CAP1", "status": status,
                         "amount": {"currency_code": "USD", "value": "19.99"}}
                    ]}
                }]
            }))
            .unwrap();
            assert!(order.completed_capture().is_none(), "{status}");
            assert_eq!(order.reversed_capture().unwrap().id, "CAP1", "{status}");
        }
    }

    #[test]
    fn pending_or_completed_capture_is_not_a_reversal() {
        for status in ["COMPLETED", "PENDING", "DECLINED", "FAILED"] {
            assert!(!is_reversed_capture_status(Some(status)), "{status}");
        }
        assert!(!is_reversed_capture_status(None));
    }

    #[test]
    fn capture_error_classification_uses_error_names_not_status_class() {
        use crate::gate::CaptureOutcome;
        let api = |status: u16, body: serde_json::Value| PaypalError::Api {
            status,
            body: body.to_string(),
        };
        for issue in [
            "INSTRUMENT_DECLINED",
            "ORDER_NOT_APPROVED",
            "PAYER_ACTION_REQUIRED",
        ] {
            assert_eq!(
                classify_capture_error(&api(
                    422,
                    serde_json::json!({
                        "name": "UNPROCESSABLE_ENTITY",
                        "details": [{"issue": issue}]
                    })
                )),
                CaptureOutcome::Definitive,
                "{issue}"
            );
        }
        for issue in [
            "ORDER_ALREADY_CAPTURED",
            "PREVIOUS_REQUEST_IN_PROGRESS",
            "ORDER_COMPLETION_IN_PROGRESS",
            "TRANSACTION_REFUSED",
            "SOME_UNKNOWN_PAYPAL_ISSUE",
        ] {
            assert_eq!(
                classify_capture_error(&api(
                    422,
                    serde_json::json!({
                        "name": "UNPROCESSABLE_ENTITY",
                        "details": [{"issue": issue}]
                    })
                )),
                CaptureOutcome::Ambiguous,
                "{issue}"
            );
        }
        for status in [401, 403, 429, 500, 503] {
            assert_eq!(
                classify_capture_error(&api(
                    status,
                    serde_json::json!({
                        "name": "INSTRUMENT_DECLINED",
                        "details": [{"issue": "INSTRUMENT_DECLINED"}]
                    })
                )),
                CaptureOutcome::Ambiguous,
                "status {status} must always stay ambiguous"
            );
        }
        assert_eq!(
            classify_capture_error(&PaypalError::Shape("bad json".into())),
            CaptureOutcome::Ambiguous
        );
    }

    #[test]
    fn order_capture_finality_helpers_distinguish_refunded_and_declined() {
        let with_captures = |statuses: &[&str]| -> Order {
            let captures: Vec<_> = statuses
                .iter()
                .enumerate()
                .map(|(i, s)| serde_json::json!({"id": format!("CAP{i}"), "status": s}))
                .collect();
            serde_json::from_value(serde_json::json!({
                "id": "ORD1",
                "status": "COMPLETED",
                "purchase_units": [{"payments": {"captures": captures}}]
            }))
            .unwrap()
        };
        assert!(!with_captures(&[]).all_captures_final());
        assert!(!with_captures(&[]).all_captures_fully_refunded());

        assert!(with_captures(&["REFUNDED"]).all_captures_final());
        assert!(with_captures(&["REFUNDED"]).all_captures_fully_refunded());

        assert!(with_captures(&["DECLINED", "FAILED"]).all_captures_final());
        assert!(!with_captures(&["DECLINED", "FAILED"]).all_captures_fully_refunded());

        assert!(!with_captures(&["PARTIALLY_REFUNDED"]).all_captures_final());
        assert!(!with_captures(&["PARTIALLY_REFUNDED"]).all_captures_fully_refunded());

        assert!(with_captures(&["DECLINED", "PENDING"]).has_pending_capture());
        assert!(!with_captures(&["DECLINED", "PENDING"]).has_only_terminal_failed_captures());
        assert!(!with_captures(&["DECLINED", "FAILED"]).has_pending_capture());
        assert!(with_captures(&["DECLINED", "FAILED"]).has_only_terminal_failed_captures());
        assert!(!with_captures(&["PARTIALLY_COMPLETED"]).has_pending_capture());
        assert!(!with_captures(&["PARTIALLY_COMPLETED"]).has_only_terminal_failed_captures());
        assert!(!with_captures(&[]).has_any_capture());
        assert!(!with_captures(&[]).has_pending_capture());
        assert!(!with_captures(&[]).has_only_terminal_failed_captures());

        assert!(!with_captures(&["REFUNDED", "PENDING"]).all_captures_final());
        assert!(!with_captures(&["REFUNDED", "COMPLETED"]).all_captures_final());
    }
}
