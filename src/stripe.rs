//! Stripe processor plugin (test mode). Four responsibilities, kept honest:
//!
//! 1. `create_checkout_session` — hosted Checkout, idempotently keyed to the
//!    verification task's attempt, mint nonce, return origin, and redirect URLs
//!    (`idempotency_key`), so a retry of the same attempt from the same origin
//!    mints no duplicate while saved 5xx errors rotate cleanly (C8, claim E9).
//! 2. `expire_session` — retires an open Checkout Session before replacement
//!    so a superseded URL cannot be paid (FV-1 a, C1, claim E1).
//! 3. `retrieve_*` — the API pull. Pulled state is the ONLY thing that
//!    advances a correlation; webhooks merely schedule pulls.
//! 4. `verify_webhook` — constructed-event verification of the
//!    `Stripe-Signature` header (HMAC-SHA256 over `{t}.{raw_body}`).

use std::time::Duration;

use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum StripeError {
    #[error("stripe request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("stripe returned status {status}: {body}")]
    Api { status: u16, body: String },
    #[error("stripe response was not the expected shape: {0}")]
    Shape(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StripeErrorDetails {
    pub status: Option<u16>,
    pub err_type: Option<String>,
    pub code: Option<String>,
    pub param: Option<String>,
    pub message: Option<String>,
}

impl StripeError {
    /// 4xx API refusal from Stripe (e.g. expire refused on a non-open session,
    /// claim E1; or idempotency conflict, claim E9).
    pub fn is_client_error(&self) -> bool {
        matches!(self, Self::Api { status, .. } if (400..500).contains(status))
    }

    /// Extracts `(http_status, error.type, error.code, error.param, error.message)`
    /// from a Stripe API error payload so probes match specific refusals/conflicts
    /// rather than accepting unrelated 4xx responses such as HTTP 429 rate limits,
    /// `parameter_unknown`, or `lock_timeout`.
    pub fn error_details(&self) -> StripeErrorDetails {
        let Self::Api { status, body } = self else {
            return StripeErrorDetails::default();
        };
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) else {
            return StripeErrorDetails {
                status: Some(*status),
                ..Default::default()
            };
        };
        let err_obj = parsed.get("error");
        let get_str = |key: &str| {
            err_obj
                .and_then(|e| e.get(key))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        StripeErrorDetails {
            status: Some(*status),
            err_type: get_str("type"),
            code: get_str("code"),
            param: get_str("param"),
            message: get_str("message"),
        }
    }

    /// 5xx or transport failure on a create call: Stripe saves and replays a
    /// 500 for the same `Idempotency-Key` for at least 24 h (claim E9), so the
    /// caller rotates the per-row mint nonce before retrying (C8). A 4xx
    /// (including a 409 concurrent conflict) does not rotate the nonce.
    pub fn is_transient_create_error(&self) -> bool {
        matches!(self, Self::Http(_)) || matches!(self, Self::Api { status, .. } if *status >= 500)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WebhookError {
    #[error("webhook signature header is malformed")]
    MalformedHeader,
    #[error("webhook signature does not verify")]
    BadSignature,
    #[error("webhook timestamp outside tolerance")]
    StaleTimestamp,
}

/// The Checkout Session fields the verifier consumes
/// (<https://docs.stripe.com/api/checkout/sessions/object>, claims E1, E2, E4).
#[derive(Clone, Debug, Deserialize)]
pub struct CheckoutSession {
    pub id: String,
    /// `open` | `complete` | `expired` (claim E2).
    #[serde(default)]
    pub status: Option<String>,
    /// Hosted checkout URL; present while the session is open.
    pub url: Option<String>,
    /// `paid` | `unpaid` | `no_payment_required`. THE payment fact —
    /// `status: complete` alone is not payment.
    pub payment_status: Option<String>,
    pub amount_total: Option<i64>,
    pub currency: Option<String>,
    pub expires_at: Option<i64>,
    pub payment_intent: Option<String>,
    /// Dynamic methods offered on the created session (claim E4).
    #[serde(default)]
    pub payment_method_types: Vec<String>,
}

/// The Charge fields the verifier consumes
/// (<https://docs.stripe.com/api/charges/object>).
#[derive(Clone, Debug, Deserialize)]
pub struct Charge {
    pub id: Option<String>,
    /// `succeeded` | `pending` | `failed`. A refunded or disputed charge
    /// stays `succeeded`, so this alone never shows a reversal.
    pub status: Option<String>,
    /// True only once the charge is fully refunded.
    #[serde(default)]
    pub refunded: bool,
    #[serde(default)]
    pub amount_refunded: i64,
    /// True once any dispute was opened, whatever its outcome.
    #[serde(default)]
    pub disputed: bool,
    pub payment_intent: Option<String>,
}

impl Charge {
    /// Any refund (full or partial) or any dispute. Deliberately strict: a
    /// partially refunded or disputed payment never releases, and one that
    /// already released is flagged for the operator.
    pub fn is_reversed(&self) -> bool {
        self.refunded || self.amount_refunded > 0 || self.disputed
    }
}

/// A PaymentIntent retrieved with `expand[]=latest_charge`
/// (<https://docs.stripe.com/api/payment_intents/object>, claim E12). The
/// Checkout Session's `payment_status` stays `paid` after a refund or a
/// dispute, so the latest charge is where a reversal becomes visible; for a
/// `complete` unpaid session, `status` and `last_payment_error` distinguish a
/// failed delayed payment from one still processing.
#[derive(Clone, Debug, Deserialize)]
pub struct PaymentIntent {
    pub id: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub last_payment_error: Option<serde_json::Value>,
    pub latest_charge: Option<Charge>,
}

impl PaymentIntent {
    /// Whether this PaymentIntent shows a failed delayed/async payment attempt
    /// (design §4.1, C2, claim E12): `canceled`, or `requires_payment_method`
    /// with `last_payment_error` set or a failed latest charge.
    /// `requires_payment_method` alone is also the initial state, so it never
    /// closes a session by itself.
    pub fn is_failed_async_payment(&self) -> bool {
        match self.status.as_deref() {
            Some("canceled") => true,
            Some("requires_payment_method") => {
                self.last_payment_error.is_some()
                    || self
                        .latest_charge
                        .as_ref()
                        .is_some_and(|charge| charge.status.as_deref() == Some("failed"))
            }
            _ => false,
        }
    }
}

pub struct StripeProcessor {
    http: reqwest::Client,
    api_base: Url,
    secret_key: String,
    pub webhook_secret: Option<String>,
}

impl StripeProcessor {
    pub fn new(api_base: Url, secret_key: String, webhook_secret: Option<String>) -> Self {
        Self {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(20))
                .build()
                .expect("static reqwest client configuration"),
            api_base,
            secret_key,
            webhook_secret,
        }
    }

    fn endpoint(&self, path: &str) -> Url {
        let mut url = self.api_base.clone();
        url.set_path(path);
        url
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_checkout_session(
        &self,
        reference: &str,
        idempotency_key: &str,
        amount_minor: i64,
        currency_lower: &str,
        product_name: &str,
        success_url: &str,
        cancel_url: &str,
    ) -> Result<CheckoutSession, StripeError> {
        let amount = amount_minor.to_string();
        let form: Vec<(&str, &str)> = vec![
            ("mode", "payment"),
            ("client_reference_id", reference),
            ("line_items[0][price_data][currency]", currency_lower),
            ("line_items[0][price_data][unit_amount]", &amount),
            (
                "line_items[0][price_data][product_data][name]",
                product_name,
            ),
            ("line_items[0][quantity]", "1"),
            ("success_url", success_url),
            ("cancel_url", cancel_url),
        ];
        let response = self
            .http
            .post(self.endpoint("/v1/checkout/sessions"))
            .bearer_auth(&self.secret_key)
            .header("Idempotency-Key", idempotency_key)
            .form(&form)
            .send()
            .await?;
        Self::parse(response).await
    }

    pub async fn retrieve_session(&self, session_id: &str) -> Result<CheckoutSession, StripeError> {
        let response = self
            .http
            .get(self.endpoint(&format!("/v1/checkout/sessions/{session_id}")))
            .bearer_auth(&self.secret_key)
            .send()
            .await?;
        Self::parse(response).await
    }

    /// Expires an `open` Checkout Session before minting a replacement
    /// (<https://docs.stripe.com/api/checkout/sessions/expire>, claim E1).
    pub async fn expire_session(&self, session_id: &str) -> Result<CheckoutSession, StripeError> {
        let response = self
            .http
            .post(self.endpoint(&format!("/v1/checkout/sessions/{session_id}/expire")))
            .bearer_auth(&self.secret_key)
            .send()
            .await?;
        Self::parse(response).await
    }

    pub async fn retrieve_payment_intent(
        &self,
        payment_intent_id: &str,
    ) -> Result<PaymentIntent, StripeError> {
        let response = self
            .http
            .get(self.endpoint(&format!("/v1/payment_intents/{payment_intent_id}")))
            .query(&[("expand[]", "latest_charge")])
            .bearer_auth(&self.secret_key)
            .send()
            .await?;
        Self::parse(response).await
    }

    /// Attempts to cancel a PaymentIntent (used by FV-3 claim probe E2 to
    /// verify Checkout-created PaymentIntents refuse merchant cancellation).
    pub async fn cancel_payment_intent(
        &self,
        payment_intent_id: &str,
    ) -> Result<PaymentIntent, StripeError> {
        let response = self
            .http
            .post(self.endpoint(&format!("/v1/payment_intents/{payment_intent_id}/cancel")))
            .bearer_auth(&self.secret_key)
            .send()
            .await?;
        Self::parse(response).await
    }

    pub async fn retrieve_charge(&self, charge_id: &str) -> Result<Charge, StripeError> {
        let response = self
            .http
            .get(self.endpoint(&format!("/v1/charges/{charge_id}")))
            .bearer_auth(&self.secret_key)
            .send()
            .await?;
        Self::parse(response).await
    }

    async fn parse<T: serde::de::DeserializeOwned>(
        response: reqwest::Response,
    ) -> Result<T, StripeError> {
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(StripeError::Api {
                status: status.as_u16(),
                body: body.chars().take(2000).collect(),
            });
        }
        serde_json::from_str(&body).map_err(|error| StripeError::Shape(error.to_string()))
    }

    /// Verifies a `Stripe-Signature` header over the raw payload.
    /// <https://docs.stripe.com/webhooks#verify-manually>
    pub fn verify_webhook(
        webhook_secret: &str,
        signature_header: &str,
        payload: &[u8],
        now_unix: i64,
        tolerance: Duration,
    ) -> Result<(), WebhookError> {
        let mut timestamp: Option<i64> = None;
        let mut candidates: Vec<&str> = Vec::new();
        for part in signature_header.split(',') {
            let mut kv = part.trim().splitn(2, '=');
            match (kv.next(), kv.next()) {
                (Some("t"), Some(value)) => {
                    timestamp = Some(value.parse().map_err(|_| WebhookError::MalformedHeader)?);
                }
                (Some("v1"), Some(value)) => candidates.push(value),
                _ => {}
            }
        }
        let timestamp = timestamp.ok_or(WebhookError::MalformedHeader)?;
        if candidates.is_empty() {
            return Err(WebhookError::MalformedHeader);
        }
        if (now_unix - timestamp).unsigned_abs() > tolerance.as_secs() {
            return Err(WebhookError::StaleTimestamp);
        }

        let mut mac = Hmac::<Sha256>::new_from_slice(webhook_secret.as_bytes())
            .map_err(|_| WebhookError::BadSignature)?;
        mac.update(timestamp.to_string().as_bytes());
        mac.update(b".");
        mac.update(payload);
        let expected = mac.finalize().into_bytes();

        for candidate in candidates {
            if let Ok(bytes) = hex::decode(candidate) {
                // Constant-time comparison via a fresh MAC verify.
                let mut verifier = Hmac::<Sha256>::new_from_slice(webhook_secret.as_bytes())
                    .map_err(|_| WebhookError::BadSignature)?;
                verifier.update(timestamp.to_string().as_bytes());
                verifier.update(b".");
                verifier.update(payload);
                if verifier.verify_slice(&bytes).is_ok() {
                    return Ok(());
                }
            }
        }
        let _ = expected;
        Err(WebhookError::BadSignature)
    }
}

/// Stable idempotency key (Stripe) and request id (PayPal) for a
/// verification task's Nth checkout session minted with these parameters
/// (C8, claim E9). Covers the return origin (empty when none), the per-row
/// `mint_nonce` (bumped after a 5xx or transport failure on create so Stripe
/// does not replay a saved 500 for 24 h), and the redirect URLs.
pub fn idempotency_key(
    creator: &str,
    bundle_id: &str,
    attempt: i32,
    mint_nonce: i32,
    return_origin: Option<&str>,
    success_url: &str,
    cancel_url: &str,
) -> String {
    use sha2::Digest;
    let attempt_str = attempt.to_string();
    let nonce_str = mint_nonce.to_string();
    let mut hasher = Sha256::new();
    for (index, field) in [
        creator,
        bundle_id,
        &attempt_str,
        &nonce_str,
        return_origin.unwrap_or(""),
        success_url,
        cancel_url,
    ]
    .iter()
    .enumerate()
    {
        if index > 0 {
            hasher.update(b"\x1f");
        }
        hasher.update(field.as_bytes());
    }
    format!("fiatv3-{}", hex::encode(hasher.finalize()))
}

/// `client_reference_id` for the session: `creator_bundleid` (both are
/// alphanumeric app-key / Crockford strings, so `_` is an unambiguous joiner).
pub fn client_reference(creator: &str, bundle_id: &str) -> String {
    format!("{creator}_{bundle_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &str, timestamp: i64, payload: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(timestamp.to_string().as_bytes());
        mac.update(b".");
        mac.update(payload);
        format!(
            "t={timestamp},v1={}",
            hex::encode(mac.finalize().into_bytes())
        )
    }

    #[test]
    fn accepts_valid_webhook_signature() {
        let payload = br#"{"id":"evt_1","type":"checkout.session.completed"}"#;
        let header = sign("whsec_test", 1_000_000, payload);
        assert!(StripeProcessor::verify_webhook(
            "whsec_test",
            &header,
            payload,
            1_000_010,
            Duration::from_secs(300)
        )
        .is_ok());
    }

    #[test]
    fn rejects_wrong_secret() {
        let payload = b"{}";
        let header = sign("whsec_other", 1_000_000, payload);
        assert_eq!(
            StripeProcessor::verify_webhook(
                "whsec_test",
                &header,
                payload,
                1_000_010,
                Duration::from_secs(300)
            ),
            Err(WebhookError::BadSignature)
        );
    }

    #[test]
    fn rejects_tampered_payload() {
        let header = sign("whsec_test", 1_000_000, b"{\"a\":1}");
        assert_eq!(
            StripeProcessor::verify_webhook(
                "whsec_test",
                &header,
                b"{\"a\":2}",
                1_000_010,
                Duration::from_secs(300)
            ),
            Err(WebhookError::BadSignature)
        );
    }

    #[test]
    fn rejects_stale_timestamp() {
        let payload = b"{}";
        let header = sign("whsec_test", 1_000_000, payload);
        assert_eq!(
            StripeProcessor::verify_webhook(
                "whsec_test",
                &header,
                payload,
                1_000_000 + 301,
                Duration::from_secs(300)
            ),
            Err(WebhookError::StaleTimestamp)
        );
    }

    #[test]
    fn rejects_header_without_v1() {
        assert_eq!(
            StripeProcessor::verify_webhook(
                "whsec_test",
                "t=1000000",
                b"{}",
                1_000_000,
                Duration::from_secs(300)
            ),
            Err(WebhookError::MalformedHeader)
        );
    }

    fn charge(refunded: bool, amount_refunded: i64, disputed: bool) -> Charge {
        serde_json::from_value(serde_json::json!({
            "id": "ch_1",
            "status": "succeeded",
            "refunded": refunded,
            "amount_refunded": amount_refunded,
            "disputed": disputed,
            "payment_intent": "pi_1",
        }))
        .unwrap()
    }

    #[test]
    fn any_refund_or_dispute_is_a_reversal() {
        assert!(!charge(false, 0, false).is_reversed());
        assert!(charge(true, 1999, false).is_reversed());
        assert!(charge(false, 1, false).is_reversed());
        assert!(charge(false, 0, true).is_reversed());
    }

    #[test]
    fn payment_intent_parses_the_expanded_latest_charge() {
        let intent: PaymentIntent = serde_json::from_value(serde_json::json!({
            "id": "pi_1",
            "object": "payment_intent",
            "status": "succeeded",
            "latest_charge": {
                "id": "ch_1",
                "object": "charge",
                "status": "succeeded",
                "refunded": false,
                "amount_refunded": 500,
                "disputed": false,
                "payment_intent": "pi_1"
            }
        }))
        .unwrap();
        let latest = intent.latest_charge.unwrap();
        assert_eq!(latest.amount_refunded, 500);
        assert!(latest.is_reversed());
    }

    #[test]
    fn unexpanded_latest_charge_is_a_shape_error() {
        // Without the expansion Stripe returns the charge id as a string;
        // the pull must fail (and hold state) rather than read "no charge".
        let parsed = serde_json::from_value::<PaymentIntent>(serde_json::json!({
            "id": "pi_1",
            "status": "succeeded",
            "latest_charge": "ch_1"
        }));
        assert!(parsed.is_err());
    }

    #[test]
    fn idempotency_key_is_stable_per_attempt_nonce_origin_and_redirect_urls() {
        let success = "https://a.test/marketplace?checkout=return";
        let cancel = "https://a.test/marketplace?checkout=cancel";
        let a = idempotency_key(
            "pubkyabc",
            "BUNDLE",
            1,
            0,
            Some("https://a.test"),
            success,
            cancel,
        );
        assert!(a.starts_with("fiatv3-"));
        assert_eq!(
            a,
            idempotency_key(
                "pubkyabc",
                "BUNDLE",
                1,
                0,
                Some("https://a.test"),
                success,
                cancel
            )
        );
        for other in [
            idempotency_key(
                "pubkyabc",
                "BUNDLE",
                2,
                0,
                Some("https://a.test"),
                success,
                cancel,
            ),
            idempotency_key(
                "pubkyabc",
                "BUNDLE",
                1,
                1,
                Some("https://a.test"),
                success,
                cancel,
            ),
            idempotency_key("pubkyabc", "BUNDLE", 1, 0, None, success, cancel),
            idempotency_key(
                "pubkyabc",
                "BUNDLE",
                1,
                0,
                Some("https://b.test"),
                success,
                cancel,
            ),
            idempotency_key(
                "pubkyabc",
                "BUNDLE",
                1,
                0,
                Some("https://a.test"),
                "https://b.test/marketplace?checkout=return",
                cancel,
            ),
            idempotency_key(
                "pubkyabc",
                "BUNDLE",
                1,
                0,
                Some("https://a.test"),
                success,
                "https://b.test/marketplace?checkout=cancel",
            ),
            idempotency_key(
                "pubkyabd",
                "BUNDLE",
                1,
                0,
                Some("https://a.test"),
                success,
                cancel,
            ),
            idempotency_key(
                "pubkyabc",
                "BUNDLF",
                1,
                0,
                Some("https://a.test"),
                success,
                cancel,
            ),
        ] {
            assert_ne!(a, other);
        }
    }

    #[test]
    fn failed_async_payment_signal_requires_canceled_or_recorded_failure() {
        let intent =
            |value: serde_json::Value| -> PaymentIntent { serde_json::from_value(value).unwrap() };
        assert!(intent(serde_json::json!({
            "id": "pi_1",
            "status": "canceled",
            "latest_charge": null
        }))
        .is_failed_async_payment());
        assert!(!intent(serde_json::json!({
            "id": "pi_1",
            "status": "processing",
            "latest_charge": null
        }))
        .is_failed_async_payment());
        assert!(!intent(serde_json::json!({
            "id": "pi_1",
            "status": "requires_payment_method",
            "latest_charge": null
        }))
        .is_failed_async_payment());
        assert!(intent(serde_json::json!({
            "id": "pi_1",
            "status": "requires_payment_method",
            "last_payment_error": {"code": "payment_intent_authentication_failure"},
            "latest_charge": null
        }))
        .is_failed_async_payment());
        assert!(intent(serde_json::json!({
            "id": "pi_1",
            "status": "requires_payment_method",
            "latest_charge": {
                "id": "ch_1",
                "status": "failed",
                "refunded": false,
                "amount_refunded": 0,
                "disputed": false,
                "payment_intent": "pi_1"
            }
        }))
        .is_failed_async_payment());
        assert!(!intent(serde_json::json!({
            "id": "pi_1",
            "status": "requires_payment_method",
            "latest_charge": {
                "id": "ch_1",
                "status": "pending",
                "refunded": false,
                "amount_refunded": 0,
                "disputed": false,
                "payment_intent": "pi_1"
            }
        }))
        .is_failed_async_payment());
    }

    #[test]
    fn checkout_session_deserializes_status_and_payment_status() {
        let complete_async: CheckoutSession = serde_json::from_value(serde_json::json!({
            "id": "cs_1",
            "status": "complete",
            "payment_status": "unpaid"
        }))
        .unwrap();
        assert_eq!(complete_async.status.as_deref(), Some("complete"));
        assert_eq!(complete_async.payment_status.as_deref(), Some("unpaid"));

        let expired: CheckoutSession = serde_json::from_value(serde_json::json!({
            "id": "cs_2",
            "status": "expired",
            "payment_status": "unpaid"
        }))
        .unwrap();
        assert_eq!(expired.status.as_deref(), Some("expired"));
    }
}
