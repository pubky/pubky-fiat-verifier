//! Processor-API claim probe harness for FV-3 (design §8, claims E1–E19).
//!
//! Fail-closed against live credentials and production API hosts: Stripe probes
//! require `sk_test_` / `rk_test_` keys and PayPal probes require the sandbox
//! host (`api-m.sandbox.paypal.com`) or a loopback test server. Never logs or
//! prints secret values.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use serde::Serialize;
use time::OffsetDateTime;

use crate::gate::{
    GateResults, ALLOWED_PAYPAL_ORDER_TTL_SECONDS, CANDIDATE_CAPTURE_REFUSALS, CAPTURE_READ_SETTLE,
    DEFAULT_PAYPAL_ORDER_TTL_SECONDS, DEFINITIVE_CAPTURE_REFUSALS, PAYPAL_APPROVAL_WINDOW,
};
use crate::paypal::{classify_capture_error, Order as PaypalOrder, PaypalError, PaypalProcessor};
use crate::stripe::{StripeError, StripeProcessor};

const PAYPAL_REQUEST_ID_RETENTION: Duration = Duration::from_secs(6 * 3600);
const PAYPAL_AUTO_CAPTURE_INSTRUCTION: &str = "ORDER_COMPLETE_ON_PAYMENT_APPROVAL";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeProcessor {
    Stripe,
    Paypal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimMode {
    Automated,
    CiteOnly,
    InteractiveOrTimed,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct ClaimSpec {
    pub id: &'static str,
    pub processor: ProbeProcessor,
    pub mode: ClaimMode,
    pub gate_field: Option<&'static str>,
    pub summary: &'static str,
    pub source: &'static str,
}

/// Complete catalog of processor-API claims cited in design §8.
pub const CLAIM_CATALOG: &[ClaimSpec] = &[
    ClaimSpec {
        id: "E1",
        processor: ProbeProcessor::Stripe,
        mode: ClaimMode::Automated,
        gate_field: None,
        summary: "Stripe expires only an open Checkout Session and errors on expired/complete sessions",
        source: "https://docs.stripe.com/api/checkout/sessions/expire",
    },
    ClaimSpec {
        id: "E2",
        processor: ProbeProcessor::Stripe,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: None,
        summary: "Checkout Session status open/complete/expired and PaymentIntent cannot be merchant-canceled",
        source: "https://docs.stripe.com/api/checkout/sessions/object",
    },
    ClaimSpec {
        id: "E3",
        processor: ProbeProcessor::Stripe,
        mode: ClaimMode::CiteOnly,
        gate_field: None,
        summary: "Stripe Checkout Session list cannot filter by client_reference_id",
        source: "https://docs.stripe.com/api/checkout/sessions/list",
    },
    ClaimSpec {
        id: "E4",
        processor: ProbeProcessor::Stripe,
        mode: ClaimMode::Automated,
        gate_field: None,
        summary: "Sessions created without payment_method_types offer dynamic Dashboard payment methods",
        source: "https://docs.stripe.com/payments/payment-methods/dynamic-payment-methods",
    },
    ClaimSpec {
        id: "E5",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::CiteOnly,
        gate_field: None,
        summary: "PayPal Orders v2 has no cancel or void endpoint",
        source: "https://developer.paypal.com/docs/api/orders/v2/",
    },
    ClaimSpec {
        id: "E6",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: None,
        summary: "PayPal redirect window (3/24/48/72 h account setting) plus 3 h approval/capture window",
        source: "https://developer.paypal.com/api/rest/integration/orders-api/api-use-cases/standard",
    },
    ClaimSpec {
        id: "E7",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: None,
        summary: "Expired never-approved PayPal order answers 404 RESOURCE_NOT_FOUND / INVALID_RESOURCE_ID",
        source: "https://developer.paypal.com/api/rest/reference/orders/v2/errors/",
    },
    ClaimSpec {
        id: "E8",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::Automated,
        gate_field: Some("paypal_auto_capture"),
        summary: "ORDER_COMPLETE_ON_PAYMENT_APPROVAL behavior on paypal source (create acceptance and post-approval state)",
        source: "https://developer.paypal.com/api/orders/v2/definitions/processing_instruction",
    },
    ClaimSpec {
        id: "E9",
        processor: ProbeProcessor::Stripe,
        mode: ClaimMode::Automated,
        gate_field: None,
        summary: "Stripe and PayPal idempotent request replay, mismatch refusal, and concurrent conflict behavior",
        source: "https://docs.stripe.com/api/idempotent_requests",
    },
    ClaimSpec {
        id: "E10",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: Some("decline_final"),
        summary: "DECLINED or FAILED PayPal capture is never counted completed and never later becomes COMPLETED",
        source: "https://developer.paypal.com/docs/api/orders/v2/",
    },
    ClaimSpec {
        id: "E11",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: None,
        summary: "After a refused capture (e.g. ORDER_NOT_APPROVED, INSTRUMENT_DECLINED), buyer can re-approve the order",
        source: "https://developer.paypal.com/api/rest/integration/orders-api/troubleshooting",
    },
    ClaimSpec {
        id: "E12",
        processor: ProbeProcessor::Stripe,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: None,
        summary: "Failed Stripe delayed payment keeps session complete+unpaid with canceled or errored PaymentIntent",
        source: "https://docs.stripe.com/payments/paymentintents/lifecycle",
    },
    ClaimSpec {
        id: "E13",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::Automated,
        gate_field: None,
        summary: "PayPal capture error names and confirmation of which names create no capture",
        source: "https://developer.paypal.com/api/rest/reference/orders/v2/errors/",
    },
    ClaimSpec {
        id: "E14",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: Some("completed_order_readable"),
        summary: "Completed and PENDING-capture PayPal orders remain readable after their window",
        source: "https://developer.paypal.com/docs/api/orders/v2/",
    },
    ClaimSpec {
        id: "E15",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: Some("decline_final"),
        summary: "PENDING PayPal capture ends COMPLETED, DECLINED, or FAILED and declined/failed stays final",
        source: "https://developer.paypal.com/docs/api/orders/v2/",
    },
    ClaimSpec {
        id: "E16",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::Automated,
        gate_field: None,
        summary: "PayPal retains PayPal-Request-Id for 6 h and allows one capture per intent=CAPTURE order (ORDER_ALREADY_CAPTURED)",
        source: "https://developer.paypal.com/sdk/orders/v2/orders-capture",
    },
    ClaimSpec {
        id: "E17",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::Automated,
        gate_field: Some("terminal_rule_enabled"),
        summary: "Order read shows capture within CAPTURE_READ_SETTLE (1 h; worst observed lag must stay <= 5 min)",
        source: "https://developer.paypal.com/docs/api/orders/v2/",
    },
    ClaimSpec {
        id: "E18",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: None,
        summary: "CHECKOUT.ORDER.* carries resource.id and PAYMENT.CAPTURE.* carries supplementary_data.related_ids.order_id",
        source: "https://developer.paypal.com/api/rest/webhooks/event-names/",
    },
    ClaimSpec {
        id: "E19",
        processor: ProbeProcessor::Paypal,
        mode: ClaimMode::InteractiveOrTimed,
        gate_field: Some("redelivery_horizon"),
        summary: "PayPal webhook redelivery stops within WEBHOOK_REDELIVERY_HORIZON (7 days)",
        source: "https://developer.paypal.com/api/rest/webhooks/rest/",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Passed,
    Cited,
    Skipped,
    Failed,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProbeOutcome {
    pub claim: &'static str,
    pub processor: ProbeProcessor,
    pub status: ProbeStatus,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProbeReport {
    pub compiled_gate_defaults: GateSummary,
    pub outcomes: Vec<ProbeOutcome>,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct GateSummary {
    pub paypal_auto_capture: bool,
    pub decline_final: bool,
    pub completed_order_readable: bool,
    pub terminal_rule_enabled: bool,
    pub redelivery_horizon: bool,
}

impl From<GateResults> for GateSummary {
    fn from(g: GateResults) -> Self {
        Self {
            paypal_auto_capture: g.paypal_auto_capture,
            decline_final: g.decline_final,
            completed_order_readable: g.completed_order_readable,
            terminal_rule_enabled: g.terminal_rule_enabled,
            redelivery_horizon: g.redelivery_horizon,
        }
    }
}

impl ProbeReport {
    pub fn has_failures(&self) -> bool {
        self.outcomes
            .iter()
            .any(|o| o.status == ProbeStatus::Failed)
    }
}

fn is_loopback_http(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    parsed.scheme() == "http"
        && matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
}

/// Fail-closed validation for Stripe probe targets: refuses live keys and
/// unfamiliar API bases.
pub fn validate_stripe_probe_target(secret_key: &str, api_base: &str) -> Result<(), String> {
    if !(secret_key.starts_with("sk_test_") || secret_key.starts_with("rk_test_")) {
        return Err(
            "refusing Stripe probe: STRIPE_SECRET_KEY must be a test-mode key (sk_test_* or rk_test_*)"
                .to_owned(),
        );
    }
    let normalized = api_base.trim_end_matches('/');
    if normalized != "https://api.stripe.com" && !is_loopback_http(normalized) {
        return Err(format!(
            "refusing Stripe probe: api_base '{normalized}' is neither https://api.stripe.com nor a loopback mock"
        ));
    }
    Ok(())
}

/// Fail-closed validation for PayPal probe targets: refuses live PayPal hosts.
pub fn validate_paypal_probe_target(api_base: &str) -> Result<(), String> {
    let normalized = api_base.trim_end_matches('/');
    if normalized != "https://api-m.sandbox.paypal.com" && !is_loopback_http(normalized) {
        return Err(format!(
            "refusing PayPal probe: api_base '{normalized}' is neither https://api-m.sandbox.paypal.com nor a loopback mock"
        ));
    }
    Ok(())
}

/// Optional pre-existing test-mode/sandbox artifacts supplied by an operator
/// (or a mock test harness) for interactive/timed probes.
#[derive(Clone, Debug, Default)]
pub struct StripeProbeOptions {
    pub complete_session_id: Option<String>,
    pub failed_async_session_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct PaypalProbeOptions {
    /// Already-approved order id created WITH `ORDER_COMPLETE_ON_PAYMENT_APPROVAL`
    /// for E8 post-approval observation.
    pub approved_instructed_order_id: Option<String>,
    /// Optional RFC3339 approval timestamp for `approved_instructed_order_id`
    /// used alongside PayPal's `update_time` / `create_time` to ensure a full
    /// `CAPTURE_READ_SETTLE` window has elapsed before concluding `paypal_auto_capture=false`.
    pub approved_instructed_at: Option<OffsetDateTime>,
    /// Already-approved order id for E16/E17 probes (in sandbox, approved via
    /// the buyer redirect URL; in mock tests, approved programmatically).
    pub approved_order_id: Option<String>,
    /// Expired never-approved order id for E7.
    pub expired_order_id: Option<String>,
    /// Already-completed (or PENDING-capture) order id past its window for E14.
    pub completed_order_id: Option<String>,
    /// Optional PayPal order redirect TTL seconds used to check E14's elapsed
    /// window (`ttl + PAYPAL_APPROVAL_WINDOW`). Defaults to
    /// `FIAT_PAYPAL_ORDER_TTL_SECONDS` when set, else `DEFAULT_PAYPAL_ORDER_TTL_SECONDS`.
    /// Must be one of `ALLOWED_PAYPAL_ORDER_TTL_SECONDS`.
    pub order_ttl_seconds: Option<u64>,
    /// Pre-captured order id whose `PayPal-Request-Id` retention (>= 6 h) is
    /// replayed for E16.
    pub retention_order_id: Option<String>,
    /// `PayPal-Request-Id` originally sent when capturing `retention_order_id`.
    pub retention_request_id: Option<String>,
    /// Capture id originally returned for `retention_order_id` / `retention_request_id`.
    pub retention_expected_capture_id: Option<String>,
    /// Timestamp when `retention_order_id` was originally captured.
    pub retention_captured_at: Option<OffsetDateTime>,
    /// Optional wall-clock override for deterministic tests (defaults to UTC now).
    pub now: Option<OffsetDateTime>,
    /// Number of immediate read iterations for E17 capture-read settle lag.
    pub settle_probe_reads: usize,
}

/// Reads `FIAT_PAYPAL_ORDER_TTL_SECONDS` matching `Config`'s semantics:
/// returns `Ok(None)` ONLY when the variable is absent (`VarError::NotPresent`),
/// `Ok(Some(value))` for every supplied value (including empty/blank strings so
/// callers reject them rather than silently falling back), and `Err(...)` for
/// non-UTF-8 values.
pub fn read_paypal_order_ttl_env() -> Result<Option<String>, String> {
    match std::env::var("FIAT_PAYPAL_ORDER_TTL_SECONDS") {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("invalid FIAT_PAYPAL_ORDER_TTL_SECONDS value: not valid UTF-8".to_owned())
        }
    }
}

/// Validates a PayPal order redirect TTL against the verifier's allowed
/// account settings (`ALLOWED_PAYPAL_ORDER_TTL_SECONDS`: 3h, 24h, 48h, or 72h)
/// and converts it cleanly to `i64` with zero overflow.
pub fn validate_paypal_order_ttl_seconds(seconds: u64) -> Result<i64, String> {
    if !ALLOWED_PAYPAL_ORDER_TTL_SECONDS.contains(&seconds) {
        return Err(format!(
            "invalid PayPal order TTL {seconds}s: must be one of 10800 (3h), 86400 (24h), 172800 (48h), or 259200 (72h)"
        ));
    }
    i64::try_from(seconds).map_err(|_| format!("invalid PayPal order TTL {seconds}s: too large"))
}

/// Resolves the effective PayPal order redirect TTL for E14:
/// explicit CLI/option override -> `FIAT_PAYPAL_ORDER_TTL_SECONDS` env ->
/// `DEFAULT_PAYPAL_ORDER_TTL_SECONDS` (only when absent), validating against
/// `ALLOWED_PAYPAL_ORDER_TTL_SECONDS`. Blank/whitespace env values fail just
/// like `Config::from_env`.
pub fn resolve_paypal_order_ttl_seconds(
    flag_override: Option<u64>,
    env_value: Option<&str>,
) -> Result<i64, String> {
    let raw_secs = match flag_override {
        Some(secs) => secs,
        None => match env_value {
            Some(raw) => raw.trim().parse::<u64>().map_err(|err| {
                format!("invalid FIAT_PAYPAL_ORDER_TTL_SECONDS value {raw:?}: {err}")
            })?,
            None => DEFAULT_PAYPAL_ORDER_TTL_SECONDS,
        },
    };
    validate_paypal_order_ttl_seconds(raw_secs)
}

/// Validates PayPal sample order IDs before sending any HTTP requests:
/// the E8 observation order (`--paypal-approved-instructed-order`) must be
/// reserved for observation and never overlap with E16 capture/replay samples
/// (`--paypal-approved-order`, `--paypal-retention-order`) or `--paypal-expired-order`,
/// and capture/retention/expired samples must not conflict with each other.
pub fn validate_paypal_probe_options(opts: &PaypalProbeOptions) -> Result<(), String> {
    fn norm(opt: &Option<String>) -> Option<&str> {
        opt.as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }
    let inst = norm(&opts.approved_instructed_order_id);
    let approved = norm(&opts.approved_order_id);
    let retention = norm(&opts.retention_order_id);
    let expired = norm(&opts.expired_order_id);
    let completed = norm(&opts.completed_order_id);

    if let (Some(a), Some(b)) = (inst, approved) {
        if a == b {
            return Err(format!(
                "invalid PayPal probe options: --paypal-approved-instructed-order ({a}) must not overlap with --paypal-approved-order (E8 observation sample must not be captured by E16)"
            ));
        }
    }
    if let (Some(a), Some(b)) = (inst, retention) {
        if a == b {
            return Err(format!(
                "invalid PayPal probe options: --paypal-approved-instructed-order ({a}) must not overlap with --paypal-retention-order (E8 observation sample must not be replayed by E16)"
            ));
        }
    }
    if let (Some(a), Some(b)) = (inst, expired) {
        if a == b {
            return Err(format!(
                "invalid PayPal probe options: --paypal-approved-instructed-order ({a}) must not overlap with --paypal-expired-order"
            ));
        }
    }
    if let (Some(a), Some(b)) = (approved, retention) {
        if a == b {
            return Err(format!(
                "invalid PayPal probe options: --paypal-approved-order ({a}) must not overlap with --paypal-retention-order"
            ));
        }
    }
    for (label, other) in [
        ("--paypal-approved-order", approved),
        ("--paypal-retention-order", retention),
        ("--paypal-completed-order", completed),
    ] {
        if let (Some(exp), Some(o)) = (expired, other) {
            if exp == o {
                return Err(format!(
                    "invalid PayPal probe options: --paypal-expired-order ({exp}) must not overlap with {label}"
                ));
            }
        }
    }
    Ok(())
}

/// Matches a genuine Stripe 400 `invalid_request_error` refusal specifically for
/// expiring a non-open Checkout Session (E1). Rejects HTTP 429/401/403/404,
/// `parameter_unknown`, `resource_missing`, parameter validation errors (`param`
/// set), and generic/unrelated 400 errors.
fn is_stripe_expire_refusal(err: &StripeError) -> bool {
    let details = err.error_details();
    if details.status != Some(400)
        || details.err_type.as_deref() != Some("invalid_request_error")
        || details.param.is_some()
    {
        return false;
    }
    if let Some(code) = details.code.as_deref() {
        return matches!(
            code,
            "checkout_session_not_open" | "checkout_session_expired" | "checkout_session_complete"
        );
    }
    details.message.as_deref().is_some_and(|msg| {
        let lower = msg.to_ascii_lowercase();
        lower.contains("session")
            && (lower.contains("open")
                || lower.contains("already expired")
                || lower.contains("already complete")
                || lower.contains("cannot be expired")
                || lower.contains("can only expire"))
            && !lower.contains("unknown parameter")
            && !lower.contains("missing required param")
    })
}

/// Matches a genuine Stripe 400 `invalid_request_error` refusal specifically for
/// canceling a Checkout-owned or already-succeeded PaymentIntent (E2). Rejects
/// HTTP 429/401/403/404, `parameter_unknown`, `resource_missing`, parameter
/// validation errors (`param` set), and generic/unrelated 400 errors.
fn is_stripe_pi_cancel_refusal(err: &StripeError) -> bool {
    let details = err.error_details();
    if details.status != Some(400)
        || details.err_type.as_deref() != Some("invalid_request_error")
        || details.param.is_some()
    {
        return false;
    }
    if let Some(code) = details.code.as_deref() {
        return code == "payment_intent_unexpected_state";
    }
    details.message.as_deref().is_some_and(|msg| {
        let lower = msg.to_ascii_lowercase();
        (lower.contains("paymentintent")
            || lower.contains("payment_intent")
            || lower.contains("payment intent"))
            && lower.contains("cancel")
            && (lower.contains("checkout")
                || lower.contains("cannot")
                || lower.contains("status")
                || lower.contains("succeeded"))
            && !lower.contains("unknown parameter")
            && !lower.contains("missing required param")
    })
}

/// Matches Stripe's 400 `idempotency_error` on mismatched parameters for a reused
/// `Idempotency-Key` (never 429/401/403/404/`lock_timeout`/unrelated 400).
fn is_stripe_idempotency_mismatch(err: &StripeError) -> bool {
    let details = err.error_details();
    details.status == Some(400)
        && details.err_type.as_deref() == Some("idempotency_error")
        && details
            .code
            .as_deref()
            .is_none_or(|code| code.contains("idempotency"))
}

/// Matches Stripe's 409 concurrent `Idempotency-Key` in-progress conflict.
/// Explicitly rejects `lock_timeout` (object lock, not duplicate request key),
/// HTTP 429/401/403, and non-`idempotency_error` 409 responses.
fn is_stripe_idempotency_conflict(err: &StripeError) -> bool {
    let details = err.error_details();
    details.status == Some(409)
        && details.err_type.as_deref() == Some("idempotency_error")
        && details
            .code
            .as_deref()
            .is_none_or(|code| code.contains("idempotency"))
}

/// Matches an explicit PayPal 400/422 refusal specifically targeting
/// `processing_instruction` on order creation. Rejects HTTP 429/401/403/404,
/// unrelated 400/422 errors, and field-less `INVALID_PARAMETER_VALUE` responses.
fn is_paypal_instruction_refusal(err: &PaypalError) -> bool {
    let (Some(status), Some(name), details) = err.error_details() else {
        return false;
    };
    if !matches!(status, 400 | 422) {
        return false;
    }
    if !matches!(name.as_str(), "INVALID_REQUEST" | "UNPROCESSABLE_ENTITY") {
        return false;
    }
    details.iter().any(|detail| {
        let issue_mentions_instruction = detail.issue.as_deref().is_some_and(|issue| {
            issue
                .to_ascii_uppercase()
                .contains("PROCESSING_INSTRUCTION")
        });
        let field_mentions_instruction = detail.field.as_deref().is_some_and(|field| {
            let normalized = field.trim().trim_start_matches('/');
            normalized == "processing_instruction"
                || normalized.ends_with("/processing_instruction")
        });
        let issue_is_param_refusal = detail.issue.as_deref().is_some_and(|issue| {
            matches!(
                issue,
                "INVALID_PARAMETER_VALUE" | "INVALID_PARAMETER_SYNTAX" | "NOT_SUPPORTED"
            )
        });
        issue_mentions_instruction || (field_mentions_instruction && issue_is_param_refusal)
    })
}

/// Matches a PayPal 409/422 concurrent `PayPal-Request-Id` conflict. Explicitly
/// rejects bare `CONFLICT` / `RESOURCE_CONFLICT` responses without a
/// request-key/idempotency detail issue, HTTP 429/401/403/404, and unrelated
/// 4xx errors.
fn is_paypal_idempotency_conflict(err: &PaypalError) -> bool {
    let (Some(status), name, details) = err.error_details() else {
        return false;
    };
    if !matches!(status, 409 | 422) {
        return false;
    }
    let is_idempotency_code = |value: &str| {
        matches!(
            value,
            "DUPLICATE_REQUEST_ID" | "PREVIOUS_REQUEST_IN_PROGRESS" | "IDEMPOTENCY_CONFLICT"
        )
    };
    if name.as_deref().is_some_and(is_idempotency_code) {
        return true;
    }
    matches!(
        name.as_deref(),
        None | Some("CONFLICT" | "RESOURCE_CONFLICT" | "UNPROCESSABLE_ENTITY")
    ) && details
        .iter()
        .any(|detail| detail.issue.as_deref().is_some_and(is_idempotency_code))
}

/// Only earlier unsuccessful attempts (`DECLINED` or `FAILED`) may appear
/// alongside the single expected capture ID. Every other status (`COMPLETED`,
/// `PENDING`, `REFUNDED`, `PARTIALLY_REFUNDED`, `REVERSED`, unknown, or
/// missing) implies another payment occurred or is in flight and fails closed.
fn is_allowed_historical_capture_status(status: Option<&str>) -> bool {
    matches!(status, Some("DECLINED" | "FAILED"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CaptureSnapshot {
    /// Sorted `(capture_id, status)` pairs preserving the ID-to-status link.
    all_captures: Vec<(String, Option<String>)>,
    /// Sorted capture IDs whose status is `COMPLETED`.
    completed_ids: Vec<String>,
    /// Sorted capture IDs whose status is `PENDING`.
    pending_ids: Vec<String>,
}

impl CaptureSnapshot {
    /// Returns every capture whose ID is not `allowed_id` (or every capture
    /// when `allowed_id` is `None`) and whose status is outside the strict
    /// `DECLINED` / `FAILED` allow-list.
    fn disallowed_other_captures(&self, allowed_id: Option<&str>) -> Vec<(String, Option<String>)> {
        self.all_captures
            .iter()
            .filter(|(id, status)| {
                allowed_id != Some(id.as_str())
                    && !is_allowed_historical_capture_status(status.as_deref())
            })
            .cloned()
            .collect()
    }
}

/// Captures exact `(id, status)` pairs along with `COMPLETED` and `PENDING`
/// capture IDs so replay comparisons never lose the link between capture ID and
/// payment state and never overlook another capture outside `DECLINED`/`FAILED`.
fn capture_snapshot(order: &PaypalOrder) -> CaptureSnapshot {
    let mut all_captures: Vec<(String, Option<String>)> = order
        .all_captures()
        .map(|c| (c.id.clone(), c.status.clone()))
        .collect();
    all_captures.sort();
    let mut completed_ids: Vec<String> = order
        .all_captures()
        .filter(|c| c.status.as_deref() == Some("COMPLETED"))
        .map(|c| c.id.clone())
        .collect();
    completed_ids.sort();
    let mut pending_ids: Vec<String> = order
        .all_captures()
        .filter(|c| c.status.as_deref() == Some("PENDING"))
        .map(|c| c.id.clone())
        .collect();
    pending_ids.sort();
    CaptureSnapshot {
        all_captures,
        completed_ids,
        pending_ids,
    }
}

/// Checks whether an immediate same-`PayPal-Request-Id` capture replay matches
/// the initial capture snapshot. PayPal's idempotency contract returns the
/// latest status on retry, so the sole newly created `expected_cap_id` must be
/// `COMPLETED` or `PENDING` and may transition `PENDING -> COMPLETED` without
/// creating or swapping capture IDs. Only earlier `DECLINED` or `FAILED`
/// attempts may appear alongside `expected_cap_id`; any other status
/// (`COMPLETED`, `PENDING`, `REFUNDED`, `PARTIALLY_REFUNDED`, `REVERSED`,
/// unknown, or missing) on any other capture, any added/removed capture ID,
/// `COMPLETED` regression, or status change on another capture fails closed.
fn immediate_replay_captures_match(
    captured: &CaptureSnapshot,
    replayed: &CaptureSnapshot,
    expected_cap_id: &str,
) -> bool {
    if captured.all_captures.len() != replayed.all_captures.len() {
        return false;
    }
    if !captured
        .disallowed_other_captures(Some(expected_cap_id))
        .is_empty()
        || !replayed
            .disallowed_other_captures(Some(expected_cap_id))
            .is_empty()
    {
        return false;
    }
    let expected_captured_count = captured
        .all_captures
        .iter()
        .filter(|(id, _)| id == expected_cap_id)
        .count();
    let expected_replayed_count = replayed
        .all_captures
        .iter()
        .filter(|(id, _)| id == expected_cap_id)
        .count();
    if expected_captured_count != 1 || expected_replayed_count != 1 {
        return false;
    }
    let per_capture_ok = captured
        .all_captures
        .iter()
        .zip(replayed.all_captures.iter())
        .all(|((cap_id, cap_status), (rep_id, rep_status))| {
            if cap_id != rep_id {
                return false;
            }
            if cap_id == expected_cap_id {
                matches!(
                    (cap_status.as_deref(), rep_status.as_deref()),
                    (Some("COMPLETED"), Some("COMPLETED"))
                        | (Some("PENDING"), Some("PENDING" | "COMPLETED"))
                )
            } else {
                is_allowed_historical_capture_status(cap_status.as_deref())
                    && cap_status == rep_status
            }
        });
    if !per_capture_ok {
        return false;
    }
    let completed_only_expected = |snap: &CaptureSnapshot| {
        snap.completed_ids.len() <= 1
            && (snap.completed_ids.is_empty() || snap.completed_ids.as_slice() == [expected_cap_id])
    };
    let pending_only_expected = |snap: &CaptureSnapshot| {
        snap.pending_ids.len() <= 1
            && (snap.pending_ids.is_empty() || snap.pending_ids.as_slice() == [expected_cap_id])
    };
    let completed_consistent = if captured.completed_ids.is_empty() {
        replayed.completed_ids.is_empty() || replayed.completed_ids.as_slice() == [expected_cap_id]
    } else {
        replayed.completed_ids == captured.completed_ids
    };
    completed_only_expected(captured)
        && completed_only_expected(replayed)
        && pending_only_expected(captured)
        && pending_only_expected(replayed)
        && completed_consistent
}

/// Checks an intervening order read observed while polling E17 between initial
/// capture and immediate replay. Allows stale reads that omit `expected_cap_id`
/// while containing only pre-existing `DECLINED` / `FAILED` captures from
/// `prior_capture_ids`, and fails closed on wrong order ID, duplicate
/// `expected_cap_id`, any capture outside `DECLINED` / `FAILED`, any brand-new
/// `DECLINED` / `FAILED` capture ID not in `prior_capture_ids`, or an
/// unexpected status (including `COMPLETED -> PENDING` oscillation).
fn check_intervening_order_read(
    phase: &str,
    read: &PaypalOrder,
    approved_id: &str,
    expected_cap_id: &str,
    prior_capture_ids: &HashSet<String>,
    captured_expected_status: Option<&str>,
    saw_expected_completed: &mut bool,
) -> Result<(), String> {
    if read.id != approved_id {
        return Err(format!(
            "{phase} returned wrong order id {} (expected {approved_id})",
            read.id
        ));
    }
    check_order_read_capture_intent(phase, approved_id, read)?;
    if let Some(blank) = read.all_captures().find(|c| c.id.trim().is_empty()) {
        return Err(format!(
            "{phase} of {approved_id} contains a capture with blank id={:?}",
            blank.id
        ));
    }
    let has_expected_cap = read.capture_by_id(expected_cap_id).is_some();
    if !has_expected_cap && read.status.as_deref() != Some("APPROVED") {
        return Err(format!(
            "{phase} of order {approved_id} before capture {expected_cap_id} appeared returned status={:?} (expected APPROVED)",
            read.status
        ));
    }
    if has_expected_cap && read.status.as_deref() != Some("COMPLETED") {
        return Err(format!(
            "{phase} of order {approved_id} with capture {expected_cap_id} returned status={:?} (expected COMPLETED)",
            read.status
        ));
    }
    check_order_status_for_active_captures(phase, approved_id, read)?;
    let read_snap = capture_snapshot(read);
    let disallowed = read_snap.disallowed_other_captures(Some(expected_cap_id));
    if !disallowed.is_empty() {
        return Err(format!(
            "{phase} of {approved_id} showed disallowed non-DECLINED/FAILED capture(s) besides {expected_cap_id}: {disallowed:?} (all_captures={:?})",
            read_snap.all_captures
        ));
    }
    let unexpected_new_historical: Vec<(String, Option<String>)> = read_snap
        .all_captures
        .iter()
        .filter(|(id, _)| id != expected_cap_id && !prior_capture_ids.contains(id))
        .cloned()
        .collect();
    if !unexpected_new_historical.is_empty() {
        return Err(format!(
            "{phase} of {approved_id} showed unexpected new capture(s) not present before capture: {unexpected_new_historical:?} (all_captures={:?})",
            read_snap.all_captures
        ));
    }
    let expected_entries: Vec<Option<&str>> = read
        .all_captures()
        .filter(|c| c.id == expected_cap_id)
        .map(|c| c.status.as_deref())
        .collect();
    if expected_entries.len() > 1 {
        return Err(format!(
            "{phase} of {approved_id} returned {} entries for expected capture {expected_cap_id} (all_captures={:?})",
            expected_entries.len(),
            read_snap.all_captures
        ));
    }
    if let Some(&observed_status) = expected_entries.first() {
        let status_allowed = if *saw_expected_completed {
            observed_status == Some("COMPLETED")
        } else {
            matches!(
                (captured_expected_status, observed_status),
                (Some("COMPLETED"), Some("COMPLETED"))
                    | (Some("PENDING"), Some("PENDING" | "COMPLETED"))
            )
        };
        if !status_allowed {
            return Err(format!(
                "{phase} of {approved_id} showed unexpected status {observed_status:?} for expected capture {expected_cap_id} (captured={captured_expected_status:?}, saw_completed={})",
                *saw_expected_completed
            ));
        }
        if observed_status == Some("COMPLETED") {
            *saw_expected_completed = true;
        }
    }
    Ok(())
}

/// Enforces PayPal Orders v2 status consistency across E8, E14, E16, and E17:
/// whenever an order contains a `COMPLETED` or `PENDING` capture, its own
/// `order.status` must be `COMPLETED` (never `VOIDED`, `PAYER_ACTION_REQUIRED`,
/// `APPROVED`, `CREATED`, or missing).
fn check_order_status_for_active_captures(
    phase: &str,
    expected_id: &str,
    order: &PaypalOrder,
) -> Result<(), String> {
    let has_completed_or_pending =
        order.completed_capture().is_some() || order.pending_capture().is_some();
    if has_completed_or_pending && order.status.as_deref() != Some("COMPLETED") {
        return Err(format!(
            "{phase} of order {expected_id} has COMPLETED/PENDING capture(s) with contradictory order status={:?} (expected COMPLETED)",
            order.status
        ));
    }
    Ok(())
}

/// Maximum allowed forward clock skew between PayPal's processor clock and the
/// local probe clock when validating RFC 3339 processor timestamps
/// (`create_time`, `update_time`). Tolerates modest NTP drift against real
/// PayPal sandbox servers while failing closed on future / fabricated evidence.
pub(crate) const MAX_PROCESSOR_TIMESTAMP_SKEW: time::Duration = time::Duration::seconds(60);

fn check_processor_timestamp_not_future(
    phase: &str,
    subject: &str,
    field: &str,
    ts: OffsetDateTime,
    observed_at: OffsetDateTime,
) -> Result<(), String> {
    let max_allowed = observed_at + MAX_PROCESSOR_TIMESTAMP_SKEW;
    if ts > max_allowed {
        return Err(format!(
            "{phase} of {subject} has future {field} ({}) exceeding observation time ({} + {}s skew)",
            format_rfc3339_instant(ts),
            format_rfc3339_instant(observed_at),
            MAX_PROCESSOR_TIMESTAMP_SKEW.whole_seconds(),
        ));
    }
    Ok(())
}

/// Requires `order.intent == Some("CAPTURE")` on `GET /v2/checkout/orders/{id}`
/// reads where PayPal Orders v2 always returns the order intent.
fn check_order_read_capture_intent(
    phase: &str,
    expected_id: &str,
    order: &PaypalOrder,
) -> Result<(), String> {
    if order.intent.as_deref() != Some("CAPTURE") {
        return Err(format!(
            "{phase} of order {expected_id} returned intent={:?} (expected CAPTURE)",
            order.intent
        ));
    }
    Ok(())
}

/// Rejects any non-`CAPTURE` `intent` when present on a
/// `POST /v2/checkout/orders/{id}/capture` response (PayPal's Orders v2
/// capture response may omit `intent` even with `Prefer: return=representation`,
/// while surrounding `GET` reads require `intent == Some("CAPTURE")`).
fn check_capture_response_intent(
    phase: &str,
    expected_id: &str,
    order: &PaypalOrder,
) -> Result<(), String> {
    if order.intent.as_deref().is_some_and(|i| i != "CAPTURE") {
        return Err(format!(
            "{phase} of order {expected_id} returned intent={:?} (expected CAPTURE)",
            order.intent
        ));
    }
    Ok(())
}

fn is_settled_capture_status(status: &str) -> bool {
    matches!(
        status,
        "COMPLETED" | "REFUNDED" | "PARTIALLY_REFUNDED" | "REVERSED" | "DECLINED" | "FAILED"
    )
}

fn is_post_completion_capture_status(status: &str) -> bool {
    matches!(
        status,
        "COMPLETED" | "REFUNDED" | "PARTIALLY_REFUNDED" | "REVERSED"
    )
}

#[derive(Clone, Debug)]
struct ObservedSettlementTime {
    ts: OffsetDateTime,
    status: String,
    source_phase: String,
    seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingFloorKind {
    /// Capture timestamp (`update_time` or `create_time`) observed directly on
    /// a response where `expected_cap_id` appeared as `PENDING` (for
    /// `expected_cap_id`'s own `create_time`, only on entries whose status was
    /// `PENDING`).
    Pending,
    /// `create_time` of a capture (`expected_cap_id` or a capture seen
    /// alongside `PENDING` `expected_cap_id`) that was observed only on
    /// non-`PENDING` responses.
    NonPendingCreateTime,
    /// `order.create_time` observed on a response where `expected_cap_id`
    /// appeared as `PENDING`.
    OrderCreateTime,
    /// Prior capture `update_time` from `"pre-capture read"`.
    PreCaptureCapture,
    /// `order.update_time` from `"pre-capture read"`.
    PreCaptureOrderUpdateTime,
    /// `order.create_time` from `"pre-capture read"`.
    PreCaptureOrderCreateTime,
}

impl PendingFloorKind {
    fn tie_break_rank(self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::NonPendingCreateTime => 1,
            Self::OrderCreateTime => 2,
            Self::PreCaptureCapture => 3,
            Self::PreCaptureOrderUpdateTime => 4,
            Self::PreCaptureOrderCreateTime => 5,
        }
    }
}

#[derive(Clone, Debug)]
struct ObservedPendingTime {
    ts: OffsetDateTime,
    source_phase: String,
    seq: u64,
    trigger_seq: u64,
    trigger_phase: String,
    kind: PendingFloorKind,
}

#[derive(Clone, Debug, Default)]
struct PendingClockCaptureState {
    /// Parseable, non-future `create_time` candidates observed for this capture
    /// across all reads, mapping `ts -> (earliest_seq, source_phase)`.
    create_time_candidates: BTreeMap<OffsetDateTime, (u64, String)>,
    /// Parseable, non-future `create_time` candidates observed for this capture
    /// on responses where `expected_cap_id` appeared as `PENDING` (and for
    /// `expected_cap_id` itself, only on entries whose status was `PENDING`),
    /// mapping `ts -> (earliest_seq, source_phase)`.
    pending_ct_candidates: BTreeMap<OffsetDateTime, (u64, String)>,
    /// Parseable, non-future `update_time` candidates observed for this capture
    /// across all reads (used to enforce `create_time <= update_time`
    /// symmetrically across arrival orders).
    update_time_candidates: BTreeSet<OffsetDateTime>,
    /// Parseable, non-future `update_time` candidates observed for this capture
    /// on responses where `expected_cap_id` appeared as `PENDING`, mapping
    /// `ts -> (earliest_seq, source_phase)`.
    pending_ut_candidates: BTreeMap<OffsetDateTime, (u64, String)>,
    /// Whether this capture was ever observed in an active (`COMPLETED` or
    /// `PENDING`) or post-capture (`REFUNDED`, `PARTIALLY_REFUNDED`, or
    /// `REVERSED`) status on any read.
    ever_active_or_post_capture: bool,
    /// Non-future `order.update_time` values observed on any read where this
    /// capture appeared in an active (`COMPLETED` or `PENDING`) status.
    active_order_uts: BTreeSet<OffsetDateTime>,
    /// Non-future `order.update_time` values observed on any read where this
    /// capture appeared in a post-capture (`REFUNDED`, `PARTIALLY_REFUNDED`,
    /// or `REVERSED`) status.
    post_capture_order_uts: BTreeSet<OffsetDateTime>,
    /// Non-future `order.update_time` values observed on any read that
    /// contained this capture in any status.
    any_status_order_uts: BTreeSet<OffsetDateTime>,
}

/// Tracks order-independent pending-vs-settlement timestamps for
/// `expected_cap_id` across all responses for an immediate capture order:
/// - Latest validated `order.update_time` and snapshot timestamps observed on
///   any response where `expected_cap_id` appeared as `PENDING` (with the
///   response phase and observation sequence that supplied each timestamp);
/// - All non-blank capture IDs seen alongside `PENDING` `expected_cap_id`,
///   stored in sorted order (`BTreeSet`) alongside per-capture non-future
///   candidate `create_time` / `update_time` sets and applicable order
///   timestamp bounds so every individually valid candidate is filtered
///   identically across all arrival orders (including cross-read `create_time`
///   contradictions, duplicated entries, partial retroactive pruning, and
///   status transitions such as `PENDING -> DECLINED`);
/// - Earliest individually validated settlement timestamps (`capture.update_time`
///   and `order.update_time`, along with the settled status and source response
///   phase) observed for `expected_cap_id` in any settled status (`COMPLETED`,
///   `REFUNDED`, `PARTIALLY_REFUNDED`, `REVERSED`, `DECLINED`, `FAILED`), so a
///   later response supplying a `PENDING` timestamp strictly after an
///   already-observed settlement is rejected with accurate source attribution
///   while older or equal `PENDING` snapshots remain allowed.
#[derive(Clone, Debug, Default)]
struct PendingSettlementClock {
    next_seq: u64,
    known_order_ct: Option<OffsetDateTime>,
    /// Earliest `(seq, phase)` where `expected_cap_id` appeared as `PENDING`.
    first_pending_trigger: Option<(u64, String)>,
    /// Pre-capture prior capture `update_time` baseline and source phase.
    pre_capture_cap_ut: Option<(OffsetDateTime, &'static str)>,
    /// Pre-capture `order.update_time` baseline and source phase.
    pre_capture_order_ut: Option<(OffsetDateTime, &'static str)>,
    /// Pre-capture `order.create_time` baseline and source phase.
    pre_capture_order_ct: Option<(OffsetDateTime, &'static str)>,
    /// Validated `order.create_time` values observed on responses where
    /// `expected_cap_id` appeared as `PENDING`, mapping `ts -> (earliest_seq, phase)`.
    pending_order_cts: BTreeMap<OffsetDateTime, (u64, String)>,
    pending_order_uts: BTreeMap<OffsetDateTime, (u64, String)>,
    /// Capture IDs seen alongside `PENDING` `expected_cap_id`, mapping
    /// `cap_id -> (first_pending_seq, first_pending_phase)` in sorted ID order.
    pending_seen_capture_ids: BTreeMap<String, (u64, String)>,
    captures: BTreeMap<String, PendingClockCaptureState>,
    /// Non-future `capture.update_time` values observed for `expected_cap_id`
    /// in any settled status, mapping `ts -> earliest ObservedSettlementTime`.
    settled_cap_uts: BTreeMap<OffsetDateTime, ObservedSettlementTime>,
    /// Non-future `order.update_time` values observed on responses where
    /// `expected_cap_id` appeared in any settled status, mapping
    /// `ts -> earliest ObservedSettlementTime`.
    settled_order_uts: BTreeMap<OffsetDateTime, ObservedSettlementTime>,
    /// Non-future `create_time` values observed directly on `expected_cap_id`
    /// in any post-completion status (`COMPLETED`, `REFUNDED`,
    /// `PARTIALLY_REFUNDED`, `REVERSED`), mapping `ts -> (earliest_seq, phase)`.
    expected_post_completion_cts: BTreeMap<OffsetDateTime, (u64, String)>,
    saw_expected_post_completion: bool,
}

impl PendingSettlementClock {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn update_latest_pending(
        slot: &mut Option<ObservedPendingTime>,
        candidate: ObservedPendingTime,
    ) {
        let replace = match slot {
            None => true,
            Some(prev) => {
                candidate.ts > prev.ts
                    || (candidate.ts == prev.ts
                        && (candidate.kind.tie_break_rank(), candidate.seq)
                            < (prev.kind.tie_break_rank(), prev.seq))
            }
        };
        if replace {
            *slot = Some(candidate);
        }
    }

    fn record_capture_metadata(
        &mut self,
        phase: &str,
        order: &PaypalOrder,
        expected_cap_id: Option<&str>,
        validated_order_ct: Option<OffsetDateTime>,
        cap_report: &CaptureTimestampReport,
        record_pending_snapshot: bool,
    ) {
        if let Some(oct) = validated_order_ct {
            self.known_order_ct = Some(self.known_order_ct.map_or(oct, |prev| prev.max(oct)));
        }
        let mut caps_by_id: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
        for cap in order.all_captures() {
            if cap.id.trim().is_empty() {
                continue;
            }
            let entry = caps_by_id.entry(cap.id.as_str()).or_insert((false, false));
            match cap.status.as_deref() {
                Some("COMPLETED" | "PENDING") => entry.0 = true,
                Some("REFUNDED" | "PARTIALLY_REFUNDED" | "REVERSED") => entry.1 = true,
                _ => {}
            }
        }
        for (cap_id, (has_active, has_post_capture)) in caps_by_id {
            let state = self.captures.entry(cap_id.to_owned()).or_default();
            if has_active || has_post_capture {
                state.ever_active_or_post_capture = true;
            }
            if let Some(order_ut) = cap_report.non_future_order_ut {
                if has_active {
                    state.active_order_uts.insert(order_ut);
                }
                if has_post_capture {
                    state.post_capture_order_uts.insert(order_ut);
                }
                state.any_status_order_uts.insert(order_ut);
            }
        }
        let next_seq = &mut self.next_seq;
        let mut alloc_seq = || {
            *next_seq = next_seq.saturating_add(1);
            *next_seq
        };
        for (cap_id, cts) in &cap_report.non_future_create_times_by_id {
            let state = self.captures.entry(cap_id.clone()).or_default();
            let record_sibling_pending_ct =
                record_pending_snapshot && expected_cap_id != Some(cap_id.as_str());
            for &ct in cts {
                state
                    .create_time_candidates
                    .entry(ct)
                    .or_insert_with(|| (alloc_seq(), phase.to_owned()));
                if record_sibling_pending_ct {
                    state
                        .pending_ct_candidates
                        .entry(ct)
                        .or_insert_with(|| (alloc_seq(), phase.to_owned()));
                }
            }
        }
        for (cap_id, uts) in &cap_report.non_future_update_times_by_id {
            let state = self.captures.entry(cap_id.clone()).or_default();
            state.update_time_candidates.extend(uts.iter().copied());
            if record_pending_snapshot {
                for &ut in uts {
                    state
                        .pending_ut_candidates
                        .entry(ut)
                        .or_insert_with(|| (alloc_seq(), phase.to_owned()));
                }
            }
        }
    }

    fn from_pre_capture(
        order: &PaypalOrder,
        validated_order_ct: Option<(OffsetDateTime, &'static str)>,
        validated_order_ut: Option<(OffsetDateTime, &'static str)>,
        prior_cap_ut: Option<(OffsetDateTime, &'static str)>,
        cap_report: &CaptureTimestampReport,
    ) -> Self {
        let mut clock = Self {
            pre_capture_cap_ut: prior_cap_ut,
            pre_capture_order_ut: validated_order_ut,
            pre_capture_order_ct: validated_order_ct,
            ..Self::default()
        };
        clock.record_capture_metadata(
            "pre-capture read",
            order,
            None,
            validated_order_ct.map(|(ts, _)| ts),
            cap_report,
            false,
        );
        clock
    }

    fn max_valid_create_time(&self, cap_id: &str) -> Option<ObservedPendingTime> {
        let state = self.captures.get(cap_id)?;
        let earliest_ge_order_ct = |set: &BTreeSet<OffsetDateTime>| {
            set.iter()
                .copied()
                .find(|&ut| self.known_order_ct.is_none_or(|oct| ut >= oct))
        };
        let earliest_valid_cap_ut = earliest_ge_order_ct(&state.update_time_candidates);
        let earliest_active_order_ut = earliest_ge_order_ct(&state.active_order_uts);
        let earliest_post_capture_order_ut = earliest_ge_order_ct(&state.post_capture_order_uts);
        let earliest_any_status_order_ut = state
            .ever_active_or_post_capture
            .then(|| earliest_ge_order_ct(&state.any_status_order_uts))
            .flatten();
        let upper_bound = [
            earliest_active_order_ut,
            earliest_post_capture_order_ut,
            earliest_any_status_order_ut,
            earliest_valid_cap_ut,
        ]
        .into_iter()
        .flatten()
        .min();
        state
            .create_time_candidates
            .iter()
            .rev()
            .find(|&(&ct, _)| {
                self.known_order_ct.is_none_or(|oct| ct >= oct)
                    && upper_bound.is_none_or(|ub| ct <= ub)
            })
            .map(|(&ts, (seq, source_phase))| {
                if let Some((pending_seq, pending_phase)) = state.pending_ct_candidates.get(&ts) {
                    ObservedPendingTime {
                        ts,
                        source_phase: pending_phase.clone(),
                        seq: *pending_seq,
                        trigger_seq: *pending_seq,
                        trigger_phase: pending_phase.clone(),
                        kind: PendingFloorKind::Pending,
                    }
                } else {
                    ObservedPendingTime {
                        ts,
                        source_phase: source_phase.clone(),
                        seq: *seq,
                        trigger_seq: *seq,
                        trigger_phase: source_phase.clone(),
                        kind: PendingFloorKind::NonPendingCreateTime,
                    }
                }
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_response(
        &mut self,
        phase: &str,
        order: &PaypalOrder,
        expected_cap_id: &str,
        validated_order_ct: Option<OffsetDateTime>,
        validated_order_ut: Option<OffsetDateTime>,
        cap_report: &CaptureTimestampReport,
    ) {
        let expected_has_pending = order
            .all_captures()
            .filter(|c| c.id == expected_cap_id)
            .any(|c| c.status.as_deref() == Some("PENDING"));
        self.record_capture_metadata(
            phase,
            order,
            Some(expected_cap_id),
            validated_order_ct,
            cap_report,
            expected_has_pending,
        );

        if expected_has_pending {
            let pending_seen_seq = self.alloc_seq();
            self.first_pending_trigger
                .get_or_insert_with(|| (pending_seen_seq, phase.to_owned()));
            let non_future_expected_cts = cap_report
                .non_future_create_times_by_id
                .get(expected_cap_id);
            for cap in order.all_captures() {
                if !cap.id.trim().is_empty() {
                    self.pending_seen_capture_ids
                        .entry(cap.id.clone())
                        .or_insert_with(|| (pending_seen_seq, phase.to_owned()));
                }
                if cap.id == expected_cap_id && cap.status.as_deref() == Some("PENDING") {
                    if let Some(ct) = cap.created_at() {
                        if non_future_expected_cts.is_some_and(|set| set.contains(&ct)) {
                            let seq = self.alloc_seq();
                            self.captures
                                .entry(expected_cap_id.to_owned())
                                .or_default()
                                .pending_ct_candidates
                                .entry(ct)
                                .or_insert_with(|| (seq, phase.to_owned()));
                        }
                    }
                }
            }
            if let Some(ut) = validated_order_ut {
                let seq = self.alloc_seq();
                self.pending_order_uts
                    .entry(ut)
                    .or_insert_with(|| (seq, phase.to_owned()));
            }
            if let Some(ct) = validated_order_ct {
                let seq = self.alloc_seq();
                self.pending_order_cts
                    .entry(ct)
                    .or_insert_with(|| (seq, phase.to_owned()));
            }
        }

        let non_future_expected_uts = cap_report
            .non_future_update_times_by_id
            .get(expected_cap_id);
        let non_future_expected_cts = cap_report
            .non_future_create_times_by_id
            .get(expected_cap_id);
        let mut response_settled_status: Option<&str> = None;
        for cap in order.all_captures().filter(|c| c.id == expected_cap_id) {
            let Some(status) = cap.status.as_deref() else {
                continue;
            };
            if !is_settled_capture_status(status) {
                continue;
            }
            response_settled_status.get_or_insert(status);
            if is_post_completion_capture_status(status) {
                self.saw_expected_post_completion = true;
                if let Some(ct) = cap.created_at() {
                    if non_future_expected_cts.is_some_and(|set| set.contains(&ct)) {
                        let seq = self.alloc_seq();
                        self.expected_post_completion_cts
                            .entry(ct)
                            .or_insert_with(|| (seq, phase.to_owned()));
                    }
                }
            }
            if let Some(cap_ut) = cap.updated_at() {
                if non_future_expected_uts.is_some_and(|set| set.contains(&cap_ut)) {
                    let seq = self.alloc_seq();
                    self.settled_cap_uts
                        .entry(cap_ut)
                        .or_insert_with(|| ObservedSettlementTime {
                            ts: cap_ut,
                            status: status.to_owned(),
                            source_phase: phase.to_owned(),
                            seq,
                        });
                }
            }
        }
        if let Some(status) = response_settled_status {
            if let Some(order_ut) = validated_order_ut {
                let seq = self.alloc_seq();
                self.settled_order_uts
                    .entry(order_ut)
                    .or_insert_with(|| ObservedSettlementTime {
                        ts: order_ut,
                        status: status.to_owned(),
                        source_phase: phase.to_owned(),
                        seq,
                    });
            }
        }
    }

    fn evaluate(&self, order_id: &str, expected_cap_id: &str) -> Result<(), String> {
        let latest_pending_order_ut = self
            .pending_order_uts
            .iter()
            .rev()
            .find(|&(&ut, _)| self.known_order_ct.is_none_or(|oct| ut >= oct))
            .map(|(&ts, (seq, source_phase))| ObservedPendingTime {
                ts,
                source_phase: source_phase.clone(),
                seq: *seq,
                trigger_seq: *seq,
                trigger_phase: source_phase.clone(),
                kind: PendingFloorKind::Pending,
            });

        let mut pending_cap_floor: Option<ObservedPendingTime> = None;
        if let Some((trigger_seq, trigger_phase)) = &self.first_pending_trigger {
            for (entry_opt, kind) in [
                (self.pre_capture_cap_ut, PendingFloorKind::PreCaptureCapture),
                (
                    self.pre_capture_order_ut,
                    PendingFloorKind::PreCaptureOrderUpdateTime,
                ),
                (
                    self.pre_capture_order_ct,
                    PendingFloorKind::PreCaptureOrderCreateTime,
                ),
            ] {
                if let Some((ts, source_phase)) =
                    entry_opt.filter(|&(t, _)| self.known_order_ct.is_none_or(|oct| t >= oct))
                {
                    Self::update_latest_pending(
                        &mut pending_cap_floor,
                        ObservedPendingTime {
                            ts,
                            source_phase: source_phase.to_owned(),
                            seq: 0,
                            trigger_seq: *trigger_seq,
                            trigger_phase: trigger_phase.clone(),
                            kind,
                        },
                    );
                }
            }
        }
        if let Some((&ts, (seq, source_phase))) = self
            .pending_order_cts
            .iter()
            .rev()
            .find(|&(&ct, _)| self.known_order_ct.is_none_or(|oct| ct >= oct))
        {
            Self::update_latest_pending(
                &mut pending_cap_floor,
                ObservedPendingTime {
                    ts,
                    source_phase: source_phase.clone(),
                    seq: *seq,
                    trigger_seq: *seq,
                    trigger_phase: source_phase.clone(),
                    kind: PendingFloorKind::OrderCreateTime,
                },
            );
        }
        for state in self.captures.values() {
            if let Some((&ts, (seq, source_phase))) = state
                .pending_ut_candidates
                .iter()
                .rev()
                .find(|&(&ut, _)| self.known_order_ct.is_none_or(|oct| ut >= oct))
            {
                Self::update_latest_pending(
                    &mut pending_cap_floor,
                    ObservedPendingTime {
                        ts,
                        source_phase: source_phase.clone(),
                        seq: *seq,
                        trigger_seq: *seq,
                        trigger_phase: source_phase.clone(),
                        kind: PendingFloorKind::Pending,
                    },
                );
            }
        }
        for (id, (first_pending_seq, first_pending_phase)) in &self.pending_seen_capture_ids {
            if let Some(mut ct) = self.max_valid_create_time(id) {
                if *first_pending_seq > ct.trigger_seq {
                    ct.trigger_seq = *first_pending_seq;
                    ct.trigger_phase = first_pending_phase.clone();
                }
                Self::update_latest_pending(&mut pending_cap_floor, ct);
            }
        }

        fn trigger_phase_for<'a>(
            settled: &'a ObservedSettlementTime,
            pending: &'a ObservedPendingTime,
        ) -> &'a str {
            if settled.seq >= pending.trigger_seq {
                &settled.source_phase
            } else {
                &pending.trigger_phase
            }
        }

        if let Some((_, settled)) = self.settled_cap_uts.iter().next() {
            if let Some(pending_order_ut) = &latest_pending_order_ut {
                if settled.ts < pending_order_ut.ts {
                    let phase = trigger_phase_for(settled, pending_order_ut);
                    return if settled.source_phase == phase {
                        let suffix = if pending_order_ut.source_phase != phase {
                            format!(" from {}", pending_order_ut.source_phase)
                        } else {
                            String::new()
                        };
                        Err(format!(
                            "{phase} of capture {expected_cap_id} on order {order_id} reported {} with update_time ({}) preceding PENDING order update_time ({}){suffix}",
                            settled.status,
                            format_rfc3339_instant(settled.ts),
                            format_rfc3339_instant(pending_order_ut.ts),
                        ))
                    } else {
                        Err(format!(
                            "{phase}: earlier {} reported {} capture {expected_cap_id} on order {order_id} with update_time ({}) preceding PENDING order update_time ({}) from {}",
                            settled.source_phase,
                            settled.status,
                            format_rfc3339_instant(settled.ts),
                            format_rfc3339_instant(pending_order_ut.ts),
                            pending_order_ut.source_phase,
                        ))
                    };
                }
            }
            if let Some(pending_cap_ts) = &pending_cap_floor {
                if settled.ts < pending_cap_ts.ts {
                    let phase = trigger_phase_for(settled, pending_cap_ts);
                    let floor_label = match pending_cap_ts.kind {
                        PendingFloorKind::Pending => {
                            "PENDING snapshot capture update_time/create_time"
                        }
                        PendingFloorKind::NonPendingCreateTime => "capture create_time",
                        PendingFloorKind::OrderCreateTime => "order.create_time",
                        PendingFloorKind::PreCaptureCapture => "pre-capture capture update_time",
                        PendingFloorKind::PreCaptureOrderUpdateTime => {
                            "pre-capture order.update_time"
                        }
                        PendingFloorKind::PreCaptureOrderCreateTime => {
                            "pre-capture order.create_time"
                        }
                    };
                    return if settled.source_phase == phase {
                        let suffix = if pending_cap_ts.source_phase != phase {
                            format!(" from {}", pending_cap_ts.source_phase)
                        } else {
                            String::new()
                        };
                        Err(format!(
                            "{phase} of capture {expected_cap_id} on order {order_id} reported {} with update_time ({}) preceding {floor_label} ({}){suffix}",
                            settled.status,
                            format_rfc3339_instant(settled.ts),
                            format_rfc3339_instant(pending_cap_ts.ts),
                        ))
                    } else {
                        Err(format!(
                            "{phase}: earlier {} reported {} capture {expected_cap_id} on order {order_id} with update_time ({}) preceding {floor_label} ({}) from {}",
                            settled.source_phase,
                            settled.status,
                            format_rfc3339_instant(settled.ts),
                            format_rfc3339_instant(pending_cap_ts.ts),
                            pending_cap_ts.source_phase,
                        ))
                    };
                }
            }
        }

        let effective_pending_cap_ts = if self.saw_expected_post_completion
            && self.pending_seen_capture_ids.contains_key(expected_cap_id)
        {
            let mut best = pending_cap_floor;
            if let Some((&ts, (post_seq, post_phase))) = self
                .expected_post_completion_cts
                .iter()
                .rev()
                .find(|&(&ct, _)| self.known_order_ct.is_none_or(|oct| ct >= oct))
            {
                let mut candidate = if let Some((pending_seq, pending_phase)) = self
                    .captures
                    .get(expected_cap_id)
                    .and_then(|s| s.pending_ct_candidates.get(&ts))
                {
                    ObservedPendingTime {
                        ts,
                        source_phase: pending_phase.clone(),
                        seq: *pending_seq,
                        trigger_seq: *pending_seq,
                        trigger_phase: pending_phase.clone(),
                        kind: PendingFloorKind::Pending,
                    }
                } else {
                    ObservedPendingTime {
                        ts,
                        source_phase: post_phase.clone(),
                        seq: *post_seq,
                        trigger_seq: *post_seq,
                        trigger_phase: post_phase.clone(),
                        kind: PendingFloorKind::NonPendingCreateTime,
                    }
                };
                if let Some((first_pending_seq, first_pending_phase)) =
                    self.pending_seen_capture_ids.get(expected_cap_id)
                {
                    if *first_pending_seq > candidate.trigger_seq {
                        candidate.trigger_seq = *first_pending_seq;
                        candidate.trigger_phase = first_pending_phase.clone();
                    }
                }
                Self::update_latest_pending(&mut best, candidate);
            }
            best
        } else {
            pending_cap_floor
        };

        if let Some((_, settled)) = self.settled_order_uts.iter().next() {
            if let Some(pending_order_ut) = &latest_pending_order_ut {
                if settled.ts < pending_order_ut.ts {
                    let phase = trigger_phase_for(settled, pending_order_ut);
                    return if settled.source_phase == phase {
                        let suffix = if pending_order_ut.source_phase != phase {
                            format!(" from {}", pending_order_ut.source_phase)
                        } else {
                            String::new()
                        };
                        Err(format!(
                            "{phase} of order {order_id} reported {} capture {expected_cap_id} with order update_time ({}) preceding PENDING order update_time ({}){suffix}",
                            settled.status,
                            format_rfc3339_instant(settled.ts),
                            format_rfc3339_instant(pending_order_ut.ts),
                        ))
                    } else {
                        Err(format!(
                            "{phase}: earlier {} reported {} capture {expected_cap_id} on order {order_id} with order update_time ({}) preceding PENDING order update_time ({}) from {}",
                            settled.source_phase,
                            settled.status,
                            format_rfc3339_instant(settled.ts),
                            format_rfc3339_instant(pending_order_ut.ts),
                            pending_order_ut.source_phase,
                        ))
                    };
                }
            }
            if let Some(pending_cap_ts) = &effective_pending_cap_ts {
                if settled.ts < pending_cap_ts.ts {
                    let phase = trigger_phase_for(settled, pending_cap_ts);
                    let floor_label = match pending_cap_ts.kind {
                        PendingFloorKind::Pending => "PENDING capture update_time/create_time",
                        PendingFloorKind::NonPendingCreateTime => "capture create_time",
                        PendingFloorKind::OrderCreateTime => "order.create_time",
                        PendingFloorKind::PreCaptureCapture => "pre-capture capture update_time",
                        PendingFloorKind::PreCaptureOrderUpdateTime => {
                            "pre-capture order.update_time"
                        }
                        PendingFloorKind::PreCaptureOrderCreateTime => {
                            "pre-capture order.create_time"
                        }
                    };
                    return if settled.source_phase == phase {
                        let suffix = if pending_cap_ts.source_phase != phase {
                            format!(" from {}", pending_cap_ts.source_phase)
                        } else {
                            String::new()
                        };
                        Err(format!(
                            "{phase} of order {order_id} reported {} capture {expected_cap_id} with order update_time ({}) preceding {floor_label} ({}){suffix}",
                            settled.status,
                            format_rfc3339_instant(settled.ts),
                            format_rfc3339_instant(pending_cap_ts.ts),
                        ))
                    } else {
                        Err(format!(
                            "{phase}: earlier {} reported {} capture {expected_cap_id} on order {order_id} with order update_time ({}) preceding {floor_label} ({}) from {}",
                            settled.source_phase,
                            settled.status,
                            format_rfc3339_instant(settled.ts),
                            format_rfc3339_instant(pending_cap_ts.ts),
                            pending_cap_ts.source_phase,
                        ))
                    };
                }
            }
        }

        Ok(())
    }
}

/// Enforces symmetric cross-field monotonicity for E8 when a Read-1 `PENDING`
/// capture settles on Read 2 to `COMPLETED`, `REFUNDED`, `PARTIALLY_REFUNDED`,
/// `REVERSED`, `DECLINED`, or `FAILED`.
fn check_pending_to_completed_timestamps(
    phase: &str,
    order_id: &str,
    expected_cap_id: &str,
    order: &PaypalOrder,
    latest_pending_order_ut: Option<OffsetDateTime>,
    latest_pending_cap_ut: Option<OffsetDateTime>,
) -> Result<(), String> {
    let mut settled_status: Option<&str> = None;
    let mut expected_is_post_completion = false;
    for cap in order.all_captures().filter(|c| c.id == expected_cap_id) {
        let Some(status) = cap.status.as_deref() else {
            continue;
        };
        if !matches!(
            status,
            "COMPLETED" | "REFUNDED" | "PARTIALLY_REFUNDED" | "REVERSED" | "DECLINED" | "FAILED"
        ) {
            continue;
        }
        settled_status.get_or_insert(status);
        if matches!(
            status,
            "COMPLETED" | "REFUNDED" | "PARTIALLY_REFUNDED" | "REVERSED"
        ) {
            expected_is_post_completion = true;
        }
        if let Some(cap_ut) = cap.updated_at() {
            if let Some(pending_order_ut) = latest_pending_order_ut {
                if cap_ut < pending_order_ut {
                    return Err(format!(
                        "{phase} of capture {expected_cap_id} on order {order_id} reported {status} with update_time ({}) preceding PENDING order update_time ({})",
                        format_rfc3339_instant(cap_ut),
                        format_rfc3339_instant(pending_order_ut),
                    ));
                }
            }
            if let Some(pending_cap_ts) = latest_pending_cap_ut {
                if cap_ut < pending_cap_ts {
                    return Err(format!(
                        "{phase} of capture {expected_cap_id} on order {order_id} reported {status} with update_time ({}) preceding PENDING snapshot capture update_time/create_time ({})",
                        format_rfc3339_instant(cap_ut),
                        format_rfc3339_instant(pending_cap_ts),
                    ));
                }
            }
        }
    }
    let Some(status) = settled_status else {
        return Ok(());
    };
    let effective_pending_cap_ts = if expected_is_post_completion {
        order
            .all_captures()
            .filter(|c| c.id == expected_cap_id)
            .filter_map(crate::paypal::Capture::created_at)
            .chain(latest_pending_cap_ut)
            .max()
    } else {
        latest_pending_cap_ut
    };
    if let Some(pending_cap_ts) = effective_pending_cap_ts {
        if let Some(order_ut) = order.updated_at() {
            if order_ut < pending_cap_ts {
                return Err(format!(
                    "{phase} of order {order_id} reported {status} capture {expected_cap_id} with order update_time ({}) preceding PENDING capture update_time/create_time ({})",
                    format_rfc3339_instant(order_ut),
                    format_rfc3339_instant(pending_cap_ts),
                ));
            }
        }
    }
    Ok(())
}

/// Enforces that timestamps from the pre-capture `before` snapshot
/// (`before_max_prior_ts`, computed once before `POST /capture` and never
/// updated from post-capture reads) and any prior capture's `create_time`
/// (even when revealed on a later read) precede the newly requested capture's
/// `create_time`, earliest `update_time`, earliest `order.update_time` while
/// containing `expected_cap_id` (in any status), and earliest `COMPLETED`
/// `order.update_time`.
#[allow(clippy::too_many_arguments)]
fn check_prior_capture_create_times_precede_expected(
    phase: &str,
    order_id: &str,
    order: &PaypalOrder,
    expected_cap_id: &str,
    prior_capture_ids: &HashSet<String>,
    cap_times: &HashMap<String, ObservedCaptureTimes>,
    earliest_completed_order_ut: Option<OffsetDateTime>,
    before_max_prior_ts: Option<OffsetDateTime>,
) -> Result<(), String> {
    let prior_floor = cap_times
        .iter()
        .filter(|(id, _)| id.as_str() != expected_cap_id && prior_capture_ids.contains(id.as_str()))
        .filter_map(|(_, t)| t.create_time)
        .chain(before_max_prior_ts)
        .max();
    if let Some(floor) = prior_floor {
        if order.status.as_deref() == Some("COMPLETED")
            || order.capture_by_id(expected_cap_id).is_some()
        {
            if let Some(order_ut) = order.updated_at() {
                if order_ut < floor {
                    return Err(format!(
                        "{phase} of order {order_id} (status={:?}) had order update_time ({}) preceding pre-capture/prior capture timestamp ({})",
                        order.status,
                        format_rfc3339_instant(order_ut),
                        format_rfc3339_instant(floor),
                    ));
                }
            }
        }
        if let Some(order_ut) = earliest_completed_order_ut {
            if order_ut < floor {
                return Err(format!(
                    "{phase} of order {order_id} had COMPLETED order update_time ({}) preceding pre-capture/prior capture timestamp ({})",
                    format_rfc3339_instant(order_ut),
                    format_rfc3339_instant(floor),
                ));
            }
        }
        let Some(expected) = cap_times.get(expected_cap_id) else {
            return Ok(());
        };
        if let Some(ct) = expected.create_time {
            if ct < floor {
                return Err(format!(
                    "{phase} of capture {expected_cap_id} on order {order_id} had create_time ({}) preceding pre-capture/prior capture timestamp ({})",
                    format_rfc3339_instant(ct),
                    format_rfc3339_instant(floor),
                ));
            }
        }
        if let Some(ut) = expected.earliest_update_time {
            if ut < floor {
                return Err(format!(
                    "{phase} of capture {expected_cap_id} on order {order_id} had update_time ({}) preceding pre-capture/prior capture timestamp ({})",
                    format_rfc3339_instant(ut),
                    format_rfc3339_instant(floor),
                ));
            }
        }
        if let Some(order_ut) = expected.earliest_active_order_ut {
            if order_ut < floor {
                return Err(format!(
                    "{phase} of order {order_id} had active capture order update_time ({}) for capture {expected_cap_id} preceding pre-capture/prior capture timestamp ({})",
                    format_rfc3339_instant(order_ut),
                    format_rfc3339_instant(floor),
                ));
            }
        }
        if let Some(order_ut) = expected.earliest_any_status_order_ut {
            if order_ut < floor {
                return Err(format!(
                    "{phase} of order {order_id} had order update_time ({}) while containing capture {expected_cap_id} preceding pre-capture/prior capture timestamp ({})",
                    format_rfc3339_instant(order_ut),
                    format_rfc3339_instant(floor),
                ));
            }
        }
    }
    Ok(())
}

/// Verifies that no observed `order.update_time` on a response containing
/// `expected_cap_id` (in any status) or reporting `order.status == COMPLETED`
/// precedes `expected_cap_id`'s `create_time`, regardless of whether the order
/// update timestamp or capture creation time arrived first.
fn check_expected_capture_order_update_time(
    phase: &str,
    order_id: &str,
    order: &PaypalOrder,
    expected_cap_id: &str,
    cap_times: &HashMap<String, ObservedCaptureTimes>,
    earliest_completed_order_ut: Option<OffsetDateTime>,
) -> Result<(), String> {
    let Some(expected) = cap_times.get(expected_cap_id) else {
        return Ok(());
    };
    let Some(ct) = expected.create_time else {
        return Ok(());
    };
    if let Some(order_ut) = expected.earliest_any_status_order_ut {
        if order_ut < ct {
            return Err(format!(
                "{phase} of order {order_id} had order update_time ({}) while containing capture {expected_cap_id} preceding capture create_time ({})",
                format_rfc3339_instant(order_ut),
                format_rfc3339_instant(ct),
            ));
        }
    }
    if let Some(order_ut) = earliest_completed_order_ut {
        if order_ut < ct {
            return Err(format!(
                "{phase} of order {order_id} had COMPLETED order update_time ({}) preceding capture {expected_cap_id} create_time ({})",
                format_rfc3339_instant(order_ut),
                format_rfc3339_instant(ct),
            ));
        }
    }
    if order.status.as_deref() == Some("COMPLETED")
        || order.capture_by_id(expected_cap_id).is_some()
    {
        if let Some(order_ut) = order.updated_at() {
            if order_ut < ct {
                return Err(format!(
                    "{phase} of order {order_id} (status={:?}) had order update_time ({}) preceding capture {expected_cap_id} create_time ({})",
                    order.status,
                    format_rfc3339_instant(order_ut),
                    format_rfc3339_instant(ct),
                ));
            }
        }
    }
    Ok(())
}

/// Checks that the newly requested immediate capture did not already exist
/// before this probe sent `POST /capture` (allowing up to
/// `MAX_PROCESSOR_TIMESTAMP_SKEW` for processor/local clock skew), and that no
/// `order.update_time` containing `expected_cap_id` (in any status) or
/// reporting `order.status == COMPLETED` precedes `expected_cap_id.create_time`
/// in either arrival order.
///
/// If a post-capture `COMPLETED` order (or any snapshot containing
/// `expected_cap_id`) carries an `order.update_time` predating
/// `capture_started_at - MAX_PROCESSOR_TIMESTAMP_SKEW`, or if
/// `expected_cap_id`'s `create_time`, earliest `update_time`, or earliest
/// `order.update_time` (in any status) predates
/// `capture_started_at - MAX_PROCESSOR_TIMESTAMP_SKEW` (or precedes
/// `expected_cap_id.create_time`), E17's local `Instant` timer cannot confirm
/// 5-minute visibility lag on consistent timing evidence.
#[allow(clippy::too_many_arguments)]
fn check_immediate_capture_not_predating_request(
    phase: &str,
    order_id: &str,
    order: &PaypalOrder,
    expected_cap_id: &str,
    cap_times: &HashMap<String, ObservedCaptureTimes>,
    earliest_completed_order_ut: Option<OffsetDateTime>,
    capture_started_at: OffsetDateTime,
) -> Result<(), String> {
    let min_allowed = capture_started_at - MAX_PROCESSOR_TIMESTAMP_SKEW;
    if order.status.as_deref() == Some("COMPLETED")
        || order.capture_by_id(expected_cap_id).is_some()
    {
        if let Some(order_ut) = order.updated_at() {
            if order_ut < min_allowed {
                return Err(format!(
                    "{phase} of order {order_id} (status={:?}) had order update_time ({}) predating immediate capture request start ({}) by more than {}s; cannot verify E17 visibility lag on a pre-existing payment",
                    order.status,
                    format_rfc3339_instant(order_ut),
                    format_rfc3339_instant(capture_started_at),
                    MAX_PROCESSOR_TIMESTAMP_SKEW.whole_seconds(),
                ));
            }
        }
    }
    if let Some(order_ut) = earliest_completed_order_ut {
        if order_ut < min_allowed {
            return Err(format!(
                "{phase} of order {order_id} had COMPLETED order update_time ({}) predating immediate capture request start ({}) by more than {}s; cannot verify E17 visibility lag on a pre-existing payment",
                format_rfc3339_instant(order_ut),
                format_rfc3339_instant(capture_started_at),
                MAX_PROCESSOR_TIMESTAMP_SKEW.whole_seconds(),
            ));
        }
    }
    if let Some(expected) = cap_times.get(expected_cap_id) {
        if let Some(ct) = expected.create_time {
            if ct < min_allowed {
                return Err(format!(
                    "{phase} of capture {expected_cap_id} on order {order_id} had create_time ({}) predating immediate capture request start ({}) by more than {}s; cannot verify E17 visibility lag on a pre-existing payment",
                    format_rfc3339_instant(ct),
                    format_rfc3339_instant(capture_started_at),
                    MAX_PROCESSOR_TIMESTAMP_SKEW.whole_seconds(),
                ));
            }
        }
        if let Some(ut) = expected.earliest_update_time {
            if ut < min_allowed {
                return Err(format!(
                    "{phase} of capture {expected_cap_id} on order {order_id} had update_time ({}) predating immediate capture request start ({}) by more than {}s; cannot verify E17 visibility lag on a pre-existing payment",
                    format_rfc3339_instant(ut),
                    format_rfc3339_instant(capture_started_at),
                    MAX_PROCESSOR_TIMESTAMP_SKEW.whole_seconds(),
                ));
            }
        }
        if let Some(order_ut) = expected.earliest_active_order_ut {
            if order_ut < min_allowed {
                return Err(format!(
                    "{phase} of order {order_id} had active capture order update_time ({}) for capture {expected_cap_id} predating immediate capture request start ({}) by more than {}s; cannot verify E17 visibility lag on a pre-existing payment",
                    format_rfc3339_instant(order_ut),
                    format_rfc3339_instant(capture_started_at),
                    MAX_PROCESSOR_TIMESTAMP_SKEW.whole_seconds(),
                ));
            }
        }
        if let Some(order_ut) = expected.earliest_any_status_order_ut {
            if order_ut < min_allowed {
                return Err(format!(
                    "{phase} of order {order_id} had order update_time ({}) while containing capture {expected_cap_id} predating immediate capture request start ({}) by more than {}s; cannot verify E17 visibility lag on a pre-existing payment",
                    format_rfc3339_instant(order_ut),
                    format_rfc3339_instant(capture_started_at),
                    MAX_PROCESSOR_TIMESTAMP_SKEW.whole_seconds(),
                ));
            }
        }
    }
    check_expected_capture_order_update_time(
        phase,
        order_id,
        order,
        expected_cap_id,
        cap_times,
        earliest_completed_order_ut,
    )
}

fn push_unique_e17_violation(violations: &mut Vec<String>, violation: String) {
    let duplicate_predate = violation.contains("predating immediate capture request start")
        && violations
            .iter()
            .any(|v| v.contains("predating immediate capture request start"));
    if !duplicate_predate && !violations.iter().any(|v| v == &violation) {
        violations.push(violation);
    }
}

/// Recomputes the recorded `E17` outcome from its non-clock base state,
/// accumulated non-clock post-poll violations, and the live evaluation of
/// `obs.pending_clock`. Because `PendingSettlementClock` is evaluated on demand
/// rather than permanently latched on intermediate reads, a later read that
/// rules out an impossible sibling `create_time` cleanly restores `E17` while
/// never clearing any non-clock `E17` failure.
fn reconcile_e17_outcome(outcomes: &mut [ProbeOutcome], obs: &E17ObservedOrder) {
    let Some(e17) = outcomes
        .iter_mut()
        .find(|o| o.claim == "E17" && o.processor == ProbeProcessor::Paypal)
    else {
        return;
    };
    let mut status = if obs.base_passed {
        ProbeStatus::Passed
    } else {
        ProbeStatus::Failed
    };
    let mut detail = obs.base_detail.clone();
    let clock_err = obs
        .pending_clock
        .evaluate(&obs.order_id, &obs.expected_cap_id)
        .err();
    for violation in obs.non_clock_violations.iter().chain(clock_err.iter()) {
        if status == ProbeStatus::Failed {
            let duplicate_predate = violation.contains("predating immediate capture request start")
                && detail.contains("predating immediate capture request start");
            if !duplicate_predate && !detail.contains(violation.as_str()) {
                detail.push_str(&format!("; {violation}"));
            }
        } else {
            status = ProbeStatus::Failed;
            detail = violation.clone();
        }
    }
    e17.status = status;
    e17.detail = detail;
}

/// Captures the non-clock immediate-capture failure detail for `E16` so that
/// if a later shared `E14` read updates `E17`'s `PendingSettlementClock`
/// (either pruning an impossible sibling `create_time` or narrowing partial
/// candidates), `E16` keeps its replay/new-id/post-replay failure reason while
/// re-rendering any clock-derived timing detail from the exact same accumulated
/// clock as `E17`.
struct E16FailedImmediateOrder {
    order_id: String,
    expected_cap_id: String,
    base_detail: String,
    has_non_clock_failure: bool,
}

fn reconcile_e16_failed_immediate(
    outcomes: &mut [ProbeOutcome],
    failed_imm: &E16FailedImmediateOrder,
    pending_clock: &PendingSettlementClock,
    extra_shared_err: Option<&str>,
) {
    let Some(e16) = outcomes
        .iter_mut()
        .find(|o| o.claim == "E16" && o.processor == ProbeProcessor::Paypal)
    else {
        return;
    };
    let mut detail = failed_imm.base_detail.clone();
    if let Some(shared_err) = extra_shared_err {
        if !detail.contains(shared_err) {
            detail.push_str(&format!("; {shared_err}"));
        }
    }
    if let Err(clock_err) =
        pending_clock.evaluate(&failed_imm.order_id, &failed_imm.expected_cap_id)
    {
        if !detail.contains(clock_err.as_str()) {
            detail.push_str(&format!("; {clock_err}"));
        }
    }
    e16.status = ProbeStatus::Failed;
    e16.detail = detail;
}

#[derive(Clone, Copy, Debug)]
enum UpdateTimeMonotonicity {
    /// Enforce monotonic non-decreasing `update_time` against the tracked
    /// `latest_update_time` (all live `GET` progressions, initial
    /// `POST /capture` responses, and state-advancing replays).
    Enforce,
    /// Allow a cached historical response (6 h retention `POST /capture`
    /// replay where initial capture predated this run, or lagging
    /// pre-visibility E17 poll) to return an `update_time` older than
    /// `latest_update_time` without lowering `latest_update_time`, while still
    /// enforcing `ut >= floor` when provided, exact `create_time` equality,
    /// `ut >= create_time`, and updating `earliest_update_time`.
    AllowHistorical { floor: Option<OffsetDateTime> },
    /// Allow either the exact cached `update_time` from the initial capture
    /// response (`ut == cached`) or a monotonic live update (`ut >= latest`).
    /// Used only on unchanged immediate replays so fabricated intermediate
    /// timestamps (`cached < ut < latest`) and regressions (`ut < cached`)
    /// fail closed.
    AllowExactCachedOrEnforce { cached: OffsetDateTime },
}

#[derive(Clone, Copy, Debug)]
enum CaptureUpdateTimeMonotonicity<'a> {
    /// Enforce monotonic non-decreasing `update_time` on every capture.
    Enforce,
    /// Allow historical capture `update_time`s (stale pre-visibility E17 polls
    /// or 6 h retention cached replays), enforcing an optional per-capture
    /// floor when present in `floors`.
    AllowHistorical {
        floors: Option<&'a HashMap<String, OffsetDateTime>>,
    },
    /// For unchanged immediate replays: allow each capture's exact cached
    /// `update_time` from the initial capture response (`cached`) or a
    /// monotonic live update, enforcing monotonicity when the initial capture
    /// response omitted that capture's `update_time`.
    AllowExactCachedOrEnforce {
        cached: &'a HashMap<String, OffsetDateTime>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ObservedOrderTimes {
    create_time: Option<OffsetDateTime>,
    earliest_update_time: Option<OffsetDateTime>,
    latest_update_time: Option<OffsetDateTime>,
    earliest_completed_order_ut: Option<OffsetDateTime>,
    /// First order-level timestamp error observed for this order ID across
    /// reads, persisted so a later read with shifted dates cannot erase an
    /// earlier timestamp contradiction.
    prior_conflict_err: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct OrderTimestampOutcome {
    known_create_time: Option<OffsetDateTime>,
    validated_create_time: Option<OffsetDateTime>,
    validated_update_time: Option<OffsetDateTime>,
    direct_err: Option<String>,
    prior_err: Option<String>,
}

impl OrderTimestampOutcome {
    fn err(&self) -> Option<String> {
        self.direct_err.clone().or_else(|| self.prior_err.clone())
    }
}

/// Records `order.create_time` and `order.update_time` bounds per order ID
/// across all reads in a single probe run. Validates `create_time` and
/// `update_time` independently so a valid `create_time` or `update_time`
/// baseline is preserved even when the sibling field is unparseable or out of
/// bounds, while failing closed on unparseable timestamps, conflicting
/// `create_time` values, backwards `update_time` according to `monotonicity`,
/// or any `update_time` preceding `create_time` (including an earlier read's
/// `update_time` preceding a later read's `create_time`), and persisting any
/// rejected timestamp conflict so later reads cannot erase it by shifting dates.
fn record_order_timestamps(
    tracker: &mut HashMap<String, ObservedOrderTimes>,
    phase: &str,
    expected_id: &str,
    order: &PaypalOrder,
    monotonicity: UpdateTimeMonotonicity,
    observed_at: OffsetDateTime,
) -> OrderTimestampOutcome {
    let unparseable_ct_err =
        (order.create_time.is_some() && order.created_at().is_none()).then(|| {
            format!(
                "{phase} of order {expected_id} has unparseable create_time={:?}",
                order.create_time
            )
        });
    let unparseable_ut_err =
        (order.update_time.is_some() && order.updated_at().is_none()).then(|| {
            format!(
                "{phase} of order {expected_id} has unparseable update_time={:?}",
                order.update_time
            )
        });
    let key = expected_id.trim().to_owned();
    let initial = tracker.get(&key).cloned().unwrap_or_default();
    let mut next = initial.clone();
    let mut ct_err: Option<String> = None;
    let mut validated_create_time: Option<OffsetDateTime> = None;
    if let Some(ct) = order.created_at() {
        if let Err(err) = check_processor_timestamp_not_future(
            phase,
            &format!("order {expected_id}"),
            "create_time",
            ct,
            observed_at,
        ) {
            ct_err = Some(err);
        } else if let Some(prev_ct) = next.create_time {
            if ct != prev_ct {
                ct_err = Some(format!(
                    "{phase} of order {expected_id} returned contradictory create_time ({}) != earlier create_time ({})",
                    format_rfc3339_instant(ct),
                    format_rfc3339_instant(prev_ct),
                ));
            }
        } else {
            if let Some(prev_ut) = next.earliest_update_time {
                if prev_ut < ct {
                    ct_err = Some(format!(
                        "{phase} of order {expected_id} returned create_time ({}) after earlier update_time ({})",
                        format_rfc3339_instant(ct),
                        format_rfc3339_instant(prev_ut),
                    ));
                }
            }
            if ct_err.is_none() {
                next.create_time = Some(ct);
            }
        }
        if ct_err.is_none() {
            validated_create_time = Some(ct);
        }
    }
    let mut ut_err: Option<String> = None;
    let mut validated_update_time: Option<OffsetDateTime> = None;
    if let Some(ut) = order.updated_at() {
        if let Err(err) = check_processor_timestamp_not_future(
            phase,
            &format!("order {expected_id}"),
            "update_time",
            ut,
            observed_at,
        ) {
            ut_err = Some(err);
        } else if let Some(known_ct) = next.create_time.filter(|&known_ct| ut < known_ct) {
            ut_err = Some(format!(
                "{phase} of order {expected_id} returned update_time ({}) preceding create_time ({})",
                format_rfc3339_instant(ut),
                format_rfc3339_instant(known_ct),
            ));
        } else {
            match monotonicity {
                UpdateTimeMonotonicity::Enforce => {
                    if let Some(prev_latest) = next.latest_update_time {
                        if ut < prev_latest {
                            ut_err = Some(format!(
                                "{phase} of order {expected_id} returned update_time ({}) preceding earlier update_time ({})",
                                format_rfc3339_instant(ut),
                                format_rfc3339_instant(prev_latest),
                            ));
                        }
                    }
                }
                UpdateTimeMonotonicity::AllowHistorical { floor } => {
                    if let Some(floor_ut) = floor {
                        if ut < floor_ut {
                            ut_err = Some(format!(
                                "{phase} of order {expected_id} returned update_time ({}) preceding earlier pre-capture/capture update_time ({})",
                                format_rfc3339_instant(ut),
                                format_rfc3339_instant(floor_ut),
                            ));
                        }
                    }
                }
                UpdateTimeMonotonicity::AllowExactCachedOrEnforce { cached } => {
                    if ut != cached {
                        if let Some(prev_latest) = next.latest_update_time {
                            if ut < prev_latest {
                                ut_err = Some(format!(
                                    "{phase} of order {expected_id} returned update_time ({}) neither matching cached capture update_time ({}) nor >= earlier update_time ({})",
                                    format_rfc3339_instant(ut),
                                    format_rfc3339_instant(cached),
                                    format_rfc3339_instant(prev_latest),
                                ));
                            }
                        }
                    }
                }
            }
        }
        if ut_err.is_none() {
            validated_update_time = Some(ut);
            next.earliest_update_time =
                Some(next.earliest_update_time.map_or(ut, |prev| prev.min(ut)));
            next.latest_update_time = Some(next.latest_update_time.map_or(ut, |prev| prev.max(ut)));
            if order.status.as_deref() == Some("COMPLETED") {
                next.earliest_completed_order_ut = Some(
                    next.earliest_completed_order_ut
                        .map_or(ut, |prev| prev.min(ut)),
                );
            }
        }
    }
    let direct_err = unparseable_ct_err
        .or(unparseable_ut_err)
        .or(ct_err)
        .or(ut_err);
    if let Some(ref err) = direct_err {
        if next.prior_conflict_err.is_none() {
            next.prior_conflict_err = Some(err.clone());
        }
    }
    let prior_err = initial.prior_conflict_err.clone();
    let known_create_time = next.create_time;
    if (direct_err.is_none() && prior_err.is_none()) || next != initial {
        tracker.insert(key, next);
    }
    OrderTimestampOutcome {
        known_create_time,
        validated_create_time,
        validated_update_time,
        direct_err,
        prior_err,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ObservedCaptureTimes {
    create_time: Option<OffsetDateTime>,
    earliest_update_time: Option<OffsetDateTime>,
    latest_update_time: Option<OffsetDateTime>,
    /// Whether this capture was ever observed in an active (`COMPLETED` or
    /// `PENDING`) or post-capture (`REFUNDED`, `PARTIALLY_REFUNDED`, or
    /// `REVERSED`) status on any read.
    ever_active_or_post_capture: bool,
    /// Earliest `order.update_time` observed on any response that showed this
    /// capture in an active (`COMPLETED` or `PENDING`) status.
    earliest_active_order_ut: Option<OffsetDateTime>,
    /// Earliest `order.update_time` observed on any response that showed this
    /// capture in a post-completion (`REFUNDED`, `PARTIALLY_REFUNDED`, or
    /// `REVERSED`) status.
    earliest_post_capture_order_ut: Option<OffsetDateTime>,
    /// Earliest `order.update_time` observed on any response that contained
    /// this capture in any status (including `REFUNDED`, `PARTIALLY_REFUNDED`,
    /// `REVERSED`, `DECLINED`, `FAILED`, or absent status).
    earliest_any_status_order_ut: Option<OffsetDateTime>,
    /// First intra-response timestamp conflict observed across duplicate
    /// entries for this capture ID within one response. Persisted so later
    /// reads referencing the same capture ID cannot accept either conflicting
    /// timestamp.
    intra_response_conflict_err: Option<String>,
    /// First single-entry or cross-read timestamp error observed for this
    /// capture ID. Persisted so a later read cannot erase an earlier rejected
    /// `create_time` or `update_time` by shifting to a different timestamp.
    prior_conflict_err: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct SingleCaptureValidation {
    validated_create_time: Option<OffsetDateTime>,
    validated_update_time: Option<OffsetDateTime>,
    err: Option<String>,
}

struct CaptureGroupObservation<'a> {
    create_time: Option<OffsetDateTime>,
    update_time: Option<OffsetDateTime>,
    is_active: bool,
    active_status: Option<&'a str>,
    active_order_ut: Option<OffsetDateTime>,
    post_capture_status: Option<&'a str>,
    post_capture_order_ut: Option<OffsetDateTime>,
    any_status_order_ut: Option<OffsetDateTime>,
}

/// Validates and updates `times` for a single capture observation (an
/// order-independent group of entries for `cap_id` from one response, or
/// `None` when re-checking a previously observed capture against a newly
/// learned `known_order_ct`). Valid capture timestamps and `order.update_time`
/// floors are always committed even when another timestamp check fails so
/// subsequent reads cannot bypass established floors.
#[allow(clippy::too_many_arguments)]
fn record_single_capture_timestamps(
    times: &mut ObservedCaptureTimes,
    phase: &str,
    order_id: &str,
    cap_id: &str,
    obs: Option<CaptureGroupObservation<'_>>,
    known_order_ct: Option<OffsetDateTime>,
    monotonicity: UpdateTimeMonotonicity,
    observed_at: OffsetDateTime,
) -> SingleCaptureValidation {
    let mut next = times.clone();
    let cap_ct = obs.as_ref().and_then(|o| o.create_time);
    let cap_ut = obs.as_ref().and_then(|o| o.update_time);
    let is_active_or_post_capture = obs
        .as_ref()
        .is_some_and(|o| o.is_active || o.post_capture_status.is_some());
    next.ever_active_or_post_capture |= is_active_or_post_capture;

    let mut ct_err: Option<String> = None;
    let mut validated_create_time: Option<OffsetDateTime> = None;
    if let Some(ct) = cap_ct {
        if let Err(err) = check_processor_timestamp_not_future(
            phase,
            &format!("capture {cap_id} on order {order_id}"),
            "create_time",
            ct,
            observed_at,
        ) {
            ct_err = Some(err);
        } else if let Some(order_ct) = known_order_ct.filter(|&order_ct| ct < order_ct) {
            ct_err = Some(format!(
                "{phase} of capture {cap_id} on order {order_id} create_time ({}) precedes order create_time ({})",
                format_rfc3339_instant(ct),
                format_rfc3339_instant(order_ct),
            ));
        } else if let Some(prev_ct) = next.create_time {
            if ct != prev_ct {
                ct_err = Some(format!(
                    "{phase} of capture {cap_id} on order {order_id} returned contradictory create_time ({}) != earlier create_time ({})",
                    format_rfc3339_instant(ct),
                    format_rfc3339_instant(prev_ct),
                ));
            }
        } else {
            if let Some(prev_ut) = next.earliest_update_time {
                if prev_ut < ct {
                    ct_err = Some(format!(
                        "{phase} of capture {cap_id} on order {order_id} returned create_time ({}) after earlier capture update_time ({})",
                        format_rfc3339_instant(ct),
                        format_rfc3339_instant(prev_ut),
                    ));
                }
            }
            if ct_err.is_none() {
                if let Some(prev_order_ut) = next.earliest_active_order_ut {
                    if prev_order_ut < ct {
                        ct_err = Some(format!(
                            "{phase} of capture {cap_id} on order {order_id} returned create_time ({}) after earlier COMPLETED/PENDING order update_time ({})",
                            format_rfc3339_instant(ct),
                            format_rfc3339_instant(prev_order_ut),
                        ));
                    }
                }
            }
            if ct_err.is_none() {
                if let Some(prev_order_ut) = next.earliest_post_capture_order_ut {
                    if prev_order_ut < ct {
                        ct_err = Some(format!(
                            "{phase} of capture {cap_id} on order {order_id} returned create_time ({}) after earlier REFUNDED/PARTIALLY_REFUNDED/REVERSED order update_time ({})",
                            format_rfc3339_instant(ct),
                            format_rfc3339_instant(prev_order_ut),
                        ));
                    }
                }
            }
            if ct_err.is_none() && next.ever_active_or_post_capture {
                if let Some(prev_order_ut) = next.earliest_any_status_order_ut {
                    if prev_order_ut < ct {
                        ct_err = Some(format!(
                            "{phase} of capture {cap_id} on order {order_id} returned create_time ({}) after earlier order update_time ({}) that already contained capture {cap_id}",
                            format_rfc3339_instant(ct),
                            format_rfc3339_instant(prev_order_ut),
                        ));
                    }
                }
            }
            if ct_err.is_none() {
                next.create_time = Some(ct);
            }
        }
        if ct_err.is_none() {
            validated_create_time = Some(ct);
        }
    }

    let mut order_ut_ct_err: Option<String> = None;
    if let Some(ref obs) = obs {
        if let Some(order_ut) = obs.active_order_ut {
            if let Some(known_ct) = next.create_time {
                if order_ut < known_ct && order_ut_ct_err.is_none() {
                    let status = obs.active_status.unwrap_or("active");
                    order_ut_ct_err = Some(format!(
                        "{phase} of order {order_id} reported {status} capture {cap_id} with order update_time ({}) preceding capture create_time ({})",
                        format_rfc3339_instant(order_ut),
                        format_rfc3339_instant(known_ct),
                    ));
                }
            }
            next.earliest_active_order_ut = Some(
                next.earliest_active_order_ut
                    .map_or(order_ut, |prev| prev.min(order_ut)),
            );
        }
        if let Some(order_ut) = obs.post_capture_order_ut {
            if let Some(known_ct) = next.create_time {
                if order_ut < known_ct && order_ut_ct_err.is_none() {
                    let status = obs.post_capture_status.unwrap_or("post-capture");
                    order_ut_ct_err = Some(format!(
                        "{phase} of order {order_id} reported {status} capture {cap_id} with order update_time ({}) preceding capture create_time ({})",
                        format_rfc3339_instant(order_ut),
                        format_rfc3339_instant(known_ct),
                    ));
                }
            }
            next.earliest_post_capture_order_ut = Some(
                next.earliest_post_capture_order_ut
                    .map_or(order_ut, |prev| prev.min(order_ut)),
            );
        }
        if let Some(order_ut) = obs.any_status_order_ut {
            if next.ever_active_or_post_capture && order_ut_ct_err.is_none() {
                if let Some(known_ct) = next.create_time {
                    if order_ut < known_ct {
                        order_ut_ct_err = Some(format!(
                            "{phase} of order {order_id} reported capture {cap_id} with order update_time ({}) preceding capture create_time ({})",
                            format_rfc3339_instant(order_ut),
                            format_rfc3339_instant(known_ct),
                        ));
                    }
                }
            }
            next.earliest_any_status_order_ut = Some(
                next.earliest_any_status_order_ut
                    .map_or(order_ut, |prev| prev.min(order_ut)),
            );
        }
        if order_ut_ct_err.is_none() {
            if let Some(known_ct) = next.create_time {
                if let Some(prev_order_ut) = next.earliest_active_order_ut {
                    if prev_order_ut < known_ct {
                        order_ut_ct_err = Some(format!(
                            "{phase} of capture {cap_id} on order {order_id} create_time ({}) follows earlier COMPLETED/PENDING order update_time ({})",
                            format_rfc3339_instant(known_ct),
                            format_rfc3339_instant(prev_order_ut),
                        ));
                    }
                }
                if order_ut_ct_err.is_none() {
                    if let Some(prev_order_ut) = next.earliest_post_capture_order_ut {
                        if prev_order_ut < known_ct {
                            order_ut_ct_err = Some(format!(
                                "{phase} of capture {cap_id} on order {order_id} create_time ({}) follows earlier REFUNDED/PARTIALLY_REFUNDED/REVERSED order update_time ({})",
                                format_rfc3339_instant(known_ct),
                                format_rfc3339_instant(prev_order_ut),
                            ));
                        }
                    }
                }
                if next.ever_active_or_post_capture && order_ut_ct_err.is_none() {
                    if let Some(prev_order_ut) = next.earliest_any_status_order_ut {
                        if prev_order_ut < known_ct {
                            order_ut_ct_err = Some(format!(
                                "{phase} of capture {cap_id} on order {order_id} create_time ({}) follows earlier order update_time ({}) that already contained capture {cap_id}",
                                format_rfc3339_instant(known_ct),
                                format_rfc3339_instant(prev_order_ut),
                            ));
                        }
                    }
                }
            }
        }
    }
    if order_ut_ct_err.is_some() {
        validated_create_time = None;
    }

    let mut ut_err: Option<String> = None;
    let mut validated_update_time: Option<OffsetDateTime> = None;
    if let Some(ut) = cap_ut {
        if let Err(err) = check_processor_timestamp_not_future(
            phase,
            &format!("capture {cap_id} on order {order_id}"),
            "update_time",
            ut,
            observed_at,
        ) {
            ut_err = Some(err);
        } else if let Some(order_ct) = known_order_ct.filter(|&order_ct| ut < order_ct) {
            ut_err = Some(format!(
                "{phase} of capture {cap_id} on order {order_id} update_time ({}) precedes order create_time ({})",
                format_rfc3339_instant(ut),
                format_rfc3339_instant(order_ct),
            ));
        } else if let Some(known_ct) = next.create_time.filter(|&known_ct| ut < known_ct) {
            ut_err = Some(format!(
                "{phase} of capture {cap_id} on order {order_id} update_time ({}) precedes capture create_time ({})",
                format_rfc3339_instant(ut),
                format_rfc3339_instant(known_ct),
            ));
        } else {
            match monotonicity {
                UpdateTimeMonotonicity::Enforce => {
                    if let Some(prev_latest) = next.latest_update_time {
                        if ut < prev_latest {
                            ut_err = Some(format!(
                                "{phase} of capture {cap_id} on order {order_id} returned update_time ({}) preceding earlier capture update_time ({})",
                                format_rfc3339_instant(ut),
                                format_rfc3339_instant(prev_latest),
                            ));
                        }
                    }
                }
                UpdateTimeMonotonicity::AllowHistorical { floor } => {
                    if let Some(floor_ut) = floor {
                        if ut < floor_ut {
                            ut_err = Some(format!(
                                "{phase} of capture {cap_id} on order {order_id} returned update_time ({}) preceding earlier pre-capture/capture update_time ({})",
                                format_rfc3339_instant(ut),
                                format_rfc3339_instant(floor_ut),
                            ));
                        }
                    }
                }
                UpdateTimeMonotonicity::AllowExactCachedOrEnforce { cached } => {
                    if ut != cached {
                        if let Some(prev_latest) = next.latest_update_time {
                            if ut < prev_latest {
                                ut_err = Some(format!(
                                    "{phase} of capture {cap_id} on order {order_id} returned update_time ({}) neither matching cached capture update_time ({}) nor >= earlier capture update_time ({})",
                                    format_rfc3339_instant(ut),
                                    format_rfc3339_instant(cached),
                                    format_rfc3339_instant(prev_latest),
                                ));
                            }
                        }
                    }
                }
            }
        }
        if ut_err.is_none() {
            validated_update_time = Some(ut);
            next.earliest_update_time =
                Some(next.earliest_update_time.map_or(ut, |prev| prev.min(ut)));
            next.latest_update_time = Some(next.latest_update_time.map_or(ut, |prev| prev.max(ut)));
        }
    }

    let mut order_ct_recheck_err: Option<String> = None;
    if let Some(order_ct) = known_order_ct {
        if let Some(known_ct) = next.create_time {
            if known_ct < order_ct {
                order_ct_recheck_err = Some(format!(
                    "{phase} of capture {cap_id} on order {order_id} earlier create_time ({}) precedes order create_time ({})",
                    format_rfc3339_instant(known_ct),
                    format_rfc3339_instant(order_ct),
                ));
            }
        }
        if order_ct_recheck_err.is_none() {
            if let Some(earliest_ut) = next.earliest_update_time {
                if earliest_ut < order_ct {
                    order_ct_recheck_err = Some(format!(
                        "{phase} of capture {cap_id} on order {order_id} earlier update_time ({}) precedes order create_time ({})",
                        format_rfc3339_instant(earliest_ut),
                        format_rfc3339_instant(order_ct),
                    ));
                }
            }
        }
    }

    *times = next;
    let err = ct_err
        .or_else(|| order_ut_ct_err.map(|e| order_ct_recheck_err.clone().unwrap_or(e)))
        .or(ut_err)
        .or(order_ct_recheck_err);
    SingleCaptureValidation {
        validated_create_time,
        validated_update_time,
        err,
    }
}

#[derive(Clone, Debug, Default)]
struct CaptureTimestampReport {
    /// First structural/shape error in the response (blank capture ID or
    /// conflicting statuses for the same capture ID within a single response).
    shape_err: Option<String>,
    /// First direct timestamp validation error observed on this response itself
    /// (as opposed to a persisted conflict carried over from an earlier read).
    first_direct_timing_err: Option<String>,
    /// First timestamp validation error observed on any capture in the order.
    first_timing_err: Option<String>,
    /// Per-capture first timestamp validation error, keyed by capture ID.
    timing_errs_by_id: HashMap<String, String>,
    /// Parseable, non-future `order.update_time` observed on this response
    /// (retained even if cross-read monotonicity rejected it on `order_times`,
    /// so `PendingSettlementClock` bounds `create_time` identically to
    /// `record_all_order_capture_timestamps`).
    non_future_order_ut: Option<OffsetDateTime>,
    /// Per-capture set of parseable, non-future `create_time` candidates
    /// observed on this response (regardless of intra-response or cross-read
    /// contradictions), so `PendingSettlementClock` can filter and prune
    /// individual candidates symmetrically across all arrival orders.
    non_future_create_times_by_id: BTreeMap<String, BTreeSet<OffsetDateTime>>,
    /// Per-capture set of parseable, non-future `update_time` candidates
    /// observed on this response (regardless of intra-response or cross-read
    /// conflicts), so `PendingSettlementClock` can apply `create_time <=
    /// update_time` and pending update-time floors symmetrically across reads.
    non_future_update_times_by_id: BTreeMap<String, BTreeSet<OffsetDateTime>>,
    /// Per-capture unanimous individually validated `update_time` from this
    /// response (used for exact-cached replay allowance, never populated for
    /// captures with intra-response conflicts).
    validated_update_times_by_id: HashMap<String, OffsetDateTime>,
    /// Per-capture set of individually validated `update_time`s observed on
    /// this response (including every valid `update_time` across duplicated
    /// entries).
    validated_update_times_set_by_id: HashMap<String, BTreeSet<OffsetDateTime>>,
    /// Per-capture maximum individually validated `update_time` floor from this
    /// response (including the max valid `update_time` across duplicated
    /// entries, used for monotonic pre-visibility poll floors).
    validated_update_time_floors_by_id: HashMap<String, OffsetDateTime>,
}

impl CaptureTimestampReport {
    fn first_any_err(&self) -> Option<String> {
        self.shape_err
            .clone()
            .or_else(|| self.first_direct_timing_err.clone())
            .or_else(|| self.first_timing_err.clone())
    }

    /// Returns the first timestamp violation affecting `expected_cap_id` or any
    /// capture in `prior_capture_ids`, ignoring shape errors (blank IDs /
    /// conflicting statuses) and timing errors on unrelated captures.
    fn relevant_e17_timing_err(
        &self,
        expected_cap_id: &str,
        prior_capture_ids: &HashSet<String>,
    ) -> Option<String> {
        if let Some(err) = self.timing_errs_by_id.get(expected_cap_id) {
            return Some(err.clone());
        }
        let mut prior_ids: Vec<&str> = prior_capture_ids.iter().map(String::as_str).collect();
        prior_ids.sort_unstable();
        for prior_id in prior_ids {
            if let Some(err) = self.timing_errs_by_id.get(prior_id) {
                return Some(err.clone());
            }
        }
        None
    }
}

/// Validates and independently commits timestamps for each capture present on
/// `order` (plus re-checks previously observed captures against a newly
/// learned `known_order_ct`), while separating shape errors (blank/whitespace
/// capture IDs and conflicting statuses for the same capture ID within a
/// single response) from per-capture timestamp violations.
///
/// Each non-blank capture ID is validated atomically on its own staged entry so
/// valid timestamps on capture `A` are always retained in `cap_times` even when
/// a sibling capture `B` in the same response has malformed timestamps,
/// conflicting statuses, or a blank ID (regardless of array order).
fn record_all_order_capture_timestamps(
    cap_times: &mut HashMap<String, ObservedCaptureTimes>,
    phase: &str,
    order_id: &str,
    order: &PaypalOrder,
    known_order_ct: Option<OffsetDateTime>,
    monotonicity: CaptureUpdateTimeMonotonicity<'_>,
    observed_at: OffsetDateTime,
) -> CaptureTimestampReport {
    let mut report = CaptureTimestampReport::default();
    let mut seen_statuses: HashMap<&str, Option<&str>> = HashMap::new();
    let mut cap_order: Vec<&str> = Vec::new();
    let mut caps_by_id: HashMap<&str, Vec<&crate::paypal::Capture>> = HashMap::new();

    for cap in order.all_captures() {
        if cap.id.trim().is_empty() {
            if report.shape_err.is_none() {
                report.shape_err = Some(format!(
                    "{phase} of order {order_id} contains a capture with blank id={:?}",
                    cap.id
                ));
            }
            continue;
        }
        let cap_status = cap.status.as_deref();
        if let Some(&prev_status) = seen_statuses.get(cap.id.as_str()) {
            if prev_status != cap_status && report.shape_err.is_none() {
                report.shape_err = Some(format!(
                    "{phase} of order {order_id} returned conflicting statuses for capture {} ({prev_status:?} vs {cap_status:?})",
                    cap.id
                ));
            }
        } else {
            seen_statuses.insert(cap.id.as_str(), cap_status);
            cap_order.push(cap.id.as_str());
        }
        caps_by_id.entry(cap.id.as_str()).or_default().push(cap);
    }

    let non_future_order_ut = order.updated_at().filter(|&ut| {
        check_processor_timestamp_not_future(
            phase,
            &format!("order {order_id}"),
            "update_time",
            ut,
            observed_at,
        )
        .is_ok()
    });
    report.non_future_order_ut = non_future_order_ut;
    let order_ut = non_future_order_ut.filter(|&ut| known_order_ct.is_none_or(|oct| ut >= oct));

    for cap_id in cap_order {
        let cap_monotonicity = match monotonicity {
            CaptureUpdateTimeMonotonicity::Enforce => UpdateTimeMonotonicity::Enforce,
            CaptureUpdateTimeMonotonicity::AllowHistorical { floors } => {
                UpdateTimeMonotonicity::AllowHistorical {
                    floor: floors.and_then(|m| m.get(cap_id).copied()),
                }
            }
            CaptureUpdateTimeMonotonicity::AllowExactCachedOrEnforce { cached } => {
                if let Some(&cached_ut) = cached.get(cap_id) {
                    UpdateTimeMonotonicity::AllowExactCachedOrEnforce { cached: cached_ut }
                } else {
                    UpdateTimeMonotonicity::Enforce
                }
            }
        };
        let initial_entry = cap_times.get(cap_id).cloned().unwrap_or_default();
        let mut candidate = initial_entry.clone();
        let caps = &caps_by_id[cap_id];
        let active_status = caps
            .iter()
            .filter_map(|c| c.status.as_deref())
            .filter(|s| matches!(*s, "COMPLETED" | "PENDING"))
            .min();
        let post_capture_status = caps
            .iter()
            .filter_map(|c| c.status.as_deref())
            .filter(|s| matches!(*s, "REFUNDED" | "PARTIALLY_REFUNDED" | "REVERSED"))
            .min();
        let active_order_ut = active_status.and(order_ut);
        let post_capture_order_ut = post_capture_status.and(order_ut);

        let unparseable_ct = caps
            .iter()
            .filter(|c| c.create_time.is_some() && c.created_at().is_none())
            .filter_map(|c| c.create_time.as_deref())
            .min();
        let unparseable_ut = caps
            .iter()
            .filter(|c| c.update_time.is_some() && c.updated_at().is_none())
            .filter_map(|c| c.update_time.as_deref())
            .min();
        let distinct_ct_opts: BTreeSet<Option<OffsetDateTime>> =
            caps.iter().map(|c| c.created_at()).collect();
        let distinct_ut_opts: BTreeSet<Option<OffsetDateTime>> =
            caps.iter().map(|c| c.updated_at()).collect();
        let format_opt_ts = |opt: &Option<OffsetDateTime>| {
            opt.map_or_else(|| "None".to_owned(), format_rfc3339_instant)
        };
        let record_group_order_uts = |entry: &mut ObservedCaptureTimes| {
            if active_status.is_some() || post_capture_status.is_some() {
                entry.ever_active_or_post_capture = true;
            }
            if let Some(ut) = active_order_ut {
                entry.earliest_active_order_ut = Some(
                    entry
                        .earliest_active_order_ut
                        .map_or(ut, |prev| prev.min(ut)),
                );
            }
            if let Some(ut) = post_capture_order_ut {
                entry.earliest_post_capture_order_ut = Some(
                    entry
                        .earliest_post_capture_order_ut
                        .map_or(ut, |prev| prev.min(ut)),
                );
            }
            if let Some(ut) = order_ut {
                entry.earliest_any_status_order_ut = Some(
                    entry
                        .earliest_any_status_order_ut
                        .map_or(ut, |prev| prev.min(ut)),
                );
            }
        };

        for ct in distinct_ct_opts.iter().flatten().copied() {
            if check_processor_timestamp_not_future(
                phase,
                &format!("capture {cap_id} on order {order_id}"),
                "create_time",
                ct,
                observed_at,
            )
            .is_ok()
            {
                report
                    .non_future_create_times_by_id
                    .entry(cap_id.to_owned())
                    .or_default()
                    .insert(ct);
            }
        }
        for ut in distinct_ut_opts.iter().flatten().copied() {
            if check_processor_timestamp_not_future(
                phase,
                &format!("capture {cap_id} on order {order_id}"),
                "update_time",
                ut,
                observed_at,
            )
            .is_ok()
            {
                report
                    .non_future_update_times_by_id
                    .entry(cap_id.to_owned())
                    .or_default()
                    .insert(ut);
            }
        }

        let mut group_err: Option<String> = None;
        let mut new_intra_conflict: Option<String> = None;

        if let Some(raw_ct) = unparseable_ct {
            let err = format!(
                "{phase} of capture {cap_id} on order {order_id} has unparseable create_time={:?}",
                Some(raw_ct)
            );
            if caps.len() > 1 {
                new_intra_conflict = Some(err.clone());
            }
            group_err = Some(err);
        }
        if let Some(raw_ut) = unparseable_ut {
            let err = format!(
                "{phase} of capture {cap_id} on order {order_id} has unparseable update_time={:?}",
                Some(raw_ut)
            );
            if caps.len() > 1 && new_intra_conflict.is_none() {
                new_intra_conflict = Some(err.clone());
            }
            if group_err.is_none() {
                group_err = Some(err);
            }
        }
        if unparseable_ct.is_none() && distinct_ct_opts.len() > 1 {
            let vals: Vec<String> = distinct_ct_opts.iter().map(format_opt_ts).collect();
            let err = format!(
                "{phase} of capture {cap_id} on order {order_id} returned conflicting create_time values within one response ({})",
                vals.join(", ")
            );
            if new_intra_conflict.is_none() {
                new_intra_conflict = Some(err.clone());
            }
            if group_err.is_none() {
                group_err = Some(err);
            }
        }
        if unparseable_ut.is_none() && distinct_ut_opts.len() > 1 {
            let vals: Vec<String> = distinct_ut_opts.iter().map(format_opt_ts).collect();
            let err = format!(
                "{phase} of capture {cap_id} on order {order_id} returned conflicting update_time values within one response ({})",
                vals.join(", ")
            );
            if new_intra_conflict.is_none() {
                new_intra_conflict = Some(err.clone());
            }
            if group_err.is_none() {
                group_err = Some(err);
            }
        }

        if let Some(conflict) = new_intra_conflict {
            if candidate.intra_response_conflict_err.is_none() {
                candidate.intra_response_conflict_err = Some(conflict);
            }
        }

        let (cap_err, cap_direct_err): (Option<String>, Option<String>) =
            if candidate.intra_response_conflict_err.is_some() && group_err.is_some() {
                record_group_order_uts(&mut candidate);
                let validated_scratch_cts: Vec<OffsetDateTime> = distinct_ct_opts
                    .iter()
                    .flatten()
                    .copied()
                    .filter_map(|ct| {
                        let mut scratch = candidate.clone();
                        let obs = CaptureGroupObservation {
                            create_time: Some(ct),
                            update_time: None,
                            is_active: active_status.is_some(),
                            active_status,
                            active_order_ut,
                            post_capture_status,
                            post_capture_order_ut,
                            any_status_order_ut: order_ut,
                        };
                        record_single_capture_timestamps(
                            &mut scratch,
                            phase,
                            order_id,
                            cap_id,
                            Some(obs),
                            known_order_ct,
                            cap_monotonicity,
                            observed_at,
                        )
                        .validated_create_time
                    })
                    .collect();
                let min_validated_scratch_ct = validated_scratch_cts.iter().copied().min();
                let validated_scratch_uts: Vec<OffsetDateTime> = distinct_ut_opts
                    .iter()
                    .flatten()
                    .copied()
                    .filter_map(|ut| {
                        let mut scratch = candidate.clone();
                        let obs = CaptureGroupObservation {
                            create_time: min_validated_scratch_ct,
                            update_time: Some(ut),
                            is_active: active_status.is_some(),
                            active_status,
                            active_order_ut,
                            post_capture_status,
                            post_capture_order_ut,
                            any_status_order_ut: order_ut,
                        };
                        record_single_capture_timestamps(
                            &mut scratch,
                            phase,
                            order_id,
                            cap_id,
                            Some(obs),
                            known_order_ct,
                            cap_monotonicity,
                            observed_at,
                        )
                        .validated_update_time
                    })
                    .collect();
                if let Some(max_ut) = validated_scratch_uts.iter().copied().max() {
                    report
                        .validated_update_time_floors_by_id
                        .insert(cap_id.to_owned(), max_ut);
                }
                if !validated_scratch_uts.is_empty() {
                    report
                        .validated_update_times_set_by_id
                        .entry(cap_id.to_owned())
                        .or_default()
                        .extend(validated_scratch_uts.iter().copied());
                }
                (group_err.clone(), group_err)
            } else {
                let group_ct = if unparseable_ct.is_none() && distinct_ct_opts.len() == 1 {
                    distinct_ct_opts.into_iter().next().flatten()
                } else {
                    None
                };
                let group_ut = if unparseable_ut.is_none() && distinct_ut_opts.len() == 1 {
                    distinct_ut_opts.into_iter().next().flatten()
                } else {
                    None
                };
                let obs = CaptureGroupObservation {
                    create_time: group_ct,
                    update_time: group_ut,
                    is_active: active_status.is_some(),
                    active_status,
                    active_order_ut,
                    post_capture_status,
                    post_capture_order_ut,
                    any_status_order_ut: order_ut,
                };
                let res = record_single_capture_timestamps(
                    &mut candidate,
                    phase,
                    order_id,
                    cap_id,
                    Some(obs),
                    known_order_ct,
                    cap_monotonicity,
                    observed_at,
                );
                if let Some(ut) = res.validated_update_time {
                    report
                        .validated_update_times_by_id
                        .insert(cap_id.to_owned(), ut);
                    report
                        .validated_update_times_set_by_id
                        .entry(cap_id.to_owned())
                        .or_default()
                        .insert(ut);
                    report
                        .validated_update_time_floors_by_id
                        .insert(cap_id.to_owned(), ut);
                }
                let fresh_err = group_err.or(res.err);
                if let Some(ref err) = fresh_err {
                    if candidate.prior_conflict_err.is_none() {
                        candidate.prior_conflict_err = Some(err.clone());
                    }
                }
                let cap_err = if let Some(prev_conflict) =
                    initial_entry.intra_response_conflict_err.clone()
                {
                    candidate.create_time = initial_entry.create_time;
                    candidate.earliest_update_time = initial_entry.earliest_update_time;
                    candidate.latest_update_time = initial_entry.latest_update_time;
                    candidate.intra_response_conflict_err = Some(prev_conflict.clone());
                    fresh_err.clone().or(Some(prev_conflict))
                } else {
                    fresh_err
                        .clone()
                        .or_else(|| initial_entry.prior_conflict_err.clone())
                };
                (cap_err, fresh_err)
            };

        if cap_err.is_none() || candidate != initial_entry {
            cap_times.insert(cap_id.to_owned(), candidate);
        }
        if let Some(err) = cap_direct_err {
            if report.first_direct_timing_err.is_none() {
                report.first_direct_timing_err = Some(err);
            }
        }
        if let Some(err) = cap_err {
            if report.first_timing_err.is_none() {
                report.first_timing_err = Some(err.clone());
            }
            report
                .timing_errs_by_id
                .entry(cap_id.to_owned())
                .or_insert(err);
        }
    }

    if let Some(order_ct) = known_order_ct {
        let mut existing_ids: Vec<String> = cap_times.keys().cloned().collect();
        existing_ids.sort_unstable();
        for cap_id in existing_ids {
            let mut candidate = cap_times[&cap_id].clone();
            let res = record_single_capture_timestamps(
                &mut candidate,
                phase,
                order_id,
                &cap_id,
                None,
                Some(order_ct),
                UpdateTimeMonotonicity::Enforce,
                observed_at,
            );
            if let Some(err) = res.err {
                if candidate.prior_conflict_err.is_none() {
                    candidate.prior_conflict_err = Some(err.clone());
                }
                cap_times.insert(cap_id.clone(), candidate);
                if report.first_direct_timing_err.is_none() {
                    report.first_direct_timing_err = Some(err.clone());
                }
                if report.first_timing_err.is_none() {
                    report.first_timing_err = Some(err.clone());
                }
                report.timing_errs_by_id.entry(cap_id).or_insert(err);
            } else {
                cap_times.insert(cap_id, candidate);
            }
        }
    }

    report
}

#[derive(Clone, Copy, Debug, Default)]
struct E14SharedReadErrors<'a> {
    order_ts_err: Option<&'a str>,
    cap_shape_err: Option<&'a str>,
    cap_timing_err: Option<&'a str>,
    status_err: Option<&'a str>,
}

impl<'a> E14SharedReadErrors<'a> {
    fn format_for(&self, subject: &str, order_id: &str) -> Option<String> {
        if let Some(ts_err) = self.order_ts_err.or(self.cap_timing_err) {
            return Some(format!(
                "later E14 read of {subject} {order_id} had conflicting timestamps: {ts_err}"
            ));
        }
        if let Some(shape_err) = self.cap_shape_err {
            return Some(format!(
                "later E14 read of {subject} {order_id} had invalid captures: {shape_err}"
            ));
        }
        if let Some(status_err) = self.status_err {
            return Some(format!(
                "later E14 read of {subject} {order_id} had inconsistent order status: {status_err}"
            ));
        }
        None
    }
}

struct E17ObservedOrder {
    order_id: String,
    expected_cap_id: String,
    prior_capture_ids: HashSet<String>,
    cap_times: HashMap<String, ObservedCaptureTimes>,
    earliest_completed_order_ut: Option<OffsetDateTime>,
    pending_clock: PendingSettlementClock,
    before_max_prior_ts: Option<OffsetDateTime>,
    capture_started_at: OffsetDateTime,
    base_passed: bool,
    base_detail: String,
    non_clock_violations: Vec<String>,
}

/// Updates E17's tracked payment-timing state when a later shared E14 read
/// returns the same order ID, even if E16 failed on an unrelated replay error.
/// Always feeds the shared read into `obs.pending_clock` (so a later read can
/// both surface a new pending-vs-settlement violation and rule out an earlier
/// impossible sibling `create_time`), while keeping unrelated E16 errors and
/// unrelated capture timing violations confined to E16/E14.
#[allow(clippy::too_many_arguments)]
fn update_shared_order_timing_against_e17(
    obs: &mut E17ObservedOrder,
    read: &Result<PaypalOrder, PaypalError>,
    e14_order_ts_err: Option<&str>,
    known_order_ct: Option<OffsetDateTime>,
    validated_order_ct: Option<OffsetDateTime>,
    validated_order_ut: Option<OffsetDateTime>,
    now: OffsetDateTime,
) {
    let Ok(order) = read else {
        return;
    };
    if order.id != obs.order_id {
        return;
    }
    if let Some(ts_err) = e14_order_ts_err {
        push_unique_e17_violation(
            &mut obs.non_clock_violations,
            format!(
                "later E14 read of shared order {} had conflicting timestamps: {ts_err}",
                obs.order_id
            ),
        );
    }
    let cap_report = record_all_order_capture_timestamps(
        &mut obs.cap_times,
        "later E14 read",
        &obs.order_id,
        order,
        known_order_ct,
        CaptureUpdateTimeMonotonicity::Enforce,
        now,
    );
    obs.pending_clock.record_response(
        "later E14 read",
        order,
        &obs.expected_cap_id,
        validated_order_ct,
        validated_order_ut,
        &cap_report,
    );
    if e14_order_ts_err.is_some() {
        return;
    }
    if let Some(err) =
        cap_report.relevant_e17_timing_err(&obs.expected_cap_id, &obs.prior_capture_ids)
    {
        push_unique_e17_violation(&mut obs.non_clock_violations, err);
        return;
    }
    if let Err(err) = check_prior_capture_create_times_precede_expected(
        "later E14 read",
        &obs.order_id,
        order,
        &obs.expected_cap_id,
        &obs.prior_capture_ids,
        &obs.cap_times,
        obs.earliest_completed_order_ut,
        obs.before_max_prior_ts,
    ) {
        push_unique_e17_violation(&mut obs.non_clock_violations, err);
        return;
    }
    if let Err(err) = check_immediate_capture_not_predating_request(
        "later E14 read",
        &obs.order_id,
        order,
        &obs.expected_cap_id,
        &obs.cap_times,
        obs.earliest_completed_order_ut,
        obs.capture_started_at,
    ) {
        push_unique_e17_violation(&mut obs.non_clock_violations, err);
    }
}

struct E16ObservedOrder {
    order_id: String,
    expected_cap_id: String,
    prior_capture_ids: HashSet<String>,
    snapshot: CaptureSnapshot,
    cap_times: HashMap<String, ObservedCaptureTimes>,
    earliest_completed_order_ut: Option<OffsetDateTime>,
    is_retention: bool,
    /// Pending-vs-settlement timestamp clock observed on an immediate E16
    /// order, carried through the post-replay read so a later E14 read
    /// enforces the exact same order-independent cross-field monotonicity
    /// invariant.
    pending_clock: PendingSettlementClock,
    /// Maximum timestamp observed on the pre-capture `before` snapshot
    /// (`order.update_time` and prior captures' `update_time`s) prior to
    /// `POST /capture` — never updated from post-capture reads — so shared E14
    /// enforces the same pre-capture floor on `expected_cap_id`.
    before_max_prior_ts: Option<OffsetDateTime>,
    /// Supplied `--paypal-retention-captured-at` for retention orders, retained
    /// even when `before_ret` omitted `order.create_time` or skipped as `< 6 h`
    /// so a later E14 read supplying `order.create_time > ret_at` fails closed.
    retention_captured_at: Option<OffsetDateTime>,
    /// `(order_ct, ret_at, required_retention, replay_started_at)` populated
    /// when E16 passed on this retention order so a later E14 read supplying
    /// `capture.create_time` verifies the 6 h age floor at the time the replay
    /// actually started (not the later E14 response time).
    retention_age_floor: Option<(
        OffsetDateTime,
        OffsetDateTime,
        time::Duration,
        OffsetDateTime,
    )>,
}

/// Validates a later E14 read of an order ID shared with E16's immediate
/// (`--paypal-approved-order`) or retention (`--paypal-retention-order`) sample
/// so E16 can never stay `Passed` (or `Skipped`) when E14 observes a second
/// payment, vanished capture, wrong order ID, non-`CAPTURE` intent, decode/shape
/// failure, conflicting order/capture timestamps (including earlier capture
/// `update_time` preceding a later-supplied `create_time` or a backdated
/// `PENDING -> COMPLETED` transition), or an insufficiently aged retention capture.
fn check_shared_order_against_e16(
    obs: &E16ObservedOrder,
    read: &Result<PaypalOrder, PaypalError>,
    e14_errs: E14SharedReadErrors<'_>,
    known_order_ct: Option<OffsetDateTime>,
    validated_order_ct: Option<OffsetDateTime>,
    validated_order_ut: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Result<(), String> {
    let order = match read {
        Ok(order) => order,
        Err(err) => {
            return Err(format!(
                "later E14 read of shared order {} failed: {}",
                obs.order_id,
                format_paypal_err_shape(err)
            ));
        }
    };
    if let Some(err) = e14_errs.format_for("shared order", &obs.order_id) {
        return Err(err);
    }
    if order.id == obs.order_id {
        check_order_read_capture_intent("later E14 read", &obs.order_id, order)?;
    }
    let e14_snap = capture_snapshot(order);
    if !obs.is_retention {
        if order.id != obs.order_id
            || !immediate_replay_captures_match(&obs.snapshot, &e14_snap, &obs.expected_cap_id)
        {
            return Err(format!(
                "later E14 read of shared approved order {} violated E16 single-capture invariant (order_id={}, expected_capture={}, prior_captures={:?}, e14_captures={:?}, e14_completed={:?}, e14_pending={:?})",
                obs.order_id,
                order.id,
                obs.expected_cap_id,
                obs.snapshot.all_captures,
                e14_snap.all_captures,
                e14_snap.completed_ids,
                e14_snap.pending_ids,
            ));
        }
        check_order_status_for_active_captures("later E14 read", &obs.order_id, order)?;
        let mut cap_times = obs.cap_times.clone();
        let cap_report = record_all_order_capture_timestamps(
            &mut cap_times,
            "later E14 read",
            &obs.order_id,
            order,
            known_order_ct,
            CaptureUpdateTimeMonotonicity::Enforce,
            now,
        );
        if let Some(err) = cap_report.first_any_err() {
            return Err(err);
        }
        check_expected_capture_order_update_time(
            "later E14 read",
            &obs.order_id,
            order,
            &obs.expected_cap_id,
            &cap_times,
            obs.earliest_completed_order_ut,
        )?;
        let mut pending_clock = obs.pending_clock.clone();
        pending_clock.record_response(
            "later E14 read",
            order,
            &obs.expected_cap_id,
            validated_order_ct,
            validated_order_ut,
            &cap_report,
        );
        pending_clock.evaluate(&obs.order_id, &obs.expected_cap_id)?;
        check_prior_capture_create_times_precede_expected(
            "later E14 read",
            &obs.order_id,
            order,
            &obs.expected_cap_id,
            &obs.prior_capture_ids,
            &cap_times,
            obs.earliest_completed_order_ut,
            obs.before_max_prior_ts,
        )?;
        return Ok(());
    }
    let expected_completed = vec![obs.expected_cap_id.clone()];
    let e14_disallowed = e14_snap.disallowed_other_captures(Some(&obs.expected_cap_id));
    let expected_entries = order
        .all_captures()
        .filter(|c| c.id == obs.expected_cap_id)
        .count();
    let captures_ok = order.id == obs.order_id
        && e14_snap.all_captures == obs.snapshot.all_captures
        && e14_snap.completed_ids == expected_completed
        && e14_snap.pending_ids.is_empty()
        && e14_disallowed.is_empty()
        && expected_entries == 1;
    if !captures_ok {
        return Err(format!(
            "later E14 read of shared retention order {} violated E16 single-capture invariant (order_id={}, expected_completed={expected_completed:?}, prior_captures={:?}, e14_captures={:?}, e14_completed={:?}, e14_pending={:?}, e14_disallowed={e14_disallowed:?})",
            obs.order_id,
            order.id,
            obs.snapshot.all_captures,
            e14_snap.all_captures,
            e14_snap.completed_ids,
            e14_snap.pending_ids,
        ));
    }
    check_order_status_for_active_captures("later E14 read", &obs.order_id, order)?;
    let effective_order_ct = obs
        .retention_age_floor
        .map(|(order_ct, _, _, _)| order_ct)
        .or(known_order_ct);
    if let (Some(ret_at), Some(order_ct)) = (obs.retention_captured_at, effective_order_ct) {
        if ret_at < order_ct {
            return Err(format!(
                "supplied --paypal-retention-captured-at ({}) precedes later E14 read of shared retention order {} create_time ({})",
                format_rfc3339_instant(ret_at),
                obs.order_id,
                format_rfc3339_instant(order_ct),
            ));
        }
    }
    let mut cap_times = obs.cap_times.clone();
    let cap_report = record_all_order_capture_timestamps(
        &mut cap_times,
        "later E14 read",
        &obs.order_id,
        order,
        effective_order_ct,
        CaptureUpdateTimeMonotonicity::Enforce,
        now,
    );
    if let Some(err) = cap_report.first_any_err() {
        return Err(err);
    }
    check_expected_capture_order_update_time(
        "later E14 read",
        &obs.order_id,
        order,
        &obs.expected_cap_id,
        &cap_times,
        obs.earliest_completed_order_ut,
    )?;
    if let Some((order_ct, ret_at, required_retention, replay_started_at)) = obs.retention_age_floor
    {
        let _ = inspect_retention_response_timestamps(
            "later E14 read",
            order,
            &obs.order_id,
            &obs.expected_cap_id,
            order_ct,
            ret_at,
            now,
        )?;
        if let Some(ct) = cap_times
            .get(&obs.expected_cap_id)
            .and_then(|t| t.create_time)
        {
            let elapsed = replay_started_at - ret_at.max(ct);
            if elapsed < required_retention {
                return Err(format!(
                    "later E14 read of shared retention order {} reported capture {} create_time ({}) younger than required retention at replay time ({} < {})",
                    obs.order_id,
                    obs.expected_cap_id,
                    format_rfc3339_instant(ct),
                    format_elapsed_duration(elapsed),
                    format_elapsed_duration(required_retention),
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum E8Verdict {
    AutoCaptured,
    NotAutoCaptured,
    Skipped,
    Failed,
}

#[derive(Clone, Debug)]
struct E8Evaluation {
    verdict: E8Verdict,
    status: ProbeStatus,
    detail: String,
    intent: Option<String>,
    is_paypal_wallet: bool,
    processing_instruction: Option<String>,
    order_status: Option<String>,
}

struct E8ObservedOrder {
    order_id: String,
    first_eval: E8Evaluation,
    first_snap: CaptureSnapshot,
    first_order_ct: Option<OffsetDateTime>,
    first_order_ut: Option<OffsetDateTime>,
    cap_times: HashMap<String, ObservedCaptureTimes>,
    create_ids: (String, String),
}

/// Evaluates an instructed PayPal wallet order for claim E8 using identical
/// criteria on both E8's initial read and any later shared E14 read. Only
/// captures whose own status is `COMPLETED` or `PENDING` on a `COMPLETED` order
/// count as auto-captured (a `COMPLETED` order with only `DECLINED`, `FAILED`,
/// `REFUNDED`, `PARTIALLY_REFUNDED`, `REVERSED`, or unknown captures stays
/// inconclusive; a `COMPLETED`/`PENDING` capture on a contradictory order
/// status such as `PAYER_ACTION_REQUIRED`, `APPROVED`, or `VOIDED` fails).
///
/// `window_now` is sampled BEFORE the HTTP GET starts so a slow response cannot
/// pad an early snapshot across `CAPTURE_READ_SETTLE`; `observed_at` is sampled
/// AFTER the HTTP GET returns for future processor timestamp skew checks.
#[allow(clippy::too_many_arguments)]
fn evaluate_e8_order(
    order: &PaypalOrder,
    expected_id: &str,
    approved_instructed_at: Option<OffsetDateTime>,
    known_order_ct: Option<OffsetDateTime>,
    known_order_ut: Option<OffsetDateTime>,
    known_cap_times: Option<&HashMap<String, ObservedCaptureTimes>>,
    window_now: OffsetDateTime,
    observed_at: OffsetDateTime,
    create_ids: (&str, &str),
) -> E8Evaluation {
    let intent = order.intent.clone();
    let is_paypal_wallet = order.is_paypal_wallet_payment_source();
    let processing_instruction = order.processing_instruction.clone();
    let order_status = order.status.clone();
    let make = |verdict: E8Verdict, status: ProbeStatus, detail: String| E8Evaluation {
        verdict,
        status,
        detail,
        intent: intent.clone(),
        is_paypal_wallet,
        processing_instruction: processing_instruction.clone(),
        order_status: order_status.clone(),
    };

    if order.id != expected_id {
        return make(
            E8Verdict::Failed,
            ProbeStatus::Failed,
            format!(
                "instructed order read returned wrong id {} (expected {expected_id})",
                order.id
            ),
        );
    }
    if order.intent.as_deref() != Some("CAPTURE") {
        return make(
            E8Verdict::Failed,
            ProbeStatus::Failed,
            format!(
                "order {} has intent={:?} (expected CAPTURE); cannot establish PayPal wallet auto-capture",
                order.id, order.intent
            ),
        );
    }
    if !is_paypal_wallet {
        return make(
            E8Verdict::Failed,
            ProbeStatus::Failed,
            format!(
                "order {} payment_source={:?} is not a PayPal wallet payment (expected payment_source.paypal only); cannot establish PayPal wallet auto-capture",
                order.id, order.payment_source
            ),
        );
    }
    // Validate order and capture timestamps BEFORE the processing_instruction
    // skip return so unparseable or inverted timestamps always fail closed.
    if order.create_time.is_some() && order.created_at().is_none() {
        return make(
            E8Verdict::Failed,
            ProbeStatus::Failed,
            format!(
                "instructed order {} has unparseable create_time={:?}",
                order.id, order.create_time
            ),
        );
    }
    if order.update_time.is_some() && order.updated_at().is_none() {
        return make(
            E8Verdict::Failed,
            ProbeStatus::Failed,
            format!(
                "instructed order {} has unparseable update_time={:?}",
                order.id, order.update_time
            ),
        );
    }
    if let Some(ct) = order.created_at() {
        if let Err(err) = check_processor_timestamp_not_future(
            "E8 instructed order read",
            &format!("order {}", order.id),
            "create_time",
            ct,
            observed_at,
        ) {
            return make(E8Verdict::Failed, ProbeStatus::Failed, err);
        }
    }
    if let Some(ut) = order.updated_at() {
        if let Err(err) = check_processor_timestamp_not_future(
            "E8 instructed order read",
            &format!("order {}", order.id),
            "update_time",
            ut,
            observed_at,
        ) {
            return make(E8Verdict::Failed, ProbeStatus::Failed, err);
        }
    }
    let effective_ct = order.created_at().or(known_order_ct);
    if let Some(supplied_at) = approved_instructed_at {
        if supplied_at > window_now {
            return make(
                E8Verdict::Failed,
                ProbeStatus::Failed,
                format!(
                    "supplied --paypal-approved-instructed-at ({}) is in the future (now={})",
                    format_rfc3339_instant(supplied_at),
                    format_rfc3339_instant(window_now)
                ),
            );
        }
    }
    if let (Some(created_at), Some(supplied_at)) = (effective_ct, approved_instructed_at) {
        if supplied_at < created_at {
            return make(
                E8Verdict::Failed,
                ProbeStatus::Failed,
                format!(
                    "supplied --paypal-approved-instructed-at ({}) precedes instructed order {} create_time ({})",
                    format_rfc3339_instant(supplied_at),
                    order.id,
                    format_rfc3339_instant(created_at)
                ),
            );
        }
    }
    if let (Some(created_at), Some(updated_at)) = (effective_ct, order.updated_at()) {
        if updated_at < created_at {
            return make(
                E8Verdict::Failed,
                ProbeStatus::Failed,
                format!(
                    "instructed order {} update_time ({}) precedes create_time ({})",
                    order.id,
                    format_rfc3339_instant(updated_at),
                    format_rfc3339_instant(created_at)
                ),
            );
        }
    }
    let mut single_read_caps: HashMap<String, ObservedCaptureTimes> = HashMap::new();
    let cap_report = record_all_order_capture_timestamps(
        &mut single_read_caps,
        "E8 instructed order read",
        expected_id,
        order,
        effective_ct,
        CaptureUpdateTimeMonotonicity::Enforce,
        observed_at,
    );
    if let Some(cap_ts_err) = cap_report.first_any_err() {
        return make(E8Verdict::Failed, ProbeStatus::Failed, cap_ts_err);
    }
    if let Err(status_err) =
        check_order_status_for_active_captures("E8 instructed order read", expected_id, order)
    {
        return make(E8Verdict::Failed, ProbeStatus::Failed, status_err);
    }
    if order.processing_instruction.as_deref() != Some(PAYPAL_AUTO_CAPTURE_INSTRUCTION) {
        return make(
            E8Verdict::Skipped,
            ProbeStatus::Skipped,
            format!(
                "order {} has processing_instruction={:?} (expected {PAYPAL_AUTO_CAPTURE_INSTRUCTION}); cannot confirm E8",
                order.id, order.processing_instruction
            ),
        );
    }

    let status = order.status.as_deref();
    let has_any_cap = order.has_any_capture();
    let has_completed_or_pending_cap =
        order.completed_capture().is_some() || order.pending_capture().is_some();
    if has_completed_or_pending_cap {
        if let Some(supplied_at) = approved_instructed_at {
            let effective_order_ut = order.updated_at().or(known_order_ut);
            if let Some(order_ut) = effective_order_ut {
                if order_ut < supplied_at {
                    return make(
                        E8Verdict::Failed,
                        ProbeStatus::Failed,
                        format!(
                            "instructed wallet order {} update_time ({}) precedes supplied --paypal-approved-instructed-at ({}); cannot attribute capture to this approval",
                            order.id,
                            format_rfc3339_instant(order_ut),
                            format_rfc3339_instant(supplied_at)
                        ),
                    );
                }
            }
            let mut all_active_caps_have_ts = true;
            for cap in order
                .all_captures()
                .filter(|c| matches!(c.status.as_deref(), Some("COMPLETED" | "PENDING")))
            {
                let prior_times = known_cap_times.and_then(|m| m.get(&cap.id));
                let effective_cap_ct = cap
                    .created_at()
                    .or_else(|| prior_times.and_then(|t| t.create_time));
                let effective_cap_ut = cap
                    .updated_at()
                    .or_else(|| prior_times.and_then(|t| t.earliest_update_time));
                if effective_cap_ct.is_none() && effective_cap_ut.is_none() {
                    all_active_caps_have_ts = false;
                }
                if let Some(ct) = effective_cap_ct {
                    if ct < supplied_at {
                        return make(
                            E8Verdict::Failed,
                            ProbeStatus::Failed,
                            format!(
                                "instructed wallet order {} capture {} create_time ({}) precedes supplied --paypal-approved-instructed-at ({}); cannot attribute capture to this approval",
                                order.id,
                                cap.id,
                                format_rfc3339_instant(ct),
                                format_rfc3339_instant(supplied_at)
                            ),
                        );
                    }
                }
                if let Some(ut) = effective_cap_ut {
                    if ut < supplied_at {
                        return make(
                            E8Verdict::Failed,
                            ProbeStatus::Failed,
                            format!(
                                "instructed wallet order {} capture {} update_time ({}) precedes supplied --paypal-approved-instructed-at ({}); cannot attribute capture to this approval",
                                order.id,
                                cap.id,
                                format_rfc3339_instant(ut),
                                format_rfc3339_instant(supplied_at)
                            ),
                        );
                    }
                }
            }
            if effective_order_ut.is_none() && !all_active_caps_have_ts {
                return make(
                    E8Verdict::Skipped,
                    ProbeStatus::Skipped,
                    format!(
                        "instructed wallet order {} has COMPLETED/PENDING capture(s) without capture timestamps or order update_time; cannot verify capture occurred at or after supplied --paypal-approved-instructed-at ({})",
                        order.id,
                        format_rfc3339_instant(supplied_at)
                    ),
                );
            }
        }
        return make(
            E8Verdict::AutoCaptured,
            ProbeStatus::Passed,
            format!(
                "instructed wallet order {} auto-captured on approval (status={status:?}, captures={}; paypal_auto_capture=true); create with/without accepted ({}, {})",
                order.id,
                order.all_captures().count(),
                create_ids.0,
                create_ids.1
            ),
        );
    }
    if status == Some("APPROVED") && !has_any_cap {
        if effective_ct.is_none() {
            return make(
                E8Verdict::Skipped,
                ProbeStatus::Skipped,
                format!(
                    "instructed order {} is APPROVED with 0 captures but lacks valid RFC3339 create_time; cannot verify observation window",
                    order.id
                ),
            );
        }
        let observed_since = match (approved_instructed_at, order.updated_at()) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let required_settle =
            time::Duration::try_from(CAPTURE_READ_SETTLE).unwrap_or(time::Duration::MAX);
        return match observed_since {
            Some(since) if window_now - since >= required_settle => {
                let elapsed = window_now - since;
                make(
                    E8Verdict::NotAutoCaptured,
                    ProbeStatus::Passed,
                    format!(
                        "instructed wallet order {} stayed APPROVED with 0 captures past observation window (elapsed={} >= {}; paypal_auto_capture=false); create with/without accepted ({}, {})",
                        order.id,
                        format_elapsed_duration(elapsed),
                        format_elapsed_duration(required_settle),
                        create_ids.0,
                        create_ids.1
                    ),
                )
            }
            Some(since) => {
                let elapsed = window_now - since;
                make(
                    E8Verdict::Skipped,
                    ProbeStatus::Skipped,
                    format!(
                        "instructed order {} is APPROVED with 0 captures, but observation window has not elapsed (elapsed={} < required={}); auto-capture result still inconclusive",
                        order.id,
                        format_elapsed_duration(elapsed),
                        format_elapsed_duration(required_settle)
                    ),
                )
            }
            None => make(
                E8Verdict::Skipped,
                ProbeStatus::Skipped,
                format!(
                    "instructed order {} is APPROVED with 0 captures but lacks RFC3339 update_time (or --paypal-approved-instructed-at); cannot verify observation window since approval",
                    order.id
                ),
            ),
        };
    }

    make(
        E8Verdict::Skipped,
        ProbeStatus::Skipped,
        format!(
            "instructed order {} has status={status:?} captures={} with no COMPLETED/PENDING capture (post-approval outcome inconclusive)",
            order.id,
            order.all_captures().count()
        ),
    )
}

/// Reconciles E8's initial read with a later E14 read on the same order ID.
/// Returns `Some((new_status, new_detail))` when E8 must be updated (replacing
/// the initial detail so downgraded outcomes never retain stale
/// `paypal_auto_capture=true`/`false` claims): downgraded to `Failed` on
/// decode/order/metadata/timestamp/capture/auto-capture contradiction, or
/// downgraded from `Passed` to `Skipped` when the second read renders a
/// sample inconclusive without a hard contradiction.
fn reconcile_e8_second_read(
    obs: &E8ObservedOrder,
    e14_read: &Result<PaypalOrder, PaypalError>,
    e14_errs: E14SharedReadErrors<'_>,
    known_order_ct: Option<OffsetDateTime>,
    approved_instructed_at: Option<OffsetDateTime>,
    window_now: OffsetDateTime,
    observed_at: OffsetDateTime,
) -> Option<(ProbeStatus, String)> {
    if obs.first_eval.verdict == E8Verdict::Failed {
        return None;
    }
    let order = match e14_read {
        Ok(order) => order,
        Err(err) => {
            return Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed order {} failed: {}",
                    obs.order_id,
                    format_paypal_err_shape(err)
                ),
            ));
        }
    };
    if order.id != obs.order_id {
        return Some((
            ProbeStatus::Failed,
            format!(
                "later E14 read of shared instructed order {} returned wrong order id {}",
                obs.order_id, order.id
            ),
        ));
    }
    if let Some(err) = e14_errs.format_for("shared instructed order", &obs.order_id) {
        return Some((ProbeStatus::Failed, err));
    }
    let mut cap_times = obs.cap_times.clone();
    let cap_report = record_all_order_capture_timestamps(
        &mut cap_times,
        "later E14 read",
        &obs.order_id,
        order,
        known_order_ct,
        CaptureUpdateTimeMonotonicity::Enforce,
        observed_at,
    );
    if let Some(cap_ts_err) = cap_report.first_timing_err {
        return Some((
            ProbeStatus::Failed,
            format!(
                "later E14 read of shared instructed order {} had conflicting capture timestamps: {cap_ts_err}",
                obs.order_id
            ),
        ));
    }
    if let Some(shape_err) = cap_report.shape_err {
        return Some((
            ProbeStatus::Failed,
            format!(
                "later E14 read of shared instructed order {} had invalid captures: {shape_err}",
                obs.order_id
            ),
        ));
    }
    // Every timestamp already present in Read 1 (order create/update time and
    // every Read 1 capture's create/update time, regardless of status or list
    // order), plus any Read 1 capture's `create_time` first revealed on Read 2.
    // Subsequent Read 2 `update_time`s on other captures are kept separate so a
    // later update on another capture cannot falsely fail an earlier completion.
    let first_snap_max_ts = obs
        .first_order_ct
        .into_iter()
        .chain(obs.first_order_ut)
        .chain(
            obs.cap_times
                .values()
                .flat_map(|t| t.create_time.into_iter().chain(t.latest_update_time)),
        )
        .chain(
            obs.first_snap
                .all_captures
                .iter()
                .filter_map(|(id, _)| cap_times.get(id).and_then(|t| t.create_time)),
        )
        .max();
    for cap_id in &obs.first_snap.pending_ids {
        if let Err(err) = check_pending_to_completed_timestamps(
            "later E14 read",
            &obs.order_id,
            cap_id,
            order,
            obs.first_order_ut,
            first_snap_max_ts,
        ) {
            return Some((ProbeStatus::Failed, err));
        }
    }
    for (cap_id, first_status) in &obs.first_snap.all_captures {
        if first_status.as_deref() == Some("PARTIALLY_REFUNDED") {
            for cap in order
                .all_captures()
                .filter(|c| c.id == *cap_id && c.status.as_deref() == Some("REFUNDED"))
            {
                if let Some(cap_ut) = cap.updated_at() {
                    if let Some(first_ut) = obs.first_order_ut {
                        if cap_ut < first_ut {
                            return Some((
                                ProbeStatus::Failed,
                                format!(
                                    "later E14 read of capture {cap_id} on order {} reported REFUNDED with update_time ({}) preceding PARTIALLY_REFUNDED order update_time ({})",
                                    obs.order_id,
                                    format_rfc3339_instant(cap_ut),
                                    format_rfc3339_instant(first_ut),
                                ),
                            ));
                        }
                    }
                    if let Some(snap_ts) = first_snap_max_ts {
                        if cap_ut < snap_ts {
                            return Some((
                                ProbeStatus::Failed,
                                format!(
                                    "later E14 read of capture {cap_id} on order {} reported REFUNDED with update_time ({}) preceding PARTIALLY_REFUNDED snapshot timestamp ({})",
                                    obs.order_id,
                                    format_rfc3339_instant(cap_ut),
                                    format_rfc3339_instant(snap_ts),
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }
    let second_eval = evaluate_e8_order(
        order,
        &obs.order_id,
        approved_instructed_at,
        known_order_ct,
        obs.first_order_ut,
        Some(&cap_times),
        window_now,
        observed_at,
        (&obs.create_ids.0, &obs.create_ids.1),
    );
    if second_eval.intent != obs.first_eval.intent {
        return Some((
            ProbeStatus::Failed,
            format!(
                "later E14 read of shared instructed order {} changed intent ({:?} -> {:?})",
                obs.order_id, obs.first_eval.intent, second_eval.intent
            ),
        ));
    }
    if second_eval.is_paypal_wallet != obs.first_eval.is_paypal_wallet {
        return Some((
            ProbeStatus::Failed,
            format!(
                "later E14 read of shared instructed order {} changed wallet payment_source (was_wallet={} -> now_wallet={}, payment_source={:?})",
                obs.order_id,
                obs.first_eval.is_paypal_wallet,
                second_eval.is_paypal_wallet,
                order.payment_source
            ),
        ));
    }
    if second_eval.processing_instruction != obs.first_eval.processing_instruction {
        return Some((
            ProbeStatus::Failed,
            format!(
                "later E14 read of shared instructed order {} changed processing_instruction ({:?} -> {:?})",
                obs.order_id,
                obs.first_eval.processing_instruction,
                second_eval.processing_instruction
            ),
        ));
    }
    if obs.first_eval.order_status.as_deref() == Some("COMPLETED")
        && second_eval.order_status.as_deref() != Some("COMPLETED")
    {
        return Some((
            ProbeStatus::Failed,
            format!(
                "later E14 read of shared instructed order {} regressed order status from COMPLETED to {:?}",
                obs.order_id, second_eval.order_status
            ),
        ));
    }
    if second_eval.verdict == E8Verdict::Failed {
        return Some((
            ProbeStatus::Failed,
            format!(
                "later E14 read of shared instructed order {} failed E8 checks: {}",
                obs.order_id, second_eval.detail
            ),
        ));
    }
    let second_snap = capture_snapshot(order);
    for (cap_id, first_status) in &obs.first_snap.all_captures {
        let second_matches: Vec<Option<&str>> = second_snap
            .all_captures
            .iter()
            .filter(|(id, _)| id == cap_id)
            .map(|(_, st)| st.as_deref())
            .collect();
        if second_matches.is_empty() {
            return Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed order {} dropped previously observed capture {cap_id} (first_status={first_status:?}, second_captures={:?})",
                    obs.order_id, second_snap.all_captures
                ),
            ));
        }
        if first_status.as_deref() == Some("COMPLETED")
            && !second_matches.iter().all(|st| *st == Some("COMPLETED"))
        {
            return Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed order {} regressed COMPLETED capture {cap_id} (second_statuses={second_matches:?})",
                    obs.order_id
                ),
            ));
        }
        if obs.first_eval.verdict == E8Verdict::AutoCaptured
            && first_status.as_deref() == Some("PENDING")
            && !second_matches
                .iter()
                .all(|st| matches!(*st, Some("PENDING" | "COMPLETED" | "DECLINED" | "FAILED")))
        {
            return Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed order {} changed PENDING capture {cap_id} to unexpected status (second_statuses={second_matches:?})",
                    obs.order_id
                ),
            ));
        }
        if matches!(
            first_status.as_deref(),
            Some("DECLINED" | "FAILED" | "REFUNDED" | "REVERSED")
        ) && !second_matches
            .iter()
            .all(|st| *st == first_status.as_deref())
        {
            return Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed order {} changed terminal/reversed capture {cap_id} ({first_status:?}) status (second_statuses={second_matches:?})",
                    obs.order_id
                ),
            ));
        }
        if first_status.as_deref() == Some("PARTIALLY_REFUNDED")
            && !second_matches
                .iter()
                .all(|st| matches!(*st, Some("PARTIALLY_REFUNDED" | "REFUNDED")))
        {
            return Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed order {} regressed PARTIALLY_REFUNDED capture {cap_id} (second_statuses={second_matches:?})",
                    obs.order_id
                ),
            ));
        }
    }
    if obs.first_eval.verdict == E8Verdict::AutoCaptured
        || obs.first_eval.order_status.as_deref() == Some("COMPLETED")
    {
        fn id_counts(snap: &CaptureSnapshot) -> HashMap<&str, usize> {
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for (id, _) in &snap.all_captures {
                *counts.entry(id.as_str()).or_insert(0) += 1;
            }
            counts
        }
        let first_counts = id_counts(&obs.first_snap);
        let second_counts = id_counts(&second_snap);
        if first_counts != second_counts {
            return Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed COMPLETED order {} altered capture set/multiplicity (first={:?}, second={:?})",
                    obs.order_id, obs.first_snap.all_captures, second_snap.all_captures
                ),
            ));
        }
    }
    let pending_settled_to_decline_or_failure = |cap_id: &str| {
        let mut saw_any = false;
        for (id, st) in &second_snap.all_captures {
            if id == cap_id {
                saw_any = true;
                if !matches!(st.as_deref(), Some("DECLINED" | "FAILED")) {
                    return false;
                }
            }
        }
        saw_any
    };
    let first_had_active_cap = obs.first_eval.verdict == E8Verdict::AutoCaptured
        || !obs.first_snap.completed_ids.is_empty()
        || !obs.first_snap.pending_ids.is_empty();
    if first_had_active_cap {
        if let Some(supplied_at) = approved_instructed_at {
            if let Some(order_ut) = order.updated_at() {
                if order_ut < supplied_at {
                    return Some((
                        ProbeStatus::Failed,
                        format!(
                            "later E14 read of shared instructed order {} showed order update_time ({}) preceding supplied --paypal-approved-instructed-at ({})",
                            obs.order_id,
                            format_rfc3339_instant(order_ut),
                            format_rfc3339_instant(supplied_at)
                        ),
                    ));
                }
            }
            for cap_id in obs
                .first_snap
                .completed_ids
                .iter()
                .chain(obs.first_snap.pending_ids.iter())
            {
                if let Some(times) = cap_times.get(cap_id) {
                    if let Some(ct) = times.create_time {
                        if ct < supplied_at {
                            return Some((
                                ProbeStatus::Failed,
                                format!(
                                    "later E14 read of shared instructed order {} showed capture {cap_id} create_time ({}) preceding supplied --paypal-approved-instructed-at ({})",
                                    obs.order_id,
                                    format_rfc3339_instant(ct),
                                    format_rfc3339_instant(supplied_at)
                                ),
                            ));
                        }
                    }
                    if let Some(ut) = times.earliest_update_time {
                        if ut < supplied_at {
                            return Some((
                                ProbeStatus::Failed,
                                format!(
                                    "later E14 read of shared instructed order {} showed capture {cap_id} update_time ({}) preceding supplied --paypal-approved-instructed-at ({})",
                                    obs.order_id,
                                    format_rfc3339_instant(ut),
                                    format_rfc3339_instant(supplied_at)
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }
    if obs.first_eval.verdict == E8Verdict::AutoCaptured {
        let active_ids = |snap: &CaptureSnapshot| -> Vec<String> {
            let mut ids: Vec<String> = snap
                .completed_ids
                .iter()
                .chain(snap.pending_ids.iter())
                .cloned()
                .collect();
            ids.sort();
            ids
        };
        let first_active = active_ids(&obs.first_snap);
        let second_active = active_ids(&second_snap);
        let all_second_were_active = second_active.iter().all(|id| first_active.contains(id));
        let all_completed_preserved = obs
            .first_snap
            .completed_ids
            .iter()
            .all(|id| second_snap.completed_ids.contains(id));
        let all_pending_valid = obs
            .first_snap
            .pending_ids
            .iter()
            .all(|id| second_active.contains(id) || pending_settled_to_decline_or_failure(id));
        if !(all_second_were_active && all_completed_preserved && all_pending_valid) {
            return Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed order {} changed COMPLETED/PENDING capture IDs ({first_active:?} -> {second_active:?})",
                    obs.order_id
                ),
            ));
        }
    }
    match (obs.first_eval.verdict, second_eval.verdict) {
        (E8Verdict::AutoCaptured, E8Verdict::AutoCaptured)
        | (E8Verdict::NotAutoCaptured, E8Verdict::NotAutoCaptured)
        | (E8Verdict::Skipped, _) => None,
        (E8Verdict::AutoCaptured, E8Verdict::Skipped)
            if obs.first_snap.completed_ids.is_empty()
                && !obs.first_snap.pending_ids.is_empty()
                && obs
                    .first_snap
                    .pending_ids
                    .iter()
                    .all(|id| pending_settled_to_decline_or_failure(id)) =>
        {
            Some((
                ProbeStatus::Skipped,
                format!(
                    "later E14 read of shared instructed order {} observed PENDING capture(s) {:?} settle to DECLINED/FAILED; auto-capture confirmation rendered inconclusive ({})",
                    obs.order_id, obs.first_snap.pending_ids, second_eval.detail
                ),
            ))
        }
        (E8Verdict::AutoCaptured, E8Verdict::NotAutoCaptured | E8Verdict::Skipped) => {
            let reason = if order.completed_capture().is_none() && order.pending_capture().is_none()
            {
                "lost its COMPLETED/PENDING capture"
            } else {
                "could no longer confirm auto-capture"
            };
            let suffix = if second_eval.verdict == E8Verdict::Skipped {
                format!(
                    "status={:?}, captures={:?}; {}",
                    order.status, second_snap.all_captures, second_eval.detail
                )
            } else {
                format!(
                    "status={:?}, captures={:?}",
                    order.status, second_snap.all_captures
                )
            };
            Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed order {} {reason} ({suffix})",
                    obs.order_id
                ),
            ))
        }
        (E8Verdict::NotAutoCaptured, E8Verdict::AutoCaptured) => {
            let transition = if !second_snap.completed_ids.is_empty()
                && !second_snap.pending_ids.is_empty()
            {
                "COMPLETED and PENDING captures"
            } else if !second_snap.completed_ids.is_empty() {
                "a COMPLETED capture"
            } else {
                "a PENDING capture"
            };
            Some((
                ProbeStatus::Failed,
                format!(
                    "later E14 read of shared instructed order {} observed {transition} after E8 reported 0 captures (status={:?}, captures={:?})",
                    obs.order_id, order.status, second_snap.all_captures
                ),
            ))
        }
        (E8Verdict::NotAutoCaptured, E8Verdict::Skipped) if order.has_any_capture() => Some((
            ProbeStatus::Failed,
            format!(
                "later E14 read of shared instructed order {} observed {} capture(s) after E8 reported 0 captures (status={:?}, captures={:?})",
                obs.order_id,
                order.all_captures().count(),
                order.status,
                second_snap.all_captures
            ),
        )),
        (E8Verdict::NotAutoCaptured, E8Verdict::Skipped) => Some((
            ProbeStatus::Skipped,
            format!(
                "later E14 read of shared instructed order {} rendered E8 inconclusive: {}",
                obs.order_id, second_eval.detail
            ),
        )),
        (E8Verdict::Failed, _) | (_, E8Verdict::Failed) => unreachable!(),
    }
}

/// Formats an RFC 3339 instant (with fractional seconds when present) for
/// diagnostic strings.
fn format_rfc3339_instant(ts: OffsetDateTime) -> String {
    ts.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| ts.to_string())
}

/// Formats an elapsed duration for display without ever rounding up across a
/// threshold (e.g. `21599.999999999s` floors to `21599.999s`, never `21600s`).
fn format_elapsed_duration(d: time::Duration) -> String {
    if d.subsec_nanoseconds() == 0 {
        return format!("{}s", d.whole_seconds());
    }
    if d.is_negative() {
        let abs = -d;
        let secs = abs.whole_seconds();
        let ns = abs.subsec_nanoseconds();
        let ms = ns / 1_000_000;
        if ms == 0 {
            format!("-{secs}.{ns:09}s")
        } else {
            format!("-{secs}.{ms:03}s")
        }
    } else {
        let secs = d.whole_seconds();
        let ns = d.subsec_nanoseconds();
        let ms = ns / 1_000_000;
        if ms == 0 {
            format!("{secs}.{ns:09}s")
        } else {
            format!("{secs}.{ms:03}s")
        }
    }
}

/// Validates order and expected-capture timestamps (`create_time`, `update_time`)
/// at full RFC 3339 nanosecond precision on a single E16 retention response
/// (`pre-replay read`, `retention replay`, or `post-replay read`). Returns
/// `(capture_create_time, capture_update_time)`.
fn inspect_retention_response_timestamps(
    phase: &str,
    order: &PaypalOrder,
    ret_order: &str,
    ret_cap: &str,
    baseline_order_ct: OffsetDateTime,
    ret_at: OffsetDateTime,
    observed_at: OffsetDateTime,
) -> Result<(Option<OffsetDateTime>, Option<OffsetDateTime>), String> {
    if order.create_time.is_some() && order.created_at().is_none() {
        return Err(format!(
            "{phase} of retention order {ret_order} has unparseable create_time={:?}",
            order.create_time
        ));
    }
    if let Some(ct) = order.created_at() {
        check_processor_timestamp_not_future(
            phase,
            &format!("retention order {ret_order}"),
            "create_time",
            ct,
            observed_at,
        )?;
        if ct != baseline_order_ct {
            return Err(format!(
                "{phase} of retention order {ret_order} returned contradictory create_time ({}) != pre-replay create_time ({})",
                format_rfc3339_instant(ct),
                format_rfc3339_instant(baseline_order_ct)
            ));
        }
    }
    if order.update_time.is_some() && order.updated_at().is_none() {
        return Err(format!(
            "{phase} of retention order {ret_order} has unparseable update_time={:?}",
            order.update_time
        ));
    }
    if let Some(updated_at) = order.updated_at() {
        check_processor_timestamp_not_future(
            phase,
            &format!("retention order {ret_order}"),
            "update_time",
            updated_at,
            observed_at,
        )?;
        if updated_at < baseline_order_ct {
            return Err(format!(
                "{phase} of retention order {ret_order} update_time ({}) precedes create_time ({})",
                format_rfc3339_instant(updated_at),
                format_rfc3339_instant(baseline_order_ct)
            ));
        }
    }
    if ret_at < baseline_order_ct {
        return Err(format!(
            "supplied --paypal-retention-captured-at ({}) precedes retention order {ret_order} create_time ({})",
            format_rfc3339_instant(ret_at),
            format_rfc3339_instant(baseline_order_ct)
        ));
    }
    let expected_cap = order.capture_by_id(ret_cap);
    if expected_cap.is_some_and(|c| c.create_time.is_some() && c.created_at().is_none()) {
        return Err(format!(
            "{phase} of retention capture {ret_cap} has unparseable create_time={:?}",
            expected_cap.and_then(|c| c.create_time.as_deref())
        ));
    }
    if expected_cap.is_some_and(|c| c.update_time.is_some() && c.updated_at().is_none()) {
        return Err(format!(
            "{phase} of retention capture {ret_cap} has unparseable update_time={:?}",
            expected_cap.and_then(|c| c.update_time.as_deref())
        ));
    }
    let cap_ct = expected_cap.and_then(crate::paypal::Capture::created_at);
    let cap_ut = expected_cap.and_then(crate::paypal::Capture::updated_at);
    if let Some(ct) = cap_ct {
        check_processor_timestamp_not_future(
            phase,
            &format!("retention capture {ret_cap} on order {ret_order}"),
            "create_time",
            ct,
            observed_at,
        )?;
        if ct < baseline_order_ct {
            return Err(format!(
                "{phase} of retention capture {ret_cap} create_time ({}) precedes retention order {ret_order} create_time ({})",
                format_rfc3339_instant(ct),
                format_rfc3339_instant(baseline_order_ct)
            ));
        }
    }
    if let Some(ut) = cap_ut {
        check_processor_timestamp_not_future(
            phase,
            &format!("retention capture {ret_cap} on order {ret_order}"),
            "update_time",
            ut,
            observed_at,
        )?;
        if ut < baseline_order_ct {
            return Err(format!(
                "{phase} of retention capture {ret_cap} update_time ({}) precedes retention order {ret_order} create_time ({})",
                format_rfc3339_instant(ut),
                format_rfc3339_instant(baseline_order_ct)
            ));
        }
        if let Some(ct) = cap_ct {
            if ut < ct {
                return Err(format!(
                    "{phase} of retention capture {ret_cap} update_time ({}) precedes capture create_time ({})",
                    format_rfc3339_instant(ut),
                    format_rfc3339_instant(ct)
                ));
            }
        }
    }
    Ok((cap_ct, cap_ut))
}

fn format_stripe_err_shape(err: &StripeError) -> String {
    match err {
        StripeError::Api { status, .. } => {
            let details = err.error_details();
            format!(
                "HTTP {status} (type={} code={} param={})",
                details.err_type.as_deref().unwrap_or("none"),
                details.code.as_deref().unwrap_or("none"),
                details.param.as_deref().unwrap_or("none")
            )
        }
        other => other.to_string(),
    }
}

fn format_paypal_err_shape(err: &PaypalError) -> String {
    let (name, issues) = err.error_names();
    match err {
        PaypalError::Api { status, .. } => format!(
            "HTTP {status} name={} issues={issues:?}",
            name.as_deref().unwrap_or("none")
        ),
        other => other.to_string(),
    }
}

/// Runs all Stripe probes (E1, E2, E3, E4, E9, E12) against a validated
/// test-mode or loopback mock `StripeProcessor`.
pub async fn run_stripe_probes(
    stripe: &StripeProcessor,
    run_tag: &str,
    opts: &StripeProbeOptions,
) -> Vec<ProbeOutcome> {
    let mut outcomes = Vec::new();
    let success_url = "https://example.test/marketplace?checkout=return";
    let cancel_url = "https://example.test/marketplace?checkout=cancel";

    // E1 + E2 + E4: create an open session (without payment_method_types), inspect
    // offered payment methods, expire it, verify repeat expire returns 4xx, and
    // require a verified `complete` session for E1 (complete expire refusal) and
    // E2 (complete status + Checkout PaymentIntent cancel refusal).
    let e1_key = format!("probe-e1-{run_tag}");
    match stripe
        .create_checkout_session(
            &format!("probe_{run_tag}_e1"),
            &e1_key,
            1999,
            "usd",
            "FV-3 claim probe E1/E4",
            success_url,
            cancel_url,
        )
        .await
    {
        Ok(created) => {
            if created.payment_method_types.is_empty() {
                outcomes.push(ProbeOutcome {
                    claim: "E4",
                    processor: ProbeProcessor::Stripe,
                    status: ProbeStatus::Skipped,
                    detail: format!(
                        "created session {} omitted payment_method_types; dynamic methods not observed",
                        created.id
                    ),
                });
            } else {
                outcomes.push(ProbeOutcome {
                    claim: "E4",
                    processor: ProbeProcessor::Stripe,
                    status: ProbeStatus::Passed,
                    detail: format!(
                        "created session {} offered payment_method_types={:?}",
                        created.id, created.payment_method_types
                    ),
                });
            }
            match stripe.expire_session(&created.id).await {
                Ok(expired) if expired.status.as_deref() == Some("expired") => {
                    let second = stripe.expire_session(&created.id).await;
                    let second_ok = matches!(&second, Err(e) if is_stripe_expire_refusal(e));
                    let base_detail = match &second {
                        Err(e) => format!(
                            "open->expired succeeded; repeat expire returned {}",
                            format_stripe_err_shape(e)
                        ),
                        Ok(s) => format!(
                            "repeat expire unexpectedly succeeded with status={:?}",
                            s.status
                        ),
                    };

                    if let Some(complete_id) = opts.complete_session_id.as_deref() {
                        match stripe.retrieve_session(complete_id).await {
                            Ok(complete_sess) => {
                                if complete_sess.status.as_deref() != Some("complete") {
                                    outcomes.push(ProbeOutcome {
                                        claim: "E1",
                                        processor: ProbeProcessor::Stripe,
                                        status: if second_ok {
                                            ProbeStatus::Skipped
                                        } else {
                                            ProbeStatus::Failed
                                        },
                                        detail: format!(
                                            "{base_detail}; supplied session {complete_id} has status={:?} (expected complete)",
                                            complete_sess.status
                                        ),
                                    });
                                    outcomes.push(ProbeOutcome {
                                        claim: "E2",
                                        processor: ProbeProcessor::Stripe,
                                        status: if created.status.as_deref() == Some("open") {
                                            ProbeStatus::Skipped
                                        } else {
                                            ProbeStatus::Failed
                                        },
                                        detail: format!(
                                            "observed open={:?} -> expired={:?}, but supplied session {complete_id} has status={:?} (expected complete)",
                                            created.status, expired.status, complete_sess.status
                                        ),
                                    });
                                } else {
                                    let complete_expire = stripe.expire_session(complete_id).await;
                                    let complete_expire_ok = matches!(
                                        &complete_expire,
                                        Err(e) if is_stripe_expire_refusal(e)
                                    );
                                    outcomes.push(ProbeOutcome {
                                        claim: "E1",
                                        processor: ProbeProcessor::Stripe,
                                        status: if second_ok && complete_expire_ok {
                                            ProbeStatus::Passed
                                        } else {
                                            ProbeStatus::Failed
                                        },
                                        detail: format!(
                                            "{base_detail}; complete session {complete_id} expire returned {}",
                                            match &complete_expire {
                                                Err(e) => format_stripe_err_shape(e),
                                                Ok(s) => format!("unexpected 2xx status={:?}", s.status),
                                            }
                                        ),
                                    });

                                    if created.status.as_deref() != Some("open") {
                                        outcomes.push(ProbeOutcome {
                                            claim: "E2",
                                            processor: ProbeProcessor::Stripe,
                                            status: ProbeStatus::Failed,
                                            detail: format!(
                                                "newly created session had unexpected status={:?} (expected open)",
                                                created.status
                                            ),
                                        });
                                    } else if let Some(pi_id) =
                                        complete_sess.payment_intent.as_deref()
                                    {
                                        match stripe.cancel_payment_intent(pi_id).await {
                                            Err(e) if is_stripe_pi_cancel_refusal(&e) => {
                                                outcomes.push(ProbeOutcome {
                                                    claim: "E2",
                                                    processor: ProbeProcessor::Stripe,
                                                    status: ProbeStatus::Passed,
                                                    detail: format!(
                                                        "observed statuses open/expired/complete; PI {pi_id} cancel refused with {}",
                                                        format_stripe_err_shape(&e)
                                                    ),
                                                });
                                            }
                                            Err(e) => {
                                                outcomes.push(ProbeOutcome {
                                                    claim: "E2",
                                                    processor: ProbeProcessor::Stripe,
                                                    status: ProbeStatus::Failed,
                                                    detail: format!(
                                                        "PI {pi_id} cancel probe errored: {}",
                                                        format_stripe_err_shape(&e)
                                                    ),
                                                });
                                            }
                                            Ok(pi) => {
                                                outcomes.push(ProbeOutcome {
                                                    claim: "E2",
                                                    processor: ProbeProcessor::Stripe,
                                                    status: ProbeStatus::Failed,
                                                    detail: format!(
                                                        "PI {} cancel unexpectedly succeeded (status={:?})",
                                                        pi.id, pi.status
                                                    ),
                                                });
                                            }
                                        }
                                    } else {
                                        outcomes.push(ProbeOutcome {
                                            claim: "E2",
                                            processor: ProbeProcessor::Stripe,
                                            status: ProbeStatus::Skipped,
                                            detail: format!(
                                                "observed open/expired/complete, but complete session {complete_id} has no payment_intent to test merchant cancel refusal"
                                            ),
                                        });
                                    }
                                }
                            }
                            Err(err) => {
                                let msg = format!(
                                    "retrieve complete session {complete_id} failed: {}",
                                    format_stripe_err_shape(&err)
                                );
                                outcomes.push(ProbeOutcome {
                                    claim: "E1",
                                    processor: ProbeProcessor::Stripe,
                                    status: ProbeStatus::Failed,
                                    detail: format!("{base_detail}; {msg}"),
                                });
                                outcomes.push(ProbeOutcome {
                                    claim: "E2",
                                    processor: ProbeProcessor::Stripe,
                                    status: ProbeStatus::Failed,
                                    detail: msg,
                                });
                            }
                        }
                    } else {
                        outcomes.push(ProbeOutcome {
                            claim: "E1",
                            processor: ProbeProcessor::Stripe,
                            status: if second_ok {
                                ProbeStatus::Skipped
                            } else {
                                ProbeStatus::Failed
                            },
                            detail: format!(
                                "{base_detail}; pass --stripe-complete-session <cs_test_...> to verify expiring a complete session is refused"
                            ),
                        });
                        outcomes.push(ProbeOutcome {
                            claim: "E2",
                            processor: ProbeProcessor::Stripe,
                            status: if created.status.as_deref() == Some("open") {
                                ProbeStatus::Skipped
                            } else {
                                ProbeStatus::Failed
                            },
                            detail: format!(
                                "observed statuses open={:?} -> expired={:?}; pass --stripe-complete-session <cs_test_...> to observe complete status and PI cancel refusal",
                                created.status, expired.status
                            ),
                        });
                    }
                }
                Ok(other) => {
                    let msg = format!(
                        "expire_session returned non-expired status={:?}",
                        other.status
                    );
                    outcomes.push(ProbeOutcome {
                        claim: "E1",
                        processor: ProbeProcessor::Stripe,
                        status: ProbeStatus::Failed,
                        detail: msg.clone(),
                    });
                    outcomes.push(ProbeOutcome {
                        claim: "E2",
                        processor: ProbeProcessor::Stripe,
                        status: ProbeStatus::Failed,
                        detail: msg,
                    });
                }
                Err(err) => {
                    let msg = format!(
                        "expire_session on open session failed: {}",
                        format_stripe_err_shape(&err)
                    );
                    outcomes.push(ProbeOutcome {
                        claim: "E1",
                        processor: ProbeProcessor::Stripe,
                        status: ProbeStatus::Failed,
                        detail: msg.clone(),
                    });
                    outcomes.push(ProbeOutcome {
                        claim: "E2",
                        processor: ProbeProcessor::Stripe,
                        status: ProbeStatus::Failed,
                        detail: msg,
                    });
                }
            }
        }
        Err(err) => {
            let msg = format!(
                "create_checkout_session failed: {}",
                format_stripe_err_shape(&err)
            );
            for claim in ["E1", "E2", "E4"] {
                outcomes.push(ProbeOutcome {
                    claim,
                    processor: ProbeProcessor::Stripe,
                    status: ProbeStatus::Failed,
                    detail: msg.clone(),
                });
            }
        }
    }

    // E3: cite-only.
    outcomes.push(ProbeOutcome {
        claim: "E3",
        processor: ProbeProcessor::Stripe,
        status: ProbeStatus::Cited,
        detail: "Official Stripe docs confirm GET /v1/checkout/sessions has no client_reference_id filter".to_owned(),
    });

    // E9: sequential idempotent replay, parameter-mismatch refusal, and concurrent replay.
    let e9_key = format!("probe-e9-{run_tag}");
    let first = stripe
        .create_checkout_session(
            &format!("probe_{run_tag}_e9"),
            &e9_key,
            1500,
            "usd",
            "FV-3 claim probe E9",
            success_url,
            cancel_url,
        )
        .await;
    let second = stripe
        .create_checkout_session(
            &format!("probe_{run_tag}_e9"),
            &e9_key,
            1500,
            "usd",
            "FV-3 claim probe E9",
            success_url,
            cancel_url,
        )
        .await;
    match (first, second) {
        (Ok(a), Ok(b)) if a.id == b.id => {
            let mismatch = stripe
                .create_checkout_session(
                    &format!("probe_{run_tag}_e9"),
                    &e9_key,
                    1600,
                    "usd",
                    "FV-3 claim probe E9 mismatch",
                    success_url,
                    cancel_url,
                )
                .await;
            let mismatch_ok = matches!(&mismatch, Err(e) if is_stripe_idempotency_mismatch(e));

            let conc_key = format!("probe-e9-conc-{run_tag}");
            let conc_ref = format!("probe_{run_tag}_e9_conc");
            let (c1, c2) = tokio::join!(
                stripe.create_checkout_session(
                    &conc_ref,
                    &conc_key,
                    1500,
                    "usd",
                    "FV-3 claim probe E9 concurrent",
                    success_url,
                    cancel_url,
                ),
                stripe.create_checkout_session(
                    &conc_ref,
                    &conc_key,
                    1500,
                    "usd",
                    "FV-3 claim probe E9 concurrent",
                    success_url,
                    cancel_url,
                ),
            );
            let (conc_ok, conc_detail, conc_id) = match (c1, c2) {
                (Ok(x), Ok(y)) if x.id == y.id => (
                    true,
                    format!("concurrent replay returned identical session id {}", x.id),
                    Some(x.id),
                ),
                (Ok(x), Err(e)) | (Err(e), Ok(x)) if is_stripe_idempotency_conflict(&e) => (
                    true,
                    format!(
                        "concurrent replay produced session {} and 409 idempotency conflict {}",
                        x.id,
                        format_stripe_err_shape(&e)
                    ),
                    Some(x.id),
                ),
                (Ok(x), Ok(y)) => (
                    false,
                    format!(
                        "concurrent replay minted two sessions: {} vs {}",
                        x.id, y.id
                    ),
                    Some(x.id),
                ),
                (x, y) => (
                    false,
                    format!(
                        "concurrent replay errored: first={:?} second={:?}",
                        x.err(),
                        y.err()
                    ),
                    None,
                ),
            };
            let _ = stripe.expire_session(&a.id).await;
            if let Some(cid) = conc_id {
                let _ = stripe.expire_session(&cid).await;
            }
            outcomes.push(ProbeOutcome {
                claim: "E9",
                processor: ProbeProcessor::Stripe,
                status: if mismatch_ok && conc_ok {
                    ProbeStatus::Passed
                } else {
                    ProbeStatus::Failed
                },
                detail: format!(
                    "sequential replay returned identical session id {}; mismatch={}; {conc_detail}",
                    a.id,
                    match &mismatch {
                        Err(e) => format_stripe_err_shape(e),
                        Ok(s) => format!("unexpected 2xx {}", s.id),
                    }
                ),
            });
        }
        (Ok(a), Ok(b)) => {
            outcomes.push(ProbeOutcome {
                claim: "E9",
                processor: ProbeProcessor::Stripe,
                status: ProbeStatus::Failed,
                detail: format!(
                    "replayed Idempotency-Key minted two sessions: {} vs {}",
                    a.id, b.id
                ),
            });
        }
        (a, b) => {
            outcomes.push(ProbeOutcome {
                claim: "E9",
                processor: ProbeProcessor::Stripe,
                status: ProbeStatus::Failed,
                detail: format!(
                    "idempotency probe failed: first={:?} second={:?}",
                    a.err(),
                    b.err()
                ),
            });
        }
    }

    // E12: inspect a failed delayed-payment session if supplied.
    if let Some(failed_id) = opts.failed_async_session_id.as_deref() {
        match stripe.retrieve_session(failed_id).await {
            Ok(session) => {
                let pi_check = match session.payment_intent.as_deref() {
                    Some(pi_id) => stripe.retrieve_payment_intent(pi_id).await,
                    None => Err(StripeError::Shape("missing payment_intent".to_owned())),
                };
                match pi_check {
                    Ok(pi)
                        if session.status.as_deref() == Some("complete")
                            && session.payment_status.as_deref() != Some("paid")
                            && pi.is_failed_async_payment() =>
                    {
                        outcomes.push(ProbeOutcome {
                            claim: "E12",
                            processor: ProbeProcessor::Stripe,
                            status: ProbeStatus::Passed,
                            detail: format!(
                                "session {} complete+unpaid; PI {} status={:?} failed_signal=true",
                                session.id, pi.id, pi.status
                            ),
                        });
                    }
                    Ok(pi) => {
                        outcomes.push(ProbeOutcome {
                            claim: "E12",
                            processor: ProbeProcessor::Stripe,
                            status: ProbeStatus::Failed,
                            detail: format!(
                                "unexpected state: session status={:?} payment_status={:?} PI status={:?} failed_signal={}",
                                session.status,
                                session.payment_status,
                                pi.status,
                                pi.is_failed_async_payment()
                            ),
                        });
                    }
                    Err(err) => {
                        outcomes.push(ProbeOutcome {
                            claim: "E12",
                            processor: ProbeProcessor::Stripe,
                            status: ProbeStatus::Failed,
                            detail: format!(
                                "PI retrieve failed: {}",
                                format_stripe_err_shape(&err)
                            ),
                        });
                    }
                }
            }
            Err(err) => {
                outcomes.push(ProbeOutcome {
                    claim: "E12",
                    processor: ProbeProcessor::Stripe,
                    status: ProbeStatus::Failed,
                    detail: format!("session retrieve failed: {}", format_stripe_err_shape(&err)),
                });
            }
        }
    } else {
        outcomes.push(ProbeOutcome {
            claim: "E12",
            processor: ProbeProcessor::Stripe,
            status: ProbeStatus::Skipped,
            detail: "pass --stripe-failed-async-session <cs_test_...> after failing a delayed test-mode payment".to_owned(),
        });
    }

    outcomes
}

/// Runs PayPal sandbox/mock probes (E5, E7, E8, E9, E13, E14, E16, E17, plus
/// interactive/timed runbook items E6, E10, E11, E15, E18, E19).
pub async fn run_paypal_probes(
    paypal: &PaypalProcessor,
    run_tag: &str,
    opts: &PaypalProbeOptions,
) -> Vec<ProbeOutcome> {
    let env_ttl = match opts.order_ttl_seconds {
        Some(_) => Ok(None),
        None => read_paypal_order_ttl_env(),
    };
    run_paypal_probes_with_env_ttl_result(paypal, run_tag, opts, env_ttl).await
}

#[cfg(test)]
pub(crate) async fn run_paypal_probes_with_env_ttl(
    paypal: &PaypalProcessor,
    run_tag: &str,
    opts: &PaypalProbeOptions,
    env_order_ttl: Option<&str>,
) -> Vec<ProbeOutcome> {
    run_paypal_probes_with_env_ttl_result(
        paypal,
        run_tag,
        opts,
        Ok(env_order_ttl.map(str::to_owned)),
    )
    .await
}

async fn run_paypal_probes_with_env_ttl_result(
    paypal: &PaypalProcessor,
    run_tag: &str,
    opts: &PaypalProbeOptions,
    env_order_ttl: Result<Option<String>, String>,
) -> Vec<ProbeOutcome> {
    let mut outcomes = Vec::new();
    let return_url = "https://example.test/marketplace?checkout=return";
    let cancel_url = "https://example.test/marketplace?checkout=cancel";

    if let Err(err) = validate_paypal_probe_options(opts) {
        for claim in ["E7", "E8", "E16", "E17"] {
            outcomes.push(ProbeOutcome {
                claim,
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Failed,
                detail: err.clone(),
            });
        }
        return outcomes;
    }

    outcomes.push(ProbeOutcome {
        claim: "E5",
        processor: ProbeProcessor::Paypal,
        status: ProbeStatus::Cited,
        detail: "Official Orders v2 reference confirms no cancel or void endpoint".to_owned(),
    });

    let observation_now = || opts.now.unwrap_or_else(OffsetDateTime::now_utc);
    let mut order_times: HashMap<String, ObservedOrderTimes> = HashMap::new();
    let mut order_capture_times: HashMap<String, HashMap<String, ObservedCaptureTimes>> =
        HashMap::new();
    let mut e8_observed_order: Option<E8ObservedOrder> = None;
    let mut e16_observed_orders: Vec<E16ObservedOrder> = Vec::new();
    let mut e16_failed_immediate_order: Option<E16FailedImmediateOrder> = None;
    let mut e17_observed_order: Option<E17ObservedOrder> = None;

    // E8 (FV-3 gate step 1): create WITH and WITHOUT processing_instruction.
    // Creating an instructed order alone does not observe post-approval behavior:
    // require either an explicit 4xx API refusal on create OR observing a buyer-
    // approved instructed order (`approved_instructed_order_id`). Transport/5xx
    // errors on either create call always fail.
    let with_instr = paypal
        .create_order_with_instruction(
            &format!("probe_{run_tag}_e8_with"),
            &format!("probe-e8-with-{run_tag}"),
            1999,
            "USD",
            "FV-3 claim probe E8 with instruction",
            return_url,
            cancel_url,
            true,
        )
        .await;
    let without_instr = paypal
        .create_order_with_instruction(
            &format!("probe_{run_tag}_e8_without"),
            &format!("probe-e8-without-{run_tag}"),
            1999,
            "USD",
            "FV-3 claim probe E8 without instruction",
            return_url,
            cancel_url,
            false,
        )
        .await;
    match (&with_instr, &without_instr) {
        (Ok(w), Ok(wo)) => {
            if let Some(inst_id) = opts.approved_instructed_order_id.as_deref() {
                let e8_started_at = observation_now();
                match paypal.retrieve_order(inst_id).await {
                    Ok(order) => {
                        let e8_now = observation_now();
                        let (known_ct, read1_ts_err) = if order.id == inst_id {
                            let order_ts = record_order_timestamps(
                                &mut order_times,
                                "E8 instructed order read",
                                inst_id,
                                &order,
                                UpdateTimeMonotonicity::Enforce,
                                e8_now,
                            );
                            let ct = order_ts.known_create_time;
                            let caps_entry = order_capture_times
                                .entry(inst_id.trim().to_owned())
                                .or_default();
                            let cap_report = record_all_order_capture_timestamps(
                                caps_entry,
                                "E8 instructed order read",
                                inst_id,
                                &order,
                                ct,
                                CaptureUpdateTimeMonotonicity::Enforce,
                                e8_now,
                            );
                            let read1_err = order_ts
                                .direct_err
                                .or_else(|| cap_report.shape_err.clone())
                                .or_else(|| cap_report.first_direct_timing_err.clone())
                                .or(order_ts.prior_err)
                                .or_else(|| cap_report.first_timing_err.clone());
                            (ct, read1_err)
                        } else {
                            (None, None)
                        };
                        let eval = if let Some(ts_err) = read1_ts_err {
                            E8Evaluation {
                                verdict: E8Verdict::Failed,
                                status: ProbeStatus::Failed,
                                detail: ts_err,
                                intent: order.intent.clone(),
                                is_paypal_wallet: order.is_paypal_wallet_payment_source(),
                                processing_instruction: order.processing_instruction.clone(),
                                order_status: order.status.clone(),
                            }
                        } else {
                            evaluate_e8_order(
                                &order,
                                inst_id,
                                opts.approved_instructed_at,
                                known_ct,
                                None,
                                None,
                                e8_started_at,
                                e8_now,
                                (&w.id, &wo.id),
                            )
                        };
                        outcomes.push(ProbeOutcome {
                            claim: "E8",
                            processor: ProbeProcessor::Paypal,
                            status: eval.status,
                            detail: eval.detail.clone(),
                        });
                        if order.id == inst_id {
                            let first_cap_times = order_capture_times
                                .get(inst_id.trim())
                                .cloned()
                                .unwrap_or_default();
                            e8_observed_order = Some(E8ObservedOrder {
                                order_id: inst_id.to_owned(),
                                first_eval: eval,
                                first_snap: capture_snapshot(&order),
                                first_order_ct: order.created_at(),
                                first_order_ut: order.updated_at(),
                                cap_times: first_cap_times,
                                create_ids: (w.id.clone(), wo.id.clone()),
                            });
                        }
                    }
                    Err(err) => {
                        outcomes.push(ProbeOutcome {
                            claim: "E8",
                            processor: ProbeProcessor::Paypal,
                            status: ProbeStatus::Failed,
                            detail: format!(
                                "failed to read approved instructed order {inst_id}: {}",
                                format_paypal_err_shape(&err)
                            ),
                        });
                    }
                }
            } else {
                outcomes.push(ProbeOutcome {
                    claim: "E8",
                    processor: ProbeProcessor::Paypal,
                    status: ProbeStatus::Skipped,
                    detail: format!(
                        "create with instruction accepted (order {} status={:?}); without accepted (order {} status={:?}); approve an instructed order and pass --paypal-approved-instructed-order <ORDER_ID> to observe post-approval behavior",
                        w.id, w.status, wo.id, wo.status
                    ),
                });
            }
        }
        (Err(err), Ok(wo)) if is_paypal_instruction_refusal(err) => {
            outcomes.push(ProbeOutcome {
                claim: "E8",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Passed,
                detail: format!(
                    "create with ORDER_COMPLETE_ON_PAYMENT_APPROVAL explicitly refused ({}); control create without accepted (order {} status={:?})",
                    format_paypal_err_shape(err),
                    wo.id,
                    wo.status
                ),
            });
        }
        (Err(err), Ok(_)) => {
            outcomes.push(ProbeOutcome {
                claim: "E8",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Failed,
                detail: format!(
                    "create_order with instruction failed with non-refusal error: {}",
                    format_paypal_err_shape(err)
                ),
            });
        }
        (_, Err(err)) => {
            outcomes.push(ProbeOutcome {
                claim: "E8",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Failed,
                detail: format!(
                    "create_order without instruction failed: {}",
                    format_paypal_err_shape(err)
                ),
            });
        }
    }

    // E9 (PayPal create idempotency: sequential + concurrent replay).
    let req_id = format!("probe-e9-pp-{run_tag}");
    let r1 = paypal
        .create_order_with_instruction(
            &format!("probe_{run_tag}_e9"),
            &req_id,
            1200,
            "USD",
            "FV-3 claim probe E9 PayPal",
            return_url,
            cancel_url,
            false,
        )
        .await;
    let r2 = paypal
        .create_order_with_instruction(
            &format!("probe_{run_tag}_e9"),
            &req_id,
            1200,
            "USD",
            "FV-3 claim probe E9 PayPal",
            return_url,
            cancel_url,
            false,
        )
        .await;
    match (r1, r2) {
        (Ok(a), Ok(b)) if a.id == b.id => {
            let conc_req_id = format!("probe-e9-pp-conc-{run_tag}");
            let conc_ref = format!("probe_{run_tag}_e9_conc");
            let (c1, c2) = tokio::join!(
                paypal.create_order_with_instruction(
                    &conc_ref,
                    &conc_req_id,
                    1200,
                    "USD",
                    "FV-3 claim probe E9 PayPal concurrent",
                    return_url,
                    cancel_url,
                    false,
                ),
                paypal.create_order_with_instruction(
                    &conc_ref,
                    &conc_req_id,
                    1200,
                    "USD",
                    "FV-3 claim probe E9 PayPal concurrent",
                    return_url,
                    cancel_url,
                    false,
                ),
            );
            match (c1, c2) {
                (Ok(x), Ok(y)) if x.id == y.id => outcomes.push(ProbeOutcome {
                    claim: "E9",
                    processor: ProbeProcessor::Paypal,
                    status: ProbeStatus::Passed,
                    detail: format!(
                        "PayPal-Request-Id sequential replay returned {} and concurrent replay returned identical order {}",
                        a.id, x.id
                    ),
                }),
                (Ok(x), Err(e)) | (Err(e), Ok(x)) if is_paypal_idempotency_conflict(&e) => {
                    outcomes.push(ProbeOutcome {
                        claim: "E9",
                        processor: ProbeProcessor::Paypal,
                        status: ProbeStatus::Passed,
                        detail: format!(
                            "PayPal-Request-Id sequential replay returned {} and concurrent replay yielded {} + idempotency conflict ({})",
                            a.id,
                            x.id,
                            format_paypal_err_shape(&e)
                        ),
                    });
                }
                (Ok(x), Ok(y)) => outcomes.push(ProbeOutcome {
                    claim: "E9",
                    processor: ProbeProcessor::Paypal,
                    status: ProbeStatus::Failed,
                    detail: format!(
                        "concurrent PayPal-Request-Id replay minted two orders: {} vs {}",
                        x.id, y.id
                    ),
                }),
                (x, y) => outcomes.push(ProbeOutcome {
                    claim: "E9",
                    processor: ProbeProcessor::Paypal,
                    status: ProbeStatus::Failed,
                    detail: format!(
                        "concurrent PayPal E9 failed: first={:?} second={:?}",
                        x.err(),
                        y.err()
                    ),
                }),
            }
        }
        (Ok(a), Ok(b)) => outcomes.push(ProbeOutcome {
            claim: "E9",
            processor: ProbeProcessor::Paypal,
            status: ProbeStatus::Failed,
            detail: format!(
                "PayPal-Request-Id replay returned different ids {} vs {}",
                a.id, b.id
            ),
        }),
        (a, b) => outcomes.push(ProbeOutcome {
            claim: "E9",
            processor: ProbeProcessor::Paypal,
            status: ProbeStatus::Failed,
            detail: format!("PayPal E9 failed: first={:?} second={:?}", a.err(), b.err()),
        }),
    }

    // E13: capture on an unapproved order must return ORDER_NOT_APPROVED (definitive)
    // and leave the order with zero captures on re-read.
    if let Ok(unapproved) = &without_instr {
        let cap = paypal
            .capture_order(&unapproved.id, &format!("cap-{}-0", unapproved.id))
            .await;
        match cap {
            Err(err) => {
                let classified = classify_capture_error(&err);
                let reread = paypal.retrieve_order(&unapproved.id).await;
                let no_capture = reread
                    .as_ref()
                    .is_ok_and(|o| o.id == unapproved.id && !o.has_any_capture());
                outcomes.push(ProbeOutcome {
                    claim: "E13",
                    processor: ProbeProcessor::Paypal,
                    status: if classified == crate::gate::CaptureOutcome::Definitive && no_capture {
                        ProbeStatus::Passed
                    } else {
                        ProbeStatus::Failed
                    },
                    detail: format!(
                        "unapproved capture error={} classified={} reread_has_no_capture={no_capture}; definitive_set={:?}; candidate_set_len={}",
                        format_paypal_err_shape(&err),
                        classified.as_str(),
                        DEFINITIVE_CAPTURE_REFUSALS,
                        CANDIDATE_CAPTURE_REFUSALS.len()
                    ),
                });
            }
            Ok(_) => outcomes.push(ProbeOutcome {
                claim: "E13",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Failed,
                detail: "capturing an unapproved order unexpectedly succeeded".to_owned(),
            }),
        }
    } else {
        outcomes.push(ProbeOutcome {
            claim: "E13",
            processor: ProbeProcessor::Paypal,
            status: ProbeStatus::Skipped,
            detail: "skipped because create_order failed".to_owned(),
        });
    }

    // E16 + E17: pre-read any prior captures so E17/E16 match ONLY the sole
    // newly requested capture; verify exact capture-id replay +
    // ORDER_ALREADY_CAPTURED + 6 h PayPal-Request-Id retention for E16.
    if let Some(approved_id) = opts.approved_order_id.as_deref() {
        let mut imm_ts_anomalies: Vec<String> = Vec::new();
        let mut imm_cap_times: HashMap<String, ObservedCaptureTimes> = order_capture_times
            .get(approved_id.trim())
            .cloned()
            .unwrap_or_default();
        let prior_state: Option<(HashSet<String>, CaptureSnapshot, PendingSettlementClock)> =
            match paypal.retrieve_order(approved_id).await {
                Ok(before) if before.id != approved_id => {
                    let msg = format!(
                        "pre-capture read of {approved_id} returned wrong order id {}",
                        before.id
                    );
                    for claim in ["E16", "E17"] {
                        outcomes.push(ProbeOutcome {
                            claim,
                            processor: ProbeProcessor::Paypal,
                            status: ProbeStatus::Failed,
                            detail: msg.clone(),
                        });
                    }
                    None
                }
                Ok(before) => {
                    let prior_e8_order_ct = order_times
                        .get(approved_id.trim())
                        .and_then(|t| t.create_time);
                    let prior_e8_order_ut = order_times
                        .get(approved_id.trim())
                        .and_then(|t| t.latest_update_time);
                    let prior_e8_cap_ut = imm_cap_times
                        .values()
                        .filter_map(|t| t.latest_update_time)
                        .max();
                    let before_now = observation_now();
                    let before_order_ts = record_order_timestamps(
                        &mut order_times,
                        "pre-capture read",
                        approved_id,
                        &before,
                        UpdateTimeMonotonicity::Enforce,
                        before_now,
                    );
                    let before_order_ts_err = before_order_ts.err();
                    let known_order_ct = order_times
                        .get(approved_id.trim())
                        .and_then(|t| t.create_time);
                    let before_cap_report = record_all_order_capture_timestamps(
                        &mut imm_cap_times,
                        "pre-capture read",
                        approved_id,
                        &before,
                        known_order_ct,
                        CaptureUpdateTimeMonotonicity::Enforce,
                        before_now,
                    );
                    order_capture_times
                        .insert(approved_id.trim().to_owned(), imm_cap_times.clone());
                    if let Err(msg) =
                        check_order_read_capture_intent("pre-capture read", approved_id, &before)
                    {
                        for claim in ["E16", "E17"] {
                            outcomes.push(ProbeOutcome {
                                claim,
                                processor: ProbeProcessor::Paypal,
                                status: ProbeStatus::Failed,
                                detail: msg.clone(),
                            });
                        }
                        None
                    } else {
                        if let Some(err) = before_order_ts_err {
                            imm_ts_anomalies.push(err);
                        }
                        if let Some(err) = before_cap_report.first_any_err() {
                            imm_ts_anomalies.push(err);
                        }
                        if before.status.as_deref() != Some("APPROVED") {
                            imm_ts_anomalies.push(format!(
                            "pre-capture read of order {approved_id} returned status={:?} (expected APPROVED)",
                            before.status
                        ));
                        }
                        if let Err(err) = check_order_status_for_active_captures(
                            "pre-capture read",
                            approved_id,
                            &before,
                        ) {
                            imm_ts_anomalies.push(err);
                        }
                        let ids = before.all_captures().map(|c| c.id.clone()).collect();
                        let snap = capture_snapshot(&before);
                        let pick_pre_capture =
                            |direct: Option<OffsetDateTime>,
                             prior_e8: Option<OffsetDateTime>|
                             -> Option<(OffsetDateTime, &'static str)> {
                                match (direct, prior_e8) {
                                    (Some(d), Some(e)) => {
                                        if d >= e {
                                            Some((d, "pre-capture read"))
                                        } else {
                                            Some((e, "earlier E8 read"))
                                        }
                                    }
                                    (Some(d), None) => Some((d, "pre-capture read")),
                                    (None, Some(e)) => Some((e, "earlier E8 read")),
                                    (None, None) => None,
                                }
                            };
                        let before_cap_ut = before_cap_report
                            .validated_update_times_by_id
                            .values()
                            .copied()
                            .max();
                        let initial_pending_clock = PendingSettlementClock::from_pre_capture(
                            &before,
                            pick_pre_capture(
                                before_order_ts.validated_create_time,
                                prior_e8_order_ct,
                            ),
                            pick_pre_capture(
                                before_order_ts.validated_update_time,
                                prior_e8_order_ut,
                            ),
                            pick_pre_capture(before_cap_ut, prior_e8_cap_ut),
                            &before_cap_report,
                        );
                        Some((ids, snap, initial_pending_clock))
                    }
                }
                Err(err) => {
                    let msg = format!(
                        "pre-capture read of {approved_id} failed: {}",
                        format_paypal_err_shape(&err)
                    );
                    for claim in ["E16", "E17"] {
                        outcomes.push(ProbeOutcome {
                            claim,
                            processor: ProbeProcessor::Paypal,
                            status: ProbeStatus::Failed,
                            detail: msg.clone(),
                        });
                    }
                    None
                }
            };
        if let Some((prior_capture_ids, prior_snap, initial_pending_clock)) = prior_state {
            let before_order_ut: Option<OffsetDateTime> = order_times
                .get(approved_id.trim())
                .and_then(|t| t.latest_update_time);
            let before_cap_uts: HashMap<String, OffsetDateTime> = imm_cap_times
                .iter()
                .filter_map(|(id, t)| t.latest_update_time.map(|ut| (id.clone(), ut)))
                .collect();
            let before_max_prior_ts: Option<OffsetDateTime> = before_order_ut
                .into_iter()
                .chain(before_cap_uts.values().copied())
                .max();
            let mut stale_poll_order_ut = before_order_ut;
            let mut stale_poll_cap_uts = before_cap_uts.clone();
            let req0 = format!("cap-{approved_id}-0");
            let capture_started_at = observation_now();
            let started = Instant::now();
            match paypal.capture_order(approved_id, &req0).await {
                Ok(captured) => {
                    let mut captured_order_ts = OrderTimestampOutcome::default();
                    let mut captured_cap_report = CaptureTimestampReport::default();
                    if captured.id == approved_id {
                        let captured_now = observation_now();
                        if let Err(err) = check_capture_response_intent(
                            "initial capture response",
                            approved_id,
                            &captured,
                        ) {
                            imm_ts_anomalies.push(err);
                        }
                        captured_order_ts = record_order_timestamps(
                            &mut order_times,
                            "initial capture response",
                            approved_id,
                            &captured,
                            UpdateTimeMonotonicity::Enforce,
                            captured_now,
                        );
                        if let Some(err) = captured_order_ts.err() {
                            imm_ts_anomalies.push(err);
                        }
                        let known_order_ct = captured_order_ts.known_create_time;
                        captured_cap_report = record_all_order_capture_timestamps(
                            &mut imm_cap_times,
                            "initial capture response",
                            approved_id,
                            &captured,
                            known_order_ct,
                            CaptureUpdateTimeMonotonicity::Enforce,
                            captured_now,
                        );
                        order_capture_times
                            .insert(approved_id.trim().to_owned(), imm_cap_times.clone());
                        if let Some(err) = captured_cap_report.first_any_err() {
                            imm_ts_anomalies.push(err);
                        }
                        if captured.status.as_deref() != Some("COMPLETED") {
                            imm_ts_anomalies.push(format!(
                                "initial capture response of order {approved_id} returned status={:?} (expected COMPLETED)",
                                captured.status
                            ));
                        }
                        if let Err(err) = check_order_status_for_active_captures(
                            "initial capture response",
                            approved_id,
                            &captured,
                        ) {
                            imm_ts_anomalies.push(err);
                        }
                    }
                    let captured_order_ut: Option<OffsetDateTime> = if captured.id == approved_id {
                        captured_order_ts.validated_update_time
                    } else {
                        None
                    };
                    let captured_cap_uts: HashMap<String, OffsetDateTime> =
                        if captured.id == approved_id {
                            captured_cap_report.validated_update_times_by_id.clone()
                        } else {
                            HashMap::new()
                        };
                    let new_captures: Vec<String> = captured
                        .all_captures()
                        .filter(|c| !prior_capture_ids.contains(&c.id))
                        .map(|c| c.id.clone())
                        .collect();
                    if new_captures.len() == 1 {
                        let expected_cap_id = new_captures.into_iter().next().unwrap();
                        if expected_cap_id.trim().is_empty() {
                            imm_ts_anomalies.push(format!(
                                "initial capture response of order {approved_id} returned blank capture id={expected_cap_id:?}"
                            ));
                        }
                        let mut e17_timing_anomalies: Vec<String> = Vec::new();
                        if captured.id == approved_id {
                            let earliest_completed_order_ut = order_times
                                .get(approved_id.trim())
                                .and_then(|t| t.earliest_completed_order_ut);
                            if let Err(err) = check_expected_capture_order_update_time(
                                "initial capture response",
                                approved_id,
                                &captured,
                                &expected_cap_id,
                                &imm_cap_times,
                                earliest_completed_order_ut,
                            ) {
                                imm_ts_anomalies.push(err);
                            }
                            if let Err(err) = check_prior_capture_create_times_precede_expected(
                                "initial capture response",
                                approved_id,
                                &captured,
                                &expected_cap_id,
                                &prior_capture_ids,
                                &imm_cap_times,
                                earliest_completed_order_ut,
                                before_max_prior_ts,
                            ) {
                                imm_ts_anomalies.push(err);
                            }
                            if let Err(err) = check_immediate_capture_not_predating_request(
                                "initial capture response",
                                approved_id,
                                &captured,
                                &expected_cap_id,
                                &imm_cap_times,
                                earliest_completed_order_ut,
                                capture_started_at,
                            ) {
                                e17_timing_anomalies.push(err);
                            }
                        }
                        let captured_expected_status = captured
                            .capture_by_id(&expected_cap_id)
                            .and_then(|c| c.status.as_deref());
                        let mut worst_lag = Duration::ZERO;
                        let mut saw_capture = false;
                        let mut saw_expected_completed = captured
                            .all_captures()
                            .filter(|c| c.id == expected_cap_id)
                            .any(|c| c.status.as_deref() == Some("COMPLETED"));
                        let mut pending_clock = initial_pending_clock;
                        if captured.id == approved_id {
                            pending_clock.record_response(
                                "initial capture response",
                                &captured,
                                &expected_cap_id,
                                captured_order_ts.validated_create_time,
                                captured_order_ts.validated_update_time,
                                &captured_cap_report,
                            );
                        }
                        let mut last_read_err: Option<String> = None;
                        let mut intervening_anomalies: Vec<String> = Vec::new();
                        let reads = opts.settle_probe_reads.max(1);
                        for attempt in 1..=reads {
                            match paypal.retrieve_order(approved_id).await {
                                Ok(read) => {
                                    if let Err(anomaly) = check_intervening_order_read(
                                        &format!("intervening read #{attempt}"),
                                        &read,
                                        approved_id,
                                        &expected_cap_id,
                                        &prior_capture_ids,
                                        captured_expected_status,
                                        &mut saw_expected_completed,
                                    ) {
                                        intervening_anomalies.push(anomaly);
                                    }
                                    if read.id == approved_id {
                                        let read_now = observation_now();
                                        let expected_in_read = read.capture_by_id(&expected_cap_id);
                                        let is_valid_pre_visibility_poll = expected_in_read
                                            .is_none()
                                            && read.status.as_deref() == Some("APPROVED");
                                        let order_mono = if is_valid_pre_visibility_poll {
                                            UpdateTimeMonotonicity::AllowHistorical {
                                                floor: stale_poll_order_ut,
                                            }
                                        } else {
                                            UpdateTimeMonotonicity::Enforce
                                        };
                                        let read_order_ts = record_order_timestamps(
                                            &mut order_times,
                                            &format!("intervening read #{attempt}"),
                                            approved_id,
                                            &read,
                                            order_mono,
                                            read_now,
                                        );
                                        if let Some(err) = read_order_ts.err() {
                                            intervening_anomalies.push(err);
                                        }
                                        if is_valid_pre_visibility_poll {
                                            if let Some(ut) = read_order_ts.validated_update_time {
                                                stale_poll_order_ut = Some(
                                                    stale_poll_order_ut
                                                        .map_or(ut, |prev| prev.max(ut)),
                                                );
                                            }
                                        }
                                        let known_order_ct = read_order_ts.known_create_time;
                                        let cap_mono = if is_valid_pre_visibility_poll {
                                            CaptureUpdateTimeMonotonicity::AllowHistorical {
                                                floors: Some(&stale_poll_cap_uts),
                                            }
                                        } else {
                                            CaptureUpdateTimeMonotonicity::Enforce
                                        };
                                        let read_cap_report = record_all_order_capture_timestamps(
                                            &mut imm_cap_times,
                                            &format!("intervening read #{attempt}"),
                                            approved_id,
                                            &read,
                                            known_order_ct,
                                            cap_mono,
                                            read_now,
                                        );
                                        order_capture_times.insert(
                                            approved_id.trim().to_owned(),
                                            imm_cap_times.clone(),
                                        );
                                        if let Some(err) = read_cap_report.first_any_err() {
                                            intervening_anomalies.push(err);
                                        }
                                        let poll_phase = format!("intervening read #{attempt}");
                                        pending_clock.record_response(
                                            &poll_phase,
                                            &read,
                                            &expected_cap_id,
                                            read_order_ts.validated_create_time,
                                            read_order_ts.validated_update_time,
                                            &read_cap_report,
                                        );
                                        let earliest_completed_order_ut = order_times
                                            .get(approved_id.trim())
                                            .and_then(|t| t.earliest_completed_order_ut);
                                        if let Err(err) = check_expected_capture_order_update_time(
                                            &format!("intervening read #{attempt}"),
                                            approved_id,
                                            &read,
                                            &expected_cap_id,
                                            &imm_cap_times,
                                            earliest_completed_order_ut,
                                        ) {
                                            intervening_anomalies.push(err);
                                        }
                                        if let Err(err) =
                                            check_prior_capture_create_times_precede_expected(
                                                &format!("intervening read #{attempt}"),
                                                approved_id,
                                                &read,
                                                &expected_cap_id,
                                                &prior_capture_ids,
                                                &imm_cap_times,
                                                earliest_completed_order_ut,
                                                before_max_prior_ts,
                                            )
                                        {
                                            intervening_anomalies.push(err);
                                        }
                                        if e17_timing_anomalies.is_empty() {
                                            if let Err(err) =
                                                check_immediate_capture_not_predating_request(
                                                    &format!("intervening read #{attempt}"),
                                                    approved_id,
                                                    &read,
                                                    &expected_cap_id,
                                                    &imm_cap_times,
                                                    earliest_completed_order_ut,
                                                    capture_started_at,
                                                )
                                            {
                                                e17_timing_anomalies.push(err);
                                            }
                                        }
                                        if is_valid_pre_visibility_poll {
                                            for (cap_id, &ut) in
                                                &read_cap_report.validated_update_time_floors_by_id
                                            {
                                                stale_poll_cap_uts
                                                    .entry(cap_id.clone())
                                                    .and_modify(|prev| *prev = (*prev).max(ut))
                                                    .or_insert(ut);
                                            }
                                        }
                                    }
                                    if read.id == approved_id
                                        && read.capture_by_id(&expected_cap_id).is_some()
                                    {
                                        saw_capture = true;
                                        worst_lag = worst_lag.max(started.elapsed());
                                        break;
                                    }
                                }
                                Err(err) => {
                                    let formatted = format_paypal_err_shape(&err);
                                    if matches!(err, PaypalError::Shape(_)) {
                                        intervening_anomalies.push(format!(
                                            "intervening read #{attempt} of {approved_id} failed to decode 2xx order payload: {formatted}"
                                        ));
                                    }
                                    last_read_err = Some(formatted);
                                }
                            }
                        }
                        let lag_ok = captured.id == approved_id
                            && saw_capture
                            && worst_lag <= Duration::from_secs(5 * 60)
                            && intervening_anomalies.is_empty()
                            && imm_ts_anomalies.is_empty()
                            && e17_timing_anomalies.is_empty();
                        let e17_detail = if !e17_timing_anomalies.is_empty() {
                            let mut parts = e17_timing_anomalies.clone();
                            parts.extend(intervening_anomalies.iter().cloned());
                            parts.extend(imm_ts_anomalies.iter().cloned());
                            parts.join(" | ")
                        } else {
                            format!(
                                "order {} (expected={approved_id}) requested_capture={expected_cap_id} saw_requested_capture={saw_capture} observed_lag_ms={} (5-min gate threshold=300000ms){}{}{}",
                                captured.id,
                                worst_lag.as_millis(),
                                last_read_err
                                    .map(|e| format!("; last_read_err={e}"))
                                    .unwrap_or_default(),
                                if intervening_anomalies.is_empty() {
                                    String::new()
                                } else {
                                    format!(
                                        "; intervening_anomalies={}",
                                        intervening_anomalies.join(" | ")
                                    )
                                },
                                if imm_ts_anomalies.is_empty() {
                                    String::new()
                                } else {
                                    format!(
                                        "; timestamp_anomalies={}",
                                        imm_ts_anomalies.join(" | ")
                                    )
                                }
                            )
                        };
                        outcomes.push(ProbeOutcome {
                            claim: "E17",
                            processor: ProbeProcessor::Paypal,
                            status: if lag_ok {
                                ProbeStatus::Passed
                            } else {
                                ProbeStatus::Failed
                            },
                            detail: e17_detail.clone(),
                        });
                        let e17_base_passed = lag_ok;
                        let e17_base_detail = e17_detail;
                        let mut post_poll_e17_non_clock_violations: Vec<String> = Vec::new();

                        let captured_snap = capture_snapshot(&captured);
                        let prior_disallowed = prior_snap.disallowed_other_captures(None);
                        let prior_clean = prior_disallowed.is_empty();
                        let intervening_reads_clean = intervening_anomalies.is_empty();
                        let replay = paypal.capture_order(approved_id, &req0).await;
                        let mut replayed_snap_opt: Option<CaptureSnapshot> = None;
                        let (replay_ok, replay_non_clock_ok, replay_detail) = match &replay {
                            Ok(replayed) => {
                                let replayed_snap = capture_snapshot(replayed);
                                if replayed.id == approved_id {
                                    let replayed_now = observation_now();
                                    if let Err(err) = check_capture_response_intent(
                                        "immediate replay response",
                                        approved_id,
                                        replayed,
                                    ) {
                                        imm_ts_anomalies.push(err);
                                    }
                                    let replayed_is_unchanged = replayed_snap.all_captures
                                        == captured_snap.all_captures
                                        && replayed.status == captured.status;
                                    let order_replay_mono = if !replayed_is_unchanged {
                                        UpdateTimeMonotonicity::Enforce
                                    } else if let Some(cached_ut) = captured_order_ut {
                                        UpdateTimeMonotonicity::AllowExactCachedOrEnforce {
                                            cached: cached_ut,
                                        }
                                    } else {
                                        UpdateTimeMonotonicity::Enforce
                                    };
                                    let replayed_order_ts = record_order_timestamps(
                                        &mut order_times,
                                        "immediate replay response",
                                        approved_id,
                                        replayed,
                                        order_replay_mono,
                                        replayed_now,
                                    );
                                    if let Some(err) = replayed_order_ts.err() {
                                        imm_ts_anomalies.push(err.clone());
                                        push_unique_e17_violation(
                                            &mut post_poll_e17_non_clock_violations,
                                            err,
                                        );
                                    }
                                    let known_order_ct = replayed_order_ts.known_create_time;
                                    let cap_replay_mono = if !replayed_is_unchanged {
                                        CaptureUpdateTimeMonotonicity::Enforce
                                    } else {
                                        CaptureUpdateTimeMonotonicity::AllowExactCachedOrEnforce {
                                            cached: &captured_cap_uts,
                                        }
                                    };
                                    let replayed_cap_report = record_all_order_capture_timestamps(
                                        &mut imm_cap_times,
                                        "immediate replay response",
                                        approved_id,
                                        replayed,
                                        known_order_ct,
                                        cap_replay_mono,
                                        replayed_now,
                                    );
                                    order_capture_times.insert(
                                        approved_id.trim().to_owned(),
                                        imm_cap_times.clone(),
                                    );
                                    if let Some(err) = replayed_cap_report.first_any_err() {
                                        imm_ts_anomalies.push(err);
                                    }
                                    if let Some(err) = replayed_cap_report.relevant_e17_timing_err(
                                        &expected_cap_id,
                                        &prior_capture_ids,
                                    ) {
                                        push_unique_e17_violation(
                                            &mut post_poll_e17_non_clock_violations,
                                            err,
                                        );
                                    }
                                    pending_clock.record_response(
                                        "immediate replay response",
                                        replayed,
                                        &expected_cap_id,
                                        replayed_order_ts.validated_create_time,
                                        replayed_order_ts.validated_update_time,
                                        &replayed_cap_report,
                                    );
                                    let earliest_completed_order_ut = order_times
                                        .get(approved_id.trim())
                                        .and_then(|t| t.earliest_completed_order_ut);
                                    if let Err(err) = check_expected_capture_order_update_time(
                                        "immediate replay response",
                                        approved_id,
                                        replayed,
                                        &expected_cap_id,
                                        &imm_cap_times,
                                        earliest_completed_order_ut,
                                    ) {
                                        imm_ts_anomalies.push(err);
                                    }
                                    if let Err(err) =
                                        check_prior_capture_create_times_precede_expected(
                                            "immediate replay response",
                                            approved_id,
                                            replayed,
                                            &expected_cap_id,
                                            &prior_capture_ids,
                                            &imm_cap_times,
                                            earliest_completed_order_ut,
                                            before_max_prior_ts,
                                        )
                                    {
                                        imm_ts_anomalies.push(err.clone());
                                        push_unique_e17_violation(
                                            &mut post_poll_e17_non_clock_violations,
                                            err,
                                        );
                                    }
                                    if let Err(err) = check_immediate_capture_not_predating_request(
                                        "immediate replay response",
                                        approved_id,
                                        replayed,
                                        &expected_cap_id,
                                        &imm_cap_times,
                                        earliest_completed_order_ut,
                                        capture_started_at,
                                    ) {
                                        push_unique_e17_violation(
                                            &mut post_poll_e17_non_clock_violations,
                                            err,
                                        );
                                    }
                                    if replayed.status.as_deref() != Some("COMPLETED") {
                                        imm_ts_anomalies.push(format!(
                                            "immediate replay response of order {approved_id} returned status={:?} (expected COMPLETED)",
                                            replayed.status
                                        ));
                                    }
                                    if let Err(err) = check_order_status_for_active_captures(
                                        "immediate replay response",
                                        approved_id,
                                        replayed,
                                    ) {
                                        imm_ts_anomalies.push(err);
                                    }
                                }
                                let same_order =
                                    captured.id == approved_id && replayed.id == approved_id;
                                let matches_id = replayed.capture_by_id(&expected_cap_id).is_some();
                                let no_completed_regression = !saw_expected_completed
                                    || (matches_id
                                        && replayed
                                            .all_captures()
                                            .filter(|c| c.id == expected_cap_id)
                                            .all(|c| c.status.as_deref() == Some("COMPLETED")));
                                let captures_match = immediate_replay_captures_match(
                                    &captured_snap,
                                    &replayed_snap,
                                    &expected_cap_id,
                                );
                                let replay_clock_ok = pending_clock
                                    .evaluate(approved_id, &expected_cap_id)
                                    .is_ok();
                                let non_clock_ok = same_order
                                    && matches_id
                                    && prior_clean
                                    && intervening_reads_clean
                                    && no_completed_regression
                                    && captures_match
                                    && imm_ts_anomalies.is_empty();
                                let ok = non_clock_ok && replay_clock_ok;
                                let detail = format!(
                                    "same_order={same_order} matched_capture_id={matches_id} prior_clean={prior_clean} intervening_reads_clean={intervening_reads_clean} no_completed_regression={no_completed_regression} captures_match={captures_match} captures={:?}/{:?} completed_ids={:?}/{:?} pending_ids={:?}/{:?}{}{}{}",
                                    replayed_snap.all_captures,
                                    captured_snap.all_captures,
                                    replayed_snap.completed_ids,
                                    captured_snap.completed_ids,
                                    replayed_snap.pending_ids,
                                    captured_snap.pending_ids,
                                    if prior_disallowed.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" prior_disallowed={prior_disallowed:?}")
                                    },
                                    if intervening_anomalies.is_empty() {
                                        String::new()
                                    } else {
                                        format!(
                                            " intervening_anomalies={}",
                                            intervening_anomalies.join(" | ")
                                        )
                                    },
                                    if imm_ts_anomalies.is_empty() {
                                        String::new()
                                    } else {
                                        format!(
                                            " timestamp_anomalies={}",
                                            imm_ts_anomalies.join(" | ")
                                        )
                                    }
                                );
                                replayed_snap_opt = Some(replayed_snap);
                                (ok, non_clock_ok, detail)
                            }
                            Err(err) => (false, false, format_paypal_err_shape(err)),
                        };
                        let second = paypal
                            .capture_order(approved_id, &format!("cap-{approved_id}-1"))
                            .await;
                        if let Ok(second_order) = &second {
                            if second_order.id == approved_id {
                                let second_now = observation_now();
                                let second_order_ts = record_order_timestamps(
                                    &mut order_times,
                                    "new-id capture response",
                                    approved_id,
                                    second_order,
                                    UpdateTimeMonotonicity::Enforce,
                                    second_now,
                                );
                                if let Some(err) = second_order_ts.err() {
                                    push_unique_e17_violation(
                                        &mut post_poll_e17_non_clock_violations,
                                        err,
                                    );
                                }
                                let known_order_ct = second_order_ts.known_create_time;
                                let second_cap_report = record_all_order_capture_timestamps(
                                    &mut imm_cap_times,
                                    "new-id capture response",
                                    approved_id,
                                    second_order,
                                    known_order_ct,
                                    CaptureUpdateTimeMonotonicity::Enforce,
                                    second_now,
                                );
                                order_capture_times
                                    .insert(approved_id.trim().to_owned(), imm_cap_times.clone());
                                if let Some(err) = second_cap_report
                                    .relevant_e17_timing_err(&expected_cap_id, &prior_capture_ids)
                                {
                                    push_unique_e17_violation(
                                        &mut post_poll_e17_non_clock_violations,
                                        err,
                                    );
                                }
                                pending_clock.record_response(
                                    "new-id capture response",
                                    second_order,
                                    &expected_cap_id,
                                    second_order_ts.validated_create_time,
                                    second_order_ts.validated_update_time,
                                    &second_cap_report,
                                );
                                let earliest_completed_order_ut = order_times
                                    .get(approved_id.trim())
                                    .and_then(|t| t.earliest_completed_order_ut);
                                if let Err(err) = check_prior_capture_create_times_precede_expected(
                                    "new-id capture response",
                                    approved_id,
                                    second_order,
                                    &expected_cap_id,
                                    &prior_capture_ids,
                                    &imm_cap_times,
                                    earliest_completed_order_ut,
                                    before_max_prior_ts,
                                ) {
                                    push_unique_e17_violation(
                                        &mut post_poll_e17_non_clock_violations,
                                        err,
                                    );
                                }
                                if let Err(err) = check_immediate_capture_not_predating_request(
                                    "new-id capture response",
                                    approved_id,
                                    second_order,
                                    &expected_cap_id,
                                    &imm_cap_times,
                                    earliest_completed_order_ut,
                                    capture_started_at,
                                ) {
                                    push_unique_e17_violation(
                                        &mut post_poll_e17_non_clock_violations,
                                        err,
                                    );
                                }
                            }
                        }
                        let already_captured = matches!(&second, Err(err) if {
                            let (n, issues) = err.error_names();
                            n.as_deref() == Some("ORDER_ALREADY_CAPTURED")
                                || issues.iter().any(|i| i == "ORDER_ALREADY_CAPTURED")
                        });
                        let (post_imm_ok, post_imm_note, after_imm_snap_opt) = if replay_ok
                            && already_captured
                        {
                            let replayed_snap = replayed_snap_opt
                                .as_ref()
                                .expect("replay_ok implies Ok(replayed)");
                            match paypal.retrieve_order(approved_id).await {
                                Ok(after_imm) => {
                                    let after_imm_snap = capture_snapshot(&after_imm);
                                    let mut after_timing_err: Option<String> = None;
                                    if after_imm.id == approved_id {
                                        let after_imm_now = observation_now();
                                        let after_order_ts = record_order_timestamps(
                                            &mut order_times,
                                            "post-replay immediate read",
                                            approved_id,
                                            &after_imm,
                                            UpdateTimeMonotonicity::Enforce,
                                            after_imm_now,
                                        );
                                        if let Some(err) = after_order_ts.err() {
                                            if after_timing_err.is_none() {
                                                after_timing_err = Some(err.clone());
                                            }
                                            push_unique_e17_violation(
                                                &mut post_poll_e17_non_clock_violations,
                                                err,
                                            );
                                        }
                                        let known_order_ct = after_order_ts.known_create_time;
                                        let after_cap_report = record_all_order_capture_timestamps(
                                            &mut imm_cap_times,
                                            "post-replay immediate read",
                                            approved_id,
                                            &after_imm,
                                            known_order_ct,
                                            CaptureUpdateTimeMonotonicity::Enforce,
                                            after_imm_now,
                                        );
                                        order_capture_times.insert(
                                            approved_id.trim().to_owned(),
                                            imm_cap_times.clone(),
                                        );
                                        if let Some(err) = after_cap_report.first_any_err() {
                                            if after_timing_err.is_none() {
                                                after_timing_err = Some(err);
                                            }
                                        }
                                        if let Some(err) = after_cap_report.relevant_e17_timing_err(
                                            &expected_cap_id,
                                            &prior_capture_ids,
                                        ) {
                                            push_unique_e17_violation(
                                                &mut post_poll_e17_non_clock_violations,
                                                err,
                                            );
                                        }
                                        pending_clock.record_response(
                                            "post-replay immediate read",
                                            &after_imm,
                                            &expected_cap_id,
                                            after_order_ts.validated_create_time,
                                            after_order_ts.validated_update_time,
                                            &after_cap_report,
                                        );
                                        let earliest_completed_order_ut = order_times
                                            .get(approved_id.trim())
                                            .and_then(|t| t.earliest_completed_order_ut);
                                        if let Err(err) = check_expected_capture_order_update_time(
                                            "post-replay immediate read",
                                            approved_id,
                                            &after_imm,
                                            &expected_cap_id,
                                            &imm_cap_times,
                                            earliest_completed_order_ut,
                                        ) {
                                            if after_timing_err.is_none() {
                                                after_timing_err = Some(err);
                                            }
                                        }
                                        if let Err(err) =
                                            check_prior_capture_create_times_precede_expected(
                                                "post-replay immediate read",
                                                approved_id,
                                                &after_imm,
                                                &expected_cap_id,
                                                &prior_capture_ids,
                                                &imm_cap_times,
                                                earliest_completed_order_ut,
                                                before_max_prior_ts,
                                            )
                                        {
                                            if after_timing_err.is_none() {
                                                after_timing_err = Some(err.clone());
                                            }
                                            push_unique_e17_violation(
                                                &mut post_poll_e17_non_clock_violations,
                                                err,
                                            );
                                        }
                                        if let Err(err) =
                                            check_immediate_capture_not_predating_request(
                                                "post-replay immediate read",
                                                approved_id,
                                                &after_imm,
                                                &expected_cap_id,
                                                &imm_cap_times,
                                                earliest_completed_order_ut,
                                                capture_started_at,
                                            )
                                        {
                                            push_unique_e17_violation(
                                                &mut post_poll_e17_non_clock_violations,
                                                err,
                                            );
                                        }
                                    }
                                    if after_imm.id == approved_id
                                        && immediate_replay_captures_match(
                                            replayed_snap,
                                            &after_imm_snap,
                                            &expected_cap_id,
                                        )
                                    {
                                        let cap_ts_res = match after_timing_err {
                                            Some(err) => Err(err),
                                            None => Ok(()),
                                        }
                                        .and_then(|()| {
                                            check_order_read_capture_intent(
                                                "post-replay immediate read",
                                                approved_id,
                                                &after_imm,
                                            )?;
                                            if after_imm.status.as_deref() != Some("COMPLETED") {
                                                return Err(format!(
                                                    "post-replay immediate read of order {approved_id} returned status={:?} (expected COMPLETED)",
                                                    after_imm.status
                                                ));
                                            }
                                            check_order_status_for_active_captures(
                                                "post-replay immediate read",
                                                approved_id,
                                                &after_imm,
                                            )
                                        });
                                        match cap_ts_res {
                                            Ok(()) => (true, String::new(), Some(after_imm_snap)),
                                            Err(ts_err) => (false, format!("; {ts_err}"), None),
                                        }
                                    } else {
                                        (
                                            false,
                                            format!(
                                                "; post-replay immediate read of {approved_id} mismatched replay snapshot (order_id={}, replayed_captures={:?}, after_captures={:?}, after_completed={:?}, after_pending={:?})",
                                                after_imm.id,
                                                replayed_snap.all_captures,
                                                after_imm_snap.all_captures,
                                                after_imm_snap.completed_ids,
                                                after_imm_snap.pending_ids,
                                            ),
                                            None,
                                        )
                                    }
                                }
                                Err(err) => (
                                    false,
                                    format!(
                                        "; post-replay immediate read of {approved_id} failed: {}",
                                        format_paypal_err_shape(&err)
                                    ),
                                    None,
                                ),
                            }
                        } else {
                            (true, String::new(), None)
                        };
                        let final_imm_clock_err = if captured.id == approved_id {
                            pending_clock.evaluate(approved_id, &expected_cap_id).err()
                        } else {
                            None
                        };
                        let immediate_detail = format!(
                            "same-id replay ({replay_detail}); new-id reply={}{post_imm_note}",
                            match &second {
                                Ok(_) => "unexpected 2xx".to_owned(),
                                Err(e) => format_paypal_err_shape(e),
                            }
                        );
                        if captured.id == approved_id {
                            let obs = E17ObservedOrder {
                                order_id: approved_id.to_owned(),
                                expected_cap_id: expected_cap_id.clone(),
                                prior_capture_ids: prior_capture_ids.clone(),
                                cap_times: imm_cap_times.clone(),
                                earliest_completed_order_ut: order_times
                                    .get(approved_id.trim())
                                    .and_then(|t| t.earliest_completed_order_ut),
                                pending_clock: pending_clock.clone(),
                                before_max_prior_ts,
                                capture_started_at,
                                base_passed: e17_base_passed,
                                base_detail: e17_base_detail,
                                non_clock_violations: post_poll_e17_non_clock_violations,
                            };
                            reconcile_e17_outcome(&mut outcomes, &obs);
                            e17_observed_order = Some(obs);
                        }
                        if !(replay_ok
                            && already_captured
                            && post_imm_ok
                            && final_imm_clock_err.is_none())
                        {
                            outcomes.push(ProbeOutcome {
                                claim: "E16",
                                processor: ProbeProcessor::Paypal,
                                status: ProbeStatus::Failed,
                                detail: immediate_detail.clone(),
                            });
                            if captured.id == approved_id {
                                let failed_imm = E16FailedImmediateOrder {
                                    order_id: approved_id.to_owned(),
                                    expected_cap_id: expected_cap_id.clone(),
                                    base_detail: immediate_detail,
                                    has_non_clock_failure: !(replay_non_clock_ok
                                        && already_captured
                                        && post_imm_ok),
                                };
                                reconcile_e16_failed_immediate(
                                    &mut outcomes,
                                    &failed_imm,
                                    &pending_clock,
                                    None,
                                );
                                e16_failed_immediate_order = Some(failed_imm);
                            }
                        } else {
                            if let Some(after_imm_snap) = after_imm_snap_opt {
                                order_capture_times
                                    .insert(approved_id.trim().to_owned(), imm_cap_times.clone());
                                e16_observed_orders.push(E16ObservedOrder {
                                    order_id: approved_id.to_owned(),
                                    expected_cap_id: expected_cap_id.clone(),
                                    prior_capture_ids: prior_capture_ids.clone(),
                                    snapshot: after_imm_snap,
                                    cap_times: imm_cap_times,
                                    earliest_completed_order_ut: order_times
                                        .get(approved_id.trim())
                                        .and_then(|t| t.earliest_completed_order_ut),
                                    is_retention: false,
                                    pending_clock,
                                    before_max_prior_ts,
                                    retention_captured_at: None,
                                    retention_age_floor: None,
                                });
                            }
                            if let (Some(ret_order), Some(ret_req), Some(ret_cap), Some(ret_at)) = (
                                opts.retention_order_id.as_deref(),
                                opts.retention_request_id.as_deref(),
                                opts.retention_expected_capture_id.as_deref(),
                                opts.retention_captured_at,
                            ) {
                                let required_retention =
                                    time::Duration::try_from(PAYPAL_REQUEST_ID_RETENTION)
                                        .unwrap_or(time::Duration::MAX);
                                let expected_completed = vec![ret_cap.to_owned()];
                                let ret_check_now = observation_now();
                                if ret_at > ret_check_now {
                                    outcomes.push(ProbeOutcome {
                                        claim: "E16",
                                        processor: ProbeProcessor::Paypal,
                                        status: ProbeStatus::Failed,
                                        detail: format!(
                                            "{immediate_detail}; supplied --paypal-retention-captured-at ({}) is in the future (now={})",
                                            format_rfc3339_instant(ret_at),
                                            format_rfc3339_instant(ret_check_now)
                                        ),
                                    });
                                } else {
                                    let before_ret_started_at = observation_now();
                                    match paypal.retrieve_order(ret_order).await {
                                        Ok(before_ret) => {
                                            let before_ret_now = observation_now();
                                            let before_intent_err = if before_ret.id == ret_order {
                                                check_order_read_capture_intent(
                                                    "pre-replay retention read",
                                                    ret_order,
                                                    &before_ret,
                                                )
                                                .err()
                                            } else {
                                                None
                                            };
                                            let before_order_ts_err = if before_ret.id == ret_order
                                            {
                                                record_order_timestamps(
                                                    &mut order_times,
                                                    "pre-replay retention read",
                                                    ret_order,
                                                    &before_ret,
                                                    UpdateTimeMonotonicity::Enforce,
                                                    before_ret_now,
                                                )
                                                .err()
                                            } else {
                                                None
                                            };
                                            let (ret_cap_times, before_cap_report) = if before_ret
                                                .id
                                                == ret_order
                                            {
                                                let mut cap_times: HashMap<
                                                    String,
                                                    ObservedCaptureTimes,
                                                > = order_capture_times
                                                    .get(ret_order.trim())
                                                    .cloned()
                                                    .unwrap_or_default();
                                                let known_ret_ct = order_times
                                                    .get(ret_order.trim())
                                                    .and_then(|t| t.create_time);
                                                let report = record_all_order_capture_timestamps(
                                                    &mut cap_times,
                                                    "pre-replay retention read",
                                                    ret_order,
                                                    &before_ret,
                                                    known_ret_ct,
                                                    CaptureUpdateTimeMonotonicity::Enforce,
                                                    before_ret_now,
                                                );
                                                order_capture_times.insert(
                                                    ret_order.trim().to_owned(),
                                                    cap_times.clone(),
                                                );
                                                (cap_times, report)
                                            } else {
                                                (HashMap::new(), CaptureTimestampReport::default())
                                            };
                                            let before_snap = capture_snapshot(&before_ret);
                                            let before_disallowed = before_snap
                                                .disallowed_other_captures(Some(ret_cap));
                                            let expected_cap_entries = before_ret
                                                .all_captures()
                                                .filter(|c| c.id == ret_cap)
                                                .count();
                                            if let Some(intent_err) = before_intent_err {
                                                outcomes.push(ProbeOutcome {
                                                    claim: "E16",
                                                    processor: ProbeProcessor::Paypal,
                                                    status: ProbeStatus::Failed,
                                                    detail: format!(
                                                        "{immediate_detail}; {intent_err}"
                                                    ),
                                                });
                                            } else if before_ret.id != ret_order
                                                || before_snap.completed_ids != expected_completed
                                                || !before_snap.pending_ids.is_empty()
                                                || !before_disallowed.is_empty()
                                                || expected_cap_entries != 1
                                            {
                                                outcomes.push(ProbeOutcome {
                                                claim: "E16",
                                                processor: ProbeProcessor::Paypal,
                                                status: ProbeStatus::Failed,
                                                detail: format!(
                                                    "{immediate_detail}; pre-replay retention order {ret_order} mismatch (order_id={}, expected_completed={expected_completed:?}, before_completed={:?}, before_pending={:?}, before_disallowed={before_disallowed:?}, before_captures={:?})",
                                                    before_ret.id,
                                                    before_snap.completed_ids,
                                                    before_snap.pending_ids,
                                                    before_snap.all_captures
                                                ),
                                            });
                                            } else {
                                                let before_earliest_completed_ut = order_times
                                                    .get(ret_order.trim())
                                                    .and_then(|t| t.earliest_completed_order_ut);
                                                let before_cap_ts_err = before_cap_report
                                                    .first_any_err()
                                                    .or_else(|| {
                                                        check_expected_capture_order_update_time(
                                                            "pre-replay retention read",
                                                            ret_order,
                                                            &before_ret,
                                                            ret_cap,
                                                            &ret_cap_times,
                                                            before_earliest_completed_ut,
                                                        )
                                                        .err()
                                                    });
                                                let before_status_err =
                                                    check_order_status_for_active_captures(
                                                        "pre-replay retention read",
                                                        ret_order,
                                                        &before_ret,
                                                    )
                                                    .err();
                                                let ret_obs_idx = e16_observed_orders.len();
                                                e16_observed_orders.push(E16ObservedOrder {
                                                    order_id: ret_order.to_owned(),
                                                    expected_cap_id: ret_cap.to_owned(),
                                                    prior_capture_ids: HashSet::new(),
                                                    snapshot: before_snap.clone(),
                                                    cap_times: ret_cap_times,
                                                    earliest_completed_order_ut:
                                                        before_earliest_completed_ut,
                                                    is_retention: true,
                                                    pending_clock: PendingSettlementClock::default(
                                                    ),
                                                    before_max_prior_ts: None,
                                                    retention_captured_at: Some(ret_at),
                                                    retention_age_floor: None,
                                                });
                                                if let Some(ts_err) = before_order_ts_err
                                                    .or(before_cap_ts_err)
                                                    .or(before_status_err)
                                                {
                                                    outcomes.push(ProbeOutcome {
                                                        claim: "E16",
                                                        processor: ProbeProcessor::Paypal,
                                                        status: ProbeStatus::Failed,
                                                        detail: format!(
                                                            "{immediate_detail}; {ts_err}"
                                                        ),
                                                    });
                                                } else if before_ret.create_time.is_some()
                                                    && before_ret.created_at().is_none()
                                                {
                                                    outcomes.push(ProbeOutcome {
                                                    claim: "E16",
                                                    processor: ProbeProcessor::Paypal,
                                                    status: ProbeStatus::Failed,
                                                    detail: format!(
                                                        "{immediate_detail}; retention order {ret_order} has unparseable create_time={:?}",
                                                        before_ret.create_time
                                                    ),
                                                });
                                                } else if let Some(order_ct) =
                                                    before_ret.created_at()
                                                {
                                                    match inspect_retention_response_timestamps(
                                                        "pre-replay read",
                                                        &before_ret,
                                                        ret_order,
                                                        ret_cap,
                                                        order_ct,
                                                        ret_at,
                                                        before_ret_now,
                                                    ) {
                                                        Err(err_msg) => {
                                                            outcomes.push(ProbeOutcome {
                                                                claim: "E16",
                                                                processor: ProbeProcessor::Paypal,
                                                                status: ProbeStatus::Failed,
                                                                detail: format!(
                                                                    "{immediate_detail}; {err_msg}"
                                                                ),
                                                            });
                                                        }
                                                        Ok((before_cap_ct, before_cap_ut)) => {
                                                            let before_effective = before_cap_ct
                                                                .map_or(ret_at, |ct| {
                                                                    ret_at.max(ct)
                                                                });
                                                            let before_elapsed =
                                                                before_ret_started_at
                                                                    - before_effective;
                                                            if before_elapsed < required_retention {
                                                                outcomes.push(ProbeOutcome {
                                                                claim: "E16",
                                                                processor: ProbeProcessor::Paypal,
                                                                status: ProbeStatus::Skipped,
                                                                detail: format!(
                                                                    "{immediate_detail}; 6 h retention sample {ret_order} is only {} old (< {})",
                                                                    format_elapsed_duration(before_elapsed),
                                                                    format_elapsed_duration(required_retention)
                                                                ),
                                                            });
                                                            } else {
                                                                let replay_ret_started_at =
                                                                    observation_now();
                                                                match paypal
                                                                    .capture_order(
                                                                        ret_order, ret_req,
                                                                    )
                                                                    .await
                                                                {
                                                                    Ok(ret_replayed) => {
                                                                        let replay_ret_now =
                                                                            observation_now();
                                                                        let replayed_ts_err =
                                                                            if ret_replayed.id
                                                                                == ret_order
                                                                            {
                                                                                let intent_err = check_capture_response_intent(
                                                                                    "retention replay",
                                                                                    ret_order,
                                                                                    &ret_replayed,
                                                                                )
                                                                                .err();
                                                                                let order_ts_err = record_order_timestamps(
                                                                                    &mut order_times,
                                                                                    "retention replay",
                                                                                    ret_order,
                                                                                    &ret_replayed,
                                                                                    UpdateTimeMonotonicity::AllowHistorical { floor: None },
                                                                                    replay_ret_now,
                                                                                )
                                                                                .err();
                                                                                let cap_report = record_all_order_capture_timestamps(
                                                                                    &mut e16_observed_orders[ret_obs_idx].cap_times,
                                                                                    "retention replay",
                                                                                    ret_order,
                                                                                    &ret_replayed,
                                                                                    Some(order_ct),
                                                                                    CaptureUpdateTimeMonotonicity::AllowHistorical { floors: None },
                                                                                    replay_ret_now,
                                                                                );
                                                                                order_capture_times.insert(
                                                                                    ret_order.trim().to_owned(),
                                                                                    e16_observed_orders[ret_obs_idx].cap_times.clone(),
                                                                                );
                                                                                let ret_earliest_completed_ut = order_times
                                                                                    .get(ret_order.trim())
                                                                                    .and_then(|t| t.earliest_completed_order_ut);
                                                                                e16_observed_orders[ret_obs_idx].earliest_completed_order_ut =
                                                                                    ret_earliest_completed_ut;
                                                                                let cap_err = cap_report.first_any_err().or_else(|| {
                                                                                    check_expected_capture_order_update_time(
                                                                                        "retention replay",
                                                                                        ret_order,
                                                                                        &ret_replayed,
                                                                                        ret_cap,
                                                                                        &e16_observed_orders[ret_obs_idx].cap_times,
                                                                                        ret_earliest_completed_ut,
                                                                                    )
                                                                                    .err()
                                                                                });
                                                                                let status_err = check_order_status_for_active_captures(
                                                                                    "retention replay",
                                                                                    ret_order,
                                                                                    &ret_replayed,
                                                                                )
                                                                                .err();
                                                                                intent_err
                                                                                    .or(order_ts_err)
                                                                                    .or(cap_err)
                                                                                    .or(status_err)
                                                                            } else {
                                                                                None
                                                                            };
                                                                        let replayed_snap =
                                                                            capture_snapshot(
                                                                                &ret_replayed,
                                                                            );
                                                                        let replay_disallowed = replayed_snap
                                                                        .disallowed_other_captures(Some(
                                                                            ret_cap,
                                                                        ));
                                                                        let replay_matches = ret_replayed.id
                                                                        == ret_order
                                                                        && replayed_snap.all_captures
                                                                            == before_snap.all_captures
                                                                        && replayed_snap.completed_ids
                                                                            == expected_completed
                                                                        && replayed_snap
                                                                            .pending_ids
                                                                            .is_empty()
                                                                        && replay_disallowed.is_empty();
                                                                        if !replay_matches {
                                                                            outcomes.push(ProbeOutcome {
                                                                            claim: "E16",
                                                                            processor: ProbeProcessor::Paypal,
                                                                            status: ProbeStatus::Failed,
                                                                            detail: format!(
                                                                                "{immediate_detail}; 6 h retention replay on {ret_order} altered order/captures (order_id={}, expected_completed={expected_completed:?}, before_captures={:?}, replayed_captures={:?}, replayed_completed={:?}, replayed_pending={:?}, replayed_disallowed={replay_disallowed:?})",
                                                                                ret_replayed.id,
                                                                                before_snap.all_captures,
                                                                                replayed_snap.all_captures,
                                                                                replayed_snap.completed_ids,
                                                                                replayed_snap.pending_ids
                                                                            ),
                                                                        });
                                                                        } else {
                                                                            match paypal
                                                                                .retrieve_order(
                                                                                    ret_order,
                                                                                )
                                                                                .await
                                                                            {
                                                                                Ok(after_ret) => {
                                                                                    let after_ret_now =
                                                                                        observation_now();
                                                                                    let after_ts_err =
                                                                                    if after_ret.id
                                                                                        == ret_order
                                                                                    {
                                                                                        let intent_err = check_order_read_capture_intent(
                                                                                            "post-replay retention read",
                                                                                            ret_order,
                                                                                            &after_ret,
                                                                                        )
                                                                                        .err();
                                                                                        let order_ts_err = record_order_timestamps(
                                                                                            &mut order_times,
                                                                                            "post-replay retention read",
                                                                                            ret_order,
                                                                                            &after_ret,
                                                                                            UpdateTimeMonotonicity::Enforce,
                                                                                            after_ret_now,
                                                                                        )
                                                                                        .err();
                                                                                        let cap_report = record_all_order_capture_timestamps(
                                                                                            &mut e16_observed_orders[ret_obs_idx].cap_times,
                                                                                            "post-replay retention read",
                                                                                            ret_order,
                                                                                            &after_ret,
                                                                                            Some(order_ct),
                                                                                            CaptureUpdateTimeMonotonicity::Enforce,
                                                                                            after_ret_now,
                                                                                        );
                                                                                        order_capture_times.insert(
                                                                                            ret_order.trim().to_owned(),
                                                                                            e16_observed_orders[ret_obs_idx].cap_times.clone(),
                                                                                        );
                                                                                        let ret_earliest_completed_ut = order_times
                                                                                            .get(ret_order.trim())
                                                                                            .and_then(|t| t.earliest_completed_order_ut);
                                                                                        e16_observed_orders[ret_obs_idx].earliest_completed_order_ut =
                                                                                            ret_earliest_completed_ut;
                                                                                        let cap_err = cap_report.first_any_err().or_else(|| {
                                                                                            check_expected_capture_order_update_time(
                                                                                                "post-replay retention read",
                                                                                                ret_order,
                                                                                                &after_ret,
                                                                                                ret_cap,
                                                                                                &e16_observed_orders[ret_obs_idx].cap_times,
                                                                                                ret_earliest_completed_ut,
                                                                                            )
                                                                                            .err()
                                                                                        });
                                                                                        let status_err = check_order_status_for_active_captures(
                                                                                            "post-replay retention read",
                                                                                            ret_order,
                                                                                            &after_ret,
                                                                                        )
                                                                                        .err();
                                                                                        intent_err
                                                                                            .or(order_ts_err)
                                                                                            .or(cap_err)
                                                                                            .or(status_err)
                                                                                    } else {
                                                                                        None
                                                                                    };
                                                                                    let after_snap =
                                                                                    capture_snapshot(
                                                                                        &after_ret,
                                                                                    );
                                                                                    let after_disallowed = after_snap
                                                                                    .disallowed_other_captures(
                                                                                        Some(ret_cap),
                                                                                    );
                                                                                    let after_matches = after_ret
                                                                                    .id
                                                                                    == ret_order
                                                                                    && after_snap
                                                                                        .all_captures
                                                                                        == before_snap
                                                                                            .all_captures
                                                                                    && after_snap
                                                                                        .completed_ids
                                                                                        == expected_completed
                                                                                    && after_snap
                                                                                        .pending_ids
                                                                                        .is_empty()
                                                                                    && after_disallowed
                                                                                        .is_empty();
                                                                                    if !after_matches {
                                                                                    outcomes.push(ProbeOutcome {
                                                                                        claim: "E16",
                                                                                        processor: ProbeProcessor::Paypal,
                                                                                        status: ProbeStatus::Failed,
                                                                                        detail: format!(
                                                                                            "{immediate_detail}; post-replay read of {ret_order} showed capture change (order_id={}, expected_completed={expected_completed:?}, before_captures={:?}, after_captures={:?}, after_completed={:?}, after_pending={:?}, after_disallowed={after_disallowed:?})",
                                                                                            after_ret.id,
                                                                                            before_snap.all_captures,
                                                                                            after_snap.all_captures,
                                                                                            after_snap.completed_ids,
                                                                                            after_snap.pending_ids
                                                                                        ),
                                                                                    });
                                                                                } else if let Some(ts_err) =
                                                                                    replayed_ts_err.or(after_ts_err)
                                                                                {
                                                                                    e16_observed_orders[ret_obs_idx].snapshot =
                                                                                        after_snap.clone();
                                                                                    outcomes.push(ProbeOutcome {
                                                                                        claim: "E16",
                                                                                        processor: ProbeProcessor::Paypal,
                                                                                        status: ProbeStatus::Failed,
                                                                                        detail: format!("{immediate_detail}; {ts_err}"),
                                                                                    });
                                                                                } else {
                                                                                    e16_observed_orders[ret_obs_idx].snapshot =
                                                                                        after_snap.clone();
                                                                                    let replay_ts = inspect_retention_response_timestamps(
                                                                                        "retention replay",
                                                                                        &ret_replayed,
                                                                                        ret_order,
                                                                                        ret_cap,
                                                                                        order_ct,
                                                                                        ret_at,
                                                                                        replay_ret_now,
                                                                                    );
                                                                                    let after_ts = inspect_retention_response_timestamps(
                                                                                        "post-replay read",
                                                                                        &after_ret,
                                                                                        ret_order,
                                                                                        ret_cap,
                                                                                        order_ct,
                                                                                        ret_at,
                                                                                        after_ret_now,
                                                                                    );
                                                                                    match (
                                                                                        replay_ts,
                                                                                        after_ts,
                                                                                    ) {
                                                                                        (
                                                                                            Err(
                                                                                                err_msg,
                                                                                            ),
                                                                                            _,
                                                                                        )
                                                                                        | (
                                                                                            _,
                                                                                            Err(
                                                                                                err_msg,
                                                                                            ),
                                                                                        ) => {
                                                                                            outcomes.push(ProbeOutcome {
                                                                                                claim: "E16",
                                                                                                processor: ProbeProcessor::Paypal,
                                                                                                status: ProbeStatus::Failed,
                                                                                                detail: format!("{immediate_detail}; {err_msg}"),
                                                                                            });
                                                                                        }
                                                                                        (
                                                                                            Ok((
                                                                                                replay_cap_ct,
                                                                                                replay_cap_ut,
                                                                                            )),
                                                                                            Ok((
                                                                                                after_cap_ct,
                                                                                                after_cap_ut,
                                                                                            )),
                                                                                        ) => {
                                                                                            let observed_cap_cts: Vec<OffsetDateTime> = [
                                                                                                before_cap_ct,
                                                                                                replay_cap_ct,
                                                                                                after_cap_ct,
                                                                                            ]
                                                                                            .into_iter()
                                                                                            .flatten()
                                                                                            .collect();
                                                                                            let contradictory_cap_ct = observed_cap_cts
                                                                                                .first()
                                                                                                .is_some_and(|first| {
                                                                                                    observed_cap_cts
                                                                                                        .iter()
                                                                                                        .any(|ct| ct != first)
                                                                                                });
                                                                                            let observed_cap_ct =
                                                                                                observed_cap_cts.into_iter().max();
                                                                                            let cap_ut_precedes_ct = observed_cap_ct
                                                                                                .is_some_and(|ct| {
                                                                                                    [
                                                                                                        before_cap_ut,
                                                                                                        replay_cap_ut,
                                                                                                        after_cap_ut,
                                                                                                    ]
                                                                                                    .into_iter()
                                                                                                    .flatten()
                                                                                                    .any(|ut| ut < ct)
                                                                                                });
                                                                                            if contradictory_cap_ct {
                                                                                                outcomes.push(ProbeOutcome {
                                                                                                    claim: "E16",
                                                                                                    processor: ProbeProcessor::Paypal,
                                                                                                    status: ProbeStatus::Failed,
                                                                                                    detail: format!(
                                                                                                        "{immediate_detail}; retention capture {ret_cap} returned contradictory create_time across reads (before={:?}, replay={:?}, after={:?})",
                                                                                                        before_cap_ct.map(format_rfc3339_instant),
                                                                                                        replay_cap_ct.map(format_rfc3339_instant),
                                                                                                        after_cap_ct.map(format_rfc3339_instant)
                                                                                                    ),
                                                                                                });
                                                                                            } else if cap_ut_precedes_ct {
                                                                                                outcomes.push(ProbeOutcome {
                                                                                                    claim: "E16",
                                                                                                    processor: ProbeProcessor::Paypal,
                                                                                                    status: ProbeStatus::Failed,
                                                                                                    detail: format!(
                                                                                                        "{immediate_detail}; retention capture {ret_cap} update_time precedes create_time across reads (ct={:?}, uts=[{:?}, {:?}, {:?}])",
                                                                                                        observed_cap_ct.map(format_rfc3339_instant),
                                                                                                        before_cap_ut.map(format_rfc3339_instant),
                                                                                                        replay_cap_ut.map(format_rfc3339_instant),
                                                                                                        after_cap_ut.map(format_rfc3339_instant)
                                                                                                    ),
                                                                                                });
                                                                                            } else {
                                                                                                let effective_captured_at = observed_cap_ct
                                                                                                    .map_or(ret_at, |ct| ret_at.max(ct));
                                                                                                let elapsed = replay_ret_started_at - effective_captured_at;
                                                                                                if elapsed < required_retention {
                                                                                                    outcomes.push(ProbeOutcome {
                                                                                                        claim: "E16",
                                                                                                        processor: ProbeProcessor::Paypal,
                                                                                                        status: ProbeStatus::Skipped,
                                                                                                        detail: format!(
                                                                                                            "{immediate_detail}; 6 h retention sample {ret_order} is only {} old (< {}; before_cap_ct={:?}, replay_cap_ct={:?}, after_cap_ct={:?})",
                                                                                                            format_elapsed_duration(elapsed),
                                                                                                            format_elapsed_duration(required_retention),
                                                                                                            before_cap_ct.map(format_rfc3339_instant),
                                                                                                            replay_cap_ct.map(format_rfc3339_instant),
                                                                                                            after_cap_ct.map(format_rfc3339_instant)
                                                                                                        ),
                                                                                                    });
                                                                                                } else {
                                                                                                    e16_observed_orders[ret_obs_idx]
                                                                                                        .retention_age_floor = Some((
                                                                                                        order_ct,
                                                                                                        ret_at,
                                                                                                        required_retention,
                                                                                                        replay_ret_started_at,
                                                                                                    ));
                                                                                                    outcomes.push(ProbeOutcome {
                                                                                                        claim: "E16",
                                                                                                        processor: ProbeProcessor::Paypal,
                                                                                                        status: ProbeStatus::Passed,
                                                                                                        detail: format!(
                                                                                                            "{immediate_detail}; 6 h retention replay on {ret_order} (age={}) preserved order and sole completed capture {ret_cap} (captures={:?})",
                                                                                                            format_elapsed_duration(elapsed),
                                                                                                            after_snap.all_captures
                                                                                                        ),
                                                                                                    });
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                                }
                                                                                Err(err) => {
                                                                                    outcomes.push(ProbeOutcome {
                                                                                    claim: "E16",
                                                                                    processor: ProbeProcessor::Paypal,
                                                                                    status: ProbeStatus::Failed,
                                                                                    detail: format!(
                                                                                        "{immediate_detail}; post-replay read of {ret_order} failed: {}",
                                                                                        format_paypal_err_shape(&err)
                                                                                    ),
                                                                                });
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                    Err(err) => {
                                                                        outcomes.push(ProbeOutcome {
                                                                        claim: "E16",
                                                                        processor: ProbeProcessor::Paypal,
                                                                        status: ProbeStatus::Failed,
                                                                        detail: format!(
                                                                            "{immediate_detail}; 6 h retention replay on {ret_order} failed: {}",
                                                                            format_paypal_err_shape(&err)
                                                                        ),
                                                                    });
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                } else {
                                                    outcomes.push(ProbeOutcome {
                                                    claim: "E16",
                                                    processor: ProbeProcessor::Paypal,
                                                    status: ProbeStatus::Skipped,
                                                    detail: format!(
                                                        "{immediate_detail}; retention order {ret_order} lacks valid RFC3339 create_time; cannot verify 6 h retention age"
                                                    ),
                                                });
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            outcomes.push(ProbeOutcome {
                                            claim: "E16",
                                            processor: ProbeProcessor::Paypal,
                                            status: ProbeStatus::Failed,
                                            detail: format!(
                                                "{immediate_detail}; pre-replay read of retention order {ret_order} failed: {}",
                                                format_paypal_err_shape(&err)
                                            ),
                                        });
                                        }
                                    }
                                }
                            } else {
                                outcomes.push(ProbeOutcome {
                                    claim: "E16",
                                    processor: ProbeProcessor::Paypal,
                                    status: ProbeStatus::Skipped,
                                    detail: format!(
                                        "{immediate_detail}; 6 h PayPal-Request-Id retention not yet verified (pass --paypal-retention-* after >= 6 h)"
                                    ),
                                });
                            }
                        }
                    } else {
                        let msg = if new_captures.is_empty() {
                            format!(
                                "capture of order {} returned no newly created capture id (prior_captures={})",
                                captured.id,
                                prior_capture_ids.len()
                            )
                        } else {
                            format!(
                                "capture of order {} returned {} newly created captures ({new_captures:?}); expected exactly 1 (prior_captures={})",
                                captured.id,
                                new_captures.len(),
                                prior_capture_ids.len()
                            )
                        };
                        for claim in ["E16", "E17"] {
                            outcomes.push(ProbeOutcome {
                                claim,
                                processor: ProbeProcessor::Paypal,
                                status: ProbeStatus::Failed,
                                detail: msg.clone(),
                            });
                        }
                    }
                }
                Err(err) => {
                    let msg = format!(
                        "capture of approved order failed: {}",
                        format_paypal_err_shape(&err)
                    );
                    outcomes.push(ProbeOutcome {
                        claim: "E16",
                        processor: ProbeProcessor::Paypal,
                        status: ProbeStatus::Failed,
                        detail: msg.clone(),
                    });
                    outcomes.push(ProbeOutcome {
                        claim: "E17",
                        processor: ProbeProcessor::Paypal,
                        status: ProbeStatus::Failed,
                        detail: msg,
                    });
                }
            }
        }
    } else {
        for claim in ["E16", "E17"] {
            outcomes.push(ProbeOutcome {
                claim,
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Skipped,
                detail: "pass --paypal-approved-order <ORDER_ID> after approving a sandbox order"
                    .to_owned(),
            });
        }
    }

    // E7: expired never-approved order returns 404.
    if let Some(expired_id) = opts.expired_order_id.as_deref() {
        match paypal.retrieve_order(expired_id).await {
            Err(err) if err.is_not_found() => outcomes.push(ProbeOutcome {
                claim: "E7",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Passed,
                detail: format!(
                    "expired order {expired_id} returned {}",
                    format_paypal_err_shape(&err)
                ),
            }),
            other => outcomes.push(ProbeOutcome {
                claim: "E7",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Failed,
                detail: format!("expired order {expired_id} did not return 404: {other:?}"),
            }),
        }
    } else {
        outcomes.push(ProbeOutcome {
            claim: "E7",
            processor: ProbeProcessor::Paypal,
            status: ProbeStatus::Skipped,
            detail:
                "pass --paypal-expired-order <ORDER_ID> for a never-approved order past its window"
                    .to_owned(),
        });
    }

    // E14: completed or PENDING-capture order stays readable past its window.
    let resolved_ttl = env_order_ttl.and_then(|env_val| {
        resolve_paypal_order_ttl_seconds(opts.order_ttl_seconds, env_val.as_deref())
    });
    match resolved_ttl {
        Err(err) => {
            outcomes.push(ProbeOutcome {
                claim: "E14",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Failed,
                detail: err,
            });
        }
        Ok(ttl_secs) => {
            let approval_secs = i64::try_from(PAYPAL_APPROVAL_WINDOW.as_secs()).unwrap_or(i64::MAX);
            let Some(window_secs) = ttl_secs.checked_add(approval_secs) else {
                outcomes.push(ProbeOutcome {
                    claim: "E14",
                    processor: ProbeProcessor::Paypal,
                    status: ProbeStatus::Failed,
                    detail: format!("PayPal window calculation overflowed for ttl={ttl_secs}s"),
                });
                return outcomes;
            };
            if let Some(completed_id) = opts.completed_order_id.as_deref() {
                let e14_started_at = observation_now();
                let e14_read = paypal.retrieve_order(completed_id).await;
                let e14_now = observation_now();
                let mut e14_order_ts_err: Option<String> = None;
                let mut e14_cap_shape_err: Option<String> = None;
                let mut e14_cap_timing_err: Option<String> = None;
                let mut e14_status_err: Option<String> = None;
                let mut e14_known_order_ct: Option<OffsetDateTime> = order_times
                    .get(completed_id.trim())
                    .and_then(|t| t.create_time);
                let mut e14_validated_order_ct: Option<OffsetDateTime> = None;
                let mut e14_validated_order_ut: Option<OffsetDateTime> = None;
                match &e14_read {
                    Ok(order) => {
                        let has_completed_or_pending = order.completed_capture().is_some()
                            || order.pending_capture().is_some();
                        if order.id != completed_id {
                            outcomes.push(ProbeOutcome {
                                claim: "E14",
                                processor: ProbeProcessor::Paypal,
                                status: ProbeStatus::Failed,
                                detail: format!(
                                    "completed order read returned wrong id {} (expected {completed_id})",
                                    order.id
                                ),
                            });
                        } else {
                            let e14_order_ts = record_order_timestamps(
                                &mut order_times,
                                "E14 completed order read",
                                completed_id,
                                order,
                                UpdateTimeMonotonicity::Enforce,
                                e14_now,
                            );
                            e14_known_order_ct = e14_order_ts.known_create_time;
                            e14_validated_order_ct = e14_order_ts.validated_create_time;
                            e14_validated_order_ut = e14_order_ts.validated_update_time;
                            if let Some(ts_err) = e14_order_ts.direct_err.clone() {
                                e14_order_ts_err = Some(ts_err.clone());
                                outcomes.push(ProbeOutcome {
                                    claim: "E14",
                                    processor: ProbeProcessor::Paypal,
                                    status: ProbeStatus::Failed,
                                    detail: ts_err,
                                });
                            } else {
                                let effective_created_at = e14_known_order_ct;
                                let caps_entry = order_capture_times
                                    .entry(completed_id.trim().to_owned())
                                    .or_default();
                                let cap_report = record_all_order_capture_timestamps(
                                    caps_entry,
                                    "E14 completed order read",
                                    completed_id,
                                    order,
                                    effective_created_at,
                                    CaptureUpdateTimeMonotonicity::Enforce,
                                    e14_now,
                                );
                                e14_cap_shape_err = cap_report.shape_err.clone();
                                e14_cap_timing_err = cap_report
                                    .first_direct_timing_err
                                    .clone()
                                    .or_else(|| cap_report.first_timing_err.clone());
                                e14_order_ts_err = e14_order_ts.prior_err.clone();
                                let e14_ts_or_shape_err = cap_report
                                    .shape_err
                                    .clone()
                                    .or_else(|| cap_report.first_direct_timing_err.clone())
                                    .or_else(|| e14_order_ts.prior_err.clone())
                                    .or_else(|| cap_report.first_timing_err.clone());
                                if let Some(cap_err) = e14_ts_or_shape_err {
                                    outcomes.push(ProbeOutcome {
                                        claim: "E14",
                                        processor: ProbeProcessor::Paypal,
                                        status: ProbeStatus::Failed,
                                        detail: cap_err,
                                    });
                                } else if let Err(intent_err) = check_order_read_capture_intent(
                                    "E14 completed order read",
                                    completed_id,
                                    order,
                                ) {
                                    outcomes.push(ProbeOutcome {
                                        claim: "E14",
                                        processor: ProbeProcessor::Paypal,
                                        status: ProbeStatus::Failed,
                                        detail: intent_err,
                                    });
                                } else if let Err(status_err) =
                                    check_order_status_for_active_captures(
                                        "E14 completed order read",
                                        completed_id,
                                        order,
                                    )
                                {
                                    e14_status_err = Some(status_err.clone());
                                    outcomes.push(ProbeOutcome {
                                        claim: "E14",
                                        processor: ProbeProcessor::Paypal,
                                        status: ProbeStatus::Failed,
                                        detail: status_err,
                                    });
                                } else if !has_completed_or_pending {
                                    outcomes.push(ProbeOutcome {
                                        claim: "E14",
                                        processor: ProbeProcessor::Paypal,
                                        status: ProbeStatus::Skipped,
                                        detail: format!(
                                            "order {} has no COMPLETED or PENDING capture (status={:?}, captures={}); cannot confirm E14",
                                            order.id,
                                            order.status,
                                            order.all_captures().count()
                                        ),
                                    });
                                } else if let Some(created_at) = effective_created_at {
                                    let required_window = time::Duration::seconds(window_secs);
                                    let age = e14_started_at - created_at;
                                    if age >= required_window {
                                        outcomes.push(ProbeOutcome {
                                            claim: "E14",
                                            processor: ProbeProcessor::Paypal,
                                            status: ProbeStatus::Passed,
                                            detail: format!(
                                                "order {} with COMPLETED/PENDING capture stayed readable past window (age={} >= {}, status={:?}, captures={})",
                                                order.id,
                                                format_elapsed_duration(age),
                                                format_elapsed_duration(required_window),
                                                order.status,
                                                order.all_captures().count()
                                            ),
                                        });
                                    } else {
                                        outcomes.push(ProbeOutcome {
                                            claim: "E14",
                                            processor: ProbeProcessor::Paypal,
                                            status: ProbeStatus::Skipped,
                                            detail: format!(
                                                "order {} approval window has not elapsed yet (age={} < required={}); cannot confirm E14",
                                                order.id,
                                                format_elapsed_duration(age),
                                                format_elapsed_duration(required_window)
                                            ),
                                        });
                                    }
                                } else {
                                    outcomes.push(ProbeOutcome {
                                        claim: "E14",
                                        processor: ProbeProcessor::Paypal,
                                        status: ProbeStatus::Skipped,
                                        detail: format!(
                                            "order {} missing valid RFC3339 create_time; cannot verify elapsed window for E14",
                                            order.id
                                        ),
                                    });
                                }
                            }
                        }
                    }
                    Err(err) => outcomes.push(ProbeOutcome {
                        claim: "E14",
                        processor: ProbeProcessor::Paypal,
                        status: ProbeStatus::Failed,
                        detail: format!(
                            "completed order {completed_id} read failed: {}",
                            format_paypal_err_shape(err)
                        ),
                    }),
                }
                // Cross-check E14's read against any earlier E16 or E8
                // observation on the same order ID so a later read cannot
                // silently contradict an earlier single-capture, timestamp, or
                // auto-capture result in the same run.
                let e14_shared_errs = E14SharedReadErrors {
                    order_ts_err: e14_order_ts_err.as_deref(),
                    cap_shape_err: e14_cap_shape_err.as_deref(),
                    cap_timing_err: e14_cap_timing_err.as_deref(),
                    status_err: e14_status_err.as_deref(),
                };
                for obs in &e16_observed_orders {
                    if obs.order_id.trim() == completed_id.trim() {
                        if let Err(violation) = check_shared_order_against_e16(
                            obs,
                            &e14_read,
                            e14_shared_errs,
                            e14_known_order_ct,
                            e14_validated_order_ct,
                            e14_validated_order_ut,
                            e14_now,
                        ) {
                            if let Some(e16) = outcomes
                                .iter_mut()
                                .find(|o| o.claim == "E16" && o.processor == ProbeProcessor::Paypal)
                            {
                                if e16.status == ProbeStatus::Failed {
                                    e16.detail.push_str(&format!("; {violation}"));
                                } else {
                                    e16.status = ProbeStatus::Failed;
                                    e16.detail = violation;
                                }
                            }
                        }
                    }
                }
                if let Some(e17_obs) = e17_observed_order.as_mut() {
                    if e17_obs.order_id.trim() == completed_id.trim() {
                        update_shared_order_timing_against_e17(
                            e17_obs,
                            &e14_read,
                            e14_order_ts_err.as_deref(),
                            e14_known_order_ct,
                            e14_validated_order_ct,
                            e14_validated_order_ut,
                            e14_now,
                        );
                        reconcile_e17_outcome(&mut outcomes, e17_obs);
                        if let Some(failed_imm) = &e16_failed_immediate_order {
                            if failed_imm.order_id.trim() == completed_id.trim() {
                                let extra_shared_err = (!failed_imm.has_non_clock_failure)
                                    .then(|| {
                                        e14_shared_errs
                                            .format_for("shared order", &failed_imm.order_id)
                                    })
                                    .flatten();
                                reconcile_e16_failed_immediate(
                                    &mut outcomes,
                                    failed_imm,
                                    &e17_obs.pending_clock,
                                    extra_shared_err.as_deref(),
                                );
                            }
                        }
                    }
                }
                if let Some(e8_obs) = &e8_observed_order {
                    if e8_obs.order_id.trim() == completed_id.trim() {
                        if let Some((new_status, new_detail)) = reconcile_e8_second_read(
                            e8_obs,
                            &e14_read,
                            e14_shared_errs,
                            e14_known_order_ct,
                            opts.approved_instructed_at,
                            e14_started_at,
                            e14_now,
                        ) {
                            if let Some(e8) = outcomes
                                .iter_mut()
                                .find(|o| o.claim == "E8" && o.processor == ProbeProcessor::Paypal)
                            {
                                e8.status = new_status;
                                e8.detail = new_detail;
                            }
                        }
                    }
                }
            } else {
                outcomes.push(ProbeOutcome {
                    claim: "E14",
                    processor: ProbeProcessor::Paypal,
                    status: ProbeStatus::Skipped,
                    detail:
                        "pass --paypal-completed-order <ORDER_ID> for a completed order past its window"
                            .to_owned(),
                });
            }
        }
    }

    // Timed / interactive sandbox probes documented in §8.
    for (claim, guidance) in [
        ("E6", "record account redirect window (3/24/48/72 h) in README and set FIAT_PAYPAL_ORDER_TTL_SECONDS"),
        ("E10", "sandbox negative-test a DECLINED capture and poll over the order window before setting decline_final=true"),
        ("E11", "refuse a capture, re-approve in sandbox, and capture with rotated cap-{id}-1"),
        ("E15", "sandbox negative-test a PENDING capture ending DECLINED/FAILED and poll over the order window"),
        ("E18", "capture sandbox CHECKOUT.ORDER.* and PAYMENT.CAPTURE.* webhook payloads to confirm order_id paths"),
        ("E19", "leave a sandbox webhook undelivered for 7 days and record the last retry before setting redelivery_horizon=true"),
    ] {
        outcomes.push(ProbeOutcome {
            claim,
            processor: ProbeProcessor::Paypal,
            status: ProbeStatus::Skipped,
            detail: guidance.to_owned(),
        });
    }

    outcomes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_covers_all_nineteen_claims_e1_through_e19() {
        let ids: Vec<&str> = CLAIM_CATALOG.iter().map(|c| c.id).collect();
        let expected: Vec<String> = (1..=19).map(|n| format!("E{n}")).collect();
        let expected_refs: Vec<&str> = expected.iter().map(String::as_str).collect();
        assert_eq!(ids, expected_refs);
    }

    #[test]
    fn probe_target_validators_fail_closed_on_live_credentials_and_hosts() {
        assert!(validate_stripe_probe_target("sk_live_secret", "https://api.stripe.com").is_err());
        assert!(validate_stripe_probe_target("rk_live_secret", "https://api.stripe.com").is_err());
        assert!(validate_stripe_probe_target("sk_test_123", "https://evil.example").is_err());
        assert!(validate_stripe_probe_target("sk_test_123", "https://api.stripe.com").is_ok());
        assert!(validate_stripe_probe_target("rk_test_123", "http://127.0.0.1:9999").is_ok());

        assert!(validate_paypal_probe_target("https://api-m.paypal.com").is_err());
        assert!(validate_paypal_probe_target("https://evil.example").is_err());
        assert!(validate_paypal_probe_target("https://sandbox.evil.com").is_err());
        assert!(validate_paypal_probe_target("https://api-m.sandbox.paypal.com.evil.com").is_err());
        assert!(validate_paypal_probe_target("http://user@127.0.0.1:9999").is_err());
        assert!(validate_paypal_probe_target("http://127.0.0.1:9999?q=1").is_err());
        assert!(validate_paypal_probe_target("http://127.0.0.1:9999#frag").is_err());
        assert!(validate_paypal_probe_target("https://api-m.sandbox.paypal.com").is_ok());
        assert!(validate_paypal_probe_target("http://127.0.0.1:9999").is_ok());
    }
}
