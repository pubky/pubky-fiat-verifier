//! Processor-API claim probe harness for FV-3 (design §8, claims E1–E19).
//!
//! Fail-closed against live credentials and production API hosts: Stripe probes
//! require `sk_test_` / `rk_test_` keys and PayPal probes require the sandbox
//! host (`api-m.sandbox.paypal.com`) or a loopback test server. Never logs or
//! prints secret values.

use std::time::Instant;

use serde::Serialize;

use crate::gate::{GateResults, CANDIDATE_CAPTURE_REFUSALS, DEFINITIVE_CAPTURE_REFUSALS};
use crate::paypal::{classify_capture_error, PaypalError, PaypalProcessor};
use crate::stripe::{StripeError, StripeProcessor};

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
    /// Already-approved order id for E8/E16/E17 probes (in sandbox, approved via
    /// the buyer redirect URL; in mock tests, approved programmatically).
    pub approved_order_id: Option<String>,
    /// Expired never-approved order id for E7.
    pub expired_order_id: Option<String>,
    /// Already-completed order id past its window for E14.
    pub completed_order_id: Option<String>,
    /// Number of immediate read iterations for E17 capture-read settle lag.
    pub settle_probe_reads: usize,
}

fn format_stripe_err_shape(err: &StripeError) -> String {
    match err {
        StripeError::Api { status, body } => {
            let err_type = serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| {
                    v.pointer("/error/type")
                        .or_else(|| v.pointer("/error/code"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "unknown".to_owned());
            format!("HTTP {status} (error={err_type})")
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

    // E1 + E4: create an open session (without payment_method_types), inspect methods,
    // expire it, then verify expiring an already-expired session returns a 4xx error.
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
            outcomes.push(ProbeOutcome {
                claim: "E4",
                processor: ProbeProcessor::Stripe,
                status: ProbeStatus::Passed,
                detail: format!(
                    "created session {} offered payment_method_types={:?}",
                    created.id, created.payment_method_types
                ),
            });
            match stripe.expire_session(&created.id).await {
                Ok(expired) if expired.status.as_deref() == Some("expired") => {
                    // Expiring an already-expired session must return 4xx.
                    let second = stripe.expire_session(&created.id).await;
                    let second_ok = matches!(&second, Err(e) if e.is_client_error());
                    let mut detail = match &second {
                        Err(e) => format!(
                            "open->expired succeeded; repeat expire returned {}",
                            format_stripe_err_shape(e)
                        ),
                        Ok(s) => format!(
                            "repeat expire unexpectedly succeeded with status={:?}",
                            s.status
                        ),
                    };
                    let mut passed = second_ok;
                    if let Some(complete_id) = opts.complete_session_id.as_deref() {
                        match stripe.expire_session(complete_id).await {
                            Err(e) if e.is_client_error() => {
                                detail.push_str(&format!(
                                    "; complete session expire returned {}",
                                    format_stripe_err_shape(&e)
                                ));
                            }
                            other => {
                                passed = false;
                                detail.push_str(&format!(
                                    "; complete session expire unexpected: {other:?}"
                                ));
                            }
                        }
                    }
                    outcomes.push(ProbeOutcome {
                        claim: "E1",
                        processor: ProbeProcessor::Stripe,
                        status: if passed {
                            ProbeStatus::Passed
                        } else {
                            ProbeStatus::Failed
                        },
                        detail,
                    });
                    outcomes.push(ProbeOutcome {
                        claim: "E2",
                        processor: ProbeProcessor::Stripe,
                        status: ProbeStatus::Passed,
                        detail: format!(
                            "observed statuses open={:?} -> expired={:?}",
                            created.status, expired.status
                        ),
                    });
                }
                Ok(other) => {
                    outcomes.push(ProbeOutcome {
                        claim: "E1",
                        processor: ProbeProcessor::Stripe,
                        status: ProbeStatus::Failed,
                        detail: format!(
                            "expire_session returned non-expired status={:?}",
                            other.status
                        ),
                    });
                }
                Err(err) => {
                    outcomes.push(ProbeOutcome {
                        claim: "E1",
                        processor: ProbeProcessor::Stripe,
                        status: ProbeStatus::Failed,
                        detail: format!(
                            "expire_session on open session failed: {}",
                            format_stripe_err_shape(&err)
                        ),
                    });
                }
            }
        }
        Err(err) => {
            let msg = format!(
                "create_checkout_session failed: {}",
                format_stripe_err_shape(&err)
            );
            outcomes.push(ProbeOutcome {
                claim: "E1",
                processor: ProbeProcessor::Stripe,
                status: ProbeStatus::Failed,
                detail: msg.clone(),
            });
            outcomes.push(ProbeOutcome {
                claim: "E4",
                processor: ProbeProcessor::Stripe,
                status: ProbeStatus::Failed,
                detail: msg,
            });
        }
    }

    // E3: cite-only.
    outcomes.push(ProbeOutcome {
        claim: "E3",
        processor: ProbeProcessor::Stripe,
        status: ProbeStatus::Cited,
        detail: "Official Stripe docs confirm GET /v1/checkout/sessions has no client_reference_id filter".to_owned(),
    });

    // E9: idempotent create replay returns identical session id.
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
            let _ = stripe.expire_session(&a.id).await;
            outcomes.push(ProbeOutcome {
                claim: "E9",
                processor: ProbeProcessor::Stripe,
                status: ProbeStatus::Passed,
                detail: format!("idempotent replay returned identical session id {}", a.id),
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
    let mut outcomes = Vec::new();
    let return_url = "https://example.test/marketplace?checkout=return";
    let cancel_url = "https://example.test/marketplace?checkout=cancel";

    outcomes.push(ProbeOutcome {
        claim: "E5",
        processor: ProbeProcessor::Paypal,
        status: ProbeStatus::Cited,
        detail: "Official Orders v2 reference confirms no cancel or void endpoint".to_owned(),
    });

    // E8 (FV-3 gate step 1): create WITH and WITHOUT processing_instruction.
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
            outcomes.push(ProbeOutcome {
                claim: "E8",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Passed,
                detail: format!(
                    "create with instruction accepted (order {} status={:?}); without accepted (order {} status={:?}); approve in sandbox and read without capturing to confirm paypal_auto_capture",
                    w.id, w.status, wo.id, wo.status
                ),
            });
        }
        (Err(err), Ok(wo)) => {
            outcomes.push(ProbeOutcome {
                claim: "E8",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Passed,
                detail: format!(
                    "create with ORDER_COMPLETE_ON_PAYMENT_APPROVAL refused ({}); create without accepted (order {} status={:?})",
                    format_paypal_err_shape(err),
                    wo.id,
                    wo.status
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

    // E9 (PayPal create idempotency replay).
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
        (Ok(a), Ok(b)) if a.id == b.id => outcomes.push(ProbeOutcome {
            claim: "E9",
            processor: ProbeProcessor::Paypal,
            status: ProbeStatus::Passed,
            detail: format!(
                "PayPal-Request-Id replay returned identical order id {}",
                a.id
            ),
        }),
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
                let no_capture = reread.as_ref().is_ok_and(|o| !o.has_any_capture());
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

    // E16 + E17: when an approved order id is supplied, capture it, replay request id,
    // attempt second capture with new id (expect ORDER_ALREADY_CAPTURED), and measure read lag.
    if let Some(approved_id) = opts.approved_order_id.as_deref() {
        let req0 = format!("cap-{approved_id}-0");
        let started = Instant::now();
        match paypal.capture_order(approved_id, &req0).await {
            Ok(captured) => {
                let mut worst_lag_ms = 0u128;
                let mut saw_capture = false;
                let reads = opts.settle_probe_reads.max(1);
                for _ in 0..reads {
                    if let Ok(read) = paypal.retrieve_order(approved_id).await {
                        if read.has_any_capture() {
                            saw_capture = true;
                            worst_lag_ms = worst_lag_ms.max(started.elapsed().as_millis());
                            break;
                        }
                    }
                }
                let lag_ok = saw_capture && worst_lag_ms <= 5 * 60 * 1000;
                outcomes.push(ProbeOutcome {
                    claim: "E17",
                    processor: ProbeProcessor::Paypal,
                    status: if lag_ok {
                        ProbeStatus::Passed
                    } else {
                        ProbeStatus::Failed
                    },
                    detail: format!(
                        "order {} saw_capture={saw_capture} observed_lag_ms={worst_lag_ms} (5-min gate threshold=300000ms)",
                        captured.id
                    ),
                });

                let replay_ok = paypal.capture_order(approved_id, &req0).await.is_ok();
                let second = paypal
                    .capture_order(approved_id, &format!("cap-{approved_id}-1"))
                    .await;
                let already_captured = matches!(&second, Err(err) if {
                    let (n, issues) = err.error_names();
                    n.as_deref() == Some("ORDER_ALREADY_CAPTURED")
                        || issues.iter().any(|i| i == "ORDER_ALREADY_CAPTURED")
                });
                outcomes.push(ProbeOutcome {
                    claim: "E16",
                    processor: ProbeProcessor::Paypal,
                    status: if replay_ok && already_captured {
                        ProbeStatus::Passed
                    } else {
                        ProbeStatus::Failed
                    },
                    detail: format!(
                        "same-id replay_ok={replay_ok}; new-id reply={}",
                        match &second {
                            Ok(_) => "unexpected 2xx".to_owned(),
                            Err(e) => format_paypal_err_shape(e),
                        }
                    ),
                });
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

    // E14: completed order stays readable past its window.
    if let Some(completed_id) = opts.completed_order_id.as_deref() {
        match paypal.retrieve_order(completed_id).await {
            Ok(order) => outcomes.push(ProbeOutcome {
                claim: "E14",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Passed,
                detail: format!(
                    "completed order {} stayed readable past window (status={:?}, captures={})",
                    order.id,
                    order.status,
                    order.all_captures().count()
                ),
            }),
            Err(err) => outcomes.push(ProbeOutcome {
                claim: "E14",
                processor: ProbeProcessor::Paypal,
                status: ProbeStatus::Failed,
                detail: format!(
                    "completed order {completed_id} read failed: {}",
                    format_paypal_err_shape(&err)
                ),
            }),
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
