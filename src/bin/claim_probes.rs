//! Processor-API claim probe harness CLI (`fiat-verifier-claim-probes`, design §8).
//!
//! Fail-closed against live credentials and production hosts:
//! - `--list` prints all claims E1–E19 and compiled `GateResults::COMPILED` without
//!   requiring credentials.
//! - `--stripe` runs Stripe test-mode probes (`STRIPE_SECRET_KEY` must start with
//!   `sk_test_` or `rk_test_`).
//! - `--paypal` runs PayPal sandbox probes (`PAYPAL_API_BASE` defaults to
//!   `https://api-m.sandbox.paypal.com`; live PayPal endpoints are refused).
//! - `--json` prints machine-readable JSON output.

use time::OffsetDateTime;

use pubky_fiat_verifier::gate::GateResults;
use pubky_fiat_verifier::paypal::PaypalProcessor;
use pubky_fiat_verifier::probes::{
    read_paypal_order_ttl_env, resolve_paypal_order_ttl_seconds, run_paypal_probes,
    run_stripe_probes, validate_paypal_order_ttl_seconds, validate_paypal_probe_options,
    validate_paypal_probe_target, validate_stripe_probe_target, GateSummary, PaypalProbeOptions,
    ProbeReport, StripeProbeOptions, CLAIM_CATALOG,
};
use pubky_fiat_verifier::stripe::StripeProcessor;

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> String {
    *idx += 1;
    match args.get(*idx) {
        Some(val) => val.clone(),
        None => {
            eprintln!("missing value after {flag}");
            std::process::exit(2);
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut list_only = false;
    let mut run_stripe = false;
    let mut run_paypal = false;
    let mut json_output = false;
    let mut stripe_opts = StripeProbeOptions::default();
    let mut paypal_opts = PaypalProbeOptions {
        settle_probe_reads: 5,
        ..Default::default()
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--list" => list_only = true,
            "--stripe" => run_stripe = true,
            "--paypal" => run_paypal = true,
            "--json" => json_output = true,
            "--stripe-complete-session" => {
                stripe_opts.complete_session_id =
                    Some(next_arg(&args, &mut i, "--stripe-complete-session"));
            }
            "--stripe-failed-async-session" => {
                stripe_opts.failed_async_session_id =
                    Some(next_arg(&args, &mut i, "--stripe-failed-async-session"));
            }
            "--paypal-approved-instructed-order" => {
                paypal_opts.approved_instructed_order_id = Some(next_arg(
                    &args,
                    &mut i,
                    "--paypal-approved-instructed-order",
                ));
            }
            "--paypal-approved-instructed-at" => {
                let raw = next_arg(&args, &mut i, "--paypal-approved-instructed-at");
                match OffsetDateTime::parse(&raw, &time::format_description::well_known::Rfc3339) {
                    Ok(ts) => paypal_opts.approved_instructed_at = Some(ts),
                    Err(_) => {
                        eprintln!("invalid RFC3339 --paypal-approved-instructed-at value: {raw}");
                        std::process::exit(2);
                    }
                }
            }
            "--paypal-approved-order" => {
                paypal_opts.approved_order_id =
                    Some(next_arg(&args, &mut i, "--paypal-approved-order"));
            }
            "--paypal-expired-order" => {
                paypal_opts.expired_order_id =
                    Some(next_arg(&args, &mut i, "--paypal-expired-order"));
            }
            "--paypal-completed-order" => {
                paypal_opts.completed_order_id =
                    Some(next_arg(&args, &mut i, "--paypal-completed-order"));
            }
            "--paypal-order-ttl-seconds" => {
                let raw = next_arg(&args, &mut i, "--paypal-order-ttl-seconds");
                match raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --paypal-order-ttl-seconds value: {raw}"))
                    .and_then(|secs| validate_paypal_order_ttl_seconds(secs).map(|_| secs))
                {
                    Ok(secs) => paypal_opts.order_ttl_seconds = Some(secs),
                    Err(err) => {
                        eprintln!("{err}");
                        std::process::exit(2);
                    }
                }
            }
            "--paypal-retention-order" => {
                paypal_opts.retention_order_id =
                    Some(next_arg(&args, &mut i, "--paypal-retention-order"));
            }
            "--paypal-retention-request-id" => {
                paypal_opts.retention_request_id =
                    Some(next_arg(&args, &mut i, "--paypal-retention-request-id"));
            }
            "--paypal-retention-capture-id" => {
                paypal_opts.retention_expected_capture_id =
                    Some(next_arg(&args, &mut i, "--paypal-retention-capture-id"));
            }
            "--paypal-retention-captured-at" => {
                let raw = next_arg(&args, &mut i, "--paypal-retention-captured-at");
                match OffsetDateTime::parse(&raw, &time::format_description::well_known::Rfc3339) {
                    Ok(ts) => paypal_opts.retention_captured_at = Some(ts),
                    Err(_) => {
                        eprintln!("invalid RFC3339 --paypal-retention-captured-at value: {raw}");
                        std::process::exit(2);
                    }
                }
            }
            "--help" | "-h" => {
                println!(
                    "Usage: fiat-verifier-claim-probes [--list] [--stripe] [--paypal] [--json]\n\
                     Optional target flags:\n\
                     \x20 --stripe-complete-session <cs_test_...>\n\
                     \x20 --stripe-failed-async-session <cs_test_...>\n\
                     \x20 --paypal-approved-instructed-order <ORDER_ID>\n\
                     \x20 --paypal-approved-instructed-at <RFC3339>\n\
                     \x20 --paypal-approved-order <ORDER_ID>\n\
                     \x20 --paypal-expired-order <ORDER_ID>\n\
                     \x20 --paypal-completed-order <ORDER_ID>\n\
                     \x20 --paypal-order-ttl-seconds <SECONDS>\n\
                     \x20 --paypal-retention-order <ORDER_ID>\n\
                     \x20 --paypal-retention-request-id <REQ_ID>\n\
                     \x20 --paypal-retention-capture-id <CAPTURE_ID>\n\
                     \x20 --paypal-retention-captured-at <RFC3339>"
                );
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if list_only || (!run_stripe && !run_paypal) {
        if json_output {
            let payload = serde_json::json!({
                "compiled_gate_defaults": GateSummary::from(GateResults::COMPILED),
                "claims": CLAIM_CATALOG,
            });
            println!("{}", serde_json::to_string_pretty(&payload).unwrap());
        } else {
            println!("Compiled pre-gate defaults: {:?}", GateResults::COMPILED);
            for spec in CLAIM_CATALOG {
                println!(
                    "{:<3} [{:?}] ({:?}) {} — {}",
                    spec.id, spec.processor, spec.mode, spec.summary, spec.source
                );
            }
        }
        return;
    }

    let run_tag = format!("{}", OffsetDateTime::now_utc().unix_timestamp());
    let mut outcomes = Vec::new();

    // Validate all PayPal CLI options and TTL configuration before making any
    // HTTP requests to either processor.
    if run_paypal {
        if let Err(err) = validate_paypal_probe_options(&paypal_opts) {
            eprintln!("{err}");
            std::process::exit(2);
        }
        let env_ttl = match paypal_opts.order_ttl_seconds {
            Some(_) => Ok(None),
            None => read_paypal_order_ttl_env(),
        };
        let resolved_ttl = env_ttl.and_then(|env_val| {
            resolve_paypal_order_ttl_seconds(paypal_opts.order_ttl_seconds, env_val.as_deref())
        });
        match resolved_ttl {
            Ok(ttl_secs) => {
                paypal_opts.order_ttl_seconds = Some(ttl_secs as u64);
            }
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(2);
            }
        }
    }

    if run_stripe {
        let secret_key = match std::env::var("STRIPE_SECRET_KEY") {
            Ok(v) if !v.is_empty() => v,
            _ => {
                eprintln!(
                    "STRIPE_SECRET_KEY is required for --stripe (must be sk_test_* or rk_test_*)"
                );
                std::process::exit(2);
            }
        };
        let api_base_str = std::env::var("STRIPE_API_BASE")
            .unwrap_or_else(|_| "https://api.stripe.com".to_owned());
        if let Err(err) = validate_stripe_probe_target(&secret_key, &api_base_str) {
            eprintln!("{err}");
            std::process::exit(2);
        }
        let api_base = match url::Url::parse(&api_base_str) {
            Ok(u) => u,
            Err(err) => {
                eprintln!("invalid STRIPE_API_BASE: {err}");
                std::process::exit(2);
            }
        };
        let stripe = StripeProcessor::new(api_base, secret_key, None);
        outcomes.extend(run_stripe_probes(&stripe, &run_tag, &stripe_opts).await);
    }

    if run_paypal {
        let client_id = match std::env::var("PAYPAL_CLIENT_ID") {
            Ok(v) if !v.is_empty() => v,
            _ => {
                eprintln!("PAYPAL_CLIENT_ID is required for --paypal");
                std::process::exit(2);
            }
        };
        let client_secret = match std::env::var("PAYPAL_CLIENT_SECRET") {
            Ok(v) if !v.is_empty() => v,
            _ => {
                eprintln!("PAYPAL_CLIENT_SECRET is required for --paypal");
                std::process::exit(2);
            }
        };
        let api_base_str = std::env::var("PAYPAL_API_BASE")
            .unwrap_or_else(|_| "https://api-m.sandbox.paypal.com".to_owned());
        if let Err(err) = validate_paypal_probe_target(&api_base_str) {
            eprintln!("{err}");
            std::process::exit(2);
        }
        let api_base = match url::Url::parse(&api_base_str) {
            Ok(u) => u,
            Err(err) => {
                eprintln!("invalid PAYPAL_API_BASE: {err}");
                std::process::exit(2);
            }
        };
        let paypal = PaypalProcessor::new(api_base, client_id, client_secret, None);
        outcomes.extend(run_paypal_probes(&paypal, &run_tag, &paypal_opts).await);
    }

    let report = ProbeReport {
        compiled_gate_defaults: GateSummary::from(GateResults::COMPILED),
        outcomes,
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!("Compiled gate defaults: {:?}", GateResults::COMPILED);
        for item in &report.outcomes {
            println!(
                "{:<3} [{:?}] {:?}: {}",
                item.claim, item.processor, item.status, item.detail
            );
        }
    }

    if report.has_failures() {
        std::process::exit(1);
    }
}
