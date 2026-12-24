//! Rollback precondition checker (`fiat-verifier-rollback-check`, design §4.7).
//!
//! Run while the new verifier release is stopped, using the same environment
//! variables as `pubky-fiat-verifier`. Exits 0 only when no capture claim is
//! active, every in-scope PayPal order has settled and been reconciled without
//! error, and rollback query (a) returns zero rows under `GateResults::COMPILED`.

use std::sync::Arc;

use time::OffsetDateTime;

use pubky_fiat_verifier::config::Config;
use pubky_fiat_verifier::gate::GateResults;
use pubky_fiat_verifier::paypal::PaypalProcessor;
use pubky_fiat_verifier::rollback::run_rollback_check;
use pubky_fiat_verifier::store::{CheckoutPool, CorrelationStore, PostgresStore};

#[tokio::main]
async fn main() {
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("configuration error: {error}");
            std::process::exit(2);
        }
    };

    let checkout_pool = CheckoutPool {
        connections: u32::try_from(config.checkout_lookup_concurrency).unwrap_or(1),
        acquire_timeout: config.checkout_lookup_wait,
    };
    let store: Arc<dyn CorrelationStore> =
        match PostgresStore::connect(&config.database_url, checkout_pool).await {
            Ok(stores) => Arc::new(stores.main),
            Err(error) => {
                eprintln!("database error: {error}");
                std::process::exit(2);
            }
        };

    let paypal = config.paypal.as_ref().map(|cfg| {
        PaypalProcessor::new(
            cfg.api_base.clone(),
            cfg.client_id.clone(),
            cfg.client_secret.clone(),
            cfg.webhook_id.clone(),
        )
    });

    let gate = GateResults::COMPILED;
    let now = OffsetDateTime::now_utc();
    match run_rollback_check(&store, paypal.as_ref(), gate, now).await {
        Ok(report) => {
            print!("{}", report.format_summary());
            if report.is_clean() {
                std::process::exit(0);
            } else {
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("rollback check error: {error}");
            std::process::exit(2);
        }
    }
}
