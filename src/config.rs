//! Environment-driven configuration: everything comes from env vars, secrets
//! never touch disk, and live mode is fail-closed.

use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use pubky::PublicKey;
use url::Url;

/// Default Paykit Server base URL for BTC pass-through when
/// `FIAT_PAYKIT_SERVER_URL` is unset.
pub const DEFAULT_PAYKIT_SERVER_URL: &str = "http://127.0.0.1:3001";
/// Default single-shop checkout return URLs when `FIAT_CHECKOUT_SUCCESS_URL`
/// or `FIAT_CHECKOUT_CANCEL_URL` is unset.
pub const DEFAULT_CHECKOUT_SUCCESS_URL: &str = "https://pubky.app/shop?checkout=return";
pub const DEFAULT_CHECKOUT_CANCEL_URL: &str = "https://pubky.app/shop?checkout=cancel";
/// Default interval between background reversal checks of one confirmed
/// payment (12 hours: 2 checks/day over the 180-day window while webhooks
/// remain immediate).
pub const DEFAULT_REVERSAL_RECHECK_SECONDS: u64 = 43_200;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{0} is invalid: {1}")]
    Invalid(&'static str, String),
    #[error(
        "STRIPE_SECRET_KEY looks like a LIVE key; refusing to start without FIAT_LIVE_MODE=true \
         (staging is test-mode only by design)"
    )]
    LiveKeyWithoutLiveMode,
    #[error(
        "PAYPAL_API_BASE is not the PayPal sandbox; refusing to start without \
         FIAT_LIVE_MODE=true (staging is sandbox-only by design)"
    )]
    LivePaypalWithoutLiveMode,
}

#[derive(Clone, Debug)]
pub struct StripeConfig {
    pub secret_key: String,
    /// Webhook signing secret (`whsec_...`). Optional: without it the webhook
    /// endpoint fails closed and payment observation relies on the API poll.
    pub webhook_secret: Option<String>,
    pub api_base: Url,
}

#[derive(Clone, Debug)]
pub struct PaypalConfig {
    pub client_id: String,
    pub client_secret: String,
    /// Webhook id from the PayPal developer dashboard (`WH-...`). Optional:
    /// without it the webhook endpoint fails closed and payment observation
    /// relies on the API poll.
    pub webhook_id: Option<String>,
    pub api_base: Url,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    /// The one Lock Server identity whose ed25519 signature authenticates the
    /// signed wire endpoints. Canonical pubky-prefixed public key.
    pub trusted_locks_public_key: VerifyingKey,
    /// The real Paykit Server: BTC criteria are proxied here verbatim.
    pub paykit_server_url: Url,
    pub database_url: String,
    /// None => Stripe disabled. With no processor configured at all, fiat
    /// invoices fail closed with 503.
    pub stripe: Option<StripeConfig>,
    /// None => PayPal disabled; the PayPal path fails closed with 503.
    pub paypal: Option<PaypalConfig>,
    /// Processor used when a checkout request names none and both are
    /// configured (`stripe` | `paypal`).
    pub default_processor: String,
    /// Fiat analogue of block confirmations: how long a paid checkout must
    /// rest before the verifier reports `confirmed` (design §3.4, §5.1).
    pub settlement_delay: Duration,
    /// Reported as `confirmations` once the settlement delay has elapsed, so
    /// the Lock Server's `confirmations >= minimum_confirmations` rule passes.
    /// Must be >= the Lock Server's configured minimum_confirmations.
    pub synthesized_confirmations: u32,
    /// Slow-poll interval for open fiat correlations (lost-webhook recovery).
    pub poll_interval: Duration,
    /// How long after confirmation the poll worker keeps re-checking for a
    /// refund or dispute. Defaults to 180 days, PayPal's dispute window
    /// (Stripe's card dispute window is up to 120 days).
    pub reversal_watch_window: Duration,
    /// Minimum time between two reversal checks of one confirmed payment.
    pub reversal_recheck_interval: Duration,
    /// Criterion assets accepted on the fiat path (uppercase ISO 4217).
    pub allowed_assets: Vec<String>,
    /// Legacy single-shop redirect targets, used for checkout requests that
    /// carry no `return_origin`.
    pub checkout_success_url: String,
    pub checkout_cancel_url: String,
    /// Exact `https://` origins (`BUYER_RETURN_ORIGINS`, comma-separated) a
    /// buyer checkout request may name as its return origin. Canonical
    /// `url::Url` origin serializations; matching is string equality. Empty
    /// disables per-request origins (single-shop fallback mode).
    pub buyer_return_origins: Vec<String>,
    /// Max content-lock document size fetched from a homeserver.
    pub lock_resource_max_bytes: u64,
    pub lock_fetch_timeout: Duration,
    /// Store calls /checkout-sessions may run at once, and the size of the
    /// checkout pool they run on; below `STORE_POOL_SIZE`, whose remainder
    /// is the main pool that status, webhook and invoice work use.
    pub checkout_lookup_concurrency: usize,
    /// How long a checkout store call waits for a slot, and then for a
    /// checkout pool connection, before answering 503.
    pub checkout_lookup_wait: Duration,
    /// Session-mint budget for the buyer-facing /checkout-sessions.
    pub checkout_rate_per_second: u64,
    pub checkout_rate_burst: u64,
    /// How long a status request may reuse a processor observation.
    pub status_pull_freshness: Duration,
    /// Outbound processor-pull budget shared by status requests.
    pub status_pull_rate_per_second: u64,
    pub status_pull_rate_burst: u64,
    /// Outbound pull budget reserved for status requests that re-check a
    /// confirmed payment or promote a paid one.
    pub settlement_pull_rate_per_second: u64,
    pub settlement_pull_rate_burst: u64,
    /// PayPal Orders v2 redirect window (seconds), matching the PayPal
    /// account's configured order lifetime (3, 24, 48, or 72 h; claim E6).
    pub paypal_order_ttl_seconds: i64,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_addr = match std::env::var("FIAT_LISTEN_ADDR") {
            Ok(addr) => addr,
            Err(_) => match std::env::var("PORT") {
                Ok(port) => format!("[::]:{port}"),
                Err(_) => "[::]:3002".to_owned(),
            },
        };

        let trusted = required("FIAT_TRUSTED_LOCKS_PUBLIC_KEY")?;
        let trusted_locks_public_key = parse_trusted_key(&trusted)?;

        let paykit_server_url = Url::parse(
            &std::env::var("FIAT_PAYKIT_SERVER_URL")
                .unwrap_or_else(|_| DEFAULT_PAYKIT_SERVER_URL.to_owned()),
        )
        .map_err(|error| ConfigError::Invalid("FIAT_PAYKIT_SERVER_URL", error.to_string()))?;
        if !matches!(paykit_server_url.scheme(), "http" | "https") {
            return Err(ConfigError::Invalid(
                "FIAT_PAYKIT_SERVER_URL",
                "must be http(s)".to_owned(),
            ));
        }

        let database_url = required("FIAT_DATABASE_URL")?;

        let stripe = match std::env::var("STRIPE_SECRET_KEY") {
            Ok(secret_key) if !secret_key.trim().is_empty() => {
                let secret_key = secret_key.trim().to_owned();
                let live_mode = std::env::var("FIAT_LIVE_MODE").is_ok_and(|v| v == "true");
                let looks_live =
                    secret_key.starts_with("sk_live") || secret_key.starts_with("rk_live");
                if looks_live && !live_mode {
                    return Err(ConfigError::LiveKeyWithoutLiveMode);
                }
                let api_base = Url::parse(
                    &std::env::var("STRIPE_API_BASE")
                        .unwrap_or_else(|_| "https://api.stripe.com".to_owned()),
                )
                .map_err(|error| ConfigError::Invalid("STRIPE_API_BASE", error.to_string()))?;
                let webhook_secret = std::env::var("STRIPE_WEBHOOK_SECRET")
                    .ok()
                    .map(|value| value.trim().to_owned())
                    .filter(|value| !value.is_empty());
                Some(StripeConfig {
                    secret_key,
                    webhook_secret,
                    api_base,
                })
            }
            _ => None,
        };

        let optional = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let paypal = match (
            optional("PAYPAL_CLIENT_ID"),
            optional("PAYPAL_CLIENT_SECRET"),
        ) {
            (Some(client_id), Some(client_secret)) => {
                let live_mode = std::env::var("FIAT_LIVE_MODE").is_ok_and(|v| v == "true");
                let api_base = Url::parse(
                    &std::env::var("PAYPAL_API_BASE")
                        .unwrap_or_else(|_| "https://api-m.sandbox.paypal.com".to_owned()),
                )
                .map_err(|error| ConfigError::Invalid("PAYPAL_API_BASE", error.to_string()))?;
                if !is_non_live_paypal_api_base(&api_base) && !live_mode {
                    return Err(ConfigError::LivePaypalWithoutLiveMode);
                }
                let webhook_id = std::env::var("PAYPAL_WEBHOOK_ID")
                    .ok()
                    .map(|value| value.trim().to_owned())
                    .filter(|value| !value.is_empty());
                Some(PaypalConfig {
                    client_id,
                    client_secret,
                    webhook_id,
                    api_base,
                })
            }
            (None, None) => None,
            _ => {
                return Err(ConfigError::Invalid(
                    "PAYPAL_CLIENT_ID",
                    "PAYPAL_CLIENT_ID and PAYPAL_CLIENT_SECRET must be set together".to_owned(),
                ))
            }
        };

        let default_processor = std::env::var("FIAT_DEFAULT_PROCESSOR")
            .unwrap_or_else(|_| "stripe".to_owned())
            .trim()
            .to_ascii_lowercase();
        if default_processor != "stripe" && default_processor != "paypal" {
            return Err(ConfigError::Invalid(
                "FIAT_DEFAULT_PROCESSOR",
                "must be 'stripe' or 'paypal'".to_owned(),
            ));
        }

        let settlement_delay = settlement_delay(parse_u64("FIAT_SETTLEMENT_DELAY_SECONDS", 300)?)?;
        let synthesized_confirmations =
            u32::try_from(parse_u64("FIAT_SYNTHESIZED_CONFIRMATIONS", 1)?).map_err(|_| {
                ConfigError::Invalid("FIAT_SYNTHESIZED_CONFIRMATIONS", "too large".into())
            })?;
        let poll_interval_seconds = positive(
            "FIAT_POLL_INTERVAL_SECONDS",
            parse_u64("FIAT_POLL_INTERVAL_SECONDS", 60)?,
        )?;
        let poll_interval = Duration::from_secs(poll_interval_seconds);
        let reversal_watch_days = parse_u64("FIAT_REVERSAL_WATCH_DAYS", 180)?;
        if reversal_watch_days == 0 || reversal_watch_days > 3650 {
            return Err(ConfigError::Invalid(
                "FIAT_REVERSAL_WATCH_DAYS",
                "must be between 1 and 3650".to_owned(),
            ));
        }
        let reversal_watch_seconds = reversal_watch_days * 86_400;
        let reversal_recheck_interval = reversal_recheck_interval(
            parse_u64(
                "FIAT_REVERSAL_RECHECK_SECONDS",
                DEFAULT_REVERSAL_RECHECK_SECONDS,
            )?,
            reversal_watch_seconds,
            poll_interval_seconds,
        )?;

        let allowed_assets = std::env::var("FIAT_ALLOWED_ASSETS")
            .unwrap_or_else(|_| "USD".to_owned())
            .split(',')
            .map(|asset| asset.trim().to_owned())
            .filter(|asset| !asset.is_empty())
            .collect::<Vec<_>>();
        if allowed_assets.iter().any(|asset| {
            asset.len() != 3 || !asset.bytes().all(|b| b.is_ascii_uppercase()) || asset == "BTC"
        }) {
            return Err(ConfigError::Invalid(
                "FIAT_ALLOWED_ASSETS",
                "must be comma-separated uppercase 3-letter fiat codes (never BTC)".to_owned(),
            ));
        }

        let checkout_success_url = std::env::var("FIAT_CHECKOUT_SUCCESS_URL")
            .unwrap_or_else(|_| DEFAULT_CHECKOUT_SUCCESS_URL.to_owned());
        let checkout_cancel_url = std::env::var("FIAT_CHECKOUT_CANCEL_URL")
            .unwrap_or_else(|_| DEFAULT_CHECKOUT_CANCEL_URL.to_owned());

        let buyer_return_origins =
            parse_origin_list(&std::env::var("BUYER_RETURN_ORIGINS").unwrap_or_default())?;

        Ok(Self {
            bind_addr,
            trusted_locks_public_key,
            paykit_server_url,
            database_url,
            stripe,
            paypal,
            default_processor,
            settlement_delay,
            synthesized_confirmations,
            poll_interval,
            reversal_watch_window: Duration::from_secs(reversal_watch_seconds),
            reversal_recheck_interval,
            allowed_assets,
            checkout_success_url,
            checkout_cancel_url,
            buyer_return_origins,
            lock_resource_max_bytes: parse_u64("FIAT_LOCK_RESOURCE_MAX_BYTES", 10_000_000)?,
            lock_fetch_timeout: Duration::from_secs(parse_u64(
                "FIAT_LOCK_FETCH_TIMEOUT_SECONDS",
                10,
            )?),
            checkout_lookup_concurrency: checkout_lookup_concurrency(parse_u64(
                "FIAT_CHECKOUT_LOOKUP_CONCURRENCY",
                4,
            )?)?,
            checkout_lookup_wait: checkout_lookup_wait(parse_u64(
                "FIAT_CHECKOUT_LOOKUP_WAIT_MS",
                2000,
            )?)?,
            checkout_rate_per_second: parse_u64("FIAT_CHECKOUT_RATE_PER_SECOND", 5)?,
            checkout_rate_burst: parse_u64("FIAT_CHECKOUT_RATE_BURST", 20)?,
            status_pull_freshness: status_pull_freshness(parse_u64(
                "FIAT_STATUS_PULL_FRESHNESS_SECONDS",
                15,
            )?)?,
            status_pull_rate_per_second: positive(
                "FIAT_STATUS_PULL_RATE_PER_SECOND",
                parse_u64("FIAT_STATUS_PULL_RATE_PER_SECOND", 10)?,
            )?,
            status_pull_rate_burst: positive(
                "FIAT_STATUS_PULL_RATE_BURST",
                parse_u64("FIAT_STATUS_PULL_RATE_BURST", 50)?,
            )?,
            settlement_pull_rate_per_second: positive(
                "FIAT_SETTLEMENT_PULL_RATE_PER_SECOND",
                parse_u64("FIAT_SETTLEMENT_PULL_RATE_PER_SECOND", 5)?,
            )?,
            settlement_pull_rate_burst: positive(
                "FIAT_SETTLEMENT_PULL_RATE_BURST",
                parse_u64("FIAT_SETTLEMENT_PULL_RATE_BURST", 20)?,
            )?,
            paypal_order_ttl_seconds: paypal_order_ttl_seconds(parse_u64(
                "FIAT_PAYPAL_ORDER_TTL_SECONDS",
                crate::gate::DEFAULT_PAYPAL_ORDER_TTL_SECONDS,
            )?)?,
        })
    }
}

/// Parses a canonical pubky-prefixed public key (mirrors paykit-server's
/// `TrustedLocksPublicKey::parse`: canonical round-trip + valid curve point).
pub fn parse_trusted_key(value: &str) -> Result<VerifyingKey, ConfigError> {
    let public_key = PublicKey::try_from(value).map_err(|error| {
        ConfigError::Invalid("FIAT_TRUSTED_LOCKS_PUBLIC_KEY", error.to_string())
    })?;
    if public_key.to_string() != value {
        return Err(ConfigError::Invalid(
            "FIAT_TRUSTED_LOCKS_PUBLIC_KEY",
            "must be the canonical pubky-prefixed spelling".to_owned(),
        ));
    }
    VerifyingKey::from_bytes(&public_key.to_bytes())
        .map_err(|error| ConfigError::Invalid("FIAT_TRUSTED_LOCKS_PUBLIC_KEY", error.to_string()))
}

/// Parses one exact buyer return origin: `https://host[:port]` and nothing
/// else — no path, query, fragment, or userinfo, no trailing slash, no
/// default-port or case spelling that the parse would normalize away (the
/// same strictness as the Lock Server's origin allowlists). Returns the
/// canonical `url::Url` origin serialization, which doubles as the allowlist
/// comparison key: matching is string equality after parse-and-reserialize.
pub fn parse_return_origin(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    (origin == value).then_some(origin)
}

/// Parses the `BUYER_RETURN_ORIGINS` comma-separated allowlist; any invalid
/// entry fails startup.
fn parse_origin_list(value: &str) -> Result<Vec<String>, ConfigError> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            parse_return_origin(entry).ok_or_else(|| {
                ConfigError::Invalid(
                    "BUYER_RETURN_ORIGINS",
                    format!("'{entry}' is not an exact https:// origin (scheme+host[+port] only)"),
                )
            })
        })
        .collect()
}

fn required(name: &'static str) -> Result<String, ConfigError> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or(ConfigError::Missing(name))
}

/// Longest time a status request may reuse a processor observation: it
/// bounds how stale the observation behind a `confirmed` answer can be.
pub const MAX_STATUS_PULL_FRESHNESS_SECONDS: u64 = 60;

fn status_pull_freshness(seconds: u64) -> Result<Duration, ConfigError> {
    if seconds > MAX_STATUS_PULL_FRESHNESS_SECONDS {
        return Err(ConfigError::Invalid(
            "FIAT_STATUS_PULL_FRESHNESS_SECONDS",
            format!("must be at most {MAX_STATUS_PULL_FRESHNESS_SECONDS}"),
        ));
    }
    Ok(Duration::from_secs(seconds))
}

/// At least one slot, and fewer than the store pool holds.
fn checkout_lookup_concurrency(value: u64) -> Result<usize, ConfigError> {
    let pool = u64::from(crate::store::STORE_POOL_SIZE);
    if value == 0 || value >= pool {
        return Err(ConfigError::Invalid(
            "FIAT_CHECKOUT_LOOKUP_CONCURRENCY",
            format!("must be at least 1 and below the store connection budget ({pool})"),
        ));
    }
    usize::try_from(value)
        .map_err(|_| ConfigError::Invalid("FIAT_CHECKOUT_LOOKUP_CONCURRENCY", "too large".into()))
}

pub const MAX_CHECKOUT_LOOKUP_WAIT_MS: u64 = 10_000;

fn checkout_lookup_wait(millis: u64) -> Result<Duration, ConfigError> {
    if millis == 0 || millis > MAX_CHECKOUT_LOOKUP_WAIT_MS {
        return Err(ConfigError::Invalid(
            "FIAT_CHECKOUT_LOOKUP_WAIT_MS",
            format!("must be between 1 and {MAX_CHECKOUT_LOOKUP_WAIT_MS}"),
        ));
    }
    Ok(Duration::from_millis(millis))
}

/// Bounds `FIAT_REVERSAL_RECHECK_SECONDS` so
/// `recheck_interval + poll_interval <= watch_window`. `mark_confirmed` sets
/// `reversal_checked_at = confirmed_at`, so leaving at least one full worker
/// poll interval before watch expiry ensures a periodic worker schedule hits
/// `[confirmed_at + recheck_interval, confirmed_at + watch_window]` regardless
/// of tick phase (and also keeps timestamp subtraction overflow-free).
pub(crate) fn reversal_recheck_interval(
    seconds: u64,
    watch_window_seconds: u64,
    poll_interval_seconds: u64,
) -> Result<Duration, ConfigError> {
    if seconds == 0 {
        return Err(ConfigError::Invalid(
            "FIAT_REVERSAL_RECHECK_SECONDS",
            "must be positive".to_owned(),
        ));
    }
    if poll_interval_seconds == 0 {
        return Err(ConfigError::Invalid(
            "FIAT_POLL_INTERVAL_SECONDS",
            "must be positive".to_owned(),
        ));
    }
    let max_recheck_seconds = watch_window_seconds.saturating_sub(poll_interval_seconds);
    if max_recheck_seconds == 0 {
        return Err(ConfigError::Invalid(
            "FIAT_REVERSAL_RECHECK_SECONDS",
            format!(
                "FIAT_POLL_INTERVAL_SECONDS ({poll_interval_seconds}s) must be less than FIAT_REVERSAL_WATCH_DAYS ({watch_window_seconds}s)"
            ),
        ));
    }
    if seconds > max_recheck_seconds {
        return Err(ConfigError::Invalid(
            "FIAT_REVERSAL_RECHECK_SECONDS",
            format!(
                "must be at most FIAT_REVERSAL_WATCH_DAYS - FIAT_POLL_INTERVAL_SECONDS ({max_recheck_seconds}s)"
            ),
        ));
    }
    Ok(Duration::from_secs(seconds))
}

/// A zero pull rate or burst would silently stop status pulls, and with them
/// every `confirmed` answer.
fn positive(name: &'static str, value: u64) -> Result<u64, ConfigError> {
    if value == 0 {
        return Err(ConfigError::Invalid(name, "must be positive".to_owned()));
    }
    Ok(value)
}

/// Validates `FIAT_PAYPAL_ORDER_TTL_SECONDS` against PayPal's documented
/// redirect-window settings (3, 24, 48, or 72 h; claim E6).
fn paypal_order_ttl_seconds(seconds: u64) -> Result<i64, ConfigError> {
    if !crate::gate::ALLOWED_PAYPAL_ORDER_TTL_SECONDS.contains(&seconds) {
        return Err(ConfigError::Invalid(
            "FIAT_PAYPAL_ORDER_TTL_SECONDS",
            "must be one of 10800 (3h), 86400 (24h), 172800 (48h), or 259200 (72h)".to_owned(),
        ));
    }
    i64::try_from(seconds)
        .map_err(|_| ConfigError::Invalid("FIAT_PAYPAL_ORDER_TTL_SECONDS", "too large".into()))
}

fn parse_u64(name: &'static str, default: u64) -> Result<u64, ConfigError> {
    match std::env::var(name) {
        Ok(value) => value
            .trim()
            .parse::<u64>()
            .map_err(|error| ConfigError::Invalid(name, error.to_string())),
        Err(_) => Ok(default),
    }
}

fn is_non_live_paypal_api_base(api_base: &Url) -> bool {
    api_base.username().is_empty()
        && api_base.password().is_none()
        && api_base.query().is_none()
        && api_base.fragment().is_none()
        && api_base.host_str().is_some_and(|host| {
            (api_base.scheme() == "https" && host.eq_ignore_ascii_case("api-m.sandbox.paypal.com"))
                || (api_base.scheme() == "http"
                    && matches!(host, "127.0.0.1" | "localhost" | "[::1]"))
        })
}

/// Maximum accepted settlement delay (10 years, matching `FIAT_REVERSAL_WATCH_DAYS`).
const MAX_SETTLEMENT_DELAY_SECONDS: u64 = 3650 * 86_400;

fn settlement_delay(seconds: u64) -> Result<Duration, ConfigError> {
    if seconds > MAX_SETTLEMENT_DELAY_SECONDS {
        return Err(ConfigError::Invalid(
            "FIAT_SETTLEMENT_DELAY_SECONDS",
            format!("must be at most {MAX_SETTLEMENT_DELAY_SECONDS}"),
        ));
    }
    Ok(Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_list_accepts_exact_https_origins() {
        let origins = parse_origin_list(
            "https://shop.pubky.app, https://pubky-marketplace-staging.vercel.app , https://shop.example.com:8443",
        )
        .unwrap();
        assert_eq!(
            origins,
            vec![
                "https://shop.pubky.app",
                "https://pubky-marketplace-staging.vercel.app",
                "https://shop.example.com:8443",
            ]
        );
        // Empty list (unset var) is allowed: single-shop fallback mode.
        assert_eq!(parse_origin_list("").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn origin_list_rejects_invalid_entries() {
        for entry in [
            "http://shop.pubky.app",              // not https
            "https://shop.pubky.app/",            // trailing slash
            "https://shop.pubky.app/marketplace", // path
            "https://shop.pubky.app?x=1",         // query
            "https://shop.pubky.app#frag",        // fragment
            "https://user@shop.pubky.app",        // userinfo
            "https://shop.pubky.app:443",         // normalized default port
            "HTTPS://shop.pubky.app",             // normalized scheme case
            "shop.pubky.app",                     // no scheme
            "not a url",
        ] {
            assert!(
                parse_origin_list(entry).is_err(),
                "entry should be rejected: {entry}"
            );
        }
    }

    #[test]
    fn status_pull_freshness_is_capped() {
        assert_eq!(status_pull_freshness(0).unwrap(), Duration::ZERO);
        assert_eq!(status_pull_freshness(15).unwrap(), Duration::from_secs(15));
        assert_eq!(
            status_pull_freshness(MAX_STATUS_PULL_FRESHNESS_SECONDS).unwrap(),
            Duration::from_secs(60)
        );
        assert!(status_pull_freshness(61).is_err());
    }

    #[test]
    fn zero_pull_budgets_are_rejected() {
        assert!(positive("FIAT_STATUS_PULL_RATE_BURST", 0).is_err());
        assert_eq!(positive("FIAT_STATUS_PULL_RATE_BURST", 1).unwrap(), 1);
    }

    #[test]
    fn checkout_lookup_concurrency_stays_below_the_store_pool() {
        let pool = u64::from(crate::store::STORE_POOL_SIZE);
        assert_eq!(checkout_lookup_concurrency(4).unwrap(), 4);
        assert_eq!(checkout_lookup_concurrency(1).unwrap(), 1);
        assert_eq!(
            checkout_lookup_concurrency(pool - 1).unwrap(),
            usize::try_from(pool - 1).unwrap()
        );
        assert!(checkout_lookup_concurrency(0).is_err());
        assert!(checkout_lookup_concurrency(pool).is_err());
        assert!(checkout_lookup_concurrency(pool + 1).is_err());
    }

    #[test]
    fn checkout_lookup_wait_is_bounded() {
        assert_eq!(
            checkout_lookup_wait(2000).unwrap(),
            Duration::from_millis(2000)
        );
        assert_eq!(checkout_lookup_wait(1).unwrap(), Duration::from_millis(1));
        assert_eq!(
            checkout_lookup_wait(MAX_CHECKOUT_LOOKUP_WAIT_MS).unwrap(),
            Duration::from_secs(10)
        );
        assert!(checkout_lookup_wait(0).is_err());
        assert!(checkout_lookup_wait(MAX_CHECKOUT_LOOKUP_WAIT_MS + 1).is_err());
    }

    #[test]
    fn parse_return_origin_is_the_canonical_comparison_key() {
        assert_eq!(
            parse_return_origin("https://shop.pubky.app").as_deref(),
            Some("https://shop.pubky.app")
        );
        // A lookalike parses as a valid origin of its own; allowlist
        // membership (string equality) is what rejects it.
        assert_eq!(
            parse_return_origin("https://shop.pubky.app.evil.com").as_deref(),
            Some("https://shop.pubky.app.evil.com")
        );
    }

    #[test]
    fn paypal_order_ttl_accepts_only_documented_account_windows() {
        for valid in [10_800, 86_400, 172_800, 259_200] {
            assert_eq!(
                paypal_order_ttl_seconds(valid).unwrap(),
                i64::try_from(valid).unwrap()
            );
        }
        for invalid in [0, 3600, 10_799, 10_801, 43_200, 300_000] {
            assert!(
                paypal_order_ttl_seconds(invalid).is_err(),
                "expected invalid TTL {invalid}"
            );
        }
    }

    #[test]
    fn paypal_non_live_api_base_rejects_spoofed_sandbox_hosts_and_userinfo() {
        for ok in [
            "https://api-m.sandbox.paypal.com",
            "https://API-M.SANDBOX.PAYPAL.COM/",
            "http://127.0.0.1:9999",
            "http://localhost:8080",
            "http://[::1]:8080",
        ] {
            assert!(
                is_non_live_paypal_api_base(&Url::parse(ok).unwrap()),
                "expected non-live base to be allowed: {ok}"
            );
        }
        for bad in [
            "https://api-m.paypal.com",
            "https://sandbox.evil.com",
            "https://api-m.sandbox.paypal.com.evil.com",
            "http://api-m.sandbox.paypal.com",
            "https://user@api-m.sandbox.paypal.com",
            "http://user:pass@127.0.0.1:9999",
            "http://localhost@api-m.paypal.com",
            "http://127.0.0.1:9999?foo=bar",
            "http://127.0.0.1:9999#frag",
        ] {
            assert!(
                !is_non_live_paypal_api_base(&Url::parse(bad).unwrap()),
                "expected spoofed/live base to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn defaults_are_host_neutral_and_paced_for_reversal_watch() {
        assert_eq!(DEFAULT_PAYKIT_SERVER_URL, "http://127.0.0.1:3001");
        assert!(!DEFAULT_PAYKIT_SERVER_URL.contains("railway.internal"));
        assert_eq!(
            DEFAULT_CHECKOUT_SUCCESS_URL,
            "https://pubky.app/shop?checkout=return"
        );
        assert_eq!(
            DEFAULT_CHECKOUT_CANCEL_URL,
            "https://pubky.app/shop?checkout=cancel"
        );
        assert_eq!(DEFAULT_REVERSAL_RECHECK_SECONDS, 43_200);
    }

    #[test]
    fn reversal_recheck_interval_is_bounded_by_watch_window() {
        let day = 86_400;
        let poll = 60;
        assert_eq!(
            reversal_recheck_interval(43_200, 180 * day, poll).unwrap(),
            Duration::from_secs(43_200)
        );
        // Maximum accepted interval leaves one full poll interval before watch expiry.
        assert_eq!(
            reversal_recheck_interval(day - poll, day, poll).unwrap(),
            Duration::from_secs(day - poll)
        );
        assert!(reversal_recheck_interval(0, 180 * day, poll).is_err());
        assert!(reversal_recheck_interval(day - poll + 1, day, poll).is_err());
        assert!(reversal_recheck_interval(day - 1, day, poll).is_err());
        assert!(reversal_recheck_interval(day, day, poll).is_err());
        assert!(reversal_recheck_interval(day + 1, day, poll).is_err());
        assert!(reversal_recheck_interval(1, day, day).is_err());
        assert!(reversal_recheck_interval(1, day, u64::MAX).is_err());
        assert!(reversal_recheck_interval(43_200, 180 * day, 0).is_err());
        assert!(reversal_recheck_interval(u64::MAX, 180 * day, poll).is_err());
    }

    #[test]
    fn settlement_delay_rejects_overflow_values() {
        assert_eq!(settlement_delay(0).unwrap(), Duration::ZERO);
        assert_eq!(settlement_delay(300).unwrap(), Duration::from_secs(300));
        assert_eq!(
            settlement_delay(MAX_SETTLEMENT_DELAY_SECONDS).unwrap(),
            Duration::from_secs(MAX_SETTLEMENT_DELAY_SECONDS)
        );
        assert!(settlement_delay(MAX_SETTLEMENT_DELAY_SECONDS + 1).is_err());
        assert!(settlement_delay(u64::MAX).is_err());
    }
}
