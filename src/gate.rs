//! Compiled-in processor API gate results, timing constants, and clock
//! abstraction (design §4.1, §4.6, §4.7, §8, §10).
//!
//! Every fail-safe reads one field of [`GateResults`], built from compiled-in
//! constants in production ([`GateResults::COMPILED`]) and passed explicitly by
//! tests. Each defaults to its safe pre-gate value until the FV-3 sandbox and
//! test-mode probes confirm the corresponding processor claim in a reviewed
//! commit.

use std::time::Duration;

use time::OffsetDateTime;

/// Default PayPal redirect window in seconds (3 h; claim E6).
pub const DEFAULT_PAYPAL_ORDER_TTL_SECONDS: u64 = 10_800;

/// Accepted `FIAT_PAYPAL_ORDER_TTL_SECONDS` values: PayPal's documented
/// redirect-window account settings of 3, 24, 48, or 72 hours (claim E6).
pub const ALLOWED_PAYPAL_ORDER_TTL_SECONDS: &[u64] = &[10_800, 86_400, 172_800, 259_200];

/// PayPal approval + capture window after buyer redirect: 3 hours (claim E6).
pub const PAYPAL_APPROVAL_WINDOW: Duration = Duration::from_secs(3 * 3600);

/// Bound within which PayPal order reads catch up with a completed capture:
/// 1 hour (claim E17). Far above the 5-minute FV-3 probe threshold.
pub const CAPTURE_READ_SETTLE: Duration = Duration::from_secs(3600);

/// Single in-flight PayPal capture lease duration: 90 seconds (§4.6).
pub const CAPTURE_LEASE: Duration = Duration::from_secs(90);

/// End-to-end deadline for one PayPal capture attempt (token refresh, capture,
/// reconcile read, and store writes): 75 seconds, strictly inside
/// [`CAPTURE_LEASE`] (§4.6).
pub const CAPTURE_DEADLINE: Duration = Duration::from_secs(75);

/// PayPal webhook redelivery horizon: 7 days (claim E19).
pub const WEBHOOK_REDELIVERY_HORIZON: Duration = Duration::from_secs(7 * 86_400);

/// Quiet period before a never-approved, never-captured, unclaimed PayPal order
/// whose reads keep failing past its window transitions from `open` to
/// `unresolved` with a single `WARN` (§4.1).
pub const ABANDONED_UNREADABLE_QUIET_WINDOW: Duration = Duration::from_secs(24 * 3600);

/// Maximum total capture attempts permitted on a single PayPal order across
/// released definitive refusals (initial attempt `0`, plus up to 2 retries `1`
/// and `2` after fresh re-approval). Prevents pushing PayPal into
/// `MAX_NUMBER_OF_PAYMENT_ATTEMPTS_EXCEEDED`, which is classified `Ambiguous`
/// and would hold `capture_claim` until operator release.
pub const MAX_DEFINITIVE_CAPTURE_ATTEMPTS: i32 = 3;

/// PayPal capture error names currently confirmed to create no capture
/// (design §4.6 step 1, claim E13). Further documented refusals stay in the
/// ambiguous class until the E13 sandbox matrix confirms them.
pub const DEFINITIVE_CAPTURE_REFUSALS: &[&str] = &[
    "INSTRUMENT_DECLINED",
    "ORDER_NOT_APPROVED",
    "PAYER_ACTION_REQUIRED",
];

/// Documented PayPal capture refusal names that remain ambiguous until
/// individually confirmed by the E13 sandbox negative-testing matrix (§4.6).
pub const CANDIDATE_CAPTURE_REFUSALS: &[&str] = &[
    "ORDER_EXPIRED",
    "PAYER_CANNOT_PAY",
    "TRANSACTION_REFUSED",
    "REDIRECT_PAYER_FOR_ALTERNATE_FUNDING",
    "MAX_NUMBER_OF_PAYMENT_ATTEMPTS_EXCEEDED",
    "COMPLIANCE_VIOLATION",
    "PAYEE_BLOCKED_TRANSACTION",
    "TRANSACTION_LIMIT_EXCEEDED",
    "TRANSACTION_RECEIVING_LIMIT_EXCEEDED",
    "TRANSACTION_BLOCKED_BY_PAYEE",
    "CONTINGENCY_NOT_SUCCESSFUL",
];

/// PayPal capture error names that stay permanently ambiguous because a capture
/// may already exist or be in flight (§4.6 step 1, claim E13).
pub const PERMANENTLY_AMBIGUOUS_CAPTURE_ERRORS: &[&str] = &[
    "ORDER_ALREADY_CAPTURED",
    "PREVIOUS_REQUEST_IN_PROGRESS",
    "ORDER_COMPLETION_IN_PROGRESS",
];

/// Outcome classification of a PayPal capture attempt (design §4.6 step 1,
/// claim E13). Persisted in `checkout_sessions.capture_outcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureOutcome {
    Definitive,
    Ambiguous,
    Captured,
}

impl CaptureOutcome {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "definitive" => Some(Self::Definitive),
            "ambiguous" => Some(Self::Ambiguous),
            "captured" => Some(Self::Captured),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Definitive => "definitive",
            Self::Ambiguous => "ambiguous",
            Self::Captured => "captured",
        }
    }
}

/// Compiled-in results of the FV-3 processor API gate (design §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateResults {
    /// Claim E8: whether PayPal auto-captures orders created with
    /// `payment_source.paypal`. Pre-gate safe default: `true`.
    pub paypal_auto_capture: bool,
    /// Claims E10, E15: whether a `DECLINED` or `FAILED` PayPal capture can
    /// never later become `COMPLETED`. Pre-gate safe default: `false`.
    pub decline_final: bool,
    /// Claim E14: whether completed and pending-capture PayPal orders stay
    /// readable (do not 404) past their window. Pre-gate safe default: `false`.
    pub completed_order_readable: bool,
    /// Claim E17: whether the capture read-lag probe observed no lag over
    /// 5 minutes, enabling automatic terminal-rule release of claims past
    /// window + settle. Pre-gate safe default: `false`.
    pub terminal_rule_enabled: bool,
    /// Claim E19: whether PayPal's 7-day webhook redelivery horizon is
    /// confirmed. Pre-gate safe default: `false`.
    pub redelivery_horizon: bool,
}

impl GateResults {
    /// Safe compiled-in pre-gate defaults used in production until the FV-3
    /// sandbox and test-mode probes record confirmed results.
    pub const COMPILED: Self = Self {
        paypal_auto_capture: true,
        decline_final: false,
        completed_order_readable: false,
        terminal_rule_enabled: false,
        redelivery_horizon: false,
    };
}

/// Wall-clock source for handlers and tests. Production uses [`SystemClock`];
/// tests substitute an adjustable clock so windows, settle bounds, and leases
/// advance without sleeping.
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Fixed timestamp clock for deterministic callers that supply an explicit `now`.
#[derive(Clone, Copy, Debug)]
pub struct FixedClock(pub OffsetDateTime);

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

/// Generates a fresh random 32-hex-character lease token for PayPal capture
/// attempts (§4.6). Reads 16 bytes from `/dev/urandom` on Unix and falls back
/// to hashed entropy if unavailable.
pub fn fresh_lease_token() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok()
    {
        return hex::encode(bytes);
    }
    use sha2::Digest;
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = sha2::Sha256::new();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    hasher.update(seq.to_le_bytes());
    hasher.update(
        OffsetDateTime::now_utc()
            .unix_timestamp_nanos()
            .to_le_bytes(),
    );
    hasher.update(std::process::id().to_le_bytes());
    let random = RandomState::new().build_hasher().finish();
    hasher.update(random.to_le_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_gate_results_hold_safe_pre_gate_defaults() {
        assert_eq!(
            GateResults::COMPILED,
            GateResults {
                paypal_auto_capture: true,
                decline_final: false,
                completed_order_readable: false,
                terminal_rule_enabled: false,
                redelivery_horizon: false,
            }
        );
    }

    #[test]
    fn capture_deadline_is_strictly_inside_capture_lease() {
        assert!(CAPTURE_DEADLINE < CAPTURE_LEASE);
        assert_eq!(CAPTURE_DEADLINE, Duration::from_secs(75));
        assert_eq!(CAPTURE_LEASE, Duration::from_secs(90));
        assert_eq!(PAYPAL_APPROVAL_WINDOW, Duration::from_secs(3 * 3600));
        assert_eq!(CAPTURE_READ_SETTLE, Duration::from_secs(3600));
        assert_eq!(WEBHOOK_REDELIVERY_HORIZON, Duration::from_secs(7 * 86_400));
    }

    #[test]
    fn lease_tokens_are_unique_32_hex_chars() {
        let a = fresh_lease_token();
        let b = fresh_lease_token();
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        assert_ne!(a, b);
    }
}
