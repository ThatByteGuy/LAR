//! Reputation wire protocol.
//!
//! The `hash` request parameter and `known_good_hash` are **staged-set
//! hashes** (F8), computed with this exact recipe (the wire spec):
//!
//! `sha256_hex("lar-staged-set-v1\n" || entries)` where `entries` covers
//! every staged file sorted by stage name (byte order), including
//! `("PKGBUILD", raw_pkgbuild_bytes)`, and each entry is
//! `stage_name || 0x00 || len(contents) u64-le || contents || 0x00`.
//! See `crate::analyzer::staged_set_hash`.
//!
//! Binding: package/version mismatch rejects the whole response. A
//! `known_good_hash` mismatch does **not** discard the verdict —
//! Advisory/Malicious still apply (remote input may only escalate) with
//! an unbound-hash note; only the Clean→Verified upgrade requires an
//! exact hash match (`confirm_hash`). A service still publishing
//! PKGBUILD-only hashes therefore loses only the Verified upgrade, not
//! its advisories.
use crate::aur::AurPackage;
use crate::config::Config;
use crate::error::{LarError, Result};
use crate::security::{Action, AnalysisReport, Confidence, Finding, Severity, Verdict};
use serde::{Deserialize, Serialize};
use sha2::Digest;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteVerdict {
    Clean,
    Advisory,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPayload {
    pub package: String,
    pub version: String,
    pub verdict: RemoteVerdict,
    pub advisories: Vec<Advisory>,
    pub known_good_hash: Option<String>,
    pub issued_unix: u64,
    pub expires_unix: u64,
}

#[derive(Debug, Clone)]
pub struct VerifiedView {
    pub package: String,
    pub version: String,
    pub verdict: RemoteVerdict,
    pub advisories: Vec<Advisory>,
    pub known_good_hash: Option<String>,
}

#[must_use]
pub fn sha256_hex(s: &str) -> String {
    hex::encode(sha2::Sha256::digest(s.as_bytes()))
}

#[must_use]
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireResponse {
    payload: VerifyPayload,
    sig: String,
}

/// Maximum streamed body for a reputation response (K items 3–4): read
/// with a byte cap during streaming, then parsed.
pub const MAX_RESPONSE_BYTES: usize = 512_000;

/// Default total timeout for reputation requests when the caller does not
/// supply one (the historical hardcoded value).
pub const DEFAULT_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Builds the hardened reputation client for `url` (K item 4): https-only
/// unless `url` is a loopback http URL (the deliberate test-seam exception
/// — wiremock servers), redirects limited to 3, and a connect timeout
/// distinct from (never longer than) the total `timeout`. A plaintext
/// http URL for any other host — or any other scheme — is refused here,
/// at builder time, before anything is sent. Fails closed on builder
/// error: falling back to a default client would silently drop the
/// configured timeouts (F7).
pub fn client_for_url(url: &reqwest::Url, timeout: std::time::Duration) -> Result<reqwest::Client> {
    let total = effective_fetch_timeout(timeout);
    let allow_loopback_http = match url.scheme() {
        "https" => false,
        "http" => match url.host_str() {
            Some(host) if crate::aur::is_loopback_host(host) => true,
            Some(host) => {
                return Err(LarError::Fetch(
                    "reputation".to_owned(),
                    format!(
                        "refusing plaintext http reputation URL for non-loopback host \
                         '{host}': https required (loopback http is allowed only for \
                         local test servers)"
                    ),
                ));
            }
            None => {
                return Err(LarError::Fetch(
                    "reputation".to_owned(),
                    "refusing reputation URL without a host".to_owned(),
                ));
            }
        },
        scheme => {
            return Err(LarError::Fetch(
                "reputation".to_owned(),
                format!("refusing reputation URL with scheme '{scheme}': https required"),
            ));
        }
    };
    reqwest::Client::builder()
        .user_agent("lar/0.1.0")
        .https_only(!allow_loopback_http)
        .redirect(reqwest::redirect::Policy::limited(3))
        .connect_timeout(crate::aur::connect_timeout_for(total))
        .timeout(total)
        .build()
        .map_err(|e| LarError::Fetch("reputation".to_owned(), format!("client build failed: {e}")))
}

/// Maps a caller-supplied timeout to the one actually applied (Ruling 3):
/// zero means the 8 s default (mirroring the AUR clients' 0-means-default
/// convention for `network.timeout_secs`), and any value is capped at one
/// hour so a typo cannot hang a request forever.
#[must_use]
pub fn effective_fetch_timeout(timeout: std::time::Duration) -> std::time::Duration {
    if timeout.is_zero() {
        DEFAULT_FETCH_TIMEOUT
    } else {
        timeout.min(std::time::Duration::from_secs(3_600))
    }
}

// One GET per package. Any failure means "no remote input", never a verdict.
pub async fn fetch_verified(
    base_url: &str,
    trust_root: &str,
    package: &str,
    version: &str,
    staged_hash: &str,
) -> Result<VerifiedView> {
    fetch_verified_with_timeout(
        base_url,
        trust_root,
        package,
        version,
        staged_hash,
        DEFAULT_FETCH_TIMEOUT,
    )
    .await
}

/// Like [`fetch_verified`], but with a caller-supplied total timeout
/// (the connect timeout is derived distinctly by [`client_for_url`]),
/// clamped by [`effective_fetch_timeout`]. This is the wire-through
/// point for `network.timeout_secs`; `fetch_verified` remains the 8 s
/// wrapper for existing callers.
pub async fn fetch_verified_with_timeout(
    base_url: &str,
    trust_root: &str,
    package: &str,
    version: &str,
    staged_hash: &str,
    timeout: std::time::Duration,
) -> Result<VerifiedView> {
    let timeout = effective_fetch_timeout(timeout);
    // Percent-encode query values: package/version/hash may contain `+`,
    // `#`, `&`, or spaces, which format! interpolation would corrupt (the
    // `+` would decode as a space, `#` would truncate, `&` would inject).
    let mut url = reqwest::Url::parse(&format!("{base_url}/verify")).map_err(|e| {
        LarError::Fetch("reputation".to_owned(), format!("bad reputation url: {e}"))
    })?;
    url.query_pairs_mut()
        .append_pair("package", package)
        .append_pair("version", version)
        .append_pair("hash", staged_hash);
    // Hardened builder (K item 4): https-only outside the loopback seam
    // exception, redirect limit, distinct connect timeout; fails closed.
    let client = client_for_url(&url, timeout)?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| LarError::Fetch("reputation".to_owned(), e.to_string()))?;
    if !resp.status().is_success() {
        return Err(LarError::Fetch(
            "reputation".to_owned(),
            format!("http {}", resp.status()),
        ));
    }
    // Length-capped streamed read, then parse (K item 3) — never an
    // unbounded `.json()` on remote input.
    let wire: WireResponse = crate::aur::read_capped_json(
        resp,
        MAX_RESPONSE_BYTES,
        "reputation",
        "reputation response",
    )
    .await?;
    // Signature and freshness first, then binding to this exact request (H4).
    let view = check_response(trust_root, now_unix(), &wire.payload, &wire.sig)?;
    check_binding(package, version, staged_hash, &view)?;
    Ok(view)
}

/// Binds a signed response to the request that produced it (H4). A valid
/// signature for another version of the same package must never apply here,
/// so package/version mismatch rejects the whole response. A
/// `known_good_hash` mismatch does not: the verdict still applies
/// (remote input may only escalate, and dropping an escalation over a
/// hash-scheme difference would be fail-open), but the response is
/// unbound — noted on stderr — and `confirm_hash` will refuse the
/// Clean→Verified upgrade.
#[allow(
    clippy::print_stderr,
    reason = "the unbound-hash note is operator-facing CLI output on the fetch path"
)]
pub fn check_binding(
    package: &str,
    version: &str,
    staged_hash: &str,
    view: &VerifiedView,
) -> Result<()> {
    if package.is_empty() || version.is_empty() {
        return Err(LarError::Verify(
            "response cannot be bound: missing package or version in request".to_owned(),
        ));
    }
    if view.package != package {
        return Err(LarError::Verify(
            "response is for another package".to_owned(),
        ));
    }
    if view.version != version {
        return Err(LarError::Verify(
            "response is for another version".to_owned(),
        ));
    }
    if let Some(hash) = view.known_good_hash.as_deref() {
        if hash != staged_hash {
            eprintln!(
                "reputation: known_good_hash does not match the staged-set hash; \
                 verdict applied without hash binding (unbound hash)"
            );
        }
    }
    Ok(())
}

fn signing_key(secret_hex: &str) -> Result<ed25519_dalek::SigningKey> {
    let bytes = hex::decode(secret_hex).map_err(|e| LarError::Verify(format!("bad key: {e}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| LarError::Verify("secret key must be 32 bytes".to_owned()))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&arr))
}

fn verifying_key(pub_hex: &str) -> Result<ed25519_dalek::VerifyingKey> {
    let bytes = hex::decode(pub_hex).map_err(|e| LarError::Verify(format!("bad key: {e}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| LarError::Verify("public key must be 32 bytes".to_owned()))?;
    ed25519_dalek::VerifyingKey::from_bytes(&arr)
        .map_err(|e| LarError::Verify(format!("bad public key: {e}")))
}

fn canonical(payload: &VerifyPayload) -> Result<Vec<u8>> {
    serde_json::to_vec(payload).map_err(|e| LarError::Verify(format!("encode: {e}")))
}

pub fn sign(secret_hex: &str, payload: &VerifyPayload) -> Result<String> {
    use ed25519_dalek::Signer as _;
    let key = signing_key(secret_hex)?;
    let sig = key.sign(&canonical(payload)?);
    Ok(hex::encode(sig.to_bytes()))
}

// Binding, freshness, then signature. Any failure = discard, caller stays local.
pub fn check_response(
    pub_hex: &str,
    now_unix: u64,
    payload: &VerifyPayload,
    sig_hex: &str,
) -> Result<VerifiedView> {
    use ed25519_dalek::Verifier as _;
    if payload.expires_unix <= now_unix {
        return Err(LarError::Verify("response expired".to_owned()));
    }
    if payload.issued_unix > now_unix + 300 {
        return Err(LarError::Verify("response from the future".to_owned()));
    }
    let bytes = canonical(payload)?;
    let sig_bytes = hex::decode(sig_hex).map_err(|e| LarError::Verify(format!("bad sig: {e}")))?;
    let arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| LarError::Verify("signature must be 64 bytes".to_owned()))?;
    verifying_key(pub_hex)?
        .verify(&bytes, &ed25519_dalek::Signature::from_bytes(&arr))
        .map_err(|_| LarError::Verify("bad signature".to_owned()))?;
    Ok(VerifiedView {
        package: payload.package.clone(),
        version: payload.version.clone(),
        verdict: payload.verdict,
        advisories: payload.advisories.clone(),
        known_good_hash: payload.known_good_hash.clone(),
    })
}

// Remote input can only escalate or confirm. It can never clear a local BLOCK.
#[must_use]
pub fn merge(mut report: AnalysisReport, view: &VerifiedView) -> AnalysisReport {
    report.reputation_consulted = true;
    match view.verdict {
        RemoteVerdict::Malicious => {
            report.findings.push(Finding {
                rule_id: "LAR-REP-001".to_owned(),
                title: "Remote advisory flags this package".to_owned(),
                severity: Severity::Critical,
                confidence: Confidence::Confirmed,
                action: Action::Block,
                span: "reputation".to_owned(),
                excerpt: view
                    .advisories
                    .first()
                    .map(|a| format!("{}: {}", a.id, a.summary))
                    .unwrap_or_else(|| "flagged malicious".to_owned()),
                url: None,
                why: "A configured trust source reports this package as malicious.".to_owned(),
                recommendation: "Do not install. Investigate the advisory first.".to_owned(),
                static_detection: false,
            });
            let mut decided =
                AnalysisReport::decide(&report.package, report.findings, &report.input_hash);
            // decide() builds a fresh report; keep the remote-input marker (H3).
            decided.reputation_consulted = true;
            decided
        }
        RemoteVerdict::Advisory => {
            report.findings.push(Finding {
                rule_id: "LAR-REP-002".to_owned(),
                title: "Remote advisory exists for this package".to_owned(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                action: Action::Review,
                span: "reputation".to_owned(),
                excerpt: view
                    .advisories
                    .first()
                    .map(|a| format!("{}: {}", a.id, a.summary))
                    .unwrap_or_else(|| "advisory".to_owned()),
                url: None,
                why: "A configured trust source has a security note on this package.".to_owned(),
                recommendation: "Read the advisory before building.".to_owned(),
                static_detection: false,
            });
            let mut decided =
                AnalysisReport::decide(&report.package, report.findings, &report.input_hash);
            // decide() builds a fresh report; keep the remote-input marker (H3).
            decided.reputation_consulted = true;
            decided
        }
        RemoteVerdict::Clean => report,
    }
}

// Clean + staged-set hash match upgrades ANALYZED to VERIFIED. A
// mismatch (e.g. an old PKGBUILD-only hash) leaves the verdict
// Analyzed; it never discards an Advisory/Malicious escalation. Nothing
// else changes.
#[must_use]
pub fn confirm_hash(
    mut report: AnalysisReport,
    view: &VerifiedView,
    staged_hash: &str,
) -> AnalysisReport {
    if view.verdict == RemoteVerdict::Clean
        && report.verdict == Verdict::Analyzed
        && view.known_good_hash.as_deref() == Some(staged_hash)
    {
        report.verdict = Verdict::Verified;
    }
    report
}

/// How a reputation consultation ended, from the caller's point of view:
/// never sent (stayed local / offline), a verified payload was obtained,
/// or a consultation was attempted but failed to yield one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsultationOutcome {
    NotAttempted,
    Verified,
    Failed,
}

/// What required-mode (`network.reputation_required`, D4 adopted) says to
/// do with a consultation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredDecision {
    /// Proceed exactly as today (the default-off path is byte-identical).
    Proceed,
    /// Required mode is on but no trust root is configured: warn and stay
    /// local. Required mode without a trust root can never verify, so it
    /// must not refuse.
    WarnLocal,
    /// Required mode, online checks on, trust root configured, and an
    /// attempted consultation failed to yield a verified payload: refuse.
    Refuse,
}

/// Pure required-mode decision (testable without any network or clock):
/// refuses only for `reputation_required && online_checks &&
/// trust_root non-empty` with a `Failed` outcome. Verified always
/// proceeds; a missing trust root warns-and-proceeds when required is on;
/// everything else (including required=false, and the explicit local
/// `online_checks=false` case) proceeds local unchanged.
#[must_use]
pub fn reputation_required_decision(
    cfg: &Config,
    outcome: ConsultationOutcome,
) -> RequiredDecision {
    if !cfg.network.reputation_required {
        return RequiredDecision::Proceed;
    }
    if outcome == ConsultationOutcome::Verified {
        return RequiredDecision::Proceed;
    }
    if cfg.network.trust_root.is_empty() {
        return RequiredDecision::WarnLocal;
    }
    if outcome == ConsultationOutcome::Failed && cfg.network.online_checks {
        return RequiredDecision::Refuse;
    }
    RequiredDecision::Proceed
}

/// Human trust-signal lines for a package (rank 8 display; display is not
/// a gate): maintainer or `(orphaned)`, votes/popularity when the RPC
/// carried them, and `Age: Nd (modified <unix>)` when `LastModified` is
/// present. Age is whole days from `LastModified` to `now_unix`
/// (saturating, so a future timestamp reads `0d`). No `Age:` line when
/// there is no `LastModified`.
#[must_use]
pub fn trust_lines(pkg: &AurPackage, now_unix: u64) -> Vec<String> {
    let mut lines = Vec::new();
    match pkg.maintainer.as_deref().map(str::trim) {
        Some(m) if !m.is_empty() => lines.push(format!("Maintainer: {m}")),
        _ => lines.push("Maintainer: (orphaned)".to_owned()),
    }
    if let Some(votes) = pkg.votes {
        lines.push(format!("Votes: {votes}"));
    }
    if let Some(popularity) = pkg.popularity {
        lines.push(format!("Popularity: {popularity}"));
    }
    if let Some(modified) = pkg.last_modified {
        let age_days = now_unix.saturating_sub(modified) / 86_400;
        lines.push(format!("Age: {age_days}d (modified {modified})"));
    }
    lines
}

/// Devel package suffixes (reviewer-2 F8): retained for display/reporting
/// context only. They no longer exempt a package from the
/// minimum-release-age gate — a tarball release merely *named* `*-git`
/// is a release and must be gated like any other; only an actual VCS
/// source in the analyzed PKGBUILD exempts (see [`release_too_new`]).
pub const DEVEL_SUFFIXES: &[&str] = &["-git", "-vcs", "-svn", "-hg", "-bzr"];

/// Pure minimum-release-age gate (D3 adopted), hardened by reviewer-2
/// F8: true only when `network.min_release_age_days > 0`, the analyzed
/// PKGBUILD has no VCS source (`has_vcs_source`, threaded by the caller
/// from its parsed `sources_detail` — name suffix alone never exempts),
/// `LastModified` is present, and its age at `now_unix` is strictly
/// within the window (age == threshold passes; a missing timestamp
/// never refuses).
#[must_use]
pub fn release_too_new(
    pkg: &AurPackage,
    cfg: &Config,
    now_unix: u64,
    has_vcs_source: bool,
) -> bool {
    let threshold_days = cfg.network.min_release_age_days;
    if threshold_days == 0 {
        return false;
    }
    if has_vcs_source {
        return false;
    }
    let Some(modified) = pkg.last_modified else {
        return false;
    };
    let window_secs = threshold_days.saturating_mul(86_400);
    now_unix.saturating_sub(modified) < window_secs
}

pub fn pubkey_of(secret_hex: &str) -> Result<String> {
    let key = signing_key(secret_hex)?;
    Ok(hex::encode(key.verifying_key().to_bytes()))
}
