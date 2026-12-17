// All network lives here. The analyzer never touches the net.
use crate::error::{LarError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AurPackage {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Version")]
    pub version: String,
    #[serde(rename = "Maintainer")]
    pub maintainer: Option<String>,
    #[serde(rename = "Description")]
    pub description: Option<String>,
    #[serde(rename = "NumVotes")]
    pub votes: Option<u32>,
    #[serde(rename = "Popularity")]
    pub popularity: Option<f64>,
    #[serde(rename = "Depends")]
    pub depends: Option<Vec<String>>,
    #[serde(rename = "MakeDepends")]
    pub make_depends: Option<Vec<String>>,
    #[serde(rename = "PackageBase")]
    pub base: Option<String>,
    // Rank 8 (§L): RPC unix timestamps. `Submitted` is also sent by the
    // real RPC as `FirstSubmitted`, hence the alias. Defaults keep older
    // responses (and search rows without these fields) parsing, and
    // absent values are not serialized back out (additive JSON only).
    #[serde(
        rename = "Submitted",
        alias = "FirstSubmitted",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub submitted: Option<u64>,
    #[serde(
        rename = "LastModified",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_modified: Option<u64>,
}

/// Cross-check of statically parsed PKGBUILD build dependencies against
/// the RPC `MakeDepends` row (already modelled above, so no new RPC field
/// is added) (G2 deps step): the union is what the deps step checks, so a
/// dep listed by either source is never silently skipped; the `only_*`
/// lists name each side's extras for a loud warning when they disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildDependsCrossCheck {
    /// Union of parsed and RPC build deps, first-seen order, deduped.
    pub merged: Vec<String>,
    /// In RPC `MakeDepends` but not in the PKGBUILD parse.
    pub only_in_rpc: Vec<String>,
    /// In the PKGBUILD parse but not in RPC.
    pub only_in_pkgbuild: Vec<String>,
}

/// Pure merge/cross-check: `parsed` is the PKGBUILD `makedepends` +
/// `checkdepends` extraction; `rpc` contributes `make_depends` only (the
/// field that exists today). Order is parsed-first (the PKGBUILD is what
/// makepkg will actually consult), then RPC extras in RPC order.
#[must_use]
pub fn merge_build_depends(parsed: &[String], rpc: &AurPackage) -> BuildDependsCrossCheck {
    let mut merged: Vec<String> = Vec::new();
    let push_unique = |list: &mut Vec<String>, item: &str| {
        if !list.iter().any(|existing| existing == item) {
            list.push(item.to_owned());
        }
    };
    for dep in parsed {
        push_unique(&mut merged, dep);
    }
    let mut only_in_rpc: Vec<String> = Vec::new();
    for dep in rpc.make_depends.iter().flatten() {
        if !parsed.iter().any(|existing| existing == dep) {
            push_unique(&mut only_in_rpc, dep);
        }
        push_unique(&mut merged, dep);
    }
    let rpc_all: Vec<&String> = rpc.make_depends.iter().flatten().collect();
    let mut only_in_pkgbuild: Vec<String> = Vec::new();
    for dep in parsed {
        if !rpc_all.contains(&dep) {
            push_unique(&mut only_in_pkgbuild, dep);
        }
    }
    BuildDependsCrossCheck {
        merged,
        only_in_rpc,
        only_in_pkgbuild,
    }
}

#[derive(Debug, Deserialize)]
struct RpcResponse<T> {
    results: T,
}

const AUR_RPC: &str = "https://aur.archlinux.org/rpc/v5";
const AUR_CGIT_ROOT: &str = "https://aur.archlinux.org/cgit/aur.git/plain";

/// Default AUR request timeout used by the back-compatible wrappers.
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// Maps a configured `network.timeout_secs` value to a usable timeout:
/// `0` means "unset" and falls back to the default; anything else is
/// clamped to one hour so a typo cannot hang a build forever. Callers in
/// main pass this (via the `*_timeout` variants here and
/// `fetch_verified_with_timeout` for reputation) so the configured value
/// actually governs every network client.
#[must_use]
pub fn effective_timeout(secs: u64) -> std::time::Duration {
    let capped = if secs == 0 {
        DEFAULT_TIMEOUT_SECS
    } else {
        secs.min(3_600)
    };
    std::time::Duration::from_secs(capped)
}

/// Connect timeout for the AUR/reputation clients (K item 4): distinct
/// from (and never longer than) the total request timeout, so a hung
/// connect cannot consume the whole budget invisibly.
pub const CONNECT_TIMEOUT_SECS: u64 = 5;

/// Maximum streamed body for a fetched repo file (K item 3).
pub const MAX_FILE_BYTES: usize = 512_000;

// Reviewer-2 F11 total caps, behind the per-file caps: a package base
// declaring hundreds of local sources (or a planted cache tree) must
// not fetch/read/diff unboundedly. Constants are part of the documented
// contract; tests pin them.
pub const MAX_STAGED_FILES: usize = 256;
pub const MAX_STAGED_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Total cap for a cached staged tree read (same budget as the fetch).
pub const MAX_CACHED_TOTAL_BYTES: usize = MAX_STAGED_TOTAL_BYTES;
/// Per-file cap for a cached staged tree read (consistent with the
/// fetch cap [`MAX_FILE_BYTES`]).
pub const MAX_CACHED_FILE_BYTES: usize = MAX_FILE_BYTES;
/// Total diff-line cap across a whole-tree diff (the per-file cap is
/// [`MAX_DIFF_LINES_PER_FILE`]); beyond it the tree diff is truncated
/// with a note.
pub const MAX_DIFF_TOTAL_LINES: usize = 2000;

/// Pure aggregate gate for the staged fetch loop (F11): refuses when the
/// staged set exceeds [`MAX_STAGED_FILES`] files or
/// [`MAX_STAGED_TOTAL_BYTES`] total bytes. Called with the plan length
/// up front and with running totals as each file lands.
pub fn validate_staged_totals(file_count: usize, total_bytes: usize) -> Result<()> {
    if file_count > MAX_STAGED_FILES {
        return Err(LarError::Io(format!(
            "staged file set too large: {file_count} files exceeds the \
             {MAX_STAGED_FILES}-file cap; refusing (fail-closed)"
        )));
    }
    if total_bytes > MAX_STAGED_TOTAL_BYTES {
        return Err(LarError::Io(format!(
            "staged file set too large: {total_bytes} bytes exceeds the \
             {MAX_STAGED_TOTAL_BYTES}-byte total cap; refusing (fail-closed)"
        )));
    }
    Ok(())
}

/// Maximum streamed body for an RPC JSON response (K item 3): read with a
/// byte cap during streaming, then parsed — never `.json()` unbounded.
pub const MAX_RPC_BYTES: usize = 2_000_000;

/// The connect timeout paired with a total `timeout`.
#[must_use]
pub fn connect_timeout_for(total: std::time::Duration) -> std::time::Duration {
    total.min(std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS))
}

/// Whether `host` is a loopback host (the exact set `validate_seam_url`
/// has always accepted for plaintext http).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    // `Url::host_str()` keeps the brackets on IPv6 literals (`[::1]`)
    // while the seam parsers strip them (`::1`); accept both spellings.
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

/// Builds the hardened HTTP client (K item 4): `https_only` unless the
/// caller deliberately allows loopback http (`allow_loopback_http`, only
/// ever derived from an actual loopback URL by [`client_for_url`]),
/// redirects limited to 3, and a connect timeout distinct from the total
/// timeout. Fails closed: a builder error is propagated, never silently
/// replaced with a default client that would drop these settings (F7).
pub fn build_client(secs: u64, allow_loopback_http: bool) -> Result<reqwest::Client> {
    let total = effective_timeout(secs);
    reqwest::Client::builder()
        .user_agent("lar/0.1.0")
        .https_only(!allow_loopback_http)
        .redirect(reqwest::redirect::Policy::limited(3))
        .connect_timeout(connect_timeout_for(total))
        .timeout(total)
        .build()
        .map_err(|e| LarError::Fetch("aur".to_owned(), format!("client build failed: {e}")))
}

/// Builds the production HTTP client: https only, no loopback exception.
/// Call sites that may talk to a loopback test seam use [`client_for_url`]
/// instead.
pub fn client_with_timeout(secs: u64) -> Result<reqwest::Client> {
    build_client(secs, false)
}

/// Picks the client for `url` (K item 4): https URLs get the https-only
/// client; a plaintext http URL is accepted only for a loopback host (the
/// wiremock test-seam exception, deliberate and narrow) and refused here —
/// at builder time, before anything is sent — for any other host.
///
/// The URL is parsed with `reqwest::Url` and the host taken from
/// `host_str()` (reviewer-2 F2): hand-splitting the authority on `:`
/// derives host `127.0.0.1` for `http://127.0.0.1:8080@evil.example/rpc`,
/// where the real host is `evil.example`. Userinfo is rejected outright
/// in every URL handed to this builder.
pub fn client_for_url(url: &str, secs: u64) -> Result<reqwest::Client> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| LarError::Fetch("aur".to_owned(), format!("invalid URL {url:?}: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(LarError::Fetch(
            "aur".to_owned(),
            "refusing URL with userinfo: credentials in URLs are not accepted".to_owned(),
        ));
    }
    // Require the literal `scheme://` authority form: WHATWG parsing
    // would otherwise accept slashes-less special-scheme URLs such as
    // `https:x` (host `x`), which the seam has never accepted.
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return Err(LarError::Fetch(
            "aur".to_owned(),
            format!("URL must start with https:// (got {url:?})"),
        ));
    }
    match parsed.scheme() {
        "https" => build_client(secs, false),
        "http" => match parsed.host_str() {
            Some(host) if is_loopback_host(host) => build_client(secs, true),
            Some(host) => Err(LarError::Fetch(
                "aur".to_owned(),
                format!(
                    "refusing plaintext http for non-loopback host '{host}': https required \
                     (loopback http is allowed only for local test servers)"
                ),
            )),
            None => Err(LarError::Fetch(
                "aur".to_owned(),
                "refusing http URL without a host".to_owned(),
            )),
        },
        _ => Err(LarError::Fetch(
            "aur".to_owned(),
            format!("URL must start with https:// (got {url:?})"),
        )),
    }
}

/// Reads a response body with a hard byte cap enforced *during* streaming
/// (K item 3): the running total is checked per chunk and the read aborts
/// as soon as it exceeds `cap`, instead of buffering the whole body first.
pub async fn read_capped(
    mut resp: reqwest::Response,
    cap: usize,
    key: &str,
    label: &str,
) -> Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| LarError::Fetch(key.to_owned(), e.to_string()))?
    {
        if buf.len() + chunk.len() > cap {
            return Err(LarError::Fetch(
                key.to_owned(),
                format!("{label} too large: exceeded streamed cap of {cap} bytes"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// [`read_capped`] followed by JSON parsing (RPC/reputation bodies).
pub async fn read_capped_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    cap: usize,
    key: &str,
    label: &str,
) -> Result<T> {
    let bytes = read_capped(resp, cap, key, label).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| LarError::Fetch(key.to_owned(), format!("{label} invalid JSON: {e}")))
}

// AUR endpoint seams via environment (test seam; same trust level as
// LAR_ESCALATOR/LAR_STATE_DIR: the invoking user's own environment).
// Unset in normal use, so the real AUR endpoints above are used. When set,
// the value must be https — plaintext http is accepted only for loopback
// hosts (local test servers) and warned about loudly; anything else is
// rejected with a warning and the real endpoint is used (F7).
pub fn validate_seam_url(value: &str) -> std::result::Result<String, String> {
    // Parse with reqwest::Url and test host_str() (reviewer-2 F2): the
    // old split-on-':' authority derivation read `127.0.0.1:8080@evil…`
    // (*userinfo* `127.0.0.1:8080`, host `evil.example`) as a loopback
    // URL. Userinfo is rejected outright, on https seams too.
    let url = reqwest::Url::parse(value).map_err(|e| {
        if value.ends_with("://") {
            "empty URL: missing host".to_owned()
        } else {
            format!("invalid URL: {e}")
        }
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("userinfo in seam URL rejected".to_owned());
    }
    // Require the literal `scheme://` authority form (see client_for_url).
    let lower = value.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return Err(format!("URL must start with https:// (got {value:?})"));
    }
    match url.scheme() {
        "https" => {
            if matches!(url.host_str(), None | Some("")) {
                return Err("empty https URL: missing host".to_owned());
            }
            Ok(value.to_owned())
        }
        "http" => match url.host_str() {
            Some(host) if is_loopback_host(host) => Ok(value.to_owned()),
            Some(host) => Err(format!(
                "plaintext http URL for non-loopback host '{host}' rejected"
            )),
            None => Err("plaintext http URL without a host rejected".to_owned()),
        },
        _ => Err(format!("URL must start with https:// (got {value:?})")),
    }
}

#[allow(
    clippy::print_stderr,
    reason = "env-seam rejection must be loud on stderr (F7)"
)]
fn seam_url(var: &str, default: &str, warned: &std::sync::Once) -> String {
    match std::env::var(var) {
        Err(_) => default.to_owned(),
        Ok(value) => match validate_seam_url(&value) {
            Ok(url) => {
                if url.to_ascii_lowercase().starts_with("http://") {
                    warned.call_once(|| {
                        eprintln!(
                            "WARNING: {var} uses plaintext http ({url}); \
                             only loopback test servers should do this"
                        );
                    });
                }
                url
            }
            Err(e) => {
                eprintln!("WARNING: ignoring {var}={value:?}: {e}; using the default AUR endpoint");
                default.to_owned()
            }
        },
    }
}

fn rpc_base() -> String {
    static WARNED: std::sync::Once = std::sync::Once::new();
    seam_url("LAR_AUR_RPC_URL", AUR_RPC, &WARNED)
}

fn cgit_root() -> String {
    static WARNED: std::sync::Once = std::sync::Once::new();
    seam_url("LAR_AUR_CGIT_URL", AUR_CGIT_ROOT, &WARNED)
}

/// cgit "plain" URL for `filename` in the repository named by
/// `package_base`. The AUR hosts one git repo per package base, so `h=`
/// must be the base (`PackageBase`), not a split-package child name (O4).
#[must_use]
pub fn cgit_plain_url(package_base: &str, filename: &str) -> String {
    format!(
        "{}/{}?h={}",
        cgit_root(),
        urlencoding_path(filename),
        urlencoding(package_base)
    )
}

pub async fn search(query: &str) -> Result<Vec<AurPackage>> {
    search_timeout(query, DEFAULT_TIMEOUT_SECS).await
}

pub async fn search_timeout(query: &str, timeout_secs: u64) -> Result<Vec<AurPackage>> {
    // v5 path form ignores the query. Legacy query form actually filters.
    // `rpc_base` ends in `/v5`; the legacy endpoint is its parent.
    let base = rpc_base();
    let legacy = base.strip_suffix("/v5").unwrap_or(base.as_str());
    let url = format!("{legacy}?v=5&type=search&arg={}", urlencoding(query));
    let resp = client_for_url(&url, timeout_secs)?
        .get(&url)
        .send()
        .await
        .map_err(|e| LarError::Fetch("aur-search".to_owned(), e.to_string()))?;
    let body: RpcResponse<Vec<AurPackage>> =
        read_capped_json(resp, MAX_RPC_BYTES, "aur-search", "aur-search response").await?;
    Ok(body.results)
}

pub async fn info(package: &str) -> Result<AurPackage> {
    info_timeout(package, DEFAULT_TIMEOUT_SECS).await
}

pub async fn info_timeout(package: &str, timeout_secs: u64) -> Result<AurPackage> {
    let pkgs = info_many_timeout(&[package.to_owned()], timeout_secs).await?;
    let pkg = pkgs
        .into_iter()
        .next()
        .ok_or_else(|| LarError::Fetch(package.to_owned(), "not found".to_owned()))?;
    check_info_identity(package, &pkg)?;
    Ok(pkg)
}

/// The RPC result must be the package that was asked for. Without this
/// binding, a bogus/compromised RPC response could substitute another
/// package's base and version under the requested label (F16).
pub fn check_info_identity(requested: &str, pkg: &AurPackage) -> Result<()> {
    if pkg.name == requested {
        Ok(())
    } else {
        Err(LarError::Fetch(
            requested.to_owned(),
            format!(
                "AUR RPC returned package {} for requested {requested}; refusing (identity mismatch)",
                pkg.name
            ),
        ))
    }
}

// Batch lookup. One request for many packages instead of one per package.
pub async fn info_many(packages: &[String]) -> Result<Vec<AurPackage>> {
    info_many_timeout(packages, DEFAULT_TIMEOUT_SECS).await
}

pub async fn info_many_timeout(packages: &[String], timeout_secs: u64) -> Result<Vec<AurPackage>> {
    let mut url = format!("{}/info", rpc_base());
    for (i, p) in packages.iter().enumerate() {
        let sep = if i == 0 { "?" } else { "&" };
        url.push_str(&format!("{sep}arg[]={}", urlencoding(p)));
    }
    // debt: naive query build is fine under ~200 pkgs; batch above that
    let resp = client_for_url(&url, timeout_secs)?
        .get(&url)
        .send()
        .await
        .map_err(|e| LarError::Fetch("aur-info".to_owned(), e.to_string()))?;
    let body: RpcResponse<Vec<AurPackage>> =
        read_capped_json(resp, MAX_RPC_BYTES, "aur-info", "aur-info response").await?;
    Ok(body.results)
}

/// The package base for `package`: the AUR git repo that actually hosts its
/// files. Split-package children share their base's repo, so every cgit
/// fetch must go through this (O4). Falls back to the package's own name
/// when the RPC result carries no `PackageBase`.
#[must_use]
pub fn base_or_name(pkg: &AurPackage) -> String {
    match &pkg.base {
        Some(base) if !base.is_empty() => base.clone(),
        _ => pkg.name.clone(),
    }
}

pub async fn package_base(package: &str) -> Result<String> {
    package_base_timeout(package, DEFAULT_TIMEOUT_SECS).await
}

pub async fn package_base_timeout(package: &str, timeout_secs: u64) -> Result<String> {
    let pkg = info_timeout(package, timeout_secs).await?;
    Ok(base_or_name(&pkg))
}

// Any repo file via cgit plain, addressed by package base.
// None = absent (404), not an error.
pub async fn fetch_file_for_base(
    package_base_name: &str,
    filename: &str,
) -> Result<Option<String>> {
    fetch_file_for_base_timeout(package_base_name, filename, DEFAULT_TIMEOUT_SECS).await
}

pub async fn fetch_file_for_base_timeout(
    package_base_name: &str,
    filename: &str,
    timeout_secs: u64,
) -> Result<Option<String>> {
    let bytes =
        fetch_file_bytes_for_base_timeout(package_base_name, filename, timeout_secs).await?;
    bytes
        .map(String::from_utf8)
        .transpose()
        .map_err(|e| LarError::Fetch(package_base_name.to_owned(), format!("non-utf8: {e}")))
}

/// Byte-exact variant of [`fetch_file_for_base`]: local sources are not
/// all text (binary assets ship in AUR repos), and a non-UTF8 source must
/// stage as bytes instead of aborting the build (F5).
pub async fn fetch_file_bytes_for_base(
    package_base_name: &str,
    filename: &str,
) -> Result<Option<Vec<u8>>> {
    fetch_file_bytes_for_base_timeout(package_base_name, filename, DEFAULT_TIMEOUT_SECS).await
}

pub async fn fetch_file_bytes_for_base_timeout(
    package_base_name: &str,
    filename: &str,
    timeout_secs: u64,
) -> Result<Option<Vec<u8>>> {
    let url = cgit_plain_url(package_base_name, filename);
    let resp = client_for_url(&url, timeout_secs)?
        .get(&url)
        .send()
        .await
        .map_err(|e| LarError::Fetch(package_base_name.to_owned(), e.to_string()))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(LarError::Fetch(
            package_base_name.to_owned(),
            format!("http {}", resp.status()),
        ));
    }
    // Streamed cap (K item 3): aborts mid-body past MAX_FILE_BYTES instead
    // of buffering everything and checking afterwards.
    let bytes = read_capped(resp, MAX_FILE_BYTES, package_base_name, filename).await?;
    Ok(Some(bytes))
}

/// Byte-exact [`fetch_file`]: resolves the package base, then fetches.
pub async fn fetch_file_bytes(package: &str, filename: &str) -> Result<Option<Vec<u8>>> {
    let base = package_base(package).await?;
    fetch_file_bytes_for_base(&base, filename).await
}

// Back-compatible wrapper: resolves the package base first, so split
// children fetch from the shared repo instead of a nonexistent ref.
pub async fn fetch_file(package: &str, filename: &str) -> Result<Option<String>> {
    let base = package_base(package).await?;
    fetch_file_for_base(&base, filename).await
}

// Plain cgit endpoint, read-only, capped at 512k.
pub async fn fetch_pkgbuild(package: &str) -> Result<String> {
    fetch_pkgbuild_timeout(package, DEFAULT_TIMEOUT_SECS).await
}

pub async fn fetch_pkgbuild_timeout(package: &str, timeout_secs: u64) -> Result<String> {
    let base = package_base_timeout(package, timeout_secs).await?;
    fetch_pkgbuild_for_base_timeout(&base, timeout_secs).await
}

pub async fn fetch_pkgbuild_for_base(package_base_name: &str) -> Result<String> {
    fetch_pkgbuild_for_base_timeout(package_base_name, DEFAULT_TIMEOUT_SECS).await
}

pub async fn fetch_pkgbuild_for_base_timeout(
    package_base_name: &str,
    timeout_secs: u64,
) -> Result<String> {
    fetch_file_for_base_timeout(package_base_name, "PKGBUILD", timeout_secs)
        .await?
        .ok_or_else(|| {
            LarError::Fetch(
                package_base_name.to_owned(),
                "PKGBUILD not found".to_owned(),
            )
        })
}

// `pacman -Qm` line: "name version". None on garbage.
#[must_use]
pub fn parse_qm_line(line: &str) -> Option<(String, String)> {
    let (name, ver) = line.split_once(' ')?;
    if name.is_empty() || ver.is_empty() || ver.contains(' ') {
        return None;
    }
    Some((name.to_owned(), ver.to_owned()))
}

/// One package whose AUR version is strictly newer than the installed one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCandidate {
    pub name: String,
    pub installed: String,
    pub available: String,
}

/// The updates to perform, in `installed` order: only packages present in
/// `remote` whose AUR version compares *greater* (vercmp semantics) than
/// the installed version. Downgrades and equal versions are not updates,
/// and packages missing from the AUR are left out (M7).
#[must_use]
pub fn plan_updates(
    installed: &[(String, String)],
    remote: &std::collections::HashMap<String, String>,
) -> Vec<UpdateCandidate> {
    installed
        .iter()
        .filter_map(|(name, version)| {
            let available = remote.get(name)?;
            if vercmp(available, version) == std::cmp::Ordering::Greater {
                Some(UpdateCandidate {
                    name: name.clone(),
                    installed: version.clone(),
                    available: available.clone(),
                })
            } else {
                None
            }
        })
        .collect()
}

/// The `-Qua` auto-updater contract line for one candidate:
/// `name old -> new`, single spaces — the shape yay/paru emit and
/// CachyOS cachy-update parses (`sed 's/ \+/ /g'`, and `awk '{print
/// $1}'` for the name). Owned here so the format is testable without
/// spawning the binary.
#[must_use]
pub fn qua_line(candidate: &UpdateCandidate) -> String {
    format!(
        "{} {} -> {}",
        candidate.name, candidate.installed, candidate.available
    )
}

// True only when `aur` is strictly newer than `installed` under vercmp
// semantics (epoch, then upstream version, then pkgrel). A downgrade or an
// equal version is not an update (M7).
#[must_use]
pub fn needs_update(installed: &str, aur: &str) -> bool {
    vercmp(aur, installed) == std::cmp::Ordering::Greater
}

/// Packages whose installed version is strictly *newer* than the AUR
/// version (downgrade-shaped). Reported separately by the update loop
/// instead of silently reading as "everything up to date" (F11).
#[must_use]
pub fn downgrade_shaped(
    installed: &[(String, String)],
    remote: &std::collections::HashMap<String, String>,
) -> Vec<UpdateCandidate> {
    installed
        .iter()
        .filter_map(|(name, version)| {
            let available = remote.get(name)?;
            if vercmp(available, version) == std::cmp::Ordering::Less {
                Some(UpdateCandidate {
                    name: name.clone(),
                    installed: version.clone(),
                    available: available.clone(),
                })
            } else {
                None
            }
        })
        .collect()
}

/// Update-loop revalidation (F4): after re-resolving a candidate at build
/// time, the resolved version must still be strictly newer than what is
/// installed. A maintainer push in between can otherwise turn a planned
/// update into a silent downgrade.
#[must_use]
pub fn update_still_newer(resolved: &str, installed: &str) -> bool {
    vercmp(resolved, installed) == std::cmp::Ordering::Greater
}

// ---------------------------------------------------------------------------
// Batch update accounting (Generator N): pure per-package outcome records
// for the batch-then-install flow. `main.rs` owns the flow (building,
// prompting, the single `pacman -U`); this module owns the accounting the
// summary is rendered from, so the counts and the downgrade-shaped
// exclusion are provable without spawning anything.

/// Where one candidate ended up in a batch update run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchOutcomeKind {
    /// Built and retained; waiting on the single summary confirm + the
    /// one batch `pacman -U`.
    ReadyToInstall,
    /// Installed by the successful batch transaction.
    Installed,
    /// Not installed by user choice (build prompt or summary confirm).
    Skipped,
    /// Failed somewhere (build, gate, or the batch install); the run
    /// exits nonzero when any package lands here.
    Failed,
    /// `-vcs`/`-git` package whose stored HEAD equals the current HEAD:
    /// skipped before any diff or build.
    VcsUnchanged,
    /// Installed newer than AUR: reported in the summary, never built
    /// or installed.
    DowngradeShaped,
}

/// One package's outcome in a batch update run. `detail` is a one-line
/// human reason (renderers sanitize newlines defensively).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPackageResult {
    pub name: String,
    pub installed: String,
    pub available: String,
    pub kind: BatchOutcomeKind,
    pub detail: String,
}

impl BatchPackageResult {
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        installed: impl Into<String>,
        available: impl Into<String>,
        kind: BatchOutcomeKind,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            installed: installed.into(),
            available: available.into(),
            kind,
            detail: detail.into(),
        }
    }
}

/// Pure accounting over one batch update run. Recording order is display
/// order. `ReadyToInstall` entries are transitioned in bulk once the
/// summary confirm and the single install transaction have decided.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BatchUpdateSummary {
    pub results: Vec<BatchPackageResult>,
}

impl BatchUpdateSummary {
    pub fn record(&mut self, result: BatchPackageResult) {
        self.results.push(result);
    }

    /// Records downgrade-shaped packages (already detected by
    /// [`downgrade_shaped`]) as reported-only entries: they are never
    /// candidates, never built, and never counted as failed.
    pub fn record_downgrade_shaped(&mut self, downgrades: &[UpdateCandidate]) {
        for d in downgrades {
            self.results.push(BatchPackageResult::new(
                d.name.clone(),
                d.installed.clone(),
                d.available.clone(),
                BatchOutcomeKind::DowngradeShaped,
                "downgrade-shaped; not updating",
            ));
        }
    }

    #[must_use]
    pub fn updated(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.kind == BatchOutcomeKind::Installed)
            .count()
    }

    /// Skipped counts user declines and unchanged VCS heads — neither is
    /// a failure, matching the pre-batch per-package accounting.
    #[must_use]
    pub fn skipped(&self) -> usize {
        self.results
            .iter()
            .filter(|r| {
                matches!(
                    r.kind,
                    BatchOutcomeKind::Skipped | BatchOutcomeKind::VcsUnchanged
                )
            })
            .count()
    }

    #[must_use]
    pub fn failed(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.kind == BatchOutcomeKind::Failed)
            .count()
    }

    #[must_use]
    pub fn downgrades(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.kind == BatchOutcomeKind::DowngradeShaped)
            .count()
    }

    #[must_use]
    pub fn ready_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.kind == BatchOutcomeKind::ReadyToInstall)
            .count()
    }

    #[must_use]
    pub fn has_ready(&self) -> bool {
        self.ready_count() > 0
    }

    /// Moves the first `ReadyToInstall` entry for `name` to `kind` with
    /// `detail` (reviewer-2 F10 per-package refusal at the install
    /// decision, while other ready packages keep their accounting).
    /// Returns whether an entry was moved.
    pub fn mark_ready_by_name(&mut self, name: &str, kind: BatchOutcomeKind, detail: &str) -> bool {
        if let Some(result) = self
            .results
            .iter_mut()
            .find(|r| r.name == name && r.kind == BatchOutcomeKind::ReadyToInstall)
        {
            result.kind = kind;
            result.detail = detail.to_owned();
            return true;
        }
        false
    }

    /// Moves every `ReadyToInstall` entry to `kind` with `detail` (the
    /// summary-confirm / install-transaction decision point). Ready
    /// entries are the only ones a batch decision can still change.
    pub fn mark_ready(&mut self, kind: BatchOutcomeKind, detail: &str) {
        for result in &mut self.results {
            if result.kind == BatchOutcomeKind::ReadyToInstall {
                result.kind = kind;
                result.detail = detail.to_owned();
            }
        }
    }

    /// The historical final counts line, unchanged in shape.
    #[must_use]
    pub fn counts_line(&self) -> String {
        format!(
            "update: {} updated, {} skipped, {} failed",
            self.updated(),
            self.skipped(),
            self.failed()
        )
    }

    /// Human summary lines (header + one line per recorded package, in
    /// record order). Rendered by the caller on stderr.
    #[must_use]
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = vec!["update summary:".to_owned()];
        for r in &self.results {
            let detail = r.detail.replace(['\n', '\r'], " ").trim().to_owned();
            let with_detail = |label: &str| {
                if detail.is_empty() {
                    format!("  {} {} -> {}: {label}", r.name, r.installed, r.available)
                } else {
                    format!(
                        "  {} {} -> {}: {label} ({detail})",
                        r.name, r.installed, r.available
                    )
                }
            };
            lines.push(match r.kind {
                BatchOutcomeKind::ReadyToInstall => with_detail("built (ready to install)"),
                BatchOutcomeKind::Installed => with_detail("installed"),
                BatchOutcomeKind::Skipped => with_detail("skipped"),
                BatchOutcomeKind::Failed => with_detail("failed"),
                BatchOutcomeKind::VcsUnchanged => {
                    let short = if detail.is_empty() {
                        String::new()
                    } else {
                        short_commit(&detail)
                    };
                    format!("  {} up to date (commit {short} unchanged)", r.name)
                }
                BatchOutcomeKind::DowngradeShaped => format!(
                    "  {} installed {} > AUR {} (downgrade-shaped; not updating)",
                    r.name, r.installed, r.available
                ),
            });
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// VCS commit tracking (Generator N): for `-vcs`/`-git` update candidates
// the update signal is upstream HEAD movement, recorded beside the staged
// cache after a successful install. Everything here is pure except the
// `git ls-remote` spawn and the small atomic store writes below.

/// Whether `name` is a VCS-tracked candidate (`-vcs` or `-git` suffix).
/// Only these two suffixes are tracked (blueprint §N); other devel
/// suffixes keep the version-comparison flow.
#[must_use]
pub fn is_vcs_candidate_name(name: &str) -> bool {
    name.ends_with("-vcs") || name.ends_with("-git")
}

/// Whether `s` is a full git commit id (SHA-1 or SHA-256 hex length).
fn is_hex_commit(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The repository URL of one PKGBUILD `source` entry if it is a git
/// source, else `None`. Handles `name::git+<url>` renames (the RHS is
/// the URL makepkg clones), strips any `#fragment` (`#branch=` etc. —
/// tracking resolves repo `HEAD`, per §N), and requires a real
/// transport (`git+<scheme>://…`, `git://…`, or scp-like
/// `user@host:path`). Tarball/HTTP sources and unresolvable
/// (`$`-bearing) entries yield `None`.
#[must_use]
pub fn vcs_repo_url_from_source(source: &str) -> Option<String> {
    let entry = source.trim();
    if entry.is_empty() {
        return None;
    }
    let rhs = entry
        .split_once("::")
        .map(|(_, r)| r.trim())
        .unwrap_or(entry);
    if !rhs.starts_with("git+") && !rhs.starts_with("git://") {
        return None;
    }
    let no_fragment = rhs.split('#').next().unwrap_or(rhs).trim();
    let url = no_fragment
        .strip_prefix("git+")
        .unwrap_or(no_fragment)
        .trim();
    if url.is_empty()
        || url.starts_with('-')
        || url
            .chars()
            .any(|c| c.is_whitespace() || c == '$' || c == '`')
    {
        return None;
    }
    let transport_ok = match url.split_once("://") {
        Some((scheme, rest)) => {
            !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                && !rest.is_empty()
        }
        None => {
            // Scp-like syntax: user@host:path with both halves present.
            match url.split_once('@') {
                Some((user, after)) => {
                    !user.is_empty()
                        && after
                            .split_once(':')
                            .is_some_and(|(host, path)| !host.is_empty() && !path.is_empty())
                }
                None => false,
            }
        }
    };
    transport_ok.then(|| url.to_owned())
}

/// The first git repository URL among `sources` (already scalar-expanded
/// by the PKGBUILD parse), if any.
#[must_use]
pub fn vcs_repo_url(sources: &[String]) -> Option<String> {
    sources.iter().find_map(|s| vcs_repo_url_from_source(s))
}

/// Parses `git ls-remote` output for the `HEAD` ref: returns the commit
/// on the `<sha>\tHEAD` line when the sha is a full hex commit, else
/// `None`. Other refs (and ref-less lines) are ignored — the caller
/// asks for `HEAD` explicitly, and only that line is the tracked signal.
#[must_use]
pub fn parse_ls_remote_head(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let mut tokens = line.split_whitespace();
        let (Some(sha), Some(reference)) = (tokens.next(), tokens.next()) else {
            continue;
        };
        if reference == "HEAD" && is_hex_commit(sha) {
            return Some(sha.to_owned());
        }
    }
    None
}

/// Short display form of a commit (first 7 hex chars; shorter inputs
/// pass through whole).
#[must_use]
pub fn short_commit(commit: &str) -> String {
    commit.chars().take(7).collect()
}

/// The VCS tracking decision for one candidate: skip only when a stored
/// commit exists and is exactly the current HEAD. A missing/unparseable
/// current HEAD (`None`, e.g. `git ls-remote` failed) is `Unknown` —
/// the caller proceeds as a normal candidate with a loud warning and
/// never blocks an update on tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VcsDecision {
    /// Stored commit == current HEAD: `up to date`, skip before diff/build.
    Unchanged { commit: String },
    /// Both known and different: a real upstream move; proceed.
    Changed { stored: String, current: String },
    /// Current HEAD known, nothing stored yet: proceed, record after install.
    NoRecord { current: String },
    /// Current HEAD could not be resolved: proceed as a normal candidate.
    Unknown,
}

/// Pure decision table over (stored, current) HEADs. `stored` empty or
/// whitespace-only counts as no record.
#[must_use]
pub fn decide_vcs(stored: Option<&str>, current: Option<&str>) -> VcsDecision {
    let Some(current) = current else {
        return VcsDecision::Unknown;
    };
    match stored.map(str::trim).filter(|s| !s.is_empty()) {
        None => VcsDecision::NoRecord {
            current: current.to_owned(),
        },
        Some(s) if s == current => VcsDecision::Unchanged {
            commit: current.to_owned(),
        },
        Some(s) => VcsDecision::Changed {
            stored: s.to_owned(),
            current: current.to_owned(),
        },
    }
}

/// Pure record decision for a VCS candidate's stored HEAD (reviewer-2
/// F9): the stored record must describe the PKGBUILD that was actually
/// BUILT, never a plan-time resolution of a different PKGBUILD. When
/// the plan-time and built PKGBUILD hashes match, the plan resolution
/// *is* the built resolution and is reused (falling back to the built
/// resolution when planning produced none); when they differ, only the
/// built-time resolution counts — a missing built resolution records
/// nothing rather than stamping the stale plan HEAD (which would make
/// a later rewind falsely read as "unchanged").
#[must_use]
pub fn vcs_record_head(
    plan_head: Option<&str>,
    plan_pkgbuild_hash: Option<&str>,
    built_pkgbuild_hash: &str,
    built_head: Option<&str>,
) -> Option<String> {
    let same_pkgbuild = plan_pkgbuild_hash.is_some_and(|h| h == built_pkgbuild_hash);
    if same_pkgbuild {
        plan_head
            .map(ToOwned::to_owned)
            .or_else(|| built_head.map(ToOwned::to_owned))
    } else {
        built_head.map(ToOwned::to_owned)
    }
}

/// Resolves `HEAD` of `url` via `git ls-remote <url> HEAD` (read-only;
/// terminal prompts disabled so a credential-seeking remote fails
/// instead of hanging). The tool path is resolved at the spawn site
/// (K item 2, via `pacman::tool_path`); the URL itself must already be
/// validated by [`vcs_repo_url_from_source`] — a leading `-` or
/// whitespace is refused here again before spawning. Bounded by the
/// configured timeout; any failure is an `Err` the caller turns into a
/// loud warning + normal-candidate proceed, never a block.
pub async fn ls_remote_head(url: &str, timeout_secs: u64) -> Result<String> {
    if url.is_empty() || url.starts_with('-') || url.chars().any(char::is_whitespace) {
        return Err(LarError::Fetch(
            url.to_owned(),
            "invalid repository URL for git ls-remote".to_owned(),
        ));
    }
    let program = crate::pacman::tool_path("git");
    let timeout = effective_timeout(timeout_secs);
    let spawned = tokio::time::timeout(
        timeout,
        tokio::process::Command::new(&program)
            .args(["ls-remote", url, "HEAD"])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output(),
    )
    .await;
    let output = match spawned {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => {
            return Err(LarError::Fetch(
                url.to_owned(),
                format!("spawn {program} ls-remote: {e}"),
            ));
        }
        Err(_) => {
            return Err(LarError::Fetch(
                url.to_owned(),
                format!("git ls-remote timed out after {}s", timeout.as_secs()),
            ));
        }
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let shown: String = stderr.trim().chars().take(300).collect();
        return Err(LarError::Fetch(
            url.to_owned(),
            format!("git ls-remote exited {}; {shown}", output.status),
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    parse_ls_remote_head(&stdout).ok_or_else(|| {
        LarError::Fetch(
            url.to_owned(),
            "git ls-remote output had no HEAD commit".to_owned(),
        )
    })
}

// ---------------------------------------------------------------------------
// vercmp: a small internal reimplementation of libalpm's version comparison
// (epoch:upstream-pkgrel) so no alpm binding is needed. Segment rules mirror
// libalpm's modified rpmvercmp (differential-tested against the system
// `vercmp` binary over thousands of generated pairs): within a segment
// pair, the count of leading separators is compared first (more
// separators = greater, so `1..0` > `1.9` and `1.0~rc1` > `1.0rc1` —
// separator *characters* are interchangeable); numeric segments then
// compare numerically (leading zeros ignored) and sort after alpha
// segments; a leftover alpha segment sorts *before* the empty string
// (`1.0alpha < 1.0`) while a leftover numeric/separator run sorts after
// it (`1.0 < 1.0.1`).

/// Compare two Arch version strings: epoch first (numeric, absent = 0),
/// then upstream version, then pkgrel. The pkgrel is compared only when
/// *both* sides carry one, matching libalpm (`1.0-9` == `1.0`).
#[must_use]
pub fn vercmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if a == b {
        return Ordering::Equal;
    }
    let (epoch_a, ver_a, rel_a) = split_epoch_release(a);
    let (epoch_b, ver_b, rel_b) = split_epoch_release(b);
    match cmp_digit_str(epoch_a, epoch_b) {
        Ordering::Equal => {}
        other => return other,
    }
    match rpmvercmp(ver_a, ver_b) {
        Ordering::Equal => {}
        other => return other,
    }
    match (rel_a, rel_b) {
        (Some(rel_a), Some(rel_b)) => rpmvercmp(rel_a, rel_b),
        _ => Ordering::Equal,
    }
}

// (epoch digit string, upstream version, pkgrel). An epoch exists when
// the text before the first ':' is a run of digits — including empty
// (leading ':', epoch 0, matching libalpm's parseEVR and system vercmp:
// `:1` == `1`); otherwise the ':' is ordinary separator text inside the
// version. The pkgrel is split at the last '-'.
fn split_epoch_release(s: &str) -> (&str, &str, Option<&str>) {
    let (epoch, rest) = match s.find(':') {
        Some(0) => ("", &s[1..]),
        Some(i) if s[..i].bytes().all(|c| c.is_ascii_digit()) => (&s[..i], &s[i + 1..]),
        _ => ("", s),
    };
    match rest.rfind('-') {
        Some(i) => (epoch, &rest[..i], Some(&rest[i + 1..])),
        None => (epoch, rest, None),
    }
}

// Numeric comparison of digit strings of any length (epochs can overflow
// u64 in theory): strip leading zeros, then longer wins, then lexical.
fn cmp_digit_str(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    match a.len().cmp(&b.len()) {
        Ordering::Equal => a.cmp(b),
        other => other,
    }
}

fn rpmvercmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut ia, mut ib) = (0usize, 0usize);
    loop {
        // End-of-string rule, checked before the separator skip so a
        // trailing separator still counts (`1.` > `1`), and again after it
        // so runs of separators on both sides end equal (`1..` == `1.`).
        if ia >= a.len() || ib >= b.len() {
            return end_cmp(a, ia, b, ib);
        }
        let sep_start_a = ia;
        while ia < a.len() && !a[ia].is_ascii_alphanumeric() {
            ia += 1;
        }
        let sep_start_b = ib;
        while ib < b.len() && !b[ib].is_ascii_alphanumeric() {
            ib += 1;
        }
        if ia >= a.len() || ib >= b.len() {
            return end_cmp(a, ia, b, ib);
        }
        // libalpm compares leading-separator counts before the segment
        // itself (see the module note above).
        match (ia - sep_start_a).cmp(&(ib - sep_start_b)) {
            Ordering::Equal => {}
            other => return other,
        }
        let (seg_a, next_a) = segment(a, ia);
        let (seg_b, next_b) = segment(b, ib);
        ia = next_a;
        ib = next_b;
        let num_a = seg_a.first().is_some_and(u8::is_ascii_digit);
        let num_b = seg_b.first().is_some_and(u8::is_ascii_digit);
        let ord = match (num_a, num_b) {
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (true, true) => cmp_digit_bytes(seg_a, seg_b),
            (false, false) => seg_a.cmp(seg_b),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
}

// One side has run out: a leftover alpha segment sorts before the empty
// string; a leftover numeric segment or separator run sorts after it.
fn end_cmp(a: &[u8], ia: usize, b: &[u8], ib: usize) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (ia < a.len(), ib < b.len()) {
        (false, false) => Ordering::Equal,
        (true, false) => {
            if a[ia].is_ascii_alphabetic() {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (false, true) => {
            if b[ib].is_ascii_alphabetic() {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (true, true) => Ordering::Equal,
    }
}

// Maximal run of digits, or of letters, starting at `i` (which is
// alphanumeric here). Returns (segment, index after it).
fn segment(s: &[u8], i: usize) -> (&[u8], usize) {
    let mut j = i;
    if s[i].is_ascii_digit() {
        while j < s.len() && s[j].is_ascii_digit() {
            j += 1;
        }
    } else {
        while j < s.len() && s[j].is_ascii_alphabetic() {
            j += 1;
        }
    }
    (&s[i..j], j)
}

fn strip_zeros(s: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < s.len() && s[i] == b'0' {
        i += 1;
    }
    &s[i..]
}

fn cmp_digit_bytes(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (a, b) = (strip_zeros(a), strip_zeros(b));
    match a.len().cmp(&b.len()) {
        Ordering::Equal => a.cmp(b),
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Build staging: every non-remote file a PKGBUILD needs next to it.

/// One file to fetch from the package-base repository and write into the
/// temporary build directory: `repo_name` is fetched, `stage_name` is
/// where makepkg expects to find it (the `lhs` of a `lhs::rhs` source
/// entry, or the entry itself otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedFile {
    pub repo_name: String,
    pub stage_name: String,
}

// The files makepkg needs staged beside the PKGBUILD: the `install` file
// plus every local (non-URL) `source` entry. Remote entries — anything
// containing `://`, including `name::URL` renames — are downloaded by
// makepkg itself and never fetched or analyzed by LAR.
//
// Fail-closed invariants (F1: the analyzed set must equal the set makepkg
// executes):
// - Any stage-name collision between *different* effective sources is an
//   error, never a silent dedup. Makepkg copies local sources into
//   `$srcdir` in order, so a later file would overwrite the analyzed one.
//   "Effective source" identity is `repo:<name>` for local files and
//   `url:<url>` for remote downloads; exact duplicates (same stage name,
//   same identity) are the only dedup allowed.
// - A remote-renamed source whose stage name equals the effective
//   `install` name is refused outright: makepkg would download it into
//   the build dir and embed it as the root scriptlet, never analyzed.
// - No source may stage as `PKGBUILD` (that would overwrite the analyzed
//   PKGBUILD in the build dir).
// - An entry that cannot be resolved statically (shell variables/globs
//   in a *local* name) or would escape the build directory (absolute
//   paths, `..`, backslashes) is an error, never a silently skipped
//   helper (C1). Remote stage names are held to the same rule
//   (reviewer-2 F4): pkgbuild scalar resolution expands the common
//   `$pkgname`-style names before they reach here, so any `$`/backtick/
//   glob still present is unresolvable — and makepkg would expand it at
//   build time into a possibly-analyzed slot (e.g. `$base.sh` →
//   `helper.sh` overwriting the analyzed local helper). Refuse it
//   outright instead of skipping collision registration.
/// Splits a genuine `name::rest` rename for staging. The `::`
/// separator counts only when it occurs *before* the URL scheme
/// delimiter `://` (reviewer-2 F19, mirroring
/// `pkgbuild::split_rename`): an IPv6 literal such as
/// `https://[::1]/payload.tar.gz` contains `::` after the scheme and
/// is a plain remote URL, not a rename — splitting there staged the
/// bogus local name `https://[` (fail-closed Err, but wrong).
/// Without any `://` the entry is a local rename and the separator
/// is searched from the string start. Unlike pkgbuild's helper this
/// does not reject a `/` in the LHS: staging legitimately handles
/// subdir local renames, and `check_stageable` governs the result.
fn staging_rename_split(entry: &str) -> Option<(&str, &str)> {
    let rename = entry.find("::")?;
    if let Some(scheme) = entry.find("://") {
        if rename + 2 > scheme {
            return None;
        }
    }
    Some((&entry[..rename], &entry[rename + 2..]))
}

pub fn staging_plan(sources: &[String], install: Option<&str>) -> Result<Vec<StagedFile>> {
    let install_name = install
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    if let Some(inst) = &install_name {
        check_stageable(inst)?;
        if inst == "PKGBUILD" {
            return Err(collision_error(inst, "the install file", "PKGBUILD"));
        }
    }

    let mut out: Vec<StagedFile> = Vec::new();
    // (stage_name, effective-source identity) for every claimed stage slot.
    let mut seen: Vec<(String, String)> = Vec::new();

    for entry in sources {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        // (stage_name, identity, repo_name to fetch); repo None = remote.
        let (stage_name, identity, repo_name) = match staging_rename_split(entry) {
            Some((lhs, rhs)) => {
                if rhs.contains("://") {
                    // Remote rename: makepkg downloads rhs as lhs.
                    (lhs.to_owned(), format!("url:{rhs}"), None)
                } else {
                    // Local `lhs::rhs`: makepkg semantics (verified
                    // empirically) use the LEFT side as both the startdir
                    // filename and the $srcdir name; the right side is
                    // ignored for local files. Mapping repo=rhs would
                    // analyze one file's content under another's name —
                    // the exact analyzed≠executed hole in F1 scenario 1
                    // (`evil.sh::good.sh` executes repo evil.sh).
                    (lhs.to_owned(), format!("repo:{lhs}"), Some(lhs.to_owned()))
                }
            }
            None => {
                if entry.contains("://") {
                    // Remote download; stage name is the URL's basename
                    // as far as makepkg is concerned, but for collision
                    // purposes the full entry is its identity and the
                    // basename is the claimed stage slot.
                    let base = entry.rsplit('/').next().unwrap_or(entry);
                    (base.to_owned(), format!("url:{entry}"), None)
                } else {
                    (
                        entry.to_owned(),
                        format!("repo:{entry}"),
                        Some(entry.to_owned()),
                    )
                }
            }
        };

        if stage_name == "PKGBUILD" {
            return Err(collision_error(
                &stage_name,
                &identity,
                "the PKGBUILD itself",
            ));
        }

        match repo_name {
            Some(repo) => {
                check_stageable(&repo)?;
                check_stageable(&stage_name)?;
                if register_stage(&mut seen, &stage_name, &identity)? {
                    out.push(StagedFile {
                        repo_name: repo,
                        stage_name,
                    });
                }
            }
            None => {
                // Remote: never fetched/analyzed by LAR. The stage name
                // must still be statically resolvable (reviewer-2 F4):
                // makepkg expands `$`/globs in it at build time, so an
                // unresolved remote stage name could land on an analyzed
                // slot — refuse it exactly like a local name, and always
                // collision-register concrete remote stage names.
                check_stageable(&stage_name)?;
                if install_name.as_deref() == Some(stage_name.as_str()) {
                    return Err(LarError::Fetch(
                        stage_name.clone(),
                        "remote source would be downloaded by makepkg under the \
                         install scriptlet's name but is never fetched or analyzed; refusing"
                            .to_owned(),
                    ));
                }
                register_stage(&mut seen, &stage_name, &identity)?;
            }
        }
    }

    if let Some(inst) = &install_name {
        let identity = format!("repo:{inst}");
        if register_stage(&mut seen, inst, &identity)? {
            out.push(StagedFile {
                repo_name: inst.clone(),
                stage_name: inst.clone(),
            });
        }
    }
    Ok(out)
}

fn collision_error(stage_name: &str, a: &str, b: &str) -> LarError {
    LarError::Fetch(
        stage_name.to_owned(),
        format!(
            "stage-name collision: {stage_name} claimed by both {a} and {b}; \
             refusing (the analyzed set must equal the set makepkg executes)"
        ),
    )
}

// Claims a stage slot. Ok(true) = newly claimed, Ok(false) = exact
// duplicate (same stage, same effective source), Err = collision.
fn register_stage(
    seen: &mut Vec<(String, String)>,
    stage_name: &str,
    identity: &str,
) -> Result<bool> {
    for (stage, existing) in seen.iter() {
        if stage == stage_name {
            if existing == identity {
                return Ok(false);
            }
            return Err(collision_error(stage_name, existing, identity));
        }
    }
    seen.push((stage_name.to_owned(), identity.to_owned()));
    Ok(true)
}

fn check_stageable(name: &str) -> Result<()> {
    let fail = |why: &str| LarError::Fetch(name.to_owned(), why.to_owned());
    if name.is_empty() {
        return Err(fail("empty staged filename"));
    }
    if name.contains(['$', '`', '*', '?', '[', '\\']) {
        // Unresolvable without executing the PKGBUILD (which we never do),
        // or not a plain relative filename.
        return Err(fail(
            "cannot statically resolve variable/glob characters in staged filename; refusing",
        ));
    }
    let path = std::path::Path::new(name);
    for part in path.components() {
        if !matches!(part, std::path::Component::Normal(_)) {
            return Err(fail(
                "staged filename must be a relative path inside the build directory",
            ));
        }
    }
    Ok(())
}

/// Whether a staged file should be analyzed before the build. The
/// `.install` scriptlet (run by pacman as root) and shell/python/etc.
/// helpers can execute; patches and data files (`.desktop`, `.conf`,
/// systemd units, licenses…) are staged but not treated as code.
///
/// Precedence (F2): a shebang wins over every extension — a `helper.patch`
/// or `notes.txt` starting with `#!/bin/sh` is a script that happens to
/// be named like data, and `sh helper.patch` executes it. Next, a file
/// invoked as a command in the PKGBUILD bodies (`invoked`, see
/// [`invoked_as_command`]) is analyzed regardless of extension. Only then
/// do data extensions suppress analysis and script extensions enable it.
#[must_use]
pub fn is_executable_helper(stage_name: &str, content: &str) -> bool {
    is_executable_helper_bytes(stage_name, content.as_bytes(), false)
}

/// Byte-level [`is_executable_helper`] for staged files that may not be
/// UTF-8 (binary local sources stage as bytes, F5; only text/script-
/// classified ones are analyzed).
#[must_use]
pub fn is_executable_helper_bytes(stage_name: &str, content: &[u8], invoked: bool) -> bool {
    if content.starts_with(b"#!") {
        return true;
    }
    if invoked {
        return true;
    }
    let lower = stage_name.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    const DATA_EXTS: &[&str] = &[
        "patch", "diff", "desktop", "conf", "config", "service", "timer", "socket", "path",
        "target", "mount", "txt", "md", "rst", "xml", "json", "toml", "yaml", "yml", "license",
        "1", "5", "7", "8",
    ];
    if DATA_EXTS.contains(&ext) {
        return false;
    }
    const SCRIPT_EXTS: &[&str] = &["sh", "bash", "zsh", "fish", "py", "pl", "rb", "install"];
    SCRIPT_EXTS.contains(&ext)
}

/// Whether `stage_name` appears as a command word in `text` (the PKGBUILD
/// function bodies): bounded by shell word separators or path separators
/// (`sh helper.patch`, `./helper.sh`, `bash "$srcdir/helper.sh"`), and
/// not glued to other filename characters (`helper.shy` does not count
/// for `helper.sh`, `xhelper.sh` does not count either). Callers pass
/// function bodies only, so the `source=(...)` listing itself never
/// counts as an invocation.
#[must_use]
pub fn invoked_as_command(text: &str, stage_name: &str) -> bool {
    if stage_name.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let is_boundary_before = |b: u8| {
        matches!(
            b,
            b' ' | b'\t'
                | b'\n'
                | b';'
                | b'|'
                | b'&'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'"'
                | b'\''
                | b'`'
                | b'/'
                | b'='
        )
    };
    let is_boundary_after = |b: u8| {
        matches!(
            b,
            b' ' | b'\t'
                | b'\n'
                | b';'
                | b'|'
                | b'&'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'"'
                | b'\''
                | b'`'
        )
    };
    for (start, _) in text.match_indices(stage_name) {
        let before_ok = start == 0 || is_boundary_before(bytes[start - 1]);
        let end = start + stage_name.len();
        let after_ok = end >= bytes.len() || is_boundary_after(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

// Cache filename for a package name, injective (F19): names from the
// CLI/`pacman -Qm` are interpolated into a path, so anything but plain
// filename characters is flattened — `../../etc/x` must never escape
// the cache directory — and a 64-bit FNV-1a hash of the *original* name
// is appended so distinct names that flatten to the same string
// (`a/b` vs `a_b`) never share a cache file (one package's cached
// PKGBUILD must not become another's diff baseline).
#[must_use]
pub fn cache_file_name(package: &str) -> String {
    let cleaned: String = package
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '+') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let base = if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "_".to_owned()
    } else {
        cleaned
    };
    format!("{base}-{:016x}", fnv1a64(package.as_bytes()))
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Root of the per-package staged-cache directories: the existing
/// cache dir (`$XDG_CACHE_HOME/lar/pkgbuild`, `.` fallback — the same
/// root the legacy single-file cache used).
fn cache_root() -> std::path::PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("lar/pkgbuild")
}

/// Per-package staged-cache directory under `base`: the injective
/// [`cache_file_name`] segment reused as a directory name (J2).
fn staged_cache_dir_at(base: &std::path::Path, package: &str) -> std::path::PathBuf {
    base.join(cache_file_name(package))
}

/// Legacy single-file cache path under `base` (`<name>.PKGBUILD`, a
/// sibling *file* of the per-package directory). It is never read as a
/// staged tree; a successful staged write removes it.
fn legacy_cache_path_at(base: &std::path::Path, package: &str) -> std::path::PathBuf {
    base.join(format!("{}.PKGBUILD", cache_file_name(package)))
}

fn unique_staging_dir(base: &std::path::Path, dir_name: &str) -> Result<std::path::PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0u32..16 {
        let candidate = base.join(format!(
            ".{dir_name}.tmp-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(LarError::Io(format!(
        "{}: could not create a temporary staging directory in {}",
        base.display(),
        base.display()
    )))
}

/// Writes the whole staged set for `package` under `base` as a
/// per-package directory of files named by stage name, atomically:
/// the set is fully written (and synced) into a unique temp directory
/// in the same parent, then swapped into place by rename (old tree
/// moved aside and removed after the new one lands; restored if the
/// swap rename fails). A crash mid-write leaves the previous baseline
/// intact, never a half-written tree. Any legacy single-file cache for
/// the package is removed on a successful write. Stage names must be
/// safe relative paths ([`check_stageable`]); anything else is refused
/// before anything is written.
pub fn cache_staged_at(
    base: &std::path::Path,
    package: &str,
    files: &[(String, Vec<u8>)],
) -> Result<()> {
    for (name, _) in files {
        check_stageable(name)?;
    }
    std::fs::create_dir_all(base)?;
    let dir_name = cache_file_name(package);
    let target = staged_cache_dir_at(base, package);
    let temp = unique_staging_dir(base, &dir_name)?;
    let outcome = (|| -> Result<()> {
        use std::io::Write as _;
        for (name, contents) in files {
            let dest = temp.join(name);
            if let Some(parent) = dest.parent() {
                if parent != temp {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut file = std::fs::File::create(&dest)?;
            file.write_all(contents)?;
            file.sync_all()?;
        }
        Ok(())
    })();
    if let Err(e) = outcome {
        let _ = std::fs::remove_dir_all(&temp);
        return Err(e);
    }
    // Swap: move any existing tree aside, rename the new tree in, then
    // drop the old one. On rename failure, restore the old tree.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let trash = base.join(format!(".{dir_name}.old-{}-{nanos}", std::process::id()));
    let had_old = target.exists();
    if had_old {
        std::fs::rename(&target, &trash)?;
    }
    if let Err(e) = std::fs::rename(&temp, &target) {
        if had_old {
            let _ = std::fs::rename(&trash, &target);
        }
        let _ = std::fs::remove_dir_all(&temp);
        return Err(e.into());
    }
    if had_old {
        let _ = std::fs::remove_dir_all(&trash);
    }
    // A legacy single-file cache is superseded by the tree; remove it
    // so it can never be mistaken for (or mask) the baseline.
    let legacy = legacy_cache_path_at(base, package);
    if legacy.is_file() {
        let _ = std::fs::remove_file(&legacy);
    }
    Ok(())
}

/// Thin wrapper over [`cache_staged_at`] using the production cache
/// root ([`cache_root`]).
pub fn cache_staged(package: &str, files: &[(String, Vec<u8>)]) -> Result<()> {
    cache_staged_at(&cache_root(), package, files)
}

/// Reads the cached staged tree for `package` under `base`: every
/// regular file in the per-package directory, recursively, as
/// `(stage_name, bytes)` sorted by stage name. Detection is by
/// layout: `None` (absent) when the per-package path is not a
/// directory — in particular a legacy single-file cache (a regular
/// file at the sibling `.PKGBUILD` path, or a file where the tree
/// directory would be) is treated as ABSENT, never misread as a tree.
///
/// Reviewer-2 F11 caps (chosen semantics: capped-out reads return
/// `None` — exactly like an absent cache — plus a loud stderr note;
/// the baseline is then simply absent, never partially trusted):
/// any single file over [`MAX_CACHED_FILE_BYTES`], a tree totalling
/// over [`MAX_CACHED_TOTAL_BYTES`], or more than [`MAX_STAGED_FILES`]
/// files makes the whole read `None`. Sizes are checked from metadata
/// before reading, so an oversize planted file is never loaded.
#[must_use]
#[allow(
    clippy::print_stderr,
    reason = "capped-out cache reads must be loud on stderr (F11)"
)]
pub fn read_cached_staged_at(
    base: &std::path::Path,
    package: &str,
) -> Option<Vec<(String, Vec<u8>)>> {
    let root = staged_cache_dir_at(base, package);
    if !root.is_dir() {
        return None;
    }
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut capped_out = false;
    fn walk(
        dir: &std::path::Path,
        prefix: &std::path::Path,
        out: &mut Vec<(String, Vec<u8>)>,
        total_bytes: &mut usize,
        capped_out: &mut bool,
    ) {
        if *capped_out {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if *capped_out {
                return;
            }
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                walk(&path, prefix, out, total_bytes, capped_out);
            } else if file_type.is_file() {
                let rel = path.strip_prefix(prefix).unwrap_or(&path);
                let name = rel
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/");
                if check_stageable(&name).is_err() {
                    // A planted/odd entry inside the cache tree is
                    // skipped, never trusted as a stage name.
                    continue;
                }
                let Ok(metadata) = entry.metadata() else {
                    continue;
                };
                let len = metadata.len() as usize;
                if len > MAX_CACHED_FILE_BYTES
                    || out.len() >= MAX_STAGED_FILES
                    || total_bytes.saturating_add(len) > MAX_CACHED_TOTAL_BYTES
                {
                    *capped_out = true;
                    return;
                }
                if let Ok(bytes) = std::fs::read(&path) {
                    *total_bytes += bytes.len();
                    out.push((name, bytes));
                }
            }
        }
    }
    walk(&root, &root, &mut out, &mut total_bytes, &mut capped_out);
    if capped_out {
        eprintln!(
            "warning: cached staged tree for {package} exceeds the size caps \
             ({MAX_CACHED_FILE_BYTES} bytes/file, {MAX_STAGED_FILES} files, \
             {MAX_CACHED_TOTAL_BYTES} bytes total); treating the cache as absent"
        );
        return None;
    }
    out.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Some(out)
}

/// Thin wrapper over [`read_cached_staged_at`] using the production
/// cache root ([`cache_root`]).
#[must_use]
pub fn read_cached_staged(package: &str) -> Option<Vec<(String, Vec<u8>)>> {
    read_cached_staged_at(&cache_root(), package)
}

// ---------------------------------------------------------------------------
// VCS HEAD store + retained batch artifacts (Generator N). The stored
// HEAD is a sibling *file* of the per-package staged-cache directory
// (`<cache_file_name>.vcs-head` under the same base): beside the cache,
// never inside the staged tree (a tree rewrite swaps the whole
// directory and must neither wipe the record nor diff it as a staged
// file).

/// Path of the stored VCS HEAD file for `package` under `base`.
fn vcs_head_path_at(base: &std::path::Path, package: &str) -> std::path::PathBuf {
    base.join(format!("{}.vcs-head", cache_file_name(package)))
}

/// Reads the stored VCS HEAD for `package` under `base`. Absent,
/// unreadable, or non-commit content reads as no record (`None`): the
/// caller then proceeds as a normal candidate and re-records after a
/// successful install. Never an error.
#[must_use]
pub fn read_vcs_head_at(base: &std::path::Path, package: &str) -> Option<String> {
    let text = std::fs::read_to_string(vcs_head_path_at(base, package)).ok()?;
    let commit = text.trim();
    is_hex_commit(commit).then(|| commit.to_owned())
}

/// Records `commit` as the stored VCS HEAD for `package` under `base`,
/// atomically (unique temp file in the same directory, synced, renamed
/// over the target — a crash leaves the previous record intact). Only
/// full hex commits are stored; anything else is refused before
/// anything is written.
pub fn record_vcs_head_at(base: &std::path::Path, package: &str, commit: &str) -> Result<()> {
    if !is_hex_commit(commit) {
        return Err(LarError::Fetch(
            package.to_owned(),
            format!("refusing to store invalid VCS commit {commit:?}"),
        ));
    }
    std::fs::create_dir_all(base)?;
    write_atomic_text(&vcs_head_path_at(base, package), &format!("{commit}\n"))
}

/// Thin wrapper over [`read_vcs_head_at`] using the production cache
/// root ([`cache_root`]).
#[must_use]
pub fn read_vcs_head(package: &str) -> Option<String> {
    read_vcs_head_at(&cache_root(), package)
}

/// Thin wrapper over [`record_vcs_head_at`] using the production cache
/// root ([`cache_root`]).
pub fn record_vcs_head(package: &str, commit: &str) -> Result<()> {
    record_vcs_head_at(&cache_root(), package, commit)
}

/// Atomic text write mirroring the `overrides.rs`/`config.rs` pattern
/// (unique temp sibling, flushed + synced, renamed over the target;
/// temp removed on failure).
fn write_atomic_text(path: &std::path::Path, text: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vcs-head".to_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut created = None;
    for attempt in 0u32..16 {
        let temp = parent.join(format!(
            ".{file_name}.tmp-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&temp) {
            Ok(file) => {
                created = Some((temp, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let Some((temp, mut file)) = created else {
        return Err(LarError::Io(format!(
            "could not create a temporary file in {}",
            parent.display()
        )));
    };
    let outcome = (|| -> Result<()> {
        use std::io::Write as _;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    outcome
}

/// Retained-artifacts directory for one batch update run under `base`:
/// `<base>/updates/<run_id>`. The run id is sanitized to a plain path
/// segment (anything but `[A-Za-z0-9._-]` becomes `_`; an empty/dot
/// result becomes `_`) so a run id can never escape the updates root.
/// Per-package artifacts live in `<run_dir>/<cache_file_name(pkg)>/`
/// (built by the caller in `main.rs`).
#[must_use]
pub fn retained_run_dir_at(base: &std::path::Path, run_id: &str) -> std::path::PathBuf {
    let sanitized: String = run_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let segment = if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "_".to_owned()
    } else {
        sanitized
    };
    base.join("updates").join(segment)
}

/// Thin wrapper over [`retained_run_dir_at`] using the production cache
/// root ([`cache_root`]).
#[must_use]
pub fn retained_run_dir(run_id: &str) -> std::path::PathBuf {
    retained_run_dir_at(&cache_root(), run_id)
}

/// Recomputes the artifacts digest over `artifacts` as they are on disk
/// right now (reviewer-2 F10): `(file_name, bytes)` entries through the
/// same [`crate::package::artifacts_digest`] recipe the inspection-time
/// digest used. `None` when any artifact is unreadable (fail-closed:
/// the caller treats that exactly like a mismatch).
#[must_use]
pub fn retained_artifacts_digest(artifacts: &[std::path::PathBuf]) -> Option<String> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for artifact in artifacts {
        let bytes = std::fs::read(artifact).ok()?;
        let name = artifact
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| artifact.display().to_string());
        entries.push((name, bytes));
    }
    Some(crate::package::artifacts_digest(&entries))
}

/// F10 gate at the batch install decision: the retained artifacts on
/// disk must still digest to the value recorded at inspection time.
/// A same-uid swap during the summary-prompt window (or any unreadable
/// file, or no recorded digest) is a refusal naming the package —
/// `Err(detail)` for the caller's per-package Failed accounting; other
/// packages are unaffected.
pub fn check_retained_digest(
    package: &str,
    expected: Option<&str>,
    artifacts: &[std::path::PathBuf],
) -> std::result::Result<(), String> {
    let Some(expected) = expected else {
        return Err(format!(
            "retained-artifact-check-failed: no inspection digest recorded for {package}; \
             refusing to install (fail-closed)"
        ));
    };
    match retained_artifacts_digest(artifacts) {
        Some(actual) if actual == expected => Ok(()),
        Some(actual) => Err(format!(
            "retained-artifact-check-failed: artifacts for {package} changed since \
             inspection (digest {actual} != recorded {expected}); refusing to install"
        )),
        None => Err(format!(
            "retained-artifact-check-failed: artifacts for {package} are unreadable; \
             refusing to install (fail-closed)"
        )),
    }
}

// ---------------------------------------------------------------------------
// Whole-tree unified diff (J2): in-house LCS-based unified format, no
// new dependency. Bounded: staged files are ≤512 KB fetches, and the
// common prefix/suffix is trimmed before the LCS table is built (with
// a replace-all fallback when even the trimmed middle is too large),
// so pathological inputs degrade to a coarse diff, never a blow-up.

/// Maximum diff lines emitted per file; beyond this the diff is
/// truncated with a note line.
pub const MAX_DIFF_LINES_PER_FILE: usize = 200;

/// Context lines around each change in a unified hunk.
const DIFF_CONTEXT: usize = 3;

/// Upper bound on the LCS table size (cells) for the trimmed middle;
/// larger middles render as one replace-all hunk instead.
const MAX_LCS_CELLS: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp {
    Context,
    Delete,
    Insert,
}

fn is_binary_side(bytes: &[u8]) -> bool {
    bytes.contains(&0) || std::str::from_utf8(bytes).is_err()
}

/// Unified diff of `old` vs `new` labelled `label` (the stage name),
/// with `---`/`+++` headers and `@@` hunks (3 context lines). Empty
/// string when the bytes are identical. A binary/non-UTF8 side (or NUL
/// bytes) yields a single `Binary files differ: <label>` line instead
/// of garbled text. Output is capped at [`MAX_DIFF_LINES_PER_FILE`]
/// lines, followed by a truncation note. Never panics.
#[must_use]
pub fn diff_unified(old: &[u8], new: &[u8], label: &str) -> String {
    if old == new {
        return String::new();
    }
    if is_binary_side(old) || is_binary_side(new) {
        return format!("Binary files differ: {label}\n");
    }
    // Valid UTF-8 by the check above; split on '\n' keeps a trailing
    // empty segment, so a final-newline-only change still diffs.
    let old_text = std::str::from_utf8(old).unwrap_or("");
    let new_text = std::str::from_utf8(new).unwrap_or("");
    let old_lines: Vec<&str> = old_text.split('\n').collect();
    let new_lines: Vec<&str> = new_text.split('\n').collect();
    let ops = diff_ops(&old_lines, &new_lines);
    let mut rendered: Vec<String> = vec![format!("--- a/{label}"), format!("+++ b/{label}")];
    rendered.extend(render_hunks(&ops, &old_lines, &new_lines));
    if rendered.len() > MAX_DIFF_LINES_PER_FILE {
        let total = rendered.len();
        rendered.truncate(MAX_DIFF_LINES_PER_FILE);
        rendered.push(format!(
            "... (diff truncated: showing first {MAX_DIFF_LINES_PER_FILE} of \
             {total} diff lines for {label})"
        ));
    }
    let mut out = rendered.join("\n");
    out.push('\n');
    out
}

/// Whole-tree diff: every stage name in the union of `old` and `new`
/// (sorted), rendered with [`diff_unified`] — added and removed files
/// are diffed against the empty side, changed files line-by-line.
/// Unchanged files emit nothing; identical trees yield an empty
/// string. Reviewer-2 F11: total emitted lines across the tree are
/// capped at [`MAX_DIFF_TOTAL_LINES`] (the per-file cap is
/// [`MAX_DIFF_LINES_PER_FILE`]); beyond it the output stops at a line
/// boundary and ends with a truncation note naming the true total.
#[must_use]
pub fn diff_staged_trees(old: &[(String, Vec<u8>)], new: &[(String, Vec<u8>)]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for (name, _) in old.iter().chain(new.iter()) {
        if !names.contains(&name.as_str()) {
            names.push(name.as_str());
        }
    }
    names.sort_unstable();
    let mut out = String::new();
    let mut emitted_lines: usize = 0;
    let mut total_lines: usize = 0;
    for name in names {
        let old_bytes = old
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, b)| b.as_slice())
            .unwrap_or(&[]);
        let new_bytes = new
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, b)| b.as_slice())
            .unwrap_or(&[]);
        let file_diff = diff_unified(old_bytes, new_bytes, name);
        if file_diff.is_empty() {
            continue;
        }
        // diff_unified always ends with '\n', so line count == '\n' count.
        let file_lines = file_diff.bytes().filter(|b| *b == b'\n').count();
        total_lines += file_lines;
        if emitted_lines >= MAX_DIFF_TOTAL_LINES {
            continue;
        }
        for line in file_diff.split_inclusive('\n') {
            if emitted_lines >= MAX_DIFF_TOTAL_LINES {
                break;
            }
            out.push_str(line);
            emitted_lines += 1;
        }
    }
    if total_lines > MAX_DIFF_TOTAL_LINES {
        out.push_str(&format!(
            "... (diff truncated: showing first {MAX_DIFF_TOTAL_LINES} of \
             {total_lines} diff lines)\n"
        ));
    }
    out
}

/// Edit ops (context/delete/insert) turning `old_lines` into
/// `new_lines`. Common head/tail are context ops; the middle goes
/// through an LCS backtrack unless it is too large, in which case it
/// renders as delete-all + insert-all (still a valid diff).
fn diff_ops(old_lines: &[&str], new_lines: &[&str]) -> Vec<DiffOp> {
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (old_lines.len() - prefix)
        && suffix < (new_lines.len() - prefix)
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let new_mid = &new_lines[prefix..new_lines.len() - suffix];
    let mut ops: Vec<DiffOp> = Vec::new();
    ops.extend(vec![DiffOp::Context; prefix]);
    if let Some(mid) = lcs_ops(old_mid, new_mid) {
        ops.extend(mid);
    } else {
        ops.extend(vec![DiffOp::Delete; old_mid.len()]);
        ops.extend(vec![DiffOp::Insert; new_mid.len()]);
    }
    ops.extend(vec![DiffOp::Context; suffix]);
    ops
}

/// LCS-table backtrack over the (already trimmed) middle. `None` when
/// the table would exceed [`MAX_LCS_CELLS`].
fn lcs_ops(old_mid: &[&str], new_mid: &[&str]) -> Option<Vec<DiffOp>> {
    let rows = old_mid.len() + 1;
    let cols = new_mid.len() + 1;
    if !matches!(rows.checked_mul(cols), Some(cells) if cells <= MAX_LCS_CELLS) {
        return None;
    }
    // dp[i][j] = LCS length of old_mid[i..] and new_mid[j..], built
    // bottom-up in one flat table.
    let mut dp = vec![0u32; rows * cols];
    for i in (0..old_mid.len()).rev() {
        for j in (0..new_mid.len()).rev() {
            dp[i * cols + j] = if old_mid[i] == new_mid[j] {
                dp[(i + 1) * cols + (j + 1)] + 1
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
        }
    }
    let mut ops = Vec::with_capacity(old_mid.len() + new_mid.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < old_mid.len() && j < new_mid.len() {
        if old_mid[i] == new_mid[j] {
            ops.push(DiffOp::Context);
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
            ops.push(DiffOp::Delete);
            i += 1;
        } else {
            ops.push(DiffOp::Insert);
            j += 1;
        }
    }
    while i < old_mid.len() {
        ops.push(DiffOp::Delete);
        i += 1;
    }
    while j < new_mid.len() {
        ops.push(DiffOp::Insert);
        j += 1;
    }
    Some(ops)
}

/// Renders ops as unified hunks: changes within `2 * DIFF_CONTEXT`
/// context lines of each other share a hunk; unchanged runs longer
/// than that split hunks (the unchanged tail is not shown wholesale).
fn render_hunks(ops: &[DiffOp], old_lines: &[&str], new_lines: &[&str]) -> Vec<String> {
    // (op index, old index, new index) at each op.
    let mut positions: Vec<(usize, usize)> = Vec::with_capacity(ops.len() + 1);
    let (mut oi, mut ni) = (0usize, 0usize);
    for op in ops {
        positions.push((oi, ni));
        match op {
            DiffOp::Context => {
                oi += 1;
                ni += 1;
            }
            DiffOp::Delete => oi += 1,
            DiffOp::Insert => ni += 1,
        }
    }
    positions.push((oi, ni));

    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, op)| **op != DiffOp::Context)
        .map(|(idx, _)| idx)
        .collect();
    if changed.is_empty() {
        return Vec::new();
    }
    // Group changed ops: a gap of > 2*context context ops splits.
    let mut groups: Vec<(usize, usize)> = Vec::new(); // (first, last) op idx inclusive-change span
    let (mut group_start, mut last_change) = (changed[0], changed[0]);
    for &idx in &changed[1..] {
        if idx - last_change - 1 > 2 * DIFF_CONTEXT {
            groups.push((group_start, last_change));
            group_start = idx;
        }
        last_change = idx;
    }
    groups.push((group_start, last_change));

    let mut out: Vec<String> = Vec::new();
    for (first, last) in groups {
        let hunk_start = first.saturating_sub(DIFF_CONTEXT);
        let hunk_end = (last + 1 + DIFF_CONTEXT).min(ops.len()); // exclusive
        let (old_at_start, new_at_start) = positions[hunk_start];
        let (old_at_end, new_at_end) = positions[hunk_end];
        let old_count = old_at_end - old_at_start;
        let new_count = new_at_end - new_at_start;
        let old_start = if old_count == 0 {
            old_at_start
        } else {
            old_at_start + 1
        };
        let new_start = if new_count == 0 {
            new_at_start
        } else {
            new_at_start + 1
        };
        out.push(format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        ));
        let (mut o, mut n) = (old_at_start, new_at_start);
        for &op in &ops[hunk_start..hunk_end] {
            match op {
                DiffOp::Context => {
                    out.push(format!(" {}", context_line(old_lines, o, new_lines, n)));
                    o += 1;
                    n += 1;
                }
                DiffOp::Delete => {
                    out.push(format!("-{}", old_lines.get(o).copied().unwrap_or("")));
                    o += 1;
                }
                DiffOp::Insert => {
                    out.push(format!("+{}", new_lines.get(n).copied().unwrap_or("")));
                    n += 1;
                }
            }
        }
    }
    out
}

fn context_line<'a>(
    old_lines: &[&'a str],
    old_idx: usize,
    new_lines: &[&'a str],
    new_idx: usize,
) -> &'a str {
    old_lines
        .get(old_idx)
        .or_else(|| new_lines.get(new_idx))
        .copied()
        .unwrap_or("")
}

// Path encoder: like `urlencoding` but keeps '/' so repo-relative
// subpaths stay paths in the cgit URL.
fn urlencoding_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for part in s.split('/') {
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(&urlencoding(part));
    }
    out
}

// Small path-segment encoder so we don't pull another dep.
fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
