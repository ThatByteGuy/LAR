// Runs makepkg. Structured argv only, no shell. Never as root.
use crate::error::{LarError, Result};
use crate::sandbox::Backend;
use std::path::{Path, PathBuf};

pub fn refuse_root() -> Result<()> {
    // SAFETY: geteuid takes no args, returns the uid. Cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return Err(LarError::Refused("do not run makepkg as root".to_owned()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// G2 two-phase build (blueprint §2.3, D2 adopted): phase 1 fetches and
// verifies sources (`--verifysource`, network on), phase 2 builds offline
// (bwrap `--unshare-net`; direct backend by convention). `-s` is gone from
// every argv: missing repo deps are a separate consented LAR step
// (`pacman -S --needed`, see `pacman.rs`) before any makepkg run.

/// Phase-1 makepkg arguments: download into `SRCDEST` and verify sums/PGP.
pub const VERIFYSOURCE_ARGS: &[&str] = &["--verifysource"];
/// Phase-2 / networked-build makepkg arguments.
pub const BUILD_ARGS: &[&str] = &["--noconfirm"];
/// Artifact-listing makepkg arguments.
pub const PACKAGELIST_ARGS: &[&str] = &["--packagelist"];

/// Exact §2.3 banner for a labelled NETWORKED build (the retry on a
/// `NeedsNetwork` offline failure, and the single build when
/// `build.offline=false`). Printed on stderr on accept, never silent.
#[must_use]
pub const fn networked_banner() -> &'static str {
    "WARNING: NETWORKED BUILD \u{2014} build code can reach the network \
     (environment is still scrubbed; filesystem containment as configured)"
}

/// Warning text for the direct backend's offline phase: there is no
/// netns to enforce it, so "offline" there is by convention only (the
/// UNSANDBOXED warning in `main.rs` carries the rest of the residual).
#[must_use]
pub const fn direct_offline_warning() -> &'static str {
    "WARNING: direct-backend offline build is by convention only \u{2014} \
     build code can still reach the network (no sandbox). \
     Set build.backend=bwrap for enforced offline isolation."
}

/// Pure direct-backend makepkg argv (program token excluded; the spawn
/// site resolves `pacman::tool_path("makepkg")`). No `-s`, ever.
#[must_use]
pub fn direct_makepkg_argv(args: &[&str]) -> Vec<String> {
    args.iter().map(ToString::to_string).collect()
}

/// Outcome of one makepkg phase, classified from captured output by exit
/// code + stderr shape (V0-S1/S5 logs pin the shapes). `Fetched` is a
/// successful phase 1, `OfflineBuilt` a successful offline phase 2, and
/// `Built` a successful networked build (retry or `build.offline=false`).
/// Failure variants carry the full captured output (already replayed to
/// the terminal by the runner) so callers can label without re-running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhaseOutcome {
    Fetched,
    OfflineBuilt,
    Built,
    NeedsNetwork(String),
    IntegrityFailed(String),
    DepsMissing(Vec<String>),
    Failed(String),
}

impl PhaseOutcome {
    /// Stable short label for logs and refusal messages.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Fetched => "fetched",
            Self::OfflineBuilt => "offline-built",
            Self::Built => "built",
            Self::NeedsNetwork(_) => "needs-network",
            Self::IntegrityFailed(_) => "integrity-failed",
            Self::DepsMissing(_) => "deps-missing",
            Self::Failed(_) => "failed",
        }
    }

    /// Captured output for the variants that carry it (`None` for
    /// successes and for `DepsMissing`, whose names are the payload).
    #[must_use]
    pub fn output(&self) -> Option<&str> {
        match self {
            Self::NeedsNetwork(out) | Self::IntegrityFailed(out) | Self::Failed(out) => Some(out),
            Self::Fetched | Self::OfflineBuilt | Self::Built | Self::DepsMissing(_) => None,
        }
    }
}

// Integrity shapes (V0-S5 sum-mismatch verbatim, plus PGP/signature-step
// failures from the same validity-check step). Checked first: integrity
// divergence is a hard stop even if the output also mentions a network.
const INTEGRITY_MARKERS: &[&str] = &[
    "did not pass the validity check",
    "one or more files did not pass",
    "validity check!",
    "failed to verify",
    "signature is unknown",
    "key could not be located",
    "checksums did not match",
    "checksum mismatch",
    // Reviewer-2 F7: PGP-signature failures from the same validity step
    // ("One or more PGP signatures did not validate!" / "BAD signature").
    "pgp signatures did not validate",
    "bad signature",
];

// Missing-deps shapes (V0-S5, with and without the old `-s` path).
const DEPS_MARKERS: &[&str] = &[
    "could not resolve all dependencies",
    "missing dependencies:",
];

// Network shapes (V0-S5 curl-under-netns verbatim first). Reviewer-2 F7
// narrowing: a marker alone is not enough — the failure must also be in a
// fetch context, i.e. some line (or the output as a whole) carries a
// fetch/tool token (`curl`, `wget`, `git`, `cargo`, `go`, `npm`, `pip`,
// `yarn`, `pnpm`). A compile/test failure that merely mentions e.g.
// "connection refused" then stays a plain failure instead of being
// offered a misleading labelled networked retry. Token matching is
// boundary-aware so `good`/`digit` do not count as `go`/`git`.
const NETWORK_MARKERS: &[&str] = &[
    "could not resolve host",
    "could not resolve hostname",
    "name or service not known",
    "temporary failure in name resolution",
    "no such host",
    "network is unreachable",
    "network unreachable",
    "connection refused",
    "connection timed out",
    "connection reset",
    "failed to connect",
    "could not connect",
    "curl: (",
    "unable to resolve host",
    "unable to access",
    "fatal: unable to access",
    "dial tcp",
    "tls handshake",
    "ssl connect error",
    "failed to download",
];

/// Fetch-tool tokens for the F7 network narrowing (see NETWORK_MARKERS).
const FETCH_TOKENS: &[&str] = &[
    "curl", "wget", "git", "cargo", "go", "npm", "pip", "yarn", "pnpm",
];

/// Whether `line` (already lowercased) contains `token` at a
/// non-alphanumeric boundary on both sides (start/end count).
fn contains_token(line: &str, token: &str) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0;
    while let Some(rel) = line[start..].find(token) {
        let at = start + rel;
        let before_ok = at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        let after = at + token.len();
        let after_ok = after >= bytes.len() || !bytes[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = at + 1;
    }
    false
}

/// F7 fetch-context network test on lowercased captured output: some
/// line carries both a network marker and a fetch-tool token, or the
/// output as a whole carries both (tool on one line, its network error
/// on the next — e.g. a `git clone` progress line followed by a fatal
/// DNS line). Pure.
fn is_network_failure(lower: &str) -> bool {
    let mut saw_marker = false;
    let mut saw_token = false;
    for line in lower.lines() {
        let line_marker = NETWORK_MARKERS.iter().any(|m| line.contains(m));
        let line_token = FETCH_TOKENS.iter().any(|t| contains_token(line, t));
        if line_marker && line_token {
            return true;
        }
        saw_marker |= line_marker;
        saw_token |= line_token;
    }
    saw_marker && saw_token
}

/// Dependency names from `==> Missing dependencies:` blocks (V0 shape:
/// `  -> <dep>` lines after the header). Pure; used by classification.
#[must_use]
pub fn parse_missing_deps_output(output: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut in_block = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.contains("Missing dependencies:") {
            in_block = true;
            continue;
        }
        if in_block {
            if let Some(dep) = trimmed.strip_prefix("->") {
                let dep = dep.trim().to_owned();
                if !dep.is_empty() && !out.contains(&dep) {
                    out.push(dep);
                }
            } else if !trimmed.is_empty() && !trimmed.starts_with("==>") {
                in_block = false;
            }
        }
    }
    out
}

/// Classifies a failed makepkg run by stderr/stdout shape (V0-S1/S5 exact
/// strings; exit codes 1 integrity / 4 build-failure / 8 deps are hints,
/// never the sole signal — network-in-build needs its curl/git/etc. line).
/// Precedence: integrity (hard stop) > deps-missing > network > other.
/// Pure: no filesystem, no spawning, no environment.
#[must_use]
pub fn classify_build_failure(output: &str, _exit_code: Option<i32>) -> PhaseOutcome {
    let lower = output.to_ascii_lowercase();
    if INTEGRITY_MARKERS.iter().any(|m| lower.contains(m)) {
        return PhaseOutcome::IntegrityFailed(output.to_owned());
    }
    if DEPS_MARKERS.iter().any(|m| lower.contains(m)) {
        return PhaseOutcome::DepsMissing(parse_missing_deps_output(output));
    }
    if is_network_failure(&lower) {
        return PhaseOutcome::NeedsNetwork(output.to_owned());
    }
    PhaseOutcome::Failed(output.to_owned())
}

/// TOCTOU gate across the phase boundary (blueprint §2.3 step 2): the
/// staged-set hash recomputed from the build dir after phase 1 must equal
/// the hash analyzed before the build. Pure comparison; the caller reads
/// the staged files and hashes them (`analyzer::staged_set_hash`).
pub fn verify_staged_hash(expected: &str, recomputed: &str) -> Result<()> {
    if expected == recomputed {
        return Ok(());
    }
    Err(LarError::Refused(format!(
        "staged-set hash changed between analysis and build (TOCTOU): \
         expected {expected}, recomputed {recomputed}; refusing (fail-closed)"
    )))
}

// Package file extensions makepkg can produce via PKGEXT. The old scan
// only accepted `.zst`, so a `PKGEXT=.pkg.tar.xz` user got "no artifacts"
// (H6). `.sig` sidecars are not in this set and never match.
const PACKAGE_EXTENSIONS: &[&str] = &["zst", "xz", "gz", "bz2", "lzma", "lz4"];

// The `name-version-rel-arch` stem of a package filename, without its
// `.pkg.tar[.ext]` suffix. None for non-package filenames.
fn package_stem(filename: &str) -> Option<&str> {
    if let Some(stem) = filename.strip_suffix(".pkg.tar") {
        return (!stem.is_empty()).then_some(stem);
    }
    let marker = ".pkg.tar.";
    let pos = filename.rfind(marker)?;
    let stem = &filename[..pos];
    let ext = &filename[pos + marker.len()..];
    if !stem.is_empty() && PACKAGE_EXTENSIONS.contains(&ext) {
        Some(stem)
    } else {
        None
    }
}

/// Whether `path` names a built package file (any PKGEXT compression),
/// regardless of debug-ness.
#[must_use]
pub fn is_package_artifact(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| package_stem(n).is_some())
}

/// Whether `path` is a `-debug` package. The package name is what remains
/// after stripping the last three `-` fields (version, pkgrel, arch —
/// none of which may contain `-`), and debug packages are named
/// `<pkgname>-debug`. A package merely *containing* "-debug" (e.g.
/// `foo-debug-helper`) is not a debug package.
#[must_use]
pub fn is_debug_package(path: &Path) -> bool {
    let Some(stem) = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(package_stem)
    else {
        return false;
    };
    let mut fields = stem.rsplitn(4, '-');
    let _arch = fields.next();
    let _rel = fields.next();
    let _ver = fields.next();
    fields
        .next()
        .is_some_and(|pkgname| pkgname.ends_with("-debug"))
}

/// Whether `path` should be handed to `pacman -U`: a real package
/// artifact, and not a debug package.
#[must_use]
pub fn is_installable_artifact(path: &Path) -> bool {
    is_package_artifact(path) && !is_debug_package(path)
}

/// Parse `makepkg --packagelist` output: one package filepath per line.
/// Relative paths are resolved against the build dir. No filtering here:
/// the build path validates every entry against the expected stems
/// ([`validate_artifacts`]), which is what stops stdout echoed by
/// PKGBUILD globals or planted absolute paths from becoming artifacts.
#[must_use]
pub fn parse_packagelist_paths(stdout: &str, dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let path = PathBuf::from(line);
        let path = if path.is_absolute() {
            path
        } else {
            dir.join(path)
        };
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

/// Parse `makepkg --packagelist` output, keeping only installable
/// (non-debug) package filenames. Kept for compatibility; the build path
/// uses [`parse_packagelist_paths`] + [`validate_artifacts`], which also
/// handles a legitimate sole pkgname ending in `-debug` (F6/F16).
#[must_use]
pub fn parse_packagelist(stdout: &str, dir: &Path) -> Vec<PathBuf> {
    parse_packagelist_paths(stdout, dir)
        .into_iter()
        .filter(|p| is_installable_artifact(p))
        .collect()
}

// ---------------------------------------------------------------------------
// Expected artifact stems (F6): the exact `name-[epoch:]ver-rel-arch`
// stems this PKGBUILD should produce, computed statically from its
// globals (never by executing it). Artifacts are validated against this
// list, so a file planted into the build dir by `package()` — or a line
// echoed by PKGBUILD globals into `--packagelist` stdout — cannot ride
// along into `pacman -U`.

#[derive(Debug, Clone)]
enum AssignVal {
    Scalar(String),
    Array(Vec<String>),
}

// (key, value, is_append) for the assignment keys that determine package
// filenames, in file order. Last assignment wins; `+=` appends.
fn parse_assignments(globals: &str) -> Vec<(String, AssignVal, bool)> {
    const KEYS: &[&str] = &["pkgname", "pkgbase", "pkgver", "pkgrel", "epoch", "arch"];
    let mut out: Vec<(String, AssignVal, bool)> = Vec::new();
    let lines: Vec<&str> = globals.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        i += 1;
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for key in KEYS {
            let Some(rest) = trimmed.strip_prefix(key) else {
                continue;
            };
            let (append, value) = if let Some(v) = rest.strip_prefix("+=") {
                (true, v)
            } else if let Some(v) = rest.strip_prefix('=') {
                (false, v)
            } else {
                continue;
            };
            let value = value.trim();
            if let Some(array_body) = value.strip_prefix('(') {
                let mut body = array_body.to_owned();
                while !body.contains(')') && i < lines.len() {
                    body.push(' ');
                    body.push_str(lines[i]);
                    i += 1;
                }
                let inner = body.split(')').next().unwrap_or("");
                let items: Vec<String> = inner
                    .split_whitespace()
                    .map(|t| t.trim_matches(|c| c == '"' || c == '\'').to_owned())
                    .filter(|t| !t.is_empty())
                    .collect();
                out.push(((*key).to_owned(), AssignVal::Array(items), append));
            } else {
                let token = value
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_owned();
                out.push(((*key).to_owned(), AssignVal::Scalar(token), append));
            }
            break;
        }
    }
    out
}

fn subst_vars(s: &str, vars: &[(&str, &str)]) -> String {
    let mut out = s.to_owned();
    // Longest names first so `$pkgbase` is not eaten by a `$pkg` prefix.
    let mut ordered: Vec<(&str, &str)> = vars.to_vec();
    ordered.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    for _ in 0..8 {
        let before = out.clone();
        for (name, value) in &ordered {
            out = out.replace(&format!("${{{name}}}"), value);
            out = out.replace(&format!("${name}"), value);
        }
        if out == before {
            break;
        }
    }
    out
}

/// The exact package stems (`name-[epoch:]ver-rel-arch`) a PKGBUILD with
/// these globals should produce. `$pkgname`/`$pkgbase`/`$pkgver` scalar
/// expansions resolvable from the globals themselves are resolved; an
/// unresolvable `$` anywhere needed is an error (fail-closed: without
/// expected stems there is no safe artifact validation).
pub fn expected_stems(globals: &str) -> Result<Vec<String>> {
    let fail = |why: String| LarError::Io(format!("cannot compute expected package stems: {why}"));
    let assigns = parse_assignments(globals);
    let mut scalars: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut lists: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for (key, val, append) in &assigns {
        match val {
            AssignVal::Scalar(v) => {
                if *append {
                    scalars.entry(key.clone()).or_default().push_str(v);
                } else {
                    scalars.insert(key.clone(), v.clone());
                }
            }
            AssignVal::Array(items) => {
                if *append {
                    lists
                        .entry(key.clone())
                        .or_default()
                        .extend(items.iter().cloned());
                } else {
                    lists.insert(key.clone(), items.clone());
                }
            }
        }
    }

    let pkgname_of = |scalars: &std::collections::HashMap<String, String>,
                      lists: &std::collections::HashMap<String, Vec<String>>|
     -> Option<Vec<String>> {
        lists
            .get("pkgname")
            .cloned()
            .or_else(|| scalars.get("pkgname").map(|v| vec![v.clone()]))
    };
    let raw_pkgnames = pkgname_of(&scalars, &lists)
        .filter(|list| !list.is_empty())
        .ok_or_else(|| fail("no pkgname assignment".to_owned()))?;

    // Substitution context: scalars, with pkgname = first element (bash
    // array-scalar semantics) and pkgbase defaulting to it.
    let first_pkgname = raw_pkgnames.first().cloned().unwrap_or_default();
    let mut vars: Vec<(String, String)> = scalars
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    vars.push(("pkgname".to_owned(), first_pkgname.clone()));
    if !scalars.contains_key("pkgbase") {
        vars.push(("pkgbase".to_owned(), first_pkgname.clone()));
    }
    let var_refs: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    let resolve = |what: &str, value: &str| -> Result<String> {
        let resolved = subst_vars(value, &var_refs);
        if resolved.contains('$') {
            return Err(fail(format!("{what}={value} has an unresolvable variable")));
        }
        Ok(resolved)
    };

    let mut pkgnames = Vec::new();
    for name in &raw_pkgnames {
        let resolved = resolve("pkgname", name)?;
        if resolved.is_empty() {
            return Err(fail("empty pkgname element".to_owned()));
        }
        pkgnames.push(resolved);
    }
    let pkgver_raw = scalars
        .get("pkgver")
        .ok_or_else(|| fail("no pkgver assignment".to_owned()))?;
    let pkgver = resolve("pkgver", pkgver_raw)?;
    if pkgver.is_empty() {
        return Err(fail("empty pkgver".to_owned()));
    }
    let pkgrel = match scalars.get("pkgrel") {
        Some(v) => resolve("pkgrel", v)?,
        None => return Err(fail("no pkgrel assignment".to_owned())),
    };
    if pkgrel.is_empty() {
        return Err(fail("empty pkgrel".to_owned()));
    }
    let epoch_prefix = match scalars.get("epoch") {
        Some(v) => {
            let epoch = resolve("epoch", v)?;
            if epoch.is_empty() {
                String::new()
            } else {
                format!("{epoch}:")
            }
        }
        None => String::new(),
    };
    let raw_arch = lists
        .get("arch")
        .cloned()
        .or_else(|| scalars.get("arch").map(|v| vec![v.clone()]))
        .filter(|list| !list.is_empty())
        .ok_or_else(|| fail("no arch assignment".to_owned()))?;
    let mut arches = Vec::new();
    for arch in &raw_arch {
        let resolved = resolve("arch", arch)?;
        if resolved.is_empty() {
            return Err(fail("empty arch element".to_owned()));
        }
        arches.push(resolved);
    }
    let candidates: Vec<String> = if arches.iter().any(|a| a == "any") {
        vec!["any".to_owned()]
    } else {
        arches
    };

    let mut stems = Vec::new();
    for name in &pkgnames {
        for arch in &candidates {
            stems.push(format!("{name}-{epoch_prefix}{pkgver}-{pkgrel}-{arch}"));
        }
    }
    Ok(stems)
}

// The auto-debug stem for an expected stem: `-debug` appended to the
// package name (everything before the last three `-` fields).
fn debug_stem(stem: &str) -> String {
    let mut fields: Vec<&str> = stem.rsplitn(4, '-').collect();
    if fields.len() < 4 {
        return format!("{stem}-debug");
    }
    fields.reverse();
    let mut out = format!("{}-debug", fields[0]);
    for field in &fields[1..] {
        out.push('-');
        out.push_str(field);
    }
    out
}

/// Validates candidate artifacts against the expected stems and
/// containment roots. Every candidate must be a package file whose stem
/// is expected (auto-debug stems are skipped, not installed and not an
/// error), a regular file (symlinks rejected), and contained under one
/// of `roots` after canonicalization. Any unexpected artifact refuses
/// the whole set.
pub fn validate_artifacts(
    paths: &[PathBuf],
    expected: &[String],
    roots: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let debug_stems: Vec<String> = expected.iter().map(|s| debug_stem(s)).collect();
    let mut canon_roots = Vec::new();
    for root in roots {
        let canon = root
            .canonicalize()
            .map_err(|e| LarError::Io(format!("artifact root {}: {e}", root.display())))?;
        canon_roots.push(canon);
    }
    let mut out = Vec::new();
    for p in paths {
        let Some(stem) = p
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(package_stem)
        else {
            return Err(LarError::Io(format!(
                "unexpected artifact {}: not a package file; refusing",
                p.display()
            )));
        };
        if debug_stems.iter().any(|d| d == stem) {
            continue; // auto-debug packages are never installed by LAR
        }
        if !expected.iter().any(|e| e == stem) {
            return Err(LarError::Io(format!(
                "artifact {} does not match the expected packages {expected:?}; \
                 refusing (planted or stale artifact?)",
                p.display()
            )));
        }
        let md = std::fs::symlink_metadata(p)
            .map_err(|e| LarError::Io(format!("artifact {}: {e}", p.display())))?;
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(LarError::Io(format!(
                "artifact {} is not a regular file; refusing",
                p.display()
            )));
        }
        let canon = p
            .canonicalize()
            .map_err(|e| LarError::Io(format!("artifact {}: {e}", p.display())))?;
        if !canon_roots.iter().any(|r| canon.starts_with(r)) {
            return Err(LarError::Io(format!(
                "artifact {} escapes the build/PKGDEST directories; refusing",
                p.display()
            )));
        }
        if !out.contains(p) {
            out.push(p.clone());
        }
    }
    Ok(out)
}

/// `PKGDEST` from makepkg.conf (user config, then system), read
/// statically. Values with shell variables cannot be resolved without
/// executing the config, so they yield no root (artifacts outside the
/// build dir are then refused fail-closed).
#[must_use]
pub fn pkgdest_from_config() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".config/pacman/makepkg.conf"));
    }
    candidates.push(PathBuf::from("/etc/makepkg.conf"));
    for path in candidates {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix("PKGDEST=") {
                let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
                if !value.is_empty() && !value.contains('$') {
                    return Some(PathBuf::from(value));
                }
            }
        }
    }
    None
}

/// Environment for direct-backend spawns: the shared allowlist
/// ([`crate::sandbox::build_env`]) with `HOME = <builddir>/.lar-home`.
/// Pure (no filesystem access) so tests can pin the exact key set; spawns
/// use [`direct_env_ready`], which also creates the home/TMPDIR dirs.
#[must_use]
pub fn direct_env(dir: &Path) -> Vec<(String, String)> {
    direct_env_with_srcdest(dir, None)
}

/// [`direct_env`] with LAR's phase `SRCDEST` (<builddir>/srcdest) set: the
/// G2 phase handoff on the direct backend (the bwrap backend passes the
/// same path string, valid because the build dir is bind-mounted at
/// itself). Pure, like [`direct_env`].
#[must_use]
pub fn direct_env_with_srcdest(dir: &Path, srcdest: Option<&Path>) -> Vec<(String, String)> {
    crate::sandbox::build_env(&dir.join(".lar-home"), srcdest)
}

async fn direct_env_ready(dir: &Path, srcdest: Option<&Path>) -> Result<Vec<(String, String)>> {
    let env = direct_env_with_srcdest(dir, srcdest);
    tokio::fs::create_dir_all(dir.join(".lar-home").join("tmp")).await?;
    Ok(env)
}

struct CapturedRun {
    exit_code: Option<i32>,
    stdout: String,
    combined: String,
}

// One captured makepkg invocation on either backend, with the scrubbed
// `build_env` allowlist (plus LAR's `SRCDEST` when given) and K/G2 tool
// resolution at the spawn site: the direct program and the bwrap argv[0]
// both go through `tool_path`; `bwrap_argv_phase` itself stays pure.
// Output is captured (not inherited) so failures can be classified by
// stderr shape; with `replay` the captured streams are written back to
// the terminal streams in order, preserving the inherited-output UX.
// R2 residual (G2 addendum): in `json_mode` the captured stdout replays
// to STDERR instead (content and order unchanged, stderr path unchanged)
// so no makepkg chatter interleaves with LAR's single stdout JSON
// document; non-json replay is byte-identical to the inherited streams.
#[allow(
    clippy::too_many_arguments,
    reason = "phase runner: dir/backend/args/netns/srcdest plus replay routing"
)]
async fn run_makepkg(
    dir: &Path,
    backend: &Backend,
    args: &[&str],
    unshare_net: bool,
    srcdest: Option<PathBuf>,
    replay: bool,
    json_mode: bool,
) -> Result<CapturedRun> {
    if let Some(dest) = &srcdest {
        tokio::fs::create_dir_all(dest).await?;
    }
    let output = match backend {
        Backend::Direct => {
            // Direct offline is by convention only: `unshare_net` has no
            // netns to act on here (see `direct_offline_warning`).
            let env = direct_env_ready(dir, srcdest.as_deref()).await?;
            let program = crate::pacman::tool_path("makepkg");
            tokio::process::Command::new(&program)
                .args(direct_makepkg_argv(args))
                .current_dir(dir)
                .env_clear()
                .envs(env)
                .output()
                .await
                .map_err(|e| LarError::Io(format!("spawn {program}: {e}")))?
        }
        Backend::Bwrap => {
            let Some(dir_str) = dir.to_str() else {
                return Err(LarError::Io("build dir is not utf-8".to_owned()));
            };
            let env = crate::sandbox::build_env(Path::new("/tmp/lar-home"), srcdest.as_deref());
            let argv = crate::sandbox::bwrap_argv_phase(dir_str, &env, unshare_net, args);
            // Spawn-site resolution (K/G2): the pure argv keeps the
            // literal "bwrap" argv[0]; resolve it here, at the spawn.
            let program = crate::pacman::tool_path(&argv[0]);
            tokio::process::Command::new(&program)
                .args(&argv[1..])
                .current_dir(dir)
                .output()
                .await
                .map_err(|e| LarError::Io(format!("spawn {program}: {e}")))?
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if replay {
        use std::io::Write as _;
        if json_mode {
            let _ = std::io::stderr().write_all(stdout.as_bytes());
        } else {
            let _ = std::io::stdout().write_all(stdout.as_bytes());
        }
        let _ = std::io::stderr().write_all(stderr.as_bytes());
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
    }
    let combined = format!("{stdout}{stderr}");
    Ok(CapturedRun {
        exit_code: output.status.code(),
        stdout,
        combined,
    })
}

/// Phase 1 (blueprint §2.3 step 1): `makepkg --verifysource` with the
/// network on (bwrap shares it; direct is host anyway) and
/// `SRCDEST=<builddir>/srcdest` in the scrubbed env. Downloads sources
/// into SRCDEST and verifies sums/PGP. Success is [`PhaseOutcome::Fetched`];
/// any failure is the classified outcome (integrity shapes are a hard
/// stop for the caller — no retry, no phase 2).
pub async fn verifysource(dir: &Path, backend: &Backend, json_mode: bool) -> Result<PhaseOutcome> {
    refuse_root()?;
    let run = run_makepkg(
        dir,
        backend,
        VERIFYSOURCE_ARGS,
        false,
        Some(dir.join("srcdest")),
        true,
        json_mode,
    )
    .await?;
    if run.exit_code == Some(0) {
        Ok(PhaseOutcome::Fetched)
    } else {
        Ok(classify_build_failure(&run.combined, run.exit_code))
    }
}

/// One phase-2-style build attempt: `makepkg --noconfirm`, never `-s`.
/// `offline=true` unshares the bwrap network namespace (direct backend:
/// convention only, see [`direct_offline_warning`]); `false` is the
/// labelled NETWORKED build (caller prints [`networked_banner`]).
/// Success is [`PhaseOutcome::OfflineBuilt`] or [`PhaseOutcome::Built`];
/// failures are classified (see [`classify_build_failure`]).
pub async fn build_attempt(
    dir: &Path,
    backend: &Backend,
    offline: bool,
    json_mode: bool,
) -> Result<PhaseOutcome> {
    refuse_root()?;
    let unshare_net = offline && matches!(backend, Backend::Bwrap);
    let run = run_makepkg(
        dir,
        backend,
        BUILD_ARGS,
        unshare_net,
        Some(dir.join("srcdest")),
        true,
        json_mode,
    )
    .await?;
    if run.exit_code == Some(0) {
        Ok(if offline {
            PhaseOutcome::OfflineBuilt
        } else {
            PhaseOutcome::Built
        })
    } else {
        Ok(classify_build_failure(&run.combined, run.exit_code))
    }
}

// Authoritative artifact list from makepkg itself (honors PKGEXT/PKGDEST
// and split pkgname arrays; V0-S5 proved `--packagelist` works under the
// minimal bwrap binds). Bwrap: run inside the sandbox like every other
// phase. Direct: kept as a host re-source with the same scrubbed env as
// the build — residual: on the direct backend there is no sandbox for
// the PKGBUILD globals to escape from, but the re-source still executes
// untrusted globals on the host (env-scrubbed only), exactly as the
// direct build itself does.
async fn packagelist_artifacts(dir: &Path, backend: &Backend) -> Result<Vec<PathBuf>> {
    let run = run_makepkg(
        dir,
        backend,
        PACKAGELIST_ARGS,
        false,
        Some(dir.join("srcdest")),
        false,
        false,
    )
    .await?;
    if run.exit_code != Some(0) {
        return Err(LarError::Io(format!(
            "makepkg --packagelist exited {}",
            run.exit_code
                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
        )));
    }
    // Unfiltered here: validate_artifacts decides (expected stems,
    // containment). Existence problems surface there as errors.
    Ok(parse_packagelist_paths(&run.stdout, dir))
}

// Fallback: scan the build dir for package files of any PKGEXT flavor.
// Unfiltered by debug-ness: validate_artifacts skips auto-debug stems
// and refuses anything unexpected.
async fn scan_artifacts(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut rd = tokio::fs::read_dir(dir).await.map_err(LarError::from)?;
    while let Some(ent) = rd.next_entry().await.map_err(LarError::from)? {
        let p = ent.path();
        if is_package_artifact(&p) {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

/// Resolves exactly the built package set after a successful build
/// attempt: `makepkg --packagelist` (inside the sandbox on bwrap, host
/// re-source on direct — see [`packagelist_artifacts`]) with a directory
/// scan (any PKGEXT) as fallback. Either way every candidate is validated
/// against the expected stems and the build/PKGDEST roots — a validation
/// failure refuses the whole set instead of falling back to a
/// less-trusted listing.
pub async fn collect_artifacts(
    dir: &Path,
    backend: &Backend,
    expected: &[String],
) -> Result<Vec<PathBuf>> {
    let mut candidates = Vec::new();
    if let Ok(listed) = packagelist_artifacts(dir, backend).await {
        if !listed.is_empty() {
            candidates = listed;
        }
    }
    if candidates.is_empty() {
        candidates = scan_artifacts(dir).await?;
    }
    let mut roots = vec![dir.to_path_buf()];
    if let Some(pkgdest) = pkgdest_from_config() {
        roots.push(pkgdest);
    }
    let artifacts = validate_artifacts(&candidates, expected, &roots)?;
    if artifacts.is_empty() {
        return Err(LarError::Io(
            "makepkg produced no installable artifacts (only debug packages?)".to_owned(),
        ));
    }
    Ok(artifacts)
}

/// Copies validated artifacts into a retained directory (Generator N
/// batch-then-install): the batch flow builds every candidate before
/// any install, so each package's artifacts are copied out of its
/// throwaway build dir into a per-run retained area that survives until
/// the single summary install. Only regular files are retained
/// (symlinks refused — the caller validated the set already, this is
/// the copy half of that contract), destination names must be unique
/// within the set, and a planted symlink at a destination is never
/// written through. The copied byte count must match the source.
/// Returns the destination paths in input order.
pub fn retain_artifacts(artifacts: &[PathBuf], dest_dir: &Path) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dest_dir)?;
    let mut out: Vec<PathBuf> = Vec::new();
    for artifact in artifacts {
        let Some(file_name) = artifact.file_name() else {
            return Err(LarError::Io(format!(
                "artifact {} has no file name; cannot retain it",
                artifact.display()
            )));
        };
        let source_meta = std::fs::symlink_metadata(artifact)
            .map_err(|e| LarError::Io(format!("artifact {}: {e}", artifact.display())))?;
        if source_meta.file_type().is_symlink() || !source_meta.is_file() {
            return Err(LarError::Io(format!(
                "artifact {} is not a regular file; refusing to retain it",
                artifact.display()
            )));
        }
        let dest = dest_dir.join(file_name);
        if out.contains(&dest) {
            return Err(LarError::Io(format!(
                "duplicate artifact file name {} in retain set; refusing",
                file_name.to_string_lossy()
            )));
        }
        if let Ok(existing) = std::fs::symlink_metadata(&dest) {
            if existing.file_type().is_symlink() || !existing.is_file() {
                return Err(LarError::Io(format!(
                    "retained path {} exists and is not a regular file; refusing to overwrite it",
                    dest.display()
                )));
            }
            std::fs::remove_file(&dest)?;
        }
        let copied = std::fs::copy(artifact, &dest)?;
        if copied != source_meta.len() {
            return Err(LarError::Io(format!(
                "retained copy of {} is truncated ({copied} of {} bytes); refusing",
                artifact.display(),
                source_meta.len()
            )));
        }
        out.push(dest);
    }
    Ok(out)
}

/// Back-compatible single-build entry point, kept for existing callers:
/// one NETWORKED `makepkg --noconfirm` (never `-s`) plus artifact
/// collection. New callers use the two-phase flow ([`verifysource`] +
/// [`build_attempt`]) so failures are labelled by [`PhaseOutcome`]
/// instead of collapsing into one io error here.
pub async fn build(dir: &Path, backend: &Backend, expected: &[String]) -> Result<Vec<PathBuf>> {
    match build_attempt(dir, backend, false, false).await? {
        PhaseOutcome::Built => collect_artifacts(dir, backend, expected).await,
        other => Err(LarError::Io(format!(
            "makepkg exited unsuccessfully ({})",
            other.label()
        ))),
    }
}
