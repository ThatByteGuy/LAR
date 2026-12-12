use crate::error::{LarError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Override {
    pub package: String,
    pub rule: String,
    pub scope: String,
    pub version: Option<String>,
    pub hash: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Store {
    #[serde(default)]
    overrides: Vec<Override>,
}

fn default_state_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local/share/lar")
}

/// Unix state-dir safety check for an *existing* directory (reviewer-2
/// F13), used both at resolution time and re-checked at save time
/// (`save_to`): `lstat` the final component, reject a symlink outright
/// (fail-safe — a symlinked state dir would redirect the `0600` store
/// wherever the link points), require ownership by the effective user,
/// and require no group/other write bits unless the sticky bit is set
/// (so `/tmp`-style sticky dirs stay usable while a merely
/// group/world-writable user-owned dir — where another uid could
/// replace `overrides.toml` and plant an override — is refused). A
/// not-yet-existing path passes: the atomic save creates it as the
/// invoking user, and this check then applies on every later use.
#[cfg(unix)]
fn check_existing_state_dir(path: &Path) -> std::result::Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot lstat state dir: {e}")),
    };
    if md.file_type().is_symlink() {
        return Err("state dir is a symlink; refusing".to_owned());
    }
    if !md.is_dir() {
        return Err("state dir exists and is not a directory".to_owned());
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid {
        return Err("state dir exists and is not user-owned".to_owned());
    }
    let mode = md.mode();
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(
            "state dir is group/other-writable without the sticky bit; refusing".to_owned(),
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_existing_state_dir(_path: &Path) -> std::result::Result<(), String> {
    Ok(())
}

/// Validates a `LAR_STATE_DIR` value (K item 1, hardened by reviewer-2
/// F13): it must be a non-empty absolute path with no `..` component and
/// naming a directory below the filesystem root, and any existing
/// directory must pass [`check_existing_state_dir`]. A not-yet-existing
/// path is accepted structurally (the atomic save creates it as the
/// invoking user, and the check then applies on every later resolution).
pub fn validate_state_dir(value: &str) -> std::result::Result<PathBuf, String> {
    if value.is_empty() {
        return Err("empty value".to_owned());
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err("must be an absolute path".to_owned());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("must not contain '..' components".to_owned());
    }
    if path.file_name().is_none() {
        return Err("must name a directory below the filesystem root".to_owned());
    }
    check_existing_state_dir(&path)?;
    Ok(path)
}

/// Pure resolution core for [`path`]: a valid `LAR_STATE_DIR` value wins,
/// anything else (or no value) falls back to `default_dir` with a loud
/// warning. Split out so tests never need to mutate the process-global
/// environment for the validation matrix.
#[allow(
    clippy::print_stderr,
    reason = "rejected LAR_STATE_DIR values must be loud on stderr (K item 1)"
)]
pub fn resolve_state_dir(value: Option<&str>, default_dir: &Path) -> PathBuf {
    match value {
        None => default_dir.to_owned(),
        Some(v) => match validate_state_dir(v) {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "WARNING: ignoring LAR_STATE_DIR={v:?}: {e}; using {}",
                    default_dir.display()
                );
                default_dir.to_owned()
            }
        },
    }
}

pub fn path() -> PathBuf {
    let env_value = std::env::var("LAR_STATE_DIR").ok();
    resolve_state_dir(env_value.as_deref(), &default_state_dir()).join("overrides.toml")
}

pub fn load() -> Result<Vec<Override>> {
    load_from(&path())
}

/// A missing store is empty (fine: blocks stay on). Any other IO error or
/// bad TOML is an error, never an empty list — a caller that then saves
/// would silently destroy every prior override (O7/F9).
pub fn load_from(path: &Path) -> Result<Vec<Override>> {
    match std::fs::read_to_string(path) {
        Ok(text) => toml::from_str::<Store>(&text)
            .map(|s| s.overrides)
            .map_err(|e| LarError::Config(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(LarError::Io(format!("{}: {e}", path.display()))),
    }
}

pub fn add(o: Override) -> Result<()> {
    add_to(&path(), o)
}

pub fn add_to(path: &Path, o: Override) -> Result<()> {
    // Load first: a corrupt/unreadable store errors here, so prior entries
    // are never replaced by a save built from a silently-empty load.
    let mut list = load_from(path)?;
    list.push(o);
    save_to(path, &list)
}

fn save_to(path: &Path, list: &[Override]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| LarError::Io(format!("{}: {e}", parent.display())))?;
        // Reviewer-2 F13: re-validate the state dir at save time, after
        // creation if it was missing — resolution-time checks alone are
        // TOCTOU vs the write (the dir could have been swapped, linked,
        // or chmodded between `path()` and here). Nothing is written
        // when this fails.
        check_existing_state_dir(parent)
            .map_err(|e| LarError::Io(format!("{}: {e}", parent.display())))?;
    }
    let text = toml::to_string(&Store {
        overrides: list.to_vec(),
    })
    .map_err(|e| LarError::Config(format!("{}: {e}", path.display())))?;
    write_atomic(path, &text)
}

/// True when a stored `--hash` override for this package/rule carries
/// any hash other than the current staged-set hash (reviewer-2 F15
/// widening): pre-v2 non-64-hex PKGBUILD-only FNV values *and* older
/// 64-hex staged-set hashes from a previous staged set both qualify —
/// either way the stored override cannot clear the current finding and
/// the user should be told to re-issue. Matching itself stays pure
/// string equality in [`matches`]; this only detects the mismatch for
/// the BlockedMissing note in `main.rs`. A stored override for another
/// package/rule, a non-hash scope, or a hash equal to `current_hash`
/// never qualifies.
#[must_use]
pub fn has_mismatched_hash_override(
    overrides: &[Override],
    package: &str,
    rule: &str,
    current_hash: &str,
) -> bool {
    overrides.iter().any(|o| {
        o.package == package
            && o.rule == rule
            && o.scope == "hash"
            && o.hash.as_deref().is_some_and(|h| h != current_hash)
    })
}

/// Back-compatible spelling: true when a stored `--hash` override for
/// this package/rule carries a pre-v2 (non-64-hex) hash. The widened
/// predicate above ([`has_mismatched_hash_override`]) is what `main.rs`
/// uses for the note; this legacy-shape check remains for callers/tests
/// that specifically ask about the pre-v2 form.
#[must_use]
pub fn has_legacy_hash_override(overrides: &[Override], package: &str, rule: &str) -> bool {
    overrides.iter().any(|o| {
        o.package == package
            && o.rule == rule
            && o.scope == "hash"
            && o.hash
                .as_deref()
                .is_some_and(|h| !(h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())))
    })
}

#[must_use]
pub fn matches(o: &Override, package: &str, rule: &str, version: &str, hash: &str) -> bool {
    if o.package != package || o.rule != rule {
        return false;
    }
    match o.scope.as_str() {
        "once" => true,
        "version" => o.version.as_deref() == Some(version),
        "hash" => o.hash.as_deref() == Some(hash),
        _ => false,
    }
}

pub fn consume_once(package: &str, rule: &str) -> Result<bool> {
    consume_once_from(&path(), package, rule)
}

/// Deletes exactly one (the first) matching `once` entry. Save errors
/// propagate: the atomic write leaves the on-disk store untouched on
/// failure, so the entry remains and the caller must treat the override
/// as not consumed (fail-closed, F9).
pub fn consume_once_from(path: &Path, package: &str, rule: &str) -> Result<bool> {
    let mut list = load_from(path)?;
    let Some(index) = list
        .iter()
        .position(|o| o.scope == "once" && o.package == package && o.rule == rule)
    else {
        return Ok(false);
    };
    list.remove(index);
    save_to(path, &list)?;
    Ok(true)
}

#[cfg(unix)]
fn apply_create_mode(opts: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    opts.mode(0o600);
}

#[cfg(not(unix))]
fn apply_create_mode(_opts: &mut std::fs::OpenOptions) {}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    Ok(std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(0o600),
    )?)
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

/// Same pattern as `config.rs::write_atomic`: unique temp file in the same
/// directory (created `0600` on Unix), flushed, then renamed over the
/// target — a crash or failed write leaves the old store intact.
fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "overrides.toml".to_owned());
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
        apply_create_mode(&mut opts);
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
            "{}: could not create a temporary file in {}",
            path.display(),
            parent.display()
        )));
    };
    let outcome = (|| -> Result<()> {
        use std::io::Write as _;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        restrict_permissions(path)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    outcome
}
