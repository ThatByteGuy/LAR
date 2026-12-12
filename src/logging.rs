// JSONL security log. Fixed fields only, never secrets or env.
//
// Forensic hint only (researcher Q6): on the direct backend the log
// file is same-uid writable by build code, so it is NOT tamper-evident
// and must never be treated as a trust boundary. It records what LAR
// decided and what outcome it observed, for later review.
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Rotation threshold in bytes (10 MiB): when the log's current size
/// exceeds this, `append_event_to` renames it to `<log>.1` (a single
/// generation, replacing any previous `.1`) before appending.
pub const LOG_ROTATION_THRESHOLD_BYTES: u64 = 10 * 1024 * 1024;

/// How long rotate+append waits for the `<log>.lock` lockfile before
/// giving up on the lock (reviewer-2 F12). On timeout the append
/// still happens — without rotating — so the current line is never
/// lost because of lock contention; rotation retries next append.
pub const LOG_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

/// A lockfile older than this (by mtime) is treated as belonging to a
/// dead holder and broken (removed) so a crashed writer cannot wedge
/// the log for the next 2 s on every append. Deliberately generous
/// next to [`LOG_LOCK_TIMEOUT`]: a live holder keeps the lock for
/// milliseconds, so only a crashed holder reaches this age.
pub const LOG_LOCK_STALE_AGE: Duration = Duration::from_secs(30);

const LOG_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Serialize)]
pub struct SecurityEvent {
    pub ts: String,
    pub package: String,
    pub version: String,
    pub verdict: String,
    pub rules: Vec<String>,
    pub score: u32,
    pub override_scope: Option<String>,
    pub build: Option<String>,
    pub install: Option<String>,
    // Additive fields (Generator M): `skip_serializing_if` keeps old
    // JSONL lines valid and new lines without these facts byte-clean.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_outcome: Option<String>,
}

impl SecurityEvent {
    #[must_use]
    pub fn new(package: &str, version: &str, verdict: &str, rules: &[String], score: u32) -> Self {
        Self {
            ts: now_ts(),
            package: package.to_owned(),
            version: version.to_owned(),
            verdict: verdict.to_owned(),
            rules: rules.to_vec(),
            score,
            override_scope: None,
            build: None,
            install: None,
            input_hash: None,
            rules_version: None,
            backend: None,
            artifact_sha256: None,
            build_outcome: None,
            install_outcome: None,
        }
    }

    /// Builder: staged-set `input_hash` (64-hex after F8), when known.
    #[must_use]
    pub fn with_input_hash(mut self, value: impl Into<String>) -> Self {
        self.input_hash = Some(value.into());
        self
    }

    /// Builder: builtin ruleset version the verdict was produced with.
    #[must_use]
    pub fn with_rules_version(mut self, value: impl Into<String>) -> Self {
        self.rules_version = Some(value.into());
        self
    }

    /// Builder: effective build backend label (`direct` / `bwrap`).
    #[must_use]
    pub fn with_backend(mut self, value: impl Into<String>) -> Self {
        self.backend = Some(value.into());
        self
    }

    /// Builder: digest over the built artifacts, when any were produced.
    #[must_use]
    pub fn with_artifact_sha256(mut self, value: impl Into<String>) -> Self {
        self.artifact_sha256 = Some(value.into());
        self
    }

    /// Builder: set both outcome fields at once (`None` omits that field).
    /// Outcome vocabulary: `ok`, `declined`, `blocked`, `failed`,
    /// `skipped-not-requested` (see `main.rs` for the per-path mapping).
    #[must_use]
    pub fn with_outcomes(
        mut self,
        build_outcome: Option<String>,
        install_outcome: Option<String>,
    ) -> Self {
        self.build_outcome = build_outcome;
        self.install_outcome = install_outcome;
        self
    }

    /// Builder: convenience constructor for the pair above.
    #[must_use]
    pub fn with_build_outcome(mut self, value: impl Into<String>) -> Self {
        self.build_outcome = Some(value.into());
        self
    }

    /// Builder: convenience constructor for the pair above.
    #[must_use]
    pub fn with_install_outcome(mut self, value: impl Into<String>) -> Self {
        self.install_outcome = Some(value.into());
        self
    }

    // Best-effort append. Never panics, never blocks the verdict.
    pub fn append(&self) {
        append_event_to(&log_path(), self);
    }
}

/// Append one event as a JSONL line to the explicit `path`, rotating
/// first when the file exceeds [`LOG_ROTATION_THRESHOLD_BYTES`].
/// Best-effort throughout: every IO failure is swallowed (logging
/// must never fail the command it describes). The parent directory
/// is created when missing.
///
/// Rotate+append is serialized across processes with an exclusive
/// `<log>.lock` lockfile (reviewer-2 F12: check-size -> rename ->
/// append is not atomic, and concurrent appends could otherwise lose
/// lines or overwrite `.1`). If the lock cannot be acquired within
/// [`LOG_LOCK_TIMEOUT`], the line is still appended — without
/// rotating — and rotation retries on the next append.
pub fn append_event_to(path: &Path, event: &SecurityEvent) {
    append_event_inner(path, event, LOG_ROTATION_THRESHOLD_BYTES, LOG_LOCK_TIMEOUT);
}

/// [`append_event_to`] with an explicit lock-wait bound, for callers
/// (and tests) that need a shorter wait than [`LOG_LOCK_TIMEOUT`].
/// `Duration::ZERO` means "try once, never spin".
pub fn append_event_to_with_lock_timeout(
    path: &Path,
    event: &SecurityEvent,
    lock_timeout: Duration,
) {
    append_event_inner(path, event, LOG_ROTATION_THRESHOLD_BYTES, lock_timeout);
}

fn append_event_inner(path: &Path, event: &SecurityEvent, cap_bytes: u64, lock_timeout: Duration) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // F12: hold the lock across rotate+append when acquired. On
    // timeout the guard is `None` and we append without rotating:
    // never lose the current line because of lock contention.
    let _guard = acquire_log_lock(&sibling_with_suffix(path, ".lock"), lock_timeout);
    if _guard.is_some() {
        rotate_if_oversized(path, cap_bytes);
    }
    if let Ok(line) = serde_json::to_string(event) {
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// RAII lockfile guard: removes `<log>.lock` on drop. Only ever
/// constructed for a lockfile this process just created via
/// `create_new`, so drop can never delete another holder's lock
/// (the timeout/stale paths return `None`/retry without a guard).
struct LogLockGuard {
    path: PathBuf,
}

impl Drop for LogLockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Acquire the exclusive lockfile at `lock_path` via `create_new`,
/// spinning with short sleeps until `timeout` elapses. A lockfile
/// older than [`LOG_LOCK_STALE_AGE`] (mtime) is broken and creation
/// retried immediately. Returns `None` on timeout or on any other
/// creation error (caller then appends unlocked, without rotating).
fn acquire_log_lock(lock_path: &Path, timeout: Duration) -> Option<LogLockGuard> {
    // Elapsed-based deadline (no `Instant + Duration` overflow): any
    // timeout value is safe, and logging must never panic.
    let started = Instant::now();
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock_path)
        {
            Ok(_file) => {
                return Some(LogLockGuard {
                    path: lock_path.to_owned(),
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if break_stale_lock(lock_path) {
                    continue;
                }
                let elapsed = started.elapsed();
                if elapsed >= timeout {
                    return None;
                }
                std::thread::sleep(LOG_LOCK_POLL_INTERVAL.min(timeout - elapsed));
            }
            Err(_) => return None,
        }
    }
}

/// Remove `lock_path` when its mtime is older than
/// [`LOG_LOCK_STALE_AGE`]; report whether a stale lock was cleared
/// (caller retries creation at once). The re-check of the same mtime
/// right before removal narrows the inherent lockfile break race —
/// two breakers can still interleave in theory, but the 30 s age
/// makes it negligible next to millisecond hold times, and the log
/// is a forensic hint (see module docs).
fn break_stale_lock(lock_path: &Path) -> bool {
    let observed = std::fs::metadata(lock_path).and_then(|md| {
        md.modified()
            .map(|mtime| (mtime, mtime.elapsed().unwrap_or_default()))
    });
    let (mtime, age) = match observed {
        Ok(pair) => pair,
        Err(_) => return false,
    };
    if age <= LOG_LOCK_STALE_AGE {
        return false;
    }
    let unchanged = std::fs::metadata(lock_path)
        .and_then(|md| md.modified())
        .map(|current| current == mtime)
        .unwrap_or(false);
    // Only report progress when the removal actually happened, so a
    // persistently failing removal falls back to the deadline path
    // instead of spinning past it.
    unchanged && std::fs::remove_file(lock_path).is_ok()
}

/// When `path` exists and its size strictly exceeds `cap_bytes`, rename
/// it to `<path>.1`, replacing any previous generation. Best-effort:
/// rename failures are swallowed and the append proceeds regardless.
fn rotate_if_oversized(path: &Path, cap_bytes: u64) {
    let oversized = std::fs::metadata(path)
        .map(|md| md.len() > cap_bytes)
        .unwrap_or(false);
    if oversized {
        let _ = std::fs::rename(path, rotated_path(path));
    }
}

fn rotated_path(path: &Path) -> PathBuf {
    sibling_with_suffix(path, ".1")
}

fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn now_ts() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or("0".to_owned(), |d| d.as_secs().to_string())
}

fn log_path() -> std::path::PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join(".local/share/lar/security.log")
}

// Drops URL query strings and token-looking fragments before display/log.
#[must_use]
pub fn redact(s: &str) -> String {
    let mut out = s.to_owned();
    while let Some(q) = out.find('?') {
        let end = out[q..].find([' ', '"', '\'']).map_or(out.len(), |i| q + i);
        out.replace_range(q..end, "[redacted-query]");
    }
    // Strip the whole value after each secret key (case-insensitive match,
    // original key spelling preserved). The value run ends at whitespace
    // or a common delimiter, which is preserved along with following text;
    // the value itself never survives, even at end-of-string.
    const SECRETS: [&str; 4] = ["token=", "password=", "secret=", "api_key="];
    let bytes = out.as_bytes();
    let mut result = String::with_capacity(out.len());
    let mut i = 0;
    while i < out.len() {
        // Length-guarded byte comparison: short-circuit keeps the slice in
        // range, and a match means the key bytes are ASCII, so i + key.len()
        // is a char boundary in `out`.
        let key = SECRETS.iter().find(|key| {
            let kb = key.as_bytes();
            bytes.len() - i >= kb.len() && bytes[i..i + kb.len()].eq_ignore_ascii_case(kb)
        });
        match key {
            Some(key) => {
                result.push_str(&out[i..i + key.len()]);
                result.push_str("[redacted]");
                let mut j = i + key.len();
                while j < out.len() {
                    // j is always on a char boundary: it starts after an
                    // ASCII key and only advances by full chars.
                    let ch = out[j..].chars().next().unwrap_or(' ');
                    if ch.is_whitespace()
                        || matches!(ch, '&' | ';' | ',' | '"' | '\'' | ')' | ']' | '}')
                    {
                        break;
                    }
                    j += ch.len_utf8();
                }
                i = j;
            }
            None => {
                let ch = out[i..].chars().next().unwrap_or(' ');
                result.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    result
}
