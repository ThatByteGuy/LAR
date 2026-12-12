// Artifact inspection (Generator I): inspect a *built* package file as
// the user — never executing scriptlets — and report what would run as
// root at install time.
//
// Sources (V0-S2 verdicts, all probed empirically on this host):
// - file list + metadata: `pacman -Qlp` / `-Qip` (names/metadata only —
//   neither modes nor caps, S2 logs);
// - setuid/setgid modes: `.MTREE` `mode=` fields applying `/set`
//   defaults (the `.MTREE` member is gzip-compressed inside the
//   artifact; `bsdtar -xOf` + `gzip -dc`), unioned with `bsdtar -tvf`
//   permission strings (setuid/setgid bits ARE visible there);
// - capabilities: ONLY tar pax xattr headers
//   (`LIBARCHIVE.xattr.security.capability` /
//   `SCHILY.xattr.security.capability`). `bsdtar -tvf` cannot surface
//   them (`--xattrs`/`--acls`/`--format` are "not permitted in mode
//   -t", re-probed here), so inspection re-emits the artifact as an
//   uncompressed pax tar (`bsdtar -cf - --format=pax @<artifact>`,
//   which preserves the pax xattrs — the `gnutar` format drops them)
//   and scans that header stream with a bounded streaming parser.
// - embedded `.INSTALL`: extracted from the artifact archive
//   (`bsdtar -xOf <artifact> .INSTALL`) and SHA-256-compared against
//   the analyzed staged `.install` content threaded in by the caller.
use crate::error::{LarError, Result};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ArtifactSummary {
    pub files: Vec<String>,
    pub warnings: Vec<String>,
}

pub async fn inspect_dir(dir: &std::path::Path) -> Result<ArtifactSummary> {
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    let mut rd = tokio::fs::read_dir(dir).await?;
    while let Some(ent) = rd.next_entry().await? {
        let name = ent.file_name().to_string_lossy().into_owned();
        files.push(name.clone());
        let lower = name.to_lowercase();
        if lower.contains("setuid") || lower.contains(".service") {
            warnings.push(format!("artifact hints at privilege/persistence: {name}"));
        }
    }
    Ok(ArtifactSummary { files, warnings })
}

// ---------------------------------------------------------------------------
// Report types

/// One sensitive payload path in an artifact, with its category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitivePayload {
    pub path: String,
    pub kind: SensitiveKind,
}

/// Sensitive payload categories: install-time root/trust surface beyond
/// ordinary payload files (researcher Q4 checklist).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveKind {
    /// `*.hook` libalpm hook.
    Hook,
    /// `sysusers.d` fragment.
    Sysusers,
    /// `tmpfiles.d` fragment.
    Tmpfiles,
    /// udev rules file.
    UdevRule,
    /// polkit rules file.
    PolkitRule,
    /// sudoers file / `sudoers.d` fragment.
    Sudoers,
    /// systemd unit file.
    SystemdUnit,
}

impl SensitiveKind {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Sysusers => "sysusers.d",
            Self::Tmpfiles => "tmpfiles.d",
            Self::UdevRule => "udev rule",
            Self::PolkitRule => "polkit rule",
            Self::Sudoers => "sudoers",
            Self::SystemdUnit => "systemd unit",
        }
    }
}

/// Comparison of the artifact's embedded `.INSTALL` against the analyzed
/// staged `.install` content (SHA-256). `None` means the artifact embeds
/// no scriptlet at all — nothing from a scriptlet will run as root, so a
/// staged file that macro didn't embed (e.g. only one split subpackage
/// of several carries it) is not a finding for this artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptletComparison {
    /// Embedded scriptlet present and identical to the analyzed staged one.
    Match,
    /// Embedded scriptlet present but differs from the analyzed staged one.
    Mismatch {
        embedded_sha256: String,
        staged_sha256: String,
    },
    /// Embedded scriptlet present but no staged `.install` was analyzed.
    NewScriptlet { embedded_sha256: String },
    /// Artifact embeds no `.INSTALL`.
    None,
}

/// Full pre-install inspection of one built artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactReport {
    pub artifact: PathBuf,
    /// Payload paths from `pacman -Qlp` (leading `/`, dirs trailing `/`).
    pub files: Vec<String>,
    pub package_name: Option<String>,
    pub version: Option<String>,
    /// `pacman -Qip` "Install Script" flag.
    pub info_install_script: bool,
    pub setuid_paths: Vec<String>,
    pub setgid_paths: Vec<String>,
    /// Paths carrying a `security.capability` pax xattr (setcap).
    pub capability_paths: Vec<String>,
    pub sensitive_payloads: Vec<SensitivePayload>,
    /// Extracted embedded `.INSTALL` bytes (`None` = not embedded).
    pub embedded_install: Option<Vec<u8>>,
    pub embedded_install_sha256: Option<String>,
    pub staged_install_sha256: Option<String>,
    pub install_scriptlet: ScriptletComparison,
}

impl ArtifactReport {
    /// Privilege/persistence *findings* beyond the scriptlet comparison:
    /// setuid/setgid paths, capability-bearing paths, sensitive payloads.
    /// A `Match` scriptlet is expected and was analyzed — it will run as
    /// root, but it is not a finding (see module docs / gate reading).
    #[must_use]
    pub fn has_findings(&self) -> bool {
        !self.setuid_paths.is_empty()
            || !self.setgid_paths.is_empty()
            || !self.capability_paths.is_empty()
            || !self.sensitive_payloads.is_empty()
    }
}

/// Root-gate decision for one artifact. Pure: `--noconfirm` is passed
/// only to make the "never skips" rule explicit and testable — the
/// decision ignores it for findings and refuses outright on scriptlet
/// mismatch/new scriptlet regardless.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// No findings: install proceeds on the existing confirmations
    /// (pre-build prompt when interactive; waived by `--noconfirm`).
    Pass,
    /// Findings present: a fresh confirmation naming what runs as root
    /// is required — `--noconfirm` does NOT skip this gate.
    ConfirmRequired,
    RefuseScriptletMismatch {
        embedded_sha256: String,
        staged_sha256: String,
    },
    RefuseNewScriptlet {
        embedded_sha256: String,
    },
}

/// Pure root-gate decision over a finished report. Scriptlet
/// mismatch/new-scriptlet always refuses (fail-closed); other findings
/// always require a fresh confirm; clean artifacts pass.
#[must_use]
pub fn gate_decision(report: &ArtifactReport, _noconfirm: bool) -> GateDecision {
    match &report.install_scriptlet {
        ScriptletComparison::Mismatch {
            embedded_sha256,
            staged_sha256,
        } => GateDecision::RefuseScriptletMismatch {
            embedded_sha256: embedded_sha256.clone(),
            staged_sha256: staged_sha256.clone(),
        },
        ScriptletComparison::NewScriptlet { embedded_sha256 } => GateDecision::RefuseNewScriptlet {
            embedded_sha256: embedded_sha256.clone(),
        },
        ScriptletComparison::Match | ScriptletComparison::None => {
            if report.has_findings() {
                GateDecision::ConfirmRequired
            } else {
                GateDecision::Pass
            }
        }
    }
}

/// Human-readable summary lines for one report (printed by the caller
/// before the gate). Pure so tests can pin the shape.
#[must_use]
pub fn summary_lines(report: &ArtifactReport) -> Vec<String> {
    let mut lines = vec![format!(
        "artifact {}: {} file(s){}",
        report.artifact.display(),
        report.files.len(),
        match (&report.package_name, &report.version) {
            (Some(name), Some(version)) => format!(" ({name} {version})"),
            (Some(name), None) => format!(" ({name})"),
            _ => String::new(),
        }
    )];
    let list = |label: &str, paths: &[String], lines: &mut Vec<String>| {
        if !paths.is_empty() {
            lines.push(format!("  {label}: {}", paths.join(", ")));
        }
    };
    list("setuid", &report.setuid_paths, &mut lines);
    list("setgid", &report.setgid_paths, &mut lines);
    list(
        "capabilities (setcap)",
        &report.capability_paths,
        &mut lines,
    );
    if !report.sensitive_payloads.is_empty() {
        let items: Vec<String> = report
            .sensitive_payloads
            .iter()
            .map(|p| format!("{} ({})", p.path, p.kind.label()))
            .collect();
        lines.push(format!("  sensitive payloads: {}", items.join(", ")));
    }
    match &report.install_scriptlet {
        ScriptletComparison::Match => {
            if let Some(hash) = &report.embedded_install_sha256 {
                lines.push(format!(
                    "  install scriptlet: Match (sha256 {hash}; analyzed staged .install)"
                ));
            }
        }
        ScriptletComparison::Mismatch {
            embedded_sha256,
            staged_sha256,
        } => lines.push(format!(
            "  install scriptlet: MISMATCH (embedded sha256 {embedded_sha256} != \
             analyzed staged sha256 {staged_sha256})"
        )),
        ScriptletComparison::NewScriptlet { embedded_sha256 } => lines.push(format!(
            "  install scriptlet: NEW/unanalyzed (embedded sha256 {embedded_sha256}; \
             no analyzed staged .install)"
        )),
        ScriptletComparison::None => lines.push("  install scriptlet: none embedded".to_owned()),
    }
    lines
}

// ---------------------------------------------------------------------------
// Pure parsers / classifiers (no spawning, no filesystem)

#[must_use]
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// Digest over a set of built artifacts (`(name, bytes)` pairs),
/// reusing the exact staged-set recipe of
/// [`crate::analyzer::staged_set_hash`] (sorted by name, each entry
/// length-prefixed, `lar-staged-set-v1` header) — `analyzer` is public,
/// so this delegates rather than duplicating the recipe. Order of the
/// input slice is irrelevant; any name or content change flips the
/// digest. An empty slice digests the header alone (64-hex); callers
/// recording this as an audit-log `artifact_sha256` should skip the
/// field entirely when no artifacts were produced.
#[must_use]
pub fn artifacts_digest(artifacts: &[(String, Vec<u8>)]) -> String {
    let entries: Vec<(&str, &[u8])> = artifacts
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    crate::analyzer::staged_set_hash(&entries)
}

/// Compare embedded vs staged `.install` contents by SHA-256.
#[must_use]
pub fn compare_install_scriptlets(
    embedded: Option<&[u8]>,
    staged: Option<&[u8]>,
) -> ScriptletComparison {
    let Some(embedded) = embedded else {
        return ScriptletComparison::None;
    };
    let embedded_sha256 = sha256_hex_bytes(embedded);
    match staged {
        None => ScriptletComparison::NewScriptlet { embedded_sha256 },
        Some(staged) => {
            let staged_sha256 = sha256_hex_bytes(staged);
            if staged_sha256 == embedded_sha256 {
                ScriptletComparison::Match
            } else {
                ScriptletComparison::Mismatch {
                    embedded_sha256,
                    staged_sha256,
                }
            }
        }
    }
}

/// Normalize an archive/member path to the `pacman -Qlp` shape:
/// leading `/`, no leading `./`.
#[must_use]
pub fn normalize_artifact_path(path: &str) -> String {
    let mut p = path.trim();
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    if p == "." || p.is_empty() {
        return "/".to_owned();
    }
    if p.starts_with('/') {
        p.to_owned()
    } else {
        format!("/{p}")
    }
}

/// One `.MTREE` entry with its *effective* mode (own `mode=` or the
/// current `/set` default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtreeEntry {
    pub path: String,
    pub mode: u32,
}

fn mtree_unescape(token: &str) -> String {
    // bsdtar/libarchive writes spaces etc. in mtree(5) vis encoding
    // (`\040` for space, `\s` shorthand in some writers). Decode the
    // common cases; leave anything else literal.
    let bytes = token.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b's' => {
                    out.push(b' ');
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'0'..=b'7' if i + 3 < bytes.len() => {
                    let oct = &token[i + 1..i + 4];
                    if let Ok(value) = u32::from_str_radix(oct, 8) {
                        if let Ok(b) = u8::try_from(value) {
                            out.push(b);
                        }
                        i += 4;
                    } else {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
                _ => {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Pure `.MTREE` parser (S2 shape): `#mtree` comment, `/set` defaults
/// (inherited until replaced/`/unset`), per-entry `mode=` octal.
/// Entries without any resolvable mode get mode 0 and never flag.
#[must_use]
pub fn parse_mtree(text: &str) -> Vec<MtreeEntry> {
    let mut entries = Vec::new();
    let mut default_mode: Option<u32> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if first == "/set" {
            for token in tokens {
                if let Some(value) = token.strip_prefix("mode=") {
                    if let Ok(mode) = u32::from_str_radix(value, 8) {
                        default_mode = Some(mode);
                    }
                }
            }
            continue;
        }
        if first == "/unset" {
            for token in tokens {
                if token == "mode" || token.starts_with("mode=") {
                    default_mode = None;
                }
            }
            continue;
        }
        let mut mode: Option<u32> = None;
        for token in tokens {
            if let Some(value) = token.strip_prefix("mode=") {
                if let Ok(parsed) = u32::from_str_radix(value, 8) {
                    mode = Some(parsed);
                }
            }
        }
        entries.push(MtreeEntry {
            path: normalize_artifact_path(&mtree_unescape(first)),
            mode: mode.or(default_mode).unwrap_or(0),
        });
    }
    entries
}

/// Setuid/setgid paths from `.MTREE` modes (`0o4000`/`0o2000` bits).
#[must_use]
pub fn mtree_privileged_paths(text: &str) -> (Vec<String>, Vec<String>) {
    let mut setuid = Vec::new();
    let mut setgid = Vec::new();
    for entry in parse_mtree(text) {
        if entry.mode & 0o4000 != 0 && !setuid.contains(&entry.path) {
            setuid.push(entry.path.clone());
        }
        if entry.mode & 0o2000 != 0 && !setgid.contains(&entry.path) {
            setgid.push(entry.path.clone());
        }
    }
    (setuid, setgid)
}

/// Setuid/setgid paths from `bsdtar -tvf` lines (S2 shape:
/// `-rwsr-xr-x  0 root root 24 Dec 12 03:12 usr/bin/v0setuid`).
/// Owner-execute slot `s`/`S` ⇒ setuid; group-execute slot ⇒ setgid.
/// Permission strings may carry a trailing ACL/xattr marker (`+`/`@`);
/// only the first ten characters are the mode.
#[must_use]
pub fn parse_bsdtar_tvf_privileged(text: &str) -> (Vec<String>, Vec<String>) {
    let mut setuid = Vec::new();
    let mut setgid = Vec::new();
    for line in text.lines() {
        let mut tokens = line.split_whitespace();
        let Some(perm) = tokens.next() else {
            continue;
        };
        let perm: Vec<char> = perm.chars().take(10).collect();
        if perm.len() < 10 {
            continue;
        }
        // link-count owner group size Mon day time/year then path…
        let rest: Vec<&str> = tokens.collect();
        if rest.len() < 7 {
            continue;
        }
        let path = normalize_artifact_path(&rest[7..].join(" "));
        if matches!(perm[3], 's' | 'S') && !setuid.contains(&path) {
            setuid.push(path.clone());
        }
        if matches!(perm[6], 's' | 'S') && !setgid.contains(&path) {
            setgid.push(path);
        }
    }
    (setuid, setgid)
}

/// Classify one payload path as a sensitive install-time payload, if it
/// is one. Paths are matched in `pacman -Qlp` shape (leading `/`);
/// directory entries (trailing `/`) never classify.
#[must_use]
pub fn sensitive_kind(path: &str) -> Option<SensitiveKind> {
    if path.ends_with('/') {
        return None;
    }
    let p = normalize_artifact_path(path);
    let under = |dir: &str| p.starts_with(dir) && p.len() > dir.len();
    if p.ends_with(".hook") {
        return Some(SensitiveKind::Hook);
    }
    if under("/usr/lib/sysusers.d/") || under("/etc/sysusers.d/") {
        return Some(SensitiveKind::Sysusers);
    }
    if under("/usr/lib/tmpfiles.d/") || under("/etc/tmpfiles.d/") {
        return Some(SensitiveKind::Tmpfiles);
    }
    if (under("/usr/lib/udev/rules.d/") || under("/etc/udev/rules.d/")) && p.ends_with(".rules") {
        return Some(SensitiveKind::UdevRule);
    }
    if (under("/usr/share/polkit-1/rules.d/") || under("/etc/polkit-1/rules.d/"))
        && p.ends_with(".rules")
    {
        return Some(SensitiveKind::PolkitRule);
    }
    if p == "/etc/sudoers" || under("/etc/sudoers.d/") {
        return Some(SensitiveKind::Sudoers);
    }
    const UNIT_SUFFIXES: &[&str] = &[
        ".service",
        ".socket",
        ".timer",
        ".mount",
        ".automount",
        ".path",
        ".target",
        ".device",
        ".scope",
        ".slice",
    ];
    if (under("/usr/lib/systemd/system/")
        || under("/etc/systemd/system/")
        || under("/usr/local/lib/systemd/system/")
        || under("/usr/lib/systemd/user/")
        || under("/etc/systemd/user/"))
        && UNIT_SUFFIXES.iter().any(|s| p.ends_with(s))
    {
        return Some(SensitiveKind::SystemdUnit);
    }
    None
}

/// All sensitive payloads among `files`, in file order.
#[must_use]
pub fn classify_sensitive_payloads(files: &[String]) -> Vec<SensitivePayload> {
    files
        .iter()
        .filter_map(|path| {
            sensitive_kind(path).map(|kind| SensitivePayload {
                path: normalize_artifact_path(path),
                kind,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Bounded streaming tar/pax header scan (capabilities)
//
// The scan consumes the *rewritten* stream produced by
// `bsdtar -cf - --format=pax @<artifact>`: 512-byte header blocks, pax
// extended headers (`x`) carrying `path=` overrides and
// `*xattr.security.capability` keys for the following entry, GNU
// longname (`L`) support, file-data skipping in fixed chunks. Bounds:
// pax header ≤ 1 MiB, entries ≤ 1,000,000, total scanned bytes ≤ a
// per-artifact cap relative to the compressed size (see
// `scan_byte_cap`) — exceeding any is an error (fail-closed: the
// caller refuses to install). Reviewer-2 F5/F18: EOF before the tar
// terminator blocks, a terminator with zero entries, and a dangling
// pax header are errors too — a partial scan must never look like a
// complete capability list. The scan child is additionally bounded
// by a wall-clock deadline and its exit status is required.

const TAR_BLOCK: usize = 512;
const MAX_PAX_HEADER: u64 = 1 << 20;
const MAX_TAR_ENTRIES: usize = 1_000_000;
const MAX_MEMBER_BYTES: usize = 4 << 20;
const MAX_CAPTURE_BYTES: usize = 64 << 20;

/// Floor for the total-scanned-bytes cap (tiny artifacts still get a
/// generous absolute allowance for headers + blocking padding).
pub const SCAN_BYTE_FLOOR: u64 = 4 << 20;
/// Total scanned (decompressed) bytes may reach this multiple of the
/// artifact's compressed stat size (F18).
pub const SCAN_BYTE_MULTIPLIER: u64 = 16;
/// Wall-clock deadline for the whole caps scan (rewrite + scan +
/// child exit), enforced by killing the bsdtar child (F18).
pub const SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Per-artifact total-scanned-bytes cap: `MULTIPLIER × artifact_len`,
/// at least `FLOOR`, saturating. Pure.
#[must_use]
pub fn scan_byte_cap(artifact_len: u64) -> u64 {
    artifact_len
        .saturating_mul(SCAN_BYTE_MULTIPLIER)
        .max(SCAN_BYTE_FLOOR)
}

/// Pure deadline check: has `timeout` elapsed since `start`?
#[must_use]
pub fn deadline_expired(start: std::time::Instant, timeout: std::time::Duration) -> bool {
    start.elapsed() >= timeout
}

/// Pure F5 decision combining the scan result, the rewrite child's
/// exit code, and the deadline flag. Fail-closed on every bad leg:
/// a timeout refuses, a scan error propagates (never a partial caps
/// list), and anything but a clean child exit (code 0) refuses —
/// `None` (signaled/killed) included.
pub fn scan_outcome(
    scan: Result<Vec<String>>,
    child_exit: Option<i32>,
    timed_out: bool,
) -> Result<Vec<String>> {
    if timed_out {
        return Err(LarError::Io(format!(
            "bsdtar caps scan exceeded {}s deadline; refusing (fail-closed)",
            SCAN_TIMEOUT.as_secs()
        )));
    }
    let caps = scan?;
    match child_exit {
        Some(0) => Ok(caps),
        Some(code) => Err(LarError::Io(format!(
            "bsdtar rewrite for caps scan exited {code}; refusing (fail-closed)"
        ))),
        None => Err(LarError::Io(
            "bsdtar rewrite for caps scan ended without a success exit status; \
             refusing (fail-closed)"
                .to_owned(),
        )),
    }
}

/// Counting reader enforcing the total-scanned-bytes cap (F18): every
/// byte the scanner consumes — headers, pax data, skipped payload and
/// padding — counts against `cap`.
struct CountingReader<'a, R: Read> {
    inner: &'a mut R,
    count: u64,
    cap: u64,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count = self.count.saturating_add(n as u64);
        if self.count > self.cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "scanned tar stream exceeds {}-byte bound; refusing (fail-closed)",
                    self.cap
                ),
            ));
        }
        Ok(n)
    }
}

fn tar_octal(field: &[u8]) -> Result<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        // base-256 (binary) size encoding.
        let mut value: u64 = u64::from(field[0] & 0x7f);
        for &byte in &field[1..] {
            value = value
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(byte)))
                .ok_or_else(|| LarError::Io("tar size field overflow".to_owned()))?;
        }
        return Ok(value);
    }
    let text: String = field
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| char::from(*b))
        .collect();
    let text = text.trim();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8).map_err(|_| LarError::Io("bad tar octal field".to_owned()))
}

fn tar_name(header: &[u8]) -> String {
    let raw = &header[0..100];
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    let name = String::from_utf8_lossy(&raw[..end]).into_owned();
    let is_ustar = header.len() >= 262 && &header[257..262] == b"ustar";
    if is_ustar {
        let prefix_raw = &header[345..500];
        let pend = prefix_raw
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(prefix_raw.len());
        let prefix = String::from_utf8_lossy(&prefix_raw[..pend]);
        if !prefix.is_empty() {
            return format!("{prefix}/{name}");
        }
    }
    name
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut read = 0;
    while read < buf.len() {
        match reader.read(&mut buf[read..]) {
            Ok(0) => {
                return if read == 0 {
                    Ok(false)
                } else {
                    Err(LarError::Io("truncated tar header".to_owned()))
                };
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(LarError::Io(format!("reading tar stream: {e}"))),
        }
    }
    Ok(true)
}

fn skip_bytes<R: Read>(reader: &mut R, mut remaining: u64) -> Result<()> {
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(chunk.len() as u64)).unwrap_or(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => return Err(LarError::Io("truncated tar stream".to_owned())),
            Ok(n) => {
                remaining -= n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(LarError::Io(format!("reading tar stream: {e}"))),
        }
    }
    Ok(())
}

fn parse_pax_records(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let Some(space) = rest.iter().position(|b| *b == b' ') else {
            break;
        };
        let len_text = String::from_utf8_lossy(&rest[..space]).into_owned();
        let Ok(record_len) = len_text.parse::<usize>() else {
            break;
        };
        if record_len == 0 || record_len > rest.len() {
            break;
        }
        let record = &rest[..record_len];
        let body_end = record.len().saturating_sub(1); // trailing '\n'
        if let Some(eq) = record.iter().position(|b| *b == b'=') {
            if eq > space && eq < body_end {
                out.push((
                    String::from_utf8_lossy(&record[space + 1..eq]).into_owned(),
                    String::from_utf8_lossy(&record[eq + 1..body_end]).into_owned(),
                ));
            }
        }
        rest = &rest[record_len..];
    }
    out
}

/// Scan a tar (pax) stream and return the paths of entries carrying a
/// `security.capability` xattr header — the only place capabilities
/// survive in a package artifact (V0-S2). Pure over any `Read`; the
/// caller feeds it `bsdtar` stdout. `max_scanned_bytes` caps the total
/// bytes consumed (F18). Fail-closed (reviewer-2 F5): EOF before the
/// tar terminator blocks, a terminator with zero entries, a dangling
/// pax/longname header at the terminator, truncation anywhere, or
/// exceeding any bound is an `Err` — never a partial caps list. A
/// legitimately capless archive (entries present, terminator present,
/// no capability keys) scans `Ok(vec![])`.
pub fn scan_tar_capability_paths<R: Read>(
    reader: &mut R,
    max_scanned_bytes: u64,
) -> Result<Vec<String>> {
    let mut counted = CountingReader {
        inner: reader,
        count: 0,
        cap: max_scanned_bytes,
    };
    let mut caps: Vec<String> = Vec::new();
    let mut pending_cap = false;
    let mut pending_name: Option<String> = None;
    let mut entries = 0usize;
    loop {
        let mut header = [0u8; TAR_BLOCK];
        if !read_exact_or_eof(&mut counted, &mut header)? {
            return Err(LarError::Io(
                "tar stream ended before terminator blocks (bsdtar may have \
                 died mid-archive); refusing (fail-closed)"
                    .to_owned(),
            ));
        }
        if header.iter().all(|b| *b == 0) {
            if entries == 0 {
                return Err(LarError::Io(
                    "tar stream terminator with zero entries; refusing (fail-closed)".to_owned(),
                ));
            }
            if pending_cap || pending_name.is_some() {
                return Err(LarError::Io(
                    "tar stream ended with a dangling pax/longname header; \
                     refusing (fail-closed)"
                        .to_owned(),
                ));
            }
            break;
        }
        entries += 1;
        if entries > MAX_TAR_ENTRIES {
            return Err(LarError::Io(format!(
                "tar scan exceeds {MAX_TAR_ENTRIES} entries; refusing (fail-closed)"
            )));
        }
        let size = tar_octal(&header[124..136])?;
        let padded = size.div_ceil(TAR_BLOCK as u64) * TAR_BLOCK as u64;
        let typeflag = header[156];
        match typeflag {
            b'x' => {
                if size > MAX_PAX_HEADER {
                    return Err(LarError::Io(format!(
                        "pax header of {size} bytes exceeds {MAX_PAX_HEADER} bound; \
                         refusing (fail-closed)"
                    )));
                }
                let mut data = vec![0u8; usize::try_from(size).unwrap_or(0)];
                if size > 0 {
                    counted
                        .read_exact(&mut data)
                        .map_err(|e| LarError::Io(format!("reading pax header: {e}")))?;
                }
                for (key, value) in parse_pax_records(&data) {
                    if key == "path" {
                        pending_name = Some(value);
                    } else if key.ends_with("security.capability") {
                        pending_cap = true;
                    }
                }
                skip_bytes(&mut counted, padded.saturating_sub(size))?;
            }
            b'L' => {
                if size > MAX_PAX_HEADER {
                    return Err(LarError::Io(
                        "GNU longname exceeds bound; refusing (fail-closed)".to_owned(),
                    ));
                }
                let mut data = vec![0u8; usize::try_from(size).unwrap_or(0)];
                if size > 0 {
                    counted
                        .read_exact(&mut data)
                        .map_err(|e| LarError::Io(format!("reading GNU longname: {e}")))?;
                }
                let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
                pending_name = Some(String::from_utf8_lossy(&data[..end]).into_owned());
                skip_bytes(&mut counted, padded.saturating_sub(size))?;
            }
            b'g' => {
                skip_bytes(&mut counted, padded)?;
            }
            _ => {
                let name = pending_name.take().unwrap_or_else(|| tar_name(&header));
                if pending_cap && typeflag != b'5' {
                    let normalized = normalize_artifact_path(&name);
                    if normalized != "/" && !caps.contains(&normalized) {
                        caps.push(normalized);
                    }
                }
                pending_cap = false;
                skip_bytes(&mut counted, padded)?;
            }
        }
    }
    Ok(caps)
}

// ---------------------------------------------------------------------------
// Spawning inspection (user privilege only; tool paths resolved at spawn)

async fn read_capped_async<R>(mut reader: R, cap: usize, what: &str) -> Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| LarError::Io(format!("reading {what}: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len() + n > cap {
            return Err(LarError::Io(format!(
                "{what} exceeds {cap}-byte bound; refusing (fail-closed)"
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Run a capture command with stdout+stderr drained concurrently,
/// stdout bounded by `cap` bytes. Nonzero exit is an error naming the
/// (bounded) stderr.
async fn capture_bounded(
    program: &str,
    args: &[String],
    cap: usize,
    what: &str,
) -> Result<Vec<u8>> {
    let resolved = crate::pacman::tool_path(program);
    let mut child = tokio::process::Command::new(&resolved)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| LarError::Io(format!("spawn {resolved} ({what}): {e}")))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| LarError::Io("bsdtar stdout missing".to_owned()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| LarError::Io("bsdtar stderr missing".to_owned()))?;
    let (out, err, status) = tokio::join!(
        read_capped_async(stdout_pipe, cap, what),
        read_capped_async(stderr_pipe, 64 << 10, "stderr"),
        child.wait()
    );
    let out = out?;
    let status = status.map_err(|e| LarError::Io(format!("waiting {resolved}: {e}")))?;
    if !status.success() {
        let stderr = err.unwrap_or_default();
        return Err(LarError::Io(format!(
            "{resolved} ({what}) exited {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        )));
    }
    Ok(out)
}

async fn bsdtar_members(path: &Path) -> Result<Vec<String>> {
    let bytes = capture_bounded(
        "bsdtar",
        &["-tf".to_owned(), path.to_string_lossy().into_owned()],
        MAX_CAPTURE_BYTES,
        "bsdtar -tf",
    )
    .await?;
    Ok(String::from_utf8_lossy(&bytes)
        .lines()
        .map(str::to_owned)
        .collect())
}

async fn bsdtar_extract_member(path: &Path, member: &str, cap: usize) -> Result<Vec<u8>> {
    capture_bounded(
        "bsdtar",
        &[
            "-xOf".to_owned(),
            path.to_string_lossy().into_owned(),
            member.to_owned(),
        ],
        cap,
        "bsdtar -xOf",
    )
    .await
}

/// `.MTREE` decompression: the member is gzip-compressed, so pipe it
/// through `gzip -dc` in a blocking thread (writer thread + bounded
/// reader, so neither side can deadlock or grow without bound).
fn gunzip_bounded(data: Vec<u8>) -> Result<Vec<u8>> {
    let program = crate::pacman::tool_path("gzip");
    let mut child = std::process::Command::new(&program)
        .args(["-dc"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| LarError::Io(format!("spawn {program}: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| LarError::Io("gzip stdin missing".to_owned()))?;
    let writer = std::thread::spawn(move || {
        use std::io::Write as _;
        let _ = stdin.write_all(&data);
    });
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| LarError::Io("gzip stdout missing".to_owned()))?;
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut overflow = false;
    loop {
        match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > MAX_CAPTURE_BYTES {
                    overflow = true;
                    break;
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = writer.join();
                return Err(LarError::Io(format!("reading gzip output: {e}")));
            }
        }
    }
    if overflow {
        let _ = child.kill();
        let _ = writer.join();
        return Err(LarError::Io(format!(
            "decompressed .MTREE exceeds {MAX_CAPTURE_BYTES}-byte bound; refusing (fail-closed)"
        )));
    }
    let status = child
        .wait()
        .map_err(|e| LarError::Io(format!("waiting gzip: {e}")))?;
    let _ = writer.join();
    if !status.success() {
        return Err(LarError::Io(format!("gzip -dc exited {status}")));
    }
    Ok(out)
}

/// Caps scan over the bsdtar pax rewrite, in a blocking thread
/// (reviewer-2 F5/F18): the reader runs on its own thread feeding a
/// channel; this thread waits with the `timeout` deadline — on
/// expiry the child is killed and the scan is an `Err`. On a
/// completed scan the child is *waited for* (polled until the same
/// deadline; killed only if still running then) and its exit status
/// must be success — `scan_outcome` folds scan result + exit code +
/// timeout flag fail-closed, so a bsdtar that died mid-archive can
/// never yield a partial caps list. stderr goes to null (unread
/// piped stderr could deadlock the child; the exit-status error
/// names the failing leg).
fn scan_caps_blocking(
    artifact: PathBuf,
    max_scanned_bytes: u64,
    timeout: std::time::Duration,
) -> Result<Vec<String>> {
    let program = crate::pacman::tool_path("bsdtar");
    let mut child = std::process::Command::new(&program)
        .args([
            "-cf",
            "-",
            "--format=pax",
            &format!("@{}", artifact.display()),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| LarError::Io(format!("spawn {program}: {e}")))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| LarError::Io("bsdtar stdout missing".to_owned()))?;
    let start = std::time::Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let result = scan_tar_capability_paths(&mut stdout, max_scanned_bytes);
        let _ = tx.send(result);
    });
    let scan_result = match rx.recv_timeout(timeout) {
        Ok(result) => result,
        Err(_) => {
            // Deadline: kill the child; its stdout pipe then closes,
            // the reader finishes with an EOF error, and joining it
            // cannot hang.
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return Err(LarError::Io(format!(
                "bsdtar caps scan exceeded {}s deadline; killed; \
                 refusing (fail-closed)",
                timeout.as_secs()
            )));
        }
    };
    let _ = reader.join();
    // Scan finished (terminator seen, or a scan error): wait for the
    // child to exit successfully, bounded by the same deadline. The
    // child is killed only if still running at the deadline.
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if deadline_expired(start, timeout) {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                return Err(LarError::Io(format!(
                    "waiting bsdtar caps scan child: {e}; refusing (fail-closed)"
                )));
            }
        }
    };
    scan_outcome(scan_result, status.and_then(|s| s.code()), timed_out)
}

fn merge_into(target: &mut Vec<String>, extra: &[String]) {
    for path in extra {
        if !target.contains(path) {
            target.push(path.clone());
        }
    }
}

/// Inspect one built artifact as the user (never executes scriptlets).
/// `staged_install` is the analyzed staged `.install` content threaded
/// from the caller's analyzed set (`None` = no staged scriptlet was
/// analyzed), used only for the SHA-256 scriptlet comparison.
pub async fn inspect_artifact(
    path: &Path,
    staged_install: Option<&[u8]>,
) -> Result<ArtifactReport> {
    let files = crate::pacman::run_query_files(path).await?;
    let info = crate::pacman::run_query_info(path).await?;
    let members = bsdtar_members(path).await?;

    // Modes: .MTREE (primary) union `bsdtar -tvf` (both reliable for
    // setuid/setgid per V0-S2; union cannot invent a mode bit).
    let mut setuid_paths: Vec<String> = Vec::new();
    let mut setgid_paths: Vec<String> = Vec::new();
    if members.iter().any(|m| m == ".MTREE") {
        let compressed = bsdtar_extract_member(path, ".MTREE", MAX_CAPTURE_BYTES).await?;
        let plain: Vec<u8> = if compressed.starts_with(&[0x1f, 0x8b]) {
            tokio::task::spawn_blocking(move || gunzip_bounded(compressed))
                .await
                .map_err(|e| LarError::Io(format!("gzip task failed: {e}")))??
        } else {
            compressed
        };
        let text = String::from_utf8_lossy(&plain).into_owned();
        let (suid, sgid) = mtree_privileged_paths(&text);
        merge_into(&mut setuid_paths, &suid);
        merge_into(&mut setgid_paths, &sgid);
    }
    let tvf_bytes = capture_bounded(
        "bsdtar",
        &["-tvf".to_owned(), path.to_string_lossy().into_owned()],
        MAX_CAPTURE_BYTES,
        "bsdtar -tvf",
    )
    .await?;
    let tvf_text = String::from_utf8_lossy(&tvf_bytes).into_owned();
    let (suid, sgid) = parse_bsdtar_tvf_privileged(&tvf_text);
    merge_into(&mut setuid_paths, &suid);
    merge_into(&mut setgid_paths, &sgid);

    // Capabilities: bounded streaming pax scan of the bsdtar rewrite.
    // Total scanned bytes are capped relative to the artifact's stat
    // size and the scan child has a wall-clock deadline (F18); any
    // scan failure propagates as Err here, so the gate refuses
    // fail-closed (F5) — never a partial caps list.
    let canonical = path
        .canonicalize()
        .map_err(|e| LarError::Io(format!("artifact {}: {e}", path.display())))?;
    let artifact_len = std::fs::metadata(&canonical)
        .map(|m| m.len())
        .map_err(|e| {
            LarError::Io(format!(
                "stat artifact {} for caps-scan bound: {e}; refusing (fail-closed)",
                path.display()
            ))
        })?;
    let max_scanned_bytes = scan_byte_cap(artifact_len);
    let capability_paths = tokio::task::spawn_blocking(move || {
        scan_caps_blocking(canonical, max_scanned_bytes, SCAN_TIMEOUT)
    })
    .await
    .map_err(|e| LarError::Io(format!("bsdtar scan task failed: {e}")))??;

    // Embedded .INSTALL (exact top-level member name).
    let embedded_install: Option<Vec<u8>> = if members.iter().any(|m| m == ".INSTALL") {
        Some(bsdtar_extract_member(path, ".INSTALL", MAX_MEMBER_BYTES).await?)
    } else {
        None
    };

    let sensitive_payloads = classify_sensitive_payloads(&files);
    let embedded_install_sha256 = embedded_install.as_deref().map(sha256_hex_bytes);
    let staged_install_sha256 = staged_install.map(sha256_hex_bytes);
    let install_scriptlet = compare_install_scriptlets(embedded_install.as_deref(), staged_install);

    Ok(ArtifactReport {
        artifact: path.to_path_buf(),
        files,
        package_name: info.name,
        version: info.version,
        info_install_script: info.install_script,
        setuid_paths,
        setgid_paths,
        capability_paths,
        sensitive_payloads,
        embedded_install,
        embedded_install_sha256,
        staged_install_sha256,
        install_scriptlet,
    })
}
