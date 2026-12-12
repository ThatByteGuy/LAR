// Installs local packages through the normal pacman path. Nothing else.
use crate::error::{LarError, Result};
use std::io::Write as _;
use std::process::Stdio;

// R2 residual (G2 addendum): in `--json` mode subprocess stdout would
// interleave with LAR's single stdout document. Every pacman spawn below
// therefore takes a `json_mode` flag: when true, the child's stdout is
// piped, captured, and replayed to stderr after completion (success or
// failure — diagnostics are never lost); stderr stays inherited (password
// prompts go to stderr/tty, unaffected). When false, spawns inherit
// stdout exactly as before (`.status()`), byte-identical behavior. Exit
// semantics are identical in both modes.

/// Spawns `argv` (argv[0] already resolved by the caller) and returns its
/// exit status. In json mode stdout is piped and replayed to stderr after
/// the child finishes; otherwise stdout is inherited.
async fn spawn_status(argv: &[String], json_mode: bool) -> Result<std::process::ExitStatus> {
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    if json_mode {
        cmd.stdout(Stdio::piped());
        let child = cmd
            .spawn()
            .map_err(|e| LarError::Io(format!("spawn {}: {e}", argv[0])))?;
        let output = child
            .wait_with_output()
            .await
            .map_err(|e| LarError::Io(format!("spawn {}: {e}", argv[0])))?;
        let _ = std::io::stderr().write_all(&output.stdout);
        let _ = std::io::stderr().flush();
        Ok(output.status)
    } else {
        cmd.status()
            .await
            .map_err(|e| LarError::Io(format!("spawn {}: {e}", argv[0])))
    }
}

/// Back-compatible non-JSON install entry point; see
/// [`install_with_json_mode`].
pub async fn install(files: &[std::path::PathBuf]) -> Result<()> {
    install_with_json_mode(files, false).await
}

/// Installs `files` via `pacman -U`, honoring `json_mode` for subprocess
/// stdout routing (see module note).
pub async fn install_with_json_mode(files: &[std::path::PathBuf], json_mode: bool) -> Result<()> {
    if files.is_empty() {
        return Err(LarError::Io("no artifacts to install".to_owned()));
    }
    let escalator = escalator();
    // Prompt for credentials explicitly up front. The previous `sudo -n`
    // never prompted, so a fresh shell (no cached timestamp) failed the
    // install instead of asking for a password (H5). `build_or_install`
    // also preflights this before building (F13); repeating `-v` here is
    // a no-op prompt-wise once the timestamp is cached.
    run_auth(&escalator, "not installing", json_mode).await?;
    let mut argv = install_argv(&escalator, files)?;
    // Spawn-site adoption of absolute tool paths (K item 2): never hand
    // the escalator (or this process) a bare name to re-resolve via PATH.
    argv[0] = tool_path(&argv[0]);
    argv[1] = tool_path(&argv[1]);
    let status = spawn_status(&argv, json_mode).await?;
    if !status.success() {
        return Err(LarError::Io(format!(
            "{escalator} pacman -U exited {status}"
        )));
    }
    Ok(())
}

/// Credential prompt run before installing, where the escalator needs one.
/// `sudo -v` re-authenticates (and caches the timestamp) interactively;
/// `doas` prompts on its own during the install command, so it gets none.
/// There is deliberately no `-n`/`--non-interactive` form anywhere.
/// Sudo is matched by basename (F13), so `/usr/bin/sudo` — the only form
/// `LAR_ESCALATOR` may take, see [`resolve_escalator`] — gets its `-v`.
#[must_use]
pub fn auth_argv(escalator: &str) -> Option<Vec<String>> {
    let base = std::path::Path::new(escalator)
        .file_name()
        .and_then(|n| n.to_str());
    if base == Some("sudo") {
        Some(vec![escalator.to_owned(), "-v".to_owned()])
    } else {
        None
    }
}

/// Authenticates with the escalator if it needs a prompt. `context` names
/// what will not happen on failure ("not installing", "not building").
async fn run_auth(escalator: &str, context: &str, json_mode: bool) -> Result<()> {
    let Some(mut auth) = auth_argv(escalator) else {
        return Ok(());
    };
    // Spawn-site adoption of absolute tool paths (K item 2).
    auth[0] = tool_path(&auth[0]);
    // `sudo -v` stdout in json mode is captured and replayed to stderr
    // like every other spawn here; its password prompt goes to
    // stderr/tty and is unaffected, and exit semantics are unchanged.
    let status = spawn_status(&auth, json_mode).await?;
    if !status.success() {
        return Err(LarError::Io(format!(
            "{} authentication failed ({} exited {status}); {context}. \
             Installing needs an interactive terminal (tty) for the \
             password prompt — run lar in a terminal",
            auth[0], auth[0]
        )));
    }
    Ok(())
}

/// Preflight authentication *before* building when the command will
/// install (F13): in a non-tty/script context `sudo -v` fails here with
/// a clear tty message instead of discarding a finished build.
pub async fn preflight_auth() -> Result<()> {
    preflight_auth_with_json_mode(false).await
}

/// [`preflight_auth`] with explicit `--json` stdout routing.
pub async fn preflight_auth_with_json_mode(json_mode: bool) -> Result<()> {
    run_auth(&escalator(), "not building", json_mode).await
}

/// Full argv for the install step. Never contains `-n`. An empty file
/// list is refused here (K item 5) so no caller can build a bare
/// `pacman -U` argv; [`install`] keeps its own up-front guard too.
pub fn install_argv(escalator: &str, files: &[std::path::PathBuf]) -> Result<Vec<String>> {
    if files.is_empty() {
        return Err(LarError::Io("no artifacts to install".to_owned()));
    }
    let mut argv = vec![
        escalator.to_owned(),
        "pacman".to_owned(),
        "-U".to_owned(),
        "--noconfirm".to_owned(),
    ];
    argv.extend(files.iter().map(|f| f.to_string_lossy().into_owned()));
    Ok(argv)
}

/// Fixed candidate directory for absolute tool paths (K item 2).
pub const FIXED_TOOL_DIR: &str = "/usr/bin";

/// Pure resolution core for [`tool_path`] (K item 2), with existence
/// injected so tests need neither the filesystem nor the environment:
/// the fixed candidate (`/usr/bin/<name>`) wins when it exists; otherwise
/// the first *absolute* PATH element containing `<name>` wins, with a
/// loud warning; relative PATH elements are never accepted. When nothing
/// exists, the fixed candidate is returned anyway (deterministic and
/// absolute — the spawn then fails with a clear path in the error).
#[allow(
    clippy::print_stderr,
    reason = "PATH fallback for tool resolution must be loud on stderr (K item 2)"
)]
pub fn resolve_tool(
    name: &str,
    fixed_candidate: &std::path::Path,
    path_dirs: &[std::path::PathBuf],
    exists: &dyn Fn(&std::path::Path) -> bool,
) -> String {
    if exists(fixed_candidate) {
        return fixed_candidate.to_string_lossy().into_owned();
    }
    for dir in path_dirs {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(name);
        if exists(&candidate) {
            eprintln!(
                "WARNING: {name} not found at {}; falling back to PATH lookup: {}",
                fixed_candidate.display(),
                candidate.display()
            );
            return candidate.to_string_lossy().into_owned();
        }
    }
    eprintln!(
        "WARNING: {name} not found at {} or on PATH; using {}",
        fixed_candidate.display(),
        fixed_candidate.display()
    );
    fixed_candidate.to_string_lossy().into_owned()
}

/// Resolves a tool (`makepkg`/`pacman`/`bwrap`/`sudo`/`doas`) to an
/// absolute path (K item 2): the fixed candidate `/usr/bin/<name>` when
/// it exists, else an absolute-PATH lookup with warning, never a relative
/// PATH element. A non-basename input (e.g. an already-absolute
/// `/usr/bin/sudo`) resolves by its basename. Spawn sites in this module
/// adopt this; the spawn sites in `main.rs`/`makepkg.rs`/`sandbox.rs`
/// are reported for the G2 adoption round (see generator-k report).
#[must_use]
pub fn tool_path(name: &str) -> String {
    let Some(base) = std::path::Path::new(name)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|b| !b.is_empty())
    else {
        return name.to_owned();
    };
    let fixed = std::path::Path::new(FIXED_TOOL_DIR).join(base);
    let path_dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).collect())
        .unwrap_or_default();
    resolve_tool(base, &fixed, &path_dirs, &|p| p.is_file())
}

/// The only values `LAR_ESCALATOR` may take (F7): absolute paths to the
/// two supported escalators. Anything else from the environment is
/// ignored with a loud warning — an inherited env must never turn LAR
/// into a launcher for an arbitrary binary on the path to root.
pub const ALLOWED_ESCALATORS: &[&str] = &["/usr/bin/sudo", "/usr/bin/doas"];

/// Resolves the escalator program: an allowlisted `LAR_ESCALATOR` value
/// wins; otherwise auto-detect (`sudo` on PATH, else `doas`). The
/// auto-detected bare names are only ever produced here, never accepted
/// from the environment; the [`escalator`] wrapper resolves them to
/// absolute tool paths via [`tool_path`] before any spawn.
#[must_use]
pub fn resolve_escalator(env_value: Option<&str>, sudo_present: bool) -> String {
    match env_value {
        Some(v) if ALLOWED_ESCALATORS.contains(&v) => v.to_owned(),
        _ if sudo_present => "sudo".to_owned(),
        _ => "doas".to_owned(),
    }
}

#[allow(
    clippy::print_stderr,
    reason = "rejected LAR_ESCALATOR values must be loud on stderr (F7)"
)]
fn escalator() -> String {
    let env_value = std::env::var("LAR_ESCALATOR").ok();
    // Absolute tool path at the spawn boundary (K item 2): the bare
    // auto-detected names from `resolve_escalator` are resolved to
    // `/usr/bin/<name>` (or a warned absolute-PATH fallback) here.
    let resolved = tool_path(&resolve_escalator(env_value.as_deref(), which("sudo")));
    if let Some(v) = &env_value {
        if !ALLOWED_ESCALATORS.contains(&v.as_str()) {
            eprintln!(
                "WARNING: ignoring LAR_ESCALATOR={v:?}: only {} are allowed; using {resolved}",
                ALLOWED_ESCALATORS.join(" and ")
            );
        }
    }
    resolved
}

// ---------------------------------------------------------------------------
// G2 deps step: missing build-dependency detection (`pacman -T`, run as the
// user — never inside a build sandbox) and the consented repo install.
// Prompting lives in `main.rs`; this module owns argv shapes, output
// parsing, and the spawn mechanics only.

/// Pure parse of `pacman -T` output: one unsatisfied dependency per line
/// (V0-S5: the dep name on stdout, exit 127). Blank lines drop, duplicates
/// collapse preserving order, and each line reduces to its first token so
/// a version annotation can never smuggle extra argv words downstream.
#[must_use]
pub fn parse_pacman_t_output(stdout: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let Some(token) = line.split_whitespace().next() else {
            continue;
        };
        let token = token.to_owned();
        if !out.contains(&token) {
            out.push(token);
        }
    }
    out
}

/// Bare package name of a dependency spec: everything before the first
/// version comparator (`gcc>=12` → `gcc`, `foo=1.0` → `foo`). Used for the
/// repo-availability probe (`pacman -Si`), which takes names, not specs.
#[must_use]
pub fn dep_base_name(dep: &str) -> &str {
    let end = dep.find(['<', '>', '=']).unwrap_or(dep.len());
    &dep[..end]
}

/// What the deps step should do with the missing set, before any prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepsDecision {
    /// Nothing missing.
    Ready,
    /// These repo-available deps are missing; install after consent.
    InstallMissing(Vec<String>),
    /// These deps are not in any repo (AUR-only or nonexistent): refuse
    /// with an "install manually first" label. Any repo deps missing
    /// alongside them are carried for the message but never installed
    /// past an AUR-only refusal.
    RefuseAurOnly {
        repo_missing: Vec<String>,
        aur_only: Vec<String>,
    },
}

/// Pure decision over the two classified missing sets. AUR-only presence
/// always refuses (even mixed with installable repo deps): installing
/// half the set and then failing inside makepkg would be a worse label.
#[must_use]
pub fn decide_missing_deps(repo_missing: &[String], aur_only: &[String]) -> DepsDecision {
    if !aur_only.is_empty() {
        return DepsDecision::RefuseAurOnly {
            repo_missing: repo_missing.to_vec(),
            aur_only: aur_only.to_vec(),
        };
    }
    if repo_missing.is_empty() {
        DepsDecision::Ready
    } else {
        DepsDecision::InstallMissing(repo_missing.to_vec())
    }
}

/// Stable text label for a deps-step outcome (`declined` is the user's
/// consent answer for the `InstallMissing` case). The decline label is
/// `deps-declined` (blueprint §2.3 step 0): abort before any makepkg run.
#[must_use]
pub fn deps_decision_label(decision: &DepsDecision, consented: bool) -> &'static str {
    match decision {
        DepsDecision::Ready => "deps-satisfied",
        DepsDecision::InstallMissing(_) if consented => "deps-install",
        DepsDecision::InstallMissing(_) => "deps-declined",
        DepsDecision::RefuseAurOnly { .. } => "aur-only-deps",
    }
}

/// Pure argv for the missing-deps probe. `argv[0]` stays the bare token
/// here (pinned shape); the spawn site resolves it via [`tool_path`].
#[must_use]
pub fn missing_deps_argv(deps: &[String]) -> Vec<String> {
    let mut argv = vec!["pacman".to_owned(), "-T".to_owned()];
    argv.extend(deps.iter().cloned());
    argv
}

/// Pure argv for the repo-availability probe (`pacman -Si <base>`): exit 0
/// means a repo carries the name; nonzero means AUR-only/nonexistent.
#[must_use]
pub fn repo_info_argv(dep: &str) -> Vec<String> {
    vec![
        "pacman".to_owned(),
        "-Si".to_owned(),
        dep_base_name(dep).to_owned(),
    ]
}

/// Validates one dependency spec for the consented `pacman -S` spawn
/// (reviewer-2 F14): a spec is a package name
/// (`A-Za-z0-9@._+-`, starting alphanumeric) optionally followed by a
/// version comparator (`<`, `<=`, `=`, `>=`, `>`) and a version part
/// (package-name chars plus `:` for epochs). Empty specs, leading-dash
/// tokens (`--config=...` must never reach pacman's argv as a dep),
/// whitespace, and every other character are refused before any spawn,
/// so no future caller can smuggle pacman flags through this builder.
pub fn validate_dep_spec(dep: &str) -> Result<()> {
    let fail = |why: &str| {
        Err(LarError::Io(format!(
            "invalid build dependency spec {dep:?}: {why}"
        )))
    };
    if dep.is_empty() {
        return fail("empty");
    }
    if dep.starts_with('-') {
        return fail("leading '-' would be read as a pacman option");
    }
    if dep.chars().any(char::is_whitespace) {
        return fail("whitespace is not allowed in a dependency spec");
    }
    if !dep
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return fail("package name must start with a letter or digit");
    }
    // Name part runs to the first comparator; it must be non-empty (the
    // leading-alphanumeric check above) and name-charset only.
    let name_end = dep.find(['<', '>', '=']).unwrap_or(dep.len());
    let (name, rest) = dep.split_at(name_end);
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '+' | '-'))
    {
        return fail("package name contains characters outside [A-Za-z0-9@._+-]");
    }
    // Version part (after the comparator run): alphanumerics plus
    // `@._+:-`. A second comparator run inside the version is refused by
    // the charset check (`<`/`>`/`=` are not in the version set except
    // as the separator itself, consumed here).
    let version = rest.trim_start_matches(['<', '>', '=']);
    if !rest.is_empty() && version.is_empty() {
        return fail("comparator without a version");
    }
    if !version
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '+' | ':' | '-'))
    {
        return fail("version contains characters outside [A-Za-z0-9@._+:-]");
    }
    Ok(())
}

/// Pure argv for the consented repo install. LAR already listed the deps
/// and obtained consent, so pacman gets `--noconfirm` like the artifact
/// install. An empty list is refused here (same guard as
/// [`install_argv`]): no caller can build a bare `pacman -S --needed`.
/// Every spec is validated by [`validate_dep_spec`] (F14) before the
/// argv is built, so a leading-dash/whitespace/bad-charset token is an
/// `Err` here, never a spawned pacman option.
pub fn install_deps_argv(escalator: &str, deps: &[String]) -> Result<Vec<String>> {
    if deps.is_empty() {
        return Err(LarError::Io("no build dependencies to install".to_owned()));
    }
    for dep in deps {
        validate_dep_spec(dep)?;
    }
    let mut argv = vec![
        escalator.to_owned(),
        "pacman".to_owned(),
        "-S".to_owned(),
        "--needed".to_owned(),
        "--noconfirm".to_owned(),
    ];
    argv.extend(deps.iter().cloned());
    Ok(argv)
}

/// Runs `pacman -T <deps>` as the user (never sandboxed, never escalated)
/// and returns the unsatisfied deps it prints. Exit 0 = all satisfied;
/// exit 127 = some missing (V0-S5). Any other exit still yields its parsed
/// stdout when non-empty, else an error naming the exit.
pub async fn run_pacman_t(deps: &[String]) -> Result<Vec<String>> {
    if deps.is_empty() {
        return Ok(Vec::new());
    }
    let mut argv = missing_deps_argv(deps);
    argv[0] = tool_path(&argv[0]);
    let output = tokio::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .await
        .map_err(|e| LarError::Io(format!("spawn {} -T: {e}", argv[0])))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let parsed = parse_pacman_t_output(&stdout);
    let code = output.status.code();
    if output.status.success() || code == Some(127) || !parsed.is_empty() {
        return Ok(parsed);
    }
    Err(LarError::Io(format!(
        "pacman -T exited {}; {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// Whether any repo carries `dep`'s base name (`pacman -Si` exit 0). A
/// spawn failure reads as "not in a repo" (fail-closed: the caller then
/// refuses labelled instead of attempting an install that cannot work).
/// Virtual `provides` names are not package names and probe false; such a
/// dep is refused as AUR-only rather than silently attempted (see report).
pub async fn repo_has_package(dep: &str) -> bool {
    let mut argv = repo_info_argv(dep);
    argv[0] = tool_path(&argv[0]);
    tokio::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

/// Consented `pacman -S --needed <deps>` install (G2 deps step): the
/// escalator authentication prompt runs first (`sudo -v` up front, same
/// tty requirement as the artifact install), then the pure
/// [`install_deps_argv`] shape is spawned with tool paths resolved at the
/// spawn site. Consent itself is `main.rs`'s prompt, never this fn's.
pub async fn install_deps(deps: &[String]) -> Result<()> {
    install_deps_with_json_mode(deps, false).await
}

/// [`install_deps`] with explicit `--json` stdout routing: in json mode
/// the escalated install's stdout is captured and replayed to stderr
/// after completion (same contract as [`install_with_json_mode`]).
pub async fn install_deps_with_json_mode(deps: &[String], json_mode: bool) -> Result<()> {
    let escalator = escalator();
    run_auth(&escalator, "not installing build dependencies", json_mode).await?;
    let mut argv = install_deps_argv(&escalator, deps)?;
    argv[0] = tool_path(&argv[0]);
    argv[1] = tool_path(&argv[1]);
    let status = spawn_status(&argv, json_mode).await?;
    if !status.success() {
        return Err(LarError::Io(format!(
            "{escalator} pacman -S --needed exited {status}"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Generator I artifact inspection: `pacman -Qlp` / `-Qip` on a local package
// file, run as the user. These queries decompress and read the package
// metadata only — they never execute scriptlets (researcher Q4, V0-S2:
// `-Qlp` yields names only, `-Qip` metadata only, neither modes nor caps).

/// Pure argv for the file-list query (`pacman -Qlp <file>`). `argv[0]`
/// stays the bare token here (pinned shape, like [`missing_deps_argv`]);
/// the spawn site resolves it via [`tool_path`].
#[must_use]
pub fn query_files_argv(path: &std::path::Path) -> Vec<String> {
    vec![
        "pacman".to_owned(),
        "-Qlp".to_owned(),
        path.to_string_lossy().into_owned(),
    ]
}

/// Pure argv for the metadata query (`pacman -Qip <file>`).
#[must_use]
pub fn query_info_argv(path: &std::path::Path) -> Vec<String> {
    vec![
        "pacman".to_owned(),
        "-Qip".to_owned(),
        path.to_string_lossy().into_owned(),
    ]
}

/// Parse `pacman -Qlp` output: one `<pkgname> <path>` pair per line
/// (V0-S2 shape). The path is everything after the first whitespace run;
/// blank lines and token-less lines drop. Order preserved, duplicates
/// kept verbatim (pacman already dedupes its own listing).
#[must_use]
pub fn parse_query_files(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((_pkg, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let path = rest.trim();
        if !path.is_empty() {
            out.push(path.to_owned());
        }
    }
    out
}

/// Metadata fields the artifact report surfaces from `pacman -Qip`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryInfo {
    pub name: Option<String>,
    pub version: Option<String>,
    /// `Install Script  : Yes/No` from `-Qip`.
    pub install_script: bool,
}

/// Parse `pacman -Qip` output (`Key<padding>: value` lines, V0-S2 shape):
/// `Name`, `Version`, and the `Install Script` yes/no flag. Continuation
/// lines (no colon) and unknown keys are ignored.
#[must_use]
pub fn parse_query_info(stdout: &str) -> QueryInfo {
    let mut info = QueryInfo::default();
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Name" => info.name = Some(value.to_owned()),
            "Version" => info.version = Some(value.to_owned()),
            "Install Script" => info.install_script = value.eq_ignore_ascii_case("yes"),
            _ => {}
        }
    }
    info
}

async fn run_pacman_query(argv: &[String], what: &str) -> Result<String> {
    let mut argv = argv.to_vec();
    argv[0] = tool_path(&argv[0]);
    let output = tokio::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .await
        .map_err(|e| LarError::Io(format!("spawn {} {what}: {e}", argv[0])))?;
    if !output.status.success() {
        return Err(LarError::Io(format!(
            "pacman {what} exited {}; {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// File list of a local package file via `pacman -Qlp` (user privilege,
/// no scriptlet execution).
pub async fn run_query_files(path: &std::path::Path) -> Result<Vec<String>> {
    let stdout = run_pacman_query(&query_files_argv(path), "-Qlp").await?;
    Ok(parse_query_files(&stdout))
}

/// Metadata of a local package file via `pacman -Qip` (user privilege,
/// no scriptlet execution).
pub async fn run_query_info(path: &std::path::Path) -> Result<QueryInfo> {
    let stdout = run_pacman_query(&query_info_argv(path), "-Qip").await?;
    Ok(parse_query_info(&stdout))
}

fn which(bin: &str) -> bool {
    // Absolute PATH elements only (K item 2): a relative element would
    // let the caller's cwd plant `sudo`/`doas`.
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|p| p.is_absolute() && p.join(bin).is_file())
    })
}
