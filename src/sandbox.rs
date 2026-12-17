use crate::config::BuildConfig;
use crate::error::{LarError, Result};
use std::path::Path;

pub enum Backend {
    Direct,
    Bwrap,
}

impl Backend {
    /// Resolves the configured backend, failing closed on unknown strings.
    ///
    /// An unknown `backend` is always an error, never a silent `Direct`
    /// fallback — even when `sandbox=true`. The `sandbox=true` override
    /// keeps its current semantics for known backends (`makepkg` +
    /// `sandbox=true` still means `Bwrap`); deprecating that dual switch
    /// is a later config change (blueprint D9(c), not G1).
    pub fn from_config(build: &BuildConfig) -> Result<Self> {
        if !matches!(build.backend.as_str(), "makepkg" | "bwrap") {
            return Err(LarError::Config(format!(
                "unknown build.backend {:?} (expected \"makepkg\" or \"bwrap\")",
                build.backend
            )));
        }
        Ok(if build.sandbox || build.backend == "bwrap" {
            Self::Bwrap
        } else {
            Self::Direct
        })
    }
}

// Fixed PATH for both backends (blueprint §2.1): a parent PATH may contain
// attacker-writable directories. Rustup-managed toolchains under
// `$HOME/.cargo/bin` are deliberately not reachable through this PATH.
const FIXED_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
// Sandbox HOME for the bwrap backend (unchanged from the pre-G1 argv).
const BWRAP_HOME: &str = "/tmp/lar-home";

// LANG gate (blueprint §2.1, orchestrator addendum):
// ^[A-Za-z][A-Za-z0-9_@.-]*$ — digits allowed in the rest class so
// canonical locales (`C.UTF-8`, `en_US.UTF-8`) pass.
fn valid_lang(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '.' | '-'))
}

// USER/LOGNAME gate (blueprint §2.1): ^[A-Za-z0-9_.-]+$
fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Pure core of [`build_env`]: the build environment is built only from the
/// caller-supplied `home`/`srcdest` plus the three gated passthrough values
/// (`lang`, `user`, `logname`). Everything else from the parent environment
/// is dropped unconditionally — credentials and session variables
/// (`SSH_AUTH_SOCK`, `*_TOKEN`, `*_KEY`, `DBUS_*`, `DISPLAY`, …), LAR's own
/// seams (`LAR_*`), cache/toolchain pointers (`CARGO_HOME`, `RUSTUP_HOME`,
/// `GOPATH`, `GOMODCACHE`, `NPM_CONFIG_CACHE`, `PIP_CACHE_DIR`, `GNUPGHOME`),
/// and makepkg env overrides (`PKGDEST`, `PKGEXT`, `MAKEFLAGS`, `PACKAGER`,
/// `GPGKEY`, and a parent `SRCDEST`). Tool defaults derive from the computed
/// `HOME` instead. `srcdest` must be a path LAR computed itself (never a
/// parent-env passthrough); when `None`, `SRCDEST` is not set at all.
///
/// Ordering is fixed: `PATH`, `HOME`, `TMPDIR`, then any valid `LANG`,
/// `USER`, `LOGNAME`, then `SRCDEST` when present. `TMPDIR` is `/tmp` for
/// the bwrap home and `<home>/tmp` otherwise (the direct backend's
/// `<builddir>/.lar-home/tmp`).
#[must_use]
pub fn build_env_from_parent(
    home: &Path,
    srcdest: Option<&Path>,
    lang: Option<&str>,
    user: Option<&str>,
    logname: Option<&str>,
) -> Vec<(String, String)> {
    let tmpdir = if home == Path::new(BWRAP_HOME) {
        "/tmp".to_owned()
    } else {
        home.join("tmp").to_string_lossy().into_owned()
    };
    let mut env = vec![
        ("PATH".to_owned(), FIXED_PATH.to_owned()),
        ("HOME".to_owned(), home.to_string_lossy().into_owned()),
        ("TMPDIR".to_owned(), tmpdir),
    ];
    if let Some(value) = lang.filter(|v| valid_lang(v)) {
        env.push(("LANG".to_owned(), value.to_owned()));
    }
    if let Some(value) = user.filter(|v| valid_name(v)) {
        env.push(("USER".to_owned(), value.to_owned()));
    }
    if let Some(value) = logname.filter(|v| valid_name(v)) {
        env.push(("LOGNAME".to_owned(), value.to_owned()));
    }
    if let Some(srcdest) = srcdest {
        env.push(("SRCDEST".to_owned(), srcdest.to_string_lossy().into_owned()));
    }
    env
}

/// The single environment allowlist (blueprint §2.1) consumed by both the
/// direct backend (`env_clear().envs(...)`) and the bwrap backend
/// (`--clearenv` plus one `--setenv` per entry), so the two paths cannot
/// drift. Only `LANG`/`USER`/`LOGNAME` are read from the parent environment,
/// each regex-gated; non-Unicode parent values are treated as absent.
#[must_use]
pub fn build_env(home: &Path, srcdest: Option<&Path>) -> Vec<(String, String)> {
    build_env_from_parent(
        home,
        srcdest,
        std::env::var("LANG").ok().as_deref(),
        std::env::var("USER").ok().as_deref(),
        std::env::var("LOGNAME").ok().as_deref(),
    )
}

/// Inner makepkg executable inside the sandbox (G2): the absolute path,
/// resolved against the scrubbed fixed PATH by construction — never a
/// PATH-relative token a sandboxed build could shadow (the fixed PATH
/// starts `/usr/local/...`, which is not writable inside the minimal
/// binds, but the absolute spelling removes the question entirely).
pub const INNER_MAKEPKG: &str = "/usr/bin/makepkg";

// G1/G2 bwrap argv (blueprint §2.2, Option B minimal binds): `--clearenv`
// first, then one `--setenv` per `build_env` entry; only `/usr`, `/etc`,
// and `/var/lib/pacman` (V0-S1: keeps makepkg `.BUILDINFO` clean) are
// bind-mounted read-only (plus merged-usr symlinks), so the real `$HOME`,
// LAR state, and `~/.ssh` are not readable inside the sandbox.
// `--unshare-user` is included (G2 item 7): V0-S1 plus the G2 empirical
// fixture showed bwrap maps the caller's uid/gid (1000 here), so makepkg's
// refuse-root euid check passes inside the sandbox. `unshare_net` is the
// G2 offline switch: phase 1 (fetch/verify) and the networked retry pass
// `false`; the offline phase 2 passes `true`. No `-s` anywhere (G2):
// dependency installation is a separate consented LAR step, never inside
// a build.
#[must_use]
pub fn bwrap_argv(build_dir: &str, env: &[(String, String)], unshare_net: bool) -> Vec<String> {
    bwrap_argv_phase(build_dir, env, unshare_net, &["--noconfirm"])
}

/// [`bwrap_argv`] with an explicit inner makepkg argument list (phase 1
/// `--verifysource`, phase 2 `--noconfirm`, `--packagelist`). Pure: argv[0]
/// stays the literal `"bwrap"` token; the spawn site in `makepkg.rs`
/// resolves it via `pacman::tool_path` (K/G2 adoption point).
#[must_use]
pub fn bwrap_argv_phase(
    build_dir: &str,
    env: &[(String, String)],
    unshare_net: bool,
    makepkg_args: &[&str],
) -> Vec<String> {
    let mut argv = vec![
        "bwrap".to_owned(),
        "--clearenv".to_owned(),
        "--unshare-pid".to_owned(),
        "--unshare-uts".to_owned(),
        "--unshare-ipc".to_owned(),
        "--unshare-cgroup".to_owned(),
        "--unshare-user".to_owned(),
    ];
    if unshare_net {
        argv.push("--unshare-net".to_owned());
    }
    argv.extend(
        [
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/etc",
            "/etc",
            "--ro-bind",
            "/var/lib/pacman",
            "/var/lib/pacman",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--dir",
            BWRAP_HOME,
        ]
        .iter()
        .map(ToString::to_string),
    );
    argv.extend([
        "--bind".to_owned(),
        build_dir.to_owned(),
        build_dir.to_owned(),
    ]);
    for (key, value) in env {
        argv.push("--setenv".to_owned());
        argv.push(key.clone());
        argv.push(value.clone());
    }
    argv.push("--chdir".to_owned());
    argv.push(build_dir.to_owned());
    argv.push(INNER_MAKEPKG.to_owned());
    argv.extend(makepkg_args.iter().map(ToString::to_string));
    argv
}
