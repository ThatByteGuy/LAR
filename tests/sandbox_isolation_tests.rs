//! G1 credential/state isolation (blueprint §G1 + §2.1/§2.2): the shared
//! env allowlist on both backends, `--clearenv`-first bwrap argv with
//! Option-B minimal binds, and fail-closed backend resolution.
//!
//! Parallel-safety: every test except `public_build_env_with_poisoned_parent_env`
//! is pure (injected parent values via `build_env_from_parent`, literal env
//! vectors, or ambient-invariant assertions). That one test is the sole
//! in-process env mutator in this binary and restores the originals before
//! asserting; the `#[ignore]`d empirical probe mutates env too but never
//! runs in the default suite.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures are valid by construction"
)]

use lar_lib::config::BuildConfig;
use lar_lib::makepkg;
use lar_lib::sandbox::{self, Backend};
use std::ffi::OsString;
use std::path::Path;

const FIXED_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

// Names that must never reach a build env or argv (blueprint §2.1 table).
const DROPPED: &[&str] = &[
    "SSH_AUTH_SOCK",
    "GH_TOKEN",
    "LAR_ESCALATOR",
    "LAR_STATE_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "KRB5CCNAME",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "GOPATH",
    "GOMODCACHE",
    "NPM_CONFIG_CACHE",
    "PIP_CACHE_DIR",
    "GNUPGHOME",
    "PKGDEST",
    "PKGEXT",
    "MAKEFLAGS",
    "PACKAGER",
    "GPGKEY",
];

fn env_get<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
    env.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn env_keys(env: &[(String, String)]) -> Vec<&str> {
    env.iter().map(|(k, _)| k.as_str()).collect()
}

fn has_pair(argv: &[String], first: &str, second: &str) -> bool {
    argv.windows(2).any(|w| w[0] == first && w[1] == second)
}

fn has_triple(argv: &[String], a: &str, b: &str, c: &str) -> bool {
    argv.windows(3).any(|w| w[0] == a && w[1] == b && w[2] == c)
}

fn position_of(argv: &[String], token: &str) -> Option<usize> {
    argv.iter().position(|a| a == token)
}

/// G1 acceptance 2 (pure core): the direct-style env is exactly the
/// allowlist keys, with fixed PATH and LAR-computed HOME/TMPDIR, gated
/// LANG/USER/LOGNAME passthrough, and SRCDEST only when LAR supplies it.
#[test]
fn build_env_from_parent_exact_allowlist_keys_and_gates() {
    let direct_home = Path::new("/tmp/build-x/.lar-home");
    let env = sandbox::build_env_from_parent(
        direct_home,
        None,
        Some("en_US.UTF-8"),
        Some("alice-1"),
        Some("alice_2"),
    );
    assert_eq!(
        env_keys(&env),
        ["PATH", "HOME", "TMPDIR", "LANG", "USER", "LOGNAME"]
    );
    assert_eq!(env_get(&env, "PATH"), Some(FIXED_PATH));
    assert_eq!(env_get(&env, "HOME"), Some("/tmp/build-x/.lar-home"));
    assert_eq!(env_get(&env, "TMPDIR"), Some("/tmp/build-x/.lar-home/tmp"));
    assert_eq!(env_get(&env, "LANG"), Some("en_US.UTF-8"));
    assert_eq!(env_get(&env, "USER"), Some("alice-1"));
    assert_eq!(env_get(&env, "LOGNAME"), Some("alice_2"));

    // Invalid gate values (separator / space / leading digit / empty) drop.
    let env =
        sandbox::build_env_from_parent(direct_home, None, Some("en;US"), Some("a/b"), Some("a b"));
    assert_eq!(env_keys(&env), ["PATH", "HOME", "TMPDIR"]);
    let env = sandbox::build_env_from_parent(direct_home, None, Some("1en"), Some(""), Some(""));
    assert_eq!(env_keys(&env), ["PATH", "HOME", "TMPDIR"]);
    let env = sandbox::build_env_from_parent(direct_home, None, Some(""), Some(""), Some(""));
    assert_eq!(env_keys(&env), ["PATH", "HOME", "TMPDIR"]);

    // Canonical locales with digits pass the LANG gate (orchestrator
    // addendum: `0-9` added to the rest class).
    let env = sandbox::build_env_from_parent(
        Path::new("/tmp/lar-home"),
        None,
        Some("C.UTF-8"),
        None,
        None,
    );
    assert_eq!(env_get(&env, "LANG"), Some("C.UTF-8"));

    // Unset passthroughs stay unset.
    let env = sandbox::build_env_from_parent(direct_home, None, None, None, None);
    assert_eq!(env_keys(&env), ["PATH", "HOME", "TMPDIR"]);

    // Bwrap home: TMPDIR is the tmpfs root, not <home>/tmp.
    let env =
        sandbox::build_env_from_parent(Path::new("/tmp/lar-home"), None, Some("C"), None, None);
    assert_eq!(env_keys(&env), ["PATH", "HOME", "TMPDIR", "LANG"]);
    assert_eq!(env_get(&env, "HOME"), Some("/tmp/lar-home"));
    assert_eq!(env_get(&env, "TMPDIR"), Some("/tmp"));

    // LAR-computed SRCDEST appends last; without it the key is absent even
    // though a parent SRCDEST may exist (covered by the poison test).
    let env = sandbox::build_env_from_parent(
        direct_home,
        Some(Path::new("/tmp/build-x/srcdest")),
        None,
        None,
        None,
    );
    assert_eq!(env_keys(&env), ["PATH", "HOME", "TMPDIR", "SRCDEST"]);
    assert_eq!(env_get(&env, "SRCDEST"), Some("/tmp/build-x/srcdest"));
}

/// Direct-backend helper: HOME/TMPDIR derive from the build dir. Ambient
/// LANG/USER cannot change these values, so this is parallel-safe.
#[test]
fn makepkg_direct_env_computes_home_under_builddir() {
    let env = makepkg::direct_env(Path::new("/tmp/build-x"));
    assert_eq!(env_get(&env, "PATH"), Some(FIXED_PATH));
    assert_eq!(env_get(&env, "HOME"), Some("/tmp/build-x/.lar-home"));
    assert_eq!(env_get(&env, "TMPDIR"), Some("/tmp/build-x/.lar-home/tmp"));
    let keys = env_keys(&env);
    assert_eq!(&keys[..3], ["PATH", "HOME", "TMPDIR"]);
    for dropped in DROPPED {
        assert!(!keys.contains(dropped), "{dropped} must be dropped");
    }
    assert!(!keys.contains(&"SRCDEST"));
}

/// G1 acceptance 1 (argv shape) + §2.2 Option B: `--clearenv` before any
/// `--setenv`, minimal binds only, no whole-root bind, no network unshare
/// by default. G2 pin update: `-s` removed everywhere, inner token is the
/// absolute `/usr/bin/makepkg`, and `--unshare-user` is present (V0-S1 +
/// the empirical probe below: caller uid maps through, euid check passes).
#[test]
fn bwrap_argv_clearenv_first_and_minimal_binds() {
    let env = vec![
        ("PATH".to_owned(), FIXED_PATH.to_owned()),
        ("HOME".to_owned(), "/tmp/lar-home".to_owned()),
        ("TMPDIR".to_owned(), "/tmp".to_owned()),
    ];
    let argv = sandbox::bwrap_argv("/tmp/build-x", &env, false);
    assert_eq!(argv.first().map(String::as_str), Some("bwrap"));
    assert_eq!(argv.get(1).map(String::as_str), Some("--clearenv"));
    let clearenv_pos = position_of(&argv, "--clearenv").unwrap();
    let first_setenv_pos = position_of(&argv, "--setenv").unwrap();
    assert!(clearenv_pos < first_setenv_pos);

    assert!(has_triple(&argv, "--ro-bind", "/usr", "/usr"));
    assert!(has_triple(&argv, "--ro-bind", "/etc", "/etc"));
    assert!(has_triple(
        &argv,
        "--ro-bind",
        "/var/lib/pacman",
        "/var/lib/pacman"
    ));
    assert!(
        !has_triple(&argv, "--ro-bind", "/", "/"),
        "no whole-root bind"
    );
    assert!(has_triple(&argv, "--symlink", "usr/bin", "/bin"));
    assert!(has_triple(&argv, "--symlink", "usr/lib", "/lib"));
    assert!(has_triple(&argv, "--symlink", "usr/lib64", "/lib64"));
    assert!(has_pair(&argv, "--proc", "/proc"));
    assert!(has_pair(&argv, "--dev", "/dev"));
    assert!(has_pair(&argv, "--tmpfs", "/tmp"));
    assert!(has_pair(&argv, "--tmpfs", "/run"));
    assert!(has_pair(&argv, "--bind", "/tmp/build-x"));
    assert!(has_pair(&argv, "--chdir", "/tmp/build-x"));
    assert!(argv.contains(&"--new-session".to_owned()));
    assert!(argv.contains(&"--die-with-parent".to_owned()));
    assert!(!argv.iter().any(|a| a.starts_with("/home/")));
    assert!(!argv.contains(&"--unshare-net".to_owned()));
    assert!(!argv.iter().any(|a| a == "sh" || a == "bash" || a == "-c"));
    assert!(argv.contains(&"--unshare-user".to_owned()));
    assert!(!argv.contains(&"-s".to_owned()), "G2: no -s anywhere");
    assert_eq!(
        &argv[argv.len() - 2..],
        ["/usr/bin/makepkg", "--noconfirm"],
        "G2: absolute inner makepkg, no -s"
    );
    // Every allowlist entry becomes a --setenv triple, in order.
    let setenvs: Vec<&String> = argv
        .windows(3)
        .filter(|w| w[0] == "--setenv")
        .map(|w| &w[1])
        .collect();
    assert_eq!(setenvs, ["PATH", "HOME", "TMPDIR"]);
}

/// The `unshare_net` parameter exists for G2's offline phase: plumbed, but
/// G1's call site passes false (asserted above via the default argv).
#[test]
fn bwrap_argv_unshare_net_param_plumbed() {
    let env: Vec<(String, String)> = Vec::new();
    let offline = sandbox::bwrap_argv("/tmp/build-x", &env, true);
    assert!(offline.contains(&"--unshare-net".to_owned()));
    let networked = sandbox::bwrap_argv("/tmp/build-x", &env, false);
    assert!(!networked.contains(&"--unshare-net".to_owned()));
}

/// G1 acceptance 3: fail-closed backend resolution. Unknown → `Err`, never
/// `Direct`; `sandbox=true` with a known backend still means `Bwrap`.
#[test]
fn backend_from_config_fail_closed_matrix() {
    let cfg = |backend: &str, sandbox_flag: bool| BuildConfig {
        backend: backend.to_owned(),
        sandbox: sandbox_flag,
        offline: true,
    };
    assert!(matches!(
        Backend::from_config(&cfg("makepkg", false)),
        Ok(Backend::Direct)
    ));
    assert!(matches!(
        Backend::from_config(&cfg("bwrap", false)),
        Ok(Backend::Bwrap)
    ));
    assert!(matches!(
        Backend::from_config(&cfg("makepkg", true)),
        Ok(Backend::Bwrap)
    ));
    assert!(matches!(
        Backend::from_config(&cfg("bwrap", true)),
        Ok(Backend::Bwrap)
    ));
    assert!(Backend::from_config(&cfg("bogus", false)).is_err());
    // Unknown is an error even with sandbox=true (never silently Direct).
    assert!(Backend::from_config(&cfg("bogus", true)).is_err());
    assert!(Backend::from_config(&cfg("docker", false)).is_err());
}

fn save_env(keys: &[&'static str]) -> Vec<(&'static str, Option<OsString>)> {
    keys.iter().map(|k| (*k, std::env::var_os(k))).collect()
}

fn restore_env(saved: &[(&str, Option<OsString>)]) {
    for (key, value) in saved {
        match value {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }
}

/// G1 acceptance 1+2 against the public wrapper: with a poisoned parent
/// env, `build_env` yields exactly the gated allowlist and no poison name
/// or sentinel value reaches the bwrap argv. Sole env mutator in this
/// binary; originals are restored before any assertion runs.
#[test]
fn public_build_env_with_poisoned_parent_env() {
    const SENTINEL: &str = "lar-g1-sentinel-secret";
    let touched: &[&str] = &[
        "LANG",
        "USER",
        "LOGNAME",
        "SSH_AUTH_SOCK",
        "GH_TOKEN",
        "LAR_ESCALATOR",
        "LAR_STATE_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "GOPATH",
        "GNUPGHOME",
        "SRCDEST",
        "PKGDEST",
        "PKGEXT",
        "MAKEFLAGS",
        "PACKAGER",
        "GPGKEY",
    ];
    let saved = save_env(touched);

    std::env::set_var("SSH_AUTH_SOCK", "/tmp/lar-g1-sock");
    std::env::set_var("GH_TOKEN", SENTINEL);
    std::env::set_var("LAR_ESCALATOR", "/tmp/evil-sudo");
    std::env::set_var("LAR_STATE_DIR", "/poison/lar-state");
    std::env::set_var("DBUS_SESSION_BUS_ADDRESS", "unix:path=/poison/bus");
    std::env::set_var("CARGO_HOME", "/poison/cargo-home");
    std::env::set_var("RUSTUP_HOME", "/poison/rustup-home");
    std::env::set_var("GOPATH", "/poison/gopath");
    std::env::set_var("GNUPGHOME", "/poison/gnupg-home");
    std::env::set_var("SRCDEST", "/poison/srcdest");
    std::env::set_var("PKGDEST", "/poison/pkgdest");
    std::env::set_var("PKGEXT", ".pkg.tar.xz");
    std::env::set_var("MAKEFLAGS", "-j99-poison");
    std::env::set_var("PACKAGER", "Poison <poison@example.invalid>");
    std::env::set_var("GPGKEY", "DEADBEEFPOISON");

    // Case 1: LANG/LOGNAME invalid, USER valid.
    std::env::set_var("LANG", "bad;lang");
    std::env::set_var("USER", "valid_user1");
    std::env::set_var("LOGNAME", "bad name");
    let env1 = sandbox::build_env(Path::new("/tmp/build-x/.lar-home"), None);
    let argv1 = sandbox::bwrap_argv("/tmp/build-x", &env1, false);

    // Case 2: LANG/LOGNAME valid, USER invalid.
    std::env::set_var("LANG", "en_US.UTF-8");
    std::env::set_var("USER", "bad/name");
    std::env::set_var("LOGNAME", "valid.log-1");
    let env2 = sandbox::build_env(Path::new("/tmp/build-x/.lar-home"), None);

    restore_env(&saved);

    assert_eq!(env_keys(&env1), ["PATH", "HOME", "TMPDIR", "USER"]);
    assert_eq!(env_get(&env1, "USER"), Some("valid_user1"));
    assert_eq!(
        env_keys(&env2),
        ["PATH", "HOME", "TMPDIR", "LANG", "LOGNAME"]
    );
    for env in [&env1, &env2] {
        for dropped in DROPPED.iter().chain(&["SRCDEST"]) {
            assert!(
                !env_keys(env).contains(dropped),
                "{dropped} must not leak into the build env"
            );
        }
        assert!(
            !env.iter()
                .any(|(_, v)| v.contains(SENTINEL) || v.contains("/poison/")),
            "no poison value in build env: {env:?}"
        );
    }
    assert_eq!(argv1.get(1).map(String::as_str), Some("--clearenv"));
    assert!(position_of(&argv1, "--clearenv").unwrap() < position_of(&argv1, "--setenv").unwrap());
    for dropped in DROPPED.iter().chain(&["SRCDEST"]) {
        assert!(
            !argv1.iter().any(|a| a == dropped),
            "{dropped} must not appear in bwrap argv"
        );
    }
    assert!(
        !argv1
            .iter()
            .any(|a| a.contains(SENTINEL) || a.contains("/poison/")),
        "no poison value in bwrap argv: {argv1:?}"
    );
}

/// G1 acceptance 4 (empirical, manual only): a fixture PKGBUILD dumps its
/// environment to `$srcdir/env.txt`; with sentinel secrets planted in
/// LAR's env, neither backend's env.txt may contain them.
///
/// Manual run (needs real `bwrap` and `makepkg` on PATH; runs real builds
/// in a temp dir):
///   cargo test --test sandbox_isolation_tests empirical_env_txt -- --ignored --nocapture
///
/// Ignored by default: V0-S1 covers the bwrap-on-this-kernel spike, and
/// the default suite must not depend on bwrap availability.
#[test]
#[ignore = "empirical bwrap/makepkg probe; see doc comment for the manual command"]
fn empirical_env_txt_contains_no_planted_secret() {
    const SENTINEL: &str = "lar-g1-sentinel-secret";
    const PKGBUILD: &str = "\
pkgname=lar-g1-probe\n\
pkgver=1.0\n\
pkgrel=1\n\
pkgdesc='env probe'\n\
arch=('any')\n\
license=('MIT')\n\
package() {\n\
  env | sort > \"$srcdir/env.txt\"\n\
  install -Dm644 \"$srcdir/env.txt\" \"$pkgdir/usr/share/lar-g1-probe/env.txt\"\n\
}\n";

    std::env::set_var("GH_TOKEN", SENTINEL);
    std::env::set_var("SSH_AUTH_SOCK", "/tmp/lar-g1-sock");

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root =
        std::env::temp_dir().join(format!("lar-g1-empirical-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();

    let run_case = |name: &str, use_bwrap: bool| -> (String, std::path::PathBuf) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("PKGBUILD"), PKGBUILD).unwrap();
        let output = if use_bwrap {
            // G2: argv now carries `--unshare-user`; this probe passing is
            // the empirical euid evidence for including it (caller uid
            // maps through, makepkg's refuse-root check passes). argv[0]
            // resolution happens here at the spawn site, as in makepkg.rs.
            let env = sandbox::build_env(Path::new("/tmp/lar-home"), None);
            let argv = sandbox::bwrap_argv(dir.to_str().unwrap(), &env, false);
            std::process::Command::new(lar_lib::pacman::tool_path(&argv[0]))
                .args(&argv[1..])
                .current_dir(&dir)
                .output()
                .unwrap()
        } else {
            let env = makepkg::direct_env(&dir);
            std::fs::create_dir_all(dir.join(".lar-home").join("tmp")).unwrap();
            std::process::Command::new(lar_lib::pacman::tool_path("makepkg"))
                .args(["--noconfirm"])
                .current_dir(&dir)
                .env_clear()
                .envs(env)
                .output()
                .unwrap()
        };
        assert!(
            output.status.success(),
            "{name} makepkg failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let content = std::fs::read_to_string(dir.join("src").join("env.txt")).unwrap();
        (content, dir)
    };

    let (bwrap_env, _bwrap_dir) = run_case("bwrap", true);
    let (direct_env, direct_dir) = run_case("direct", false);
    let _ = std::fs::remove_dir_all(&root);

    for (label, content) in [("bwrap", &bwrap_env), ("direct", &direct_env)] {
        assert!(
            !content.contains(SENTINEL),
            "{label} env.txt leaks sentinel"
        );
        assert!(
            !content.contains("GH_TOKEN="),
            "{label} env.txt leaks GH_TOKEN"
        );
        assert!(
            !content.contains("SSH_AUTH_SOCK"),
            "{label} env.txt leaks SSH_AUTH_SOCK"
        );
        assert!(
            content.contains(&format!("PATH={FIXED_PATH}")),
            "{label} env.txt must carry the fixed PATH:\n{content}"
        );
    }
    assert!(bwrap_env.contains("HOME=/tmp/lar-home"), "{bwrap_env}");
    assert!(
        direct_env.contains(&format!("HOME={}", direct_dir.join(".lar-home").display())),
        "{direct_env}"
    );
}
