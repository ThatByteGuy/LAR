//! G2 two-phase offline builds (blueprint §2.3, D2 adopted): no `-s`
//! anywhere, phase-1 `--verifysource` networked vs phase-2 offline
//! (`--unshare-net`), `pacman -T` deps decisions, V0-shaped failure
//! classification, phase-boundary TOCTOU, and the `build.offline=false`
//! networked shape.
//!
//! Parallel-safety: every test except the `#[ignore]`d empirical probe is
//! pure (literal argv/env, injected strings, in-memory hashes) and mutates
//! no process env.
//!
//! Empirical probe (manual, needs real `bwrap` + `makepkg`:
//!   cargo test --test twophase_tests empirical -- --ignored --nocapture
//! runs a trivial offline two-phase build (also proving `--unshare-user`)
//! and a `curl`-in-`build()` fixture classified `NeedsNetwork`. The
//! default suite never depends on network, root, or bwrap availability.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures are valid by construction"
)]

use lar_lib::config::{Config, ConfigKey};
use lar_lib::makepkg::{self, PhaseOutcome};
use lar_lib::pacman::{self, DepsDecision};
use lar_lib::pkgbuild::Pkgbuild;
use lar_lib::sandbox;
use std::path::Path;

fn literal_env() -> Vec<(String, String)> {
    vec![
        ("PATH".to_owned(), sandbox_fixed_path()),
        ("HOME".to_owned(), "/tmp/lar-home".to_owned()),
        ("TMPDIR".to_owned(), "/tmp".to_owned()),
        ("SRCDEST".to_owned(), "/tmp/build-x/srcdest".to_owned()),
    ]
}

fn sandbox_fixed_path() -> String {
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned()
}

/// No `-s` token in either backend's argv, any phase (pure pins).
#[test]
fn no_dash_s_in_either_backend_argv() {
    let env = literal_env();
    for args in [
        makepkg::VERIFYSOURCE_ARGS,
        makepkg::BUILD_ARGS,
        makepkg::PACKAGELIST_ARGS,
    ] {
        for offline in [true, false] {
            let argv = sandbox::bwrap_argv_phase("/tmp/build-x", &env, offline, args);
            assert!(
                !argv.contains(&"-s".to_owned()),
                "bwrap phase argv must never contain -s: {argv:?}"
            );
            assert_eq!(
                argv.get(argv.len() - 1 - args.len()),
                Some(&"/usr/bin/makepkg".to_owned()),
                "inner token is the absolute makepkg path: {argv:?}"
            );
        }
        let direct = makepkg::direct_makepkg_argv(args);
        assert!(
            !direct.contains(&"-s".to_owned()),
            "direct argv must never contain -s: {direct:?}"
        );
        assert_eq!(
            direct,
            args.iter().map(ToString::to_string).collect::<Vec<_>>()
        );
    }
    // The back-compatible wrapper is the networked build shape.
    let wrap = sandbox::bwrap_argv("/tmp/build-x", &env, false);
    assert!(!wrap.contains(&"-s".to_owned()));
    assert_eq!(&wrap[wrap.len() - 2..], ["/usr/bin/makepkg", "--noconfirm"]);
}

/// Phase 1 is networked (no `--unshare-net`); phase 2 offline has it.
#[test]
fn phase1_networked_phase2_offline_argv() {
    let env = literal_env();
    let phase1 = sandbox::bwrap_argv_phase("/tmp/build-x", &env, false, makepkg::VERIFYSOURCE_ARGS);
    assert!(!phase1.contains(&"--unshare-net".to_owned()));
    assert_eq!(phase1.last().map(String::as_str), Some("--verifysource"));
    // SRCDEST travels in the env (-> --setenv), the phase handoff.
    assert!(phase1
        .windows(3)
        .any(|w| w[0] == "--setenv" && w[1] == "SRCDEST" && w[2] == "/tmp/build-x/srcdest"));

    let phase2 = sandbox::bwrap_argv_phase("/tmp/build-x", &env, true, makepkg::BUILD_ARGS);
    assert!(phase2.contains(&"--unshare-net".to_owned()));
    assert_eq!(phase2.last().map(String::as_str), Some("--noconfirm"));
}

/// `pacman -T` output parsing + deps decision helpers + labels.
#[test]
fn pacman_t_parsing_and_deps_decisions() {
    assert_eq!(
        pacman::parse_pacman_t_output("foo\n\nbar>=1\nfoo\n  baz  \n"),
        ["foo", "bar>=1", "baz"]
    );
    assert!(pacman::parse_pacman_t_output("").is_empty());
    assert!(pacman::parse_pacman_t_output("\n\n").is_empty());

    assert_eq!(pacman::dep_base_name("gcc>=12"), "gcc");
    assert_eq!(pacman::dep_base_name("foo=1.0-1"), "foo");
    assert_eq!(pacman::dep_base_name("plain-dep"), "plain-dep");
    assert_eq!(pacman::dep_base_name("lib<=2"), "lib");

    // Satisfied.
    let ready = pacman::decide_missing_deps(&[], &[]);
    assert_eq!(ready, DepsDecision::Ready);
    assert_eq!(pacman::deps_decision_label(&ready, false), "deps-satisfied");
    assert_eq!(pacman::deps_decision_label(&ready, true), "deps-satisfied");

    // Missing repo deps: consent installs, decline is labelled.
    let miss = pacman::decide_missing_deps(&["cmake".to_owned()], &[]);
    assert_eq!(miss, DepsDecision::InstallMissing(vec!["cmake".to_owned()]));
    assert_eq!(pacman::deps_decision_label(&miss, true), "deps-install");
    assert_eq!(pacman::deps_decision_label(&miss, false), "deps-declined");

    // AUR-only refuses, alone or mixed with repo deps.
    for (repo, aur) in [(vec![], vec!["aurdep"]), (vec!["cmake"], vec!["aurdep"])] {
        let repo: Vec<String> = repo.into_iter().map(ToOwned::to_owned).collect();
        let aur: Vec<String> = aur.into_iter().map(ToOwned::to_owned).collect();
        let decision = pacman::decide_missing_deps(&repo, &aur);
        assert_eq!(
            decision,
            DepsDecision::RefuseAurOnly {
                repo_missing: repo,
                aur_only: aur,
            }
        );
        assert_eq!(
            pacman::deps_decision_label(&decision, true),
            "aur-only-deps"
        );
        assert_eq!(
            pacman::deps_decision_label(&decision, false),
            "aur-only-deps"
        );
    }

    // Pure argv shapes (spawn sites resolve argv[0] via tool_path).
    assert_eq!(
        pacman::missing_deps_argv(&["a".to_owned(), "b".to_owned()]),
        ["pacman", "-T", "a", "b"]
    );
    assert_eq!(pacman::repo_info_argv("gcc>=12"), ["pacman", "-Si", "gcc"]);
    assert_eq!(
        pacman::install_deps_argv("/usr/bin/sudo", &["cmake".to_owned()]).unwrap(),
        [
            "/usr/bin/sudo",
            "pacman",
            "-S",
            "--needed",
            "--noconfirm",
            "cmake"
        ]
    );
    assert!(pacman::install_deps_argv("/usr/bin/sudo", &[]).is_err());
}

/// Outcome classification from V0-shaped stderr fixtures
/// (target/v0-spikes/logs/s5-*.log verbatim shapes).
#[test]
fn outcome_classification_from_v0_shapes() {
    // Network-in-build under --unshare-net (s5-network): exit 4.
    let network = "==> Starting build()...\n\
                   curl: (6) Could not resolve host: example.com\n\
                   ==> ERROR: A failure occurred in build().\n    Aborting...\n";
    let out = makepkg::classify_build_failure(network, Some(4));
    assert!(matches!(out, PhaseOutcome::NeedsNetwork(_)), "{out:?}");
    assert_eq!(out.label(), "needs-network");
    assert!(out.output().unwrap().contains("Could not resolve host"));

    // Sum mismatch (s5-summismatch): exit 1.
    let integrity = "==> Validating source files with sha256sums...\n\
                     \u{20}   hello2.txt ... FAILED\n\
                     ==> ERROR: One or more files did not pass the validity check!\n";
    let out = makepkg::classify_build_failure(integrity, Some(1));
    assert!(matches!(out, PhaseOutcome::IntegrityFailed(_)), "{out:?}");
    assert_eq!(out.label(), "integrity-failed");

    // Compile/other failure: plain Failed.
    let compile = "gcc -c foo.c\nfoo.c:1:1: error: boom\n\
                   ==> ERROR: A failure occurred in build().\n    Aborting...\n";
    let out = makepkg::classify_build_failure(compile, Some(4));
    assert!(matches!(out, PhaseOutcome::Failed(_)), "{out:?}");
    assert_eq!(out.label(), "failed");

    // Missing deps (s5-missingdep): exit 8, names parsed from the block.
    let deps = "==> Missing dependencies:\n  -> lar-v0-nonexistent-dep-xyz\n\
                ==> ERROR: Could not resolve all dependencies.\n";
    let out = makepkg::classify_build_failure(deps, Some(8));
    assert_eq!(
        out,
        PhaseOutcome::DepsMissing(vec!["lar-v0-nonexistent-dep-xyz".to_owned()])
    );
    assert_eq!(out.label(), "deps-missing");
    assert_eq!(
        makepkg::parse_missing_deps_output(deps),
        ["lar-v0-nonexistent-dep-xyz"]
    );

    // Precedence: integrity beats a network marker in the same output.
    let both = format!("{integrity}curl: (6) Could not resolve host: x\n");
    let out = makepkg::classify_build_failure(&both, Some(1));
    assert!(matches!(out, PhaseOutcome::IntegrityFailed(_)), "{out:?}");
}

/// F7: PGP failures are integrity; network markers need a fetch context.
#[test]
fn classification_pgp_integrity_and_narrowed_network() {
    // PGP validity-step shapes classify as integrity failures.
    for pgp in [
        "==> ERROR: One or more PGP signatures did not validate!\n",
        "gpg: BAD signature from \"packager@example.invalid\"\n\
         ==> ERROR: One or more files did not pass the validity check!\n",
        "gpg: BAD signature from key DEADBEEF\n==> ERROR: A failure occurred in build().\n",
    ] {
        let out = makepkg::classify_build_failure(pgp, Some(1));
        assert!(
            matches!(out, PhaseOutcome::IntegrityFailed(_)),
            "PGP shape must be integrity: {out:?} from {pgp:?}"
        );
        assert_eq!(out.label(), "integrity-failed");
    }

    // Compile/test output merely mentioning a network phrase, with no
    // fetch-tool token anywhere, stays a plain failure (probes):
    // - a gcc error mentioning a refused test-server connection;
    // - a test-runner line;
    // - boundary traps: `good`/`digitizer` must not count as `go`/`git`.
    for compile in [
        "gcc -c x.c\nx.c:10:5: error: could not connect to test server: connection refused\n\
         ==> ERROR: A failure occurred in build().\n    Aborting...\n",
        "running 4 tests\ntest_server ... FAILED: Connection refused\nerror: test failed\n",
        "good grief: connection refused from the digitizer driver\nerror: boom\n",
    ] {
        let out = makepkg::classify_build_failure(compile, Some(4));
        assert!(
            matches!(out, PhaseOutcome::Failed(_)),
            "non-fetch mention must stay Failed: {out:?} from {compile:?}"
        );
    }

    // Fetch contexts still classify as needs-network:
    // - git line carries both the token (.git boundary) and markers;
    // - cargo: tool on one line, its download/DNS errors on later lines
    //   (output-level fetch context).
    for fetch in [
        "Cloning into 'x'...\n\
         fatal: unable to access 'https://example.com/x.git/': Could not resolve host: example.com\n\
         ==> ERROR: A failure occurred in build().\n",
        "cargo build --release\n\
         error: failed to download from `https://crates.io/api/v1/crates/demo/1.0.0/download`\n\
         Caused by:\n  Name or service not known (dns error)\n\
         ==> ERROR: A failure occurred in build().\n",
        "go: downloading example.com/demo v1.0.0\n\
         go: example.com/demo@v1.0.0: dial tcp 10.0.0.1:443: connect: connection refused\n",
    ] {
        let out = makepkg::classify_build_failure(fetch, Some(4));
        assert!(
            matches!(out, PhaseOutcome::NeedsNetwork(_)),
            "fetch context must be NeedsNetwork: {out:?} from {fetch:?}"
        );
        assert_eq!(out.label(), "needs-network");
    }
}

/// F14: the consented-install argv builder refuses dangerous dep specs.
#[test]
fn install_deps_argv_rejects_dangerous_specs() {
    for bad in [
        "--config=/tmp/evil.conf",
        "-Syu",
        "",
        "foo bar",
        "foo>=1 2",
        "foo;rm -rf",
        "foo|bar",
        "foo$(touch /tmp/pwned)",
        "/abs/path",
        "foo>= ",
        ">=1.0",
    ] {
        let err = pacman::install_deps_argv("/usr/bin/sudo", &[bad.to_owned()]).unwrap_err();
        assert!(
            err.to_string().contains("invalid build dependency spec"),
            "{bad:?} must be refused by the builder: {err}"
        );
        assert!(pacman::validate_dep_spec(bad).is_err(), "{bad:?}");
    }
    for ok in [
        "cmake",
        "gcc>=12",
        "libfoo.so.1",
        "libstdc++",
        "foo=1:2.0-1",
        "python-setuptools",
        "foo<=3.1",
    ] {
        assert!(pacman::validate_dep_spec(ok).is_ok(), "{ok:?}");
        let argv = pacman::install_deps_argv("/usr/bin/sudo", &[ok.to_owned()]).unwrap();
        assert_eq!(argv.last().map(String::as_str), Some(ok));
        assert!(!argv.iter().any(|a| a == "--config=/tmp/evil.conf"));
    }
    // One bad spec poisons the whole argv (no partial spawn shape).
    assert!(pacman::install_deps_argv(
        "/usr/bin/sudo",
        &["cmake".to_owned(), "--config=/tmp/evil.conf".to_owned()],
    )
    .is_err());
}

/// TOCTOU: recomputed staged-set hash must equal the analyzed hash.
#[test]
fn toctou_mismatch_refused() {
    let entries: Vec<(&str, &[u8])> =
        vec![("PKGBUILD", b"pkgname=x\n"), ("helper.sh", b"echo hi\n")];
    let analyzed = lar_lib::analyzer::staged_set_hash(&entries);
    assert!(makepkg::verify_staged_hash(&analyzed, &analyzed).is_ok());

    let mutated: Vec<(&str, &[u8])> =
        vec![("PKGBUILD", b"pkgname=x\n"), ("helper.sh", b"echo pwned\n")];
    let recomputed = lar_lib::analyzer::staged_set_hash(&mutated);
    assert_ne!(analyzed, recomputed);
    let err = makepkg::verify_staged_hash(&analyzed, &recomputed).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("TOCTOU"), "{msg}");
    assert!(msg.contains(&analyzed), "{msg}");
    assert!(msg.contains(&recomputed), "{msg}");
}

/// `build.offline=false`: single labelled NETWORKED build shape (pure
/// parts): no `--unshare-net`, no `-s`, exact §2.3 banner.
#[test]
fn offline_false_is_networked_shape() {
    let mut cfg = Config::default();
    assert!(cfg.build.offline, "D2 default: offline-by-default");
    assert_eq!(cfg.get_setting("build.offline").as_deref(), Some("true"));
    assert!(ConfigKey::BuildOffline.name() == "build.offline");
    lar_lib::config::apply_set(&mut cfg, "build.offline", "false").unwrap();
    assert!(!cfg.build.offline);
    assert_eq!(cfg.get_setting("build.offline").as_deref(), Some("false"));

    let env = literal_env();
    let networked =
        sandbox::bwrap_argv_phase("/tmp/build-x", &env, cfg.build.offline, makepkg::BUILD_ARGS);
    assert!(!networked.contains(&"--unshare-net".to_owned()));
    assert!(!networked.contains(&"-s".to_owned()));
    assert_eq!(
        &networked[networked.len() - 2..],
        ["/usr/bin/makepkg", "--noconfirm"]
    );
    let direct = makepkg::direct_makepkg_argv(makepkg::BUILD_ARGS);
    assert!(!direct.contains(&"-s".to_owned()));

    // Exact blueprint §2.3 banner wording.
    assert_eq!(
        makepkg::networked_banner(),
        "WARNING: NETWORKED BUILD \u{2014} build code can reach the network \
         (environment is still scrubbed; filesystem containment as configured)"
    );
    // Direct-backend offline residual is in the warning text.
    assert!(makepkg::direct_offline_warning().contains("by convention only"));
}

/// PKGBUILD makedepends/checkdepends extraction + RPC cross-check union.
#[test]
fn pkgbuild_deps_extraction_and_rpc_cross_check() {
    let raw = "\
pkgname=demo\n\
pkgver=1.0\n\
pkgrel=1\n\
arch=('any')\n\
makedepends=('gcc>=12' 'cmake')\n\
makedepends+=('ninja')\n\
checkdepends=('pytest')\n\
build() { :; }\n";
    let parsed = Pkgbuild::parse(raw).unwrap();
    assert_eq!(parsed.makedepends, ["gcc>=12", "cmake", "ninja"]);
    assert_eq!(parsed.checkdepends, ["pytest"]);
    assert_eq!(
        lar_lib::pkgbuild::extract_makedepends(&parsed.globals),
        parsed.makedepends
    );
    assert_eq!(
        lar_lib::pkgbuild::extract_checkdepends(&parsed.globals),
        parsed.checkdepends
    );

    let rpc = lar_lib::aur::AurPackage {
        name: "demo".to_owned(),
        version: "1.0-1".to_owned(),
        maintainer: None,
        description: None,
        votes: None,
        popularity: None,
        depends: None,
        make_depends: Some(vec!["cmake".to_owned(), "meson".to_owned()]),
        base: None,
        submitted: None,
        last_modified: None,
    };
    let mut parsed_all = parsed.makedepends.clone();
    parsed_all.extend(parsed.checkdepends.iter().cloned());
    let cross = lar_lib::aur::merge_build_depends(&parsed_all, &rpc);
    assert_eq!(
        cross.merged,
        ["gcc>=12", "cmake", "ninja", "pytest", "meson"]
    );
    assert_eq!(cross.only_in_rpc, ["meson"]);
    assert_eq!(cross.only_in_pkgbuild, ["gcc>=12", "ninja", "pytest"]);
}

/// Empirical (manual only): real bwrap two-phase builds. The trivial
/// fixture proves phase 1 + offline phase 2 (incl. `--unshare-user`)
/// succeed end to end; the curl fixture proves offline classification.
#[test]
#[ignore = "empirical bwrap/makepkg probe; see doc comment for the manual command"]
fn empirical_two_phase_bwrap_offline() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root =
        std::env::temp_dir().join(format!("lar-g2-empirical-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();

    let run_phase = |dir: &Path, net_off: bool, args: &[&str]| {
        std::fs::create_dir_all(dir.join("srcdest")).unwrap();
        let env = sandbox::build_env(Path::new("/tmp/lar-home"), Some(&dir.join("srcdest")));
        let argv = sandbox::bwrap_argv_phase(dir.to_str().unwrap(), &env, net_off, args);
        std::process::Command::new(pacman::tool_path(&argv[0]))
            .args(&argv[1..])
            .current_dir(dir)
            .output()
            .unwrap()
    };

    // Fixture A: trivial no-source package, offline phase 2 must succeed.
    let dir_a = root.join("trivial");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::write(
        dir_a.join("PKGBUILD"),
        "\
pkgname=lar-g2-probe\n\
pkgver=1.0\n\
pkgrel=1\n\
pkgdesc='two-phase probe'\n\
arch=('any')\n\
license=('MIT')\n\
package() {\n\
  echo hello > \"$srcdir/hello.txt\"\n\
  install -Dm644 \"$srcdir/hello.txt\" \"$pkgdir/usr/share/lar-g2-probe/hello.txt\"\n\
}\n",
    )
    .unwrap();
    let p1 = run_phase(&dir_a, false, makepkg::VERIFYSOURCE_ARGS);
    let p2 = run_phase(&dir_a, true, makepkg::BUILD_ARGS);
    let artifact_a = std::fs::read_dir(&dir_a)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .any(|p| makepkg::is_package_artifact(&p));

    // Fixture B: curl inside build() must fail offline, classified.
    let dir_b = root.join("network");
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::write(
        dir_b.join("PKGBUILD"),
        "\
pkgname=lar-g2-netprobe\n\
pkgver=1.0\n\
pkgrel=1\n\
pkgdesc='network-in-build probe'\n\
arch=('any')\n\
license=('MIT')\n\
build() {\n\
  curl -fsSL https://example.com/ > /dev/null\n\
}\n\
package() {\n\
  install -d \"$pkgdir/usr/share/lar-g2-netprobe\"\n\
}\n",
    )
    .unwrap();
    let q1 = run_phase(&dir_b, false, makepkg::VERIFYSOURCE_ARGS);
    let q2 = run_phase(&dir_b, true, makepkg::BUILD_ARGS);
    let q2_text = format!(
        "{}{}",
        String::from_utf8_lossy(&q2.stdout),
        String::from_utf8_lossy(&q2.stderr)
    );
    let _ = std::fs::remove_dir_all(&root);

    assert!(
        p1.status.success(),
        "phase1 verifysource failed: {}",
        String::from_utf8_lossy(&p1.stderr)
    );
    assert!(
        p2.status.success(),
        "offline phase2 failed (unshare-user/euid?): {}",
        String::from_utf8_lossy(&p2.stderr)
    );
    assert!(artifact_a, "offline phase2 produced no artifact");
    assert!(q1.status.success(), "network fixture phase1 failed");
    assert!(!q2.status.success(), "curl fixture must fail offline");
    let classified = makepkg::classify_build_failure(&q2_text, q2.status.code());
    assert!(
        matches!(classified, PhaseOutcome::NeedsNetwork(_)),
        "expected NeedsNetwork, got {classified:?}:\n{q2_text}"
    );
}
