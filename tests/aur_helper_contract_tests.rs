//! CachyOS cachy-update integration contract: the auto-updater drives
//! every supported AUR helper with the exact invocations below, and
//! any nonzero exit is silently treated as "no AUR updates" (stderr
//! is discarded), so the shapes pinned here are the difference
//! between a working integration and a permanently silent one.
//!
//! Contract (from CachyOS/cachy-update `src/lib/check_updates.sh`
//! and `src/lib/update.sh`):
//! - check: `"$helper" --color never "${devel_flag[@]}" -Qua`
//!   (devel_flag is `--devel` when the user enabled devel support),
//!   wrapped in `timeout ${update_check_timeout}` (default 30s),
//!   stdin `/dev/null`; stdout is parsed as `name old -> new` lines
//!   (leading/multiple spaces collapsed, lines ending `[ignored]`
//!   dropped, name taken as `$1`); ANY nonzero exit other than the
//!   timeout's 124 means "no AUR updates".
//! - apply: `"$helper" --color never "${devel_flag[@]}" -Sua` on an
//!   interactive terminal; nonzero exit warns and the flow continues.
//!
//! Host duality: `pacman::tool_path` prefers the fixed `/usr/bin`
//! entry (K item 2), so on hosts with a real pacman the PATH fake
//! below is shadowed and the host's real `-Qm` list is queried — the
//! wiremock server then knows nothing, so no candidate can materialize
//! and stdout must stay empty/well-formed. On hosts without it (CI
//! runners) the fake is in effect and the exact contract content is
//! asserted. Both branches must hold on their respective hosts; the
//! exact-shape assertions never run against a real host's package
//! list, so they cannot flake on it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test constants and fixtures are valid by construction"
)]
use std::path::Path;
use std::process::{Command, Stdio};

/// True when the PATH pacman fake can actually take effect (no fixed
/// `/usr/bin/pacman` to shadow it — K item 2 tool resolution).
fn fake_pacman_wins() -> bool {
    !Path::new("/usr/bin/pacman").exists()
}

/// The child PATH for the pacman fake: the fake dir first (it wins on
/// hosts without a fixed `/usr/bin/pacman`), then the real system
/// dirs. The trailing system dirs are not optional decoration: on
/// hosts where tool resolution DOES use the fixed `/usr/bin/pacman`,
/// that pacman's GPGME engine discovery needs a PATH containing
/// `/usr/bin` — a fake-only PATH makes `pacman -Qm` fail with bogus
/// "invalid crypto engine / PGP signature" errors and exit 1.
fn child_path(fake_dir: &Path) -> String {
    format!("{}:/usr/bin:/bin", fake_dir.to_string_lossy())
}

fn isolated_child(home: &Path, uri: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lar"));
    cmd.env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("LAR_STATE_DIR")
        .env_remove("LAR_ESCALATOR")
        .env("LAR_AUR_RPC_URL", format!("{uri}/rpc/v5"))
        .env("LAR_AUR_CGIT_URL", format!("{uri}/cgit/aur.git/plain"));
    cmd
}

/// Writes an executable fake `pacman` whose `-Qm` prints `lines`
/// (empty `lines` = no foreign packages) and exits 0.
fn fake_pacman_dir(home: &Path, lines: &[&str]) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = home.join("bin");
    std::fs::create_dir_all(&dir).unwrap();
    let mut script = String::from("#!/bin/sh\n[ \"$1\" = \"-Qm\" ] || exit 0\n");
    for line in lines {
        script.push_str(&format!("printf '%s\\n' '{line}'\n"));
    }
    let pacman = dir.join("pacman");
    std::fs::write(&pacman, script).unwrap();
    std::fs::set_permissions(&pacman, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn run_with_stdin(cmd: &mut Command, input: &[u8]) -> std::process::Output {
    use std::io::Write as _;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn stdout_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn rpc_results(pkgs: &[(&str, &str)]) -> serde_json::Value {
    serde_json::json!({
        "version": 5,
        "type": "multiinfo",
        "resultcount": pkgs.len(),
        "results": pkgs.iter().map(|(name, version)| serde_json::json!({
            "Name": name,
            "Version": version,
            "PackageBase": name,
            "Maintainer": "someone",
            "Description": "contract test fixture",
            "NumVotes": 1,
            "Popularity": 1.0
        })).collect::<Vec<_>>(),
    })
}

/// Every stdout line must be exactly `name old -> new` — four
/// single-space-separated tokens with `->` third — which is what
/// cachy-update's `sed`/`awk` parsing accepts. Holds on every host,
/// fake or real.
fn assert_contract_line_shape(stdout: &str) {
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split(' ').collect();
        assert_eq!(
            tokens.len(),
            4,
            "contract line must be `name old -> new` (single spaces): {line:?}"
        );
        assert_eq!(
            tokens[2], "->",
            "contract line must carry `old -> new`: {line:?}"
        );
        assert!(
            !tokens[0].is_empty() && !tokens[1].is_empty() && !tokens[3].is_empty(),
            "contract line tokens must be non-empty: {line:?}"
        );
    }
}

/// Pins the shape helper itself, so a wrong helper cannot pass
/// silently on hosts where the query stdout happens to be empty.
#[test]
fn contract_line_shape_helper_accepts_good_and_rejects_bad() {
    assert_contract_line_shape("fakepkg 1.0-1 -> 2.0-1\n");
    assert_contract_line_shape("a 1:2.3-4 -> 1:2.4-1\nb 0.1-1 -> 0.2-1\n");
    assert_contract_line_shape("");
    // Three tokens (`name -> new`) is NOT the contract shape.
    let bad3 = std::panic::catch_unwind(|| assert_contract_line_shape("foo -> bar\n"));
    assert!(bad3.is_err(), "3-token line must fail the shape check");
    // Missing `->` arrow.
    let bad_arrow = std::panic::catch_unwind(|| assert_contract_line_shape("foo 1.0-1 2.0-1\n"));
    assert!(
        bad_arrow.is_err(),
        "missing arrow must fail the shape check"
    );
    // Double spaces.
    let bad_spaces =
        std::panic::catch_unwind(|| assert_contract_line_shape("foo  1.0-1 -> 2.0-1\n"));
    assert!(
        bad_spaces.is_err(),
        "double spaces must fail the shape check"
    );
}

// --- the contract line format itself (no binary, no host) -------------------

#[test]
fn qua_line_formats_the_contract_shape() {
    let cand = lar_lib::aur::UpdateCandidate {
        name: "demo".to_owned(),
        installed: "1.0-1".to_owned(),
        available: "2.0-1".to_owned(),
    };
    assert_eq!(lar_lib::aur::qua_line(&cand), "demo 1.0-1 -> 2.0-1");
}

// --- the check invocation: `--color never --devel -Qua` ---------------------

#[tokio::test]
async fn cachy_check_invocation_succeeds_with_empty_foreign_set() {
    // The verbatim cachy-update check call, stdin closed like
    // `< /dev/null`. Exit MUST be 0 (any other nonzero is silently
    // read as "no AUR updates" — indistinguishable from a broken
    // helper), and stdout must carry only well-formed contract lines.
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/rpc/v5/info"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(rpc_results(&[])))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    let pacman_dir = fake_pacman_dir(home.path(), &[]);
    let mut cmd = isolated_child(home.path(), &server.uri());
    cmd.env("PATH", child_path(&pacman_dir));
    cmd.args(["--color", "never", "--devel", "-Qua"]);
    let out = run_with_stdin(&mut cmd, b"");
    assert_eq!(
        out.status.code(),
        Some(0),
        "the check invocation must exit 0; stderr: {}",
        stderr_of(&out)
    );
    assert_contract_line_shape(&stdout_of(&out));
}

#[tokio::test]
async fn cachy_check_invocation_lists_strictly_newer_packages() {
    // fake -Qm: fakepkg (AUR newer -> listed), stalepkg (AUR older ->
    // downgrade-shaped, stderr only), ghostpkg (not in AUR -> stderr
    // only). The stdout contract is the single update line and
    // nothing else.
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/rpc/v5/info"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(rpc_results(&[("fakepkg", "2.0-1"), ("stalepkg", "8.0-1")])),
        )
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    let pacman_dir = fake_pacman_dir(
        home.path(),
        &["fakepkg 1.0-1", "stalepkg 9.0-1", "ghostpkg 1.0-1"],
    );
    let mut cmd = isolated_child(home.path(), &server.uri());
    cmd.env("PATH", child_path(&pacman_dir));
    cmd.args(["--color", "never", "--devel", "-Qua"]);
    let out = run_with_stdin(&mut cmd, b"");
    assert_eq!(
        out.status.code(),
        Some(0),
        "updates existing must still exit 0 (that is the whole contract); \
         stderr: {}",
        stderr_of(&out)
    );
    let stdout = stdout_of(&out);
    let stderr = stderr_of(&out);
    assert_contract_line_shape(&stdout);
    if fake_pacman_wins() {
        assert_eq!(
            stdout, "fakepkg 1.0-1 -> 2.0-1\n",
            "stdout must be exactly the contract line for the one update"
        );
        assert!(
            !stdout.contains("stalepkg"),
            "downgrade-shaped packages must not ride the update stdout"
        );
        assert!(
            stderr.contains("stalepkg") && stderr.contains("downgrade-shaped"),
            "downgrade-shaped packages are reported, never silent: {stderr}"
        );
        assert!(
            stderr.contains("ghostpkg") && stderr.contains("not in AUR"),
            "not-in-AUR packages are reported on stderr: {stderr}"
        );
    } else {
        // Real pacman shadowed the fake: the host's foreign list is
        // queried, the mock knows none of it, so stdout carries no
        // candidate lines — the shape check above still holds.
        assert!(
            stdout.is_empty(),
            "with the host's real -Qm list and a mock that knows nothing, \
             stdout must stay empty: {stdout:?}"
        );
    }
}

// --- the apply invocation: `--color never --devel -Sua` ---------------------

#[tokio::test]
async fn cachy_apply_invocation_maps_to_update_and_noops_cleanly() {
    // `-Sua` must reach the update flow (not clap's rejection) and,
    // with nothing to update, exit 0 without building or prompting.
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/rpc/v5/info"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(rpc_results(&[])))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    let pacman_dir = fake_pacman_dir(home.path(), &[]);
    let mut cmd = isolated_child(home.path(), &server.uri());
    cmd.env("PATH", child_path(&pacman_dir));
    cmd.args(["--color", "never", "--devel", "-Sua"]);
    let out = run_with_stdin(&mut cmd, b"");
    assert_eq!(
        out.status.code(),
        Some(0),
        "the apply invocation with nothing to update must exit 0; \
         stderr: {}",
        stderr_of(&out)
    );
    let combined = format!("{}{}", stdout_of(&out), stderr_of(&out));
    assert!(
        combined.contains("update:"),
        "the invocation must reach the update flow (not a clap error): {combined}"
    );
}

// --- position independence and the `updates` subcommand ---------------------

#[tokio::test]
async fn flags_before_or_after_the_shorthand_both_work() {
    // cachy-update puts flags BEFORE the shorthand; scripts and humans
    // put them after. Both orders must map. (`--noconfirm -Syu` used
    // to fail: the old shim only looked at argv[1].)
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/rpc/v5/info"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(rpc_results(&[])))
        .mount(&server)
        .await;
    for args in [
        vec!["--json", "-Qua"],
        vec!["-Qua", "--json"],
        vec!["--color", "never", "-Qua"],
        vec!["-Qua", "--color=never"],
    ] {
        let home = tempfile::tempdir().unwrap();
        let pacman_dir = fake_pacman_dir(home.path(), &[]);
        let mut cmd = isolated_child(home.path(), &server.uri());
        cmd.env("PATH", child_path(&pacman_dir));
        cmd.args(&args);
        let out = run_with_stdin(&mut cmd, b"");
        assert_eq!(
            out.status.code(),
            Some(0),
            "args {args:?} must succeed; stderr: {}",
            stderr_of(&out)
        );
        // `--json` anywhere means exactly one JSON document on stdout.
        if args.contains(&"--json") {
            let parsed: serde_json::Value = serde_json::from_str(&stdout_of(&out))
                .unwrap_or_else(|e| panic!("args {args:?} must print one JSON document: {e}"));
            assert!(parsed.get("updates").is_some(), "args {args:?}: {parsed}");
        } else {
            assert_contract_line_shape(&stdout_of(&out));
        }
    }
    // The noconfirm shorthand form (previously exit 2).
    let home = tempfile::tempdir().unwrap();
    let pacman_dir = fake_pacman_dir(home.path(), &[]);
    let mut cmd = isolated_child(home.path(), &server.uri());
    cmd.env("PATH", child_path(&pacman_dir));
    cmd.args(["--noconfirm", "-Syu"]);
    let out = run_with_stdin(&mut cmd, b"");
    assert_eq!(
        out.status.code(),
        Some(0),
        "`--noconfirm -Syu` must map to update; stderr: {}",
        stderr_of(&out)
    );
    assert!(stderr_of(&out).contains("update:"));
    // The subcommand form behaves like the shorthand.
    let home = tempfile::tempdir().unwrap();
    let pacman_dir = fake_pacman_dir(home.path(), &[]);
    let mut cmd = isolated_child(home.path(), &server.uri());
    cmd.env("PATH", child_path(&pacman_dir));
    cmd.args(["updates"]);
    let out = run_with_stdin(&mut cmd, b"");
    assert_eq!(
        out.status.code(),
        Some(0),
        "`lar updates` must succeed; stderr: {}",
        stderr_of(&out)
    );
    assert_contract_line_shape(&stdout_of(&out));
}

#[tokio::test]
async fn color_variants_are_accepted_and_never_change_output() {
    // auto/always/never (both `--color x` and `--color=x`) are all
    // accepted; the value never changes the plain-text output.
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/rpc/v5/info"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(rpc_results(&[])))
        .mount(&server)
        .await;
    let mut first: Option<String> = None;
    for args in [
        vec!["--color", "auto", "-Qua"],
        vec!["--color", "always", "-Qua"],
        vec!["--color", "never", "-Qua"],
        vec!["--color=never", "-Qua"],
        vec!["-Qua"],
    ] {
        let home = tempfile::tempdir().unwrap();
        let pacman_dir = fake_pacman_dir(home.path(), &[]);
        let mut cmd = isolated_child(home.path(), &server.uri());
        cmd.env("PATH", child_path(&pacman_dir));
        cmd.args(&args);
        let out = run_with_stdin(&mut cmd, b"");
        assert_eq!(
            out.status.code(),
            Some(0),
            "args {args:?} must succeed; stderr: {}",
            stderr_of(&out)
        );
        let stdout = stdout_of(&out);
        assert_contract_line_shape(&stdout);
        match &first {
            None => first = Some(stdout),
            Some(prev) => assert_eq!(
                prev, &stdout,
                "the --color value must never change output; {args:?}"
            ),
        }
    }
}

// --- honesty: garbage still errors (the shim never swallows it) -------------

#[tokio::test]
async fn unrecognized_and_ambiguous_shapes_still_error() {
    let server = wiremock::MockServer::start().await;
    let home = tempfile::tempdir().unwrap();
    let pacman_dir = fake_pacman_dir(home.path(), &[]);
    for args in [
        vec!["--bogus", "-Qua"],  // unknown flag
        vec!["-Qua", "-Sua"],     // two shorthands: ambiguous
        vec!["--color"],          // missing value
        vec!["--color", "bogus"], // invalid value
        vec!["--json=x", "-Qua"], // value on a valueless flag
        vec!["-Q"],               // unknown shorthand
        vec!["-Qua", "straypkg"], // query mode takes no package
    ] {
        let mut cmd = isolated_child(home.path(), &server.uri());
        cmd.env("PATH", child_path(&pacman_dir));
        cmd.args(&args);
        let out = run_with_stdin(&mut cmd, b"");
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {args:?} must be rejected by clap (exit 2), not silently \
             accepted; stdout: {} stderr: {}",
            stdout_of(&out),
            stderr_of(&out)
        );
    }
}
