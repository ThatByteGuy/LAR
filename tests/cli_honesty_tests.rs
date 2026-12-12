//! CLI honesty (R1): bogus subcommand actions and a package-less `audit`
//! fail nonzero with usage on stderr instead of placeholder success, and
//! `--help` tells the truth about `--json`/`--noconfirm`/`override`.
//!
//! Binary e2e only: env is set on the child process (isolated `HOME`),
//! never mutated in-process.
#![allow(
    clippy::unwrap_used,
    reason = "test fixtures are valid by construction"
)]
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run_lar(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lar"))
        .args(args)
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CACHE_HOME")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Clap wraps help at terminal width; collapse whitespace so a phrase
/// split across lines still matches.
fn normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn rules_bogus_action_fails_nonzero_with_usage_listing_list() {
    let home = tempfile::tempdir().unwrap();
    let out = run_lar(home.path(), &["rules", "bogus"]);
    assert!(
        !out.status.success(),
        "rules bogus must exit nonzero, stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let err = stderr(&out);
    assert!(err.contains("list"), "stderr must mention list:\n{err}");
    assert!(err.contains("usage"), "stderr must show usage:\n{err}");
}

#[test]
fn rules_list_still_exits_zero() {
    let home = tempfile::tempdir().unwrap();
    let out = run_lar(home.path(), &["rules", "list"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("LAR-"),
        "rules list must print builtin rules:\n{}",
        stdout(&out)
    );
}

#[test]
fn config_bogus_action_fails_nonzero_with_usage() {
    let home = tempfile::tempdir().unwrap();
    let out = run_lar(home.path(), &["config", "bogus"]);
    assert!(
        !out.status.success(),
        "config bogus must exit nonzero, stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let err = stderr(&out);
    assert!(err.contains("usage"), "stderr must show usage:\n{err}");
    for action in ["get", "set", "path"] {
        assert!(err.contains(action), "stderr must mention {action}:\n{err}");
    }
}

#[test]
fn bare_audit_fails_nonzero_with_usage() {
    let home = tempfile::tempdir().unwrap();
    let out = run_lar(home.path(), &["audit"]);
    assert!(
        !out.status.success(),
        "bare audit must exit nonzero, stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let err = stderr(&out);
    assert!(err.contains("usage"), "stderr must show usage:\n{err}");
    assert!(err.contains("audit"), "stderr must name audit:\n{err}");
}

#[test]
fn top_level_help_mentions_update_and_global_flags_honestly() {
    let home = tempfile::tempdir().unwrap();
    let out = run_lar(home.path(), &["--help"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let help = normalized(&stdout(&out));
    assert!(help.contains("update"), "help must mention update:\n{help}");
    assert!(
        help.contains("--noconfirm"),
        "help must mention --noconfirm:\n{help}"
    );
    assert!(
        help.contains("skip confirmation prompts; never bypasses BLOCK"),
        "help must state the --noconfirm truth:\n{help}"
    );
    assert!(
        help.contains("JSON document"),
        "help must say JSON document:\n{help}"
    );
    assert!(
        help.contains("one JSON document on stdout"),
        "help must state the one-document --json contract:\n{help}"
    );
    assert!(
        help.contains("redacted like human output"),
        "help must state JSON reports are redacted:\n{help}"
    );
    assert!(
        !help.contains("raw report"),
        "help must not label --json reports raw:\n{help}"
    );
}

#[test]
fn override_help_states_scopes_and_hash_source() {
    let home = tempfile::tempdir().unwrap();
    let out = run_lar(home.path(), &["override", "--help"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let help = normalized(&stdout(&out));
    assert!(
        help.contains("mutually exclusive"),
        "override help must say scopes are mutually exclusive:\n{help}"
    );
    assert!(
        help.contains("Version:"),
        "override help must say where --version comes from:\n{help}"
    );
    assert!(
        help.contains(
            "the staged-set SHA-256 LAR printed for this exact set of files (PKGBUILD + staged helpers) — copy it; it is not a sha256sum of any single file"
        ),
        "override help must carry the canonical --hash sentence:\n{help}"
    );
}
