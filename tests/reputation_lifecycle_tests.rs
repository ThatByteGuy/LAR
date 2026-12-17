//! Generator L (rank 8 reputation lifecycle, validation+display half,
//! adopted D3/D4 knobs): config-set validation, the new
//! `network.reputation_required` / `network.min_release_age_days` keys,
//! RPC `Submitted`/`LastModified` modelling, trust-signal display lines,
//! the required-mode decision matrix, and the min-age gate matrix.
//! Pure helpers are exercised with a fixed clock everywhere.
#![allow(
    clippy::unwrap_used,
    reason = "test fixtures are valid by construction"
)]
use lar_lib::aur::AurPackage;
use lar_lib::config::{apply_set, Config};
use lar_lib::reputation::{
    release_too_new, reputation_required_decision, trust_lines, ConsultationOutcome,
    RequiredDecision,
};

const NOW: u64 = 1_700_000_000;
const DAY: u64 = 86_400;
const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn pkg(
    name: &str,
    maintainer: Option<&str>,
    votes: Option<u32>,
    popularity: Option<f64>,
    submitted: Option<u64>,
    last_modified: Option<u64>,
) -> AurPackage {
    AurPackage {
        name: name.to_owned(),
        version: "1.0-1".to_owned(),
        maintainer: maintainer.map(str::to_owned),
        description: None,
        votes,
        popularity,
        depends: None,
        make_depends: None,
        base: None,
        submitted,
        last_modified,
    }
}

fn cfg_with(trust_root: &str, online: bool, required: bool, min_age_days: u64) -> Config {
    let mut cfg = Config::default();
    cfg.network.trust_root = trust_root.to_owned();
    cfg.network.online_checks = online;
    cfg.network.reputation_required = required;
    cfg.network.min_release_age_days = min_age_days;
    cfg
}

// --- config-set validation: reputation_url ----------------------------------

#[test]
fn reputation_url_validation_matrix_and_no_mutation_on_reject() {
    let mut cfg = Config::default();
    apply_set(&mut cfg, "network.reputation_url", "https://rep.example/v1").unwrap();

    // https is accepted anywhere.
    apply_set(&mut cfg, "network.reputation_url", "https://rep.example/v2").unwrap();
    assert_eq!(
        cfg.get_setting("network.reputation_url").as_deref(),
        Some("https://rep.example/v2")
    );

    // Plaintext http is accepted only for the loopback seams (K parity).
    for loopback in [
        "http://127.0.0.1:8080/v1",
        "http://localhost:8080/v1",
        "http://[::1]:8080/v1",
    ] {
        apply_set(&mut cfg, "network.reputation_url", loopback).unwrap();
        assert_eq!(
            cfg.get_setting("network.reputation_url").as_deref(),
            Some(loopback),
            "{loopback}"
        );
    }

    apply_set(&mut cfg, "network.reputation_url", "https://rep.example/v1").unwrap();
    for bad in [
        "http://example.com/v1",
        "http://192.168.1.1:8080/v1",
        "ftp://rep.example/v1",
        "relative/path",
        "rep.example/v1",
        "https://",
        "",
    ] {
        let err = apply_set(&mut cfg, "network.reputation_url", bad).unwrap_err();
        assert!(
            err.to_string().contains("network.reputation_url"),
            "{bad:?}: {err}"
        );
        assert_eq!(
            cfg.get_setting("network.reputation_url").as_deref(),
            Some("https://rep.example/v1"),
            "rejected value {bad:?} must not mutate the config"
        );
    }
}

// --- config-set validation: trust_root ---------------------------------------

#[test]
fn trust_root_validation_matrix_and_no_mutation_on_reject() {
    let mut cfg = Config::default();
    assert_eq!(cfg.network.trust_root, "");

    // Empty = reputation off (opt-in), always accepted.
    apply_set(&mut cfg, "network.trust_root", "").unwrap();
    assert_eq!(cfg.get_setting("network.trust_root").as_deref(), Some(""));

    // Exactly 64 hex chars (either case) is accepted.
    apply_set(&mut cfg, "network.trust_root", HEX64).unwrap();
    assert_eq!(cfg.network.trust_root, HEX64);
    let upper = HEX64.to_ascii_uppercase();
    apply_set(&mut cfg, "network.trust_root", &upper).unwrap();
    assert_eq!(cfg.network.trust_root, upper);
    apply_set(&mut cfg, "network.trust_root", HEX64).unwrap();

    for bad in [
        "a".repeat(63),
        "a".repeat(65),
        "g".repeat(64),
        format!("{}z", "a".repeat(63)),
        "abc".to_owned(),
        "0f0e0d0c0b0a09080706050403020100".to_owned(),
    ] {
        let err = apply_set(&mut cfg, "network.trust_root", &bad).unwrap_err();
        assert!(
            err.to_string().contains("network.trust_root"),
            "{bad:?}: {err}"
        );
        assert_eq!(
            cfg.network.trust_root, HEX64,
            "rejected trust_root {:?} must not mutate the config",
            bad
        );
    }

    // Back to empty is accepted again (opt back out).
    apply_set(&mut cfg, "network.trust_root", "").unwrap();
    assert_eq!(cfg.network.trust_root, "");
}

// --- new config keys: defaults, round-trip, bad values -----------------------

#[test]
fn new_keys_defaults_and_get_set_round_trip() {
    let mut cfg = Config::default();
    assert!(!cfg.network.reputation_required, "D4 default-off");
    assert_eq!(cfg.network.min_release_age_days, 0, "D3 default-off (=0)");
    assert_eq!(
        cfg.get_setting("network.reputation_required").as_deref(),
        Some("false")
    );
    assert_eq!(
        cfg.get_setting("network.min_release_age_days").as_deref(),
        Some("0")
    );
    assert!(Config::settable_keys().contains(&"network.reputation_required"));
    assert!(Config::settable_keys().contains(&"network.min_release_age_days"));

    apply_set(&mut cfg, "network.reputation_required", "true").unwrap();
    assert!(cfg.network.reputation_required);
    assert_eq!(
        cfg.get_setting("network.reputation_required").as_deref(),
        Some("true")
    );
    apply_set(&mut cfg, "network.reputation_required", "false").unwrap();
    assert!(!cfg.network.reputation_required);

    apply_set(&mut cfg, "network.min_release_age_days", "7").unwrap();
    assert_eq!(cfg.network.min_release_age_days, 7);
    assert_eq!(
        cfg.get_setting("network.min_release_age_days").as_deref(),
        Some("7")
    );
    apply_set(&mut cfg, "network.min_release_age_days", "0").unwrap();
    assert_eq!(cfg.network.min_release_age_days, 0);
}

#[test]
fn min_release_age_days_rejects_negative_and_non_numeric_without_mutating() {
    let mut cfg = Config::default();
    apply_set(&mut cfg, "network.min_release_age_days", "7").unwrap();
    for bad in ["-1", "abc", "1.5", "", "7d"] {
        let err = apply_set(&mut cfg, "network.min_release_age_days", bad).unwrap_err();
        assert!(
            err.to_string().contains("non-negative integer"),
            "{bad:?}: {err}"
        );
        assert_eq!(
            cfg.network.min_release_age_days, 7,
            "rejected value {bad:?} must not mutate the config"
        );
    }
}

#[test]
fn new_keys_round_trip_through_save_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut cfg = Config::default();
    apply_set(&mut cfg, "network.reputation_required", "true").unwrap();
    apply_set(&mut cfg, "network.min_release_age_days", "14").unwrap();
    cfg.save_to(&path).unwrap();
    let loaded = Config::load_from(std::slice::from_ref(&path)).unwrap();
    assert!(loaded.network.reputation_required);
    assert_eq!(loaded.network.min_release_age_days, 14);
}

#[test]
fn load_time_is_not_hardened_for_legacy_bad_values() {
    // Set-time only (blueprint §L): a hand-edited file carrying a
    // pre-validation trust_root value still loads the way it did before
    // (validate() checks only build.backend); fixing it is a `config set`.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        "[network]\ntrust_root = \"abc\"\nreputation_url = \"relative/path\"\n",
    )
    .unwrap();
    let cfg = Config::load_from(std::slice::from_ref(&path)).unwrap();
    assert_eq!(cfg.network.trust_root, "abc");
    assert_eq!(cfg.network.reputation_url, "relative/path");
    assert!(!cfg.network.reputation_required);
    assert_eq!(cfg.network.min_release_age_days, 0);
}

// --- RPC modelling: Submitted / LastModified ---------------------------------

#[test]
fn rpc_json_with_submitted_and_last_modified_parses() {
    let p: AurPackage = serde_json::from_value(serde_json::json!({
        "Name": "demo",
        "Version": "1.0-1",
        "Maintainer": null,
        "Description": "demo pkg",
        "NumVotes": 42,
        "Popularity": 1.5,
        "PackageBase": "demo",
        "Submitted": 1_600_000_000u64,
        "LastModified": 1_699_000_000u64
    }))
    .unwrap();
    assert_eq!(p.name, "demo");
    assert_eq!(p.maintainer, None);
    assert_eq!(p.votes, Some(42));
    assert_eq!(p.submitted, Some(1_600_000_000));
    assert_eq!(p.last_modified, Some(1_699_000_000));

    // The real RPC spelling for the first-submission time is an alias.
    let q: AurPackage = serde_json::from_value(serde_json::json!({
        "Name": "demo2",
        "Version": "2.0-1",
        "FirstSubmitted": 1_500_000_000u64,
        "LastModified": 1_699_000_000u64
    }))
    .unwrap();
    assert_eq!(q.submitted, Some(1_500_000_000));
    assert_eq!(q.last_modified, Some(1_699_000_000));
}

#[test]
fn rpc_json_without_timestamps_defaults_to_none_and_stays_additive() {
    let p: AurPackage = serde_json::from_value(serde_json::json!({
        "Name": "demo",
        "Version": "1.0-1"
    }))
    .unwrap();
    assert_eq!(p.submitted, None);
    assert_eq!(p.last_modified, None);
    assert_eq!(p.maintainer, None);

    // Absent timestamps are not serialized back out (info --json stays
    // unchanged for rows that never carried them)...
    let out = serde_json::to_value(&p).unwrap();
    assert!(out.get("Submitted").is_none(), "{out}");
    assert!(out.get("LastModified").is_none(), "{out}");

    // ...while present ones serialize additively under the RPC names.
    let p2 = pkg("demo", None, None, None, Some(1_600_000_000), Some(NOW));
    let out2 = serde_json::to_value(&p2).unwrap();
    assert_eq!(out2["Submitted"], 1_600_000_000u64);
    assert_eq!(out2["LastModified"], NOW);
}

// --- trust_lines display ------------------------------------------------------

#[test]
fn trust_lines_orphaned_when_maintainer_missing_or_empty() {
    let orphan = pkg("demo", None, None, None, None, None);
    let lines = trust_lines(&orphan, NOW);
    assert!(
        lines.iter().any(|l| l == "Maintainer: (orphaned)"),
        "{lines:?}"
    );

    let empty = pkg("demo", Some(""), None, None, None, None);
    let lines = trust_lines(&empty, NOW);
    assert!(
        lines.iter().any(|l| l == "Maintainer: (orphaned)"),
        "{lines:?}"
    );
}

#[test]
fn trust_lines_named_maintainer_votes_popularity_and_age() {
    let modified = NOW - 123 * DAY;
    let p = pkg(
        "demo",
        Some("alice"),
        Some(42),
        Some(1.5),
        Some(1_600_000_000),
        Some(modified),
    );
    let lines = trust_lines(&p, NOW);
    assert!(lines.iter().any(|l| l == "Maintainer: alice"), "{lines:?}");
    assert!(lines.iter().any(|l| l == "Votes: 42"), "{lines:?}");
    assert!(lines.iter().any(|l| l == "Popularity: 1.5"), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|l| l == &format!("Age: 123d (modified {modified})")),
        "{lines:?}"
    );
}

#[test]
fn trust_lines_no_age_line_without_last_modified_and_future_is_zero_days() {
    let p = pkg("demo", Some("alice"), None, None, Some(1_600_000_000), None);
    let lines = trust_lines(&p, NOW);
    assert!(!lines.iter().any(|l| l.starts_with("Age:")), "{lines:?}");

    let future = pkg("demo", Some("alice"), None, None, None, Some(NOW + 3_600));
    let lines = trust_lines(&future, NOW);
    assert!(
        lines
            .iter()
            .any(|l| l == &format!("Age: 0d (modified {})", NOW + 3_600)),
        "{lines:?}"
    );
}

// --- required-mode decision matrix -------------------------------------------

#[test]
fn required_decision_matrix_off_local_verified_failed() {
    // off: required=false proceeds whatever happened (default-off).
    assert_eq!(
        reputation_required_decision(
            &cfg_with(HEX64, true, false, 0),
            ConsultationOutcome::Failed
        ),
        RequiredDecision::Proceed
    );
    assert_eq!(
        reputation_required_decision(
            &cfg_with(HEX64, true, false, 0),
            ConsultationOutcome::NotAttempted
        ),
        RequiredDecision::Proceed
    );

    // local: required on, trust root empty -> warn and stay local.
    assert_eq!(
        reputation_required_decision(
            &cfg_with("", true, true, 0),
            ConsultationOutcome::NotAttempted
        ),
        RequiredDecision::WarnLocal
    );
    assert_eq!(
        reputation_required_decision(&cfg_with("", true, true, 0), ConsultationOutcome::Failed),
        RequiredDecision::WarnLocal
    );
    // local: required on, trust root set, online checks off -> stay local
    // (the refuse condition requires online_checks).
    assert_eq!(
        reputation_required_decision(
            &cfg_with(HEX64, false, true, 0),
            ConsultationOutcome::NotAttempted
        ),
        RequiredDecision::Proceed
    );

    // verified: proceeds.
    assert_eq!(
        reputation_required_decision(
            &cfg_with(HEX64, true, true, 0),
            ConsultationOutcome::Verified
        ),
        RequiredDecision::Proceed
    );

    // failed: required + online + trust root set -> refuse.
    assert_eq!(
        reputation_required_decision(&cfg_with(HEX64, true, true, 0), ConsultationOutcome::Failed),
        RequiredDecision::Refuse
    );
    // ...but the same failure with online checks off is the explicit
    // local path, not an attempted consultation.
    assert_eq!(
        reputation_required_decision(
            &cfg_with(HEX64, false, true, 0),
            ConsultationOutcome::Failed
        ),
        RequiredDecision::Proceed
    );
}

// --- min-release-age gate matrix ----------------------------------------------

#[test]
fn min_age_matrix_off_young_old_boundary_and_missing_timestamp() {
    // off (0): never too new, however young.
    let young = pkg("demo", None, None, None, None, Some(NOW - DAY));
    assert!(!release_too_new(
        &young,
        &cfg_with("", true, false, 0),
        NOW,
        false
    ));

    // young: modified 1 day ago, window 7 -> too new.
    assert!(release_too_new(
        &young,
        &cfg_with("", true, false, 7),
        NOW,
        false
    ));

    // old: modified 30 days ago, window 7 -> fine.
    let old = pkg("demo", None, None, None, None, Some(NOW - 30 * DAY));
    assert!(!release_too_new(
        &old,
        &cfg_with("", true, false, 7),
        NOW,
        false
    ));

    // boundary: age exactly == threshold passes (strictly within refuses).
    let boundary = pkg("demo", None, None, None, None, Some(NOW - 7 * DAY));
    assert!(!release_too_new(
        &boundary,
        &cfg_with("", true, false, 7),
        NOW,
        false
    ));
    let just_inside = pkg("demo", None, None, None, None, Some(NOW - 7 * DAY + 1));
    assert!(release_too_new(
        &just_inside,
        &cfg_with("", true, false, 7),
        NOW,
        false
    ));

    // missing timestamp: never refuses (nothing to measure).
    let unknown_age = pkg("demo", None, None, None, Some(1_600_000_000), None);
    assert!(!release_too_new(
        &unknown_age,
        &cfg_with("", true, false, 7),
        NOW,
        false
    ));

    // a future LastModified reads as age 0, i.e. inside any window.
    let future = pkg("demo", None, None, None, None, Some(NOW + 3_600));
    assert!(release_too_new(
        &future,
        &cfg_with("", true, false, 7),
        NOW,
        false
    ));
}

#[test]
fn min_age_exemption_requires_actual_vcs_source() {
    // F8: a tarball release merely NAMED with a devel suffix is gated
    // like any release (has_vcs_source=false, name ignored).
    for name in ["demo-git", "demo-vcs", "demo-svn", "demo-hg", "demo-bzr"] {
        let p = pkg(name, None, None, None, None, Some(NOW - DAY));
        assert!(
            release_too_new(&p, &cfg_with("", true, false, 7), NOW, false),
            "{name} tarball (no VCS source) must NOT be exempt by name"
        );
        // The same name with an actual git+ source in the analyzed
        // PKGBUILD is exempt.
        assert!(
            !release_too_new(&p, &cfg_with("", true, false, 7), NOW, true),
            "{name} with a VCS source must be exempt"
        );
    }
    // A plain name with a VCS source is exempt too; a suffix merely
    // contained in the name never mattered and still does not.
    let plain = pkg("demo", None, None, None, None, Some(NOW - DAY));
    assert!(!release_too_new(
        &plain,
        &cfg_with("", true, false, 7),
        NOW,
        true
    ));
    let p = pkg("demo-gitbar", None, None, None, None, Some(NOW - DAY));
    assert!(release_too_new(
        &p,
        &cfg_with("", true, false, 7),
        NOW,
        false
    ));
}

// --- binary e2e wiring (child-process env only, no in-process mutation) ------

async fn serve_demo(server: &wiremock::MockServer, last_modified: u64) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    Mock::given(method("GET"))
        .and(path("/rpc/v5/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "version": 5,
            "type": "info",
            "resultcount": 1,
            "results": [{
                "Name": "demo",
                "Version": "1.0-1",
                "PackageBase": "demo",
                "Maintainer": null,
                "Description": "demo pkg",
                "NumVotes": 3,
                "Popularity": 1.5,
                "Submitted": last_modified - 200 * DAY,
                "LastModified": last_modified
            }]
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/cgit/aur.git/plain/PKGBUILD"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "pkgname=demo\npkgver=1.0\npkgrel=1\narch=('any')\nbuild() { :; }\npackage() { :; }\n",
        ))
        .mount(server)
        .await;
}

fn run_lar_with_seams(home: &std::path::Path, uri: &str, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_lar"))
        .args(args)
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env("LAR_AUR_RPC_URL", format!("{uri}/rpc/v5"))
        .env("LAR_AUR_CGIT_URL", format!("{uri}/cgit/aur.git/plain"))
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn write_config(home: &std::path::Path, network_toml: &str) {
    let dir = home.join(".config/lar");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), network_toml).unwrap();
}

#[tokio::test]
async fn e2e_info_shows_orphaned_maintainer_and_age() {
    let server = wiremock::MockServer::start().await;
    let modified = lar_lib::reputation::now_unix() - 123 * DAY;
    serve_demo(&server, modified).await;
    let home = tempfile::tempdir().unwrap();

    let out = run_lar_with_seams(home.path(), &server.uri(), &["info", "demo"]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(stdout.contains("Maintainer: (orphaned)"), "{stdout}");
    assert!(
        stdout.contains(&format!("Age: 123d (modified {modified})")),
        "{stdout}"
    );

    // JSON info serializes the package: timestamps appear additively.
    let out = run_lar_with_seams(home.path(), &server.uri(), &["--json", "info", "demo"]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "stdout: {stdout}");
    assert!(
        stdout.contains(&format!("\"LastModified\": {modified}")),
        "{stdout}"
    );
    assert!(stdout.contains("\"Submitted\""), "{stdout}");
}

#[tokio::test]
async fn e2e_min_age_refuses_build_with_named_age_and_threshold() {
    let server = wiremock::MockServer::start().await;
    let modified = lar_lib::reputation::now_unix() - DAY;
    serve_demo(&server, modified).await;
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), "[network]\nmin_release_age_days = 7\n");

    let out = run_lar_with_seams(
        home.path(),
        &server.uri(),
        &["--noconfirm", "build", "demo"],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    // The report (with Age) prints before the refusal...
    assert!(stdout.contains("Age: 1d"), "stdout: {stdout}");
    // ...and the refusal names age + threshold.
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("release too new"), "{combined}");
    assert!(combined.contains("age 1d"), "{combined}");
    assert!(combined.contains("min_release_age_days=7"), "{combined}");
}

#[tokio::test]
async fn e2e_required_mode_refuses_build_when_consultation_fails() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    let server = wiremock::MockServer::start().await;
    serve_demo(&server, lar_lib::reputation::now_unix() - 30 * DAY).await;
    Mock::given(method("GET"))
        .and(path("/v1/verify"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    write_config(
        home.path(),
        &format!(
            "[network]\ntrust_root = \"{}\"\nreputation_required = true\n\
             reputation_url = \"{}/v1\"\n",
            "a".repeat(64),
            server.uri()
        ),
    );

    let out = run_lar_with_seams(
        home.path(),
        &server.uri(),
        &["--noconfirm", "build", "demo"],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("reputation required"), "{combined}");
    assert!(combined.contains("consultation failed"), "{combined}");
}

#[tokio::test]
async fn e2e_required_mode_inspect_still_shows_local_report_with_warning() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    let server = wiremock::MockServer::start().await;
    serve_demo(&server, lar_lib::reputation::now_unix() - 30 * DAY).await;
    Mock::given(method("GET"))
        .and(path("/v1/verify"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let home = tempfile::tempdir().unwrap();
    write_config(
        home.path(),
        &format!(
            "[network]\ntrust_root = \"{}\"\nreputation_required = true\n\
             reputation_url = \"{}/v1\"\n",
            "a".repeat(64),
            server.uri()
        ),
    );

    // Inspection is display-only: it warns, prints the local report
    // (trust lines included), and succeeds as a read-only command even
    // though a build would refuse under the same config.
    let out = run_lar_with_seams(home.path(), &server.uri(), &["inspect", "demo"]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("Package: demo"), "{stdout}");
    assert!(stdout.contains("Age: 30d"), "{stdout}");
    assert!(stderr.contains("a build would refuse"), "stderr: {stderr}");
}
