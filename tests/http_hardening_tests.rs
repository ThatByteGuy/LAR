//! Generator K (blueprint §K items 1-5): env-seam trust completion and
//! HTTP hardening.
//!
//! - `LAR_STATE_DIR` validation is tested through the pure
//!   `resolve_state_dir`/`validate_state_dir` helpers — no process-global
//!   env mutation for that matrix.
//! - The AUR env seams are process-global, so the two tests that must set
//!   them hold a single static lock for the whole async section (F18
//!   pattern from `update_tests.rs`); every other test uses explicit URLs
//!   or injected existence checks and cannot race them.
//! - Wiremock servers bind loopback http, which is exactly the deliberate
//!   exception the hardened builders carry for test seams.
#![allow(
    clippy::unwrap_used,
    reason = "test fixtures are valid by construction"
)]
use lar_lib::{aur, overrides, pacman, reputation};
use std::path::{Path, PathBuf};
use std::time::Duration;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const SEC: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn pubkey() -> String {
    reputation::pubkey_of(SEC).unwrap()
}

fn live_payload() -> reputation::VerifyPayload {
    let now = reputation::now_unix();
    reputation::VerifyPayload {
        package: "p".to_owned(),
        version: "1.0-1".to_owned(),
        verdict: reputation::RemoteVerdict::Clean,
        advisories: vec![],
        known_good_hash: Some("abc".to_owned()),
        issued_unix: now,
        expires_unix: now + 3_600,
    }
}

async fn mount_signed(server: &MockServer, route: &str, payload: &reputation::VerifyPayload) {
    let sig = reputation::sign(SEC, payload).unwrap();
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "payload": payload, "sig": sig })),
        )
        .mount(server)
        .await;
}

async fn mount_redirect(server: &MockServer, from: &str, to: &str) {
    Mock::given(method("GET"))
        .and(path(from))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", format!("{}/{to}", server.uri())),
        )
        .mount(server)
        .await;
}

// --- K item 1: LAR_STATE_DIR validation (pure helpers, no env) ---------------

#[test]
fn state_dir_rejects_relative_and_dotdot_values() {
    let default = Path::new("/home/tester/.local/share/lar");
    for rejected in [
        "",
        "relative/path",
        "./state",
        "../state",
        "/tmp/../etc/lar",
        "/a/b/../../c",
        "/",
    ] {
        assert_eq!(
            overrides::resolve_state_dir(Some(rejected), default),
            default,
            "{rejected:?} must fall back to the default dir"
        );
    }
    assert_eq!(overrides::resolve_state_dir(None, default), default);
}

#[test]
fn state_dir_validation_names_each_rejection() {
    let err = overrides::validate_state_dir("relative/path").unwrap_err();
    assert!(err.contains("absolute"), "{err}");
    let err = overrides::validate_state_dir("/tmp/../etc").unwrap_err();
    assert!(err.contains(".."), "{err}");
    let err = overrides::validate_state_dir("").unwrap_err();
    assert!(err.contains("empty"), "{err}");
    let err = overrides::validate_state_dir("/").unwrap_err();
    assert!(err.contains("root"), "{err}");
}

#[test]
fn state_dir_accepts_absolute_user_owned_paths() {
    // Nonexistent absolute paths are accepted structurally (created as
    // the invoking user by the atomic save).
    assert_eq!(
        overrides::validate_state_dir("/some/abs/path").unwrap(),
        PathBuf::from("/some/abs/path")
    );
    // An existing temp dir is owned by the effective user.
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        overrides::validate_state_dir(dir.path().to_str().unwrap()).unwrap(),
        dir.path()
    );
    let default = Path::new("/home/tester/.local/share/lar");
    assert_eq!(
        overrides::resolve_state_dir(Some("/some/abs/path"), default),
        PathBuf::from("/some/abs/path")
    );
}

// --- Reviewer-2 F13: LAR_STATE_DIR symlink/mode hardening at resolve+save -----

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
#[test]
fn state_dir_symlink_and_writable_modes_are_refused() {
    // Base under /tmp (tmpfs), NOT $TMPDIR: the mandated test TMPDIR is
    // on the fuseblk project tree, where chmod masks group/other-write
    // and sticky bits away (always reads back 0755) — mode assertions
    // there would silently test nothing.
    let base = tempfile::tempdir_in("/tmp").unwrap();
    let default = Path::new("/home/tester/.local/share/lar");

    // Final component is a symlink to a perfectly good user-owned dir:
    // refused outright (fail-safe), resolution falls back to default.
    let real = base.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = base.path().join("linkstate");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let err = overrides::validate_state_dir(link.to_str().unwrap()).unwrap_err();
    assert!(err.contains("symlink"), "{err}");
    assert_eq!(
        overrides::resolve_state_dir(Some(link.to_str().unwrap()), default),
        default
    );

    // Group-writable and other-writable (non-sticky) user-owned dirs:
    // another uid could replace overrides.toml there — refused.
    for (name, mode) in [("groupw", 0o775_u32), ("otherw", 0o777_u32)] {
        let dir = base.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        set_mode(&dir, mode);
        let err = overrides::validate_state_dir(dir.to_str().unwrap()).unwrap_err();
        assert!(err.contains("writable"), "{name}: {err}");
        assert_eq!(
            overrides::resolve_state_dir(Some(dir.to_str().unwrap()), default),
            default,
            "{name} must fall back to the default dir"
        );
    }

    // Sticky + other-writable passes the mode rule (/tmp usability):
    // the sticky bit stops others replacing our files.
    let sticky = base.path().join("sticky");
    std::fs::create_dir(&sticky).unwrap();
    set_mode(&sticky, 0o1777);
    assert_eq!(
        overrides::validate_state_dir(sticky.to_str().unwrap()).unwrap(),
        sticky
    );

    // A not-yet-existing dir under the system temp dir is accepted
    // structurally (created by the atomic save as the invoking user).
    let under_tmp = std::env::temp_dir().join("lar-k-state-nonexistent-probe");
    assert_eq!(
        overrides::validate_state_dir(under_tmp.to_str().unwrap()).unwrap(),
        under_tmp
    );
}

#[cfg(unix)]
#[test]
fn state_dir_save_time_recheck_refuses_symlink_and_writable_dirs() {
    let once = |package: &str| overrides::Override {
        package: package.to_owned(),
        rule: "LAR-NET-001".to_owned(),
        scope: "once".to_owned(),
        version: None,
        hash: None,
    };
    // /tmp base for the same fuseblk-chmod reason as the resolve test.
    let base = tempfile::tempdir_in("/tmp").unwrap();

    // Group-writable parent: save refuses and writes nothing.
    let gw = base.path().join("gw");
    std::fs::create_dir(&gw).unwrap();
    set_mode(&gw, 0o775);
    let store = gw.join("overrides.toml");
    let err = overrides::add_to(&store, once("p")).unwrap_err();
    assert!(err.to_string().contains("writable"), "{err}");
    assert!(
        !store.exists(),
        "nothing may be written on re-check failure"
    );

    // Symlinked parent: save refuses and the link target stays empty.
    let real = base.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = base.path().join("linkstate");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let store = link.join("overrides.toml");
    let err = overrides::add_to(&store, once("p")).unwrap_err();
    assert!(err.to_string().contains("symlink"), "{err}");
    assert!(
        !real.join("overrides.toml").exists(),
        "nothing may be written through the symlink"
    );

    // A normal user-owned 0755 dir still saves and loads.
    let good = base.path().join("good");
    std::fs::create_dir(&good).unwrap();
    let store = good.join("overrides.toml");
    overrides::add_to(&store, once("p")).unwrap();
    assert_eq!(overrides::load_from(&store).unwrap(), vec![once("p")]);
}

// --- K item 2: absolute tool-path resolution (injected existence) ------------

#[test]
fn tool_resolution_prefers_the_fixed_candidate() {
    let fixed = Path::new("/usr/bin/pacman");
    let dirs = vec![PathBuf::from("/opt/bin")];
    let resolved = pacman::resolve_tool("pacman", fixed, &dirs, &|_| true);
    assert_eq!(resolved, "/usr/bin/pacman");
}

#[test]
fn tool_resolution_never_accepts_a_relative_path_element() {
    let fixed = Path::new("/usr/bin/makepkg");
    let dirs = vec![
        PathBuf::from("rel/bin"),
        PathBuf::from(""),
        PathBuf::from("/present"),
    ];
    // Only the relative element "contains" the tool: it must be skipped,
    // and the deterministic fixed candidate returned instead.
    let resolved = pacman::resolve_tool("makepkg", fixed, &dirs, &|p| {
        p == Path::new("rel/bin/makepkg")
    });
    assert_eq!(resolved, "/usr/bin/makepkg");
    // With an existing absolute-PATH hit, that (warned) fallback wins.
    let resolved = pacman::resolve_tool("makepkg", fixed, &dirs, &|p| {
        p == Path::new("/present/makepkg") || p == Path::new("rel/bin/makepkg")
    });
    assert_eq!(resolved, "/present/makepkg");
}

#[test]
fn tool_path_is_absolute_for_every_supported_tool() {
    for tool in [
        "makepkg",
        "pacman",
        "bwrap",
        "sudo",
        "doas",
        "/usr/bin/sudo",
    ] {
        let resolved = pacman::tool_path(tool);
        assert!(
            Path::new(&resolved).is_absolute(),
            "{tool} resolved to non-absolute {resolved:?}"
        );
    }
}

// --- K item 5: install_argv empty-list guard ---------------------------------

#[test]
fn install_argv_refuses_an_empty_file_list() {
    let err = pacman::install_argv("sudo", &[]).unwrap_err();
    assert!(err.to_string().contains("no artifacts"), "{err}");
    let argv = pacman::install_argv("sudo", &[PathBuf::from("/b/a-1-1-any.pkg.tar.xz")]).unwrap();
    assert_eq!(argv[..4], ["sudo", "pacman", "-U", "--noconfirm"]);
}

#[tokio::test]
async fn install_refuses_an_empty_file_list() {
    let err = pacman::install(&[]).await.unwrap_err();
    assert!(err.to_string().contains("no artifacts"), "{err}");
}

// --- Reviewer-2 F4: remote $-stage names refused at staging_plan -----------

#[test]
fn staging_plan_refuses_remote_dollar_and_glob_stage_names() {
    // Probe scenario: a local helper is analyzed, then `$base.sh` (with
    // `_base=helper`) would be expanded by makepkg at build time and the
    // remote download would overwrite the analyzed helper.sh in $srcdir.
    // The whole plan is refused now, not just the collision skipped.
    let sources = vec![
        "helper.sh".to_owned(),
        "$base.sh::https://evil.example/x.sh".to_owned(),
    ];
    let err = aur::staging_plan(&sources, None).unwrap_err();
    assert!(
        err.to_string().contains("cannot statically resolve"),
        "{err}"
    );
    // An unresolved remote stage name is refused even with no collision.
    for bad in [
        "$base.sh::https://evil.example/x.sh",
        "${base}.sh::https://evil.example/x.sh",
        "*.tar.gz::https://evil.example/x.tgz",
        "`id`.sh::https://evil.example/x.sh",
        "https://evil.example/$pkg.tar.gz",
    ] {
        assert!(
            aur::staging_plan(&[bad.to_owned()], None).is_err(),
            "{bad:?} must be refused"
        );
    }
    // Resolved concrete names (scalar expansion already applied by
    // pkgbuild extraction) pass: rename and plain-URL remotes register
    // their slots but stage nothing.
    let plan = aur::staging_plan(
        &[
            "helper.sh".to_owned(),
            "fixture-1.0.tar.gz::https://example.com/by-var.tar.gz".to_owned(),
            "https://example.com/other-2.0.tar.gz".to_owned(),
        ],
        None,
    )
    .unwrap();
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0].stage_name, "helper.sh");
}

// --- K item 4: client builders (https_only / redirect / connect timeout) -----

#[test]
fn aur_client_refuses_non_loopback_http_at_the_builder() {
    for url in [
        "http://example.com/rpc/v5/info",
        "http://192.168.1.1:8080/rpc",
        "ftp://example.com/rpc",
    ] {
        let err = aur::client_for_url(url, 5).unwrap_err();
        assert!(err.to_string().contains("aur"), "{url}: {err}");
    }
    let err = aur::client_for_url("http://example.com/rpc", 5).unwrap_err();
    assert!(
        err.to_string().contains("non-loopback"),
        "refusal must be named: {err}"
    );
}

#[test]
fn aur_client_allows_https_and_the_loopback_exception() {
    assert!(aur::client_for_url("https://aur.archlinux.org/rpc/v5", 5).is_ok());
    assert!(aur::client_for_url("http://127.0.0.1:9/rpc/v5", 5).is_ok());
    assert!(aur::client_for_url("http://localhost:9/rpc/v5", 5).is_ok());
    assert!(aur::client_for_url("http://[::1]:9/rpc/v5", 5).is_ok());
    assert!(aur::client_with_timeout(5).is_ok());
}

// --- Reviewer-2 F2: loopback derivation cannot be spoofed by userinfo -------

#[test]
fn seam_urls_with_userinfo_are_refused_everywhere() {
    // `127.0.0.1:8080` before the `@` is userinfo, not the host: the
    // real host is evil.example. Host derivation must use the parsed
    // URL (host_str), and userinfo is rejected outright on both paths.
    for spoof in [
        "http://127.0.0.1:8080@evil.example/rpc",
        "http://[::1]:8080@evil.example/",
        "http://user@127.0.0.1:9/rpc",
    ] {
        let err = aur::validate_seam_url(spoof).unwrap_err();
        assert!(err.contains("userinfo"), "{spoof}: {err}");
        let err = aur::client_for_url(spoof, 5).unwrap_err();
        assert!(err.to_string().contains("userinfo"), "{spoof}: {err}");
    }
    // Userinfo on an https seam is rejected too, not just on http.
    for spoof in [
        "https://user:pass@aur.example/rpc",
        "https://127.0.0.1@evil.example/rpc",
    ] {
        let err = aur::validate_seam_url(spoof).unwrap_err();
        assert!(err.contains("userinfo"), "{spoof}: {err}");
        let err = aur::client_for_url(spoof, 5).unwrap_err();
        assert!(err.to_string().contains("userinfo"), "{spoof}: {err}");
    }
    // Plain loopback with a port (no userinfo) is still allowed.
    assert!(aur::validate_seam_url("http://127.0.0.1:8080/rpc/v5").is_ok());
    assert!(aur::client_for_url("http://127.0.0.1:8080/rpc/v5", 5).is_ok());
    assert!(aur::validate_seam_url("http://[::1]:8080/rpc/v5").is_ok());
}

#[test]
fn reputation_client_refuses_non_loopback_http_at_the_builder() {
    let url = reqwest::Url::parse("http://example.com/v1").unwrap();
    let err = reputation::client_for_url(&url, Duration::from_secs(5)).unwrap_err();
    assert!(err.to_string().contains("non-loopback"), "{err}");
    let url = reqwest::Url::parse("https://reputation.example/v1").unwrap();
    assert!(reputation::client_for_url(&url, Duration::from_secs(5)).is_ok());
    let url = reqwest::Url::parse("http://127.0.0.1:9/v1").unwrap();
    assert!(reputation::client_for_url(&url, Duration::from_secs(5)).is_ok());
}

#[tokio::test]
async fn reputation_fetch_refuses_non_loopback_http_without_sending() {
    let err = reputation::fetch_verified("http://example.com", &pubkey(), "p", "1.0-1", "abc")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("non-loopback"), "{err}");
}

#[test]
fn connect_timeout_is_distinct_from_the_total_timeout() {
    assert_eq!(
        aur::connect_timeout_for(Duration::from_secs(60)),
        Duration::from_secs(aur::CONNECT_TIMEOUT_SECS)
    );
    assert_eq!(
        aur::connect_timeout_for(Duration::from_secs(2)),
        Duration::from_secs(2),
        "a total timeout under the connect cap bounds the connect too"
    );
}

#[tokio::test]
async fn https_only_client_refuses_a_loopback_http_request() {
    // The production builder carries no loopback exception: even a
    // loopback http URL is refused by it. (The seam exception lives in
    // `client_for_url`, exercised by the wiremock tests below.)
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/x"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    let client = aur::client_with_timeout(5).unwrap();
    let err = client.get(server.uri()).send().await;
    assert!(err.is_err(), "https_only client must refuse http: {err:?}");
}

#[tokio::test]
async fn aur_redirect_chain_of_four_is_refused() {
    let server = MockServer::start().await;
    mount_redirect(&server, "/r0", "r1").await;
    mount_redirect(&server, "/r1", "r2").await;
    mount_redirect(&server, "/r2", "r3").await;
    mount_redirect(&server, "/r3", "final").await;
    Mock::given(method("GET"))
        .and(path("/final"))
        .respond_with(ResponseTemplate::new(200).set_body_string("done"))
        .mount(&server)
        .await;
    let client = aur::client_for_url(&format!("{}/r0", server.uri()), 5).unwrap();
    let err = client
        .get(format!("{}/r0", server.uri()))
        .send()
        .await
        .unwrap_err();
    assert!(
        err.to_string().to_ascii_lowercase().contains("redirect"),
        "{err}"
    );
}

#[tokio::test]
async fn aur_redirect_chain_within_the_limit_succeeds() {
    let server = MockServer::start().await;
    mount_redirect(&server, "/s0", "s1").await;
    mount_redirect(&server, "/s1", "send").await;
    Mock::given(method("GET"))
        .and(path("/send"))
        .respond_with(ResponseTemplate::new(200).set_body_string("done"))
        .mount(&server)
        .await;
    let client = aur::client_for_url(&format!("{}/s0", server.uri()), 5).unwrap();
    let resp = client
        .get(format!("{}/s0", server.uri()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "done");
}

#[tokio::test]
async fn reputation_redirect_chain_of_four_is_refused() {
    let server = MockServer::start().await;
    mount_redirect(&server, "/verify", "a").await;
    mount_redirect(&server, "/a", "b").await;
    mount_redirect(&server, "/b", "c").await;
    mount_redirect(&server, "/c", "d").await;
    mount_signed(&server, "/d", &live_payload()).await;
    let err = reputation::fetch_verified(&server.uri(), &pubkey(), "p", "1.0-1", "abc")
        .await
        .unwrap_err();
    assert!(
        err.to_string().to_ascii_lowercase().contains("redirect"),
        "{err}"
    );
}

#[tokio::test]
async fn reputation_loopback_seam_still_works_end_to_end() {
    let server = MockServer::start().await;
    mount_signed(&server, "/verify", &live_payload()).await;
    let verified = reputation::fetch_verified(&server.uri(), &pubkey(), "p", "1.0-1", "abc")
        .await
        .unwrap();
    assert_eq!(verified.package, "p");
    assert_eq!(verified.version, "1.0-1");
}

// --- K item 3: streamed caps --------------------------------------------------

#[tokio::test]
async fn read_capped_aborts_mid_stream_past_the_cap() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(vec![b'x'; 600_000], "text/plain"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/small"))
        .respond_with(ResponseTemplate::new(200).set_body_string("small"))
        .mount(&server)
        .await;
    let client = aur::client_for_url(&format!("{}/big", server.uri()), 5).unwrap();
    let resp = client
        .get(format!("{}/big", server.uri()))
        .send()
        .await
        .unwrap();
    let err = aur::read_capped(resp, 1_024, "test", "test body")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("too large"), "{err}");
    // A body under the cap reads through byte-exact.
    let resp = client
        .get(format!("{}/small", server.uri()))
        .send()
        .await
        .unwrap();
    assert_eq!(
        aur::read_capped(resp, 1_024, "test", "test body")
            .await
            .unwrap(),
        b"small".to_vec()
    );
}

#[tokio::test]
#[allow(
    clippy::await_holding_lock,
    reason = "the env guard must span the whole seam-mutating async section (F18)"
)]
async fn fetched_file_over_the_streamed_cap_is_refused() {
    let _guard = ENV_LOCK.lock().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/cgit/plain/big.bin"))
        .and(query_param("h", "base"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(vec![b'a'; aur::MAX_FILE_BYTES + 1], "text/plain"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/cgit/plain/exact.bin"))
        .and(query_param("h", "base"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(vec![b'b'; aur::MAX_FILE_BYTES], "text/plain"),
        )
        .mount(&server)
        .await;
    std::env::set_var("LAR_AUR_CGIT_URL", format!("{}/cgit/plain", server.uri()));
    let too_big = aur::fetch_file_bytes_for_base_timeout("base", "big.bin", 5).await;
    let exact = aur::fetch_file_bytes_for_base_timeout("base", "exact.bin", 5).await;
    std::env::remove_var("LAR_AUR_CGIT_URL");

    let err = too_big.unwrap_err();
    assert!(err.to_string().contains("too large"), "{err}");
    let exact = exact.unwrap().unwrap();
    assert_eq!(exact.len(), aur::MAX_FILE_BYTES);
}

#[tokio::test]
#[allow(
    clippy::await_holding_lock,
    reason = "the env guard must span the whole seam-mutating async section (F18)"
)]
async fn rpc_response_over_the_streamed_cap_is_refused() {
    let _guard = ENV_LOCK.lock().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rpc/v5/info"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(vec![b'x'; aur::MAX_RPC_BYTES + 1], "application/json"),
        )
        .mount(&server)
        .await;
    std::env::set_var("LAR_AUR_RPC_URL", format!("{}/rpc/v5", server.uri()));
    let result = aur::info_many_timeout(&["p".to_owned()], 5).await;
    std::env::remove_var("LAR_AUR_RPC_URL");

    let err = result.unwrap_err();
    assert!(err.to_string().contains("too large"), "{err}");
}

#[tokio::test]
async fn reputation_response_over_the_streamed_cap_is_refused() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/verify"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            vec![b'x'; reputation::MAX_RESPONSE_BYTES + 1],
            "application/json",
        ))
        .mount(&server)
        .await;
    let err = reputation::fetch_verified(&server.uri(), &pubkey(), "p", "1.0-1", "abc")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("too large"), "{err}");
}
