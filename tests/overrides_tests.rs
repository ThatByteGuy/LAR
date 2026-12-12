//! F9/P1.5: override-store hardening.
//!
//! Most tests drive the path-explicit `*_from`/`add_to` helpers with a
//! unique tempdir per test, so they never touch the process-global
//! `LAR_STATE_DIR` and cannot race each other. The one env-based test
//! holds `ENV_LOCK` for its whole body (and uses a unique dir), so it
//! does not worsen the process-global env races in older suites.

use lar_lib::overrides::{self, Override};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn once(package: &str, rule: &str) -> Override {
    Override {
        package: package.to_owned(),
        rule: rule.to_owned(),
        scope: "once".to_owned(),
        version: None,
        hash: None,
    }
}

/// A `once` entry carrying an ignored tag in `version`, so duplicate
/// entries are distinguishable and first-match deletion is observable.
fn once_tagged(package: &str, rule: &str, tag: &str) -> Override {
    Override {
        version: Some(tag.to_owned()),
        ..once(package, rule)
    }
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[cfg(unix)]
fn make_readonly(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    if std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).is_err() {
        return false;
    }
    // Probe: if creating a file still succeeds, this filesystem ignores
    // POSIX modes (NTFS/fuseblk in-tree) and an unwritable-location
    // scenario cannot be staged — report that instead of faking it.
    let probe = dir.join(".write-probe");
    match std::fs::write(&probe, b"") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            restore_writable(dir);
            false
        }
        Err(_) => true,
    }
}

#[cfg(not(unix))]
fn make_readonly(_dir: &Path) -> bool {
    false
}

#[cfg(unix)]
fn restore_writable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
}

#[cfg(not(unix))]
fn restore_writable(_dir: &Path) {}

#[test]
fn missing_store_loads_as_empty() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overrides.toml");
    assert!(overrides::load_from(&path).unwrap().is_empty());
}

#[test]
fn corrupt_store_errors_and_is_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overrides.toml");
    let before = "this is = = not toml [[[\n";
    std::fs::write(&path, before).unwrap();

    let err = overrides::load_from(&path).unwrap_err();
    assert!(err.to_string().contains("config invalid"), "{err}");
    assert!(err.to_string().contains("overrides.toml"), "{err}");

    // Neither add nor consume may overwrite the corrupt store with a
    // save built from a silently-empty load.
    let err = overrides::add_to(&path, once("p", "LAR-NET-001")).unwrap_err();
    assert!(err.to_string().contains("config invalid"), "{err}");
    let err = overrides::consume_once_from(&path, "p", "LAR-NET-001").unwrap_err();
    assert!(err.to_string().contains("config invalid"), "{err}");

    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    assert_eq!(dir_names(dir.path()), vec!["overrides.toml".to_owned()]);
}

#[test]
fn unreadable_store_errors_instead_of_loading_empty() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overrides.toml");
    std::fs::create_dir(&path).unwrap();

    let err = overrides::load_from(&path).unwrap_err();
    assert!(err.to_string().starts_with("io:"), "{err}");
    let err = overrides::add_to(&path, once("p", "LAR-NET-001")).unwrap_err();
    assert!(err.to_string().starts_with("io:"), "{err}");
    assert!(std::fs::metadata(&path).unwrap().is_dir());
}

#[test]
fn add_and_load_round_trip_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path: PathBuf = dir.path().join("overrides.toml");
    let version_override = Override {
        package: "p".to_owned(),
        rule: "LAR-PRIV-001".to_owned(),
        scope: "version".to_owned(),
        version: Some("1.0-1".to_owned()),
        hash: None,
    };
    overrides::add_to(&path, once("p", "LAR-NET-001")).unwrap();
    overrides::add_to(&path, version_override.clone()).unwrap();

    assert_eq!(
        overrides::load_from(&path).unwrap(),
        vec![once("p", "LAR-NET-001"), version_override]
    );
    // Atomic write: exactly the store, no temp leftovers.
    assert_eq!(dir_names(dir.path()), vec!["overrides.toml".to_owned()]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // Gate on a same-dir chmod probe, like config_tests: this dev
        // machine's project fs (NTFS/fuseblk) synthesizes modes and
        // ignores chmod, so only assert when the fs honors them.
        let probe = dir.path().join(".mode-probe");
        std::fs::write(&probe, b"").unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o600)).unwrap();
        let probe_mode = std::fs::metadata(&probe).unwrap().mode() & 0o777;
        let _ = std::fs::remove_file(&probe);
        if probe_mode == 0o600 {
            let mode = std::fs::metadata(&path).unwrap().mode();
            assert_eq!(mode & 0o777, 0o600, "store must be owner-only");
        }
    }
}

#[test]
fn consume_deletes_exactly_one_duplicate_once_entry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overrides.toml");
    overrides::add_to(&path, once_tagged("p", "LAR-NET-001", "first")).unwrap();
    overrides::add_to(&path, once_tagged("p", "LAR-NET-001", "second")).unwrap();
    overrides::add_to(&path, once("p", "LAR-OTHER-001")).unwrap();

    assert!(overrides::consume_once_from(&path, "p", "LAR-NET-001").unwrap());
    let remaining = overrides::load_from(&path).unwrap();
    assert_eq!(remaining.len(), 2, "exactly one entry spent: {remaining:?}");
    // The FIRST duplicate went; the second (and the other rule) remain.
    assert!(
        remaining
            .iter()
            .all(|o| o.version.as_deref() != Some("first")),
        "{remaining:?}"
    );
    assert!(
        remaining
            .iter()
            .any(|o| o.rule == "LAR-NET-001" && o.version.as_deref() == Some("second")),
        "{remaining:?}"
    );
    assert!(remaining.iter().any(|o| o.rule == "LAR-OTHER-001"));

    assert!(overrides::consume_once_from(&path, "p", "LAR-NET-001").unwrap());
    assert_eq!(
        overrides::load_from(&path).unwrap(),
        vec![once("p", "LAR-OTHER-001")]
    );
    // Nothing left to spend for that rule: Ok(false), store unchanged.
    assert!(!overrides::consume_once_from(&path, "p", "LAR-NET-001").unwrap());
    assert_eq!(
        overrides::load_from(&path).unwrap(),
        vec![once("p", "LAR-OTHER-001")]
    );
    assert_eq!(dir_names(dir.path()), vec!["overrides.toml".to_owned()]);
}

#[test]
fn failed_consume_errors_and_leaves_override_intact() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overrides.toml");
    overrides::add_to(&path, once("p", "LAR-NET-001")).unwrap();

    if !make_readonly(dir.path()) {
        // Filesystem ignores modes (NTFS in-tree): cannot stage an
        // unwritable store location. Verified on a mode-honoring fs
        // (see generator-d report); skipped here rather than faked.
        return;
    }
    let result = overrides::consume_once_from(&path, "p", "LAR-NET-001");
    restore_writable(dir.path());

    let err = result.unwrap_err();
    assert!(err.to_string().starts_with("io:"), "{err}");
    // Fail-closed: the rewrite failed, so the once entry is still there
    // and no temp file was left behind.
    assert_eq!(
        overrides::load_from(&path).unwrap(),
        vec![once("p", "LAR-NET-001")]
    );
    assert_eq!(dir_names(dir.path()), vec!["overrides.toml".to_owned()]);
}

#[test]
fn add_save_failure_surfaces_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overrides.toml");

    if !make_readonly(dir.path()) {
        return;
    }
    // Load sees NotFound (empty), then the atomic save cannot create its
    // temp file in the readonly directory: that must surface as Err.
    let result = overrides::add_to(&path, once("p", "LAR-NET-001"));
    restore_writable(dir.path());

    let err = result.unwrap_err();
    assert!(err.to_string().starts_with("io:"), "{err}");
    assert!(!path.exists(), "no store written on failure");
    assert!(dir_names(dir.path()).is_empty(), "no temp leftovers");
}

#[test]
fn add_with_file_as_parent_errors_and_preserves_it() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, "keep-me").unwrap();
    let path = blocker.join("overrides.toml");

    let err = overrides::add_to(&path, once("p", "LAR-NET-001")).unwrap_err();
    assert!(!err.to_string().is_empty(), "{err}");
    assert_eq!(std::fs::read_to_string(&blocker).unwrap(), "keep-me");
    assert!(!path.exists());
}

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn env_wrappers_round_trip_under_lock() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("LAR_STATE_DIR", dir.path());

    overrides::add(once("p", "LAR-NET-001")).unwrap();
    assert_eq!(overrides::load().unwrap(), vec![once("p", "LAR-NET-001")]);
    assert!(overrides::consume_once("p", "LAR-NET-001").unwrap());
    assert!(!overrides::consume_once("p", "LAR-NET-001").unwrap());

    std::env::remove_var("LAR_STATE_DIR");
}
