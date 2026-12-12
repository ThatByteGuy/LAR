//! Generator M: audit-log hygiene — additive `SecurityEvent` fields,
//! path-explicit append + rotation, artifact digest, rules version.
//! Explicit paths only: no process-env mutation in this file.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test constants and temp files are valid by construction"
)]
use lar_lib::analyzer;
use lar_lib::logging::{
    append_event_to, append_event_to_with_lock_timeout, SecurityEvent, LOG_ROTATION_THRESHOLD_BYTES,
};
use lar_lib::package::artifacts_digest;
use lar_lib::rules::{builtin_rules, RULES_VERSION};
use std::collections::HashSet;
use std::time::{Duration, Instant};

const NEW_KEYS: [&str; 6] = [
    "input_hash",
    "rules_version",
    "backend",
    "artifact_sha256",
    "build_outcome",
    "install_outcome",
];

fn sample_event() -> SecurityEvent {
    SecurityEvent::new("demo", "1.0-1", "Analyzed", &["LAR-NET-001".to_owned()], 50)
}

#[test]
fn serialization_omits_new_fields_when_none() {
    let value = serde_json::to_value(sample_event()).unwrap();
    for key in NEW_KEYS {
        assert!(
            value.get(key).is_none(),
            "unset field {key} must be omitted"
        );
    }
    // Pre-existing fields stay present (old JSONL shape preserved).
    for key in ["ts", "package", "version", "verdict", "rules", "score"] {
        assert!(value.get(key).is_some(), "legacy field {key} missing");
    }
    assert_eq!(value["package"], "demo");
}

#[test]
fn serialization_includes_new_fields_when_set() {
    let input_hash = analyzer::staged_set_hash(&[("PKGBUILD", b"pkgname=demo\n".as_slice())]);
    assert_eq!(input_hash.len(), 64);
    let ev = sample_event()
        .with_input_hash(input_hash.clone())
        .with_rules_version(RULES_VERSION)
        .with_backend("bwrap")
        .with_artifact_sha256("f".repeat(64))
        .with_outcomes(
            Some("ok".to_owned()),
            Some("skipped-not-requested".to_owned()),
        );
    let value = serde_json::to_value(&ev).unwrap();
    assert_eq!(value["input_hash"], input_hash);
    assert_eq!(value["rules_version"], RULES_VERSION);
    assert_eq!(value["backend"], "bwrap");
    assert_eq!(value["artifact_sha256"], "f".repeat(64));
    assert_eq!(value["build_outcome"], "ok");
    assert_eq!(value["install_outcome"], "skipped-not-requested");
    // Separate outcome builders set exactly one field each.
    let only_build = serde_json::to_value(sample_event().with_build_outcome("declined")).unwrap();
    assert_eq!(only_build["build_outcome"], "declined");
    assert!(only_build.get("install_outcome").is_none());
}

#[test]
fn new_event_uses_real_timestamp() {
    // The override path previously hardcoded ts="0" via a struct
    // literal; `SecurityEvent::new` must stamp real now_ts().
    let ev = sample_event();
    assert_ne!(ev.ts, "0");
    assert!(ev.ts.parse::<u64>().unwrap() > 0);
}

#[test]
fn append_event_to_writes_parseable_jsonl_and_creates_parents() {
    let dir = tempfile::tempdir().unwrap();
    // Nested, not-yet-existing parents: append creates them.
    let path = dir
        .path()
        .join("nested")
        .join("deeper")
        .join("security.log");
    let input_hash = "a".repeat(64);
    append_event_to(
        &path,
        &sample_event()
            .with_input_hash(input_hash.clone())
            .with_rules_version(RULES_VERSION)
            .with_backend("direct")
            .with_outcomes(Some("declined".to_owned()), None),
    );
    append_event_to(&path, &sample_event());
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines = text.lines();
    let first: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(first["input_hash"], input_hash);
    assert_eq!(first["rules_version"], RULES_VERSION);
    assert_eq!(first["backend"], "direct");
    assert_eq!(first["build_outcome"], "declined");
    assert!(first.get("install_outcome").is_none());
    let second: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert!(second.get("input_hash").is_none());
    assert!(lines.next().is_none(), "exactly two JSONL lines");
}

#[test]
fn rotation_renames_oversized_log_and_keeps_appending() {
    assert_eq!(LOG_ROTATION_THRESHOLD_BYTES, 10 * 1024 * 1024);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("security.log");
    let rotated = dir.path().join("security.log.1");
    // Oversized current log plus a stale previous generation.
    std::fs::write(
        &path,
        vec![b'x'; (LOG_ROTATION_THRESHOLD_BYTES + 1) as usize],
    )
    .unwrap();
    std::fs::write(&rotated, "stale-generation").unwrap();

    append_event_to(&path, &sample_event().with_backend("direct"));

    // Oversized file renamed over the stale generation, content intact.
    let rotated_meta = std::fs::metadata(&rotated).unwrap();
    assert_eq!(rotated_meta.len(), LOG_ROTATION_THRESHOLD_BYTES + 1);
    // Fresh log holds exactly the new parseable event.
    let text = std::fs::read_to_string(&path).unwrap();
    let value: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(value["backend"], "direct");
    assert_eq!(value["package"], "demo");

    // Appending again keeps working without rotating the small file.
    append_event_to(&path, &sample_event());
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert_eq!(
        std::fs::metadata(&rotated).unwrap().len(),
        LOG_ROTATION_THRESHOLD_BYTES + 1
    );
}

#[test]
fn rotation_does_not_trigger_at_exactly_threshold() {
    // Spec: rotate only when size > threshold, not >=.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("security.log");
    // Exactly threshold bytes, newline-terminated so lines stay clean.
    let mut dummy = vec![b'y'; LOG_ROTATION_THRESHOLD_BYTES as usize];
    *dummy.last_mut().unwrap() = b'\n';
    std::fs::write(&path, dummy).unwrap();
    append_event_to(&path, &sample_event());
    assert!(!dir.path().join("security.log.1").exists());
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("yyyy"));
    assert_eq!(text.lines().count(), 2);
    let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    assert_eq!(last["package"], "demo");
}

#[test]
fn artifacts_digest_order_invariant_content_and_name_sensitive() {
    let a = vec![
        ("one.pkg.tar.zst".to_owned(), b"alpha".to_vec()),
        ("two.pkg.tar.zst".to_owned(), b"beta".to_vec()),
    ];
    let permuted = vec![
        ("two.pkg.tar.zst".to_owned(), b"beta".to_vec()),
        ("one.pkg.tar.zst".to_owned(), b"alpha".to_vec()),
    ];
    assert_eq!(artifacts_digest(&a), artifacts_digest(&permuted));

    let content_changed = vec![
        ("one.pkg.tar.zst".to_owned(), b"alpha".to_vec()),
        ("two.pkg.tar.zst".to_owned(), b"tampered".to_vec()),
    ];
    assert_ne!(artifacts_digest(&a), artifacts_digest(&content_changed));

    let name_changed = vec![
        ("one.pkg.tar.zst".to_owned(), b"alpha".to_vec()),
        ("dos.pkg.tar.zst".to_owned(), b"beta".to_vec()),
    ];
    assert_ne!(artifacts_digest(&a), artifacts_digest(&name_changed));

    // Recipe reuse pin: identical to the staged-set recipe on the same
    // (name, bytes) entries, including the length-prefix boundary case.
    let entries: Vec<(&str, &[u8])> = a.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
    assert_eq!(artifacts_digest(&a), analyzer::staged_set_hash(&entries));
    let x = vec![("ab".to_owned(), b"c".to_vec())];
    let y = vec![("a".to_owned(), b"bc".to_vec())];
    assert_ne!(artifacts_digest(&x), artifacts_digest(&y));
}

#[test]
fn artifacts_digest_empty_vec_is_header_only() {
    // Defined behavior: no artifacts digests the recipe header alone.
    // (Callers skip the audit field in this case; see `package.rs`.)
    let empty = artifacts_digest(&[]);
    assert_eq!(empty.len(), 64);
    assert!(empty
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert_eq!(empty, analyzer::staged_set_hash(&[]));
    let one_empty_file = vec![("x".to_owned(), Vec::new())];
    assert_ne!(empty, artifacts_digest(&one_empty_file));
}

#[test]
fn concurrent_appends_lose_no_lines_across_one_rotation() {
    // Reviewer-2 F12: rotate+append is serialized by `<log>.lock`, so
    // racing appends across the single rotation boundary lose no line
    // and interleave none. Design: pre-fill just under the threshold;
    // the ~160 short event lines cross it exactly once, and after that
    // one rotation the fresh log can hold at most those same ~160
    // lines (<< 10 MiB), so no second rotation can occur and counts
    // across log + .1 are exact.
    const THREADS: usize = 8;
    const PER_THREAD: usize = 20;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("security.log");
    let mut filler = vec![b'x'; (LOG_ROTATION_THRESHOLD_BYTES - 1024) as usize];
    filler.push(b'\n');
    std::fs::write(&path, filler).unwrap();

    std::thread::scope(|scope| {
        for t in 0..THREADS {
            let path = &path;
            scope.spawn(move || {
                for i in 0..PER_THREAD {
                    let version = format!("conc-{t}-{i}");
                    append_event_to(
                        path,
                        &SecurityEvent::new("demo", &version, "Analyzed", &[], 0),
                    );
                }
            });
        }
    });

    let rotated = dir.path().join("security.log.1");
    assert!(rotated.exists(), "exactly one rotation must have happened");
    assert!(
        !dir.path().join("security.log.lock").exists(),
        "lock guard must be released after the appends"
    );

    let mut versions: HashSet<String> = HashSet::new();
    let mut json_lines = 0usize;
    for candidate in [&path, &rotated] {
        let text = std::fs::read_to_string(candidate).unwrap();
        for line in text.lines() {
            if !line.starts_with('{') {
                continue; // the pre-fill filler line, rotated into .1
            }
            json_lines += 1;
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            let version = value["version"].as_str().unwrap().to_owned();
            assert!(
                versions.insert(version.clone()),
                "line duplicated: {version}"
            );
        }
    }
    assert_eq!(json_lines, THREADS * PER_THREAD);
    for t in 0..THREADS {
        for i in 0..PER_THREAD {
            assert!(
                versions.contains(&format!("conc-{t}-{i}")),
                "line lost for conc-{t}-{i}"
            );
        }
    }
}

#[test]
fn lock_timeout_appends_without_rotating_or_stealing_lock() {
    // Fresh (non-stale) lock held by someone else: append waits only
    // for its bounded timeout, then still writes its line — without
    // rotating, and without removing the other holder's lock.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("security.log");
    let lock = dir.path().join("security.log.lock");
    let rotated = dir.path().join("security.log.1");
    // Oversized (rotation would trigger under the lock), newline-ended.
    let mut dummy = vec![b'x'; (LOG_ROTATION_THRESHOLD_BYTES + 1) as usize];
    *dummy.last_mut().unwrap() = b'\n';
    std::fs::write(&path, dummy).unwrap();
    std::fs::write(&lock, b"").unwrap();

    let started = Instant::now();
    append_event_to_with_lock_timeout(
        &path,
        &sample_event().with_backend("direct"),
        Duration::from_millis(150),
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(100),
        "must actually wait on the fresh lock, waited {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "short timeout must bound the wait, waited {elapsed:?}"
    );
    assert!(!rotated.exists(), "timeout path must not rotate");
    assert!(lock.exists(), "timeout path must not steal the lock");

    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("xxxx"));
    let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    assert_eq!(last["backend"], "direct");
    assert_eq!(last["package"], "demo");
}

#[test]
fn rules_version_matches_every_builtin_row() {
    assert!(!RULES_VERSION.is_empty());
    let rules = builtin_rules();
    assert!(!rules.is_empty());
    for rule in &rules {
        assert_eq!(
            rule.version, RULES_VERSION,
            "builtin row {} must carry RULES_VERSION",
            rule.id
        );
    }
}
