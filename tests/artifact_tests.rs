//! Generator I artifact-inspection tests: pure parsers (MTREE,
//! `bsdtar -tvf`, tar pax capability scan, pacman `-Qlp`/`-Qip` argv +
//! output), the sensitive-payload classifier, `.INSTALL` comparison
//! decisions, and the pure root-gate decision. All hermetic — no
//! spawning, no network, no filesystem outside unique temp dirs.
//!
//! One empirical `#[ignore]` test builds a real setcap/setuid package
//! with makepkg in scratch space. Run it explicitly with:
//!   cargo test --test artifact_tests empirical -- --ignored --nocapture
//! It needs `makepkg`, `pacman`, `bsdtar`, `gzip`, and `setcap`
//! (libcap) on PATH — present on this host, but the default suite
//! stays hermetic.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures are valid by construction"
)]
use lar_lib::package::{self, GateDecision, ScriptletComparison, SensitiveKind};
use lar_lib::pacman;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn report(scriptlet: ScriptletComparison) -> package::ArtifactReport {
    package::ArtifactReport {
        artifact: PathBuf::from("/tmp/demo-1.0-1-any.pkg.tar.zst"),
        files: vec!["/usr/bin/demo".to_owned()],
        package_name: Some("demo".to_owned()),
        version: Some("1.0-1".to_owned()),
        info_install_script: false,
        setuid_paths: Vec::new(),
        setgid_paths: Vec::new(),
        capability_paths: Vec::new(),
        sensitive_payloads: Vec::new(),
        embedded_install: None,
        embedded_install_sha256: None,
        staged_install_sha256: None,
        install_scriptlet: scriptlet,
    }
}

// --- pacman argv builders + parsers -------------------------------------------

#[test]
fn query_argv_shapes_are_pinned() {
    let path = Path::new("/b/demo-1.0-1-any.pkg.tar.zst");
    assert_eq!(
        pacman::query_files_argv(path),
        vec![
            "pacman".to_owned(),
            "-Qlp".to_owned(),
            "/b/demo-1.0-1-any.pkg.tar.zst".to_owned()
        ]
    );
    assert_eq!(
        pacman::query_info_argv(path),
        vec![
            "pacman".to_owned(),
            "-Qip".to_owned(),
            "/b/demo-1.0-1-any.pkg.tar.zst".to_owned()
        ]
    );
}

#[test]
fn parse_query_files_s2_shape() {
    let stdout = "\
v0setuid /usr/
v0setuid /usr/bin/
v0setuid /usr/bin/v0capbin
v0setuid /usr/bin/v0setuid

garbage-line-without-path
";
    assert_eq!(
        pacman::parse_query_files(stdout),
        vec![
            "/usr/".to_owned(),
            "/usr/bin/".to_owned(),
            "/usr/bin/v0capbin".to_owned(),
            "/usr/bin/v0setuid".to_owned(),
        ]
    );
    assert!(pacman::parse_query_files("").is_empty());
}

#[test]
fn parse_query_info_s2_shape() {
    let stdout = "\
Name            : v0setuid
Version         : 1.0-1
Description     : V0 S2 setuid/setcap artifact probe
Architecture    : any
Install Script  : No
Validated By    : None
";
    let info = pacman::parse_query_info(stdout);
    assert_eq!(info.name.as_deref(), Some("v0setuid"));
    assert_eq!(info.version.as_deref(), Some("1.0-1"));
    assert!(!info.install_script);

    let with_script = stdout.replace("Install Script  : No", "Install Script  : Yes");
    let info = pacman::parse_query_info(&with_script);
    assert!(info.install_script);

    let empty = pacman::parse_query_info("");
    assert_eq!(empty.name, None);
    assert_eq!(empty.version, None);
    assert!(!empty.install_script);
}

// --- MTREE parser ---------------------------------------------------------------

#[test]
fn parse_mtree_s2_fixture_modes_and_defaults() {
    // Verbatim shape from V0-S2 (logs/s2-inspect2.log, gzip -dc output).
    let text = "\
#mtree
/set type=file uid=0 gid=0 mode=755
./.BUILDINFO time=1797037938.0 size=68668 sha256digest=42fcaea5ef40911c88cd6131959ecf6423807a986e6a50fce43cebf589038fd4
./.PKGINFO time=1797037938.0 size=272 sha256digest=d449026c7e54a90a691a64d305d2d757b6124608fe34ab2960875cfbf9d77188
./usr time=1797037938.0 type=dir
./usr/bin time=1797037938.0 type=dir
./usr/bin/v0capbin time=1797037938.0 size=24 sha256digest=df8c620a57e6cf4618272daed336b73a2ed53d48aa37cd013bba5f281202a8fa
./usr/bin/v0setuid time=1797037938.0 mode=4755 size=24 sha256digest=df8c620a57e6cf4618272daed336b73a2ed53d48aa37cd013bba5f281202a8fa
./usr/share time=1797037938.0 type=dir
./usr/share/v0setuid time=1797037938.0 type=dir
./usr/share/v0setuid/readme.txt time=1797037938.0 mode=644 size=24 sha256digest=df8c620a57e6cf4618272daed336b73a2ed53d48aa37cd013bba5f281202a8fa
";
    let entries = package::parse_mtree(text);
    let mode_of = |path: &str| {
        entries
            .iter()
            .find(|e| e.path == path)
            .map(|e| e.mode)
            .unwrap_or_else(|| panic!("missing {path}"))
    };
    // `/set mode=755` default inherited where no own mode= is present.
    assert_eq!(mode_of("/.BUILDINFO"), 0o755);
    assert_eq!(mode_of("/usr/bin/v0capbin"), 0o755);
    assert_eq!(mode_of("/usr/bin/v0setuid"), 0o4755);
    assert_eq!(mode_of("/usr/share/v0setuid/readme.txt"), 0o644);

    let (setuid, setgid) = package::mtree_privileged_paths(text);
    assert_eq!(setuid, vec!["/usr/bin/v0setuid".to_owned()]);
    assert!(setgid.is_empty(), "caps are NOT in .MTREE (S2): {setgid:?}");
}

#[test]
fn parse_mtree_setgid_unset_and_no_default() {
    let text = "\
/set type=file mode=2755
./usr/bin/sgidbin time=1.0 size=1
/unset mode
./usr/bin/plainbin time=1.0 size=1
./usr/bin/bothbin time=1.0 mode=6755 size=1
";
    let (setuid, setgid) = package::mtree_privileged_paths(text);
    assert_eq!(setuid, vec!["/usr/bin/bothbin".to_owned()]);
    // bothbin is also setgid (6755): appears in both lists.
    assert_eq!(
        setgid,
        vec!["/usr/bin/sgidbin".to_owned(), "/usr/bin/bothbin".to_owned()]
    );

    let plain = package::parse_mtree(text)
        .into_iter()
        .find(|e| e.path == "/usr/bin/plainbin")
        .unwrap();
    assert_eq!(plain.mode, 0, "after /unset and no own mode=: unknown");
}

// --- bsdtar -tvf parser ---------------------------------------------------------

#[test]
fn parse_bsdtar_tvf_privileged_s2_shapes() {
    // Verbatim S2 `bsdtar -tvf` lines, plus setgid / setuid+setgid /
    // capital-S (setuid without exec) / ACL-marker variants.
    let text = "\
-rwxr-xr-x  0 root   root      329 Dec 12 03:12 .MTREE
drwxr-xr-x  0 root   root        0 Dec 12 03:12 usr/bin/
-rwxr-xr-x  0 root   root       24 Dec 12 03:12 usr/bin/v0capbin
-rwsr-xr-x  0 root   root       24 Dec 12 03:12 usr/bin/v0setuid
-rwxr-sr-x  0 root   root       24 Dec 12 03:12 usr/bin/sgidonly
-rwsr-sr-x  0 root   root       24 Dec 12 03:12 usr/bin/bothbits
-rwSr-xr-x  0 root   root       24 Dec 12 03:12 usr/bin/suid-noexec
-rwxr-xr-x+ 0 root   root       24 Dec 12 03:12 usr/bin/aclplain
-rw-r--r--  0 root   root       24 Dec 12 03:12 usr/share/readme.txt
";
    let (setuid, setgid) = package::parse_bsdtar_tvf_privileged(text);
    assert_eq!(
        setuid,
        vec![
            "/usr/bin/v0setuid".to_owned(),
            "/usr/bin/bothbits".to_owned(),
            "/usr/bin/suid-noexec".to_owned(),
        ]
    );
    assert_eq!(
        setgid,
        vec![
            "/usr/bin/sgidonly".to_owned(),
            "/usr/bin/bothbits".to_owned(),
        ]
    );
    // S2: capabilities are invisible in -tvf (v0capbin is plain there).
    assert!(!setuid.contains(&"/usr/bin/v0capbin".to_owned()));
    assert!(!setgid.contains(&"/usr/bin/v0capbin".to_owned()));
}

// --- tar pax capability scan -----------------------------------------------------

fn tar_header(name: &str, size: usize, typeflag: u8) -> Vec<u8> {
    let mut block = vec![0u8; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
    let mode = format!("{:07o}\0", 0o755);
    block[100..108].copy_from_slice(mode.as_bytes());
    let size_field = format!("{:011o}\0", size);
    block[124..136].copy_from_slice(size_field.as_bytes());
    let mtime = format!("{:011o}\0", 0usize);
    block[136..148].copy_from_slice(mtime.as_bytes());
    block[156] = typeflag;
    block[257..263].copy_from_slice(b"ustar\0");
    // checksum (field treated as spaces while summing).
    for byte in &mut block[148..156] {
        *byte = b' ';
    }
    let sum: u32 = block.iter().map(|b| u32::from(*b)).sum();
    let chksum = format!("{:06o}\0 ", sum);
    block[148..156].copy_from_slice(chksum.as_bytes());
    block
}

fn tar_entry(name: &str, data: &[u8], typeflag: u8) -> Vec<u8> {
    let mut out = tar_header(name, data.len(), typeflag);
    out.extend_from_slice(data);
    let pad = (512 - data.len() % 512) % 512;
    out.extend(std::iter::repeat(0u8).take(pad));
    out
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    // "<len> <key>=<value>\n" where <len> counts the whole record.
    let body = format!("{key}={value}\n");
    let mut len = body.len() + 2;
    loop {
        let digits = len.to_string().len();
        let total = body.len() + digits + 1;
        if total == len {
            break;
        }
        len = total;
    }
    format!("{len} {body}").into_bytes()
}

#[test]
fn scan_tar_capabilities_s2_pax_shapes() {
    // Mirrors the S2 pax headers python tarfile reported for v0capbin:
    // both LIBARCHIVE.xattr.security.capability and
    // SCHILY.xattr.security.capability keys precede the file entry.
    let mut pax = pax_record(
        "LIBARCHIVE.xattr.security.capability",
        "AQAAAgAgAAAAAAAAAAAAAAAAAAA",
    );
    pax.extend(pax_record(
        "SCHILY.xattr.security.capability",
        "\u{1}\u{0}\u{0}\u{2}",
    ));
    let mut stream = tar_entry("pax_header", &pax, b'x');
    stream.extend(tar_entry("usr/bin/v0capbin", b"x", b'0'));
    stream.extend(tar_entry("usr/bin/v0setuid", b"y", b'0'));
    stream.extend(vec![0u8; 1024]);

    let caps = package::scan_tar_capability_paths(&mut &stream[..], u64::MAX).unwrap();
    assert_eq!(caps, vec!["/usr/bin/v0capbin".to_owned()]);
}

#[test]
fn scan_tar_capabilities_path_override_and_clean_stream() {
    // pax `path=` override names the following entry; a stream with no
    // capability keys at all yields nothing.
    let mut pax = pax_record("path", "usr/lib/renamed-by-pax");
    pax.extend(pax_record("SCHILY.xattr.security.capability", "zz"));
    let mut stream = tar_entry("pax_header", &pax, b'x');
    stream.extend(tar_entry("short", b"data", b'0'));
    stream.extend(vec![0u8; 1024]);
    assert_eq!(
        package::scan_tar_capability_paths(&mut &stream[..], u64::MAX).unwrap(),
        vec!["/usr/lib/renamed-by-pax".to_owned()]
    );

    let mut clean = tar_entry("usr/bin/plain", b"data", b'0');
    clean.extend(vec![0u8; 1024]);
    assert!(
        package::scan_tar_capability_paths(&mut &clean[..], u64::MAX)
            .unwrap()
            .is_empty()
    );

    // Reviewer-2 F5 (intentional change): an empty stream ends before
    // any terminator block — that is an Err, never Ok(empty). A
    // legitimately capless archive is the `clean` case above (entries
    // + terminator), not EOF.
    let err = package::scan_tar_capability_paths(&mut &[][..], u64::MAX).unwrap_err();
    assert!(err.to_string().contains("terminator"), "{err}");
}

#[test]
fn scan_tar_truncated_and_no_terminator_are_err() {
    // No terminator: EOF cleanly at a header boundary after a complete
    // entry. F5's probe: this used to return Ok([]).
    let no_term = tar_entry("usr/bin/plain", b"data", b'0');
    let err = package::scan_tar_capability_paths(&mut &no_term[..], u64::MAX).unwrap_err();
    assert!(err.to_string().contains("terminator"), "{err}");

    // Builder-truncated stream: cut inside the second entry's header
    // (and drop the terminator) -> Err, not a partial scan.
    let mut full = tar_entry("usr/bin/one", b"1111", b'0');
    full.extend(tar_entry("usr/bin/two", b"2222", b'0'));
    full.extend(vec![0u8; 1024]);
    let cut = &full[..full.len() - 1024 - 100];
    assert!(package::scan_tar_capability_paths(&mut &cut[..], u64::MAX).is_err());

    // Cut inside entry data -> Err.
    let cut_data = &full[..600];
    assert!(package::scan_tar_capability_paths(&mut &cut_data[..], u64::MAX).is_err());
}

#[test]
fn scan_tar_caps_found_before_truncation_still_err() {
    // A capability entry completes, then the stream truncates before
    // the terminator: the whole scan is Err — the caps found so far
    // must never be returned as a partial list (F5).
    let mut pax = pax_record("LIBARCHIVE.xattr.security.capability", "zz");
    let mut stream = tar_entry("pax_header", &pax, b'x');
    stream.extend(tar_entry("usr/bin/v0capbin", b"x", b'0'));
    // No terminator blocks.
    assert!(package::scan_tar_capability_paths(&mut &stream[..], u64::MAX).is_err());

    // Terminator present but zero entries (empty archive): Err.
    let zeros = vec![0u8; 1024];
    let err = package::scan_tar_capability_paths(&mut &zeros[..], u64::MAX).unwrap_err();
    assert!(err.to_string().contains("zero entries"), "{err}");

    // Dangling pax header at the terminator: Err.
    pax.clear();
    pax.extend(pax_record("SCHILY.xattr.security.capability", "zz"));
    let mut dangling = tar_entry("pax_header", &pax, b'x');
    dangling.extend(vec![0u8; 1024]);
    let err = package::scan_tar_capability_paths(&mut &dangling[..], u64::MAX).unwrap_err();
    assert!(err.to_string().contains("dangling"), "{err}");
}

#[test]
fn scan_tar_byte_cap_and_scan_byte_cap_math() {
    // Oversized-stream cap: a perfectly valid stream scanned with a
    // tiny total-bytes cap is an Err (F18).
    let mut stream = tar_entry("usr/bin/plain", b"data", b'0');
    stream.extend(vec![0u8; 1024]);
    let err = package::scan_tar_capability_paths(&mut &stream[..], 100).unwrap_err();
    assert!(err.to_string().contains("exceeds"), "{err}");
    // The same stream under a cap that fits scans clean.
    assert!(package::scan_tar_capability_paths(&mut &stream[..], 4096)
        .unwrap()
        .is_empty());

    // scan_byte_cap: 16x compressed size, floor-bound, saturating.
    assert_eq!(package::scan_byte_cap(0), package::SCAN_BYTE_FLOOR);
    assert_eq!(
        package::scan_byte_cap(1024),
        package::SCAN_BYTE_FLOOR,
        "floor wins for tiny artifacts"
    );
    assert_eq!(
        package::scan_byte_cap(1 << 20),
        16 << 20,
        "16x the 1 MiB artifact"
    );
    assert_eq!(package::scan_byte_cap(u64::MAX), u64::MAX, "saturating");
}

#[test]
fn scan_outcome_and_deadline_pure_decisions() {
    use lar_lib::error::LarError;
    use std::time::{Duration, Instant};

    // Deadline helper: zero timeout is always expired; an hour is not.
    let start = Instant::now();
    assert!(package::deadline_expired(start, Duration::ZERO));
    assert!(!package::deadline_expired(start, Duration::from_secs(3600)));

    let caps = vec!["/usr/bin/v0capbin".to_owned()];
    // Scan ok + child exit 0 + no timeout -> caps pass through.
    assert_eq!(
        package::scan_outcome(Ok(caps.clone()), Some(0), false).unwrap(),
        caps
    );
    // Child failure refuses even when the scan itself succeeded (F5:
    // bsdtar died mid-archive could otherwise look "complete enough").
    let err = package::scan_outcome(Ok(caps.clone()), Some(1), false).unwrap_err();
    assert!(err.to_string().contains("exited 1"), "{err}");
    // Signaled/killed child (no exit code) refuses.
    assert!(package::scan_outcome(Ok(caps.clone()), None, false).is_err());
    // Timeout refuses regardless of the other legs.
    let err = package::scan_outcome(Ok(caps), Some(0), true).unwrap_err();
    assert!(err.to_string().contains("deadline"), "{err}");
    // A scan error propagates (never replaced by a partial list),
    // even with a clean child exit.
    let err =
        package::scan_outcome(Err(LarError::Io("boom".to_owned())), Some(0), false).unwrap_err();
    assert!(err.to_string().contains("boom"), "{err}");
}

// --- sensitive classifier ---------------------------------------------------------

#[test]
fn sensitive_kind_matrix() {
    let cases: &[(&str, Option<SensitiveKind>)] = &[
        (
            "/usr/share/libalpm/hooks/foo.hook",
            Some(SensitiveKind::Hook),
        ),
        (
            "/usr/lib/sysusers.d/demo.conf",
            Some(SensitiveKind::Sysusers),
        ),
        ("/etc/sysusers.d/demo.conf", Some(SensitiveKind::Sysusers)),
        (
            "/usr/lib/tmpfiles.d/demo.conf",
            Some(SensitiveKind::Tmpfiles),
        ),
        ("/etc/tmpfiles.d/demo.conf", Some(SensitiveKind::Tmpfiles)),
        (
            "/usr/lib/udev/rules.d/99-demo.rules",
            Some(SensitiveKind::UdevRule),
        ),
        (
            "/etc/udev/rules.d/99-demo.rules",
            Some(SensitiveKind::UdevRule),
        ),
        (
            "/usr/share/polkit-1/rules.d/49-demo.rules",
            Some(SensitiveKind::PolkitRule),
        ),
        (
            "/etc/polkit-1/rules.d/49-demo.rules",
            Some(SensitiveKind::PolkitRule),
        ),
        ("/etc/sudoers", Some(SensitiveKind::Sudoers)),
        ("/etc/sudoers.d/demo", Some(SensitiveKind::Sudoers)),
        (
            "/usr/lib/systemd/system/demo.service",
            Some(SensitiveKind::SystemdUnit),
        ),
        (
            "/etc/systemd/system/demo.socket",
            Some(SensitiveKind::SystemdUnit),
        ),
        (
            "/usr/lib/systemd/system/demo.timer",
            Some(SensitiveKind::SystemdUnit),
        ),
        // Non-sensitive neighbours must not classify.
        ("/usr/bin/demo", None),
        ("/usr/share/demo/readme.txt", None),
        ("/usr/lib/demo/demo.service", None),
        ("/usr/lib/udev/rules.d/readme.txt", None),
        ("/usr/share/polkit-1/actions/demo.policy", None),
        ("/usr/lib/systemd/system/", None),
        ("/usr/share/libalpm/hooks/", None),
    ];
    for (path, want) in cases {
        assert_eq!(package::sensitive_kind(path), *want, "{path}");
    }

    let payloads = package::classify_sensitive_payloads(&[
        "/usr/bin/demo".to_owned(),
        "/usr/lib/systemd/system/demo.service".to_owned(),
        "/etc/sudoers.d/demo".to_owned(),
    ]);
    assert_eq!(payloads.len(), 2);
    assert_eq!(payloads[0].kind, SensitiveKind::SystemdUnit);
    assert_eq!(payloads[1].kind, SensitiveKind::Sudoers);
}

// --- .INSTALL comparison -----------------------------------------------------------

#[test]
fn compare_install_scriptlets_all_decisions() {
    let staged: &[u8] = b"post_install() { :; }\n";
    let other: &[u8] = b"post_install() { evil; }\n";

    assert_eq!(
        package::compare_install_scriptlets(Some(staged), Some(staged)),
        ScriptletComparison::Match
    );
    match package::compare_install_scriptlets(Some(other), Some(staged)) {
        ScriptletComparison::Mismatch {
            embedded_sha256,
            staged_sha256,
        } => {
            assert_eq!(embedded_sha256, package::sha256_hex_bytes(other));
            assert_eq!(staged_sha256, package::sha256_hex_bytes(staged));
            assert_ne!(embedded_sha256, staged_sha256);
            assert_eq!(embedded_sha256.len(), 64);
        }
        other_decision => panic!("expected Mismatch, got {other_decision:?}"),
    }
    match package::compare_install_scriptlets(Some(other), None) {
        ScriptletComparison::NewScriptlet { embedded_sha256 } => {
            assert_eq!(embedded_sha256, package::sha256_hex_bytes(other));
        }
        other_decision => panic!("expected NewScriptlet, got {other_decision:?}"),
    }
    // No embedded scriptlet: nothing runs as root from one, whatever was
    // staged (per-artifact reading — see package.rs docs).
    assert_eq!(
        package::compare_install_scriptlets(None, Some(staged)),
        ScriptletComparison::None
    );
    assert_eq!(
        package::compare_install_scriptlets(None, None),
        ScriptletComparison::None
    );
    // Known vector: sha256("abc").
    assert_eq!(
        package::sha256_hex_bytes(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

// --- root-gate decision ---------------------------------------------------------------

#[test]
fn gate_decision_mismatch_and_new_scriptlet_refuse() {
    let mismatch = report(ScriptletComparison::Mismatch {
        embedded_sha256: "e".repeat(64),
        staged_sha256: "s".repeat(64),
    });
    for noconfirm in [false, true] {
        assert_eq!(
            package::gate_decision(&mismatch, noconfirm),
            GateDecision::RefuseScriptletMismatch {
                embedded_sha256: "e".repeat(64),
                staged_sha256: "s".repeat(64),
            },
            "noconfirm={noconfirm} must not soften a mismatch"
        );
    }

    let new_scriptlet = report(ScriptletComparison::NewScriptlet {
        embedded_sha256: "n".repeat(64),
    });
    for noconfirm in [false, true] {
        assert_eq!(
            package::gate_decision(&new_scriptlet, noconfirm),
            GateDecision::RefuseNewScriptlet {
                embedded_sha256: "n".repeat(64),
            },
            "noconfirm={noconfirm} must not soften a new scriptlet"
        );
    }
}

#[test]
fn gate_decision_findings_confirm_even_with_noconfirm() {
    let mut findings = report(ScriptletComparison::None);
    findings.setuid_paths = vec!["/usr/bin/demo".to_owned()];
    assert!(findings.has_findings());
    assert_eq!(
        package::gate_decision(&findings, false),
        GateDecision::ConfirmRequired
    );
    assert_eq!(
        package::gate_decision(&findings, true),
        GateDecision::ConfirmRequired,
        "--noconfirm does NOT skip the fresh root gate"
    );

    for mutate in [
        (|r: &mut package::ArtifactReport| r.setgid_paths = vec!["/usr/bin/g".to_owned()]),
        (|r: &mut package::ArtifactReport| {
            r.capability_paths = vec!["/usr/bin/c".to_owned()];
        }),
        (|r: &mut package::ArtifactReport| {
            r.sensitive_payloads = vec![package::SensitivePayload {
                path: "/usr/lib/systemd/system/d.service".to_owned(),
                kind: SensitiveKind::SystemdUnit,
            }];
        }),
    ] {
        let mut r = report(ScriptletComparison::Match);
        mutate(&mut r);
        assert_eq!(
            package::gate_decision(&r, true),
            GateDecision::ConfirmRequired
        );
    }
}

#[test]
fn gate_decision_clean_passes_and_summary_names_things() {
    let clean_match = report(ScriptletComparison::Match);
    assert!(!clean_match.has_findings());
    assert_eq!(
        package::gate_decision(&clean_match, false),
        GateDecision::Pass
    );
    assert_eq!(
        package::gate_decision(&clean_match, true),
        GateDecision::Pass
    );

    let clean_none = report(ScriptletComparison::None);
    assert_eq!(
        package::gate_decision(&clean_none, false),
        GateDecision::Pass
    );

    let mut flagged = report(ScriptletComparison::Mismatch {
        embedded_sha256: "a".repeat(64),
        staged_sha256: "b".repeat(64),
    });
    flagged.setuid_paths = vec!["/usr/bin/demo".to_owned()];
    flagged.capability_paths = vec!["/usr/bin/demo-cap".to_owned()];
    flagged.sensitive_payloads = vec![package::SensitivePayload {
        path: "/etc/sudoers.d/demo".to_owned(),
        kind: SensitiveKind::Sudoers,
    }];
    let text = package::summary_lines(&flagged).join("\n");
    assert!(text.contains("/tmp/demo-1.0-1-any.pkg.tar.zst"), "{text}");
    assert!(text.contains("/usr/bin/demo"), "{text}");
    assert!(text.contains("/usr/bin/demo-cap"), "{text}");
    assert!(text.contains("/etc/sudoers.d/demo"), "{text}");
    assert!(text.contains(&"a".repeat(64)), "{text}");
    assert!(text.contains(&"b".repeat(64)), "{text}");
}

// --- empirical (ignored): real setcap/setuid fixture --------------------------

/// Builds the V0-S2-shaped fixture (4755 binary + `setcap` binary +
/// an `install=` scriptlet) with makepkg in a unique scratch dir and
/// inspects the real artifact end-to-end. Ignored by default so the
/// suite stays hermetic.
#[tokio::test]
#[ignore = "empirical: needs makepkg/pacman/bsdtar/gzip/setcap; \
            run with cargo test --test artifact_tests empirical -- --ignored"]
async fn empirical_setcap_setuid_artifact_inspection() {
    let n = TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "lar-artifact-empirical-{}-{nanos}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let scriptlet = "post_install() {\n  :\n}\n";
    std::fs::write(dir.join("larigateprobe.install"), scriptlet).unwrap();
    std::fs::write(
        dir.join("PKGBUILD"),
        "pkgname=larigateprobe\npkgver=1.0\npkgrel=1\npkgdesc='Generator I empirical probe'\narch=('any')\ninstall=larigateprobe.install\n\npackage() {\n  printf 'suid\\n' > \"$srcdir/suiddata\"\n  printf 'cap\\n' > \"$srcdir/capdata\"\n  install -Dm4755 \"$srcdir/suiddata\" \"$pkgdir/usr/bin/probe-suid\"\n  install -Dm0755 \"$srcdir/capdata\" \"$pkgdir/usr/bin/probe-cap\"\n  setcap 'cap_net_raw+ep' \"$pkgdir/usr/bin/probe-cap\"\n  install -Dm0644 \"$srcdir/capdata\" \"$pkgdir/usr/share/larigateprobe/readme.txt\"\n}\n",
    )
    .unwrap();

    let build = std::process::Command::new(pacman::tool_path("makepkg"))
        .args(["--noconfirm", "-f"])
        .current_dir(&dir)
        .env("TMPDIR", dir.join("tmp"))
        .status()
        .unwrap();
    assert!(build.success(), "makepkg fixture build failed: {build}");
    let artifact = dir.join("larigateprobe-1.0-1-any.pkg.tar.zst");
    assert!(artifact.is_file(), "artifact missing in {dir:?}");

    let matched = package::inspect_artifact(&artifact, Some(scriptlet.as_bytes()))
        .await
        .unwrap();
    assert!(
        matched
            .setuid_paths
            .contains(&"/usr/bin/probe-suid".to_owned()),
        "setuid not reported: {matched:?}"
    );
    assert!(
        matched
            .capability_paths
            .contains(&"/usr/bin/probe-cap".to_owned()),
        "capability path not reported: {matched:?}"
    );
    assert_eq!(matched.install_scriptlet, ScriptletComparison::Match);
    assert!(matched.files.contains(&"/usr/bin/probe-cap".to_owned()));

    let mismatched = package::inspect_artifact(&artifact, Some(b"post_install() { evil; }\n"))
        .await
        .unwrap();
    assert!(
        matches!(
            mismatched.install_scriptlet,
            ScriptletComparison::Mismatch { .. }
        ),
        "expected Mismatch, got {:?}",
        mismatched.install_scriptlet
    );

    let unanalyzed = package::inspect_artifact(&artifact, None).await.unwrap();
    assert!(
        matches!(
            unanalyzed.install_scriptlet,
            ScriptletComparison::NewScriptlet { .. }
        ),
        "expected NewScriptlet, got {:?}",
        unanalyzed.install_scriptlet
    );

    let _ = std::fs::remove_dir_all(&dir);
}
