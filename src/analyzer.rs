// Takes PKGBUILD text, returns a verdict. Reads only, runs nothing.
use sha2::Digest as _;
use std::collections::HashMap;

use crate::pkgbuild::{normalize, Pkgbuild};
use crate::rules::builtin_rules;
use crate::security::{Action, AnalysisReport, Confidence, Finding, Severity};

/// Staged-set hash (F8): SHA-256 over a domain header and every staged
/// file, sorted by stage name (byte order) and length-prefixed so
/// name/content boundaries can never be ambiguous:
///
/// `sha256_hex("lar-staged-set-v1\n" || entries)` where each entry is
/// `stage_name || 0x00 || len(contents) u64-le || contents || 0x00`.
///
/// Bytes-based (not `&str`) so binary local sources participate
/// byte-exact. The caller includes `("PKGBUILD", raw_pkgbuild_bytes)`.
/// Sorting makes fetch order irrelevant.
#[must_use]
pub fn staged_set_hash(entries: &[(&str, &[u8])]) -> String {
    let mut sorted: Vec<(&str, &[u8])> = entries.to_vec();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"lar-staged-set-v1\n");
    for (stage_name, contents) in sorted {
        hasher.update(stage_name.as_bytes());
        hasher.update([0x00u8]);
        hasher.update((contents.len() as u64).to_le_bytes());
        hasher.update(contents);
        hasher.update([0x00u8]);
    }
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Behavior {
    DownloadToShell,
    DownloadChmodExec,
    DecodeExec,
    EvalDynamic,
    PrivEscalation,
    Persistence,
    CredentialAccess,
    LifecycleExec,
    DynamicUrlExec,
    ParseUnreliable,
    SourceSkipNonVcs,
    SourceWeakChecksum,
    SourcePlaintextUrl,
    VcsMutableReference,
    VcsPinnedReference,
    SigMissingKeys,
}

#[must_use]
pub fn analyze(package: &str, raw: &str) -> AnalysisReport {
    // Standalone analysis has no staged helpers: the one-entry staged
    // set `{PKGBUILD: raw}`, so the public API stays self-consistent
    // with the full staged-set hash computed in `main.rs`.
    let input_hash = staged_set_hash(&[("PKGBUILD", raw.as_bytes())]);
    let parsed = match Pkgbuild::parse(raw) {
        Ok(p) => p,
        Err(e) => {
            // Exactly one finding, synthesized here only (never via
            // detect_behaviors, so clean inputs cannot duplicate it).
            let key = behavior_key(&Behavior::ParseUnreliable);
            let rule = builtin_rules()
                .into_iter()
                .find(|rule| rule.behavior == key);
            let f = match rule {
                Some(rule) => Finding {
                    rule_id: rule.id,
                    title: rule.title,
                    severity: rule.severity,
                    confidence: rule.confidence,
                    action: rule.action,
                    span: "PKGBUILD:global".to_owned(),
                    excerpt: truncate(raw, 200),
                    url: None,
                    why: format!("Fail-closed parse error: {e}. Treated as REVIEW."),
                    recommendation: rule.recommendation,
                    static_detection: true,
                },
                None => Finding {
                    rule_id: "LAR-PARSE-001".to_owned(),
                    title: "Parser could not fully model input".to_owned(),
                    severity: Severity::Medium,
                    confidence: Confidence::Heuristic,
                    action: Action::Review,
                    span: "PKGBUILD:global".to_owned(),
                    excerpt: truncate(raw, 200),
                    url: None,
                    why: format!("Fail-closed parse error: {e}. Treated as REVIEW."),
                    recommendation: "Manually review the PKGBUILD before building.".to_owned(),
                    static_detection: true,
                },
            };
            return AnalysisReport::decide(package, vec![f], &input_hash);
        }
    };

    let rules = builtin_rules();
    let by_behavior: std::collections::HashMap<&str, &crate::rules::Rule> =
        rules.iter().map(|r| (r.behavior.as_str(), r)).collect();

    let mut findings: Vec<Finding> = Vec::new();
    for (span, body) in parsed.units() {
        let norm = normalize(&body);
        for b in detect_behaviors(&norm) {
            let key = behavior_key(&b);
            if let Some(rule) = by_behavior.get(key) {
                if !rule.enabled {
                    continue;
                }
                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity,
                    confidence: rule.confidence,
                    action: rule.action,
                    span: span.clone(),
                    excerpt: excerpt_for(&norm),
                    url: first_url(&norm),
                    why: rule.description.clone(),
                    recommendation: rule.recommendation.clone(),
                    static_detection: true,
                });
            }
        }
    }
    findings.sort_by_key(|a| (a.rule_id.clone(), a.span.clone()));
    findings.dedup_by(|a, b| a.rule_id == b.rule_id && a.span == b.span);
    // Per-source integrity findings (LAR-SRC-*): one per source index,
    // appended after the behavior dedup so distinct sources sharing a
    // rule are not collapsed.
    findings.extend(source_findings(&parsed, &by_behavior));
    AnalysisReport::decide(package, findings, &input_hash)
}

// Same engine over a helper file (.install etc). Spans carry the filename.
#[must_use]
pub fn analyze_file(package: &str, filename: &str, raw: &str) -> AnalysisReport {
    let mut report = analyze(package, raw);
    for f in &mut report.findings {
        if let Some(rest) = f.span.strip_prefix("PKGBUILD") {
            f.span = format!("{filename}{rest}");
        }
    }
    report
}

pub(crate) fn behavior_key(b: &Behavior) -> &'static str {
    match b {
        Behavior::DownloadToShell => "download_to_shell",
        Behavior::DownloadChmodExec => "download_chmod_exec",
        Behavior::DecodeExec => "decode_exec",
        Behavior::EvalDynamic => "eval_dynamic",
        Behavior::PrivEscalation => "priv_escalation",
        Behavior::Persistence => "persistence",
        Behavior::CredentialAccess => "credential_access",
        Behavior::LifecycleExec => "lifecycle_exec",
        Behavior::DynamicUrlExec => "dynamic_url_exec",
        Behavior::ParseUnreliable => "parse_unreliable",
        Behavior::SourceSkipNonVcs => "source_skip_nonvcs",
        Behavior::SourceWeakChecksum => "source_weak_checksum",
        Behavior::SourcePlaintextUrl => "source_plaintext_url",
        Behavior::VcsMutableReference => "vcs_mutable_reference",
        Behavior::VcsPinnedReference => "vcs_pinned_reference",
        Behavior::SigMissingKeys => "sig_missing_keys",
    }
}

const STRONG_SUM_FAMILIES: &[&str] = &["sha224", "sha256", "sha384", "sha512", "b2"];
const WEAK_SUM_FAMILIES: &[&str] = &["md5", "sha1", "ck"];

fn is_plaintext_url(url: &str) -> bool {
    let Some((scheme, _)) = url.split_once("://") else {
        return false;
    };
    let scheme = scheme.to_ascii_lowercase();
    scheme == "http" || scheme.ends_with("+http")
}

/// A well-formed full fingerprint: exactly 40 hex chars
/// (case-insensitive). Any other length or a non-hex character is
/// malformed and does not count as a trusted key (reviewer-2 F1).
fn is_wellformed_fingerprint(key: &str) -> bool {
    key.len() == 40 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Integrity behaviors for one modeled source. FP guards: genuine
/// signature entries (stage name and URL basename both `.sig`/`.asc`,
/// `SourceEntry::is_signature`) are exempt from SKIP/weak rules
/// (their integrity is PGP); a `.sig` URL renamed onto a non-signature
/// name is a regular remote source and is not exempt. VCS entries
/// never raise SKIP/weak (mutable vs pinned decides), and local
/// (non-remote) entries raise none of the checksum/plaintext rules.
fn source_behaviors(entry: &crate::pkgbuild::SourceEntry, has_validpgpkeys: bool) -> Vec<Behavior> {
    let mut out = Vec::new();
    if entry.is_remote() && is_plaintext_url(&entry.url) {
        out.push(Behavior::SourcePlaintextUrl);
    }
    if entry.is_signature() && !has_validpgpkeys {
        out.push(Behavior::SigMissingKeys);
    }
    if entry.is_vcs() {
        if entry.is_vcs_pinned() {
            out.push(Behavior::VcsPinnedReference);
        } else {
            out.push(Behavior::VcsMutableReference);
        }
        return out;
    }
    if entry.is_signature() || !entry.is_remote() {
        return out;
    }
    let has_value = |families: &[&str]| {
        entry.sums.iter().any(|sum| {
            families.contains(&sum.family.as_str())
                && !sum.value.is_empty()
                && !sum.value.eq_ignore_ascii_case("SKIP")
        })
    };
    if !has_value(STRONG_SUM_FAMILIES) {
        if has_value(WEAK_SUM_FAMILIES) {
            out.push(Behavior::SourceWeakChecksum);
        } else {
            out.push(Behavior::SourceSkipNonVcs);
        }
    }
    out
}

fn source_findings(
    parsed: &Pkgbuild,
    by_behavior: &std::collections::HashMap<&str, &crate::rules::Rule>,
) -> Vec<Finding> {
    // Keys count only when at least one entry is a well-formed full
    // fingerprint; empty or malformed-only lists still fire SRC-006.
    let has_keys = parsed
        .validpgpkeys
        .iter()
        .any(|key| is_wellformed_fingerprint(key));
    let mut out = Vec::new();
    for (idx, entry) in parsed.sources_detail.iter().enumerate() {
        for behavior in source_behaviors(entry, has_keys) {
            let key = behavior_key(&behavior);
            let Some(rule) = by_behavior.get(key) else {
                continue;
            };
            if !rule.enabled {
                continue;
            }
            out.push(Finding {
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity,
                confidence: rule.confidence,
                action: rule.action,
                span: format!("PKGBUILD:global:source[{idx}]"),
                excerpt: truncate(&entry.raw, 200),
                url: Some(truncate(&entry.url, 160)),
                why: format!("{} Source: {}", rule.description, entry.name),
                recommendation: rule.recommendation.clone(),
                static_detection: true,
            });
        }
    }
    out
}

fn detect_behaviors(norm: &str) -> Vec<Behavior> {
    let mut out = Vec::new();
    let lower = norm.to_lowercase();

    if is_download_to_shell(&lower) {
        out.push(Behavior::DownloadToShell);
    }
    if is_download_chmod_exec(&lower) {
        out.push(Behavior::DownloadChmodExec);
    }
    if is_decode_exec(&lower) {
        out.push(Behavior::DecodeExec);
    }
    if is_eval_dynamic(&lower) {
        out.push(Behavior::EvalDynamic);
    }
    if is_priv_escalation(&lower) {
        out.push(Behavior::PrivEscalation);
    }
    if is_persistence(&lower) {
        out.push(Behavior::Persistence);
    }
    if is_credential_access(&lower) {
        out.push(Behavior::CredentialAccess);
    }
    if is_lifecycle_exec(&lower) {
        out.push(Behavior::LifecycleExec);
    }
    if is_dynamic_url_exec(&lower) {
        out.push(Behavior::DynamicUrlExec);
    }
    out
}

// Token-level view of one normalized unit. Quotes are stripped, backslash
// escapes resolved, and command boundaries split on shell metacharacters, so
// detection can reason about command position instead of raw substrings. That
// is what makes `c\url`, `cur""l`, `sh -c "$(curl ...)"` and process
// substitution visible.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    Pipe,
    AndIf,
    OrIf,
    Semi,
    Newline,
    Open,
    Close,
    SubStart,
    Less,
    Greater,
}

const FETCHERS: &[&str] = &["curl", "wget", "wget2", "aria2c"];
const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "fish", "ksh", "mksh", "ash"];
const INTERPRETERS: &[&str] = &[
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php", "lua", "deno", "bun",
];
const COMMAND_WRAPPERS: &[&str] = &[
    "sudo", "doas", "env", "command", "exec", "nohup", "time", "busybox", "xargs",
];

fn shell_tokens(text: &str) -> Vec<Tok> {
    let mut toks: Vec<Tok> = Vec::new();
    let mut word = String::new();
    let mut has_word = false;
    let mut single = false;
    let mut double = false;
    let mut ansi_c = false;
    let mut escaped = false;
    // Substitutions entered inside double quotes suspend the quote state and
    // restore it at the matching `)`.
    let mut parens: Vec<bool> = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if escaped {
            word.push(ch);
            has_word = true;
            escaped = false;
        } else if single {
            if ch == '\'' {
                single = false;
            } else {
                word.push(ch);
                has_word = true;
            }
        } else if ansi_c {
            match ch {
                '\\' => escaped = true,
                '\'' => ansi_c = false,
                _ => {
                    word.push(ch);
                    has_word = true;
                }
            }
        } else if double {
            match ch {
                '"' => double = false,
                '\\' => escaped = true,
                '$' if chars.peek() == Some(&'(') => {
                    let _ = chars.next();
                    parens.push(true);
                    double = false;
                    flush_word(&mut toks, &mut word, &mut has_word);
                    toks.push(Tok::SubStart);
                }
                _ => {
                    word.push(ch);
                    has_word = true;
                }
            }
        } else {
            match ch {
                '\\' => escaped = true,
                '\'' => single = true,
                '"' => double = true,
                '$' if chars.peek() == Some(&'\'') => {
                    let _ = chars.next();
                    ansi_c = true;
                    has_word = true;
                }
                '$' if chars.peek() == Some(&'"') => {
                    let _ = chars.next();
                    double = true;
                    has_word = true;
                }
                '$' if chars.peek() == Some(&'(') => {
                    let _ = chars.next();
                    parens.push(false);
                    flush_word(&mut toks, &mut word, &mut has_word);
                    toks.push(Tok::SubStart);
                }
                '$' => {
                    word.push('$');
                    has_word = true;
                }
                ' ' | '\t' | '\r' => flush_word(&mut toks, &mut word, &mut has_word),
                '\n' => {
                    flush_word(&mut toks, &mut word, &mut has_word);
                    toks.push(Tok::Newline);
                }
                ';' => {
                    flush_word(&mut toks, &mut word, &mut has_word);
                    toks.push(Tok::Semi);
                }
                '&' => {
                    flush_word(&mut toks, &mut word, &mut has_word);
                    if chars.peek() == Some(&'&') {
                        let _ = chars.next();
                        toks.push(Tok::AndIf);
                    } else {
                        toks.push(Tok::Semi);
                    }
                }
                '|' => {
                    flush_word(&mut toks, &mut word, &mut has_word);
                    if chars.peek() == Some(&'|') {
                        let _ = chars.next();
                        toks.push(Tok::OrIf);
                    } else {
                        if chars.peek() == Some(&'&') {
                            let _ = chars.next();
                        }
                        toks.push(Tok::Pipe);
                    }
                }
                '(' => {
                    parens.push(false);
                    flush_word(&mut toks, &mut word, &mut has_word);
                    toks.push(Tok::Open);
                }
                ')' => {
                    if parens.pop() == Some(true) {
                        double = true;
                    }
                    flush_word(&mut toks, &mut word, &mut has_word);
                    toks.push(Tok::Close);
                }
                '<' => {
                    flush_word(&mut toks, &mut word, &mut has_word);
                    toks.push(Tok::Less);
                }
                '>' => {
                    flush_word(&mut toks, &mut word, &mut has_word);
                    toks.push(Tok::Greater);
                }
                _ => {
                    word.push(ch);
                    has_word = true;
                }
            }
        }
    }
    flush_word(&mut toks, &mut word, &mut has_word);
    toks
}

fn flush_word(toks: &mut Vec<Tok>, word: &mut String, has_word: &mut bool) {
    if *has_word {
        toks.push(Tok::Word(std::mem::take(word)));
        *has_word = false;
    }
    word.clear();
}

fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

fn is_fetcher(word: &str) -> bool {
    FETCHERS.contains(&basename(word))
}

fn is_interpreter(word: &str) -> bool {
    let base = basename(word);
    if SHELLS.contains(&base) || INTERPRETERS.contains(&base) {
        return true;
    }
    // Versioned spellings such as `python3.11`.
    base.strip_prefix("python").is_some_and(|rest| {
        !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
    })
}

fn is_wrapper(word: &str) -> bool {
    COMMAND_WRAPPERS.contains(&basename(word))
}

fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

fn is_url(word: &str) -> bool {
    word.starts_with("http://") || word.starts_with("https://") || word.starts_with("ftp://")
}

fn url_file_name(url: &str) -> Option<String> {
    let base = url.split(['?', '#']).next().unwrap_or(url);
    let name = base.rsplit('/').next().unwrap_or("");
    if name.is_empty() {
        None
    } else {
        Some(name.to_owned())
    }
}

fn is_c_flag(word: &str) -> bool {
    if word == "-c" {
        return true;
    }
    word.starts_with('-')
        && !word.starts_with("--")
        && word.len() > 2
        && word.chars().skip(1).all(|c| c.is_ascii_alphabetic())
        && word.contains('c')
}

fn is_download_to_shell(l: &str) -> bool {
    let toks = shell_tokens(l);
    download_to_shell(&toks)
}

fn valid_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// `(name, value)` for a modeled simple assignment word `name=value`.
fn assignment_parts(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    valid_var_name(name).then_some((name, value))
}

fn env_assign(
    env: &mut HashMap<String, String>,
    undo: &mut Vec<(String, Option<String>)>,
    name: &str,
    value: String,
) {
    undo.push((name.to_owned(), env.get(name).cloned()));
    env.insert(name.to_owned(), value);
}

fn env_rollback(env: &mut HashMap<String, String>, undo: &[(String, Option<String>)]) {
    for (name, previous) in undo.iter().rev() {
        match previous {
            Some(value) => {
                env.insert(name.clone(), value.clone());
            }
            None => {
                env.remove(name);
            }
        }
    }
}

// Expand `$name` / `${name}` from modeled assignments, including embedded
// concatenation (`${C}url` with `C=c` -> `curl`). Unknown names and other
// `$` forms are copied verbatim; this is a resolution of the modeled
// subset only, not a fail-closed substring fallback.
fn resolve_word(word: &str, env: &HashMap<String, String>) -> String {
    let chars: Vec<char> = word.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && chars.get(i + 1) == Some(&'{') {
            match chars[i + 2..].iter().position(|&c| c == '}') {
                Some(rel) => {
                    let end = i + 2 + rel;
                    let inner: String = chars[i + 2..end].iter().collect();
                    let resolved = if valid_var_name(&inner) {
                        env.get(&inner)
                    } else {
                        None
                    };
                    match resolved {
                        Some(value) => out.push_str(value),
                        None => out.extend(&chars[i..=end]),
                    }
                    i = end + 1;
                    continue;
                }
                None => {
                    out.extend(&chars[i..]);
                    break;
                }
            }
        }
        if chars[i] == '$'
            && chars
                .get(i + 1)
                .is_some_and(|&c| c.is_ascii_alphabetic() || c == '_')
        {
            let mut end = i + 1;
            while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_') {
                end += 1;
            }
            let name: String = chars[i + 1..end].iter().collect();
            match env.get(&name) {
                Some(value) => out.push_str(value),
                None => {
                    out.push('$');
                    out.push_str(&name);
                }
            }
            i = end;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

#[derive(Default)]
struct ScanFrame {
    command_start: bool,
    program_interp: bool,
    program_source: bool,
    assign_prefix: bool,
    seen_c_flag: bool,
    fetched: bool,
    has_fetcher: bool,
    trigger_shell_c: bool,
    trigger_proc_sub: bool,
    undo: Vec<(String, Option<String>)>,
}

impl ScanFrame {
    fn new() -> Self {
        Self {
            command_start: true,
            ..Self::default()
        }
    }

    fn reset_segment(&mut self) {
        self.program_interp = false;
        self.program_source = false;
        self.assign_prefix = false;
        self.seen_c_flag = false;
        self.command_start = true;
    }
}

// Single pass over the token stream (F15): one scan maintaining modeled
// assignments, per-command segment state, and a frame stack for
// substitutions/subshells. A fetcher seen inside a substitution marks
// that frame; on close it propagates to the parent (pipe fetch state and
// enclosing-substitution detection) and fires any trigger recorded when
// the frame was entered (`sh -c "$(curl ...)"`, `bash <(curl ...)`).
fn download_to_shell(toks: &[Tok]) -> bool {
    let mut env: HashMap<String, String> = HashMap::new();
    let mut stack: Vec<ScanFrame> = vec![ScanFrame::new()];
    let mut proc_open_idx: Option<usize> = None;
    for i in 0..toks.len() {
        let Some(tok) = toks.get(i) else {
            continue;
        };
        match tok {
            Tok::Word(word) => {
                proc_open_idx = None;
                let resolved = resolve_word(word, &env);
                let Some(frame) = stack.last_mut() else {
                    continue;
                };
                if frame.command_start {
                    if let Some((name, value)) = assignment_parts(word) {
                        let value = resolve_word(value, &env);
                        env_assign(&mut env, &mut frame.undo, name, value);
                    } else {
                        frame.program_interp = is_interpreter(&resolved);
                        frame.program_source = matches!(basename(&resolved), "source" | ".");
                        frame.assign_prefix = matches!(
                            basename(&resolved),
                            "export" | "local" | "declare" | "typeset" | "readonly"
                        );
                        frame.command_start = false;
                        if is_fetcher(&resolved) {
                            frame.fetched = true;
                            frame.has_fetcher = true;
                        }
                        if frame.program_interp && is_c_flag(&resolved) {
                            frame.seen_c_flag = true;
                        }
                    }
                } else if frame.assign_prefix {
                    if let Some((name, value)) = assignment_parts(word) {
                        let value = resolve_word(value, &env);
                        env_assign(&mut env, &mut frame.undo, name, value);
                    } else if is_fetcher(&resolved) {
                        frame.fetched = true;
                        frame.has_fetcher = true;
                    }
                } else {
                    if is_fetcher(&resolved) {
                        frame.fetched = true;
                        frame.has_fetcher = true;
                    }
                    if frame.program_interp && is_c_flag(&resolved) {
                        frame.seen_c_flag = true;
                    }
                }
            }
            Tok::Pipe => {
                proc_open_idx = None;
                let fetched_now = stack.last().is_some_and(|frame| frame.fetched);
                if fetched_now && pipe_target_is_interpreter(toks, i + 1, &env) {
                    return true;
                }
                if let Some(frame) = stack.last_mut() {
                    frame.reset_segment();
                }
            }
            Tok::Semi | Tok::AndIf | Tok::OrIf => {
                proc_open_idx = None;
                if let Some(frame) = stack.last_mut() {
                    frame.reset_segment();
                    frame.fetched = false;
                }
            }
            Tok::Newline => {
                proc_open_idx = None;
                let next_is_pipe = matches!(next_non_newline(toks, i + 1), Some(Tok::Pipe));
                if let Some(frame) = stack.last_mut() {
                    frame.reset_segment();
                    if !next_is_pipe {
                        frame.fetched = false;
                    }
                }
            }
            Tok::SubStart => {
                proc_open_idx = None;
                let trigger = stack
                    .last()
                    .is_some_and(|frame| frame.program_interp && frame.seen_c_flag);
                let mut frame = ScanFrame::new();
                frame.trigger_shell_c = trigger;
                stack.push(frame);
            }
            Tok::Open => {
                let is_proc_sub = proc_open_idx == Some(i);
                proc_open_idx = None;
                let trigger = is_proc_sub
                    && stack
                        .last()
                        .is_some_and(|frame| frame.program_interp || frame.program_source);
                let mut frame = ScanFrame::new();
                frame.trigger_proc_sub = trigger;
                stack.push(frame);
            }
            Tok::Less => {
                let mut k = i + 1;
                while matches!(toks.get(k), Some(Tok::Less)) {
                    k += 1;
                }
                if matches!(toks.get(k), Some(Tok::Open)) {
                    proc_open_idx = Some(k);
                }
            }
            Tok::Close => {
                proc_open_idx = None;
                let child = if stack.len() > 1 { stack.pop() } else { None };
                if let Some(child) = child {
                    env_rollback(&mut env, &child.undo);
                    if child.has_fetcher && (child.trigger_shell_c || child.trigger_proc_sub) {
                        return true;
                    }
                    if child.has_fetcher {
                        if let Some(parent) = stack.last_mut() {
                            parent.fetched = true;
                            parent.has_fetcher = true;
                        }
                    }
                }
            }
            Tok::Greater => {
                proc_open_idx = None;
            }
        }
    }
    stack
        .iter()
        .any(|frame| frame.has_fetcher && (frame.trigger_shell_c || frame.trigger_proc_sub))
}

fn next_non_newline(toks: &[Tok], mut i: usize) -> Option<&Tok> {
    while let Some(tok) = toks.get(i) {
        if matches!(tok, Tok::Newline) {
            i += 1;
        } else {
            return Some(tok);
        }
    }
    None
}

fn pipe_target_is_interpreter(toks: &[Tok], mut i: usize, env: &HashMap<String, String>) -> bool {
    while let Some(tok) = toks.get(i) {
        match tok {
            Tok::Newline => i += 1,
            Tok::Word(word) => {
                let resolved = resolve_word(word, env);
                if is_interpreter(&resolved) {
                    return true;
                }
                if is_wrapper(&resolved)
                    || is_assignment(word)
                    || is_assignment(&resolved)
                    || resolved.starts_with('-')
                {
                    i += 1;
                    continue;
                }
                return false;
            }
            Tok::Semi | Tok::AndIf | Tok::OrIf | Tok::Open | Tok::SubStart => return false,
            _ => i += 1,
        }
    }
    false
}
fn is_download_chmod_exec(l: &str) -> bool {
    let fetched = ["curl -", "curl ", "wget ", "aria2c "]
        .iter()
        .any(|f| l.contains(f));
    let chmoded = l.contains("chmod +x") || l.contains("chmod 777") || l.contains("chmod 755");
    let executed_tmp = l.contains("/tmp/") && (l.contains("chmod") || has_exec_after_tmp(l));
    let hidden_exec = l.contains("/dev/shm/") || l.contains("$HOME/.cache");
    let chmod_chain =
        (fetched && chmoded) || executed_tmp || (fetched && hidden_exec && has_exec_verb(l));
    // `curl -o f ...; ./f` runs a fetched file without ever calling chmod.
    chmod_chain || fetch_output_then_exec(l)
}

// Track files a fetch command writes (`-o`, `-O`, `--output-document`) and
// report when a later command executes one by path or through an interpreter.
fn fetch_output_then_exec(l: &str) -> bool {
    let toks = shell_tokens(l);
    let mut outputs: Vec<String> = Vec::new();
    let mut env: HashMap<String, String> = HashMap::new();
    let mut command_start = true;
    let mut assign_prefix = false;
    let mut i = 0;
    while let Some(tok) = toks.get(i) {
        match tok {
            Tok::Semi | Tok::AndIf | Tok::OrIf | Tok::Pipe | Tok::Newline => {
                command_start = true;
                assign_prefix = false;
            }
            Tok::Word(word) => {
                if assign_prefix {
                    if let Some((name, value)) = assignment_parts(word) {
                        let value = resolve_word(value, &env);
                        env.insert(name.to_owned(), value);
                    }
                } else if command_start {
                    if let Some((name, value)) = assignment_parts(word) {
                        let value = resolve_word(value, &env);
                        env.insert(name.to_owned(), value);
                    } else {
                        let resolved = resolve_word(word, &env);
                        if is_fetcher(&resolved) {
                            i = scan_fetch_command(&toks, i, &mut outputs, &env);
                            command_start = false;
                            continue;
                        }
                        if executes_noted_output(&toks, i, &outputs, &env) {
                            return true;
                        }
                        if matches!(
                            basename(&resolved),
                            "export" | "local" | "declare" | "typeset" | "readonly"
                        ) {
                            assign_prefix = true;
                            command_start = false;
                        } else if is_wrapper(&resolved)
                            || resolved.starts_with('-')
                            || is_assignment(word)
                        {
                            i += 1;
                            continue;
                        } else {
                            command_start = false;
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn scan_fetch_command(
    toks: &[Tok],
    start: usize,
    outputs: &mut Vec<String>,
    env: &HashMap<String, String>,
) -> usize {
    let fetcher_word = match toks.get(start) {
        Some(Tok::Word(word)) => word,
        _ => return start + 1,
    };
    let resolved_fetcher = resolve_word(fetcher_word, env);
    let fetcher = basename(&resolved_fetcher);
    let mut remote_name = false;
    let mut urls: Vec<String> = Vec::new();
    let mut prev_fd_number = false;
    let mut i = start + 1;
    while let Some(tok) = toks.get(i) {
        match tok {
            Tok::Semi | Tok::AndIf | Tok::OrIf | Tok::Pipe | Tok::Newline | Tok::Close => break,
            Tok::Greater => {
                // `curl ... > payload` / `>>`: the redirect target is a
                // fetched output. An fd prefix other than stdout's (`2>`)
                // is a log/error file, not the payload; `>&2` has no word
                // target and is ignored.
                let stdout_redirect = !prev_fd_number;
                let mut j = i + 1;
                while matches!(toks.get(j), Some(Tok::Greater)) {
                    j += 1;
                }
                if let Some(Tok::Word(file)) = toks.get(j) {
                    if stdout_redirect {
                        note_output(file, outputs);
                    }
                    i = j;
                }
                prev_fd_number = false;
                i += 1;
            }
            Tok::Word(arg) => {
                if is_url(arg) {
                    urls.push(arg.clone());
                }
                if let Some(file) = inline_output_arg(fetcher, arg) {
                    note_output(file, outputs);
                } else if takes_output_value(fetcher, arg) {
                    if let Some(Tok::Word(file)) = toks.get(i + 1) {
                        note_output(file, outputs);
                        i += 1;
                    }
                } else if fetcher == "curl"
                    && (matches!(arg.as_str(), "-O" | "--remote-name" | "--remote-name-all")
                        || (!arg.starts_with("--")
                            && arg.starts_with('-')
                            && arg.len() > 2
                            && arg.chars().skip(1).all(|c| c.is_ascii_alphabetic())
                            && arg.contains('O')))
                {
                    remote_name = true;
                }
                prev_fd_number = !arg.is_empty() && arg.chars().all(|c| c.is_ascii_digit());
                i += 1;
            }
            _ => {
                prev_fd_number = false;
                i += 1;
            }
        }
    }
    // `-O` may precede or follow the URL; either way curl saves its basename.
    if remote_name {
        for url in &urls {
            if let Some(name) = url_file_name(url) {
                note_output(&name, outputs);
            }
        }
    }
    i
}

fn takes_output_value(fetcher: &str, arg: &str) -> bool {
    if fetcher == "curl" {
        arg == "--output"
            || (!arg.starts_with("--")
                && arg.len() > 1
                && arg.starts_with('-')
                && arg.ends_with('o'))
    } else {
        arg == "--output-document"
            || (!arg.starts_with("--")
                && arg.len() > 1
                && arg.starts_with('-')
                && arg.ends_with('O'))
    }
}

fn inline_output_arg<'a>(fetcher: &str, arg: &'a str) -> Option<&'a str> {
    if fetcher == "curl" {
        arg.strip_prefix("--output=")
            .or_else(|| arg.strip_prefix("-o="))
            .or_else(|| {
                if !arg.starts_with("--") && arg.len() > 2 {
                    arg.strip_prefix("-o")
                } else {
                    None
                }
            })
    } else {
        arg.strip_prefix("--output-document=")
            .or_else(|| arg.strip_prefix("-O="))
            .or_else(|| {
                if !arg.starts_with("--") && arg.len() > 2 {
                    arg.strip_prefix("-O")
                } else {
                    None
                }
            })
    }
}

fn note_output(file: &str, outputs: &mut Vec<String>) {
    let name = basename(file.trim_matches(|c: char| c == '"' || c == '\''));
    if name.is_empty() || name == "-" || noted(outputs, name) {
        return;
    }
    outputs.push(name.to_owned());
}

fn noted(outputs: &[String], name: &str) -> bool {
    outputs.iter().any(|seen| seen.as_str() == name)
}

fn executes_noted_output(
    toks: &[Tok],
    i: usize,
    outputs: &[String],
    env: &HashMap<String, String>,
) -> bool {
    let Some(Tok::Word(word)) = toks.get(i) else {
        return false;
    };
    let resolved = resolve_word(word, env);
    let base = basename(&resolved);
    if (resolved.starts_with("./") || resolved.starts_with('/')) && noted(outputs, base) {
        return true;
    }
    let Some(Tok::Word(next_word)) = toks.get(i + 1) else {
        return false;
    };
    let resolved_next = resolve_word(next_word, env);
    let next = basename(&resolved_next);
    (is_interpreter(&resolved) || matches!(base, "source" | ".")) && noted(outputs, next)
}

fn has_exec_after_tmp(l: &str) -> bool {
    l.contains("/tmp/") && has_exec_verb(l)
}

fn has_exec_verb(l: &str) -> bool {
    l.contains("./")
        || l.contains("bash /tmp")
        || l.contains("sh /tmp")
        || l.contains("python /tmp")
}

fn is_decode_exec(l: &str) -> bool {
    let decoders = [
        "base64 -d",
        "base64 --decode",
        "xxd -r",
        "openssl enc -d",
        "base64 -di",
    ];
    let has_decoder = decoders.iter().any(|d| l.contains(d));
    let to_exec = l.contains("| bash")
        || l.contains("| sh")
        || l.contains("eval $(")
        || l.contains("eval \"$(")
        || (l.contains("$(") && l.contains("bash"));
    let hex_exec = l.contains("\\x") && (l.contains("eval") || l.contains("bash -c"));
    has_decoder && (to_exec || l.contains("chmod +x")) || hex_exec
}

fn is_eval_dynamic(l: &str) -> bool {
    (l.contains("eval ") || l.contains("eval\"") || l.contains("eval$("))
        && (l.contains("${") || l.contains("$(") || l.contains("eval $"))
}

fn is_priv_escalation(l: &str) -> bool {
    l.contains("sudo ")
        || l.contains(" su ")
        || l.contains("chmod +s")
        || l.contains("chmod u+s")
        || l.contains("setuid")
        || l.contains("polkit")
        || l.contains("authorized_keys")
        || l.contains("/etc/sudoers")
        || l.contains("chmod 4755")
        || l.contains("chmod 4777")
}

fn is_persistence(l: &str) -> bool {
    l.contains("systemctl enable")
        || l.contains("/etc/systemd/system")
        || l.contains("~/.config/autostart")
        || l.contains("/etc/cron")
        || l.contains("crontab")
        || l.contains(".bashrc")
        || l.contains(".zshrc")
        || l.contains("/etc/udev/rules")
        || l.contains("systemd --user")
}

fn is_credential_access(l: &str) -> bool {
    l.contains("~/.ssh")
        || l.contains("$HOME/.ssh")
        || l.contains("~/.gnupg")
        || l.contains(".aws/credentials")
        || l.contains("browser") && l.contains("cookies")
        || l.contains("/etc/shadow")
        || (l.contains("env") && l.contains("curl") && l.contains(" -d "))
}

fn is_lifecycle_exec(l: &str) -> bool {
    (l.contains("npm install") || l.contains("npm ci") || l.contains("bun install"))
        && !l.contains("--ignore-scripts")
        || l.contains("preinstall")
        || l.contains("postinstall")
        || l.contains("pip install")
            && (l.contains("--no-build-isolation") || l.contains("setup.py"))
        || l.contains("build.rs") && l.contains("Command::new")
}

fn is_dynamic_url_exec(l: &str) -> bool {
    let dynamic_markers = ["${", "$(", "`", "env "];
    let is_dynamic = dynamic_markers.iter().any(|m| l.contains(m));
    let fetch_exec = (l.contains("curl") || l.contains("wget"))
        && (l.contains("bash") || l.contains("chmod +x"));
    is_dynamic && fetch_exec
}

fn first_url(norm: &str) -> Option<String> {
    for tok in norm.split_whitespace() {
        let t = tok.trim_matches(|c| c == '"' || c == '\'' || c == ';' || c == ')');
        if t.starts_with("https://") || t.starts_with("http://") {
            let short = t.split('?').next().unwrap_or(t);
            return Some(short.chars().take(160).collect());
        }
    }
    None
}

fn excerpt_for(norm: &str) -> String {
    for line in norm.lines() {
        let l = line.to_lowercase();
        if l.contains("curl")
            || l.contains("wget")
            || l.contains("eval")
            || l.contains("base64")
            || l.contains("chmod")
            || l.contains("sudo")
            || l.contains("systemctl")
        {
            return truncate(line.trim(), 220);
        }
    }
    truncate(norm.lines().next().unwrap_or(""), 220)
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_owned();
    }
    // Byte offsets need not land on a char boundary; walk down to one so
    // CJK/emoji excerpts cannot panic.
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every builtin rule's behavior string must resolve via
    // behavior_key, and every Behavior variant must have a builtin
    // rule. This is the in-crate invariant the public-API tests
    // could not state while behavior_key was private and
    // LAR-PARSE-001 was an orphan.
    #[test]
    fn every_builtin_behavior_resolves() {
        let all = [
            Behavior::DownloadToShell,
            Behavior::DownloadChmodExec,
            Behavior::DecodeExec,
            Behavior::EvalDynamic,
            Behavior::PrivEscalation,
            Behavior::Persistence,
            Behavior::CredentialAccess,
            Behavior::LifecycleExec,
            Behavior::DynamicUrlExec,
            Behavior::ParseUnreliable,
            Behavior::SourceSkipNonVcs,
            Behavior::SourceWeakChecksum,
            Behavior::SourcePlaintextUrl,
            Behavior::VcsMutableReference,
            Behavior::VcsPinnedReference,
            Behavior::SigMissingKeys,
        ];
        let keys: Vec<&str> = all.iter().map(|b| behavior_key(b)).collect();
        let mut deduped = keys.clone();
        deduped.sort_unstable();
        deduped.dedup();
        assert_eq!(deduped.len(), keys.len(), "behavior keys must be unique");
        let rules = builtin_rules();
        for rule in &rules {
            assert!(
                keys.contains(&rule.behavior.as_str()),
                "{} behavior {:?} has no Behavior variant",
                rule.id,
                rule.behavior
            );
        }
        for key in &keys {
            assert!(
                rules.iter().any(|rule| rule.behavior == *key),
                "Behavior {key} has no builtin rule"
            );
        }
    }
}
