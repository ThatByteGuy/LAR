// Reads PKGBUILD text without running it. Never invokes a shell.
use crate::error::{LarError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionBlock {
    pub name: String,
    pub start_line: u32,
    pub body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Tarball,
    Vcs,
    Other,
}

/// One checksum value aligned to a source by index (family from the
/// `*sums` array name, e.g. `sha256`, `md5`, `b2`; value may be `SKIP`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSum {
    pub family: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEntry {
    /// Original `source` entry text (after scalar expansion), e.g.
    /// `name.tar.gz::https://…/file` for a rename.
    pub raw: String,
    /// Effective local name: rename LHS for `name::url`, else the URL
    /// basename (remote) or the entry itself (local).
    pub name: String,
    /// Download URL (rename RHS) or the entry itself for plain entries.
    pub url: String,
    pub kind: SourceKind,
    /// Checksums aligned by source index across every `*sums` family.
    pub sums: Vec<SourceSum>,
    /// Fragment after `#` in `url` (e.g. `branch=main`, `commit=<hex>`).
    pub fragment: Option<String>,
}

impl SourceEntry {
    #[must_use]
    pub fn is_vcs(&self) -> bool {
        self.kind == SourceKind::Vcs
    }

    #[must_use]
    pub fn is_remote(&self) -> bool {
        self.url.contains("://")
    }

    /// True only for a genuine signature entry: the effective local
    /// stage name ends `.sig`/`.asc` AND the URL (its basename) also
    /// ends `.sig`/`.asc`. A `.sig` URL renamed onto a non-signature
    /// local name (e.g. `payload.sh::https://…/payload.sh.sig`) lands
    /// as a regular file under makepkg, not as a signature, so it is
    /// not a signature entry here.
    #[must_use]
    pub fn is_signature(&self) -> bool {
        is_signature_name(&self.name) && is_signature_name(&self.url)
    }

    /// Value of a `#key=value` fragment parameter, if present.
    #[must_use]
    pub fn fragment_param(&self, key: &str) -> Option<&str> {
        let fragment = self.fragment.as_deref()?;
        for part in fragment.split('&') {
            if let Some(value) = part.strip_prefix(&format!("{key}=")) {
                return Some(value);
            }
        }
        None
    }

    /// Pinned VCS reference: `#commit=` wins, else `#tag=`. `#branch=`
    /// alone (or no fragment) is a moving reference, not a pin.
    #[must_use]
    pub fn pinned_ref(&self) -> Option<&str> {
        self.fragment_param("commit")
            .filter(|value| !value.is_empty())
            .or_else(|| self.fragment_param("tag").filter(|value| !value.is_empty()))
    }

    #[must_use]
    pub fn is_vcs_pinned(&self) -> bool {
        self.kind == SourceKind::Vcs && self.pinned_ref().is_some()
    }

    #[must_use]
    pub fn sum_for(&self, family: &str) -> Option<&SourceSum> {
        self.sums.iter().find(|sum| sum.family == family)
    }
}

/// Per-source integrity posture extracted from globals: modeled
/// `source` entries with aligned `*sums`, plus `validpgpkeys`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceIntegrity {
    pub entries: Vec<SourceEntry>,
    pub validpgpkeys: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Pkgbuild {
    // kept for hashing/display, never executed
    pub raw: String,
    pub functions: Vec<FunctionBlock>,
    pub globals: String,
    pub sources: Vec<String>,
    pub sources_detail: Vec<SourceEntry>,
    pub validpgpkeys: Vec<String>,
    pub install_ref: Option<String>,
    /// `makedepends=(...)` globals, statically extracted (G2 deps step).
    pub makedepends: Vec<String>,
    /// `checkdepends=(...)` globals, statically extracted (G2 deps step).
    pub checkdepends: Vec<String>,
}

impl Pkgbuild {
    // Structural problems return Err. Caller must treat that as REVIEW.
    pub fn parse(raw: &str) -> Result<Self> {
        let mut functions: Vec<FunctionBlock> = Vec::new();
        let mut globals = String::new();
        // (name, start line, body lines, open-brace depth, awaiting `{`)
        let mut current: Option<(String, u32, Vec<String>, i32, bool)> = None;

        for (idx, line) in raw.lines().enumerate() {
            let no = (idx as u32) + 1;
            let code = strip_comment(line);
            let trimmed = code.trim();

            if let Some((_, _, body, depth, awaiting)) = current.as_mut() {
                if *awaiting {
                    // `name()` with the `{` on a later line; blank/comment
                    // lines must not close the still-empty function.
                    if trimmed.is_empty() {
                        body.push(line.to_owned());
                        continue;
                    }
                    *awaiting = false;
                    *depth = brace_delta(line);
                    if *depth > 0 {
                        body.push(line.to_owned());
                        continue;
                    }
                } else {
                    *depth += brace_delta(line);
                    if *depth > 0 {
                        body.push(line.to_owned());
                        continue;
                    }
                }
                if !trimmed.eq("}") && !trimmed.is_empty() {
                    body.push(line.to_owned());
                }
            }
            if let Some((name, start, body, ..)) = current.take() {
                functions.push(FunctionBlock {
                    name,
                    start_line: start,
                    body: body.join("\n"),
                });
                continue;
            }

            if let Some((name, rest)) = fn_header(trimmed) {
                let delta = brace_delta(line);
                let mut body: Vec<String> = Vec::new();
                // A header may carry body text: `build() { cmd; }` or
                // `build() { cmd` continued on later lines.
                if let Some(inner) = rest.find('{').map(|open| &rest[open + 1..]) {
                    let text = if delta <= 0 {
                        inner.rfind('}').map_or(inner, |close| &inner[..close])
                    } else {
                        inner
                    };
                    if !text.trim().is_empty() {
                        body.push(text.trim().to_owned());
                    }
                }
                // Balanced body on the header line is a complete function.
                if delta <= 0 && rest.contains('{') {
                    functions.push(FunctionBlock {
                        name,
                        start_line: no,
                        body: body.join("\n"),
                    });
                } else {
                    let awaiting = !rest.contains('{');
                    current = Some((name, no, body, delta, awaiting));
                }
                continue;
            }
            globals.push_str(line);
            globals.push('\n');
        }
        if current.is_some() {
            return Err(LarError::Parse("unclosed function block".to_owned()));
        }

        let sources = extract_sources(&globals);
        let integrity = extract_source_integrity(&globals);
        let install_ref = extract_install(&globals);
        let makedepends = extract_makedepends(&globals);
        let checkdepends = extract_checkdepends(&globals);
        Ok(Self {
            raw: raw.to_owned(),
            functions,
            globals,
            sources,
            sources_detail: integrity.entries,
            validpgpkeys: integrity.validpgpkeys,
            install_ref,
            makedepends,
            checkdepends,
        })
    }

    #[must_use]
    pub fn source_integrity(&self) -> SourceIntegrity {
        SourceIntegrity {
            entries: self.sources_detail.clone(),
            validpgpkeys: self.validpgpkeys.clone(),
        }
    }

    pub fn units(&self) -> Vec<(String, String)> {
        let mut out = vec![("PKGBUILD:global".to_owned(), self.globals.clone())];
        for f in &self.functions {
            out.push((
                format!("PKGBUILD:{}():{}", f.name, f.start_line),
                f.body.clone(),
            ));
        }
        out
    }
}

// `name() {`, with optional `function` prefix. Returns the name and the rest
// of the header so a same-line body (`name() { cmd; }`) is not dropped.
fn fn_header(trimmed: &str) -> Option<(String, &str)> {
    let t = trimmed.strip_prefix("function ").unwrap_or(trimmed);
    let paren = t.find("()")?;
    let name = t[..paren].trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    let rest = t[paren + 2..].trim();
    if rest.is_empty() || rest.starts_with('{') {
        Some((name.to_owned(), rest))
    } else {
        None
    }
}

// Brace count outside quotes and comments. Best-effort on purpose.
fn brace_delta(line: &str) -> i32 {
    let line = strip_comment(line);
    let mut opens = 0;
    let mut closes = 0;
    let mut sq = false;
    let mut dq = false;
    let mut esc = false;
    for ch in line.chars() {
        if esc {
            esc = false;
            continue;
        }
        if ch == '\\' {
            esc = true;
            continue;
        }
        if ch == '\'' && !dq {
            sq = !sq;
            continue;
        }
        if ch == '"' && !sq {
            dq = !dq;
            continue;
        }
        if sq || dq {
            continue;
        }
        if ch == '{' {
            opens += 1;
        } else if ch == '}' {
            closes += 1;
        }
    }
    opens - closes
}

fn valid_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// First `)` outside single/double quotes in an array body buffer.
fn find_close_paren(s: &str) -> Option<usize> {
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if single {
            if ch == '\'' {
                single = false;
            }
            continue;
        }
        if double {
            match ch {
                '\\' => escaped = true,
                '"' => double = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '\'' => single = true,
            '"' => double = true,
            ')' => return Some(idx),
            _ => {}
        }
    }
    None
}

// Whitespace-split an array body, honoring quotes: quote characters are
// removed, quoted whitespace stays inside the entry, backslash escapes
// the next character outside single quotes.
fn tokenize_array_entries(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            has = true;
            escaped = false;
            continue;
        }
        if single {
            if ch == '\'' {
                single = false;
            } else {
                cur.push(ch);
                has = true;
            }
            continue;
        }
        if double {
            match ch {
                '"' => double = false,
                '\\' => escaped = true,
                _ => {
                    cur.push(ch);
                    has = true;
                }
            }
            continue;
        }
        match ch {
            '\'' => {
                single = true;
                has = true;
            }
            '"' => {
                double = true;
                has = true;
            }
            '\\' => escaped = true,
            c if c.is_whitespace() => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            _ => {
                cur.push(ch);
                has = true;
            }
        }
    }
    if has {
        out.push(cur);
    }
    out.into_iter().filter(|e| !e.is_empty()).collect()
}

// Entries of one array assignment body (text after `(` up to the closing
// paren for this assignment, or EOF for an unclosed assignment).
fn array_entries(body: &str) -> Vec<String> {
    let end = find_close_paren(body).unwrap_or(body.len());
    tokenize_array_entries(&body[..end])
}

fn commit_entries(out: &mut Vec<String>, append: bool, entries: Vec<String>) {
    if append {
        out.extend(entries);
    } else {
        *out = entries;
    }
}

// Statically resolved `$pkgname` / `$pkgbase` / `$pkgver` values from the
// modeled scalar/array assignments in globals. Resolution rules:
// - `$pkgver` / `$pkgbase`: last scalar assignment wins. Without an
//   explicit `pkgbase=`, pkgbase falls back to the scalar pkgname, else
//   the first pkgname array element (makepkg's default).
// - `$pkgname`: scalar pkgname wins; a pkgname array resolves to pkgbase
//   if present, else its first element.
// Unresolved names stay literal for the staging layer to refuse.
#[derive(Default)]
struct ScalarVars {
    pkgname_scalar: Option<String>,
    pkgname_array: Option<Vec<String>>,
    pkgbase: Option<String>,
    pkgver: Option<String>,
    // Every other statically resolvable scalar global assignment
    // (`_pkgname=${pkgname%-bin}`, `_gittag=v$pkgver`, ...), in file order.
    extra: std::collections::BTreeMap<String, String>,
}

impl ScalarVars {
    fn pkgname_first(&self) -> Option<&str> {
        if let Some(scalar) = &self.pkgname_scalar {
            return Some(scalar);
        }
        self.pkgname_array
            .as_ref()
            .and_then(|entries| entries.first())
            .map(String::as_str)
    }

    fn get(&self, name: &str) -> Option<&str> {
        match name {
            "pkgver" => self.pkgver.as_deref(),
            "pkgbase" => self.pkgbase.as_deref().or_else(|| self.pkgname_first()),
            "pkgname" => {
                if let Some(scalar) = &self.pkgname_scalar {
                    return Some(scalar);
                }
                if self.pkgname_array.is_some() {
                    // Array form: pkgbase if present, else first element.
                    return self.pkgbase.as_deref().or_else(|| self.pkgname_first());
                }
                self.pkgbase.as_deref()
            }
            _ => self.extra.get(name).map(String::as_str),
        }
    }
}

fn scalar_vars(globals: &str) -> ScalarVars {
    let mut vars = ScalarVars::default();
    let mut pkgname_buf: Option<String> = None;
    for raw_line in globals.lines() {
        let line = strip_comment(raw_line);
        if let Some(buf) = pkgname_buf.as_mut() {
            buf.push_str(line);
            buf.push('\n');
            if find_close_paren(buf).is_some() {
                let buf = pkgname_buf.take().unwrap_or_default();
                vars.pkgname_array = Some(array_entries(&buf));
                vars.pkgname_scalar = None;
            }
            continue;
        }
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("pkgname=") {
            let rest = rest.trim_start();
            if let Some(inner) = rest.strip_prefix('(') {
                let mut buf = String::from(inner);
                buf.push('\n');
                if find_close_paren(&buf).is_some() {
                    vars.pkgname_array = Some(array_entries(&buf));
                    vars.pkgname_scalar = None;
                } else {
                    pkgname_buf = Some(buf);
                }
            } else {
                let value = expand_scalars(&first_shell_word(rest), &vars);
                vars.pkgname_scalar = Some(value);
                vars.pkgname_array = None;
            }
        } else if let Some(rest) = t.strip_prefix("pkgbase=") {
            vars.pkgbase = Some(expand_scalars(&first_shell_word(rest), &vars));
        } else if let Some(rest) = t.strip_prefix("pkgver=") {
            vars.pkgver = Some(expand_scalars(&first_shell_word(rest), &vars));
        } else if let Some((name, value)) = generic_scalar_value(t, &vars) {
            vars.extra.insert(name, value);
        }
    }
    if let Some(buf) = pkgname_buf.take() {
        vars.pkgname_array = Some(array_entries(&buf));
        vars.pkgname_scalar = None;
    }
    vars
}

// One statically resolvable scalar global assignment `name=value`
// (optionally `export name=value`), evaluated against the variables
// collected so far. Array assignments and values that cannot be fully
// resolved (command substitution, unknown variables, ...) yield `None`
// and are never stored, so later expansions stay literal and the staging
// layer refuses them fail-closed.
fn generic_scalar_value(line: &str, vars: &ScalarVars) -> Option<(String, String)> {
    let t = line.strip_prefix("export ").unwrap_or(line).trim_start();
    let eq = t.find('=')?;
    let name = &t[..eq];
    if !valid_var_name(name) {
        return None;
    }
    let rest = t[eq + 1..].trim_start();
    if rest.starts_with('(') {
        return None;
    }
    let value = eval_shell_word(&first_shell_word(rest), vars)?;
    Some((name.to_string(), value))
}

// First shell word of an assignment value, quotes removed; stops at
// unquoted whitespace or a command separator.
fn first_shell_word(s: &str) -> String {
    let mut out = String::new();
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if single {
            if ch == '\'' {
                single = false;
            } else {
                out.push(ch);
            }
            continue;
        }
        if double {
            match ch {
                '"' => double = false,
                '\\' => escaped = true,
                _ => out.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => single = true,
            '"' => double = true,
            '\\' => escaped = true,
            c if c.is_whitespace() || matches!(c, ';' | '&' | '|' | '<' | '>') => break,
            _ => out.push(ch),
        }
    }
    out
}

// Expand shell scalar expansions for statically known variables:
// `$name`, `${name}`, the `:-`/`-`/`:=`/`=`/`:+`/`+` family,
// `${name#pat}` / `##` / `%pat` / `%%` prefix-suffix removal,
// `${name/pat/repl}` (+ `//`, `/#`, `/%`) replacement, and plain-integer
// `${name:offset[:length]}` substrings. Anything unresolvable (unknown
// names, `$(...)`, backticks, array forms, `${x:?}`) is copied verbatim
// so the staging layer can refuse it fail-closed.
fn expand_scalars(s: &str, vars: &ScalarVars) -> String {
    expand_str(s, vars, false).unwrap_or_else(|| s.to_string())
}

// Strict variant for collecting static assignments: `None` if any
// construct cannot be fully resolved, so the variable is never stored.
fn eval_shell_word(s: &str, vars: &ScalarVars) -> Option<String> {
    expand_str(s, vars, true)
}

fn expand_str(s: &str, vars: &ScalarVars, strict: bool) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '`' {
            match chars[i + 1..].iter().position(|&x| x == '`') {
                Some(rel) => {
                    let end = i + 1 + rel;
                    if strict {
                        return None;
                    }
                    out.extend(&chars[i..=end]);
                    i = end + 1;
                }
                None => {
                    if strict {
                        return None;
                    }
                    out.extend(&chars[i..]);
                    break;
                }
            }
            continue;
        }
        if c != '$' {
            out.push(c);
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'(') {
            if strict {
                return None;
            }
            let mut depth = 0usize;
            let mut j = i + 1;
            let mut closed = None;
            while j < chars.len() {
                match chars[j] {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            closed = Some(j);
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            match closed {
                Some(end) => {
                    out.extend(&chars[i..=end]);
                    i = end + 1;
                }
                None => {
                    out.extend(&chars[i..]);
                    break;
                }
            }
            continue;
        }
        if chars.get(i + 1) == Some(&'{') {
            match find_brace_end(&chars, i + 1) {
                Some(end) => {
                    let inner: String = chars[i + 2..end].iter().collect();
                    match eval_braced(&inner, vars) {
                        Some(value) => {
                            out.push_str(&value);
                            i = end + 1;
                        }
                        None => {
                            if strict {
                                return None;
                            }
                            out.extend(&chars[i..=end]);
                            i = end + 1;
                        }
                    }
                }
                None => {
                    if strict {
                        return None;
                    }
                    out.extend(&chars[i..]);
                    break;
                }
            }
            continue;
        }
        if chars
            .get(i + 1)
            .is_some_and(|&n| n.is_ascii_alphabetic() || n == '_')
        {
            let mut end = i + 1;
            while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_') {
                end += 1;
            }
            let name: String = chars[i + 1..end].iter().collect();
            match vars.get(&name) {
                Some(value) => out.push_str(value),
                None => {
                    if strict {
                        return None;
                    }
                    out.push('$');
                    out.push_str(&name);
                }
            }
            i = end;
            continue;
        }
        if strict {
            return None;
        }
        out.push('$');
        i += 1;
    }
    Some(out)
}

// Index of the `}` closing the `${` whose `{` is at `open`, counting
// nested `${` ... `}` pairs.
fn find_brace_end(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = open + 1;
    while i < chars.len() {
        if chars[i] == '$' && chars.get(i + 1) == Some(&'{') {
            depth += 1;
            i += 2;
            continue;
        }
        if chars[i] == '}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn eval_braced(inner: &str, vars: &ScalarVars) -> Option<String> {
    let chars: Vec<char> = inner.chars().collect();
    let mut end = 0;
    while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_') {
        end += 1;
    }
    if end == 0 || !(chars[0].is_ascii_alphabetic() || chars[0] == '_') {
        return None;
    }
    let name: String = chars[..end].iter().collect();
    let rest: String = chars[end..].iter().collect();
    if rest.is_empty() {
        return vars.get(&name).map(ToString::to_string);
    }
    if rest.starts_with('[') {
        return None;
    }
    // Substring `${name:offset[:length]}` (plain integers only). `:-` is
    // the default operator, never a negative substring; a negative
    // offset needs the space form `${name: -2}` per bash rules.
    if let Some(sub) = rest.strip_prefix(':') {
        let first = sub.chars().next();
        let is_substring = first.is_some_and(|c| c.is_ascii_digit())
            || (sub.starts_with(' ')
                && sub
                    .trim_start()
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit()));
        if is_substring {
            return eval_substring(vars.get(&name)?, sub.trim());
        }
    }
    // Default / alternate operators.
    let (word, colon, kind) = if let Some(w) = rest.strip_prefix(":-").or(rest.strip_prefix(":=")) {
        (w, true, 0)
    } else if let Some(w) = rest.strip_prefix("-").or(rest.strip_prefix("=")) {
        (w, false, 0)
    } else if let Some(w) = rest.strip_prefix(":+") {
        (w, true, 1)
    } else if let Some(w) = rest.strip_prefix('+') {
        (w, false, 1)
    } else if rest.starts_with(":?") || rest.starts_with('?') {
        return None;
    } else {
        ("", false, 2)
    };
    if kind == 0 {
        if let Some(value) = vars.get(&name) {
            if !colon || !value.is_empty() {
                return Some(value.to_string());
            }
        }
        return expand_str(word, vars, true);
    }
    if kind == 1 {
        let present = vars.get(&name).is_some_and(|v| !colon || !v.is_empty());
        return if present {
            expand_str(word, vars, true)
        } else {
            Some(String::new())
        };
    }
    let base = vars.get(&name)?;
    // Prefix/suffix removal.
    if let Some(pat_word) = rest.strip_prefix("##").or_else(|| rest.strip_prefix('#')) {
        let longest = rest.starts_with("##");
        let pat = expand_str(pat_word, vars, true)?;
        return Some(remove_affix(base, &pat, true, longest));
    }
    if let Some(pat_word) = rest.strip_prefix("%%").or_else(|| rest.strip_prefix('%')) {
        let longest = rest.starts_with("%%");
        let pat = expand_str(pat_word, vars, true)?;
        return Some(remove_affix(base, &pat, false, longest));
    }
    // Replacement `${name/pat/repl}` (+ `//`, `/#`, `/%`).
    if let Some(after) = rest.strip_prefix('/') {
        let (mode, body) = if let Some(b) = after.strip_prefix('/') {
            ("all", b)
        } else if let Some(b) = after.strip_prefix('#') {
            ("start", b)
        } else if let Some(b) = after.strip_prefix('%') {
            ("end", b)
        } else {
            ("first", after)
        };
        let (pat_raw, repl_raw) = split_pat_repl(body);
        let pat = expand_str(pat_raw, vars, true)?;
        let repl = expand_str(repl_raw, vars, true)?;
        return Some(replace_op(base, &pat, &repl, mode));
    }
    None
}

fn eval_substring(base: &str, spec: &str) -> Option<String> {
    let mut parts = spec.split(':');
    let offset: i64 = parts.next()?.trim().parse().ok()?;
    let length: Option<i64> = match parts.next() {
        None => None,
        Some(p) => Some(p.trim().parse().ok()?),
    };
    if parts.next().is_some() {
        return None;
    }
    let chars: Vec<char> = base.chars().collect();
    let len = chars.len() as i64;
    let start = if offset < 0 { len + offset } else { offset };
    if start < 0 || start > len {
        return None;
    }
    let end = match length {
        None => len,
        Some(l) if l < 0 => len + l,
        Some(l) => start + l,
    };
    let end = end.clamp(start, len);
    Some(chars[start as usize..end as usize].iter().collect())
}

// Split `pat/repl` at the first `/` that is neither escaped nor inside a
// nested `${...}`. The replacement may itself contain `/`.
fn split_pat_repl(body: &str) -> (&str, &str) {
    let chars: Vec<char> = body.chars().collect();
    let mut depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 1,
            '$' if chars.get(i + 1) == Some(&'{') => {
                depth += 1;
                i += 1;
            }
            '}' if depth > 0 => depth -= 1,
            '/' if depth == 0 => {
                let (head, tail) = body.split_at(byte_index(body, i));
                return (head, &tail[1..]);
            }
            _ => {}
        }
        i += 1;
    }
    (body, "")
}

fn byte_index(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte, _)| byte)
}

// Glob match (`*`, `?`, `[...]`, `\` escapes) over whole strings.
fn glob_match(pat: &[char], text: &[char]) -> bool {
    fn rec(
        pat: &[char],
        pi: usize,
        text: &[char],
        ti: usize,
        memo: &mut [Vec<Option<bool>>],
    ) -> bool {
        if let Some(value) = memo[pi][ti] {
            return value;
        }
        let result = if pi == pat.len() {
            ti == text.len()
        } else {
            match pat[pi] {
                '*' => {
                    rec(pat, pi + 1, text, ti, memo)
                        || (ti < text.len() && rec(pat, pi, text, ti + 1, memo))
                }
                '?' => ti < text.len() && rec(pat, pi + 1, text, ti + 1, memo),
                '[' => match glob_class(pat, pi, text.get(ti).copied()) {
                    Some((matched, next)) => {
                        matched && ti < text.len() && rec(pat, next, text, ti + 1, memo)
                    }
                    None => {
                        ti < text.len() && text[ti] == '[' && rec(pat, pi + 1, text, ti + 1, memo)
                    }
                },
                '\\' if pi + 1 < pat.len() => {
                    ti < text.len()
                        && text[ti] == pat[pi + 1]
                        && rec(pat, pi + 2, text, ti + 1, memo)
                }
                c => ti < text.len() && text[ti] == c && rec(pat, pi + 1, text, ti + 1, memo),
            }
        };
        memo[pi][ti] = Some(result);
        result
    }
    let mut memo = vec![vec![None; text.len() + 1]; pat.len() + 1];
    rec(pat, 0, text, 0, &mut memo)
}

// Parse a `[...]` class at `pat[start] == '['`; returns whether `ch`
// matches (after negation) and the index just past the closing `]`.
fn glob_class(pat: &[char], start: usize, ch: Option<char>) -> Option<(bool, usize)> {
    let mut i = start + 1;
    let mut negate = false;
    if i < pat.len() && (pat[i] == '!' || pat[i] == '^') {
        negate = true;
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < pat.len() {
        if pat[i] == ']' && !first {
            return Some((matched ^ negate, i + 1));
        }
        first = false;
        let lo = if pat[i] == '\\' && i + 1 < pat.len() {
            i += 1;
            pat[i]
        } else {
            pat[i]
        };
        if i + 2 < pat.len() && pat[i + 1] == '-' && pat[i + 2] != ']' {
            let (hi, step) = if pat[i + 2] == '\\' && i + 3 < pat.len() {
                (pat[i + 3], 4)
            } else {
                (pat[i + 2], 3)
            };
            if let Some(c) = ch {
                if lo <= c && c <= hi {
                    matched = true;
                }
            }
            i += step;
        } else {
            if ch == Some(lo) {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn remove_affix(base: &str, pat_word: &str, prefix: bool, longest: bool) -> String {
    let text: Vec<char> = base.chars().collect();
    let pat: Vec<char> = pat_word.chars().collect();
    let len = text.len();
    if prefix {
        let candidates: Vec<usize> = if longest {
            (0..=len).rev().collect()
        } else {
            (0..=len).collect()
        };
        for k in candidates {
            if glob_match(&pat, &text[..k]) {
                return text[k..].iter().collect();
            }
        }
    } else {
        let candidates: Vec<usize> = if longest {
            (0..=len).collect()
        } else {
            (0..=len).rev().collect()
        };
        for k in candidates {
            if glob_match(&pat, &text[k..]) {
                return text[..k].iter().collect();
            }
        }
    }
    base.to_string()
}

// Longest non-empty glob match of `pat` starting at `start`, as end index.
fn longest_match_at(text: &[char], start: usize, pat: &[char]) -> Option<usize> {
    (start + 1..=text.len())
        .rev()
        .find(|&end| glob_match(pat, &text[start..end]))
}

fn replace_op(base: &str, pat_word: &str, repl: &str, mode: &str) -> String {
    let text: Vec<char> = base.chars().collect();
    let pat: Vec<char> = pat_word.chars().collect();
    let mut out = String::new();
    match mode {
        "start" => {
            return match longest_match_at(&text, 0, &pat) {
                Some(end) => format!("{repl}{}", text[end..].iter().collect::<String>()),
                None => base.to_string(),
            };
        }
        "end" => {
            for start in 0..text.len() {
                if glob_match(&pat, &text[start..]) {
                    return format!("{}{repl}", text[..start].iter().collect::<String>());
                }
            }
            return base.to_string();
        }
        _ => {}
    }
    let mut i = 0;
    let mut replaced = false;
    while i < text.len() {
        if mode == "all" || !replaced {
            if let Some(end) = longest_match_at(&text, i, &pat) {
                out.push_str(repl);
                i = end;
                replaced = true;
                continue;
            }
        }
        out.push(text[i]);
        i += 1;
    }
    out
}

// Bash assignment semantics for the modeled forms: a plain
// `source=(...)` assignment RESETS the list, `source+=(...)` APPENDS to
// it, in file order. Entries are expanded against the scalar vars above.
// Text after an assignment's closing paren on the same line (and scalar
// `source=` without parens) is not modeled.
fn commit_array(out: &mut Vec<String>, append: bool, body: &str, vars: &ScalarVars) {
    let entries: Vec<String> = array_entries(body)
        .iter()
        .map(|entry| expand_scalars(entry, vars))
        .collect();
    commit_entries(out, append, entries);
}

fn extract_sources(globals: &str) -> Vec<String> {
    extract_array(globals, "source")
}

/// `makedepends=(...)` globals, beside [`extract_sources`]: same modeled
/// array semantics (reset/`+=` append, multiline, scalar expansion of
/// `$pkgname`/`$pkgbase`/`$pkgver`). Arch-specific arrays
/// (`makedepends_x86_64`) are not modeled, matching `source` handling.
/// Entries keep their version comparators (`gcc>=12`); consumers strip
/// them when a bare package name is needed.
#[must_use]
pub fn extract_makedepends(globals: &str) -> Vec<String> {
    extract_array(globals, "makedepends")
}

/// `checkdepends=(...)` globals, beside [`extract_sources`]; same modeled
/// array semantics as [`extract_makedepends`].
#[must_use]
pub fn extract_checkdepends(globals: &str) -> Vec<String> {
    extract_array(globals, "checkdepends")
}

// Modeled array assignments for `name=(...)` / `name+=(...)` with the
// same reset/append, multiline, and scalar-expansion semantics as
// `source`. Used for `source`, every `*sums` family, and `validpgpkeys`.
fn extract_array(globals: &str, name: &str) -> Vec<String> {
    let vars = scalar_vars(globals);
    let append_prefix = format!("{name}+=");
    let plain_prefix = format!("{name}=");
    let mut out: Vec<String> = Vec::new();
    let mut in_src = false;
    let mut append_mode = false;
    let mut buf = String::new();
    for raw_line in globals.lines() {
        let line = strip_comment(raw_line);
        if in_src {
            buf.push_str(line);
            buf.push('\n');
            if find_close_paren(&buf).is_some() {
                commit_array(&mut out, append_mode, &buf, &vars);
                in_src = false;
                buf.clear();
            }
            continue;
        }
        let t = line.trim();
        let (append, rest) = if let Some(rest) = t.strip_prefix(&append_prefix) {
            (true, rest)
        } else if let Some(rest) = t.strip_prefix(&plain_prefix) {
            (false, rest)
        } else {
            continue;
        };
        let Some(inner) = rest.trim_start().strip_prefix('(') else {
            continue;
        };
        append_mode = append;
        buf.push_str(inner);
        buf.push('\n');
        if find_close_paren(&buf).is_some() {
            commit_array(&mut out, append_mode, &buf, &vars);
            buf.clear();
        } else {
            in_src = true;
        }
    }
    if in_src {
        commit_array(&mut out, append_mode, &buf, &vars);
    }
    out
}

const SUM_FAMILIES: &[&str] = &[
    "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "b2", "ck",
];

const VCS_SCHEMES: &[&str] = &["git+", "hg+", "svn+", "bzr+"];

const TARBALL_SUFFIXES: &[&str] = &[
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tbz",
    ".tar.xz",
    ".txz",
    ".tar.zst",
    ".tzst",
    ".tar.lz",
    ".tar.lz4",
    ".tar.lzma",
    ".zip",
    ".7z",
];

fn strip_fragment_query(s: &str) -> &str {
    let end = s.find(['#', '?']).unwrap_or(s.len());
    &s[..end]
}

fn is_signature_name(s: &str) -> bool {
    let lower = strip_fragment_query(s).to_ascii_lowercase();
    lower.ends_with(".sig") || lower.ends_with(".asc")
}

fn is_vcs_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    // `git://` without the `+` is still a VCS source (reviewer-2 F16).
    lower.starts_with("git://") || VCS_SCHEMES.iter().any(|scheme| lower.starts_with(scheme))
}

/// Split a genuine `name::url` rename. The `::` separator must be
/// located before the URL scheme `://` (reviewer-2 F19): an IPv6
/// literal such as `https://[::1]/payload.tar.gz` contains `::`
/// after the scheme and is a plain URL, not a rename. Names may
/// contain dots/dashes/underscores but not `/`.
fn split_rename(raw: &str) -> Option<(&str, &str)> {
    let rename = raw.find("::")?;
    let lhs = &raw[..rename];
    if lhs.is_empty() || lhs.contains('/') {
        return None;
    }
    if let Some(scheme) = raw.find("://") {
        if rename + 2 > scheme {
            return None;
        }
    }
    let rhs = &raw[rename + 2..];
    if rhs.is_empty() {
        return None;
    }
    Some((lhs, rhs))
}

fn has_tarball_suffix(s: &str) -> bool {
    let lower = strip_fragment_query(s).to_ascii_lowercase();
    TARBALL_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn classify_source(url: &str, name: &str) -> SourceKind {
    if is_vcs_url(url) {
        SourceKind::Vcs
    } else if has_tarball_suffix(url) || has_tarball_suffix(name) {
        SourceKind::Tarball
    } else {
        SourceKind::Other
    }
}

fn default_source_name(entry: &str) -> String {
    let stripped = strip_fragment_query(entry);
    if stripped.contains("://") {
        let base = stripped.rsplit('/').next().unwrap_or(stripped);
        if base.is_empty() {
            stripped.to_owned()
        } else {
            base.to_owned()
        }
    } else {
        entry.to_owned()
    }
}

fn extract_validpgpkeys(globals: &str, vars: &ScalarVars) -> Vec<String> {
    let keys = extract_array(globals, "validpgpkeys");
    if !keys.is_empty() {
        return keys;
    }
    // Scalar spelling `validpgpkeys=<fingerprint>` (last wins, empty = none).
    let mut result: Vec<String> = Vec::new();
    for raw_line in globals.lines() {
        let line = strip_comment(raw_line);
        let t = line.trim();
        let Some(rest) = t.strip_prefix("validpgpkeys=") else {
            continue;
        };
        if rest.trim_start().starts_with('(') {
            continue;
        }
        let value = expand_scalars(&first_shell_word(rest), vars);
        result = if value.is_empty() {
            Vec::new()
        } else {
            vec![value]
        };
    }
    result
}

/// `SourceIntegrity` extraction beside `extract_sources`: modeled
/// `source` entries (rename-aware) with per-index sums from every
/// `*sums` family present, plus `validpgpkeys`. Host-arch
/// `<family>sums_<arch>` arrays (reviewer-2 F16) are modeled when
/// their length matches the modeled `source` list exactly, and then
/// take precedence for that family/index (makepkg semantics);
/// mismatched-length or non-host-arch arrays are ignored and never
/// suppress a finding. `source_<arch>` entries themselves are not
/// modeled as sources.
#[must_use]
pub fn extract_source_integrity(globals: &str) -> SourceIntegrity {
    let vars = scalar_vars(globals);
    let sources = extract_array(globals, "source");
    let arch = std::env::consts::ARCH;
    let sums_by_family: Vec<(&str, Vec<String>)> = SUM_FAMILIES
        .iter()
        .map(|family| {
            let generic = extract_array(globals, &format!("{family}sums"));
            let per_arch = extract_array(globals, &format!("{family}sums_{arch}"));
            let values = if !per_arch.is_empty() && per_arch.len() == sources.len() {
                per_arch
            } else {
                generic
            };
            (*family, values)
        })
        .collect();
    let mut entries = Vec::with_capacity(sources.len());
    for (idx, raw) in sources.iter().enumerate() {
        let (name, url) = match split_rename(raw) {
            Some((lhs, rhs)) => (lhs.to_owned(), rhs.to_owned()),
            None => (default_source_name(raw), raw.clone()),
        };
        let fragment = url.split_once('#').map(|(_, frag)| frag.to_owned());
        let kind = classify_source(&url, &name);
        let mut sums = Vec::new();
        for (family, values) in &sums_by_family {
            if let Some(value) = values.get(idx) {
                sums.push(SourceSum {
                    family: (*family).to_owned(),
                    value: value.clone(),
                });
            }
        }
        entries.push(SourceEntry {
            raw: raw.clone(),
            name,
            url,
            kind,
            sums,
            fragment,
        });
    }
    SourceIntegrity {
        entries,
        validpgpkeys: extract_validpgpkeys(globals, &vars),
    }
}

// Bash last-assignment-wins: the final `install=` in globals is the
// effective one; an empty final assignment means no install file.
fn extract_install(globals: &str) -> Option<String> {
    let vars = scalar_vars(globals);
    let mut result: Option<String> = None;
    for raw_line in globals.lines() {
        let line = strip_comment(raw_line);
        let t = line.trim();
        let Some(rest) = t.strip_prefix("install=") else {
            continue;
        };
        let value = first_shell_word(rest);
        result = if value.is_empty() {
            None
        } else {
            Some(expand_scalars(&value, &vars))
        };
    }
    result
}

// Bounded normalize: join continuations, cut comments shell-correctly, squeeze
// whitespace, canonicalize quote/escape concatenation. Data-flow stays in
// analyzer.
#[must_use]
pub fn normalize(text: &str) -> String {
    let joined = text.replace("\\\n", " ");
    const REPLACEMENTS: &[(&str, &str)] = &[
        ("$'\x63url'", "curl"),
        ("$'\\x63url'", "curl"),
        ("wget2", "wget"),
    ];
    let mut lines: Vec<String> = Vec::new();
    for line in joined.lines() {
        let code = strip_comment(line);
        let mut canon = canonicalize(code.trim());
        for (from, to) in REPLACEMENTS {
            canon = canon.replace(from, to);
        }
        let collapsed = collapse_ws(canon.trim());
        if collapsed.is_empty() {
            continue;
        }
        // `curl ... |` + newline + `bash` is one pipeline; keep it one line.
        if let Some(last) = lines.last_mut() {
            if continues_next_line(last) {
                last.push(' ');
                last.push_str(&collapsed);
                continue;
            }
        }
        lines.push(collapsed);
    }
    lines.join("\n")
}

fn continues_next_line(line: &str) -> bool {
    let trimmed = line.trim_end();
    trimmed.ends_with("&&")
        || trimmed.ends_with("||")
        || trimmed.ends_with("|&")
        || trimmed.ends_with('|')
}

// Shell removes quote pairs and backslash escapes before dispatch, so `c\url`
// and `cur""l` run `curl`. Canonicalize those spellings for detection only;
// the raw text is still what gets hashed and shown.
fn canonicalize(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut single = false;
    let mut double = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' if !double => {
                single = !single;
                out.push(ch);
            }
            '"' if !single => {
                double = !double;
                out.push(ch);
            }
            '\\' if !single && !double => match chars.peek().copied() {
                Some(next) if next.is_ascii_alphanumeric() => {
                    out.push(next);
                    let _ = chars.next();
                }
                _ => out.push('\\'),
            },
            _ => out.push(ch),
        }
    }
    drop_empty_quotes(&out)
}

fn drop_empty_quotes(s: &str) -> String {
    let mut out = s.to_owned();
    loop {
        let next = out.replace("\"\"", "").replace("''", "");
        if next == out {
            return out;
        }
        out = next;
    }
}

// POSIX discards `#` only at the start of a word; `repo#tag` and `${v#*/}` are
// word text, not comments. Track quotes, ANSI-C quotes, and backslash escapes.
fn strip_comment(line: &str) -> &str {
    let mut single = false;
    let mut double = false;
    let mut ansi_c = false;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    let mut iter = line.char_indices().peekable();
    while let Some((i, ch)) = iter.next() {
        if escaped {
            escaped = false;
            prev = Some(ch);
            continue;
        }
        if ansi_c {
            match ch {
                '\\' => escaped = true,
                '\'' => ansi_c = false,
                _ => {}
            }
            prev = Some(ch);
            continue;
        }
        if single {
            if ch == '\'' {
                single = false;
            }
            prev = Some(ch);
            continue;
        }
        if double {
            match ch {
                '\\' => escaped = true,
                '"' => double = false,
                _ => {}
            }
            prev = Some(ch);
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '\'' => single = true,
            '"' => double = true,
            '$' if iter.peek().map(|(_, next)| *next) == Some('\'') => {
                let _ = iter.next();
                ansi_c = true;
                prev = Some('\'');
                continue;
            }
            '#' if prev.map_or(true, is_comment_boundary) => return line[..i].trim_end(),
            _ => {}
        }
        prev = Some(ch);
    }
    line
}

fn is_comment_boundary(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '(' | ')' | '<' | '>')
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
