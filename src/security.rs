// Verdicts and findings. The UI renders these, it never decides.
use serde::{Deserialize, Serialize};

// Never add a `Safe` variant. ANALYZED is not safe, it is "nothing known-bad found".
//
// `Unknown` is RESERVED and currently unreachable (R3/D7): the variant and
// its serialized name are retained for wire/API compatibility, but
// `AnalysisReport::decide` (below) never yields it — every report is
// Blocked, Suspicious, Analyzed, or (via reputation confirmation)
// Verified. The single-command exit code 20 reserved for an `Unknown`
// verdict is therefore dead by design; `main.rs` keeps the branch so a
// future producer of `Unknown` would fail closed without renumbering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Unknown,
    Analyzed,
    Suspicious,
    Blocked,
    Verified,
}

impl Verdict {
    #[must_use]
    pub const fn subtitle(&self) -> &'static str {
        match self {
            Self::Unknown => "Not sufficiently evaluated.",
            Self::Analyzed => "No known blocking behavior. Not guaranteed safe.",
            Self::Suspicious => "Heuristic detections require review.",
            Self::Blocked => "A security rule prohibits execution.",
            Self::Verified => "Matched currently trusted metadata. Not guaranteed safe.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    Confirmed,
    Heuristic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Allow,
    Warn,
    Review,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub action: Action,
    // e.g. `PKGBUILD:build():12`
    pub span: String,
    pub excerpt: String,
    pub url: Option<String>,
    pub why: String,
    pub recommendation: String,
    pub static_detection: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub package: String,
    pub verdict: Verdict,
    // ordering only, never the decision itself
    pub score: u32,
    pub findings: Vec<Finding>,
    pub reputation_consulted: bool,
    // Staged-set SHA-256 (64 lowercase hex) of the exact files analyzed
    // (PKGBUILD + staged helpers), re-checked before build and matched
    // by `--hash` overrides. See `analyzer::staged_set_hash` for the
    // recipe. Breaking change from the pre-v2 16-hex PKGBUILD-only FNV
    // hash: length is the migration signal.
    pub input_hash: String,
}

/// A copy of `report` with every finding's `excerpt` and `url` passed
/// through [`crate::logging::redact`] — exactly the redaction human
/// output applies (`src/main.rs` `print_report`), so `--json` reports
/// carry the same redacted text. Pure: the original is unchanged and
/// every other field is preserved verbatim.
#[must_use]
pub fn redacted_report(report: &AnalysisReport) -> AnalysisReport {
    let mut out = report.clone();
    for finding in &mut out.findings {
        finding.excerpt = crate::logging::redact(&finding.excerpt);
        if let Some(url) = &finding.url {
            finding.url = Some(crate::logging::redact(url));
        }
    }
    out
}

/// Blocked rule IDs with duplicates removed, in finding order.
///
/// One rule can appear at several spans (two functions, PKGBUILD plus an
/// `.install` file), and a `--once` override covers the rule, not the span
/// (H1).
#[must_use]
pub fn blocked_rule_ids(findings: &[Finding]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    findings
        .iter()
        .filter(|f| f.action == Action::Block)
        .filter(|f| seen.insert(f.rule_id.as_str()))
        .map(|f| f.rule_id.clone())
        .collect()
}

/// Which blocked rules still need an operator override, and which one-shot
/// overrides a confirmation would spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedOverridePlan {
    /// Deduplicated blocked rule IDs, in finding order.
    pub blocked: Vec<String>,
    /// Blocked rule IDs that no override matches.
    pub missing: Vec<String>,
    /// Blocked rule IDs covered by a one-shot override.
    pub once: Vec<String>,
}

impl BlockedOverridePlan {
    #[must_use]
    pub fn satisfied(&self) -> bool {
        self.missing.is_empty()
    }

    /// Rule IDs whose one-shot override may be consumed. A declined
    /// confirmation yields nothing, so the override survives the "no" (H2).
    #[must_use]
    pub fn to_consume(&self, confirmed: bool) -> Vec<String> {
        if confirmed {
            self.once.clone()
        } else {
            Vec::new()
        }
    }
}

/// Pure planning step: reads findings and overrides, has no side effects.
/// Callers consume `to_consume(true)` only after the operator confirms.
#[must_use]
pub fn plan_blocked_overrides(
    findings: &[Finding],
    package: &str,
    version: &str,
    hash: &str,
    overrides: &[crate::overrides::Override],
) -> BlockedOverridePlan {
    let blocked = blocked_rule_ids(findings);
    let mut missing = Vec::new();
    let mut once = Vec::new();
    for id in &blocked {
        let matching: Vec<&crate::overrides::Override> = overrides
            .iter()
            .filter(|o| crate::overrides::matches(o, package, id, version, hash))
            .collect();
        if matching.is_empty() {
            missing.push(id.clone());
        }
        // Spend a one-shot only when it is the covering override: a
        // concurrent version/hash override already covers this rule, so
        // preserve the once override for a future version/hash (H2 spirit).
        let has_non_once = matching.iter().any(|o| o.scope != "once");
        if !has_non_once && matching.iter().any(|o| o.scope == "once") {
            once.push(id.clone());
        }
    }
    BlockedOverridePlan {
        blocked,
        missing,
        once,
    }
}

impl AnalysisReport {
    // Any Block latch wins, regardless of score.
    // This never yields `Verdict::Unknown` (reserved/unreachable, R3/D7):
    // no findings at all is `Analyzed`, not `Unknown`.
    #[must_use]
    pub fn decide(package: &str, mut findings: Vec<Finding>, input_hash: &str) -> Self {
        findings.sort_by_key(|a| std::cmp::Reverse(a.severity));
        let mut score: u32 = 0;
        let mut blocked = false;
        let mut suspicious = false;
        for f in &findings {
            score = score.saturating_add(match f.severity {
                Severity::Info => 1,
                Severity::Low => 5,
                Severity::Medium => 20,
                Severity::High => 50,
                Severity::Critical => 100,
            });
            match f.action {
                Action::Block => blocked = true,
                Action::Review | Action::Warn => suspicious = true,
                Action::Allow => {}
            }
        }
        let verdict = if blocked {
            Verdict::Blocked
        } else if suspicious {
            Verdict::Suspicious
        } else {
            Verdict::Analyzed
        };
        Self {
            package: package.to_owned(),
            verdict,
            score,
            findings,
            reputation_consulted: false,
            input_hash: input_hash.to_owned(),
        }
    }
}
