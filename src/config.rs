use crate::error::{LarError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub security: SecurityConfig,
    pub network: NetworkConfig,
    pub build: BuildConfig,
    pub ui: UiConfig,
    // Layer provenance for delta-only `save()` (R4/D8, option 2). All three
    // fields are serde-skipped: they never appear in a serialized config.
    //
    // * `baseline_layer`: merged defaults ⊕ system (`/etc`) layers as a
    //   `toml::Value` table — what the user layer sits on top of.
    // * `user_layer`: the raw user-layer `toml::Value` captured at load and
    //   kept in step by `apply_set` (setting a key to its baseline value
    //   removes it here; any other set value is recorded here).
    // * `explicit_keys`: dotted modelled keys present in `user_layer` whose
    //   value differs from the baseline — i.e. keys the user explicitly set
    //   (explicitly-set recording, never value-vs-default diffing).
    #[serde(skip)]
    user_layer: toml::Value,
    #[serde(skip)]
    baseline_layer: toml::Value,
    #[serde(skip)]
    explicit_keys: std::collections::BTreeSet<String>,
}

impl Default for Config {
    fn default() -> Self {
        let mut cfg = Self {
            security: SecurityConfig::default(),
            network: NetworkConfig::default(),
            build: BuildConfig::default(),
            ui: UiConfig::default(),
            user_layer: empty_table(),
            baseline_layer: empty_table(),
            explicit_keys: std::collections::BTreeSet::new(),
        };
        // A fresh config sits on the built-in defaults alone: baseline is
        // the serialized defaults, and the user delta starts empty.
        cfg.baseline_layer = default_config_value();
        cfg
    }
}

impl Config {
    /// Backends `sandbox::Backend::from_config` understands. Anything else is
    /// a typo (or a future backend this build does not know), so it is
    /// rejected instead of silently falling back to `Direct` (O6).
    pub const BACKENDS: &'static [&'static str] = &["makepkg", "bwrap"];
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    pub enabled: bool,
    // Deprecated/ignored (R3/D7, exit-code unification): retained in the
    // struct only so existing config files containing
    // `security.block_critical` still load and round-trip (file compat,
    // like `ui.theme`). It is deliberately NOT on the `ConfigKey`
    // settable/gettable surface: `config get`/`config set` reject it as
    // reserved/non-settable, and no code may gate an exit code on it.
    // `BLOCKED` exits 10 unconditionally on inspect/build/install
    // (`audit` stays report-only exit 0); see `src/main.rs`.
    pub block_critical: bool,
    // hard to turn on by design: cli requires explicit typed confirm
    pub allow_malware_sources: bool,
    pub require_confirm_on_review: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_critical: true,
            allow_malware_sources: false,
            require_confirm_on_review: true,
        }
    }
}

impl SecurityConfig {
    /// Whether a SUSPICIOUS ("needs review") verdict must ask before building.
    /// `allow_malware_sources` is the louder, explicit opt-out; turning
    /// `require_confirm_on_review` off is the narrower one (M4).
    #[must_use]
    pub const fn review_requires_confirm(&self) -> bool {
        self.require_confirm_on_review && !self.allow_malware_sources
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub online_checks: bool,
    // Network request timeout in seconds. 0 means "consumer default"
    // (10 s for AUR clients, 8 s for the reputation client); consumers
    // clamp large values (1 h cap). Wired end-to-end (Ruling 3).
    pub timeout_secs: u64,
    // empty = reputation off. Set to the service's ed25519 pubkey hex to enable.
    pub trust_root: String,
    pub reputation_url: String,
    // D4 (adopted): when true and a trust root is configured, an attempted
    // reputation consultation that fails refuses the build. Default off.
    pub reputation_required: bool,
    // D3 (adopted): refuse releases younger than this many days (by RPC
    // `LastModified`). 0 = off. Devel suffixes are exempt; age is always
    // displayed regardless of this knob.
    pub min_release_age_days: u64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            online_checks: true,
            // 10 s restores the baseline hardcoded AUR timeout now that the
            // field is actually consumed (was an inert 5 s) — F12.
            timeout_secs: 10,
            trust_root: String::new(),
            reputation_url: "https://reputation.lar.example/v1".to_owned(),
            reputation_required: false,
            min_release_age_days: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BuildConfig {
    // makepkg today, sandbox backends later
    pub backend: String,
    pub sandbox: bool,
    // D2 (adopted): offline-by-default two-phase builds. `true` fetches
    // and verifies sources first (`makepkg --verifysource`), then builds
    // offline (bwrap `--unshare-net`; direct backend by convention) with a
    // labelled NETWORKED retry on network-shaped failures. `false` is a
    // single labelled NETWORKED build (deps step still runs). Default true.
    pub offline: bool,
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            backend: "makepkg".to_owned(),
            sandbox: false,
            offline: true,
        }
    }
}

// Reserved for the planned TUI. Kept for config-file compatibility, but not
// advertised through `lar config` while the TUI does not exist (M4).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    pub theme: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: "default".to_owned(),
        }
    }
}

/// Every key `lar config set` accepts. `lar config get` is generated from the
/// same table, so the two surfaces cannot drift apart again (M3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKey {
    SecurityEnabled,
    // No `SecurityBlockCritical` variant (R3/D7): `security.block_critical`
    // is deprecated/ignored and reserved — retained only as a struct field
    // for config-file compat (see `SecurityConfig::block_critical`). Get/set
    // reject it like `ui.theme`.
    SecurityAllowMalwareSources,
    SecurityRequireConfirmOnReview,
    NetworkOnlineChecks,
    NetworkTimeoutSecs,
    NetworkTrustRoot,
    NetworkReputationUrl,
    NetworkReputationRequired,
    NetworkMinReleaseAgeDays,
    BuildBackend,
    BuildSandbox,
    BuildOffline,
}

impl ConfigKey {
    pub const ALL: &'static [Self] = &[
        Self::SecurityEnabled,
        Self::SecurityAllowMalwareSources,
        Self::SecurityRequireConfirmOnReview,
        Self::NetworkOnlineChecks,
        Self::NetworkTimeoutSecs,
        Self::NetworkTrustRoot,
        Self::NetworkReputationUrl,
        Self::NetworkReputationRequired,
        Self::NetworkMinReleaseAgeDays,
        Self::BuildBackend,
        Self::BuildSandbox,
        Self::BuildOffline,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SecurityEnabled => "security.enabled",
            Self::SecurityAllowMalwareSources => "security.allow_malware_sources",
            Self::SecurityRequireConfirmOnReview => "security.require_confirm_on_review",
            Self::NetworkOnlineChecks => "network.online_checks",
            Self::NetworkTimeoutSecs => "network.timeout_secs",
            Self::NetworkTrustRoot => "network.trust_root",
            Self::NetworkReputationUrl => "network.reputation_url",
            Self::NetworkReputationRequired => "network.reputation_required",
            Self::NetworkMinReleaseAgeDays => "network.min_release_age_days",
            Self::BuildBackend => "build.backend",
            Self::BuildSandbox => "build.sandbox",
            Self::BuildOffline => "build.offline",
        }
    }

    #[must_use]
    pub fn parse(key: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.name() == key)
    }

    #[must_use]
    pub fn get(self, cfg: &Config) -> String {
        match self {
            Self::SecurityEnabled => cfg.security.enabled.to_string(),
            Self::SecurityAllowMalwareSources => cfg.security.allow_malware_sources.to_string(),
            Self::SecurityRequireConfirmOnReview => {
                cfg.security.require_confirm_on_review.to_string()
            }
            Self::NetworkOnlineChecks => cfg.network.online_checks.to_string(),
            Self::NetworkTimeoutSecs => cfg.network.timeout_secs.to_string(),
            Self::NetworkTrustRoot => cfg.network.trust_root.clone(),
            Self::NetworkReputationUrl => cfg.network.reputation_url.clone(),
            Self::NetworkReputationRequired => cfg.network.reputation_required.to_string(),
            Self::NetworkMinReleaseAgeDays => cfg.network.min_release_age_days.to_string(),
            Self::BuildBackend => cfg.build.backend.clone(),
            Self::BuildSandbox => cfg.build.sandbox.to_string(),
            Self::BuildOffline => cfg.build.offline.to_string(),
        }
    }

    pub fn set(self, cfg: &mut Config, value: &str) -> Result<()> {
        match self {
            Self::SecurityEnabled => cfg.security.enabled = parse_bool(value)?,
            Self::SecurityAllowMalwareSources => {
                cfg.security.allow_malware_sources = parse_bool(value)?;
            }
            Self::SecurityRequireConfirmOnReview => {
                cfg.security.require_confirm_on_review = parse_bool(value)?;
            }
            Self::NetworkOnlineChecks => cfg.network.online_checks = parse_bool(value)?,
            Self::NetworkTimeoutSecs => cfg.network.timeout_secs = parse_timeout_secs(value)?,
            Self::NetworkTrustRoot => {
                validate_trust_root(value)?;
                cfg.network.trust_root = value.to_owned();
            }
            Self::NetworkReputationUrl => {
                validate_reputation_url(value)?;
                cfg.network.reputation_url = value.to_owned();
            }
            Self::NetworkReputationRequired => {
                cfg.network.reputation_required = parse_bool(value)?;
            }
            Self::NetworkMinReleaseAgeDays => {
                cfg.network.min_release_age_days = parse_min_release_age_days(value)?;
            }
            Self::BuildBackend => {
                if !Config::BACKENDS.contains(&value) {
                    return Err(LarError::Config(format!(
                        "build.backend must be one of {:?}, got: {value}",
                        Config::BACKENDS
                    )));
                }
                cfg.build.backend = value.to_owned();
            }
            Self::BuildSandbox => cfg.build.sandbox = parse_bool(value)?,
            Self::BuildOffline => cfg.build.offline = parse_bool(value)?,
        }
        Ok(())
    }
}

impl Config {
    // defaults < /etc/lar/config.toml < ~/.config/lar/config.toml.
    // Missing files are fine. Bad TOML is an error, not a silent default (M2).
    pub fn load() -> Result<Self> {
        let user_path = dirs::home_dir().map(|h| h.join(".config/lar/config.toml"));
        Self::load_layered(
            &[PathBuf::from("/etc/lar/config.toml")],
            user_path.as_deref(),
        )
    }

    /// Loads defaults, then merges each existing file over them in order.
    /// A missing file is fine; a partial file only overrides the keys it
    /// contains (O6). Malformed TOML or an unreadable file is an error and is
    /// never replaced with defaults (M2).
    ///
    /// Layer provenance (R4/D8): all but the last path are baseline (system)
    /// layers and the last path is the user layer, so a later `save()`
    /// writes only the delta over that baseline. With zero or one path the
    /// baseline is the built-in defaults (plus that one file as the user
    /// layer when exactly one path is given).
    pub fn load_from(paths: &[PathBuf]) -> Result<Self> {
        let (baseline_paths, user_path) = match paths.split_last() {
            Some((last, rest)) => (rest, Some(last.as_path())),
            None => (&[][..], None),
        };
        Self::load_layered(baseline_paths, user_path)
    }

    /// Testable two-layer load (R4/D8): defaults ⊕ `system_path` form the
    /// baseline, then `user_path` (when present and existing) is the user
    /// layer on top. Either path may be `None` or missing. This is the
    /// explicit-path counterpart of production `load()`, which reads the
    /// fixed `/etc/lar/config.toml` and user paths. Pair with
    /// `save_delta_to` to exercise delta-only saving against fixtures.
    pub fn load_from_layers(system_path: Option<&Path>, user_path: Option<&Path>) -> Result<Self> {
        let baseline_paths: Vec<PathBuf> = system_path
            .map(|p| vec![p.to_path_buf()])
            .unwrap_or_default();
        Self::load_layered(&baseline_paths, user_path)
    }

    fn load_layered(baseline_paths: &[PathBuf], user_path: Option<&Path>) -> Result<Self> {
        let mut cfg = Self::default();
        let mut baseline_cfg = Self::default();
        let mut user_overlay: Option<toml::Value> = None;

        // Baseline (system) layers first, in order.
        for path in baseline_paths {
            let text = match std::fs::read_to_string(path) {
                Ok(text) => text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(LarError::Io(format!("{}: {e}", path.display()))),
            };
            let overlay: toml::Value = toml::from_str(&text)
                .map_err(|e| LarError::Config(format!("{}: {e}", path.display())))?;
            let mut merged = toml::Value::try_from(&cfg)
                .map_err(|e| LarError::Config(format!("{}: {e}", path.display())))?;
            merge_toml(&mut merged, overlay);
            cfg = merged
                .try_into()
                .map_err(|e| LarError::Config(format!("{}: {e}", path.display())))?;
            baseline_cfg = cfg.clone();
        }

        // Then the single user layer, capturing its raw value as provenance.
        if let Some(path) = user_path {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    let overlay: toml::Value = toml::from_str(&text)
                        .map_err(|e| LarError::Config(format!("{}: {e}", path.display())))?;
                    let mut merged = toml::Value::try_from(&cfg)
                        .map_err(|e| LarError::Config(format!("{}: {e}", path.display())))?;
                    merge_toml(&mut merged, overlay.clone());
                    cfg = merged
                        .try_into()
                        .map_err(|e| LarError::Config(format!("{}: {e}", path.display())))?;
                    user_overlay = Some(overlay);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(LarError::Io(format!("{}: {e}", path.display()))),
            }
        }

        cfg.validate()?;
        // Record provenance: baseline = serialized defaults⊕system config
        // (modelled keys only), user layer = the raw user file value, and
        // explicitly-set keys = modelled user-layer leaves differing from
        // the baseline.
        cfg.baseline_layer = toml::Value::try_from(&baseline_cfg).unwrap_or_else(|_| empty_table());
        cfg.user_layer = user_overlay.unwrap_or_else(empty_table);
        cfg.explicit_keys = explicit_keys_of(&cfg.user_layer, &cfg.baseline_layer);
        Ok(cfg)
    }

    #[must_use]
    pub fn paths() -> Vec<PathBuf> {
        let mut v = vec![PathBuf::from("/etc/lar/config.toml")];
        if let Some(home) = dirs::home_dir() {
            v.push(home.join(".config/lar/config.toml"));
        }
        v
    }

    #[must_use]
    pub fn user_path() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config/lar/config.toml")
    }

    /// Delta-only save to the production user path (R4/D8, option 2): writes
    /// only the user layer — the recursively-diffed delta of this config
    /// against its loaded baseline (defaults ⊕ system layers), plus any
    /// explicitly-set keys — together with unknown keys carried over from
    /// the existing user file. System-layer values are never materialized
    /// into the user file, so future system changes are not shadowed.
    /// Setting a key back to its baseline value therefore removes it from
    /// the user file. An empty delta yields an empty (but valid) file. The
    /// write is atomic and `0600` as before (F14).
    pub fn save(&self) -> Result<()> {
        self.save_delta_to(&Self::user_path())
    }

    /// Delta-only save to an explicit path: the testable counterpart of
    /// `save()` (production loads read fixed paths, fixtures do not).
    /// Unknown keys already in the target file are carried over; a
    /// malformed target file is refused byte-identical, exactly as
    /// `save_to` refuses one today.
    pub fn save_delta_to(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let text = self.serialized_delta_preserving_unknown_keys(path)?;
        write_atomic(path, &text)
    }

    /// Full write to an explicit path: serializes the *entire merged*
    /// config (every modelled key at its effective value), preserving
    /// unknown keys of the target file and refusing a malformed target.
    /// Explicit-path callers and tests expect a round-trippable full
    /// config from this API, so — unlike delta-only `save()` — it bakes in
    /// baseline/system values by design. Do not use it for the production
    /// user file; `lar config set` goes through `save()`.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let text = self.serialized_preserving_unknown_keys(path)?;
        write_atomic(path, &text)
    }

    /// Serializes this config, carrying over any keys already present in
    /// the file being replaced that this build does not model (forward-
    /// compat/hand-added sections or sub-keys). Those keys live only in
    /// the file — `load_from` merging drops them at `try_into` — so without
    /// this carry-over every `config set` would silently delete them (F14).
    /// A malformed or unreadable existing file is an error, never a reason
    /// to overwrite it blindly. Known keys always come from `self`.
    fn serialized_preserving_unknown_keys(&self, path: &Path) -> Result<String> {
        let text = toml::to_string(self).map_err(|e| LarError::Config(e.to_string()))?;
        let existing_text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(text),
            Err(e) => return Err(LarError::Io(format!("{}: {e}", path.display()))),
        };
        let existing: toml::Value = toml::from_str(&existing_text)
            .map_err(|e| LarError::Config(format!("{}: {e}", path.display())))?;
        let mut out: toml::Value = toml::from_str(&text)
            .map_err(|e| LarError::Config(format!("serialize config: {e}")))?;
        merge_unknown_keys(&mut out, &existing);
        toml::to_string(&out).map_err(|e| LarError::Config(e.to_string()))
    }

    /// Serializes only the user delta (see `save()`), carrying over unknown
    /// keys from the target file. Unlike the full write, the delta must NOT
    /// use unfiltered `merge_unknown_keys`: a sparse delta lacks most known
    /// keys, so carrying every absent key over would resurrect known keys
    /// the user just set back to their baseline value. Instead only leaves
    /// absent from the modelled schema are carried (`unknown_keys_only`).
    /// A malformed target is refused before any write, leaving it
    /// byte-identical (F14 regression).
    fn serialized_delta_preserving_unknown_keys(&self, path: &Path) -> Result<String> {
        let mut out = self.delta_value();
        let existing_text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return toml::to_string(&out).map_err(|e| LarError::Config(e.to_string()));
            }
            Err(e) => return Err(LarError::Io(format!("{}: {e}", path.display()))),
        };
        let existing: toml::Value = toml::from_str(&existing_text)
            .map_err(|e| LarError::Config(format!("{}: {e}", path.display())))?;
        if let Some(unknown) = unknown_keys_only(&existing, &default_config_value()) {
            merge_toml(&mut out, unknown);
        }
        toml::to_string(&out).map_err(|e| LarError::Config(e.to_string()))
    }

    /// The user-layer delta as a `toml::Value` table: the recursive diff of
    /// the current (effective) config against the loaded baseline, unioned
    /// with explicitly-set keys at their current values (only where they
    /// still differ from the baseline). Anchoring on current values means
    /// direct field assignment is captured too, and a key explicitly set to
    /// the *default* while the system layer sets another value is emitted
    /// because it differs from the *baseline*.
    fn delta_value(&self) -> toml::Value {
        let baseline = self.baseline_or_defaults();
        let current = toml::Value::try_from(self).unwrap_or_else(|_| empty_table());
        let mut delta = diff_values(&current, &baseline).unwrap_or_else(empty_table);
        for key in &self.explicit_keys {
            let Some(current_leaf) = value_at_path(&current, key) else {
                continue;
            };
            if value_at_path(&baseline, key) == Some(current_leaf) {
                continue;
            }
            set_value_at_path(&mut delta, key, current_leaf.clone());
        }
        delta
    }

    fn baseline_or_defaults(&self) -> toml::Value {
        if is_initialized_baseline(&self.baseline_layer) {
            self.baseline_layer.clone()
        } else {
            default_config_value()
        }
    }

    /// Keeps provenance in step after `ConfigKey::set` mutated a field:
    /// a value equal to the baseline leaves the delta, any other value is
    /// recorded explicitly in the user layer.
    fn record_set(&mut self, dotted_key: &str) {
        if !is_initialized_baseline(&self.baseline_layer) {
            self.baseline_layer = default_config_value();
        }
        if !matches!(self.user_layer, toml::Value::Table(_)) {
            self.user_layer = empty_table();
        }
        let current = toml::Value::try_from(&*self).unwrap_or_else(|_| empty_table());
        let Some(current_leaf) = value_at_path(&current, dotted_key).cloned() else {
            return;
        };
        if value_at_path(&self.baseline_layer, dotted_key) == Some(&current_leaf) {
            remove_value_at_path(&mut self.user_layer, dotted_key);
            self.explicit_keys.remove(dotted_key);
        } else {
            set_value_at_path(&mut self.user_layer, dotted_key, current_leaf);
            self.explicit_keys.insert(dotted_key.to_owned());
        }
    }

    /// Current value of a settable key. `None` means the key is unknown or
    /// deliberately inert and must not be advertised (M3/M4).
    #[must_use]
    pub fn get_setting(&self, key: &str) -> Option<String> {
        ConfigKey::parse(key).map(|k| k.get(self))
    }

    #[must_use]
    pub fn settable_keys() -> Vec<&'static str> {
        ConfigKey::ALL.iter().map(|k| k.name()).collect()
    }

    fn validate(&self) -> Result<()> {
        if !Self::BACKENDS.contains(&self.build.backend.as_str()) {
            return Err(LarError::Config(format!(
                "build.backend must be one of {:?}, got: {}",
                Self::BACKENDS,
                self.build.backend
            )));
        }
        Ok(())
    }
}

fn empty_table() -> toml::Value {
    toml::Value::Table(toml::Table::new())
}

/// Serialized built-in defaults (modelled keys only; provenance fields are
/// serde-skipped). Used as the fallback baseline for configs that never
/// went through `load_layered` (e.g. `Config::default()` before its own
/// baseline is assigned, or a directly deserialized config).
fn default_config_value() -> toml::Value {
    let cfg = Config {
        security: SecurityConfig::default(),
        network: NetworkConfig::default(),
        build: BuildConfig::default(),
        ui: UiConfig::default(),
        user_layer: empty_table(),
        baseline_layer: empty_table(),
        explicit_keys: std::collections::BTreeSet::new(),
    };
    toml::Value::try_from(&cfg).unwrap_or_else(|_| empty_table())
}

fn is_initialized_baseline(value: &toml::Value) -> bool {
    matches!(value, toml::Value::Table(table) if table.contains_key("security"))
}

fn value_at_path<'a>(value: &'a toml::Value, dotted_key: &str) -> Option<&'a toml::Value> {
    let mut current = value;
    for part in dotted_key.split('.') {
        current = match current {
            toml::Value::Table(table) => table.get(part)?,
            _ => return None,
        };
    }
    Some(current)
}

fn set_value_at_path(table_value: &mut toml::Value, dotted_key: &str, new_value: toml::Value) {
    let parts: Vec<&str> = dotted_key.split('.').collect();
    let mut current = table_value;
    for part in &parts[..parts.len().saturating_sub(1)] {
        if !matches!(current, toml::Value::Table(_)) {
            *current = empty_table();
        }
        let toml::Value::Table(table) = current else {
            return;
        };
        current = table.entry((*part).to_owned()).or_insert_with(empty_table);
    }
    if let toml::Value::Table(table) = current {
        if let Some(last) = parts.last() {
            table.insert((*last).to_owned(), new_value);
        }
    }
}

fn remove_value_at_path(table_value: &mut toml::Value, dotted_key: &str) {
    fn remove(table: &mut toml::Table, parts: &[&str]) {
        if parts.len() == 1 {
            table.remove(parts[0]);
            return;
        }
        if let Some(toml::Value::Table(child)) = table.get_mut(parts[0]) {
            remove(child, &parts[1..]);
            if child.is_empty() {
                let _ = table.remove(parts[0]);
            }
        }
    }
    let parts: Vec<&str> = dotted_key.split('.').collect();
    if let toml::Value::Table(table) = table_value {
        remove(table, &parts);
    }
}

/// Recursive diff of `current` against `baseline`: `None` when equal,
/// a sparse table of only the differing leaves when both are tables, and
/// `current` itself otherwise.
fn diff_values(current: &toml::Value, baseline: &toml::Value) -> Option<toml::Value> {
    if current == baseline {
        return None;
    }
    match (current, baseline) {
        (toml::Value::Table(current_table), toml::Value::Table(baseline_table)) => {
            let mut out = toml::Table::new();
            for (key, current_value) in current_table {
                let differing = match baseline_table.get(key) {
                    Some(baseline_value) => diff_values(current_value, baseline_value),
                    None => Some(current_value.clone()),
                };
                if let Some(differing) = differing {
                    out.insert(key.clone(), differing);
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(toml::Value::Table(out))
            }
        }
        _ => Some(current.clone()),
    }
}

/// Dotted modelled leaf paths present in `user_layer` whose value differs
/// from `baseline`. Unknown leaves are excluded: they are not modelled
/// keys and are carried from the target file at save time instead.
fn explicit_keys_of(
    user_layer: &toml::Value,
    baseline: &toml::Value,
) -> std::collections::BTreeSet<String> {
    fn collect(
        prefix: &str,
        value: &toml::Value,
        baseline: Option<&toml::Value>,
        known: Option<&toml::Value>,
        out: &mut std::collections::BTreeSet<String>,
    ) {
        match value {
            toml::Value::Table(table) => {
                for (key, child) in table {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    let child_baseline = match baseline {
                        Some(toml::Value::Table(baseline_table)) => baseline_table.get(key),
                        _ => None,
                    };
                    let child_known = match known {
                        Some(toml::Value::Table(known_table)) => known_table.get(key),
                        _ => None,
                    };
                    collect(&path, child, child_baseline, child_known, out);
                }
            }
            _ => {
                if known.is_some() && baseline != Some(value) {
                    out.insert(prefix.to_owned());
                }
            }
        }
    }
    let mut out = std::collections::BTreeSet::new();
    let known = default_config_value();
    collect("", user_layer, Some(baseline), Some(&known), &mut out);
    out
}

/// The subset of `existing` whose leaves are absent from the modelled
/// schema `known`: unknown sections and unknown sub-keys of known
/// sections, nothing else. Used by delta-only saving, where carrying over
/// every absent key (as the full write does) would resurrect known keys
/// that were just removed from the delta.
fn unknown_keys_only(existing: &toml::Value, known: &toml::Value) -> Option<toml::Value> {
    match (existing, known) {
        (toml::Value::Table(existing_table), toml::Value::Table(known_table)) => {
            let mut out = toml::Table::new();
            for (key, existing_value) in existing_table {
                match known_table.get(key) {
                    Some(known_value) => {
                        if let Some(unknown) = unknown_keys_only(existing_value, known_value) {
                            out.insert(key.clone(), unknown);
                        }
                    }
                    None => {
                        out.insert(key.clone(), existing_value.clone());
                    }
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(toml::Value::Table(out))
            }
        }
        // A non-table where the schema has a leaf (or a table) is a known
        // key with a rewritten value — never carried as "unknown".
        _ => None,
    }
}

/// Copies keys present in `existing` but absent from `out` (recursing into
/// tables for unknown sub-keys of known sections). Known keys in `out`
/// always win; nothing is dropped.
fn merge_unknown_keys(out: &mut toml::Value, existing: &toml::Value) {
    if let (toml::Value::Table(out_table), toml::Value::Table(existing_table)) = (out, existing) {
        for (key, existing_value) in existing_table {
            match out_table.get_mut(key) {
                Some(out_value) => merge_unknown_keys(out_value, existing_value),
                None => {
                    out_table.insert(key.clone(), existing_value.clone());
                }
            }
        }
    }
}

#[cfg(unix)]
fn apply_create_mode(opts: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    opts.mode(0o600);
}

#[cfg(not(unix))]
fn apply_create_mode(_opts: &mut std::fs::OpenOptions) {}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    Ok(std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(0o600),
    )?)
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

/// Writes `text` to `path` atomically: a uniquely-named temp file in the
/// same directory (created `0600` on Unix), flushed to disk, then renamed
/// over the target — a crash mid-write leaves the old config intact, never
/// a truncated one. The temp file is removed on any failure. (F14)
fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config.toml".to_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut created = None;
    for attempt in 0u32..16 {
        let temp = parent.join(format!(
            ".{file_name}.tmp-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        apply_create_mode(&mut opts);
        match opts.open(&temp) {
            Ok(file) => {
                created = Some((temp, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let Some((temp, mut file)) = created else {
        return Err(LarError::Io(format!(
            "{}: could not create a temporary file in {}",
            path.display(),
            parent.display()
        )));
    };
    let outcome = (|| -> Result<()> {
        use std::io::Write as _;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        restrict_permissions(path)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    outcome
}

// Recursive TOML merge: tables merge key by key, everything else is replaced.
fn merge_toml(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base), toml::Value::Table(overlay)) => {
            for (key, value) in overlay {
                match base.get_mut(&key) {
                    Some(slot) => merge_toml(slot, value),
                    None => {
                        base.insert(key, value);
                    }
                }
            }
        }
        (base, overlay) => *base = overlay,
    }
}

fn parse_bool(value: &str) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(LarError::Config(format!("want true/false, got: {value}"))),
    }
}

// Non-negative integer seconds. `u64` parsing rejects negatives, floats,
// and empty/non-numeric input. 0 is accepted and means "consumer default"
// (the AUR/reputation clients map it at their `effective_timeout` sites);
// no cap is applied here — consumers clamp, so a stored file value and a
// CLI-set value behave identically.
fn parse_timeout_secs(value: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .map_err(|_| LarError::Config(format!("want non-negative integer seconds, got: {value}")))
}

// `network.min_release_age_days`: same shape as the timeout parser
// (u64 rejects negatives, floats, empty and non-numeric input); 0 means
// the gate is off and age is display-only.
fn parse_min_release_age_days(value: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .map_err(|_| LarError::Config(format!("want non-negative integer days, got: {value}")))
}

// Set-time validation only (blueprint §L): symmetric with the backend
// validation in `ConfigKey::set` for `build.backend`. Load-time is
// deliberately NOT hardened here — `Config::validate` still checks only
// the backend, so a pre-existing hand-edited file keeps its current
// error/warn paths instead of newly failing to load.
fn validate_trust_root(value: &str) -> Result<()> {
    if value.is_empty() || (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Ok(());
    }
    Err(LarError::Config(format!(
        "network.trust_root must be empty (reputation off) or exactly 64 hex chars, got: {value}"
    )))
}

fn validate_reputation_url(value: &str) -> Result<()> {
    let url = reqwest::Url::parse(value).map_err(|e| {
        LarError::Config(format!(
            "network.reputation_url must be a valid URL, got {value:?}: {e}"
        ))
    })?;
    match url.scheme() {
        "https" => {
            if url.host_str().is_some_and(|host| !host.is_empty()) {
                Ok(())
            } else {
                Err(LarError::Config(format!(
                    "network.reputation_url must name an https host, got: {value}"
                )))
            }
        }
        "http" => match url.host_str() {
            Some(host) if crate::aur::is_loopback_host(host) => Ok(()),
            Some(host) => Err(LarError::Config(format!(
                "network.reputation_url uses plaintext http for non-loopback host \
                 '{host}': https required (loopback http is allowed only for local \
                 test servers), got: {value}"
            ))),
            None => Err(LarError::Config(format!(
                "network.reputation_url must name a host, got: {value}"
            ))),
        },
        scheme => Err(LarError::Config(format!(
            "network.reputation_url scheme '{scheme}' refused: https required \
             (http only for loopback hosts), got: {value}"
        ))),
    }
}

fn unknown_key(key: &str) -> LarError {
    LarError::Config(format!(
        "unknown or non-settable key: {key} (valid: {})",
        Config::settable_keys().join(", ")
    ))
}

// Sets one `section.key` from `lar config set`. Err on unknown keys. On
// success the user-layer provenance is updated in step (R4/D8): setting a
// key to its baseline value removes it from the delta, setting any other
// value records it explicitly — even when that value equals the built-in
// default while the baseline (system layer) differs. A rejected set
// leaves both the config and its provenance untouched.
pub fn apply_set(cfg: &mut Config, key: &str, value: &str) -> Result<()> {
    let parsed = ConfigKey::parse(key).ok_or_else(|| unknown_key(key))?;
    parsed.set(cfg, value)?;
    cfg.record_set(parsed.name());
    Ok(())
}
