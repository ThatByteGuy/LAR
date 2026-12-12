// Arg shapes. Decisions live in the engine, never here.
use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "lar",
    version,
    about = "Security-first AUR helper",
    arg_required_else_help = true
)]
pub struct Cli {
    /// Emit one JSON document on stdout instead of human-readable output (reports are redacted like human output; update emits {results,summary}; prose goes to stderr)
    #[arg(long, global = true)]
    pub json: bool,
    /// skip confirmation prompts; never bypasses BLOCK
    #[arg(long, global = true)]
    pub noconfirm: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Search(SearchArgs),
    Info(PackageArg),
    Inspect(PackageArg),
    Build(PackageArg),
    /// Build and install. Installing prompts for the sudo password:
    /// it needs an interactive terminal (tty).
    Install(PackageArg),
    /// Build and install updates for foreign (AUR) packages, under the
    /// same verdict gates as `install`. Repository packages are NOT
    /// synced or upgraded; run `pacman -Syu` separately for those. This
    /// is not equivalent to yay's `-Syu`.
    Update(UpdateArgs),
    Audit(AuditArgs),
    Rules(RulesArgs),
    Config(ConfigArgs),
    // scoped, logged. there is no --force.
    /// Record a scoped override; --once, --version and --hash are mutually exclusive (pick exactly one scope)
    Override(OverrideArgs),
}

#[derive(Debug, Args)]
pub struct PackageArg {
    pub package: String,
}

#[derive(Debug, Args)]
pub struct SearchArgs {
    pub query: String,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Deprecated compatibility flag: accepted and ignored — `update`
    /// only ever handles foreign (AUR) packages. Hidden: it is not
    /// advertised, but scripts passing it must not break (F16).
    #[arg(long, hide = true)]
    pub aur_only: bool,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    pub package: Option<String>,
}

#[derive(Debug, Args)]
pub struct RulesArgs {
    #[arg(default_value = "list")]
    pub action: String,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    pub action: Option<String>,
    pub key: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Args)]
pub struct OverrideArgs {
    pub package: String,
    /// Rule ID to override (see `lar rules list`)
    #[arg(long)]
    pub rule: String,
    /// Scope, mutually exclusive with --version and --hash: override this rule once
    #[arg(long, default_value_t = false)]
    pub once: bool,
    /// Scope, mutually exclusive with --once and --hash: the package version from `lar info <pkg>` or the report's `Version:` line
    #[arg(long)]
    pub version: Option<String>,
    /// Scope, mutually exclusive with --once and --version: the staged-set SHA-256 LAR printed for this exact set of files (PKGBUILD + staged helpers) — copy it; it is not a sha256sum of any single file
    #[arg(long)]
    pub hash: Option<String>,
}
