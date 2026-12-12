# LAR

Security-first AUR helper. Looks at what a package does before letting it run.

The AUR is untrusted. LAR reads the PKGBUILD and related files, flags shady
behavior, and only then builds. No blind `makepkg`.

## Status

Early MVP. CLI works, TUI not started yet.

## Install

```
cargo build --release
```

## Use

```
lar search <query>
lar info <pkg>
lar inspect <pkg>     # fetch + analyze, no build
lar build <pkg>       # analyze, then makepkg
lar install <pkg>     # analyze, build, install via pacman
lar update            # rebuild + install outdated foreign (AUR) packages
lar audit <pkg>       # single-package report, like inspect (no log, no exit 10)
lar rules list
lar config path
lar config set <key> <value>

lar -S <pkg>
lar -Ss <query>
lar -Syu
```

`lar -S <pkg>` is `install`, `lar -Ss <query>` is `search`, and
`lar -Syu` (also `-Suy`) is `update`: a real gated loop that re-checks
installed foreign (AUR) packages and rebuilds/installs outdated ones
through the same verdict gates as `lar install`, printing a
cached-vs-AUR line-by-line comparison first. It does **not** sync or
upgrade repository packages — run `pacman -Syu` separately for those.
It is not a yay equivalent.

`--json` and `--noconfirm` are global. With `--json`, stdout is one
JSON document per invocation and prose goes to stderr: search/info
print their JSON values, inspect/build/install/audit print one
redacted report object (excerpts/URLs redacted like human output),
`update` prints `{"results":[...],"summary":{...}}` with per-package
outcomes and redacted reports when available, `rules list` prints an
array of rule objects, and `config get` prints
`{"key":...,"value":...}` (`config set`/`path` print a small JSON ok
object). `--noconfirm` skips the build/review prompts in
build/install/update, but never bypasses a `BLOCKED` verdict without
an override. It also does **not** skip the root gate below: when the
built artifact ships setuid/setgid paths, file capabilities, or
sensitive payloads (hooks, sysusers.d, tmpfiles.d, udev/polkit rules,
sudoers.d, systemd units), install requires a fresh confirmation
naming them, even with `--noconfirm`. A clean artifact installs on
the existing confirmations with no second prompt.

There is no `--force`. Exit codes, as currently implemented:

| Command | Exit |
| --- | --- |
| `inspect` | `10` iff verdict is `BLOCKED` (unconditional; `security.block_critical` is deprecated/ignored and no longer get/set-able); other verdicts exit `0` |
| `audit` | `0` — single-package report only; `BLOCKED` does not exit `10`, and nothing is logged; with no package, nonzero exit with usage on stderr |
| `rules` | `0` for `list`; nonzero exit with usage on stderr (listing `list`) for any other action |
| `config` | `0` for `path`/`get`/`set`; nonzero exit with usage on stderr for any other action; `get`/`set security.block_critical` is rejected as reserved/non-settable (the config-file field is retained but ignored) |
| `build` / `install` | `10` = `BLOCKED` with no covering override; `11` = any prompt declined (`ANALYZED` proceed, overridden-`BLOCKED` confirm, `SUSPICIOUS` review, deps consent, labelled `NETWORKED` retry, single-install root gate); `20` = reserved for `UNKNOWN` (currently unreachable: no verdict path produces it); `0` = built/installed |
| `update` | `0` if every candidate updated or was skipped (declines at the verdict prompts count as skipped); `1` if any package failed (a `BLOCKED` without override, a deps-consent decline, or a declined `NETWORKED` retry counts as failed, as before) |

Other fetch/build/install errors exit `1`.

If you reviewed a finding and want to proceed:

```
lar override <pkg> --rule <id> --once
lar override <pkg> --rule <id> --version <v>
lar override <pkg> --rule <id> --hash <h>
```

`--hash` takes the staged-set SHA-256 LAR printed for this exact set of files (PKGBUILD + staged helpers) — copy it; it is not a sha256sum of any single file.

## How it works

Fetch PKGBUILD -> parse (no exec) -> fetch staged files -> normalize ->
behavior checks -> rules -> verdict -> optional signed reputation
check (off until `network.trust_root` is set) -> ask user ->
makepkg as your user -> inspect the built artifact(s) as your user
(file list/metadata via `pacman -Qlp`/`-Qip`, setuid/setgid modes from
`.MTREE`, capabilities from tar pax headers, embedded `.INSTALL`
SHA-256 compared against the analyzed staged `.install`) -> root
gate (mismatched or unanalyzed-new embedded scriptlet refuses install;
other findings need a fresh confirmation `--noconfirm` cannot skip)
-> pacman -U via sudo/doas.

Verdicts: `UNKNOWN`, `ANALYZED`, `SUSPICIOUS`, `BLOCKED`, `VERIFIED`.
`ANALYZED` means "nothing known-bad found", not "safe".
`VERIFIED` means "matched trusted metadata", not "guaranteed safe".
`SUSPICIOUS` means needs review (see `security.require_confirm_on_review`).
README spells verdicts uppercase; reports print them TitleCase
(`Suspicious`) and `--json` uses the same TitleCase names.
`UNKNOWN` is reserved and currently unreachable: no verdict path
produces it. A local `BLOCKED` is never cleared by the network.

## Rules

Builtin rules live in `src/rules.rs`. Examples:

- `LAR-NET-001` pipe download into shell
- `LAR-NET-002` download, chmod +x, run
- `LAR-OBF-001` decode then run
- `LAR-PRIV-001` sudo/suid/ssh meddling
- `LAR-EXFIL-001` touching `~/.ssh` etc.

`curl` alone is fine. `curl ... | bash` is not.

## Config

`~/.config/lar/config.toml`, fallback `/etc/lar/config.toml`.
Logs go to `~/.local/share/lar/security.log` (fixed fields only —
excerpts and URLs are not logged; additive hash/outcome fields may
include `input_hash`, `rules_version`, `backend`, `artifact_sha256`,
`build_outcome`, and `install_outcome`). The log is a forensic hint
only: on the direct backend, same-uid build code can write it, so
it is not tamper-evident.

Reputation checks are off until `network.trust_root` is set (with
`network.online_checks` on, the default). The default
`network.reputation_url` is an example domain, so set that too;
reputation failures stay local.

Builds run direct by default (`build.backend makepkg`). With
bubblewrap — `lar config set build.backend bwrap` **or**
`build.sandbox true`, either switch — writes outside the build
directory are blocked, but reads and the network remain available
(makepkg needs the network to fetch sources). That is containment,
not a trust boundary.

Environment:

- `LAR_STATE_DIR` — directory holding `overrides.toml`
  (default `~/.local/share/lar/`).
- `LAR_ESCALATOR` — only `/usr/bin/sudo` or `/usr/bin/doas` are
  accepted; anything else is ignored with a warning and
  auto-detection is used.
- `LAR_AUR_RPC_URL`, `LAR_AUR_CGIT_URL` — AUR endpoint overrides.
  Must be `https://`, except plaintext `http://` to loopback
  (`127.0.0.1`, `localhost`, `::1`), which warns loudly. Invalid
  values are ignored with a warning and the real AUR endpoint is used.

## Dev

```
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

Tests in `tests/` (analyzer, config, detection, overrides, reputation,
and update suites) cover legit, malicious, and evasion samples.
Legit packages using curl/git/npm must not get blocked.

## Layout

```
src/
  main.rs      cli wiring
  cli.rs       arg shapes
  lib.rs       module list
  analyzer.rs  parse -> findings -> verdict
  pkgbuild.rs  shell parse + normalize, no exec
  rules.rs     builtin rules
  security.rs  verdict/finding types
  aur.rs       rpc + pkgbuild fetch
  makepkg.rs   makepkg argv, artifact validation
  pacman.rs    pacman -U via sudo/doas, auth preflight, -Qlp/-Qip queries
  package.rs   built-artifact inspection (files, modes, caps, scriptlet)
  overrides.rs scoped rule overrides
  reputation.rs signed remote advisories (opt-in)
  sandbox.rs   bwrap argv builder
  config.rs    toml config
  logging.rs   jsonl log + redaction
  error.rs     error enum
```

## Licence

Licence metadata in `Cargo.toml` declares Apache-2.0 OR MIT, but no
`LICENSE` file ships in this repository yet — unresolved upstream;
do not redistribute until resolved.

Upstream: https://github.com/ThatByteGuy/LAR.git
