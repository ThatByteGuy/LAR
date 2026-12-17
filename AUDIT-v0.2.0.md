# LAR v0.2.0 — Audit & CachyOS Auto-Updater Readiness

Date: 2026-12-18
Scope: `/mnt/projects/Rust/LAR - PKG builder` (v0.2.0), question: **is it ready to take a spot in the CachyOS auto-updater as the AUR helper?**
Method: full test/clippy/fmt runs, live AUR smoke tests, empirical CLI probes of the exact invocations cachy-update makes, source reads of the security core (`main.rs`, `security.rs`, `rules.rs`, `cli.rs`, `config` paths), targeted verification of every finding in `AUDIT.md` (v0.1.0, 2026-12-12), and review of the CachyOS side (CachyOS/cachy-update `check_updates.sh`, `update.sh`, `config.sh`, `common.sh`; LoonixTools/cachy-auto-update).
Supersedes: nothing — `AUDIT.md` remains the historical v0.1.0 record.

## Verdict

**NO — not ready today.** The engine itself is in genuinely good shape: every Critical and High finding from the v0.1.0 audit is fixed and test-backed, 427 tests pass, clippy `-D warnings` and fmt are clean, and live `search`/`inspect` work against the real AUR. But the *integration surface* with the CachyOS auto-updater is **zero**:

1. cachy-update invokes its AUR helper as `<helper> --color never -Qua` (check) and `<helper> --color never -Sua` (upgrade). LAR fails **all** of these with clap exit 2 — empirically confirmed. cachy-update sends stderr to `/dev/null` and treats any nonzero exit as "no updates", so a half-integrated LAR would mean **silent, permanent "0 AUR updates"**.
2. cachy-update only knows `paru`, `yay`, `pikaur` — the `AURHelper` config regex and the auto-detection in `common.sh` both hardcode that list. `lar` is invisible without an upstream patch.
3. There is still **no LICENSE file** while `Cargo.toml` declares `Apache-2.0 OR MIT`. The README itself says do not redistribute until resolved. No distro repo or AUR package can ship this until it's fixed.

The gap is well-defined and closable — it is integration work (a compat CLI layer + a small upstream patch + licensing), not engine rework. See "Path to ready" below.

## Evidence base

| Check | Result |
| --- | --- |
| `cargo test --all-targets` | **exit 0** — 22 suites, 427 tests, 0 failed, 3 ignored (empirical probes). Log: `/tmp/opencode/lar-test-v020.log` |
| `cargo clippy --all-targets -- -D warnings` | clean (exit 0) |
| `cargo fmt --all -- --check` | clean (exit 0) — v0.1.0's failing fmt test is fixed |
| Live: `lar search cachy` | exit 0, real AUR RPC results |
| Live: `lar inspect archconv` | fetch → stage → parse → analyze → verdict (`Suspicious`, unpinned VCS source — sensible), staged-set hash printed, exit 0 |
| Probe: `lar --color never -Qua < /dev/null` | **exit 2** — `error: unexpected argument '--color' found` |
| Probe: `lar -Qua < /dev/null` | **exit 2** — `error: unexpected argument '-Q' found` |
| Probe: `lar -Sua < /dev/null` | **exit 2** — `error: unexpected argument '-S' found` |
| Probe: `lar --noconfirm -Syu` | **exit 2** — `yay_args()` only matches the *first* argv element, so any flag before the shorthand breaks it (cachy-update always puts flags first) |

Codebase size: ~12,900 lines in `src/` (17 modules), ~12,800 lines in `tests/` (22 files). v0.1.0 was ~1,850 + ~290.

## v0.1.0 audit findings — status

### Critical — all fixed

- **C1 (build staging only wrote PKGBUILD)** — FIXED. `AnalyzedPackage` (`main.rs:417`) carries the full staging plan: `install` scriptlet, local `source` entries staged byte-exact (F5), expected artifact stems, build deps, staged-set SHA-256. Parse-failed packages refuse to build (`staged_error`). Test-backed: `staging_plan_*`, `staging_refuses_*`, `split_child_resolves_base_then_fetches_files`, `binary_local_source_stages_as_bytes`, traversal/absolute/variable rejection.
- **C2 (`update` never updated)** — FIXED. `update_flow` (`main.rs:2152`) is a real gated batch loop: `pacman -Qm` → batched RPC (`info_many`, chunks of 50) → vercmp planning (strictly newer only) → downgrade-shaped reporting (F11) → VCS HEAD tracking (ls-remote, unchanged-skip, record-after-install, F9 built-PKGBUILD binding) → per-candidate gated build → per-package root-gate refusal for scriptlet mismatch → retained-artifact digest re-verification before install (F10 TOCTOU) → ONE batch summary confirm (root findings force a fresh confirm even with `--noconfirm`) → single sudo preflight + single `pacman -U` transaction → baselines/VCS HEADs written only for actually-installed packages → `{results, summary}` JSON → exit 1 iff any failed. Test-backed: `update_tests` (37), `batch_update_tests` (26), `twophase_tests` (9).
- **C3 (missed remote-exec patterns)** — FIXED. Every previously-missed spelling has a dedicated test in `detection_tests.rs`: `sh -c "$(curl …)"`, `bash <(curl …)`, `| python3`, download-then-exec without chmod, `c\url`, `cur""l`, `$'…'`, `${C}url`, assignment-built fetchers, redirect download+exec, absolute-shell-path and `env`-wrapped pipes, stderr pipes. Plus false-positive guards (`redirect_download_read_not_executed_is_not_blocked`, `many_shell_c_tokens_stay_clean`, comment/pipe masking tests). 57 detection tests + 70 coverage tests.

### High — all fixed

- **H1 (duplicate blocked rule IDs)** — FIXED. `blocked_rule_ids` dedupes; `plan_blocked_overrides` is a pure planning step (`security.rs:113-187`).
- **H2 (declined confirm burned a `--once`)** — FIXED. `BlockedOverridePlan::to_consume(confirmed)` consumes only on proceed; a covering version/hash override preserves the once override.
- **H3 (`reputation_consulted` lost after merge)** — FIXED. Set after `decide` at `reputation.rs:325,348,372`.
- **H4 (reputation not bound to version/hash)** — FIXED. `check_binding` (`reputation.rs:233-256`) rejects package/version mismatch ("response is for another version"); `known_good_hash` mismatch is explicitly handled and documented (verdict still applies, mismatch surfaced). Percent-encoded query params. Test-backed: `reputation_lifecycle_tests` (20).
- **H5 (`sudo -n`)** — FIXED. Explicit `sudo -v` preflight, never `-n`; doas prompts natively; basename matching (F13); non-tty failure is a named preflight error. Tests: `sudo_prompts_explicitly_and_never_uses_dash_n`, `doas_installs_without_auth_step_or_dash_n`, `escalator_allowlist_and_basename_sudo_matching`.
- **H6 (only `.zst` collected)** — FIXED. `makepkg --packagelist` parsing (`PACKAGELIST_ARGS`), PKGEXT-aware artifact classification, debug-package filtering, planted/escaping path refusal. Tests: `parse_packagelist_filters_debug_and_joins_relative`, `artifact_filter_keeps_xz_and_split_drops_debug`, `validate_artifacts_*`.

### Medium — fixed or addressed, except M12

- **M1 (UTF-8 truncate panic)** — FIXED. `truncate` walks back to a char boundary (`analyzer.rs:1185-1192`).
- **M2 (malformed config silently defaulted/overwritten)** — FIXED. `load_config_strict` refuses builds on bad config; `load_config_for_write` refuses to overwrite; readonly fallback warns loudly for info commands only.
- **M3 (get/set key mismatch)** — FIXED. Single `Config::settable_keys()` source (`config.rs:555`).
- **M4 (dead config keys)** — MOSTLY FIXED. `require_confirm_on_review` is wired (effective-check at `config.rs:91`, typed-yes downgrade warning); `network.timeout_secs` is honored (`*_timeout` call sites); `ui.theme` is deliberately off the settable surface (file-compat field only). TUI still doesn't exist — README is honest about it.
- **M5 (unreachable `Unknown`)** — ADDRESSED BY DESIGN. Reserved for wire compat, documented R3/D7, `decide` never yields it, exit 20 branch kept as fail-closed placeholder (`security.rs:4-12`).
- **M6 (positional "diff")** — FIXED. Whole-tree staged diff with real hunks, binary labelling, cap + truncation note, baseline round-trip. 12 diff tests.
- **M7 (string-inequality versions)** — FIXED. Real `vercmp` (`aur.rs:1144`) with epoch/pkgrel semantics; tests pin it against the system `vercmp` on segment rules, plus downgrade/epoch/pkgrel cases.
- **M8 (`rules <anything>` silent success)** — FIXED. Unknown actions bail with usage.
- **M9 (inspect/build exit divergence)** — FIXED. `inspect` exits 10 on BLOCKED unconditionally; `block_critical` deprecated/ignored; `audit` is the documented report-only path.
- **M10 (artifact "peek" inspected nothing)** — FIXED. Real inspection: `pacman -Qlp`/`-Qip` file lists/metadata, setuid/setgid from `.MTREE`, file capabilities from tar pax headers, embedded `.INSTALL` SHA-256 vs analyzed staged `.install`, root gate with scriptlet-mismatch refusal. `package.rs` is 1,213 lines with 720 lines of tests.
- **M11 (broad false positives)** — MOSTLY FIXED. Command-position detection model, comment/quote awareness, and an explicit false-positive guard suite. Residual heuristic risk is inherent; the guard tests are the right mechanism.
- **M12 (regex/composite rule engine advertised, not implemented)** — **NOT FIXED**. `MatchKind::Regex`/`Composite` and `Rule::{kind, weight, latch_block}` remain dead metadata (no constructions/consumers outside `rules.rs`). Low impact, but the rule format still promises a capability it lacks.

### Low — mostly fixed

Fixed: cache-path sanitization (`cache_file_name_cannot_escape_cache_dir`), log rotation (`rotate_if_oversized` + lock), build/install outcome logging (`log_pending`, F-fields), single JSON document for `--json update` (F6 error shape included), `audit` without a package now bails with usage, update's double-fetch eliminated (single `resolve_and_analyze` choke point), fmt failure.
**Not fixed:** `reputation::sign()`/`pubkey_of()` still `pub` in the release binary (test/harness utilities); `cargo deny` still absent from CI despite `deny.toml`; `docs/superpowers/` still an empty dir; **LICENSE file still missing (blocker)**.

## The CachyOS integration contract (what "ready" actually means)

### CachyOS/cachy-update (official; the "AUR helper" slot)

Facts from source (`src/lib/check_updates.sh`, `update.sh`, `config.sh`, `common.sh`):

- Helper selection: `AURHelper` config must match `(paru|yay|pikaur)` — **`lar` fails the regex and AUR support stays off**. Auto-detection (`check_aur_helper`) only probes `command -v paru/yay/pikaur`.
- Check (timer-driven, boot + daily by default): `"${aur_helper}" --color never "${devel_flag[@]}" -Qua < /dev/null 2> /dev/null`, wrapped in `timeout ${update_check_timeout}` (default 30s). stdout is parsed as `name old -> new` lines (or names only under `NoVersion`); lines ending `[ignored]` are filtered; exit 124 = timeout warning; **any other nonzero exit = silently treated as no AUR updates** (stderr discarded).
- Apply (interactive, in a terminal launched from the tray): `"${aur_helper}" --color never "${devel_flag[@]}" -Sua`. Nonzero exit = "error during update process" warning, flow continues.
- Elevation for repo packages is cachy-update's own (`su_cmd`: sudo/sudo-rs/doas/run0); the AUR helper does its own elevation.
- cachy-update is GPL-3.0, has a bats test suite (`test/case`), and is packaged in the CachyOS repos — an upstream patch adding `lar` is a realistic, small ask (config regex + detection + docs + a test case).

LAR today vs that contract:

| Requirement | LAR v0.2.0 | Gap |
| --- | --- | --- |
| `--color never` accepted | clap rejects (`--color` unknown) | add/tolerate the flag |
| `-Qua` → stdout `name old -> new`, exit 0, non-interactive, < 30s | exit 2, no such mode | **new query-only mode**: `pacman -Qm` + batched RPC + `vercmp` planning (the first half of `update_flow`, nothing else — no fetch/stage/analyze/build/prompts) |
| `-Sua` → gated AUR upgrade | exit 2 (`-Syu`/`-Suy` are mapped, `-Sua` is not) | map `-Sua` (and friends) to `update` |
| Flags before the shorthand (`--color never -Sua`) | `yay_args()` matches only argv[0] | scan argv properly |
| Extra standard flags (`devel_flag` array) tolerated | unknown | pin the accepted contract, ignore unknown yay-standard flags or fail loudly — decide and document |
| Binary name recognized | `lar` ∉ (paru\|yay\|pikaur) | upstream cachy-update patch |

### CachyOS auto-update semantics vs LAR's gates

- cachy-update's *check* phase never installs — interactivity at apply time is fine (terminal context), so LAR's prompts and sudo preflight are acceptable **there**.
- LAR's `confirm()` fails closed on EOF (`</dev/null` → decline): correct safety posture, but it means any unattended path (LoonixTools/cachy-auto-update — "no password prompt", weekly background runs) will decline at prompts rather than hang. With `--noconfirm`: clean packages install unattended; packages with root-gate findings (setuid/setgid/caps/hooks/sysusers.d/tmpfiles.d/udev/polkit/sudoers.d/systemd units) **refuse and retain artifacts** even with `--noconfirm`; scriptlet-mismatch packages are refused outright. An unattended integrator must consume the `{results, summary}` JSON and surface "deferred/failed" packages — that contract exists and is tested, but is undocumented for this use case.
- Unattended elevation: `sudo -v` preflight needs a tty or a cached/NOPASSWD timestamp; running as root works but is untested. cachy-auto-update-style integrations need a documented policy (run-as-root or NOPASSWD for the `pacman -U` step only).
- `LAR_ESCALATOR` accepts only `/usr/bin/sudo`/`/usr/bin/doas`; cachy-update also supports sudo-rs/run0 for its own steps. Note, not blocker (sudo is present on CachyOS).

### Packaging & legal

- No `LICENSE` file (declared `Apache-2.0 OR MIT`, unresolved — README says do not redistribute). **Hard blocker** for CachyOS repo / AUR.
- No `PKGBUILD`/`.SRCINFO` for LAR itself. Dogfooding path: publish `lar` to AUR, then optionally the CachyOS repos.
- CI runs fmt/clippy/test; `cargo deny` exists as config but isn't wired in (minor).

## Path to ready (ordered)

1. **Resolve the license** — pick one, ship the `LICENSE` file, align `Cargo.toml`. Nothing else matters until this exists.
2. **Compat CLI layer in `lar`** (the actual "helper contract"):
   - `-Qua` (and `-Qu`/`-Su`/`-Sua` as decided): query mode printing `name old -> new` on stdout, exit 0 even when updates exist, exit nonzero only on infrastructure failure; reuse `installed_foreign_packages` + `info_many_timeout` + `plan_updates`/`downgrade_shaped`; must stay well under 30s and never prompt.
   - `-Sua` → existing `update` flow; `--color <auto|always|never>` accepted and ignored (or honored for output); argv scanning that doesn't depend on flag position.
   - Contract tests replicating cachy-update's exact invocations (including `< /dev/null` and the `[ignored]`-free stdout discipline).
3. **Upstream patch to CachyOS/cachy-update**: add `lar` to the `AURHelper` regex + `check_aur_helper` detection + README/man optional-deps + one bats case. Small PR; offer it upstream rather than forking.
4. **Unattended policy doc + JSON outcome guidance** for cachy-auto-update-style consumers: what `--noconfirm` does/doesn't skip, root-gate deferral semantics, artifact-retention cleanup, sudo/root requirements.
5. **Package `lar`** (PKGBUILD → AUR), then propose to CachyOS.
6. **Real-machine integration test** on CachyOS: tray check counts with `AURHelper=lar`, `-Qua` parse, interactive `-Sua` gated run, then an unattended VM run.
7. Residual engine debt (non-blocking): implement or drop `MatchKind::Regex`/`Composite` + dead rule metadata (M12), gate `sign()`/`pubkey_of()` out of release binaries, wire `cargo deny` into CI.

## Risk if forced in as-is

- **Silent no-op**: every cachy-update invocation of LAR exits 2, stderr is discarded, and the updater reports "no AUR updates" forever. The worst possible failure mode for an updater — quiet, and looks healthy.
- **Legal**: no license = no packaging, full stop.
- **Unattended contexts**: prompts fail closed (safe) but installs silently defer without documented semantics (confusing), and sudo/tty assumptions are untested outside an interactive terminal.

## Bottom line

The security engine went from "MVP with critical holes" (v0.1.0) to "solid, test-backed, fail-closed" (v0.2.0) — C1/C2/C3 and H1–H6 are genuinely fixed, and the batch update flow with TOCTOU re-verification and single-transaction install is better than what yay/paru do. But a spot in the CachyOS auto-updater is won or lost at the *contract* layer, and that layer does not exist yet: no `-Qua`/`-Sua`/`--color` support, no name recognition upstream, no license. Roughly: one license decision, one compat CLI milestone (query mode + shorthand mapping + contract tests), one small upstream PR, one PKGBUILD. Do those and the answer flips to yes.