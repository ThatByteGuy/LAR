# Registering `lar` as a cachy-update AUR helper

CachyOS [cachy-update](https://github.com/CachyOS/cachy-update)
(currently accepts only `paru`, `yay`, `pikaur`) is the auto-updater
this helper targets. LAR implements its AUR-helper contract verbatim
(see the README section *As an auto-updater's AUR helper*), so the
only thing missing is registration upstream: two one-line hunks.

## What LAR already satisfies (no upstream work needed)

- Check: `lar --color never --devel -Qua` (with stdin `/dev/null`,
  inside your `timeout ${update_check_timeout}`) prints one
  `name old -> new` line per outdated foreign package on stdout,
  every diagnostic on stderr, and exits `0` whether or not updates
  exist. Nonzero exits happen only on infrastructure failure
  (`pacman -Qm` failing, AUR RPC failing).
- Apply: `lar --color never --devel -Sua` runs the gated update flow
  (per-package verdict gates, one summary confirm, one
  `pacman -U`). Prompts fail closed without a terminal; `--noconfirm`
  never bypasses the root gate.
- `--color` and `--devel` are accepted (and ignored — LAR prints
  plain text, and update planning gates on AUR versions), so the
  verbatim invocations above work as-is.
- Contract tests pinning these exact invocations live in
  `tests/aur_helper_contract_tests.rs`.

## The patch

### 1. `src/lib/config.sh` — accept `lar` in the `AURHelper` option

```diff
@@ Check the "AURHelper" option in arch-update.conf
-	aur_helper=$(grep -E '^[[:space:]]*AURHelper[[:space:]]*=[[:space:]]*(paru|yay|pikaur)[[:space:]]*$' "${config_file}" 2> /dev/null | awk -F '=' '{print $2}' | tr -d '[:space:]')
+	aur_helper=$(grep -E '^[[:space:]]*AURHelper[[:space:]]*=[[:space:]]*(paru|yay|pikaur|lar)[[:space:]]*$' "${config_file}" 2> /dev/null | awk -F '=' '{print $2}' | tr -d '[:space:]')
```

### 2. `src/lib/common.sh` — auto-detect `lar` (after the existing three, so paru/yay/pikaur keep detection priority)

```diff
@@ check_aur_helper()
 			elif command -v pikaur > /dev/null; then
 				# shellcheck disable=SC2034
 				aur_helper="pikaur"
+			elif command -v lar > /dev/null; then
+				# shellcheck disable=SC2034
+				aur_helper="lar"
 			fi
```

Optionally: if the default config template or man page enumerates the
supported `AURHelper` values, add `lar` there too.

## PR draft

> **Title:** Add `lar` as a supported AUR helper
>
> `lar` is a security-first AUR helper (Apache-2.0,
> https://github.com/ThatByteGuy/LAR) that implements the AUR-helper
> contract cachy-update already drives: `--color never --devel -Qua`
> for the check (stdout `name old -> new`, exit 0 with or without
> updates, diagnostics on stderr only) and `-Sua` for the apply phase
> (gated builds, single `pacman -U` transaction, prompts fail closed
> without a terminal).
>
> This two-line change accepts `lar` in the `AURHelper` config regex
> and adds it to auto-detection (after paru/yay/pikaur, so existing
> setups keep their current helper). No other behavior changes.
>
> Happy to add a bats case under `test/case` if maintainers want one;
> the helper side ships contract tests pinning these exact
> invocations.

## Notes for reviewers (and for us)

- Detection priority: `lar` is appended last, so a system with any of
  paru/yay/pikaur installed keeps its current helper even if `lar` is
  also installed. Users opt in via `AURHelper=lar` or by having only
  `lar` installed.
- `--devel`: cachy-update passes `--devel` when devel support is
  enabled. LAR accepts it without behavior change (documented in its
  README and `--help`); VCS-package updates in LAR are gated on AUR
  version movement, with HEAD tracking as a skip mechanism. If devel
  semantics ever matter here, that is a feature discussion on the LAR
  side, not a cachy-update change.
- Timeout: the LAR check is one batched AUR RPC request per 50
  foreign packages (default 10s per request) plus an instant
  `pacman -Qm`; typical foreign lists answer in ~1-2s, well inside
  the default 30s `update_check_timeout`.