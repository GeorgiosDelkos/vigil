# Vigil without the app: the CLI edition

Agreed with the owner on 2026-12-16. Some users want Vigil without the menu-bar app: a
command-line tool they read themselves, or point a coding agent at. Everything below the
interface stays the same: `vigil-core`, the data folder, the files, the safety model.

The `vigil` CLI already covers most of the app (sweep, findings, report, review, apply, fix,
fix all, dismiss, fixed, usage). This edition is that CLI, installable on its own, with the
few things only the app does today, a presentation people enjoy reading, output agents can
rely on, and tests that prove it leaves the user's files alone.

## Decisions

| Area | Decision |
|---|---|
| Codebase | No new one. `crates/cli` is the headless edition; anything both need moves into the core |
| Install | A signed, notarized universal `vigil` binary on each GitHub Release, and a Homebrew tap; brew updates it, so the CLI has no updater |
| Presentation | Styled output first (colour, severity, layout, a detail view, the report in the terminal), then an interactive full-screen `vigil browse` |
| Agents | Every command has `--json` with a `schema_version`; exit codes are a documented contract; nothing waits for input when stdin is not a terminal; `vigil agent-guide` prints how to drive Vigil |
| Unattended fixes | `--yes` on `fix`, `fix all` and `apply` is refused unless `config.toml` opts in (`[unattended] fixes = true`, optionally limited to some targets). Without it an agent can sweep, review, show and dismiss; a person confirms fixes in a terminal |
| Schedule | A launchd LaunchAgent that runs `vigil sweep --due`, installed by `vigil schedule install` |
| Out of scope | Linux. The core depends on macOS (Keychain, property lists, Security.framework TLS, the Mac inventory) |

## Presentation

Plain text stays the output when stdout is not a terminal, with `NO_COLOR`, or with `--json`;
styling is only for a person at a terminal. Every string that came from an advisory, an agent,
a repository or a server goes through `terminal_safe` before any styling is added around it, so
untrusted text can never carry its own escape sequences (colours, OSC 8 links, OSC 52
clipboard writes, cursor moves).

1. **Styled commands.** `vigil findings` as the popover's main view: what needs you, each
   target with its open findings by severity, exploited ones first, fixes to confirm. `vigil
   status` as a one-screen summary. Severity colours match the app's.
2. **Detail view.** `vigil show <key>`: what is affected, where it was found, why it matters,
   the evidence, the advisories with links, and the fix with its exact commands; the same
   fields as the popover's details and the HTML report.
3. **Report in the terminal.** `vigil report --terminal` (paged through `$PAGER` when it is
   longer than the screen) with what `report.html` holds; `vigil report` keeps writing the
   HTML page.
4. **`vigil browse`.** A full-screen view (ratatui and crossterm, in the CLI crate only):
   targets, findings, details and the fix, with keys to dismiss, mark fixed, and start a fix
   that still asks to confirm. It lays out what the core works out, as the popover does.

## Safety tests

What we must prove: the CLI changes nothing outside its data folder, except where a confirmed
fix runs, and untrusted text cannot act on the terminal.

- **Files outside the data folder are untouched.** An integration harness gives each test a
  fake home holding canary files (a project folder with lockfiles, `~/.ssh`, dotfiles, a
  symlink into the data folder) and records every file's content hash, mode and mtime. It runs
  each command that does not fix anything (`init`, `config`, `inventory`, `sweep` with the
  fake agent, `findings`, `show`, `status`, `report`, `review`, `dismiss`, `fixed`,
  `undismiss`, `usage`) and asserts that nothing outside the data folder changed and nothing
  new appeared.
- **Enforced by the OS too.** The same commands run in CI under a macOS sandbox profile
  (`sandbox-exec`) that denies writes outside the data folder and the temporary folder, so a
  stray write fails the test even where the snapshot would miss it.
- **No following links.** A data folder whose `report.html`, `sweeps/` or `state/` entries are
  symlinks to files outside it: the command refuses or replaces the link, and the target file
  is unchanged.
- **Fixes need a person.** `--yes` without the opt-in is refused before anything runs; with
  stdin not a terminal and no `--yes`, the command refuses instead of waiting; with the opt-in
  limited to some targets, others are refused.
- **Terminal injection.** Findings, advisories and agent output holding escape sequences
  render inert in every view (styled, `show`, terminal report, `browse`), checked by unit
  tests and a proptest over arbitrary strings.
- **The agent run stays restricted.** The existing fake-agent tests of flags and the
  environment run for sweeps and reviews started from the CLI, `sweep --due` included.
- **The schedule.** `schedule install` writes only its LaunchAgent property list, and
  `uninstall` removes only that file.

## Pull requests, in order

All eleven are merged: #139 to #149, with the remaining safety tests in a twelfth.

1. **Release the CLI.** `release.yml` builds, signs and notarizes the universal binary
   and attaches `vigil-<version>-macos-universal.tar.gz` with its SHA-256; a Homebrew tap; a
   "CLI only" install section in the README.
2. **The file-safety harness.** The canary home, the snapshot check and the `sandbox-exec`
   run over today's commands, before the CLI grows, so every later pull request is held to it.
3. **Agent contract.** `--json` on every command with `schema_version`, the exit codes,
   refusing to wait without a terminal, `vigil status`.
4. **Unattended-fix opt-in.** `[unattended]` in the config and its tests.
5. **Styled output and `vigil show`.** Colour and layout for findings, status, review, apply
   and fix, the detail view, and the injection tests.
6. **Report in the terminal.** `vigil report --terminal`.
7. **Schedule into the core.** Due targets and the alert and plan notification text move out
   of `app/src-tauri/src/runner.rs`; the app's behaviour does not change.
8. **Headless schedule.** `vigil sweep --due`, `vigil schedule install|uninstall`, and the
   notifications through `osascript`.
9. **Settings from the CLI.** `vigil set` and `vigil target add|remove` through the core's
   `toml_edit` settings code.
10. **Agent guide.** `vigil agent-guide`, also attached to each release.
11. **`vigil browse`.**

A CI check fails if Tauri enters the CLI's dependency tree.
