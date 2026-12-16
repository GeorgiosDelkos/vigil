<div align="center">

<img src="docs/images/logo.png" width="112" alt="Vigil's mark: a vortex of light streaks on three arms">

# Vigil

**Know which new vulnerabilities affect your Mac, your repositories and your servers,
and fix them with one confirmed click.**

[![test](https://github.com/GeorgiosDelkos/vigil/actions/workflows/test.yml/badge.svg)](https://github.com/GeorgiosDelkos/vigil/actions/workflows/test.yml) [![check](https://github.com/GeorgiosDelkos/vigil/actions/workflows/check.yml/badge.svg)](https://github.com/GeorgiosDelkos/vigil/actions/workflows/check.yml) [![app](https://github.com/GeorgiosDelkos/vigil/actions/workflows/app.yml/badge.svg)](https://github.com/GeorgiosDelkos/vigil/actions/workflows/app.yml) ![macOS](https://img.shields.io/badge/platform-macOS-1f2430) ![Rust](https://img.shields.io/badge/Rust-1.99-1f2430?logo=rust) ![Tauri](https://img.shields.io/badge/Tauri-2-1f2430?logo=tauri) [![License: MIT](https://img.shields.io/badge/license-MIT-1f2430)](LICENSE)

</div>

<p align="center">
  <img src="docs/images/hero.png" alt="Vigil's popover: five findings that need attention across four targets, the confirmation of a server's Fix all, and that Fix all running" width="100%">
</p>

New CVEs land every day, in every stack you run. Vigil is a macOS menu-bar app that pulls the
newest advisories, works out which of them could touch the software you actually have
installed, and asks a coding agent of your choice (Claude Code, Grok, Codex, Gemini or
opencode) to judge whether each one really affects you. What does shows up in the menu bar
with its severity, an explanation and an exact fix. You approve a fix, and the agent applies it.

It sweeps three kinds of target in one pass:

| Target | What Vigil reads |
|---|---|
| **This Mac** | macOS, Homebrew formulae and casks, Rust, Node.js and Python toolchains, global npm, cargo, uv and pipx packages, and the lockfiles (`Cargo.lock`, `package-lock.json`, `npm-shrinkwrap.json`, `uv.lock`, `poetry.lock`) in the project folders you choose; System Integrity Protection, Gatekeeper, FileVault and the firewall; and every launch agent and daemon with the code signature of what it runs |
| **GitHub repositories** | The dependency graph, Dependabot, code scanning and secret scanning alerts, Actions workflows, and security settings such as branch protection |
| **Servers** | OS packages (Debian, Ubuntu and Alpine are matched to advisories; RPM packages are listed for the agent), the kernel, listening sockets, Docker containers and images, and lockfiles, read over SSH by a fixed read-only script |

## Contents

- [Highlights](#highlights)
- [Screenshots](#screenshots)
- [How a sweep works](#how-a-sweep-works)
- [Review and plan](#review-and-plan)
- [Safety model](#safety-model)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Command line](#command-line)
- [Advisory sources](#advisory-sources)
- [Supported agents](#supported-agents)
- [Project layout](#project-layout)
- [Development](#development)
- [Status](#status)
- [License](#license)

## Highlights

- **Only what applies to you.** The app narrows the advisory feeds to the packages and
  products in your inventory, then drops CVEs whose CPE ranges cannot cover the versions you
  have. On one Mac that took the agent's input from 10,304 advisories to 267.
- **An agent's judgement, with the evidence.** Each finding says what is affected, where it
  was found, why it matters and how to fix it, with the exact commands.
- **Exploited first.** Advisories in CISA's Known Exploited Vulnerabilities catalog are
  flagged and always kept, and the popover ranks them above everything else.
- **Fixes you approve.** Nothing changes until you confirm a fix. A dependency fix in a
  repository is made on a branch and opened as a pull request. When no released version
  fixes a finding yet, it says "No fix released yet" with what to do until then, and advice
  with nothing to run says "Manual fix"; neither offers a Fix that would change nothing.
- **A fix is checked by the next sweep.** A fix the agent reports done shows green, as
  "Fixed · the next sweep confirms it", and leaves the open counts; until a sweep confirms it,
  Vigil says "1 fix to confirm" rather than all clear. One that opened a pull request stays
  open as "Pull request open". A later sweep that no longer finds the problem confirms the
  fix; one that still finds it marks it "Still found after a fix" and counts it as open. Fixed
  something yourself, such as an app updated from its own menu? "I fixed it" marks the item,
  every advisory of it, and the next sweep checks it the same way.
- **A plan instead of a click per fix.** After a scheduled sweep, the agent reviews what is
  open a second time, reading the advisories itself, and plans what to fix, what to dismiss
  and what to leave for you, each with a reason. The main view says "Plan ready"; the plan
  shows every fix's exact commands, you untick what you want to keep out, and one button
  applies the rest. Closing its results sweeps the fixed targets to confirm the fixes. The
  review only reads, like a sweep; `review = false` under `[schedule]` turns it off.
- **Quiet until it matters.** The menu-bar icon turns red for an open critical finding,
  orange for a high one, and stays green otherwise, and a notification arrives only for new critical or high findings and issues.
- **Files you own.** Configuration, reports, dismissals and fix history are plain TOML, JSON
  and Markdown in your Library folder. The menu-bar app and the CLI share them.

## Screenshots

All screenshots use example data: well-known CVEs with their real affected versions, on
example targets.

<table>
  <tr>
    <td width="33%" align="center"><img src="docs/images/findings.png" alt="The main view: five findings need you, one exploited in the wild, each target with its open findings by severity, and the startup disk's free space"><br><sub><b>At a glance.</b> What needs you, each target by severity, and free disk space.</sub></td>
    <td width="33%" align="center"><img src="docs/images/targets.png" alt="A server's screen: its open findings with their fixes, and a Fix all button"><br><sub><b>A target.</b> Its findings and fixes, with Fix all when Vigil can run two or more of them.</sub></td>
    <td width="33%" align="center"><img src="docs/images/detail.png" alt="The details of a finding with its explanation and fix commands"><br><sub><b>Details.</b> The agent's explanation and the exact fix.</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/images/confirm.png" alt="The confirmation before a fix runs"><br><sub><b>Confirm.</b> Where the fix runs, with which agent, and what it runs.</sub></td>
    <td align="center"><img src="docs/images/fixing.png" alt="A fix in progress: its steps, a spinner on the running one, and the agent's latest output"><br><sub><b>Fixing.</b> Each step, with the agent's latest output.</sub></td>
    <td align="center"><img src="docs/images/sweeping.png" alt="A sweep in progress: the percentage in the centre, one progress bar and a row per target"><br><sub><b>Sweeping.</b> Progress across targets, cancellable at any time.</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/images/fixed.png" alt="The Fixed list: a reported fix in green that the next sweep confirms, then fixes a later sweep confirmed"><br><sub><b>Fixed.</b> Reported fixes in green, and fixes a later sweep confirmed in the last 30 days.</sub></td>
    <td align="center"><img src="docs/images/clear.png" alt="The main view when all is clear: nothing open after the last sweep"><br><sub><b>All clear.</b> Nothing open after the last sweep.</sub></td>
    <td align="center"><img src="docs/images/settings.png" alt="The settings view"><br><sub><b>Settings.</b> Agent, schedule, targets and NVD key.</sub></td>
  </tr>
</table>

The menu-bar icon is the vortex in brief, three streaks on each arm, and its colours carry the state:

<p align="center">
  <img src="docs/images/tray-states.png" alt="The five menu-bar icon states on a dark and a light menu bar: critical open, high open, no critical or high open, sweeping or fixing, and failed" width="100%">
</p>

A left click opens the popover; a right click offers Quit Vigil.

## How a sweep works

```mermaid
flowchart LR
    A[Advisory feeds<br>OSV, NVD, CISA KEV] --> C
    B[Inventory<br>Mac, GitHub, servers] --> C
    C[Pre-filter<br>names, products,<br>version ranges] --> D[Bundle<br>inventory and<br>advisories as files]
    D --> E[Coding agent<br>restricted, read-only]
    E --> F[findings.json<br>validated]
    F --> G[Report<br>dismissals, changes,<br>notifications]
```

Targets are swept one after another, each in its own folder under `sweeps/<time>/`:

1. **Feeds.** OSV records and NVD CVEs are cached locally: OSV records are fetched again only
   when they change, and NVD is asked only for what changed since the last fetch. The CISA KEV
   catalog (about 2 MB) is downloaded on every sweep.
2. **Inventory.** The app collects what is installed. For a repository it reads the GitHub
   API with your `gh` login; for a server it runs a fixed script over SSH.
3. **Bundle.** The inventory, the advisories that could apply, the findings schema and the
   prompt are written as files for the agent to read.
4. **Verdict.** The agent reads the bundle and writes `findings.json`. The app validates it
   strictly and gives the agent one retry with the error if it is malformed.
5. **Report.** Findings get stable keys, dismissals are applied, the result is compared with
   the target's last sweep, and a JSON and Markdown report is written, the Markdown one with
   the agent's evidence for each finding. New critical and high findings raise a
   notification.

## Review and plan

```mermaid
flowchart LR
    A[Sweep<br>reports] --> B[Review<br>restricted, read-only]
    B --> C[plan.json<br>validated]
    C --> D[Plan screen<br>untick, see commands]
    D -->|one approval| E[Dismissals<br>and fixes]
    E --> F[Sweep of the<br>fixed targets]
```

After a scheduled sweep, a second agent run reviews every open item on every target at once:

1. **Items.** Vigil lists what the popover shows as open: a component with its findings, or an
   issue. Fixes reported done or waiting in a pull request are left out. With nothing open,
   no agent runs.
2. **Decisions.** The agent reads the sweep's evidence and each target's bundle, checks the
   advisories itself, and decides per item: `fix` (only where there is a fix to run),
   `dismiss` (it does not apply, or the risk is small) or `leave` for you, each with a
   one-line reason. Vigil validates the answer as strictly as a sweep's, with one retry, and
   keeps it as the plan.
3. **Approval.** The plan screen shows every fix the plan would run, with its destination,
   agent and exact commands, as Fix and Fix all show them, and every dismissal with its
   reason. Untick anything to keep it out; one button applies the rest.
4. **Applying.** Dismissals first, then the fixes: one Fix all per Mac or server of only the
   plan's items, and one pull request per repository fix. A plan is applied once, and a plan
   that a newer sweep overtook is refused whole, so run the review again.
5. **Confirming.** Closing the results sweeps the targets that were fixed.

The review runs as restricted as a sweep and changes nothing. Nothing in a plan runs until
you approve it. `vigil review` and `vigil apply` do the same from the command line, and
`review = false` under `[schedule]` stops the review after scheduled sweeps.

## Safety model

Advisory text, repository files and server output are all untrusted input, and a coding agent
acts on what it reads. Vigil is built around that.

| | Sweeps and reviews | Fixes |
|---|---|---|
| **Agent permissions** | Restricted through each agent's own controls (see [Supported agents](#supported-agents)): reading is allowed except credential files (Codex cannot deny them, but has no network), writing is limited to the bundle folder, and there is no shell (Codex: only inside its sandbox), web, MCP or subagent tool | Full access, and only after you confirm that specific fix |
| **Network** | No path out of the sweep run itself, apart from its own model provider. What the agent writes in `findings.json` is shown to you, and reaches a fix run only after you confirm that fix | As the agent needs |
| **Your agent settings** | Not applied where they could grant more: Claude Code loads none of your settings files, Codex not your `config.toml`, opencode not your plugins, Grok not Claude Code's or Cursor's hooks, MCP servers and skills, Gemini CLI no extensions | Applied |
| **Environment** | Only what a login needs and the agent's own variables (`ANTHROPIC_*` for Claude Code, `OPENAI_*` for Codex, ...); an SSH agent socket or another provider's token is removed | Inherited |
| **What the agent is given** | The bundle the app collected. The app, not the agent, reads GitHub and your servers | The confirmed fix, not the sweep's evidence, which came from untrusted text |
| **Where it is told to act** | Its bundle folder | This Mac; for a repository, a clone, a branch and a pull request; for a server, one SSH host |

The fix rules in the last row are instructions in the fix prompt, which the agent runs with
full access. The app checks what it can around them:

- **What you confirm is what runs.** The confirmation shows where the fix runs, the agent and
  its model, the fix's summary, steps and exact commands, and says when your own edited fix prompt is used.
  The app runs the plan it showed: a change to `config.toml` or the prompt after the question
  changes nothing that runs. A fix prompt without its "Where to work" rules (`{{access}}`) is
  refused.
- **Repository fixes stay in their repository.** A fix whose `gh`, `git`, `curl` or `wget`
  commands may reach another repository is refused before you are asked: another
  `owner/name` in a GitHub address, a `gh` call without `--repo <this repository>`, a `gh api`
  path outside `repos/<this repository>`, a `gh` subcommand a fix does not need, a `cd` or
  `git -C` out of the clone, a `GH_*`, `GITHUB_*` or `GIT_*` variable, a shell, or anything
  the shell would expand first (`$`, backquotes, globs). This is a check of what you read,
  not a sandbox: the agent still has full access. The agent runs with git hooks and npm, pnpm
  and Yarn lifecycle scripts off, and is told that files in the clone such as `CLAUDE.md` or
  `AGENTS.md` are data. Each run
  makes its own branch, `vigil/fix-<key>-<time>`. Afterwards the app asks GitHub: the default
  branch must be the same branch, with the head it had before the run, and the pull request
  the agent names must be open from the run's branch into it, in the same repository; a change
  to files reported done needs that pull request. Otherwise the outcome is recorded as
  unknown, with why. Pushes to other branches and tags are not checked.
- **A plan is approved, never run on its own.** A review is restricted like a sweep, but it
  reads the same untrusted text, so a poisoned advisory could steer it to dismiss a real
  finding. That is why approving a plan shows each dismissal with its reason, why any item can
  be unticked, and why `vigil undismiss` brings one back. The fixes in a plan get the same
  checks and the same full access as a fix you start yourself.
- **Server fixes read the server.** A server fix runs the full-access agent on this Mac, and
  the agent reads what the server prints. A compromised server could try to steer it, so the
  confirmation says so; confirm only fixes you would run yourself.
- **Nothing kept that is not needed.** Every run is recorded in the fix history. Once it is,
  its working folder, the clone of a repository included, is deleted; the app keeps the end of
  the agent's log in memory for the results view, and the CLI prints it when a fix did not
  finish.

More of the design:

- **Checked before you are asked.** Before the confirmation, the app checks that the finding
  is still in the target's newest report, is not dismissed, and still passes the sweep's text
  checks, and that the target is still configured. A finding key that two targets' reports
  share is refused rather than guessed.
- **Read-only server collection.** The server script never uses `sudo`. SSH runs in batch
  mode with strict host key checking, and with agent, port, tunnel and credential forwarding
  off. These options are given on ssh's command line, so they override `~/.ssh/config` for
  the server itself but not for `ProxyJump` hops, which ssh configures from `~/.ssh/config`
  only. Give each jump host `BatchMode yes` and `StrictHostKeyChecking yes` there.
- **Stopping cleanly.** Cancelling a sweep or quitting the app stops the agent and every
  process it started, and removes the unfinished target's folder. A fix has no Cancel, since
  stopping halfway could leave a change half made; quitting during one stops it and records
  its outcome as unknown.
- **Secrets stay put.** The NVD API key is stored only in the macOS Keychain.
- **Verified updates.** An update installs only when its signature verifies with the public
  key built into the app and names the version offered, and only when you click Restart to
  update. The popover's web view cannot check for, download or install updates itself.
- **Escaped output.** Agent text is escaped in reports, so it cannot forge Markdown or send
  terminal escape sequences.

## Getting started

### Install

Download the `.dmg` from the [latest release](https://github.com/GeorgiosDelkos/vigil/releases/latest),
open it and drag Vigil to Applications. The app is signed with a Developer ID and notarized by
Apple, so it opens normally, and it runs on Apple Silicon and Intel Macs.

An installed Vigil updates itself. It checks GitHub for a new release when it starts and every 12
hours, downloads it in the background and checks its signature against the key built into the
app. Then the popover shows **Update ready** and one notification says so; the update installs
when you click **Restart to update**, never during a sweep or fix. Settings shows the version and
when Vigil last checked.

To build it yourself instead, read on. The binary built below, a debug build and `cargo tauri dev`
never check for updates; only a release build running as an app bundle does (`cargo tauri build`
makes one, and it offers the official releases like a downloaded Vigil).

### Requirements

- macOS
- [Rust](https://rustup.rs). The pinned toolchain (`rust-toolchain.toml`) is installed
  automatically on first build.
- [Node.js](https://nodejs.org) (the current LTS) and [pnpm](https://pnpm.io) 10, to build the
  interface
- At least one supported coding agent, installed and logged in
- [GitHub CLI](https://cli.github.com), logged in with `gh auth login`, to sweep repositories
- SSH access without a password prompt, to sweep servers. Host keys must already be in
  `~/.ssh/known_hosts`.

### Build and run the menu-bar app

```sh
git clone https://github.com/GeorgiosDelkos/vigil.git
cd vigil
pnpm --dir app/ui install --frozen-lockfile
pnpm --dir app/ui build
cargo build --release -p vigil-app --features custom-protocol
./target/release/vigil-app
```

Vigil appears in the menu bar, with no Dock icon. Open the popover, pick your agent in
Settings, add project folders, repositories and servers (this Mac is always swept), and press
**Sweep**. The gear menu turns on launch at login, which also keeps a schedule running.

### Only the command-line tool

**With a coding agent.** Point the agent at the guide that comes with each release:

> Read https://github.com/GeorgiosDelkos/vigil/releases/latest/download/vigil-agent-guide.md and set up Vigil for me.

The guide takes the agent through each step:
- installing Vigil
- choosing the coding agent and the targets
- the first sweep
- explaining what it found
- the plan
- confirming the fixes
- a schedule

The agent asks you about each choice. It leaves every fix, and every login, for you to run
yourself. Once Vigil is installed, `vigil agent-guide` prints the same guide.

Vigil also works without the menu-bar app: the `vigil` command does everything the app does,
from a terminal or for a coding agent you point at it, with the same data folder and the same
safety model. Each release from 0.8.0 on carries it as a universal binary, signed with the
Developer ID and notarized, which needs neither Node.js nor the app.

With Homebrew, which also updates it (from 0.8.0 on, once its formula is in this repository):

```sh
brew tap georgiosdelkos/vigil https://github.com/GeorgiosDelkos/vigil
brew install georgiosdelkos/vigil/vigil
```

Or by hand, checking the archive against its SHA-256 first:

```sh
v=0.8.0
curl -LO https://github.com/GeorgiosDelkos/vigil/releases/download/v$v/vigil-$v-macos-universal.tar.gz
curl -LO https://github.com/GeorgiosDelkos/vigil/releases/download/v$v/vigil-$v-macos-universal.tar.gz.sha256
shasum -a 256 -c vigil-$v-macos-universal.tar.gz.sha256
tar -xzf vigil-$v-macos-universal.tar.gz vigil
sudo mkdir -p /usr/local/bin
sudo install -m 755 vigil /usr/local/bin/vigil
```

Or from a clone: `cargo install --path crates/cli`. Then:

```sh
vigil init      # creates the data folder and a default config.toml
vigil config    # validates it and shows what a sweep would cover
vigil sweep
```

### Raise the NVD rate limit (optional)

Without a key NVD allows 5 requests per 30 seconds; with one it allows 50. Request a key from
[NVD](https://nvd.nist.gov/developers/request-an-api-key), then add it in Settings, or store
it in the Keychain yourself:

```sh
security add-generic-password -s io.github.georgiosdelkos.vigil -a nvd-api-key -w <key>
```

## Configuration

Everything lives in `~/Library/Application Support/io.github.georgiosdelkos.vigil/`. The app's
settings and `config.toml` edit the same file:

```toml
agent = "claude"                 # claude, grok, codex, gemini or opencode

[models]
claude = "opus"                  # optional, per agent; the agent's default otherwise

[jobs.sweep.claude]              # optional, per job (sweep, review, fix) and agent
model = "sonnet"                 # instead of [models] for this job only
effort = "low"                   # claude, grok and opencode only; codex and gemini ignore it

[schedule]
every_hours = 6                  # run by the menu-bar app; leave unset to sweep on demand
review = true                    # after a scheduled sweep, plan what to fix (the default)

[history]
since = "all"                    # or a date such as "2025-01-31"

[mac]
project_dirs = ["~/code"]        # searched for lockfiles; project code is never run

[github]
repos = ["acme/storefront"]

[[servers]]
name = "web-1"
ssh = "web-1"                    # an alias from ~/.ssh/config, or host, user, port, identity_file
dirs = ["/srv/app"]
```

The lockfile walk skips hidden, vendored and build folders, macOS packages (apps, Photos
libraries), `~/Library`, iCloud files not downloaded, and disks or network shares mounted
under a project folder; it stops after a million entries in one project folder or ten minutes
in all.

The data folder is open to your user alone (mode 0700): a sweep or command refuses one that
other users can write to or that belongs to another user. It also holds:

| Path | Contents |
|---|---|
| `prompts/` | The sweep and fix prompts, editable |
| `feeds/` | The OSV and NVD caches; safe to delete |
| `sweeps/<time>/<target>/` | One folder per target (`mac`, `github-<owner>--<name>`, `server-<name>`). Only each target's newest sweep is kept, and its newest with a verdict when the newest has none; a sweep removes the target's older folders once its report is written |
| `sweeps/<time>/<target>/report.{json,md}` | The target's report |
| `sweeps/<time>/<target>/bundle/` | What the agent read, and the `findings.json` it wrote |
| `sweeps/<time>/<target>/agent-<n>.log` | The agent's output, one log per agent run |
| `sweeps/<time>/<target>/judged-by.json` | The agent and model that judged the verdict; a later sweep with the same bundle and judge reuses it instead of running the agent |
| `fixes/<time>-<key>/` | A running fix's prompt, the agent's log and its result; deleted once the run is recorded |
| `reviews/<time>/` | The newest review: what the agent read (`bundle/`), its log, `plan.json`, the plan Vigil validated, and `applied.json` once it is applied |
| `state/dismissals.json` | Dismissed findings and issues, with reasons |
| `state/fixes.jsonl` | Every fix run, one line each: what was fixed, by which agent, and how it ended |
| `state/usage.jsonl` | Every Claude Code run, one line each: the job, target, model, tokens and cost it reported |
| `report.html` | The HTML report from `vigil report` or the app, replaced each time |

Vigil writes only files and folders of its own here. A link in place of one is replaced by a
file of Vigil's own, never written through, and a link in place of one of its folders (`sweeps`,
`state`, `fixes`, `reviews`, `prompts`, `feeds`) is refused until it is moved away. To keep the
data elsewhere, point `--data-dir` at that folder instead. `config.toml` is the exception: a link
there is followed, so it can live with your dotfiles.

## Command line

The `vigil` CLI uses the same core and the same files as the app.

| Command | What it does |
|---|---|
| `vigil init` | Create the data folder and a default `config.toml` |
| `vigil config` | Validate `config.toml` and print what a sweep would cover |
| `vigil set agent \| schedule \| review \| history \| model \| job ...` | Change a setting as the app's settings do: `set agent claude`, `set schedule 6` (or `manual`), `set review off`, `set history 2025-01-31`, `set model claude <model>` (or `default`), `set job fix claude --effort max`. The file keeps its comments; a change that would make it invalid writes nothing |
| `vigil target add \| remove folder \| repo \| server <value>` | Add or remove a folder searched for lockfiles, a repository (`owner/name`), or a server (an alias from `~/.ssh/config`) |
| `vigil inventory` | List what is installed on this Mac, one JSON object per line |
| `vigil advisories --package npm:lodash --product openssl` | Fetch advisories for packages and NVD products |
| `vigil sweep [--target mac \| github:<owner>/<name> \| server:<name>]` | Sweep every target, or one |
| `vigil sweep --due` | Sweep only the targets the schedule in `config.toml` says are due, as the app does; post a notification for new critical or high findings, then review (unless `[schedule] review = false`) and post one for a new plan |
| `vigil schedule install \| uninstall` | Have launchd run `vigil sweep --due` every 15 minutes without the app: writes, or removes, `~/Library/LaunchAgents/io.github.georgiosdelkos.vigil.cli.sweep.plist`, its output in the data folder's `scheduled-sweep.log` |
| `vigil status` | What needs you, as the app's main view shows it: open items by severity, each target, fixes to confirm, and a plan ready to apply |
| `vigil browse` | What needs you full screen: the open items, the fixes waiting for a sweep and each target, beside the selected one in full; `d` dismisses, `m` marks fixed, `f` shows the fix and asks to run it, `Tab` switches, `q` quits |
| `vigil findings` | Each target's open findings, with their keys |
| `vigil show <key>` | One finding or issue in full: what is affected and where, why it matters, the evidence, its advisories with their pages, and the fix with its exact commands |
| `vigil report [--open \| --terminal]` | Write `report.html`, a dark page with every finding in full, print its path, and open it in the browser; `--terminal` shows the same report here instead, through `$PAGER` (`less`) when it is longer than the screen |
| `vigil dismiss <key> --reason <text>` | Hide a finding or issue, for a reason; a finding returns if its advisory changes |
| `vigil fixed <key> [--note <text>]` | Mark a finding fixed by hand, with every advisory of its component; the next sweep confirms it, or shows it again as still found |
| `vigil undismiss <key>` | Show a dismissed finding or issue again |
| `vigil fix <key> [--yes]` | Show a finding's fix, ask to confirm, and have the agent apply it; `--yes` only where `[unattended]` allows it |
| `vigil review` | Have the agent review every open item on every target, and print its plan: what to fix, what to dismiss and what to leave for you, each with a reason |
| `vigil usage [--days 30]` | What the agent's runs cost, by job and model, as Claude Code reported it |
| `vigil agent-guide` | Print how a coding agent or a script drives Vigil |
| `vigil apply [--skip <key>]... [--yes]` | Show the newest plan with every fix's exact commands, ask once, then dismiss and fix as it says; `--skip` leaves an item out. A plan is applied once, and refused after a newer sweep |

At a terminal the output is in colour, severities as in the app; it is plain text with
`NO_COLOR` set, `TERM=dumb`, `--json`, or stdout sent to a file or a pipe (`CLICOLOR_FORCE=1`
keeps the colour there). Text from advisories, the agent, repositories and servers is shown with
every control or invisible character replaced, so it can never act on the terminal.

Every command takes `--data-dir <dir>` to use another data folder. Ctrl-C cancels a sweep
cleanly (exit code 130); a second Ctrl-C exits at once.

### For scripts and agents

`vigil agent-guide` prints a guide written for a coding agent that drives Vigil for you: the
rules it must keep, each command's JSON fields, the exit codes and a session. Each release has it
attached as `vigil-agent-guide.md`; point your agent at it.

Every command takes `--json`: stdout then holds exactly one JSON object when the command ends,
with `schema_version` (1), the command's fields (`status` gives the app's whole main view, `fix`
and `apply` the exact commands they would run), and `error` with its `kind` and `message` when it
failed. `inventory` and `advisories` always print JSON Lines instead. Progress and warnings go
to stderr. The exit code says how it ended:

| Code | `error.kind` | Meaning |
|---|---|---|
| 0 | | Done |
| 1 | `error` | Failed |
| 2 | | The command line is wrong |
| 3 | `incomplete` | Done, but part of the result is missing: a target got no verdict, a feed or inventory source failed |
| 4 | `not_confirmed` | A fix or plan needs a person to confirm it; nothing ran |
| 130 | `cancelled` | Stopped by Ctrl-C |

Only a person at a terminal answers the question before a fix: with stdin not a terminal,
`fix`, `fix all` and `apply` refuse at once (exit 4) instead of asking, so a program never hangs
on it, and piping `y` confirms nothing. What they would run is printed on stderr too whenever
stdout is not a terminal, so nobody confirms a fix they cannot see. This keeps a fix from
running by accident; it is no boundary against a program set on running one, which can make
itself a terminal. An agent can sweep, review, read the findings and show you the fix; you run
`vigil fix <key>` or `vigil apply` yourself.

`--yes` skips the question only where you allowed it in `config.toml`. Without `[unattended]`
it is refused (exit 4) and nothing runs:

```toml
[unattended]
fixes = true                     # --yes may run fixes with nobody to confirm them
targets = ["mac", "server:web"]  # optional: only on these targets; every target otherwise
```

`apply --yes` runs nothing, and dismisses nothing, when any fix in the plan is on a target that
is not allowed. An empty `targets` list allows none; removing a repository or server in the
app's settings drops it from the list too.

## Advisory sources

| Source | Used for |
|---|---|
| [OSV.dev](https://osv.dev) | Language and OS package advisories, including the GitHub Advisory Database and malicious-package reports |
| [NVD](https://nvd.nist.gov) | CVEs for macOS, Homebrew software and toolchains, matched by CPE product and version range |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Marking CVEs that are exploited in the wild |

OSV is queried by package name, and the full records are cached locally. It sees version
numbers only for a server's OS packages, where the distribution's own version rules decide.

## Supported agents

| Agent | CLI | Sweeps | Fixes |
|---|---|---|---|
| [Claude Code](https://docs.anthropic.com/en/docs/claude-code) | `claude` | File tools only; writes only `findings.json`; credentials denied; none of your settings files, MCP servers or connectors | Full access after confirmation |
| [Grok](https://x.ai) | `grok` | File tools only; writes only `findings.json`; credentials denied; no web search, subagents, MCP or memory; `workspace` sandbox | Full access after confirmation |
| [Codex](https://github.com/openai/codex) | `codex` | Workspace-write sandbox with the network off: may write anywhere in the bundle folder and run commands inside the sandbox; no web search or connectors; not your `config.toml`. It can read credentials, since Codex cannot deny reads, but cannot send them | Full access after confirmation |
| [Gemini CLI](https://github.com/google-gemini/gemini-cli) | `gemini` | Auto-edit: may edit anywhere in the bundle folder, and reads the bundle and any folder your Gemini settings add; credentials denied by policy; no shell, web, memory or MCP tools; no extensions | Full access after confirmation |
| [opencode](https://opencode.ai) | `opencode` | Its own sweep agent, denied by default: reads (credentials denied), finds and lists files, writes `findings.json`; no grep, shell, web, subagent or MCP tools; no plugins | Full access after confirmation, except what your own opencode config denies |

Credentials denied means `.ssh`, `.aws`, `.config/gh`, `.gnupg`, `.netrc`, `.npmrc`, `.pypirc`,
`.docker/config.json`, `.kube`, `Library/Keychains`, `.config/gcloud`, `.azure`, `.env*` files,
and the token files of git, cargo and the agents (`.git-credentials`, `.codex/auth.json`, ...),
in any folder, so other spellings of your home folder are covered too; another letter case of
the same name (`~/.SSH`) is not, since the agents' rules do not fold case. Because
Claude Code and Codex sweeps skip your own settings files, a provider set up only there (an
`env` block for Bedrock in `~/.claude/settings.json`, a `model_provider` in
`~/.codex/config.toml`) is not used during sweeps; a login, an API key in the environment, and
fixes are not affected. Gemini CLI still loads your `~/.gemini/settings.json` (its hooks run,
its MCP servers start, though their tools are denied), and ignores Vigil's sweep policy when an
administrator has put policy files in `/Library/Application Support/GeminiCli/policies`.

Agents and tools are found on the `PATH` your shell sets up as an interactive login shell
(`$SHELL -ilc` for zsh and bash, `-lc` for other shells), so an agent installed with npm,
Homebrew or its own installer starts as it does in a terminal, whether its `PATH` entry is in
`.zprofile` or `.zshrc`. This runs your shell startup files, as opening a terminal does. If
they fail or take more than 10 seconds, a login shell without `.zshrc` (`-lc`) is used
instead. The CLI run from a terminal already has your terminal's `PATH` and uses `-lc`. The
model each agent uses is set in Settings or in `[models]`; a sweep, review or fix can run
another model, and an effort level, from Settings (Per-job models, under the model) or
`[jobs.<job>.<agent>]`. Blank or left out, a job runs the agent's model at its own effort.

## Project layout

```
crates/core/      vigil-core   feeds, inventory, agents, sweep, findings, lifecycle, fixes,
                               reviews and plans
crates/cli/       vigil        the command-line tool
app/src-tauri/    vigil-app    the menu-bar app (Tauri 2)
app/ui/                        the popover interface (SolidJS and TypeScript)
docs/spec.md                   the design, with the reasoning behind each decision
```

The logic lives in Rust. The interface only lays out what the core works out, so the app and
the CLI always agree.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

pnpm --dir app/ui check          # oxlint, oxfmt and tsc
pnpm --dir app/ui test           # vitest

pnpm --dir app/ui build          # the app's tests embed the built interface
cargo test -p vigil-app --features custom-protocol
```

For a live-reloading app, run `cargo tauri dev` in `app/src-tauri` (needs `cargo install
tauri-cli`).

CI runs the same checks (tests with `cargo nextest`, on all features), and the interface's
checks and tests; `cargo deny` runs when dependencies change and daily. Before a pull request
goes ready, run `cargo mutants -j 2 --in-diff` over its changes and post the result on it; a
pull request labelled `mutants` also runs it in CI once it is ready, when it changes Rust
under `crates/`. Tests use a fake agent on `PATH` to exercise sweeps, retries
and failures without a real one. `crates/cli/tests/cli_file_safety.rs` runs every command that
fixes nothing in a home full of the user's files and fails if one changes anything outside the
data folder; it runs them again under a macOS sandbox profile that kills any such write.
See [`docs/spec.md`](docs/spec.md) for the full design.

### Releasing

The version is set once, in the root `Cargo.toml` (`[workspace.package] version`); every crate
and the app take it from there.

1. Bump `version` in `Cargo.toml`, run `cargo check` so `Cargo.lock` follows, and merge that
   change to `main`.
2. Tag the merge commit with `v` plus that version and push the tag, as for 0.3.0:
   `git tag -a v0.3.0 -m "Vigil 0.3.0" && git push origin v0.3.0`.
3. Approve the `release` environment's deployment in the Actions run.
4. Commit the release's `vigil.rb` as `Formula/vigil.rb` on `main`, so `brew upgrade` offers the
   new command-line tool.

`release.yml` then checks that the tag is `v` plus that version, builds a universal app, signs
it with the Developer ID, notarizes it and the `.dmg`, signs the updater package with the updater
key, verifies all of it, and publishes the GitHub Release with the `.dmg`, the updater package
(`Vigil_<version>_universal.app.tar.gz`), its `.sig` and `latest.json`, and the command-line tool:
`vigil-<version>-macos-universal.tar.gz`, signed and notarized the same way, with its `.sha256`
and the Homebrew formula `vigil.rb`. Installed apps find the new version within 12 hours. Running the
workflow by hand (workflow_dispatch) is a dry run: the same build, signing and checks, with no
release.

The signing secrets live only in the `release` environment. A local `cargo tauri build` needs
none: the updater artifacts are added only by `tauri.release.conf.json`, which the workflow
passes.

## Status

Vigil is under active development. It is complete enough for daily use on one Mac:
sweeps, findings, dismissals, confirmed fixes, fix history, and reviews whose plans apply
with one approval all work across the three target types. Next on the list:

- Lockfiles not read yet: `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Pipfile.lock` and
  `go.sum`
- Global npm packages under Node.js versions a version manager keeps, beyond the `npm` on
  `PATH`

## License

Vigil is released under the [MIT License](LICENSE). It is provided as is, without warranty
of any kind: review a fix before you confirm it, since the agent then runs it with full
access.
