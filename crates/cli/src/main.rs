//! Command-line interface to Vigil.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io::IsTerminal as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context as _;
use clap::ArgGroup;
use clap::Parser;
use clap::Subcommand;
use vigil_core::AgentJob;
use vigil_core::AgentKind;
use vigil_core::ApplyError;
use vigil_core::ApplyProgress;
use vigil_core::ApplyView;
use vigil_core::Batch;
use vigil_core::Cancel;
use vigil_core::Config;
use vigil_core::Confirmed;
use vigil_core::DataDir;
use vigil_core::Feeds;
use vigil_core::FindingKey;
use vigil_core::FixError;
use vigil_core::FixProgress;
use vigil_core::History;
use vigil_core::Inventory;
use vigil_core::LoadConfigError;
use vigil_core::LogTail;
use vigil_core::ModelUsage;
use vigil_core::NvdAccess;
use vigil_core::OsvQuery;
use vigil_core::Outcome;
use vigil_core::Package;
use vigil_core::Plan;
use vigil_core::Product;
use vigil_core::Report;
use vigil_core::ReviewError;
use vigil_core::RunView;
use vigil_core::Setting;
use vigil_core::SshConn;
use vigil_core::SweepError;
use vigil_core::SweepsLock;
use vigil_core::Targets;
use vigil_core::Unattended;
use vigil_core::UsageSummary;
use vigil_core::alert_notification;
use vigil_core::alerts;
use vigil_core::dismiss;
use vigil_core::error_chain;
use vigil_core::fix_all_outcome;
use vigil_core::latest;
use vigil_core::latest_plan;
use vigil_core::mark_fixed;
use vigil_core::pending_plan;
use vigil_core::plain;
use vigil_core::plan_apply;
use vigil_core::plan_fix;
use vigil_core::plan_fix_all;
use vigil_core::plan_notification;
use vigil_core::plural;
use vigil_core::popover_view;
use vigil_core::report_markdown;
use vigil_core::report_time;
use vigil_core::review;
use vigil_core::run_apply;
use vigil_core::run_fix;
use vigil_core::run_fix_all;
use vigil_core::save_setting;
use vigil_core::sweep;
use vigil_core::undismiss;
use vigil_core::usage_summary;
use vigil_core::write_html_report;

use crate::exit::Failure;
use crate::exit::Kind;
use crate::output::Out;
use crate::output::print_json;
use crate::output::status;
use crate::output::warn;

mod browse;
mod exit;
mod output;
mod schedule;
mod settings;
mod style;
mod views;

/// How an agent drives Vigil, printed by `vigil agent-guide`.
const GUIDE: &str = include_str!("../agent-guide.md");

/// Sweep this Mac, GitHub repos and servers for known vulnerabilities.
#[derive(Debug, Parser)]
#[command(version, after_help = EXIT_CODES)]
struct Cli {
    /// Data directory [default: ~/Library/Application Support/io.github.georgiosdelkos.vigil].
    #[arg(long, global = true, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// Print the result as one JSON object on stdout, with `schema_version`, and `error`
    /// (`kind`, `message`) when the command fails. `inventory` and `advisories` always print
    /// JSON Lines.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

/// What to do with the launch agent.
#[derive(Debug, Subcommand)]
enum ScheduleAction {
    /// Write `~/Library/LaunchAgents/io.github.georgiosdelkos.vigil.cli.sweep.plist` and load
    /// it: launchd runs `vigil sweep --due` on this data folder every 15 minutes, its output
    /// kept in the data folder's scheduled-sweep.log. Refused while config.toml has no
    /// `[schedule] every_hours`. Run it again after moving this program.
    Install,
    /// Unload the launch agent and remove its property list; nothing else changes.
    Uninstall,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the data directory and a default config.toml.
    Init,
    /// Validate config.toml and print what a sweep would cover.
    Config,
    /// Fetch advisories for packages and NVD products, one JSON object per line.
    ///
    /// Uses `history.since` from config.toml. An NVD API key stored in the Keychain with
    /// `security add-generic-password -s io.github.georgiosdelkos.vigil -a nvd-api-key -w <key>`
    /// raises NVD's rate limit from 5 to 50 requests per 30 seconds.
    #[command(group(
        ArgGroup::new("what")
            .required(true)
            .multiple(true)
            .args(["packages", "products"])
    ))]
    Advisories {
        /// A package as ecosystem:name, such as npm:lodash or crates.io:serde. Repeatable.
        #[arg(long = "package", value_name = "ECOSYSTEM:NAME")]
        packages: Vec<Package>,
        /// An NVD product, `name` (any vendor) or `vendor:name`, such as openssl or github:cli.
        /// Repeatable.
        #[arg(long = "product", value_name = "[VENDOR:]NAME")]
        products: Vec<Product>,
    },
    /// List what is installed on this Mac, one JSON object per line.
    ///
    /// Reads macOS, Homebrew, global toolchains, and lockfiles under `mac.project_dirs` from
    /// config.toml. Anything that could not be read is reported on stderr.
    Inventory,
    /// Sweep this Mac, the repositories in `repos` and the servers in `servers`: inventory,
    /// advisories, the chosen agent's verdict, and a report per target.
    ///
    /// Prints the reports on stdout and progress on stderr. The reports and the agent's
    /// bundles are kept under the data directory's `sweeps` folder. Repositories are read with
    /// `gh api` and your gh login. Exits non-zero when a target got no valid verdict.
    Sweep {
        /// Sweep only this target: mac, github:<owner>/<name> or server:<name>.
        #[arg(long, value_name = "TARGET", conflicts_with = "due")]
        target: Option<String>,
        /// Sweep only the targets the schedule in config.toml says are due, as the app's
        /// schedule does; nothing when none is. Posts a notification for new critical or high
        /// findings, then reviews when [schedule] review is on (the default) and posts one for
        /// a new plan. What `vigil schedule install` runs every 15 minutes.
        #[arg(long)]
        due: bool,
    },
    /// Sweep on the schedule in config.toml without the app, through a launchd launch agent.
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Change a setting in config.toml, as the app's settings do, and print the config as it
    /// now is. The file keeps its comments and layout; a change that would make it invalid is
    /// refused, and nothing is written.
    Set {
        #[command(subcommand)]
        setting: settings::SetAction,
    },
    /// Add or remove a target to sweep, a folder, a repository or a server, as the app's
    /// settings do, and print the config as it now is.
    Target {
        #[command(subcommand)]
        action: settings::TargetAction,
    },
    /// Browse what needs you full screen: the open items, the fixes waiting for a sweep, each
    /// target, and the one selected in full. Keys dismiss an item, mark it fixed, or start its
    /// fix, which asks to confirm it as `vigil fix` does. Needs a terminal.
    Browse,
    /// Print how a coding agent or a script drives Vigil: the rules, the JSON documents, the
    /// exit codes and a session. The same guide is attached to each release.
    AgentGuide,
    /// What needs you: open items by severity, each target, fixes waiting for a sweep to
    /// confirm them, and a plan waiting to be applied.
    ///
    /// The same overview as the app's main view. With --json, the whole view: every open item
    /// with its fix, every target, and the plan.
    Status,
    /// List each target's open findings and issues from its newest sweep, with their keys.
    Findings,
    /// Show one finding or issue in full: what is affected and where, why it matters, the
    /// evidence, its advisories with their pages, and the fix with its exact commands. A
    /// component shows its one fix, then each of its advisories.
    Show {
        /// The key of the finding, or of any advisory of the component, as `vigil findings`
        /// lists it.
        key: FindingKey,
    },
    /// Sum what the agent's runs cost, by job and model, as the agent reported it.
    ///
    /// Only Claude Code reports its tokens and cost; runs of the other agents are not counted.
    Usage {
        /// How many days back to count.
        #[arg(long, default_value_t = 30)]
        days: u16,
    },
    /// Write an HTML page with every target's open findings and issues in full, the fixes
    /// confirmed in the last 30 days and the targets, and print its path.
    ///
    /// The page is the data directory's report.html, replaced each time. It is one file that
    /// loads nothing, so it works offline.
    Report {
        /// Open the page in the default browser.
        #[arg(long)]
        open: bool,
        /// Show the report here instead, through $PAGER (`less` when unset) when it is longer
        /// than the screen; no page is written. With --json, the overview it shows.
        #[arg(long, conflicts_with = "open")]
        terminal: bool,
    },
    /// Have the agent review every open item on every target and plan which to fix, which to
    /// dismiss, and which to leave for you, each with a reason; print the plan.
    ///
    /// The review runs restricted, as a sweep does: it reads, and writes only its plan.
    /// Nothing in the plan is done until it is applied. The plan is saved in the data
    /// directory's reviews/ folder.
    Review,
    /// Show the newest review's plan, ask to approve it once, then dismiss what it dismisses
    /// and run the fixes it fixes, target by target.
    ///
    /// Each fix runs with full access, as `fix` and `fix all` run them: on this Mac and a
    /// server the target's fixes in one run, in a repository each as its own pull request. A
    /// plan is applied once, and refused when a target was swept since the review.
    Apply {
        /// Leave this item out, by its key; may be given more than once.
        #[arg(long, value_name = "KEY")]
        skip: Vec<FindingKey>,
        /// Apply without asking; for scripts that already showed the plan to the user. Only
        /// where `[unattended]` in config.toml allows every fix of the plan to run unattended.
        #[arg(long)]
        yes: bool,
    },
    /// Hide a finding or issue from reports, for a reason.
    ///
    /// The key is shown under each finding in the report. A finding shows again when its
    /// advisory changes, or after `undismiss`.
    Dismiss {
        /// The finding's key.
        key: FindingKey,
        /// Why it does not apply or is accepted, one line.
        #[arg(long)]
        reason: String,
    },
    /// Mark a finding or issue fixed by hand, with its whole component: you fixed it yourself.
    ///
    /// It is recorded as a reported fix, "fixed, the next sweep confirms it", and leaves the
    /// open counts; a sweep that still finds it shows it again as still found after a fix.
    Fixed {
        /// The key of the finding, or of any advisory of the component.
        key: FindingKey,
        /// What you did, one line.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Show a dismissed finding or issue again from the next sweep on.
    Undismiss {
        /// The finding's key.
        key: FindingKey,
    },
    /// Show the fix for a finding or issue, and run it with the chosen agent once confirmed.
    ///
    /// The agent gets full access: on this Mac it runs the commands, for a repository it
    /// opens a pull request, for a server it runs them over ssh. Each run is recorded in the
    /// data directory's state/fixes.jsonl. A fix with nothing to run is refused: one no
    /// released version provides yet, or one on this Mac or a server without commands.
    ///
    /// `fix all <target>` shows the fix of every open item of a target that has commands to
    /// run, and runs them all in one agent run once confirmed (`--yes` goes after the target).
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Fix {
        /// The finding's key, as shown in the report.
        #[arg(required = true)]
        key: Option<FindingKey>,
        /// Run without asking; for scripts that already showed the fix to the user. Only where
        /// `[unattended]` in config.toml allows the target's fixes to run unattended.
        #[arg(long)]
        yes: bool,
        #[command(subcommand)]
        all: Option<FixAll>,
    },
}

#[derive(Debug, Subcommand)]
enum FixAll {
    /// Show the fix of every open item of a target with commands to run, and run them all,
    /// in order, in one agent run once confirmed. Not for repositories, where each fix opens
    /// its own pull request.
    All {
        /// The target: mac or server:<name>.
        target: String,
        /// Run without asking; for scripts that already showed the fixes to the user. Only
        /// where `[unattended]` in config.toml allows the target's fixes to run unattended.
        #[arg(long)]
        yes: bool,
    },
}

/// The exit codes, after `--help`; `exit` says what each means.
const EXIT_CODES: &str = "Exit codes: 0 done; 1 failed; 2 wrong command line; 3 done, but part of \
the result is missing (a target with no verdict, a feed or inventory source that failed); 4 a \
fix or plan needs a person to confirm it at a terminal, and nothing ran; 130 stopped by Ctrl-C.";

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut out = Out::new(cli.json);
    let result = run(cli, &mut out);
    out.finish(&result)
}

fn run(cli: Cli, out: &mut Out) -> anyhow::Result<()> {
    if matches!(cli.command, Command::AgentGuide) {
        // Reads no data, so it makes no data folder.
        out.text(GUIDE.trim_end());
        return out.set("guide", GUIDE);
    }
    let data_dir = match cli.data_dir {
        Some(dir) => DataDir::new(dir),
        None => DataDir::for_home(&home()?),
    };
    data_dir.ensure_private()?;

    match cli.command {
        Command::Init => {
            let path = data_dir.init()?;
            out.text(&format!("wrote {}", path.display()));
            out.set("config_file", &path)?;
        }
        Command::Config => {
            let config = load_config(&data_dir)?;
            out.text(&summary(&config));
            out.set("config", config_json(&config))?;
        }
        Command::Advisories { packages, products } => {
            out.stream();
            let config = load_config(&data_dir)?;
            advisories(&data_dir, config.history, &packages, &products)?;
        }
        Command::Inventory => {
            out.stream();
            let config = load_config(&data_dir)?;
            // Never cancelled: Ctrl-C ends this process, and the core's watchdog then stops
            // the command that runs.
            let collected = Inventory::collect_mac(&config.project_dirs, &Cancel::new());
            inventory(&collected)?;
        }
        Command::Sweep { due: true, .. } => sweep_due(&data_dir, &load_config(&data_dir)?, out)?,
        Command::Sweep { target, .. } => {
            let targets = target.as_deref().map_or(Targets::All, Targets::Only);
            let cancel = cancel_on_ctrl_c()?;
            let config = load_config(&data_dir)?;
            every_verdict(&run_sweep(&data_dir, &config, targets, &cancel, out)?)?;
        }
        Command::Schedule { action } => schedule_action(&action, &data_dir, out)?,
        Command::Set { setting } => save(&data_dir, |now| setting.setting(now), out)?,
        Command::Target { action } => save(&data_dir, |_| action.setting(), out)?,
        Command::AgentGuide => unreachable!("printed before the data folder is made"),
        Command::Browse => show_browse(&data_dir, out)?,
        Command::Status => show_status(&data_dir, &load_config(&data_dir)?, out)?,
        Command::Findings => {
            let all = latest(&data_dir, &load_config(&data_dir)?);
            out.set("targets", &all)?;
            out.view(|s| views::findings(s, all));
        }
        Command::Show { key } => show(&data_dir, &load_config(&data_dir)?, key, out)?,
        Command::Usage { days } => {
            let summary = usage_summary(&data_dir, days).context("read the usage ledger")?;
            out.text(&usage_text(&summary, days));
            out.set("usage", &summary)?;
        }
        Command::Report { open, terminal } => report(&data_dir, open, terminal, out)?,
        Command::Review => {
            let cancel = cancel_on_ctrl_c()?;
            run_review(&data_dir, &load_config(&data_dir)?, &cancel, out)?;
        }
        Command::Apply { skip, yes } => {
            apply(
                &data_dir,
                &load_config(&data_dir)?,
                &skip.into_iter().collect(),
                yes,
                out,
            )?;
        }
        Command::Dismiss { key, reason } => {
            dismiss(&data_dir, key, &reason)?;
            out.text(&format!(
                "dismissed {key}; it is left out of reports from the next sweep"
            ));
            out.set("dismissed", key)?;
        }
        Command::Fixed { key, note } => {
            fixed(&data_dir, &load_config(&data_dir)?, key, &note, out)?;
        }
        Command::Fix { key, yes, all } => {
            let config = load_config(&data_dir)?;
            match (key, all) {
                (None, Some(FixAll::All { target, yes })) => {
                    fix_all(&data_dir, &config, &target, yes, out)?;
                }
                (Some(key), None) => fix(&data_dir, &config, key, yes, out)?,
                (None, None) | (Some(_), Some(_)) => {
                    unreachable!("clap requires a key or `all`, and refuses both")
                }
            }
        }
        Command::Undismiss { key } => {
            undismiss(&data_dir, key)?;
            out.text(&format!("{key} shows again from the next sweep"));
            out.set("undismissed", key)?;
        }
    }
    Ok(())
}

/// Shows what needs you, as the app's main view does.
fn show_status(data_dir: &DataDir, config: &Config, out: &mut Out) -> anyhow::Result<()> {
    let targets = latest(data_dir, config);
    let plan = pending_plan(data_dir, &targets);
    let view = popover_view(targets);
    out.view(|s| views::status(s, &view, plan.as_ref()));
    out.set("overview", &view)?;
    out.set("plan", &plan)
}

/// Marks `key`'s component fixed by hand, with `note`.
fn fixed(
    data_dir: &DataDir,
    config: &Config,
    key: FindingKey,
    note: &str,
    out: &mut Out,
) -> anyhow::Result<()> {
    let marked = mark_fixed(data_dir, config, key, note)?;
    out.text(&format!(
        "marked {} on {} fixed ({}); the next sweep confirms it",
        marked.name,
        marked.target,
        plural(marked.keys.len(), "finding")
    ));
    out.set(
        "marked",
        serde_json::json!({
            "target": marked.target,
            "name": marked.name,
            "keys": marked.keys,
        }),
    )
}

/// A fix's error, as the kind it is: a run that `cancel` stopped was cancelled.
fn fix_error(error: FixError, cancel: &Cancel) -> anyhow::Error {
    if cancel.is_cancelled() || matches!(error, FixError::Sweep(SweepError::Cancelled)) {
        return cancelled("the fix");
    }
    // The core's own check, should the CLI's ever miss a case: still nothing ran.
    if matches!(error, FixError::Unattended { .. }) {
        return Failure::error(
            Kind::NotConfirmed,
            format!("not confirmed; nothing was run: {error}"),
        );
    }
    error.into()
}

/// The error a cancelled sweep, review or apply ends with: everything it started is stopped
/// and cleaned up.
fn cancelled(what: &str) -> anyhow::Error {
    Failure::error(Kind::Cancelled, format!("{what} was cancelled"))
}

/// The cancel request of the job running now, which Ctrl-C makes: none between jobs.
static RUNNING: std::sync::Mutex<Option<Cancel>> = std::sync::Mutex::new(None);

/// Ctrl-C's handler, installed once, as it can be. With a job running it cancels the job;
/// with none it exits 130, as the default handler would, putting the terminal back first when
/// `vigil browse` has it full screen.
fn handle_ctrl_c() -> anyhow::Result<()> {
    static INSTALLED: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    INSTALLED
        .get_or_init(|| {
            ctrlc::set_handler(|| {
                let running = RUNNING.lock().ok().and_then(|running| running.clone());
                match running {
                    Some(cancel) if !cancel.is_cancelled() => {
                        status("stopping; Ctrl-C again to quit at once");
                        cancel.cancel();
                    }
                    _ => {
                        browse::leave_screen();
                        // 128 + SIGINT, the shell's code for a command stopped by Ctrl-C.
                        std::process::exit(130);
                    }
                }
            })
            .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(anyhow::Error::msg)
        .context("handle Ctrl-C")
}

/// A cancel request that Ctrl-C makes, for the job about to run, until it is dropped. The
/// agent runs in its own process group, so the terminal's Ctrl-C reaches only this process,
/// which then stops the agent and everything it started and cleans up: a few seconds at most.
/// `kill` and a closed terminal cancel it too. A second one exits at once; the core's watchdog
/// then stops the agent within a few seconds, and the next sweep removes the unfinished folder.
fn cancel_on_ctrl_c() -> anyhow::Result<Armed> {
    handle_ctrl_c()?;
    let cancel = Cancel::new();
    *RUNNING
        .lock()
        .map_err(|_| anyhow::anyhow!("handle Ctrl-C"))? = Some(cancel.clone());
    Ok(Armed(cancel))
}

/// The cancel request Ctrl-C makes while it lives; once it is dropped, Ctrl-C exits again, so
/// one job's request never swallows a Ctrl-C meant for what follows (`vigil browse` runs one
/// fix after another).
struct Armed(Cancel);

impl std::ops::Deref for Armed {
    type Target = Cancel;

    fn deref(&self) -> &Cancel {
        &self.0
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        if let Ok(mut running) = RUNNING.lock() {
            *running = None;
        }
    }
}

/// `vigil browse`, in colour as the styled output is.
fn show_browse(data_dir: &DataDir, out: &mut Out) -> anyhow::Result<()> {
    anyhow::ensure!(
        !out.json(),
        "vigil browse has no JSON; `vigil status --json` gives the view it shows"
    );
    let colour = style::colour(false);
    // Before the screen is up: a signal then puts the terminal back before it exits.
    handle_ctrl_c()?;
    browse::run(&mut Browsing { data_dir, out }, colour)
}

/// What the keys of `vigil browse` do: the same as the commands.
struct Browsing<'a> {
    data_dir: &'a DataDir,
    out: &'a mut Out,
}

impl browse::Actions for Browsing<'_> {
    fn view(&mut self) -> anyhow::Result<vigil_core::PopoverView> {
        let config = load_config(self.data_dir)?;
        Ok(popover_view(latest(self.data_dir, &config)))
    }

    fn dismiss(&mut self, key: FindingKey, reason: &str) -> anyhow::Result<String> {
        dismiss(self.data_dir, key, reason)?;
        Ok(format!("dismissed {key}"))
    }

    fn mark_fixed(&mut self, key: FindingKey, note: &str) -> anyhow::Result<String> {
        let config = load_config(self.data_dir)?;
        let marked = mark_fixed(self.data_dir, &config, key, note)?;
        Ok(format!(
            "marked {} on {} fixed; the next sweep confirms it",
            marked.name, marked.target
        ))
    }

    fn fix(&mut self, key: FindingKey) -> anyhow::Result<()> {
        let config = load_config(self.data_dir)?;
        fix(self.data_dir, &config, key, false, self.out)
    }

    fn fix_all(&mut self, target: &str) -> anyhow::Result<()> {
        let config = load_config(self.data_dir)?;
        fix_all(self.data_dir, &config, target, false, self.out)
    }
}

/// Sweeps `targets` and prints each report; fails when any target swept has no valid verdict.
fn run_sweep(
    data_dir: &DataDir,
    config: &Config,
    targets: Targets<'_>,
    cancel: &Cancel,
    out: &mut Out,
) -> anyhow::Result<Vec<Report>> {
    let reports = match sweep(
        data_dir,
        config,
        targets,
        &mut |p| status(&p.to_string()),
        cancel,
    ) {
        // The sweep has stopped its agent and removed its unfinished folder.
        Err(SweepError::Cancelled) => return Err(cancelled("the sweep")),
        swept => swept?,
    };
    for report in &reports {
        out.text(&report_markdown(report));
    }
    out.set("reports", &reports)?;
    Ok(reports)
}

/// Fails, as incomplete, when a target of `reports` has no valid verdict.
fn every_verdict(reports: &[Report]) -> anyhow::Result<()> {
    let failures: Vec<String> = reports
        .iter()
        .filter_map(|r| Some(format!("{}: {}", r.target, r.failure.as_ref()?)))
        .collect();
    if !failures.is_empty() {
        return Err(Failure::error(
            Kind::Incomplete,
            format!("sweep incomplete: {}", failures.join("; ")),
        ));
    }
    Ok(())
}

/// Reviews the open items and prints the plan.
fn run_review(
    data_dir: &DataDir,
    config: &Config,
    cancel: &Cancel,
    out: &mut Out,
) -> anyhow::Result<Option<Plan>> {
    let plan = match review(data_dir, config, &mut |p| status(&p.to_string()), cancel) {
        Err(ReviewError::Cancelled) => return Err(cancelled("the review")),
        reviewed => reviewed?,
    };
    match &plan {
        Some(plan) => out.view(|s| views::plan(s, plan)),
        None => status("nothing is open to review"),
    }
    out.set("plan", &plan)?;
    Ok(plan)
}

/// Writes `report.html` and prints its path, opening it when `open`; or, when `terminal`,
/// shows the same report here, through the user's pager at a terminal.
fn report(data_dir: &DataDir, open: bool, terminal: bool, out: &mut Out) -> anyhow::Result<()> {
    let config = load_config(data_dir)?;
    if terminal {
        let all = latest(data_dir, &config);
        let components: usize = all.iter().map(|target| target.components).sum();
        let view = popover_view(all);
        out.set("overview", &view)?;
        out.set("components", components)?;
        let generated = report_time(jiff::Timestamp::now());
        out.page(|s| views::report(s, &view, components, &generated));
        return Ok(());
    }
    let path = write_html_report(data_dir, &config)?;
    out.path(&path);
    out.set("path", &path)?;
    if open {
        open_in_browser(&path)?;
    }
    Ok(())
}

/// Installs or uninstalls the launch agent that runs `vigil sweep --due`.
fn schedule_action(
    action: &ScheduleAction,
    data_dir: &DataDir,
    out: &mut Out,
) -> anyhow::Result<()> {
    let home = home()?;
    match action {
        ScheduleAction::Install => {
            let installed = schedule::install(&home, data_dir, &load_config(data_dir)?)?;
            if let Some(before) = &installed.replaced {
                status(&format!(
                    "replaced the launch agent that swept {}",
                    vigil_core::plain(before)
                ));
            }
            status("installed: launchd runs `vigil sweep --due` now and every 15 minutes");
            out.path(&installed.path);
            out.set("launch_agent", &installed.path)?;
            out.set("replaced", &installed.replaced)?;
        }
        ScheduleAction::Uninstall => {
            let path = schedule::plist_path(&home);
            let removed = schedule::uninstall(&home)?;
            if removed {
                status("uninstalled: no scheduled sweep runs without the app");
                out.path(&path);
            } else {
                status("no launch agent was installed");
            }
            out.set("removed", removed.then_some(&path))?;
        }
    }
    Ok(())
}

/// Sweeps the targets due now, as the app's schedule does, and posts its notifications: new
/// critical or high findings, then, when `[schedule] review` is on and the sweep found every
/// target's verdict, a new plan. Nothing due, or a sweep or fix running already (the app's,
/// say), is no failure: the next run sweeps what is due then.
fn sweep_due(data_dir: &DataDir, config: &Config, out: &mut Out) -> anyhow::Result<()> {
    schedule::trim_log(data_dir);
    let due = schedule::due(data_dir, config)?;
    out.set("due", &due)?;
    if due.is_empty() {
        status("nothing is due");
        return Ok(());
    }
    status(&format!("due: {}", due.join(", ")));
    let cancel = cancel_on_ctrl_c()?;
    let reports = match run_sweep(data_dir, config, Targets::Among(&due), &cancel, out) {
        Err(e) if matches!(e.downcast_ref(), Some(SweepError::Busy { .. })) => {
            status(&format!("{e}; the next run sweeps what is due then"));
            return Ok(());
        }
        reports => reports?,
    };
    // What the targets with a verdict found, even when another target has none.
    if let Some((title, body)) = alert_notification(&alerts(&reports)) {
        schedule::notify(&title, &body);
    }
    every_verdict(&reports)?;
    if config.review_after_sweep {
        // Read before the review writes its own. Best effort, as in the app: one that cannot
        // be read is no reason to keep a new plan quiet.
        let previous = latest_plan(data_dir).ok().flatten();
        if let Some(plan) = run_review(data_dir, config, &cancel, out)?
            && let Some((title, body)) = plan_notification(previous.as_ref(), &plan)
        {
            schedule::notify(&title, &body);
        }
    }
    Ok(())
}

/// Shows the newest plan as it would be applied, asks once, and applies it.
fn apply(
    data_dir: &DataDir,
    config: &Config,
    skip: &BTreeSet<FindingKey>,
    yes: bool,
    out: &mut Out,
) -> anyhow::Result<()> {
    let saved = latest_plan(data_dir)?.ok_or(ApplyError::NoPlan)?;
    let apply = plan_apply(data_dir, config, &saved, skip)?;
    out.preview(|s| views::apply(s, saved.plan(), &apply, skip));
    out.set("apply", ApplyView::of(&apply))?;
    let refused = apply
        .batches()
        .iter()
        .find(|batch| !batch.unattended())
        .map(Batch::target);
    let confirmed = confirm(
        yes,
        refused,
        &format!(
            "Apply the plan: dismiss {} and run {} with full access? [y/N]",
            plural(apply.dismissals().len(), "item"),
            plural(apply.fixes(), "fix"),
        ),
    )?;
    let applied = match run_apply(
        data_dir,
        &apply,
        confirmed,
        &mut |p| match p {
            ApplyProgress::Dismissing { count } => {
                status(&format!("dismissing {}", plural(count, "item")));
            }
            ApplyProgress::Run {
                index,
                count,
                target,
            } => status(&format!("fix run {index} of {count}: {target}")),
            ApplyProgress::Fix(_) => {}
        },
        &*cancel_on_ctrl_c()?,
    ) {
        Err(ApplyError::Cancelled) => return Err(cancelled("applying the plan")),
        Err(error @ ApplyError::Unattended { .. }) => {
            return Err(Failure::error(
                Kind::NotConfirmed,
                format!("not confirmed; nothing was run: {error}"),
            ));
        }
        applied => applied?.0,
    };
    let mut text = String::new();
    if !applied.dismissed.is_empty() {
        text.push_str(&format!(
            "dismissed {}\n",
            plural(applied.dismissed.len(), "finding")
        ));
    }
    for run in &applied.runs {
        let outcome = run
            .outcome
            .map_or_else(|| "not run".to_owned(), |o| o.to_string());
        text.push_str(&format!("{}: {outcome}: {}\n", run.target, run.summary));
    }
    out.text(&text);
    out.set("applied", &applied)?;
    let failed = applied
        .runs
        .iter()
        .filter(|r| r.outcome != Some(Outcome::Fixed))
        .count();
    if failed > 0 {
        anyhow::bail!(
            "{} of {} did not finish; sweep to see where things stand",
            plural(failed, "fix run"),
            applied.runs.len()
        );
    }
    if !applied.runs.is_empty() {
        status("sweep the fixed targets to confirm the fixes");
    }
    Ok(())
}

/// Opens `path` with the default app for its type, as Finder would.
fn open_in_browser(path: &Path) -> anyhow::Result<()> {
    // Its output, if any, must not join the JSON document on stdout.
    let status = std::process::Command::new("/usr/bin/open")
        .arg(path)
        .stdout(std::process::Stdio::null())
        .status()
        .context("run /usr/bin/open")?;
    anyhow::ensure!(status.success(), "/usr/bin/open {} failed", path.display());
    Ok(())
}

/// The usage summary as a table: a line per job and model, then the total.
fn usage_text(summary: &UsageSummary, days: u16) -> String {
    let mut out = format!(
        "Agent runs in the last {days} days that reported usage: {}\n",
        summary.runs
    );
    if summary.runs == 0 {
        out.push_str("Only Claude Code runs report their tokens and cost.\n");
        return out;
    }
    out.push_str(&format!(
        "{:<8} {:<20} {:>5} {:>12} {:>12} {:>12} {:>10}\n",
        "job", "model", "runs", "input", "cache read", "output", "cost"
    ));
    let mut total = ModelUsage::default();
    for (job, usage) in &summary.jobs {
        for (model, m) in &usage.models {
            out.push_str(&format!(
                "{:<8} {:<20} {:>5} {:>12} {:>12} {:>12} {:>10}\n",
                job.name(),
                plain(model),
                usage.runs,
                m.input + m.cache_write,
                m.cache_read,
                m.output,
                format!("${:.2}", m.cost_usd)
            ));
            total.input += m.input + m.cache_write;
            total.cache_read += m.cache_read;
            total.output += m.output;
            total.cost_usd += m.cost_usd;
        }
    }
    out.push_str(&format!(
        "{:<8} {:<20} {:>5} {:>12} {:>12} {:>12} {:>10}\n",
        "total",
        "",
        summary.runs,
        total.input,
        total.cache_read,
        total.output,
        format!("${:.2}", total.cost_usd)
    ));
    if summary.unreadable > 0 {
        out.push_str(&format!(
            "{} ledger lines could not be read.\n",
            summary.unreadable
        ));
    }
    out
}

/// Shows the open item that holds `key`, or the one whose fix was reported, in full.
fn show(data_dir: &DataDir, config: &Config, key: FindingKey, out: &mut Out) -> anyhow::Result<()> {
    let view = popover_view(latest(data_dir, config));
    let holds = |item: &vigil_core::Listed| item.findings().any(|f| f.key == key);
    if let Some(item) = view.items.iter().find(|item| holds(item)) {
        out.set("item", item)?;
        out.view(|s| views::show(s, item, None));
        return Ok(());
    }
    if let Some(reported) = view.reported.iter().find(|r| holds(&r.item)) {
        out.set("item", &reported.item)?;
        out.set("reported", reported)?;
        out.view(|s| views::show(s, &reported.item, Some(reported)));
        return Ok(());
    }
    anyhow::bail!(
        "no open finding or issue has the key {key}: it may be dismissed, fixed, or on a target \
         whose state could not be read; `vigil findings` lists the open ones with their keys"
    )
}

/// Shows the fix for `key`, asks to run it unless `yes`, and runs it. Fails when it is not
/// confirmed, so a script can tell nothing ran, and when the agent did not report it fixed or
/// exited with an error.
fn fix(
    data_dir: &DataDir,
    config: &Config,
    key: FindingKey,
    yes: bool,
    out: &mut Out,
) -> anyhow::Result<()> {
    let plan = plan_fix(data_dir, config, key)?;
    out.set("fix", RunView::of_one(&plan))?;
    out.preview(|s| views::fix_one(s, &plan));
    let confirmed = confirm(
        yes,
        (!plan.unattended()).then(|| plan.target()),
        &format!(
            "Run this fix now with {}, with full access? [y/N]",
            plan.agent_and_model()
        ),
    )?;
    let cancel = cancel_on_ctrl_c()?;
    let (record, log) = run_fix(
        data_dir,
        &plan,
        confirmed,
        &mut |p| {
            let labels = FixProgress::labels(plan.agent());
            status(&labels[p.step(&labels)]);
        },
        &cancel,
    )
    .map_err(|e| fix_error(e, &cancel))?;
    let pull_request = record
        .pull_request
        .as_ref()
        .map_or(String::new(), |url| format!("\npull request: {url}"));
    out.text(&format!(
        "{}: {}{pull_request}",
        record.outcome, record.summary
    ));
    out.set("record", &record)?;
    if !record.succeeded() {
        print_log(&log);
        if cancel.is_cancelled() {
            return Err(cancelled("the fix"));
        }
        let exit = record
            .exit_code
            .map_or("no exit code".to_owned(), |c| format!("exit code {c}"));
        anyhow::bail!("the fix did not finish: {}, agent {exit}", record.outcome);
    }
    Ok(())
}

/// Shows the end of a fix's agent log on stderr, for a fix that did not finish: the run's
/// folder is deleted once it is recorded, so this is the only copy left.
fn print_log(log: &LogTail) {
    let mut text = "The agent's log".to_owned();
    if let Some(note) = &log.note {
        text.push_str(&format!(" ({note})"));
    }
    text.push_str(&format!(":\n{}", log.text));
    status(&text);
}

/// Asks `question` on stderr unless `yes`, and says how the run was confirmed. Fails when the
/// answer is not yes, so a script can tell nothing ran.
///
/// Only a person at a terminal answers: with stdin not a terminal it fails at once, without
/// reading. So a program that runs the CLI, such as an agent, never hangs on the question, and
/// cannot confirm a fix by piping "y". `--yes` skips the question only where `[unattended]`
/// allows it: `refused` is the first target it does not allow.
fn confirm(yes: bool, refused: Option<&str>, question: &str) -> anyhow::Result<Confirmed> {
    if yes {
        if let Some(target) = refused {
            return Err(Failure::error(
                Kind::NotConfirmed,
                format!(
                    "not confirmed; nothing was run: --yes runs the fixes of {target} with nobody \
                     to confirm them only when [unattended] in config.toml allows it; confirm at \
                     a terminal instead"
                ),
            ));
        }
        return Ok(Confirmed::YesFlag);
    }
    if !std::io::stdin().is_terminal() {
        return Err(Failure::error(
            Kind::NotConfirmed,
            "not confirmed; nothing was run: only a person at a terminal can confirm this, and \
             stdin is not one",
        ));
    }
    status(question);
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("read the answer")?;
    if !matches!(answer.trim(), "y" | "Y" | "yes") {
        return Err(Failure::error(
            Kind::NotConfirmed,
            "not confirmed; nothing was run",
        ));
    }
    Ok(Confirmed::Asked)
}

/// Shows the fix of every item Fix all takes on `target`, asks once to run them all unless
/// `yes`, and runs them in one agent run. Fails when it is not confirmed, and unless every
/// item was reported fixed and the agent exited 0.
fn fix_all(
    data_dir: &DataDir,
    config: &Config,
    target: &str,
    yes: bool,
    out: &mut Out,
) -> anyhow::Result<()> {
    let plan = plan_fix_all(data_dir, config, target)?;
    out.set("fix", RunView::of_all(&plan))?;
    out.preview(|s| views::fix_all(s, &plan));
    let confirmed = confirm(
        yes,
        (!plan.unattended()).then(|| plan.target()),
        &format!(
            "Run these {} fixes now with {}, with full access, in one run? [y/N]",
            plan.items().len(),
            plan.agent_and_model()
        ),
    )?;
    let labels = plan.labels();
    let cancel = cancel_on_ctrl_c()?;
    let (records, log) = run_fix_all(
        data_dir,
        &plan,
        confirmed,
        &mut |p| match p {
            // The agent's step covers every item, and the CLI hears of it once.
            FixProgress::Agent { .. } => status(&plan.title()),
            FixProgress::Preparing | FixProgress::Recording => status(&labels[p.step(&labels)]),
        },
        &cancel,
    )
    .map_err(|e| fix_error(e, &cancel))?;
    let mut text = String::new();
    for (item, record) in plan.items().iter().zip(&records) {
        text.push_str(&format!(
            "{} ({}): {}: {}\n",
            item.name(),
            record.key,
            record.outcome,
            record.summary
        ));
    }
    out.text(&text);
    out.set("records", &records)?;
    let (outcome, summary) = fix_all_outcome(&records);
    if outcome != Outcome::Fixed {
        print_log(&log);
        if cancel.is_cancelled() {
            return Err(cancelled("the fix run"));
        }
        anyhow::bail!("not every fix finished: {summary}");
    }
    Ok(())
}

/// Prints every advisory each source could fetch, as it arrives, and reports every failure on
/// stderr. One failing source or record never hides the rest; the command still exits
/// non-zero at the end so a script notices the gap. Records served from the cache because their
/// source could not be asked are printed, with a warning that does not count as a failure.
///
/// Asking NVD takes the sweeps lock, so it never runs beside a sweep: each process paces its own
/// NVD requests, and two at once would exceed NVD's rate limit.
fn advisories(
    data_dir: &DataDir,
    history: History,
    packages: &[Package],
    products: &[Product],
) -> anyhow::Result<()> {
    let _lock = (!products.is_empty())
        .then(|| SweepsLock::acquire(data_dir))
        .transpose()?;
    // Reading the Keychain can prompt the user, so only when NVD will be queried.
    let nvd = if products.is_empty() {
        NvdAccess::Anonymous
    } else {
        NvdAccess::from_keychain()?
    };
    let feeds = Feeds::new(data_dir, nvd);
    let mut failures = 0;
    let mut fail = |what: &str, error: &dyn std::error::Error| {
        failures += 1;
        warn(&format!("{what}: {}", error_chain(error)));
    };
    let stale = |what: &str, error: &dyn std::error::Error| {
        warn(&format!(
            "{what}: cached copy, as asking failed: {}",
            error_chain(error)
        ));
    };

    let kev = match feeds.kev() {
        Ok(catalog) => {
            if let Some(e) = &catalog.stale {
                warn(&format!(
                    "CISA KEV catalog: cached copy, as fetching failed or the catalog sent was \
                     refused: {}",
                    error_chain(e)
                ));
            }
            if let Some(e) = &catalog.cache_error {
                warn(&format!(
                    "CISA KEV catalog cache, so it is downloaded again next time: {}",
                    error_chain(e)
                ));
            }
            Some(catalog.kev)
        }
        Err(e) => {
            fail("CISA KEV catalog, known_exploited is null", &e);
            None
        }
    };
    let kev = kev.as_ref();

    if !packages.is_empty() {
        // Packages given here are language packages, which OSV is asked about by name.
        let queries: Vec<OsvQuery> = packages
            .iter()
            .map(|package| OsvQuery {
                package: package.clone(),
                version: None,
            })
            .collect();
        match feeds.osv(&queries, history, kev) {
            Ok(osv) => {
                for found in &osv.advisories {
                    print_json(&found.advisory.to_json_line(kev));
                }
                for failure in &osv.failures {
                    fail("OSV record", &failure.error);
                }
                for cached in &osv.stale {
                    stale(&format!("OSV record {}", cached.id), &cached.error);
                }
                for crowded in &osv.crowded {
                    warn(&format!(
                        "{} matches {} advisories; only the {} in CISA KEV are printed",
                        crowded.query.package.name, crowded.matched, crowded.kept
                    ));
                }
            }
            Err(e) => fail("OSV", &e),
        }
    }
    for product in products {
        match feeds.nvd(product, history) {
            Ok(found) => {
                for advisory in &found.advisories {
                    print_json(&advisory.to_json_line(kev));
                }
                if let Some(e) = &found.stale {
                    stale(&format!("NVD product {product}"), e);
                }
            }
            Err(e) => fail(&format!("NVD product {product}"), &e),
        }
    }

    incomplete(failures)
}

/// Prints each component as a JSON line and reports problems and missing tools on stderr.
///
/// Exits non-zero when anything could not be collected or printed, so a script sees the list is
/// incomplete. Lasting facts about this Mac that the next run would report again do not count:
/// a Homebrew name with no NVD product, crates from a registry other than crates.io, and a
/// problem npm reports in a global tree it still lists.
fn inventory(inventory: &Inventory) -> anyhow::Result<()> {
    let mut failures = 0;
    for component in &inventory.components {
        // A path that is not UTF-8 (possible on network or FAT volumes) cannot be JSON.
        match serde_json::to_string(component) {
            Ok(line) => print_json(&line),
            Err(e) => {
                failures += 1;
                warn(&format!(
                    "cannot print a component found in {:?}: {e}",
                    component.found_in
                ));
            }
        }
    }
    for problem in &inventory.problems {
        if problem.is_failure() {
            failures += 1;
        }
        warn(&error_chain(problem));
    }
    if !inventory.not_installed.is_empty() {
        warn(&format!(
            "not installed, so not checked: {}",
            inventory.not_installed.join(", ")
        ));
    }
    if failures > 0 {
        return Err(Failure::error(
            Kind::Incomplete,
            format!("{failures} inventory problem(s); the list above is incomplete"),
        ));
    }
    Ok(())
}

/// Fails when any feed request failed, so a script sees that the printed output has gaps.
fn incomplete(failures: usize) -> anyhow::Result<()> {
    if failures > 0 {
        return Err(Failure::error(
            Kind::Incomplete,
            format!("{failures} feed request(s) failed; the output above is incomplete"),
        ));
    }
    Ok(())
}

/// The home directory, looked up only when needed, so `--data-dir X init` works without HOME.
fn home() -> anyhow::Result<PathBuf> {
    std::env::home_dir().context("cannot find the home directory; set HOME")
}

/// Makes the change `change` gives for the config as it is, when it is valid, in the config of
/// `data_dir`, and prints the config as it now is.
fn save(
    data_dir: &DataDir,
    change: impl FnOnce(Option<&Config>) -> Setting,
    out: &mut Out,
) -> anyhow::Result<()> {
    // The core would write a default config with the change, through a link that points at
    // nothing too; `vigil init` makes it, so the data folder is one place, as for every other
    // command.
    let file = data_dir.config_file();
    match std::fs::symlink_metadata(&file) {
        Err(_) => anyhow::bail!("{} does not exist; run `vigil init` first", file.display()),
        Ok(link) if link.is_symlink() && !file.exists() => anyhow::bail!(
            "{} is a link to a file that does not exist; fix or remove it first",
            file.display()
        ),
        Ok(_) => {}
    }
    let before = load_config(data_dir).ok();
    let config = save_setting(data_dir, &home()?, &change(before.as_ref()))?;
    if before.as_ref() == Some(&config) {
        status("nothing changed: config.toml said so already");
    }
    out.text(&summary(&config));
    out.set("config", config_json(&config))?;
    Ok(())
}

fn load_config(data_dir: &DataDir) -> anyhow::Result<Config> {
    Config::load(&data_dir.config_file(), &home()?).map_err(|e| match e {
        LoadConfigError::Missing { .. } => anyhow::Error::new(e).context("run `vigil init` first"),
        e => e.into(),
    })
}

/// Renders the parts of `config` a sweep acts on, one line each.
fn summary(config: &Config) -> String {
    let agent = config.agent.map_or_else(
        || "none (`vigil set agent <AGENT>` chooses one)".to_owned(),
        |a| a.to_string(),
    );
    let schedule = config.schedule.to_string();
    let history = match config.history {
        History::All => "all".to_owned(),
        History::Since(since) => format!("since {}", since.date()),
    };

    let mut out = format!("agent: {agent}\n");
    if let Some(agent) = config.agent {
        out.push_str(&models(config, agent));
    }
    out.push_str(&format!("schedule: {schedule}\n"));
    // Each only when it is not the default.
    if !config.review_after_sweep {
        out.push_str("review after a scheduled sweep: off\n");
    }
    match &config.unattended {
        Unattended::Off => {}
        Unattended::All => out.push_str("unattended fixes: every target\n"),
        Unattended::Targets(targets) => out.push_str(&format!(
            "unattended fixes: {}\n",
            if targets.is_empty() {
                "none".to_owned()
            } else {
                targets.iter().cloned().collect::<Vec<_>>().join(", ")
            }
        )),
    }
    out.push_str(&format!("history: {history}\n"));
    for dir in &config.project_dirs {
        out.push_str(&format!("mac project dir: {}\n", dir.display()));
    }
    for repo in &config.repos {
        out.push_str(&format!("github repo: {repo}\n"));
    }
    for server in &config.servers {
        out.push_str(&format!(
            "server: {} ({})\n",
            server.name,
            connection(&server.conn)
        ));
        for dir in &server.dirs {
            out.push_str(&format!("server {} dir: {}\n", server.name, dir.as_str()));
        }
    }
    out
}

/// How a server is reached, one phrase: "ssh alias web", "host 192.0.2.1, user deploy".
fn connection(conn: &SshConn) -> String {
    match conn {
        SshConn::Alias(alias) => format!("ssh alias {alias}"),
        SshConn::Direct {
            host,
            user,
            port,
            identity_file,
        } => {
            let mut conn = format!("host {host}");
            if let Some(user) = user {
                conn.push_str(&format!(", user {user}"));
            }
            if let Some(port) = port {
                conn.push_str(&format!(", port {port}"));
            }
            if let Some(key) = identity_file {
                conn.push_str(&format!(", key {}", key.display()));
            }
            conn
        }
    }
}

/// The parts of `config` a sweep acts on, as `config --json` prints them.
fn config_json(config: &Config) -> serde_json::Value {
    let history = match config.history {
        History::All => "all".to_owned(),
        History::Since(since) => since.date().to_string(),
    };
    serde_json::json!({
        "agent": config.agent.map(AgentKind::binary),
        "model": config.agent.and_then(|agent| config.models.get(&agent)).map(ToString::to_string),
        "schedule": config.schedule.to_string(),
        "review_after_sweep": config.review_after_sweep,
        "history": history,
        "models": config.models.iter()
            .map(|(agent, model)| (agent.binary(), model.to_string()))
            .collect::<BTreeMap<_, _>>(),
        "jobs": config.jobs.iter().map(|((job, agent), own)| serde_json::json!({
            "job": job.name(),
            "agent": agent.binary(),
            "model": own.model.as_ref().map(ToString::to_string),
            "effort": own.effort.as_ref().map(ToString::to_string),
        })).collect::<Vec<_>>(),
        "unattended": match &config.unattended {
            Unattended::Off => serde_json::json!({"fixes": false, "targets": null}),
            Unattended::All => serde_json::json!({"fixes": true, "targets": null}),
            Unattended::Targets(targets) => serde_json::json!({"fixes": true, "targets": targets}),
        },
        "project_dirs": config.project_dirs,
        "repos": config.repos.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "servers": config.servers.iter().map(|server| serde_json::json!({
            "name": server.name.to_string(),
            "connection": connection(&server.conn),
            "dirs": server.dirs.iter().map(vigil_core::RemoteDir::as_str).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// The models and effort levels `agent` runs with that the config sets, one line each:
/// nothing when it runs its own default everywhere.
fn models(config: &Config, agent: AgentKind) -> String {
    let mut out = String::new();
    if let Some(model) = config.models.get(&agent) {
        out.push_str(&format!("model: {model}\n"));
    }
    for job in AgentJob::ALL {
        let Some(own) = config.jobs.get(&(job, agent)) else {
            continue;
        };
        if let Some(model) = &own.model {
            out.push_str(&format!("{job} model: {model}\n"));
        }
        if let Some(effort) = &own.effort {
            let ignored = if agent.effort_flag().is_none() {
                format!(" (ignored: {agent} takes no effort level)")
            } else {
                String::new()
            };
            out.push_str(&format!("{job} effort: {effort}{ignored}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_guide_names_every_command_and_exit_code() {
        // Each command, and each of its own subcommands, as the guide's table starts a row with
        // it: a whole word.
        fn named(command: &clap::Command, path: &str) {
            for sub in command.get_subcommands() {
                let path = format!("{path} {}", sub.get_name());
                let row = format!("| `{path}");
                assert!(
                    GUIDE
                        .match_indices(&row)
                        .any(|(at, _)| { GUIDE[at + row.len()..].starts_with([' ', '`']) }),
                    "no row of the guide starts with {path}"
                );
                if path.split(' ').count() < 3 {
                    named(sub, &path);
                }
            }
        }
        named(&<Cli as clap::CommandFactory>::command(), "vigil");
        for kind in [
            Kind::Error,
            Kind::Incomplete,
            Kind::NotConfirmed,
            Kind::Cancelled,
        ] {
            let row = format!("| {} | `{}` |", kind.code(), kind.name());
            assert!(GUIDE.contains(&row), "{row} is not in the guide");
        }
        let version = format!("`schema_version`: `{}`", output::SCHEMA_VERSION);
        assert!(GUIDE.contains(&version), "{version} is not in the guide");
    }

    /// A fix that ends in an error once Ctrl-C was pressed was cancelled, whatever the error.
    #[test]
    fn a_fix_that_fails_after_ctrl_c_was_cancelled() {
        let key: FindingKey = "0000000000000001".parse().expect("a key");
        let changed = || FixError::Changed { key };
        let cancel = Cancel::new();
        assert_eq!(Kind::of(&fix_error(changed(), &cancel)), Kind::Error);
        assert_eq!(
            Kind::of(&fix_error(FixError::Sweep(SweepError::Cancelled), &cancel)),
            Kind::Cancelled
        );
        cancel.cancel();
        assert_eq!(Kind::of(&fix_error(changed(), &cancel)), Kind::Cancelled);
    }

    #[test]
    fn every_command_is_defined_as_clap_expects() {
        <Cli as clap::CommandFactory>::command().debug_assert();
    }

    #[test]
    fn any_failure_makes_the_output_incomplete() {
        assert!(incomplete(0).is_ok());
        let err = incomplete(3).unwrap_err();
        assert_eq!(
            err.to_string(),
            "3 feed request(s) failed; the output above is incomplete"
        );
    }

    /// A path that is not UTF-8 cannot be JSON: it is reported and fails the command.
    #[test]
    fn unprintable_component_is_a_failure() {
        use std::os::unix::ffi::OsStringExt as _;

        let path = PathBuf::from(std::ffi::OsString::from_vec(b"/p/\xff/Cargo.lock".to_vec()));
        let inventory = Inventory {
            components: vec![vigil_core::Component {
                lookup: vigil_core::Lookup::Package("npm:a".parse().unwrap()),
                version: "1".into(),
                found_in: vigil_core::FoundIn::Lockfile { path },
            }],
            ..Inventory::default()
        };
        let err = super::inventory(&inventory).unwrap_err();
        assert_eq!(
            err.to_string(),
            "1 inventory problem(s); the list above is incomplete"
        );
        assert!(super::inventory(&Inventory::default()).is_ok());
    }

    #[test]
    fn advisories_needs_a_package_or_product() {
        let err = Cli::try_parse_from(["vigil", "advisories"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        let cli = Cli::try_parse_from(["vigil", "advisories", "--product", "zlib"]);
        assert!(cli.is_ok());
    }
}
