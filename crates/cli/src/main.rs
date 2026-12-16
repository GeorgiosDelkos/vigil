//! Command-line interface to Vigil.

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
use vigil_core::ApplyPlan;
use vigil_core::ApplyProgress;
use vigil_core::ApplyView;
use vigil_core::Batch;
use vigil_core::Cancel;
use vigil_core::Config;
use vigil_core::Confirmed;
use vigil_core::DataDir;
use vigil_core::Decision;
use vigil_core::Feeds;
use vigil_core::FindingKey;
use vigil_core::Fix;
use vigil_core::FixError;
use vigil_core::FixKind;
use vigil_core::FixProgress;
use vigil_core::FixState;
use vigil_core::History;
use vigil_core::Inventory;
use vigil_core::Latest;
use vigil_core::Listed;
use vigil_core::LoadConfigError;
use vigil_core::LogTail;
use vigil_core::ModelUsage;
use vigil_core::NvdAccess;
use vigil_core::OsvQuery;
use vigil_core::Outcome;
use vigil_core::Package;
use vigil_core::Plan;
use vigil_core::PlanView;
use vigil_core::PopoverView;
use vigil_core::Product;
use vigil_core::ReviewError;
use vigil_core::RunView;
use vigil_core::SshConn;
use vigil_core::SweepError;
use vigil_core::SweepsLock;
use vigil_core::Targets;
use vigil_core::UsageSummary;
use vigil_core::dismiss;
use vigil_core::error_chain;
use vigil_core::fix_all_outcome;
use vigil_core::items;
use vigil_core::latest;
use vigil_core::latest_plan;
use vigil_core::mark_fixed;
use vigil_core::pending_plan;
use vigil_core::plain;
use vigil_core::plan_apply;
use vigil_core::plan_fix;
use vigil_core::plan_fix_all;
use vigil_core::plural;
use vigil_core::popover_view;
use vigil_core::report_markdown;
use vigil_core::review;
use vigil_core::run_apply;
use vigil_core::run_fix;
use vigil_core::run_fix_all;
use vigil_core::sweep;
use vigil_core::undismiss;
use vigil_core::usage_summary;
use vigil_core::write_html_report;

use crate::exit::Failure;
use crate::exit::Kind;
use crate::output::Out;
use crate::output::print;
use crate::output::status;
use crate::output::warn;

mod exit;
mod output;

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
        #[arg(long, value_name = "TARGET")]
        target: Option<String>,
    },
    /// What needs you: open items by severity, each target, fixes waiting for a sweep to
    /// confirm them, and a plan waiting to be applied.
    ///
    /// The same overview as the app's main view. With --json, the whole view: every open item
    /// with its fix, every target, and the plan.
    Status,
    /// List each target's open findings and issues from its newest sweep, with their keys.
    Findings,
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
        Command::Sweep { target } => {
            let targets = target.as_deref().map_or(Targets::All, Targets::Only);
            run_sweep(&data_dir, &load_config(&data_dir)?, targets, out)?;
        }
        Command::Status => show_status(&data_dir, &load_config(&data_dir)?, out)?,
        Command::Findings => {
            let all = latest(&data_dir, &load_config(&data_dir)?);
            out.set("targets", &all)?;
            out.text(&findings_text(all));
        }
        Command::Usage { days } => {
            let summary = usage_summary(&data_dir, days).context("read the usage ledger")?;
            out.text(&usage_text(&summary, days));
            out.set("usage", &summary)?;
        }
        Command::Report { open } => {
            let path = write_html_report(&data_dir, &load_config(&data_dir)?)?;
            out.text(&path.display().to_string());
            out.set("path", &path)?;
            if open {
                open_in_browser(&path)?;
            }
        }
        Command::Review => run_review(&data_dir, &load_config(&data_dir)?, out)?,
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
    out.text(&status_text(&view, plan.as_ref()));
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

/// A cancel request that Ctrl-C makes. The agent runs in its own process group, so the
/// terminal's Ctrl-C reaches only this process, which then stops the agent and everything it
/// started and cleans up: a few seconds at most. A second Ctrl-C exits at once, and so does a
/// closed terminal or `kill`; the core's watchdog then stops the agent within a few seconds,
/// and the next sweep removes the unfinished folder.
fn cancel_on_ctrl_c() -> anyhow::Result<Cancel> {
    let cancel = Cancel::new();
    let handler = cancel.clone();
    ctrlc::set_handler(move || {
        if handler.is_cancelled() {
            // 128 + SIGINT, the shell's code for a command stopped by Ctrl-C.
            std::process::exit(130);
        }
        status("stopping; Ctrl-C again to quit at once");
        handler.cancel();
    })
    .context("handle Ctrl-C")?;
    Ok(cancel)
}

/// Sweeps `targets` and prints each report; fails when any target swept has no valid verdict.
fn run_sweep(
    data_dir: &DataDir,
    config: &Config,
    targets: Targets<'_>,
    out: &mut Out,
) -> anyhow::Result<()> {
    let cancel = cancel_on_ctrl_c()?;
    let reports = match sweep(
        data_dir,
        config,
        targets,
        &mut |p| status(&p.to_string()),
        &cancel,
    ) {
        // The sweep has stopped its agent and removed its unfinished folder.
        Err(SweepError::Cancelled) => return Err(cancelled("the sweep")),
        swept => swept?,
    };
    let mut failures = Vec::new();
    for report in &reports {
        out.text(&report_markdown(report));
        if let Some(failure) = &report.failure {
            failures.push(format!("{}: {failure}", report.target));
        }
    }
    out.set("reports", &reports)?;
    if !failures.is_empty() {
        return Err(Failure::error(
            Kind::Incomplete,
            format!("sweep incomplete: {}", failures.join("; ")),
        ));
    }
    Ok(())
}

/// Reviews the open items and prints the plan.
fn run_review(data_dir: &DataDir, config: &Config, out: &mut Out) -> anyhow::Result<()> {
    let cancel = cancel_on_ctrl_c()?;
    let plan = match review(data_dir, config, &mut |p| status(&p.to_string()), &cancel) {
        Err(ReviewError::Cancelled) => return Err(cancelled("the review")),
        reviewed => reviewed?,
    };
    match &plan {
        Some(plan) => out.text(&plan_text(plan)),
        None => status("nothing is open to review"),
    }
    out.set("plan", &plan)?;
    Ok(())
}

/// The plan: its summary, then the items to fix, to dismiss and to leave, each with its target,
/// severity, reason and key.
fn plan_text(plan: &Plan) -> String {
    let mut out = format!(
        "{}
",
        plan.summary
    );
    for (decision, heading) in [
        (Decision::Fix, "Fix"),
        (Decision::Dismiss, "Dismiss"),
        (Decision::Leave, "Leave for you"),
    ] {
        let items: Vec<_> = plan.with(decision).collect();
        if items.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{heading} ({}):\n", items.len()));
        for item in items {
            let exploited = if item.known_exploited {
                ", exploited"
            } else {
                ""
            };
            out.push_str(&format!(
                "  {} on {} ({}{exploited}) [{}]\n    {}\n",
                item.name, item.target, item.severity, item.key, item.reason
            ));
            if decision == Decision::Fix {
                out.push_str(&format!("    fix: {}\n", item.fix));
            }
        }
    }
    out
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
    out.preview(&apply_text(saved.plan(), &apply, skip));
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
        &cancel_on_ctrl_c()?,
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

/// What applying `plan` does, as `apply` would carry it out: the dismissals with their
/// reasons, each fix run with its destination, agent and exact commands, and the items left
/// alone.
fn apply_text(plan: &Plan, apply: &ApplyPlan, skip: &BTreeSet<FindingKey>) -> String {
    let mut text = format!(
        "The plan of the review at {} by {}: {}\n",
        plan.reviewed, plan.agent, plan.summary
    );
    if !apply.dismissals().is_empty() {
        text.push_str(&format!("\nDismiss {}:\n", apply.dismissals().len()));
        for item in apply.dismissals() {
            text.push_str(&format!(
                "  {} on {} [{}]: {}\n",
                item.name, item.target, item.key, item.reason
            ));
        }
    }
    for batch in apply.batches() {
        match batch {
            Batch::All(plan) => {
                text.push_str(&format!(
                    "\nFix {} on {}, with {}, in order, in one run:\n",
                    plan.items().len(),
                    plan.destination(),
                    plan.agent_and_model()
                ));
                for (n, item) in plan.items().iter().enumerate() {
                    text.push_str(&format!(
                        "{}. {} ({}): {}",
                        n + 1,
                        item.name(),
                        item.key(),
                        fix_text(item.fix())
                    ));
                }
                for note in plan.notes() {
                    text.push_str(&format!("{note}\n"));
                }
            }
            Batch::One(plan) => {
                text.push_str(&format!(
                    "\nFix {} on {}, with {}: {}",
                    plan.key(),
                    plan.destination(),
                    plan.agent_and_model(),
                    fix_text(plan.fix())
                ));
                for note in plan.notes() {
                    text.push_str(&format!("{note}\n"));
                }
            }
        }
    }
    let left: Vec<_> = plan
        .with(Decision::Leave)
        .chain(plan.items.iter().filter(|i| skip.contains(&i.key)))
        .collect();
    if !left.is_empty() {
        text.push_str(&format!("\nNot touched ({}):\n", left.len()));
        for item in left {
            let why = if skip.contains(&item.key) {
                "left out"
            } else {
                &item.reason
            };
            text.push_str(&format!(
                "  {} on {} [{}]: {why}\n",
                item.name, item.target, item.key
            ));
        }
    }
    text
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

/// What a fix of an open finding came to, one line.
fn fix_line(state: &FixState) -> String {
    match state {
        FixState::Reported {
            pull_request: Some(url),
            ..
        } => format!("pull request open: {url}"),
        FixState::Reported { at, .. } => format!("fix reported at {at}; the next sweep checks it"),
        FixState::NotHeld { at } => format!("still found after a fix at {at}"),
    }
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

/// The open items, the items whose fix was reported, and the fixed findings per target, most
/// severe first, as the popover groups and counts them: a component with several findings is a
/// line with its one fix, then a line per finding with its key.
fn findings_text(all: Vec<Latest>) -> String {
    let mut out = String::new();
    for mut target in all {
        // Under the target's line and above its items, which may lack what the gap hides.
        let mut gaps = String::new();
        if let Some(failed) = target.unchecked.describe() {
            gaps.push_str(&format!("  not fully checked: {failed}\n"));
        }
        if let Some(problem) = &target.problem {
            gaps.push_str(&format!("  could not read: {problem}\n"));
        }
        let Some(swept) = target.swept else {
            out.push_str(&format!("{}: no sweep with a verdict yet\n", target.target));
            out.push_str(&gaps);
            continue;
        };
        let dismissed = match target.dismissed {
            0 => String::new(),
            n => format!(", {n} dismissed"),
        };
        let fixed = match target.fixed.len() {
            0 => String::new(),
            n => format!(", {n} fixed"),
        };
        let listed = items(&target.target, std::mem::take(&mut target.open));
        let reported = match listed.reported.len() {
            0 => String::new(),
            1 => ", 1 fix reported".to_owned(),
            n => format!(", {n} fixes reported"),
        };
        out.push_str(&format!(
            "{} (swept {swept}): {} open{reported}{fixed}{dismissed}\n",
            target.target,
            listed.open.len()
        ));
        out.push_str(&gaps);
        for item in &listed.open {
            out.push_str(&item_text(item));
        }
        // Each one's lead says "fix reported", so it reads apart from the open ones above.
        for reported in &listed.reported {
            out.push_str(&item_text(&reported.item));
        }
        for fixed in &target.fixed {
            out.push_str(&format!(
                "  fixed    {}  {}\n           at {}: {}\n",
                fixed.key, fixed.title, fixed.fixed_at, fixed.summary
            ));
        }
    }
    out
}

/// What an item's fix line starts with, so a fix Vigil cannot run reads as one.
fn fix_label(kind: FixKind) -> &'static str {
    match kind {
        FixKind::Run => "fix",
        FixKind::Manual => "manual fix",
        FixKind::NoRelease => "no fix released yet",
    }
}

/// One item's lines: a finding or issue with its key, title and fix; or a component with its
/// worst severity, how many advisories, its one fix, and each finding's severity, key and
/// advisories.
fn item_text(item: &Listed) -> String {
    let lead = &item.lead;
    let fix = fix_label(lead.fix_kind);
    if item.others.is_empty() {
        let mut out = format!(
            "  {:<8} {}  {}\n           {fix}: {}\n",
            lead.severity, lead.key, lead.title, lead.fix
        );
        if let Some(state) = &lead.fix_state {
            out.push_str(&format!("           {}\n", fix_line(state)));
        }
        return out;
    }
    let count = item
        .advisory_count
        .as_deref()
        .expect("listed sets advisory_count whenever others is non-empty");
    let version = lead.version.as_deref().unwrap_or_default();
    let mut out = format!(
        "  {:<8} {} {version}, {}: {count}\n           {fix}: {}\n",
        item.severity, item.name, lead.place, lead.fix
    );
    for finding in item.findings() {
        out.push_str(&format!(
            "           {:<8} {}  {}\n",
            finding.severity,
            finding.key,
            finding.advisories.join(", ")
        ));
        if let Some(state) = &finding.fix_state {
            out.push_str(&format!("                    {}\n", fix_line(state)));
        }
    }
    out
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
    let mut text = format!(
        "Fix {key} on {} (found by the sweep of {}): {}",
        plan.destination(),
        plan.found(),
        fix_text(plan.fix())
    );
    for note in plan.notes() {
        text.push_str(&format!("{note}\n"));
    }
    out.preview(&text);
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

/// `fix`'s summary on one line, then a line per step and per command. The summary may hold line
/// breaks (sweep prose allows them); one line here, so it cannot pass for a command line in what
/// the user confirms.
fn fix_text(fix: &Fix) -> String {
    let mut text = fix.summary.split_whitespace().collect::<Vec<_>>().join(" ");
    text.push('\n');
    for step in &fix.steps {
        text.push_str(&format!("  - {step}\n"));
    }
    for command in &fix.commands {
        text.push_str(&format!("  $ {command}\n"));
    }
    text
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
    let mut text = format!(
        "Fix all {} on {} (found by the sweep of {}), in order, in one run:\n",
        plan.items().len(),
        plan.destination(),
        plan.found()
    );
    for (n, item) in plan.items().iter().enumerate() {
        text.push_str(&format!(
            "{}. {} ({}): {}",
            n + 1,
            item.name(),
            item.key(),
            fix_text(item.fix())
        ));
    }
    for note in plan.notes() {
        text.push_str(&format!("{note}\n"));
    }
    out.preview(&text);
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
            return Err(cancelled("the fixes"));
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
                    print(&found.advisory.to_json_line(kev));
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
                    print(&advisory.to_json_line(kev));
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
            Ok(line) => print(&line),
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

fn load_config(data_dir: &DataDir) -> anyhow::Result<Config> {
    Config::load(&data_dir.config_file(), &home()?).map_err(|e| match e {
        LoadConfigError::Missing { .. } => anyhow::Error::new(e).context("run `vigil init` first"),
        e => e.into(),
    })
}

/// Renders the parts of `config` a sweep acts on, one line each.
fn summary(config: &Config) -> String {
    let agent = config.agent.map_or_else(
        || "none (set `agent` in config.toml)".to_owned(),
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
    out.push_str(&format!("schedule: {schedule}\nhistory: {history}\n"));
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
        "history": history,
        "project_dirs": config.project_dirs,
        "repos": config.repos.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "servers": config.servers.iter().map(|server| serde_json::json!({
            "name": server.name.to_string(),
            "connection": connection(&server.conn),
            "dirs": server.dirs.iter().map(vigil_core::RemoteDir::as_str).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// What needs you, as the app's main view says it: the headline, the open items by severity,
/// when the last sweep was, each target, and the plan waiting to be applied.
fn status_text(view: &PopoverView, plan: Option<&PlanView>) -> String {
    let mut text = format!("{}\n", view.headline);
    let counts = &view.counts;
    if counts.critical + counts.high + counts.medium + counts.low > 0 {
        text.push_str(&format!(
            "critical {}, high {}, medium {}, low {}",
            counts.critical, counts.high, counts.medium, counts.low
        ));
        if view.exploited > 0 {
            text.push_str(&format!("; {} exploited in the wild", view.exploited));
        }
        text.push('\n');
    }
    match (view.last_swept, &view.first_sweep_hint) {
        (Some(at), _) => text.push_str(&format!("last sweep: {at}\n")),
        (None, Some(hint)) => text.push_str(&format!("{hint}\n")),
        (None, None) => {}
    }
    text.push_str(&format!("\n{}:\n", view.target_count));
    for target in &view.targets {
        let mut line = format!("  {}: {} open", target.label, target.open);
        if let Some(to_confirm) = &target.to_confirm {
            line.push_str(&format!(", {to_confirm}"));
        }
        if target.dismissed > 0 {
            line.push_str(&format!(", {} dismissed", target.dismissed));
        }
        match target.swept {
            Some(at) => line.push_str(&format!(" (swept {at})")),
            None => line.push_str(" (not swept yet)"),
        }
        text.push_str(&line);
        text.push('\n');
        if let Some(warning) = &target.warning {
            text.push_str(&format!("    not fully checked: {warning}\n"));
        }
    }
    if let Some(plan) = plan {
        if plan.stale {
            text.push_str(
                "\nThe plan is out of date: a target was swept since. Run `vigil review` again.\n",
            );
        } else {
            text.push_str(&format!(
                "\nPlan ready: {} (fix {}, dismiss {}, leave {}). `vigil apply` shows it.\n",
                plan.summary, plan.fix, plan.dismiss, plan.leave
            ));
        }
    }
    text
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
    fn status_text_counts_any_severity_and_says_what_is_exploited() {
        let mut view = vigil_core::popover_view(Vec::new());
        assert!(!status_text(&view, None).contains("critical"));
        for (critical, high, medium, low) in
            [(1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1)]
        {
            view.counts.critical = critical;
            view.counts.high = high;
            view.counts.medium = medium;
            view.counts.low = low;
            let text = status_text(&view, None);
            assert!(
                text.contains(&format!(
                    "critical {critical}, high {high}, medium {medium}, low {low}\n"
                )),
                "{text}"
            );
        }
        view.exploited = 2;
        assert!(status_text(&view, None).contains("low 1; 2 exploited in the wild\n"));
    }

    use vigil_core::Fixed;
    use vigil_core::Open;
    use vigil_core::Severity;

    #[test]
    fn findings_text_marks_a_reported_fix_and_lists_confirmed_ones() {
        let at = "2026-11-05T11:00:00Z".parse().unwrap();
        let key: FindingKey = "0000000000000001".parse().unwrap();
        let open = Open {
            key,
            severity: Severity::High,
            title: "curl is old".to_owned(),
            name: "curl".to_owned(),
            version: Some("8.0.0".to_owned()),
            component: None,
            advisories: Vec::new(),
            place: String::new(),
            known_exploited: false,
            confidence: None,
            evidence: String::new(),
            explanation: String::new(),
            fix: "upgrade curl".to_owned(),
            steps: Vec::new(),
            commands: vec!["brew upgrade curl".to_owned()],
            fix_kind: FixKind::Run,
            first_seen: None,
            new: false,
            fix_state: Some(FixState::Reported {
                at,
                summary: "upgraded".to_owned(),
                pull_request: None,
            }),
        };
        let fixed = Fixed {
            key: "0000000000000002".parse().unwrap(),
            title: "zlib is old".to_owned(),
            fixed_at: at,
            summary: "upgraded zlib".to_owned(),
            pull_request: None,
        };
        let latest = Latest {
            target: "mac".to_owned(),
            swept: Some(at),
            components: 3,
            open: vec![open],
            fixed: vec![fixed],
            dismissed: 0,
            unchecked: vigil_core::Unchecked::default(),
            problem: None,
        };
        let text = findings_text(vec![latest]);
        assert!(
            text.contains("mac (swept 2026-11-05T11:00:00Z): 0 open, 1 fix reported, 1 fixed"),
            "a reported fix is not open: {text}"
        );
        assert!(
            text.contains("high     0000000000000001  curl is old"),
            "{text}"
        );
        assert!(
            text.contains("fix reported at 2026-11-05T11:00:00Z"),
            "{text}"
        );
        assert!(
            text.contains("fixed    0000000000000002  zlib is old"),
            "{text}"
        );
    }

    #[test]
    fn a_component_with_several_findings_shows_its_fix_once_and_each_key() {
        let at = "2026-11-05T11:00:00Z".parse().unwrap();
        let finding = |key: &str, severity, advisory: &str| Open {
            key: key.parse().unwrap(),
            severity,
            title: format!("{advisory} in ffmpeg 8.1.2, Homebrew formula ffmpeg"),
            name: "ffmpeg".to_owned(),
            version: Some("8.1.2".to_owned()),
            component: None,
            advisories: vec![advisory.to_owned()],
            place: "Homebrew formula ffmpeg".to_owned(),
            known_exploited: false,
            confidence: None,
            evidence: String::new(),
            explanation: String::new(),
            fix: "Upgrade ffmpeg.".to_owned(),
            steps: Vec::new(),
            commands: vec!["brew upgrade ffmpeg".to_owned()],
            fix_kind: FixKind::Run,
            first_seen: None,
            new: false,
            fix_state: None,
        };
        let mut lead = finding("0000000000000001", Severity::Critical, "CVE-1");
        lead.fix_state = Some(FixState::NotHeld { at });
        let item = Listed {
            id: "00000000000000ff".to_owned(),
            target: "This Mac".to_owned(),
            target_key: "mac".to_owned(),
            name: "ffmpeg".to_owned(),
            lead,
            others: vec![finding("0000000000000002", Severity::Low, "CVE-2")],
            severity: Severity::Critical,
            known_exploited: false,
            needs_you: true,
            first_seen: None,
            new: false,
            advisory_count: Some("2 advisories".to_owned()),
            fix_scope: None,
            pending_fix: None,
        };
        assert_eq!(
            item_text(&item),
            "  critical ffmpeg 8.1.2, Homebrew formula ffmpeg: 2 advisories\n\
             \x20          fix: Upgrade ffmpeg.\n\
             \x20          critical 0000000000000001  CVE-1\n\
             \x20                   still found after a fix at 2026-11-05T11:00:00Z\n\
             \x20          low      0000000000000002  CVE-2\n"
        );
    }

    #[test]
    fn a_fix_vigil_cannot_run_says_so_on_its_line() {
        let item = |fix_kind| {
            let lead = Open {
                key: "0000000000000001".parse().unwrap(),
                severity: Severity::High,
                title: "CVE-1 in sqlite 3.54.1".to_owned(),
                name: "sqlite".to_owned(),
                version: Some("3.54.1".to_owned()),
                component: None,
                advisories: vec!["CVE-1".to_owned()],
                place: String::new(),
                known_exploited: false,
                confidence: None,
                evidence: String::new(),
                explanation: String::new(),
                fix: "Do not recover untrusted databases.".to_owned(),
                steps: Vec::new(),
                commands: Vec::new(),
                fix_kind,
                first_seen: None,
                new: false,
                fix_state: None,
            };
            Listed {
                id: "0000000000000001".to_owned(),
                target: "This Mac".to_owned(),
                target_key: "mac".to_owned(),
                name: "sqlite".to_owned(),
                lead,
                others: Vec::new(),
                severity: Severity::High,
                known_exploited: false,
                needs_you: true,
                first_seen: None,
                new: false,
                advisory_count: None,
                fix_scope: None,
                pending_fix: None,
            }
        };
        let second = |kind| item_text(&item(kind)).lines().nth(1).unwrap().to_owned();
        assert_eq!(
            second(FixKind::NoRelease),
            "           no fix released yet: Do not recover untrusted databases."
        );
        assert_eq!(
            second(FixKind::Manual),
            "           manual fix: Do not recover untrusted databases."
        );
        assert_eq!(
            second(FixKind::Run),
            "           fix: Do not recover untrusted databases."
        );
    }

    #[test]
    fn a_fix_line_names_an_open_pull_request_and_a_fix_that_did_not_hold() {
        let at = "2026-11-05T11:00:00Z".parse().unwrap();
        let url = "https://github.com/o/r/pull/9".to_owned();
        let reported = |pull_request| FixState::Reported {
            at,
            summary: String::new(),
            pull_request,
        };
        assert_eq!(
            fix_line(&reported(Some(url))),
            "pull request open: https://github.com/o/r/pull/9"
        );
        assert_eq!(
            fix_line(&reported(None)),
            "fix reported at 2026-11-05T11:00:00Z; the next sweep checks it"
        );
        assert_eq!(
            fix_line(&FixState::NotHeld { at }),
            "still found after a fix at 2026-11-05T11:00:00Z"
        );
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
