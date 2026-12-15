//! The popover's commands: what it shows, and the sweeps, fixes and dismissals it starts.

#![expect(
    clippy::needless_pass_by_value,
    reason = "Tauri hands command arguments over by value"
)]

use std::ffi::OsStr;
use std::process::Command;
use std::thread;

use serde::Serialize;
use tauri::AppHandle;
use tauri::Manager as _;
use tauri::State;
use vigil_core::AgentKind;
use vigil_core::FindingKey;
use vigil_core::LogTail;
use vigil_core::error_chain;
use vigil_core::latest;
use vigil_core::plan_fix;
use vigil_core::plan_fix_all;
use vigil_core::popover_view;
use vigil_core::write_html_report;

use crate::Overview;
use crate::StatusView;
use crate::plan;
use crate::runner;
use crate::runner::Previewed;
use crate::runner::Runner;
use crate::update;

// Async: Tauri runs it off the main thread, so reading every report never stalls the UI.
#[tauri::command(async)]
pub(crate) fn overview(app: AppHandle, runner: State<'_, Runner>) -> Overview {
    // diskutil takes about 0.3 seconds, so a reading due runs while the reports are read.
    thread::scope(|scope| {
        let disk = scope.spawn(|| runner.startup_disk());
        let status = runner.status();
        let busy = status.is_busy();
        let (config, problem) = match runner.config() {
            Ok(config) => (Some(config), None),
            Err(problem) => (None, Some(problem)),
        };
        // A report or state file that cannot be read is its targets' warning, not this
        // problem: the problem view hides every target and the Sweep button.
        let targets = config
            .as_ref()
            .map_or_else(Vec::new, |config| latest(runner.data_dir(), config));
        let plan = plan::view(&runner, &targets);
        Overview {
            plan,
            status: StatusView::of(status),
            busy,
            view: popover_view(targets),
            agent: config.as_ref().and_then(|c| c.agent).map(AgentKind::name),
            schedule: config.map_or_default(|c| c.schedule.to_string()),
            problem,
            disk: disk
                .join()
                .expect("startup_disk returns None on failure and does not panic"),
            update: update::view(&app),
            needs_full_disk_access: vigil_core::needs_full_disk_access(),
        }
    })
}

/// Opens System Settings at Privacy & Security > Full Disk Access, where the user turns Vigil
/// on (checked on macOS 27.2). Async, so waiting for `open` never stalls the UI.
#[tauri::command(async)]
pub(crate) fn open_full_disk_access() -> Result<(), String> {
    open(&[OsStr::new(
        "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
    )])
}

/// Runs `/usr/bin/open` with `args`, and waits for it.
fn open(args: &[&OsStr]) -> Result<(), String> {
    // Through core's lock, as a sweep may be starting children on other threads.
    let status = vigil_core::spawn_locked(Command::new("/usr/bin/open").args(args))
        .and_then(|mut open| open.wait())
        .map_err(|e| format!("cannot run open: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        let args: Vec<_> = args.iter().map(|a| a.to_string_lossy()).collect();
        Err(format!("open {} failed", args.join(" ")))
    }
}

/// Async, so reading the config to list the targets never stalls the UI.
#[tauri::command(async)]
pub(crate) fn sweep_now(app: AppHandle) -> Result<(), String> {
    runner::start(&app).map_err(ToString::to_string)
}

/// Cancels the running sweep (see [`runner::cancel_sweep`]).
#[tauri::command]
pub(crate) fn cancel_sweep(app: AppHandle) -> Result<(), String> {
    runner::cancel_sweep(&app).map_err(ToString::to_string)
}

/// Opens `config.toml` in the user's text editor, creating the default one first. Async, so
/// waiting for `open` never stalls the UI.
#[tauri::command(async)]
pub(crate) fn open_config(runner: State<'_, Runner>) -> Result<(), String> {
    let path = runner.data_dir().config_file();
    if !path.exists() {
        runner.data_dir().init().map_err(|e| error_chain(&e))?;
    }
    open(&[OsStr::new("-t"), path.as_os_str()])
}

/// Writes the HTML report of every target (`report.html` in the data directory) and opens it
/// in the default browser. Async, so reading every report and waiting for `open` never stalls
/// the UI.
#[tauri::command(async)]
pub(crate) fn open_report(runner: State<'_, Runner>) -> Result<(), String> {
    let path =
        write_html_report(runner.data_dir(), &runner.config()?).map_err(|e| error_chain(&e))?;
    open(&[path.as_os_str()])
}

#[tauri::command]
pub(crate) fn quit(app: AppHandle) {
    runner::quit(&app);
}

/// What the detail view shows before the user confirms a fix: everything the agent is told the
/// user confirmed.
#[derive(Debug, Serialize)]
pub(crate) struct FixPreview {
    /// The number [`fix`] takes to run exactly this plan.
    preview: u64,
    /// Where it runs: "this Mac", the repository, or the server and its ssh command.
    destination: String,
    summary: String,
    steps: Vec<String>,
    commands: Vec<String>,
    agent: String,
    /// What to read before confirming, one sentence each ([`vigil_core::FixPlan::notes`]).
    notes: Vec<String>,
}

/// Checks the fix of `key` as the CLI's `fix` does before it asks: the finding is current and
/// not dismissed, its fix is well formed, the target is configured and the agent installed.
/// Keeps the plan, which [`fix`] then runs.
#[tauri::command(async)]
pub(crate) fn fix_preview(
    runner: State<'_, Runner>,
    key: FindingKey,
) -> Result<FixPreview, String> {
    let plan = plan_fix(runner.data_dir(), &runner.config()?, key).map_err(|e| error_chain(&e))?;
    let mut shown = FixPreview {
        preview: 0,
        destination: plan.destination().to_owned(),
        summary: plan.fix().summary.clone(),
        steps: plan.fix().steps.clone(),
        commands: plan.fix().commands.clone(),
        agent: plan.agent_and_model(),
        notes: plan.notes(),
    };
    shown.preview = runner.keep_preview(Previewed::One(plan));
    Ok(shown)
}

/// Runs the plan of the confirmation numbered `preview`, a fix or a Fix all, which the user
/// just confirmed, with full access (see [`runner::start_fix`]).
#[tauri::command(async)]
pub(crate) fn fix(app: AppHandle, preview: u64) -> Result<(), String> {
    runner::start_fix(&app, preview)
}

/// What the target view shows before the user confirms a Fix all: every item's fix, as the
/// detail view shows one.
#[derive(Debug, Serialize)]
pub(crate) struct FixAllPreview {
    /// The number [`fix`] takes to run exactly this plan.
    preview: u64,
    /// Where they run: "this Mac", or the server and its ssh command.
    destination: String,
    agent: String,
    /// The confirming button's label: "Fix all 3".
    confirm: String,
    items: Vec<FixAllPreviewItem>,
    /// What to read before confirming, one sentence each.
    notes: Vec<String>,
}

/// One item of a [`FixAllPreview`].
#[derive(Debug, Serialize)]
struct FixAllPreviewItem {
    /// "curl 8.1.2", or an issue's subject.
    name: String,
    summary: String,
    steps: Vec<String>,
    commands: Vec<String>,
}

/// Checks the Fix all of `target` as the CLI's `fix all` does before it asks: every item is
/// current and not dismissed, its fix well formed, the target configured and not a
/// repository, and the agent installed. Keeps the plan, which [`fix`] then runs.
#[tauri::command(async)]
pub(crate) fn fix_all_preview(
    runner: State<'_, Runner>,
    target: String,
) -> Result<FixAllPreview, String> {
    let plan =
        plan_fix_all(runner.data_dir(), &runner.config()?, &target).map_err(|e| error_chain(&e))?;
    let mut shown = FixAllPreview {
        preview: 0,
        notes: plan.notes(),
        destination: plan.destination().to_owned(),
        agent: plan.agent_and_model(),
        confirm: format!("Fix all {}", plan.items().len()),
        items: plan
            .items()
            .iter()
            .map(|item| FixAllPreviewItem {
                name: item.name().to_owned(),
                summary: item.fix().summary.clone(),
                steps: item.fix().steps.clone(),
                commands: item.fix().commands.clone(),
            })
            .collect(),
    };
    shown.preview = runner.keep_preview(Previewed::All(plan));
    Ok(shown)
}

/// Closes the last fix's results (see [`runner::close_fix`]). Async: the tray icon's refresh
/// then reads every report, which on the main thread would stall the UI.
#[tauri::command(async)]
pub(crate) fn close_fix(app: AppHandle) {
    runner::close_fix(&app);
}

/// The end of the last fix's agent log, while its results show; the run kept it in memory.
#[tauri::command]
pub(crate) fn fix_log(app: AppHandle) -> Result<LogTail, String> {
    runner::fix_log(&app).map_err(str::to_owned)
}

/// Dismisses `key` for `reason`; it shows again when its advisory changes.
#[tauri::command(async)]
pub(crate) fn dismiss(app: AppHandle, key: FindingKey, reason: String) -> Result<(), String> {
    let runner = app.state::<Runner>();
    vigil_core::dismiss(runner.data_dir(), key, &reason).map_err(|e| error_chain(&e))?;
    runner::changed(&app);
    Ok(())
}

/// Marks the open item that holds `key` fixed by the user, every finding of it, with what they
/// did in `note` (`vigil_core::mark_fixed`); the next sweep confirms it.
#[tauri::command(async)]
pub(crate) fn mark_fixed(app: AppHandle, key: FindingKey, note: String) -> Result<(), String> {
    let runner = app.state::<Runner>();
    let config = runner.config()?;
    vigil_core::mark_fixed(runner.data_dir(), &config, key, &note).map_err(|e| error_chain(&e))?;
    runner::changed(&app);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The popover sends keys as the overview showed them, 16 hex digits, and Tauri reads them
    /// as a [`FindingKey`] before the command runs.
    #[test]
    fn a_key_arrives_as_its_string_and_a_bad_one_says_why() {
        let key: FindingKey = serde_json::from_str(r#""00000000000000b2""#).unwrap();
        assert_eq!(key.to_string(), "00000000000000b2");
        let skip: BTreeSet<FindingKey> = serde_json::from_str(r#"["00000000000000b2"]"#).unwrap();
        assert_eq!(skip, BTreeSet::from([key]));
        let error = serde_json::from_str::<FindingKey>(r#""b2""#).unwrap_err();
        assert!(
            error.to_string().contains("\"b2\" is not a finding key"),
            "{error}"
        );
    }
}
