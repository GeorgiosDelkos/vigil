//! Vigil's menu-bar app: a tray icon that shows whether a critical or high finding is open, a
//! popover with each target's findings and a Sweep now button, sweeps on the configured
//! schedule, and a notification for each sweep that finds something new and critical or high.
//!
//! All the work is in `vigil-core`; this crate wires it to Tauri. The popover is the one
//! window: it shows what [`commands::overview`] returns and asks again on every `changed`
//! event. What it shows is worked out in Rust (the core's `PopoverView` and `SettingsView`);
//! the UI only lays it out. Settings are saved into `config.toml`, keeping its comments, so the
//! file stays the one source of truth that the CLI and agents also edit.

mod commands;
mod plan;
mod runner;
mod settings;
mod tray;
mod update;

use std::cmp::Ordering;
use std::thread;

use jiff::Timestamp;
use serde::Serialize;
use tauri::ActivationPolicy;
use tauri::Manager as _;
use tauri::RunEvent;
use tauri::WindowEvent;
use tauri_plugin_autostart::MacosLauncher;
use vigil_core::DataDir;
use vigil_core::Disk;
use vigil_core::FixRun;
use vigil_core::PopoverView;
use vigil_core::target_label;

use crate::runner::Runner;
use crate::runner::Status;
use crate::update::UpdateView;

// Without `custom-protocol`, Tauri is in dev mode (tauri-build 2.7.4 sets the `dev` cfg from it
// with `cfg_alias("dev", is_dev())` in its `src/lib.rs`, and declares it for check-cfg) and
// the window loads the UI from the dev server's URL, http://localhost:5173. In a release build
// that would hand every command (fix, save, dismiss) to whichever local process binds that
// port first. Debug builds stay allowed, since `cargo tauri dev` is one.
#[cfg(all(dev, not(debug_assertions)))]
compile_error!("a release build of vigil-app needs `--features custom-protocol`");

fn main() {
    let home = std::env::home_dir().expect("a Mac user has a home directory");
    let data_dir = DataDir::for_home(&home);
    // Before a settings save can create the folder with the process's umask, which launchd
    // may set to 002. Ignored here: the app has nowhere to show it yet, and every sweep checks
    // again and reports the reason.
    drop(data_dir.ensure_private());
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_positioner::init())
        .plugin(tauri_plugin_dialog::init())
        // Used from Rust only (`update`): the webview gets no updater permission.
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(Runner::new(data_dir, home))
        .manage(tray::Popover::default())
        .manage(settings::Detection::default())
        .invoke_handler(tauri::generate_handler![
            commands::overview,
            commands::sweep_now,
            commands::cancel_sweep,
            commands::open_config,
            commands::open_report,
            commands::quit,
            commands::fix_preview,
            commands::fix,
            commands::fix_all_preview,
            commands::close_fix,
            commands::fix_log,
            commands::dismiss,
            commands::mark_fixed,
            plan::plan_preview,
            plan::review_now,
            commands::open_full_disk_access,
            settings::settings_data,
            settings::detect_again,
            settings::save,
            settings::add_folder,
            settings::set_nvd_key,
            update::restart_to_update
        ])
        .setup(|app| {
            // A menu-bar app: no Dock icon and no app menu (LSUIElement).
            app.set_activation_policy(ActivationPolicy::Accessory);
            tray::create(app.handle())?;
            runner::schedule(app.handle().clone());
            settings::detect_at_start(app.handle().clone());
            update::schedule(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            match event {
                // The popover closes when it loses focus, like a menu.
                WindowEvent::Focused(false) => tray::hide_on_blur(window),
                // The menu bar changed between light and dark: switch the icon's palette. Off
                // the main thread, where clicks arrive: an idle refresh reads every report.
                WindowEvent::ThemeChanged(_) => {
                    let app = window.app_handle().clone();
                    thread::spawn(move || tray::refresh(&app));
                }
                _ => {}
            }
        })
        .build(tauri::generate_context!())
        .expect("the app's context and plugins are valid")
        .run(|app, event| {
            // An exit request while a sweep or fix runs goes through `runner::quit`, which
            // cancels it and exits once it has ended. A quit that skips this event (logout,
            // `kill`, a crash) is covered by the core's watchdog, which stops the programs.
            // While an update installs, the request is held and dropped (`Quit::Installing`):
            // the app restarts once the install succeeds, or keeps running if it fails.
            if let RunEvent::ExitRequested { api, .. } = event
                && runner::must_wait_to_quit(app)
            {
                api.prevent_exit();
                runner::quit(app);
            }
        });
}

/// What the popover shows.
#[derive(Debug, Serialize)]
struct Overview {
    status: StatusView,
    /// Whether a sweep or a fix is running, so another cannot start.
    busy: bool,
    /// The findings and targets; empty when the config cannot be read.
    #[serde(flatten)]
    view: PopoverView,
    /// The chosen agent's name, when one is chosen.
    agent: Option<&'static str>,
    /// "manual" or "every N hours".
    schedule: String,
    /// Why the config or the reports could not be read.
    problem: Option<String>,
    /// The startup disk's size and free space; `None` when diskutil cannot say, and the row
    /// is hidden.
    disk: Option<Disk>,
    /// The running version, the last update check, and an update waiting for a restart.
    update: UpdateView,
    /// Whether macOS keeps sweeps from reading login items until the user grants Vigil Full
    /// Disk Access, which no app can grant itself.
    needs_full_disk_access: bool,
    /// The newest review's plan, while it is not applied.
    plan: Option<vigil_core::PlanView>,
}

/// The status as the popover shows it: targets by their labels, and where the sweep is.
#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum StatusView {
    Idle,
    Sweeping {
        step: String,
        current: Option<String>,
        done: Vec<String>,
        pending: Vec<String>,
        /// The target it is on, counting from 1; 0 before the first.
        position: usize,
        /// How many targets the sweep has.
        total: usize,
        /// How far the whole sweep is, from 0 to 100: each target an equal share.
        percent: usize,
        /// Where the current target's share of the bar ends, from 0 to 100.
        target_end: usize,
        /// Where the bar marks the boundaries between targets, from 0 to 100.
        ticks: Vec<f64>,
        /// Whether the current step has no known length, so the bar moves instead of filling.
        open_ended: bool,
        /// Whether the user cancelled it, and it is stopping.
        stopping: bool,
        started: Timestamp,
        step_started: Timestamp,
    },
    Reviewing {
        /// Its current step, one line.
        step: String,
        /// How far it is, from 0 to 100, as its steps measure it.
        percent: usize,
        /// Whether the agent runs, so the popover moves the bar on from `percent` towards 100
        /// at the pace `expected_secs` sets, with its own clock.
        open_ended: bool,
        /// How long the whole review is expected to take, in seconds.
        expected_secs: u64,
        stopping: bool,
        started: Timestamp,
        step_started: Timestamp,
    },
    Fixing {
        title: String,
        place: String,
        /// Every step of the fix in order, each done, now or next.
        steps: Vec<StepView>,
        /// The agent's last line of output while it runs, one plain line.
        activity: Option<String>,
        started: Timestamp,
        step_started: Timestamp,
    },
    /// A fix's results, which stay until the user closes them: each item's row in its final
    /// state, and the run's summary line, flattened in as `items` and `summary`.
    Fixed {
        title: String,
        place: String,
        #[serde(flatten)]
        run: FixRun,
        finished: Timestamp,
    },
    Failed {
        error: String,
    },
}

impl StatusView {
    fn of(status: Status) -> Self {
        let labels = |targets: Vec<String>| -> Vec<String> {
            targets.iter().map(|t| target_label(t).to_owned()).collect()
        };
        match status {
            Status::Idle => Self::Idle,
            Status::Sweeping {
                step,
                current,
                done,
                pending,
                thousandths,
                open_ended,
                stopping,
                started,
                step_started,
            } => {
                let position = done.len() + usize::from(current.is_some());
                let total = position + pending.len();
                // Thousandths of the whole sweep: the targets before this one, then this one's
                // share. `thousandths` stays under 1000, so before the first target it is 0.
                let finished = (position * 1000 + thousandths).saturating_sub(1000);
                Self::Sweeping {
                    step,
                    total,
                    position,
                    percent: finished * 100 / (total.max(1) * 1000),
                    target_end: position * 100 / total.max(1),
                    ticks: ticks(total),
                    open_ended,
                    stopping,
                    step_started,
                    current: current.map(|t| target_label(&t).to_owned()),
                    done: labels(done),
                    pending: labels(pending),
                    started,
                }
            }
            Status::Fixing {
                title,
                place,
                labels,
                step,
                started,
                step_started,
            } => Self::Fixing {
                title,
                place,
                activity: step.activity(),
                steps: {
                    let at = step.step(&labels);
                    fix_steps(labels, at)
                },
                started,
                step_started,
            },
            Status::Fixed {
                title,
                place,
                run,
                finished,
            } => Self::Fixed {
                title,
                place,
                run,
                finished,
            },
            Status::Reviewing {
                step,
                thousandths,
                open_ended,
                expected,
                stopping,
                started,
                step_started,
            } => Self::Reviewing {
                step,
                percent: thousandths / 10,
                open_ended,
                expected_secs: expected.as_secs().max(1).unsigned_abs(),
                stopping,
                started,
                step_started,
            },
            // Applying a plan shows as a fix does: one step per run.
            Status::Applying {
                labels,
                at,
                activity,
                started,
                step_started,
            } => Self::Fixing {
                title: "Applying the plan".to_owned(),
                place: "the plan's targets".to_owned(),
                steps: fix_steps(labels, at),
                activity,
                started,
                step_started,
            },
            Status::Failed { error } => Self::Failed { error },
        }
    }
}

/// One step of a running fix, as the popover lists it.
#[derive(Debug, Serialize)]
struct StepView {
    label: String,
    state: StepState,
}

/// Where a step is, relative to the one that runs.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum StepState {
    Done,
    Now,
    Next,
}

/// The steps of a fix, `labels` in order, with the one at `at` running, those before it done
/// and those after it next.
fn fix_steps(labels: Vec<String>, at: usize) -> Vec<StepView> {
    labels
        .into_iter()
        .enumerate()
        .map(|(i, label)| StepView {
            label,
            state: match i.cmp(&at) {
                Ordering::Less => StepState::Done,
                Ordering::Equal => StepState::Now,
                Ordering::Greater => StepState::Next,
            },
        })
        .collect()
}

/// The boundaries between `total` targets, as percentages of the bar, or none past
/// [`MAX_MARKED_TARGETS`] targets, where they would crowd the bar.
fn ticks(total: usize) -> Vec<f64> {
    if total > MAX_MARKED_TARGETS {
        return Vec::new();
    }
    let total = u32::try_from(total).expect("at most MAX_MARKED_TARGETS");
    (1..total)
        .map(|i| f64::from(i * 100) / f64::from(total))
        .collect()
}

/// How many targets the bar still marks apart. Arbitrary: in a 340 px bar, twelve leave
/// about 28 px between marks.
const MAX_MARKED_TARGETS: usize = 12;

#[cfg(test)]
mod tests {
    use super::*;

    use vigil_core::AgentKind;
    use vigil_core::FixProgress;

    #[test]
    fn a_sweeps_status_names_targets_by_label_and_counts_where_it_is() {
        let started = Timestamp::from_second(0).unwrap();
        let sweeping = |current: Option<&str>, done: &[&str], pending: &[&str]| Status::Sweeping {
            step: "reading".to_owned(),
            current: current.map(str::to_owned),
            done: done.iter().map(|&t| t.to_owned()).collect(),
            pending: pending.iter().map(|&t| t.to_owned()).collect(),
            thousandths: 500,
            open_ended: true,
            stopping: false,
            started,
            step_started: started,
        };
        let StatusView::Sweeping {
            step,
            current,
            done,
            pending,
            position,
            total,
            percent,
            target_end,
            open_ended,
            started: at,
            ..
        } = StatusView::of(sweeping(Some("github:o/r"), &["mac"], &["server:web"]))
        else {
            panic!("still sweeping");
        };
        assert_eq!(
            (step.as_str(), current.as_deref()),
            ("reading", Some("o/r"))
        );
        assert_eq!(
            (done, pending),
            (vec!["This Mac".to_owned()], vec!["web".to_owned()])
        );
        assert_eq!((position, total, at), (2, 3, started));
        assert_eq!(
            (percent, target_end, open_ended),
            (50, 66, true),
            "one target done and half of the second: 1.5 of 3, the second ending at 2 of 3"
        );
        let StatusView::Sweeping {
            position,
            total,
            percent,
            ..
        } = StatusView::of(sweeping(None, &[], &["mac", "server:web"]))
        else {
            panic!("still sweeping");
        };
        assert_eq!(
            (position, total, percent),
            (0, 2, 0),
            "before the first target"
        );
        let StatusView::Sweeping {
            percent,
            target_end,
            ticks,
            ..
        } = StatusView::of(sweeping(Some("mac"), &[], &[]))
        else {
            panic!("still sweeping");
        };
        assert_eq!(
            (percent, target_end),
            (50, 100),
            "the agent of the only target"
        );
        assert_eq!(ticks, Vec::<f64>::new());
        assert!(matches!(StatusView::of(Status::Idle), StatusView::Idle));
    }

    #[test]
    fn a_fix_lists_its_steps_done_now_and_next() {
        use StepState::{Done, Next, Now};
        let states = |at| -> Vec<StepState> {
            fix_steps(FixProgress::labels(AgentKind::Grok), at)
                .into_iter()
                .map(|s| s.state)
                .collect()
        };
        assert_eq!(states(0), [Now, Next, Next], "claimed means preparing");
        assert_eq!(states(1), [Done, Now, Next]);
        assert_eq!(states(2), [Done, Done, Now]);
        let labels: Vec<String> = fix_steps(FixProgress::labels(AgentKind::Grok), 1)
            .into_iter()
            .map(|s| s.label)
            .collect();
        assert_eq!(
            labels,
            [
                "preparing the fix",
                "grok is applying the fix",
                "recording the result"
            ]
        );
    }

    #[test]
    fn a_fix_s_view_shows_the_agent_s_last_line_only_while_it_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("agent.log");
        std::fs::write(&log, "upgrading curl\n").unwrap();
        let at = |step: FixProgress| Status::Fixing {
            title: "t".to_owned(),
            place: "This Mac".to_owned(),
            labels: FixProgress::labels(AgentKind::Grok),
            step,
            started: Timestamp::UNIX_EPOCH,
            step_started: Timestamp::UNIX_EPOCH,
        };
        let activity = |status| match StatusView::of(status) {
            StatusView::Fixing { activity, .. } => activity,
            _ => panic!("still fixing"),
        };
        assert_eq!(
            activity(at(FixProgress::Agent {
                dir: tmp.path().to_owned(),
                keys: Vec::new(),
            }))
            .as_deref(),
            Some("upgrading curl")
        );
        assert_eq!(
            activity(at(FixProgress::Recording)),
            None,
            "not once the agent is done"
        );
    }

    #[test]
    fn a_fix_all_runs_one_item_at_a_time_as_the_agent_reports_them() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "00000000000000c1";
        std::fs::write(
            tmp.path().join("results.jsonl"),
            format!("{{\"key\": \"{key}\", \"outcome\": \"fixed\", \"summary\": \"s\"}}\n"),
        )
        .unwrap();
        let status = Status::Fixing {
            title: "2 fixes in one grok run".to_owned(),
            place: "This Mac".to_owned(),
            labels: [
                "preparing the fixes",
                "fixing curl 8.1",
                "fixing ffmpeg 8.1",
                "recording",
            ]
            .map(str::to_owned)
            .to_vec(),
            step: FixProgress::Agent {
                dir: tmp.path().to_owned(),
                keys: ["00000000000000c1", "00000000000000c2"]
                    .map(|k| k.parse().unwrap())
                    .to_vec(),
            },
            started: Timestamp::UNIX_EPOCH,
            step_started: Timestamp::UNIX_EPOCH,
        };
        let StatusView::Fixing { steps, .. } = StatusView::of(status) else {
            panic!("still fixing");
        };
        let states: Vec<(&str, &StepState)> =
            steps.iter().map(|s| (s.label.as_str(), &s.state)).collect();
        assert_eq!(
            states,
            [
                ("preparing the fixes", &StepState::Done),
                ("fixing curl 8.1", &StepState::Done),
                ("fixing ffmpeg 8.1", &StepState::Now),
                ("recording", &StepState::Next),
            ]
        );
    }

    #[test]
    fn the_bar_marks_target_boundaries_until_they_would_crowd_it() {
        assert_eq!(ticks(1), Vec::<f64>::new());
        assert_eq!(ticks(2), [50.0]);
        assert_eq!(ticks(4), [25.0, 50.0, 75.0]);
        assert_eq!(ticks(MAX_MARKED_TARGETS).len(), MAX_MARKED_TARGETS - 1);
        assert_eq!(ticks(MAX_MARKED_TARGETS + 1), Vec::<f64>::new());
    }
}
