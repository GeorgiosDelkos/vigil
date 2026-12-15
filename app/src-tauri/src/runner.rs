//! Runs sweeps off the UI thread, one at a time, and on the configured schedule.
//!
//! [`Runner`] holds the one piece of shared state behind a single lock: the status, when the
//! app last started a sweep of each target, and the update state (`crate::update`). [`start`]
//! takes it to check and claim the sweeping state in one step, so two clicks, or a click and
//! the schedule, cannot start two sweeps. The core's own lock on the sweeps folder still guards against a
//! sweep from the CLI; that one surfaces as a failed sweep.
//!
//! Each sweep or fix gets its own [`Cancel`]. The user can cancel a sweep from the popover
//! ([`cancel_sweep`]); quitting ([`quit`]) cancels whatever runs and exits once it has ended,
//! or after [`QUIT_WAIT`]. However the app ends, the core's watchdog stops every program a
//! sweep started; a sweep the app did not let end leaves an unfinished folder, which the
//! schedule thread removes when the app starts ([`schedule`]).
//!
//! A fix runs exactly the plan its confirmation showed: the preview keeps the plan here, under
//! a number the UI sends back when the user confirms ([`Runner::keep_preview`],
//! [`start_fix`]). Planning again at the click would read `config.toml` and the prompt again,
//! so an edit made while the user read the question (another host, agent or model) would run
//! without being shown. The core still checks under the sweeps lock that the plan's finding is
//! current.

use std::collections::BTreeMap;
use std::panic;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::PoisonError;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use jiff::SignedDuration;
use jiff::Timestamp;
use tauri::AppHandle;
use tauri::Emitter as _;
use tauri::Manager as _;
use tauri_plugin_notification::NotificationExt as _;
use vigil_core::Applied;
use vigil_core::ApplyError;
use vigil_core::ApplyPlan;
use vigil_core::ApplyProgress;
use vigil_core::Cancel;
use vigil_core::Config;
use vigil_core::Confirmed;
use vigil_core::DataDir;
use vigil_core::Decision;
use vigil_core::Disk;
use vigil_core::FixAllPlan;
use vigil_core::FixPlan;
use vigil_core::FixProgress;
use vigil_core::FixRun;
use vigil_core::LogTail;
use vigil_core::Plan;
use vigil_core::Progress;
use vigil_core::Report;
use vigil_core::ReviewError;
use vigil_core::ReviewProgress;
use vigil_core::SavedPlan;
use vigil_core::Schedule;
use vigil_core::SweepError;
use vigil_core::Targets;
use vigil_core::alerts;
use vigil_core::clean_up_interrupted;
use vigil_core::error_chain;
use vigil_core::last_swept;
use vigil_core::latest_plan;
use vigil_core::review;
use vigil_core::run_apply;
use vigil_core::run_fix;
use vigil_core::run_fix_all;
use vigil_core::sweep;
use vigil_core::target_label;
use vigil_core::target_names;
use vigil_core::worth_notifying;

use crate::tray;
use crate::update::Ready;
use crate::update::Updates;

/// How often the schedule is checked. Arbitrary: a sweep is due every few hours, so a minute
/// late is nothing, and a Mac that wakes after a missed sweep runs it within a minute.
const SCHEDULE_CHECK: Duration = Duration::from_secs(60);

/// How long quitting waits for a cancelled sweep or fix to end. Its agent gets `SIGKILL`
/// after the core's grace period, a few seconds; this leaves room for the rest of the cleanup,
/// and quits anyway when something is slow to return (a feed request): the watchdog then stops
/// what still runs, and the next start removes the unfinished folder.
const QUIT_WAIT: Duration = Duration::from_secs(10);

/// How many alert lines a notification lists before "and N more". Arbitrary: what fits in a
/// macOS notification without being cut.
const ALERT_LINES: usize = 3;

/// The app's state: where the data is, and what the sweep is doing.
#[derive(Debug)]
pub(crate) struct Runner {
    data_dir: DataDir,
    home: PathBuf,
    shared: Mutex<Shared>,
    /// The last startup-disk reading and when it was taken. Its own lock, so the 0.3 seconds
    /// diskutil takes never hold up the status.
    disk: Mutex<Option<(Instant, Option<Disk>)>>,
}

/// How long a startup-disk reading is shown before diskutil runs again: a minute. The popover
/// asks for the overview on every step of a sweep, and diskutil takes about 0.3 seconds; free
/// space changes slowly.
const DISK_FRESH: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Shared {
    status: Status,
    /// When the app last started a sweep of each target, by report name. A sweep that fails
    /// before it writes a target's folder (no agent configured, another sweep running) leaves
    /// no trace of it on disk, so the schedule counts this too, and does not retry such a
    /// sweep every minute.
    started: BTreeMap<String, Timestamp>,
    /// The cancel request of the sweep or fix that runs, or ran last.
    cancel: Cancel,
    /// How far quitting has got.
    quit: Quit,
    /// The last update check, and an update waiting for a restart. Under this lock so that
    /// installing one is refused in the same step that sees whether a sweep or fix runs.
    updates: Updates,
    /// The plan of the last confirmation shown, which Run fix or Fix all runs.
    previews: Previews<Previewed>,
    /// The targets an applied plan fixed, swept once the user closes its results, so the next
    /// sweep confirms the fixes without replacing the results they are reading.
    follow_up: Vec<String>,
}

/// A plan a confirmation showed.
#[derive(Debug)]
pub(crate) enum Previewed {
    One(FixPlan),
    All(FixAllPlan),
    /// A review's plan, as its approval showed it.
    Apply(ApplyPlan),
}

/// The plan of the last confirmation shown, under its number. One at a time: the popover shows
/// one confirmation, and a newer preview replaces an older one, whose Run then fails and asks
/// for the question again. Numbers are never reused, so an old confirmation can never run a
/// newer plan. Generic only so tests can keep plain values; the app keeps [`Previewed`].
#[derive(Debug)]
struct Previews<T> {
    /// The number the next preview gets.
    next: u64,
    kept: Option<(u64, T)>,
}

impl<T> Previews<T> {
    fn new() -> Self {
        Self {
            next: 1,
            kept: None,
        }
    }

    /// Keeps `plan`, replacing any older one, and returns its number.
    fn keep(&mut self, plan: T) -> u64 {
        let number = self.next;
        self.next += 1;
        self.kept = Some((number, plan));
        number
    }

    /// Takes the plan numbered `number`, which then cannot run again.
    fn take(&mut self, number: u64) -> Result<T, &'static str> {
        match self.kept.take() {
            Some((kept, plan)) if kept == number => Ok(plan),
            other => {
                self.kept = other;
                Err("this confirmation is out of date; open the fix again to see what it runs")
            }
        }
    }
}

/// How far quitting has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quit {
    /// The app is not quitting.
    No,
    /// It is waiting for the sweep or fix to end; nothing new starts, and only this wait exits.
    Waiting,
    /// An update is being installed ([`Runner::install_update`]): nothing new starts, no update
    /// check runs, and an exit request waits, since the install may be between moving the old
    /// app out and the new one in. A quit asked for meanwhile is dropped (accepted: the app
    /// restarts in a moment, or the install fails and the user can quit again).
    Installing,
    /// It may exit now.
    Ready,
}

/// What the sweep is doing, as the popover and the tray icon show it.
#[derive(Debug, Clone)]
pub(crate) enum Status {
    /// No sweep is running, and the last one, if any, had a verdict for every target.
    Idle,
    /// A sweep is running.
    Sweeping {
        /// Its current step, one line.
        step: String,
        /// The target it is on.
        current: Option<String>,
        /// The targets it has finished, in order.
        done: Vec<String>,
        /// The targets still to come, in order.
        pending: Vec<String>,
        /// How far into the current target it is, in thousandths ([`Progress::thousandths`]).
        thousandths: usize,
        /// Whether the current step has no known length ([`Progress::open_ended`]).
        open_ended: bool,
        /// Whether the user cancelled it, and it is stopping.
        stopping: bool,
        /// When it started.
        started: Timestamp,
        /// When the current step started.
        step_started: Timestamp,
    },
    /// The agent is reviewing what is open, to plan what to fix (`vigil_core::review`).
    Reviewing {
        /// Its current step, one line.
        step: String,
        /// How far it is, in thousandths ([`ReviewProgress::thousandths`]).
        thousandths: usize,
        /// Whether the current step has no known length ([`ReviewProgress::open_ended`]).
        open_ended: bool,
        /// How long the whole review is expected to take, which paces the bar while the agent
        /// runs ([`vigil_core::expected_review_duration`]).
        expected: SignedDuration,
        /// Whether the user cancelled it, and it is stopping.
        stopping: bool,
        /// When it started.
        started: Timestamp,
        /// When the current step started.
        step_started: Timestamp,
    },
    /// An approved plan is being applied: its dismissals, then one fix run per target.
    Applying {
        /// Its steps' labels, in order ([`ApplyPlan::labels`]).
        labels: Vec<String>,
        /// The step that runs.
        at: usize,
        /// The agent's last line of output while a fix runs.
        activity: Option<String>,
        /// When it started.
        started: Timestamp,
        /// When the current step started.
        step_started: Timestamp,
    },
    /// A confirmed fix is running.
    Fixing {
        /// What it fixes, one line.
        title: String,
        /// Its target, as `target_label` shows it: "This Mac", `owner/name`, the server.
        place: String,
        /// Its steps' labels, in order ([`FixProgress::labels`], or [`FixAllPlan::labels`] for a
        /// Fix all): preparing, the agent's step or one per item, recording.
        labels: Vec<String>,
        /// The current step.
        step: FixProgress,
        /// When it started.
        started: Timestamp,
        /// When the current step started.
        step_started: Timestamp,
    },
    /// A fix or Fix all ran, and its results show until the user closes them ([`close_fix`])
    /// or a sweep or fix starts. The owner's decision (2026-11-11): the progress view stays,
    /// each item in its final state, instead of a banner at the top.
    Fixed {
        /// What it fixed, one line, as [`Self::Fixing`] showed it.
        title: String,
        /// Its target, as [`Self::Fixing`] showed it.
        place: String,
        /// How each item ended, and the run's folder for its log.
        run: FixRun,
        /// When it finished.
        finished: Timestamp,
    },
    /// Something failed that the popover shows until the next sweep or fix: the last sweep
    /// stopped, a target in it got no verdict, the schedule could not be checked, or a fix
    /// ended without results (refused under the lock, a panic, or records that could not be
    /// appended after the agent ran). Kept in the status rather than sent as an event, so it
    /// shows whenever the popover next opens.
    Failed {
        /// What failed and why, one line as the popover shows it: "Last sweep: ..." or
        /// "Last fix: ...".
        error: String,
    },
}

impl Status {
    /// Whether a sweep or a fix runs.
    pub(crate) fn is_busy(&self) -> bool {
        matches!(
            self,
            Self::Sweeping { .. }
                | Self::Fixing { .. }
                | Self::Reviewing { .. }
                | Self::Applying { .. }
        )
    }
}

/// Whether an exit request must wait for [`quit`]: while it waits, and when something runs
/// that it has not been asked to stop.
fn must_wait(quit: Quit, status: &Status) -> bool {
    match quit {
        Quit::No => status.is_busy(),
        Quit::Waiting | Quit::Installing => true,
        Quit::Ready => false,
    }
}

impl Runner {
    pub(crate) fn new(data_dir: DataDir, home: PathBuf) -> Self {
        Self {
            data_dir,
            home,
            shared: Mutex::new(Shared {
                status: Status::Idle,
                started: BTreeMap::new(),
                cancel: Cancel::new(),
                quit: Quit::No,
                updates: Updates::default(),
                previews: Previews::new(),
                follow_up: Vec::new(),
            }),
            disk: Mutex::new(None),
        }
    }

    /// The startup disk, read with diskutil at most once per [`DISK_FRESH`]. Callers at once
    /// wait for one reading and share it.
    pub(crate) fn startup_disk(&self) -> Option<Disk> {
        self.disk_with(vigil_core::startup_disk)
    }

    fn disk_with(&self, read: impl FnOnce() -> Option<Disk>) -> Option<Disk> {
        let mut cached = self.disk.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, disk)) = &*cached
            && at.elapsed() < DISK_FRESH
        {
            return disk.clone();
        }
        let disk = read();
        *cached = Some((Instant::now(), disk.clone()));
        disk
    }

    /// Keeps the plan a confirmation is about to show, and returns the number the UI sends
    /// back to run it ([`start_fix`]).
    pub(crate) fn keep_preview(&self, plan: Previewed) -> u64 {
        self.lock().previews.keep(plan)
    }

    pub(crate) fn data_dir(&self) -> &DataDir {
        &self.data_dir
    }

    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    /// `config.toml`, or the default config when there is none; or why it cannot be read,
    /// with its causes (the parser's line and column).
    pub(crate) fn config(&self) -> Result<Config, String> {
        Config::load_or_default(&self.data_dir.config_file(), &self.home)
            .map_err(|e| error_chain(&e))
    }

    pub(crate) fn status(&self) -> Status {
        self.lock().status.clone()
    }

    /// Claims the runner for a sweep or a fix, unless one is already running or the app is
    /// quitting: one check and one write under one lock. Returns the run's cancel request.
    fn claim(&self, status: Status) -> Result<Cancel, &'static str> {
        let mut shared = self.lock();
        if shared.quit != Quit::No {
            return Err("the app is quitting");
        }
        match shared.status {
            Status::Sweeping { .. } => return Err("a sweep is running"),
            Status::Fixing { .. } => return Err("a fix is running"),
            Status::Reviewing { .. } => return Err("a review is running"),
            Status::Applying { .. } => return Err("a plan is being applied"),
            // A new sweep or fix replaces the last fix's results.
            Status::Idle | Status::Fixed { .. } | Status::Failed { .. } => {}
        }
        if let Status::Sweeping { pending, .. } = &status {
            let now = Timestamp::now();
            for target in pending {
                shared.started.insert(target.clone(), now);
            }
        }
        shared.status = status;
        shared.cancel = Cancel::new();
        Ok(shared.cancel.clone())
    }

    /// Sets the status back to idle if a fix's results show, in one step under the lock, and
    /// returns the targets an applied plan left to sweep.
    fn close_results(&self) -> Vec<String> {
        let mut shared = self.lock();
        if matches!(shared.status, Status::Fixed { .. }) {
            shared.status = Status::Idle;
            return std::mem::take(&mut shared.follow_up);
        }
        Vec::new()
    }

    /// The end of the last fix's `agent.log`, while its results show. The run read it before
    /// it deleted its folder.
    fn fix_log(&self) -> Result<LogTail, &'static str> {
        match &self.lock().status {
            Status::Fixed { run, .. } => Ok(run.log_tail().clone()),
            _ => Err("no fix's results are showing"),
        }
    }

    /// Reads or changes the update state under the lock. `f` must not block: every command
    /// and the schedule wait on this lock.
    pub(crate) fn updates<R>(&self, f: impl FnOnce(&mut Updates) -> R) -> R {
        f(&mut self.lock().updates)
    }

    /// Whether an update check is due at `now`: never while an update installs or the app
    /// quits, when the waiting update is out of [`Updates`] and a check would fetch it again.
    pub(crate) fn update_due(&self, now: Timestamp) -> bool {
        let shared = self.lock();
        shared.quit == Quit::No && shared.updates.due(now)
    }

    /// Installs the waiting update ([`Ready::install`]), unless a sweep or fix runs or the app
    /// is quitting. While it installs, outside the lock, nothing new starts, no check runs and
    /// exits wait ([`Quit::Installing`]). Then the restart's exit may pass, or, when the install
    /// fails or panics, the update waits again with why, and runs may start.
    ///
    /// # Errors
    ///
    /// Why it was refused, or why the install failed.
    pub(crate) fn install_update(&self) -> Result<(), String> {
        let ready = self.claim_restart()?;
        // A panic would otherwise leave the runner installing for good: no run could start and
        // every exit would wait.
        let installed = panic::catch_unwind(AssertUnwindSafe(|| ready.install()))
            .unwrap_or_else(|_| Err("the install stopped unexpectedly".to_owned()));
        let mut shared = self.lock();
        match installed {
            Ok(()) => {
                shared.quit = Quit::Ready;
                Ok(())
            }
            Err(problem) => {
                shared.quit = Quit::No;
                shared.updates.put_back(ready, problem.clone());
                Err(problem)
            }
        }
    }

    /// Takes the waiting update to install it, unless a sweep or fix runs or the app is
    /// quitting, and marks it installing: one check and one write under one lock.
    fn claim_restart(&self) -> Result<Ready, &'static str> {
        let mut shared = self.lock();
        if shared.quit != Quit::No {
            return Err("the app is quitting");
        }
        if shared.status.is_busy() {
            return Err("a sweep or fix is running; restart once it ends");
        }
        let ready = shared.updates.take_ready().ok_or("no update is ready")?;
        shared.quit = Quit::Installing;
        Ok(ready)
    }

    #[cfg(test)]
    fn set(&self, status: Status) {
        self.lock().status = status;
    }

    /// The state holds no invariant a panic could break halfway (each field is replaced
    /// whole), so a poisoned lock is used as it is.
    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Claims the runner as `status` and runs `job` on its own thread with the run's cancel
/// request; the popover is told once it is claimed. When `job` returns, or panics and leaves
/// `panicked` instead, `end` sets the status it ended in, under the lock, and the popover is
/// told again. A panic in `job` must still end there: the status would otherwise stay running
/// for good, and every later start would be refused. `end` itself runs outside that catch, so
/// it must not panic: it only turns the result into a status. `end` returns whether a review of
/// what is open follows, which only a scheduled sweep asks for.
///
/// # Errors
///
/// Fails when the runner cannot be claimed ([`Runner::claim`]).
fn spawn_job<T: Send + 'static>(
    app: &AppHandle,
    status: Status,
    job: impl FnOnce(&AppHandle, &Cancel) -> T + Send + 'static,
    panicked: T,
    end: impl FnOnce(&mut Shared, T) -> bool + Send + 'static,
) -> Result<(), &'static str> {
    let cancel = app.state::<Runner>().claim(status)?;
    changed(app);
    let app = app.clone();
    thread::spawn(move || {
        let done = panic::catch_unwind(AssertUnwindSafe(|| job(&app, &cancel))).unwrap_or(panicked);
        let review = end(&mut app.state::<Runner>().lock(), done);
        changed(&app);
        if review {
            // Refused only when something started meanwhile; the next scheduled sweep tries
            // again.
            start_review(&app).ok();
        }
    });
    Ok(())
}

/// Starts a sweep of every target on its own thread.
///
/// # Errors
///
/// Fails when a sweep or a fix started from the app is already running.
pub(crate) fn start(app: &AppHandle) -> Result<(), &'static str> {
    start_sweep(app, None, false)
}

/// Starts a sweep of `only` those targets (in one sweep folder), or of every target, on its own
/// thread; with `then_review`, a review of what is open follows a sweep that got a verdict for
/// every target it took (`[schedule] review`, for scheduled sweeps only).
fn start_sweep(
    app: &AppHandle,
    only: Option<Vec<String>>,
    then_review: bool,
) -> Result<(), &'static str> {
    let runner = app.state::<Runner>();
    // Read once: the targets shown as pending are the ones the sweep takes, so its place and
    // percentage cannot disagree with an edit made while it starts.
    let config = runner.config();
    let only = still_configured(only, &config);
    if only.as_ref().is_some_and(Vec::is_empty) {
        return Ok(());
    }
    let pending = match &only {
        Some(targets) => targets.clone(),
        None => config.as_ref().map_or_default(target_names),
    };
    spawn_job(
        app,
        sweeping(pending, Timestamp::now()),
        move |app, cancel| {
            let status = run(app, config, only.as_deref(), cancel);
            let review = then_review && matches!(status, Status::Idle) && !cancel.is_cancelled();
            (status, review)
        },
        (
            Status::Failed {
                error: "Last sweep: the sweep stopped unexpectedly".to_owned(),
            },
            false,
        ),
        |shared, (status, review)| {
            shared.status = status;
            review
        },
    )
}

/// Starts a review of every open item on its own thread (`vigil_core::review`). It reads only,
/// so the user can cancel it. A plan it writes waits in the popover for the user's approval,
/// and a notification says so.
///
/// # Errors
///
/// Fails when a sweep, review or fix is running.
pub(crate) fn start_review(app: &AppHandle) -> Result<(), &'static str> {
    let runner = app.state::<Runner>();
    let config = runner.config();
    let expected = vigil_core::expected_review_duration(runner.data_dir());
    spawn_job(
        app,
        reviewing(Timestamp::now(), expected),
        move |app, cancel| {
            let runner = app.state::<Runner>();
            let config = config?;
            // Read before the review writes its own. Best effort: one that cannot be read is no
            // reason to keep a new plan quiet.
            let previous = latest_plan(runner.data_dir()).ok().flatten();
            let mut progress = |p: ReviewProgress| {
                advance_review(&mut runner.lock().status, p);
                changed(app);
            };
            match review(runner.data_dir(), &config, &mut progress, cancel) {
                Ok(Some(plan)) => {
                    if let Some((title, body)) = plan_notification(previous.as_ref(), &plan) {
                        // Best effort, as for a sweep's notification.
                        drop(app.notification().builder().title(title).body(body).show());
                    }
                    Ok(Status::Idle)
                }
                Ok(None) | Err(ReviewError::Cancelled) => Ok(Status::Idle),
                Err(e) => Err(error_chain(&e)),
            }
        },
        Err("the review stopped unexpectedly".to_owned()),
        |shared, done| {
            shared.status = done.unwrap_or_else(|error| Status::Failed {
                error: format!("Last review: {error}"),
            });
            false
        },
    )
}

/// The status of a review that starts at `now` and is `expected` to take that long.
fn reviewing(now: Timestamp, expected: SignedDuration) -> Status {
    Status::Reviewing {
        step: "starting".to_owned(),
        thousandths: 0,
        open_ended: false,
        expected,
        stopping: false,
        started: now,
        step_started: now,
    }
}

/// Moves a running review's status on by one progress event.
fn advance_review(status: &mut Status, progress: ReviewProgress) {
    let Status::Reviewing {
        step,
        thousandths,
        open_ended,
        step_started,
        ..
    } = status
    else {
        return;
    };
    *step = progress.to_string();
    *thousandths = progress.thousandths();
    *open_ended = progress.open_ended();
    *step_started = Timestamp::now();
}

/// The status of a sweep of `pending` that starts at `now`.
fn sweeping(pending: Vec<String>, now: Timestamp) -> Status {
    Status::Sweeping {
        step: "starting".to_owned(),
        current: None,
        done: Vec::new(),
        pending,
        thousandths: 0,
        open_ended: false,
        stopping: false,
        started: now,
        step_started: now,
    }
}

/// Asks the running sweep to stop. It stops its agent and everything it started, keeps the
/// targets already swept, and removes the folder of the one it stopped in; the popover shows
/// it stopping until then.
///
/// # Errors
///
/// Fails when no sweep is running. The popover offers no Cancel for a fix, as a fix stopped
/// halfway could leave a change half made; only quitting ([`quit`]) stops one, and its outcome
/// is then recorded as unknown.
pub(crate) fn cancel_sweep(app: &AppHandle) -> Result<(), &'static str> {
    let runner = app.state::<Runner>();
    let mut shared = runner.lock();
    let (Status::Sweeping { stopping, .. } | Status::Reviewing { stopping, .. }) =
        &mut shared.status
    else {
        return Err("no sweep or review is running");
    };
    *stopping = true;
    shared.cancel.cancel();
    drop(shared);
    changed(app);
    Ok(())
}

/// Quits the app: cancels the sweep or fix that runs, and exits once it has ended, or after
/// [`QUIT_WAIT`]. The wait runs on its own thread, so the app keeps handling events (the tray,
/// the popover) meanwhile. A second request while it waits changes nothing.
pub(crate) fn quit(app: &AppHandle) {
    let runner = app.state::<Runner>();
    {
        let mut shared = runner.lock();
        if shared.quit != Quit::No {
            return;
        }
        shared.cancel.cancel();
        if !shared.status.is_busy() {
            shared.quit = Quit::Ready;
            drop(shared);
            app.exit(0);
            return;
        }
        shared.quit = Quit::Waiting;
    }
    let app = app.clone();
    thread::spawn(move || {
        let runner = app.state::<Runner>();
        let deadline = Instant::now() + QUIT_WAIT;
        // Each sweep and fix thread sets its final status once it has ended, a panic included.
        while runner.lock().status.is_busy() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        runner.lock().quit = Quit::Ready;
        app.exit(0);
    });
}

/// Whether an exit request must wait, and go through [`quit`] instead.
pub(crate) fn must_wait_to_quit(app: &AppHandle) -> bool {
    let runner = app.state::<Runner>();
    let shared = runner.lock();
    must_wait(shared.quit, &shared.status)
}

/// Runs one sweep with the config `start` read, and returns the status it leaves: idle when it
/// was cancelled.
fn run(
    app: &AppHandle,
    config: Result<Config, String>,
    only: Option<&[String]>,
    cancel: &Cancel,
) -> Status {
    let runner = app.state::<Runner>();
    let swept = config.and_then(|config| {
        let mut progress = |p: Progress<'_>| {
            advance(&mut runner.lock().status, &p);
            changed(app);
        };
        let targets = only.map_or(Targets::All, Targets::Among);
        let swept = sweep(runner.data_dir(), &config, targets, &mut progress, cancel);
        match swept {
            Err(SweepError::Cancelled) => Ok(None),
            swept => swept.map(Some).map_err(|e| error_chain(&e)),
        }
    });
    match swept {
        Ok(None) => Status::Idle,
        Ok(Some(reports)) => {
            if let Some((title, body)) = notification(&alerts(&reports)) {
                // Best effort: a notification the user turned off is not an error to show.
                drop(app.notification().builder().title(title).body(body).show());
            }
            verdicts(&reports)
        }
        Err(error) => Status::Failed {
            error: format!("Last sweep: {error}"),
        },
    }
}

/// Moves a running sweep's status on by one progress event: a new target finishes the one
/// before it.
fn advance(status: &mut Status, progress: &Progress<'_>) {
    let Status::Sweeping {
        step,
        current,
        done,
        pending,
        thousandths,
        open_ended,
        step_started,
        ..
    } = status
    else {
        return;
    };
    if let Progress::Target { target } = progress {
        done.extend(current.take());
        pending.retain(|t| t != target);
        *current = Some((*target).to_owned());
    }
    *step = progress.to_string();
    *thousandths = progress.thousandths();
    *open_ended = progress.open_ended();
    *step_started = Timestamp::now();
}

/// Runs the plan of the confirmation numbered `preview`, a fix or a Fix all, on its own thread
/// as one agent run; its results then show as [`Status::Fixed`].
///
/// The plan is the one the confirmation showed, kept since the preview, so nothing the user
/// did not see runs. `run_fix` and `run_fix_all` check under the sweeps lock that it is still
/// current: a sweep, a fix or a dismissal since the preview refuses it.
///
/// # Errors
///
/// Fails when `preview` is not the last confirmation shown, or a sweep or a fix is running;
/// either way the plan is dropped, and the user opens the fix again.
pub(crate) fn start_fix(app: &AppHandle, preview: u64) -> Result<(), String> {
    let runner = app.state::<Runner>();
    let plan = runner.lock().previews.take(preview)?;
    match plan {
        Previewed::One(plan) => {
            let status = fixing(
                plan.fix().summary.clone(),
                target_label(plan.target()),
                FixProgress::labels(plan.agent()),
            );
            spawn_fix(app, status, move |data_dir, progress, cancel| {
                let (record, log) = run_fix(data_dir, &plan, Confirmed::Asked, progress, cancel)
                    .map_err(|e| error_chain(&e))?;
                Ok(FixRun::single(record, log))
            })?;
        }
        Previewed::All(plan) => {
            // One agent at a time (the owner's rule, 2026-11-11): claimed like any fix, so
            // Sweep now, the schedule, Fix and another Fix all are refused until it ends.
            let status = fixing(plan.title(), target_label(plan.target()), plan.labels());
            spawn_fix(app, status, move |data_dir, progress, cancel| {
                let (records, log) =
                    run_fix_all(data_dir, &plan, Confirmed::Asked, progress, cancel)
                        .map_err(|e| error_chain(&e))?;
                Ok(FixRun::all(&plan, records, log))
            })?;
        }
        Previewed::Apply(plan) => start_apply(app, plan)?,
    }
    Ok(())
}

/// Applies the approved plan on its own thread: the status steps through
/// [`ApplyPlan::labels`], and the fix runs' results then show as one [`Status::Fixed`]. Closing
/// them sweeps the targets it fixed ([`close_fix`]). A plan that only dismissed goes back to
/// idle, its items gone from the lists.
fn start_apply(app: &AppHandle, plan: ApplyPlan) -> Result<(), &'static str> {
    let now = Timestamp::now();
    let status = Status::Applying {
        labels: plan.labels(),
        at: 0,
        activity: None,
        started: now,
        step_started: now,
    };
    let fixes = plan.fixes();
    let job = move |app: &AppHandle, cancel: &Cancel| {
        let runner = app.state::<Runner>();
        let mut progress = |p: ApplyProgress| {
            advance_apply(&mut runner.lock().status, &plan, &p);
            changed(app);
        };
        run_apply(
            runner.data_dir(),
            &plan,
            Confirmed::Asked,
            &mut progress,
            cancel,
        )
    };
    let panicked = Err(ApplyError::Stale {
        why: "applying stopped unexpectedly".to_owned(),
    });
    spawn_job(app, status, job, panicked, move |shared, done| {
        end_apply(shared, done, fixes);
        false
    })
}

/// Ends applying a plan of `fixes` fix runs: its results show, and the targets a fix may have
/// changed in place ([`Applied::to_sweep_again`]) wait for the user to close them.
fn end_apply(
    shared: &mut Shared,
    done: Result<(Applied, Option<FixRun>), ApplyError>,
    fixes: usize,
) {
    shared.status = match done {
        Ok((applied, Some(run))) => {
            shared.follow_up = applied.to_sweep_again();
            Status::Fixed {
                title: applied_title(applied.dismissed.len(), fixes),
                place: places(
                    &applied
                        .runs
                        .iter()
                        .map(|r| r.target.as_str())
                        .collect::<Vec<_>>(),
                ),
                run,
                finished: Timestamp::now(),
            }
        }
        Ok((_, None)) | Err(ApplyError::Cancelled) => Status::Idle,
        Err(e) => Status::Failed {
            error: format!("Last plan: {}", error_chain(&e)),
        },
    };
}

/// The title and body of the notification for `plan`, which a review just wrote after
/// `previous`; `None` when it is not news ([`worth_notifying`]): nothing to fix or dismiss, or
/// the same fixes and dismissals as the plan still waiting.
fn plan_notification(previous: Option<&SavedPlan>, plan: &Plan) -> Option<(String, String)> {
    if !worth_notifying(previous, plan) {
        return None;
    }
    let fix = plan.with(Decision::Fix).count();
    let dismiss = plan.with(Decision::Dismiss).count();
    Some((
        format!("A plan is ready: fix {fix}, dismiss {dismiss}"),
        plan.summary.clone(),
    ))
}

/// The results' title of a plan that dismissed `dismissed` findings and ran `fixes` fixes.
fn applied_title(dismissed: usize, fixes: usize) -> String {
    let fixes = if fixes == 1 {
        "1 fix".to_owned()
    } else {
        format!("{fixes} fixes")
    };
    match dismissed {
        0 => format!("The plan: {fixes}"),
        1 => format!("The plan: {fixes}, 1 finding dismissed"),
        n => format!("The plan: {fixes}, {n} findings dismissed"),
    }
}

/// The targets' labels, joined: "This Mac, web".
fn places(targets: &[&str]) -> String {
    let mut labels: Vec<&str> = targets.iter().map(|t| target_label(t)).collect();
    labels.dedup();
    labels.join(", ")
}

/// Moves an applying plan's status on by one progress event.
fn advance_apply(status: &mut Status, plan: &ApplyPlan, progress: &ApplyProgress) {
    let Status::Applying {
        at,
        activity,
        step_started,
        ..
    } = status
    else {
        return;
    };
    match progress.step(plan) {
        Some(step) => {
            *at = step;
            *activity = None;
            *step_started = Timestamp::now();
        }
        None => {
            if let ApplyProgress::Fix(fix) = progress {
                *activity = fix.activity();
            }
        }
    }
}

/// The status of a fix that has just been claimed. Claimed means started: its first step is
/// preparing, whatever the core reports.
fn fixing(title: String, place: &str, labels: Vec<String>) -> Status {
    let now = Timestamp::now();
    Status::Fixing {
        title,
        place: place.to_owned(),
        labels,
        step: FixProgress::Preparing,
        started: now,
        step_started: now,
    }
}

/// Moves a running fix's status on to step `progress`.
fn advance_fix(status: &mut Status, progress: FixProgress) {
    if let Status::Fixing {
        step, step_started, ..
    } = status
    {
        *step = progress;
        *step_started = Timestamp::now();
    }
}

/// Claims the runner for a fix or Fix all as `status` and runs it on its own thread with `run`,
/// which reports its progress and returns how each item ended. Its results then show as
/// [`Status::Fixed`]; a run that ends without them leaves [`Status::Failed`] with why.
fn spawn_fix<F>(app: &AppHandle, status: Status, run: F) -> Result<(), &'static str>
where
    F: FnOnce(&DataDir, &mut dyn FnMut(FixProgress), &Cancel) -> Result<FixRun, String>
        + Send
        + 'static,
{
    spawn_job(
        app,
        status,
        move |app, cancel| {
            let runner = app.state::<Runner>();
            let mut progress = |p: FixProgress| {
                advance_fix(&mut runner.lock().status, p);
                changed(app);
            };
            run(runner.data_dir(), &mut progress, cancel)
        },
        Err("the fix stopped unexpectedly".to_owned()),
        |shared, done| {
            shared.status = finished(&shared.status, done);
            false
        },
    )
}

/// The status a fix leaves when it ends with `done`: its results, under the title and place
/// `status`, the running fix's, showed; or, when it ended without results, [`Status::Failed`]
/// with the reason. Only the fix's own thread changes a [`Status::Fixing`], so `status` is
/// one; anything else is left as it is.
fn finished(status: &Status, done: Result<FixRun, String>) -> Status {
    match (status, done) {
        (Status::Fixing { title, place, .. }, Ok(run)) => Status::Fixed {
            title: title.clone(),
            place: place.clone(),
            run,
            finished: Timestamp::now(),
        },
        (Status::Fixing { .. }, Err(error)) => Status::Failed {
            error: format!("Last fix: {error}"),
        },
        (other, _) => other.clone(),
    }
}

/// Closes the last fix's results, and the popover goes back to where the fix was started.
/// Does nothing unless they show, so a second click, or one that lands after a sweep started,
/// changes nothing.
pub(crate) fn close_fix(app: &AppHandle) {
    let follow_up = app.state::<Runner>().close_results();
    changed(app);
    if !follow_up.is_empty() {
        // Refused only when something started meanwhile; the next sweep confirms the fixes.
        start_sweep(app, Some(follow_up), false).ok();
    }
}

/// The end of the last fix's `agent.log`, while its results show.
///
/// # Errors
///
/// Fails when no fix's results show. The log is kept in memory: the run read it before it
/// deleted its folder.
pub(crate) fn fix_log(app: &AppHandle) -> Result<LogTail, &'static str> {
    app.state::<Runner>().fix_log()
}

/// Idle when every target got a verdict, otherwise the first that did not, and why.
fn verdicts(reports: &[Report]) -> Status {
    reports
        .iter()
        .find_map(|r| {
            let failure = r.failure.as_ref()?;
            Some(Status::Failed {
                error: format!("Last sweep: {}: {failure}", r.target),
            })
        })
        .unwrap_or(Status::Idle)
}

/// Shows that the schedule could not be checked, as `error`, unless that would hide something:
/// a sweep or fix that runs, or a fix's results, which stay until the user closes them or a
/// new run starts. The check runs again every minute, so the failure shows once they are gone.
fn schedule_failed(status: &mut Status, error: String) {
    match status {
        Status::Idle | Status::Failed { .. } => *status = Status::Failed { error },
        Status::Sweeping { .. }
        | Status::Fixing { .. }
        | Status::Fixed { .. }
        | Status::Reviewing { .. }
        | Status::Applying { .. } => {}
    }
}

/// The targets a scheduled sweep takes at `now` ([`Schedule::due_targets`]), each dated by its
/// own last sweep, on disk (`on_disk`, [`last_swept`]) or started by the app (`started`),
/// whichever is later, in sweep order. A target swept on its own (`vigil sweep --target`, the
/// sweep after an applied plan) moves only its own next sweep.
fn due(
    schedule: &Schedule,
    on_disk: Vec<(String, Option<Timestamp>)>,
    started: &BTreeMap<String, Timestamp>,
    now: Timestamp,
) -> Vec<String> {
    let last: Vec<_> = on_disk
        .into_iter()
        .map(|(target, swept)| {
            let last = swept.max(started.get(&target).copied());
            (target, last)
        })
        .collect();
    schedule.due_targets(&last, now)
}

/// `only`, less the targets `config` no longer has, so removing one while its sweep waits
/// (the sweep after a plan) does not refuse the sweep of the others; `None` (every target)
/// as it is. A config that cannot be read leaves it as it is: the sweep then says why.
fn still_configured(
    only: Option<Vec<String>>,
    config: &Result<Config, String>,
) -> Option<Vec<String>> {
    match (only, config) {
        (Some(only), Ok(config)) => {
            let names = target_names(config);
            Some(only.into_iter().filter(|t| names.contains(t)).collect())
        }
        (only, _) => only,
    }
}

/// The title and body of the notification for `alerts`, or `None` when there are none.
fn notification(alerts: &[String]) -> Option<(String, String)> {
    let title = match alerts.len() {
        0 => return None,
        1 => "1 new critical or high finding".to_owned(),
        n => format!("{n} new critical or high findings"),
    };
    let mut body = alerts[..alerts.len().min(ALERT_LINES)].join("\n");
    if alerts.len() > ALERT_LINES {
        body.push_str(&format!("\nand {} more", alerts.len() - ALERT_LINES));
    }
    Some((title, body))
}

/// Tells the popover to ask again, and updates the tray icon.
pub(crate) fn changed(app: &AppHandle) {
    // Best effort: no window may be listening yet.
    drop(app.emit("changed", ()));
    tray::refresh(app);
}

/// First removes the unfinished folders of a sweep the app did not let end, off the main
/// thread; then checks every [`SCHEDULE_CHECK`] whether a scheduled sweep is due, and starts
/// it. The config is read each time, so an edit to the schedule applies without a restart; a
/// config that cannot be read is shown by the popover, and the check waits for it to be fixed.
pub(crate) fn schedule(app: AppHandle) {
    thread::spawn(move || {
        // Best effort: an untidy folder is shown nowhere, and every sweep tries again first.
        drop(clean_up_interrupted(app.state::<Runner>().data_dir()));
        loop {
            thread::sleep(SCHEDULE_CHECK);
            let runner = app.state::<Runner>();
            let Ok(config) = runner.config() else {
                continue;
            };
            let on_disk = match last_swept(runner.data_dir(), &config) {
                Ok(on_disk) => on_disk,
                Err(e) => {
                    // Under one lock, so a running sweep's status is never overwritten. The
                    // failure shows until the next sweep sets the status again.
                    schedule_failed(
                        &mut runner.lock().status,
                        format!("Last sweep: cannot check the schedule: {}", error_chain(&e)),
                    );
                    changed(&app);
                    continue;
                }
            };
            let due = due(
                &config.schedule,
                on_disk,
                &runner.lock().started,
                Timestamp::now(),
            );
            if !due.is_empty() {
                // Refused only when a sweep or fix from the popover is running; this check is
                // then skipped.
                start_sweep(&app, Some(due), config.review_after_sweep).ok();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    use vigil_core::AgentKind;

    #[test]
    fn a_new_target_finishes_the_one_before_it() {
        let mut status = sweeping(
            vec!["mac".to_owned(), "server:web".to_owned()],
            Timestamp::UNIX_EPOCH,
        );
        advance(&mut status, &Progress::Target { target: "mac" });
        advance(&mut status, &Progress::Inventory);
        let Status::Sweeping {
            thousandths,
            open_ended,
            step_started,
            ..
        } = &status
        else {
            panic!("still sweeping");
        };
        assert_eq!((*thousandths, *open_ended), (20, false));
        assert!(
            *step_started > Timestamp::UNIX_EPOCH,
            "each step restarts the clock"
        );
        advance(
            &mut status,
            &Progress::Agent {
                agent: vigil_core::AgentKind::Grok,
                attempt: 1,
                advisories: 3,
            },
        );
        assert!(matches!(
            status,
            Status::Sweeping {
                thousandths: 500,
                open_ended: true,
                ..
            }
        ));
        advance(
            &mut status,
            &Progress::Target {
                target: "server:web",
            },
        );
        let Status::Sweeping {
            step,
            current,
            done,
            pending,
            thousandths,
            open_ended,
            ..
        } = status
        else {
            panic!("still sweeping");
        };
        assert_eq!(step, "sweeping server:web");
        assert_eq!(
            (thousandths, open_ended),
            (0, false),
            "a new target starts at its beginning"
        );
        assert_eq!(current.as_deref(), Some("server:web"));
        assert_eq!(done, ["mac"]);
        assert_eq!(pending, Vec::<String>::new());

        let mut idle = Status::Idle;
        advance(&mut idle, &Progress::Inventory);
        assert!(
            matches!(idle, Status::Idle),
            "only a running sweep advances"
        );
    }

    /// A runner whose data directory is never read.
    fn nowhere() -> Runner {
        Runner::new(DataDir::new("/nowhere"), PathBuf::from("/nowhere"))
    }

    #[test]
    fn the_startup_disk_is_read_once_a_minute() {
        let runner = nowhere();
        let reads = std::cell::Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            None
        };
        assert!(runner.disk_with(read).is_none());
        assert!(runner.disk_with(read).is_none());
        assert_eq!(reads.get(), 1, "the second ask uses the first reading");

        *runner.disk.lock().unwrap() =
            Some((Instant::now().checked_sub(DISK_FRESH).unwrap(), None));
        runner.disk_with(read);
        assert_eq!(reads.get(), 2, "a reading a minute old is read again");
    }

    /// A fix in its first moments.
    fn fixing() -> Status {
        Status::Fixing {
            title: "t".to_owned(),
            place: "This Mac".to_owned(),
            labels: FixProgress::labels(AgentKind::Grok),
            step: FixProgress::Preparing,
            started: Timestamp::UNIX_EPOCH,
            step_started: Timestamp::UNIX_EPOCH,
        }
    }

    #[test]
    fn a_fix_moves_through_its_steps() {
        let mut status = fixing();
        let dir = PathBuf::from("/fixes/x");
        advance_fix(
            &mut status,
            FixProgress::Agent {
                dir: dir.clone(),
                keys: Vec::new(),
            },
        );
        let Status::Fixing {
            step, step_started, ..
        } = &status
        else {
            panic!("still fixing");
        };
        assert!(matches!(step, FixProgress::Agent { dir: d, .. } if *d == dir));
        assert!(
            *step_started > Timestamp::UNIX_EPOCH,
            "each step restarts the clock"
        );
        advance_fix(&mut status, FixProgress::Recording);
        assert!(matches!(
            status,
            Status::Fixing {
                step: FixProgress::Recording,
                ..
            }
        ));
        let mut idle = Status::Idle;
        advance_fix(&mut idle, FixProgress::Recording);
        assert!(matches!(idle, Status::Idle), "only a running fix advances");
    }

    #[test]
    fn an_exit_waits_while_anything_runs_or_quitting_waits() {
        let busy = fixing();
        assert!(must_wait(Quit::No, &busy), "asked to quit while a fix runs");
        assert!(!must_wait(Quit::No, &Status::Idle));
        assert!(
            must_wait(Quit::Waiting, &Status::Idle),
            "a second request while it waits"
        );
        assert!(!must_wait(Quit::Ready, &busy), "the wait itself exits");
    }

    #[test]
    fn one_run_at_a_time_a_fix_all_included() {
        let runner = nowhere();
        let fix_all = || {
            super::fixing(
                "2 fixes in one grok run".to_owned(),
                "This Mac",
                ["preparing the fixes", "curl", "ffmpeg", "recording"]
                    .map(str::to_owned)
                    .to_vec(),
            )
        };
        runner.claim(fix_all()).unwrap();
        assert_eq!(runner.claim(fix_all()).unwrap_err(), "a fix is running");
        assert_eq!(runner.claim(fixing()).unwrap_err(), "a fix is running");
        let sweep = sweeping(Vec::new(), Timestamp::UNIX_EPOCH);
        assert_eq!(runner.claim(sweep.clone()).unwrap_err(), "a fix is running");

        runner.set(Status::Idle);
        runner.claim(sweep).unwrap();
        assert_eq!(runner.claim(fix_all()).unwrap_err(), "a sweep is running");
    }

    #[test]
    fn a_review_moves_on_by_its_steps_and_nothing_else_does() {
        let expected = SignedDuration::from_secs(102);
        let mut status = reviewing(Timestamp::UNIX_EPOCH, expected);
        advance_review(&mut status, ReviewProgress::Listing);
        advance_review(
            &mut status,
            ReviewProgress::Agent {
                agent: vigil_core::AgentKind::Claude,
                attempt: 1,
                items: 25,
            },
        );
        let Status::Reviewing {
            step,
            thousandths,
            open_ended,
            expected: kept,
            step_started,
            ..
        } = &status
        else {
            panic!("still reviewing");
        };
        assert_eq!(step, "claude is reviewing 25 items");
        assert_eq!((*thousandths, *open_ended, *kept), (50, true, expected));
        assert!(*step_started > Timestamp::UNIX_EPOCH);

        let mut idle = Status::Idle;
        advance_review(&mut idle, ReviewProgress::Listing);
        assert!(matches!(idle, Status::Idle));
    }

    #[test]
    fn a_review_or_a_plan_holds_the_runner_too() {
        let runner = nowhere();
        let reviewing = reviewing(Timestamp::UNIX_EPOCH, SignedDuration::from_secs(60));
        runner.claim(reviewing.clone()).unwrap();
        assert!(runner.status().is_busy());
        let sweep = sweeping(Vec::new(), Timestamp::UNIX_EPOCH);
        assert_eq!(
            runner.claim(sweep.clone()).unwrap_err(),
            "a review is running"
        );
        assert_eq!(runner.claim(fixing()).unwrap_err(), "a review is running");

        runner.set(Status::Applying {
            labels: vec!["dismissing 1 item".to_owned()],
            at: 0,
            activity: None,
            started: Timestamp::UNIX_EPOCH,
            step_started: Timestamp::UNIX_EPOCH,
        });
        assert_eq!(runner.claim(sweep).unwrap_err(), "a plan is being applied");
        assert_eq!(
            runner.claim(reviewing).unwrap_err(),
            "a plan is being applied"
        );
    }

    #[test]
    fn closing_an_applied_plan_s_results_hands_over_its_targets_once() {
        let runner = nowhere();
        runner.set(Status::Fixed {
            title: "t".to_owned(),
            place: "This Mac".to_owned(),
            run: partial_run(),
            finished: Timestamp::UNIX_EPOCH,
        });
        runner.lock().follow_up = vec!["mac".to_owned(), "server:web".to_owned()];
        assert_eq!(runner.close_results(), ["mac", "server:web"]);
        assert!(matches!(runner.status(), Status::Idle));
        assert!(runner.close_results().is_empty(), "only once");
    }

    #[test]
    fn an_applied_plan_sweeps_again_only_targets_changed_in_place() {
        let runner = nowhere();
        let run = |target: &str, outcome| vigil_core::AppliedRun {
            target: target.to_owned(),
            keys: Vec::new(),
            outcome,
            summary: String::new(),
            // Refused before the agent started.
            never_started: outcome.is_none(),
        };
        let applied = Applied {
            started: Timestamp::UNIX_EPOCH,
            finished: Some(Timestamp::UNIX_EPOCH),
            skipped: Vec::new(),
            dismissed: Vec::new(),
            runs: vec![
                run("github:o/r", Some(vigil_core::Outcome::Fixed)),
                run("mac", Some(vigil_core::Outcome::Partial)),
                run("server:db", None),
                run("server:web", Some(vigil_core::Outcome::Failed)),
            ],
        };
        end_apply(&mut runner.lock(), Ok((applied, Some(partial_run()))), 4);
        assert!(matches!(runner.status(), Status::Fixed { .. }));
        assert_eq!(runner.close_results(), ["mac"]);

        // Only pull requests: nothing to sweep once the results close.
        let applied = Applied {
            started: Timestamp::UNIX_EPOCH,
            finished: Some(Timestamp::UNIX_EPOCH),
            skipped: Vec::new(),
            dismissed: Vec::new(),
            runs: vec![run("github:o/r", Some(vigil_core::Outcome::Fixed))],
        };
        end_apply(&mut runner.lock(), Ok((applied, Some(partial_run()))), 1);
        assert_eq!(runner.close_results(), Vec::<String>::new());
    }

    #[test]
    fn a_plan_is_notified_once_while_it_waits() {
        let plan = |decision: &str| {
            serde_json::json!({
                "reviewed": "2026-12-15T10:00:00Z",
                "agent": "claude",
                "model": null,
                "summary": "fix sqlite",
                "targets": [],
                "items": [{
                    "key": "00000000000000c1",
                    "findings": ["00000000000000c1"],
                    "target": "mac",
                    "name": "sqlite 3.45",
                    "severity": "high",
                    "known_exploited": false,
                    "fix": "upgrade",
                    "fix_kind": "run",
                    "decision": decision,
                    "reason": "r",
                }],
            })
        };
        let new: Plan = serde_json::from_value(plan("fix")).unwrap();
        assert_eq!(
            plan_notification(None, &new),
            Some((
                "A plan is ready: fix 1, dismiss 0".to_owned(),
                "fix sqlite".to_owned()
            ))
        );
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let dir = tmp.path().join("reviews/20261215T100000Z");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plan.json"), plan("fix").to_string()).unwrap();
        let waiting = latest_plan(&data_dir).unwrap().unwrap();
        assert_eq!(
            plan_notification(Some(&waiting), &new),
            None,
            "the same plan"
        );
        std::fs::write(dir.join("plan.json"), plan("dismiss").to_string()).unwrap();
        let other = latest_plan(&data_dir).unwrap().unwrap();
        assert!(
            plan_notification(Some(&other), &new).is_some(),
            "a new decision"
        );
    }

    #[test]
    fn each_target_is_due_by_its_own_last_sweep() {
        let at = |s: &str| s.parse::<Timestamp>().unwrap();
        let every = Schedule::EveryHours(6.try_into().unwrap());
        let on_disk = vec![
            ("mac".to_owned(), Some(at("2026-12-15T11:00:00Z"))),
            ("github:o/r".to_owned(), Some(at("2026-12-15T05:00:00Z"))),
            ("server:web".to_owned(), None),
            ("server:db".to_owned(), Some(at("2026-12-15T05:00:00Z"))),
        ];
        // The app started a sweep of the database server that wrote no folder for it.
        let started = BTreeMap::from([
            ("server:db".to_owned(), at("2026-12-15T10:00:00Z")),
            ("mac".to_owned(), at("2026-12-15T01:00:00Z")),
        ]);
        let now = at("2026-12-15T12:00:00Z");
        assert_eq!(
            due(&every, on_disk.clone(), &started, now),
            ["github:o/r", "server:web"],
            "the database server, started 2 hours ago by the app, waits"
        );
        // Half an interval after their last sweeps, the Mac and the database server go with
        // the others.
        assert_eq!(
            due(
                &every,
                on_disk.clone(),
                &started,
                at("2026-12-15T14:00:00Z")
            ),
            ["mac", "github:o/r", "server:web", "server:db"]
        );
        assert_eq!(
            due(&Schedule::Manual, on_disk, &started, now),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_waiting_sweep_drops_the_targets_no_longer_configured() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, "[[servers]]\nname = \"web\"\nssh = \"web\"\n").unwrap();
        let config = Ok(Config::load(&path, Path::new("/home")).unwrap());
        let only = vec![
            "mac".to_owned(),
            "server:gone".to_owned(),
            "server:web".to_owned(),
        ];
        assert_eq!(
            still_configured(Some(only.clone()), &config),
            Some(vec!["mac".to_owned(), "server:web".to_owned()])
        );
        assert_eq!(still_configured(None, &config), None);
        let unreadable = Err("cannot read".to_owned());
        assert_eq!(
            still_configured(Some(only.clone()), &unreadable),
            Some(only)
        );
    }

    #[test]
    fn a_sweep_records_when_each_of_its_targets_started() {
        let runner = nowhere();
        let targets = vec!["mac".to_owned(), "server:web".to_owned()];
        runner
            .claim(sweeping(targets.clone(), Timestamp::UNIX_EPOCH))
            .unwrap();
        let started = runner.lock().started.clone();
        assert_eq!(started.keys().cloned().collect::<Vec<_>>(), targets);
        runner.set(Status::Idle);
        runner.claim(fixing()).unwrap();
        assert_eq!(runner.lock().started, started, "a fix is no sweep");
    }

    #[test]
    fn an_applied_plan_is_titled_by_what_it_did() {
        assert_eq!(applied_title(0, 1), "The plan: 1 fix");
        assert_eq!(
            applied_title(1, 2),
            "The plan: 2 fixes, 1 finding dismissed"
        );
        assert_eq!(
            applied_title(3, 2),
            "The plan: 2 fixes, 3 findings dismissed"
        );
        assert_eq!(places(&["mac", "mac", "github:o/r"]), "This Mac, o/r");
    }

    /// A single fix's record, ended `partial`.
    fn partial_run() -> FixRun {
        let record = vigil_core::FixRecord {
            key: "00000000000000c1".parse().unwrap(),
            title: "CVE-1 in sqlite 3.45".to_owned(),
            found: Timestamp::UNIX_EPOCH,
            target: "mac".to_owned(),
            agent: Some(AgentKind::Grok),
            started: Timestamp::UNIX_EPOCH,
            finished: Timestamp::UNIX_EPOCH,
            exit_code: Some(0),
            outcome: vigil_core::Outcome::Partial,
            summary: "no newer sqlite release".to_owned(),
            pull_request: None,
            confirmed: Confirmed::Asked,
        };
        let log = LogTail {
            text: "checked sqlite".to_owned(),
            note: None,
        };
        FixRun::single(record, log)
    }

    #[test]
    fn only_the_last_confirmation_shown_runs_and_only_once() {
        let mut previews = Previews::new();
        let first = previews.keep("first");
        assert_eq!(previews.take(first), Ok("first"));
        assert!(previews.take(first).is_err(), "a plan runs once");

        let older = previews.keep("older");
        let newer = previews.keep("newer");
        assert_ne!(older, newer);
        assert!(
            previews
                .take(older)
                .unwrap_err()
                .starts_with("this confirmation is out of date"),
            "a newer preview replaced it"
        );
        assert_eq!(
            previews.take(newer),
            Ok("newer"),
            "a refused number keeps the plan"
        );
        assert!(previews.take(first).is_err(), "numbers are never reused");
    }

    #[test]
    fn a_finished_fix_keeps_its_results_until_a_new_run_replaces_them() {
        let runner = nowhere();
        runner.claim(fixing()).unwrap();
        let done = finished(&runner.status(), Ok(partial_run()));
        let Status::Fixed {
            title, place, run, ..
        } = &done
        else {
            panic!("a running fix ends with its results: {done:?}");
        };
        assert_eq!((title.as_str(), place.as_str()), ("t", "This Mac"));
        assert!(
            format!("{run:?}").contains("no newer sqlite release"),
            "the run is the one that ended"
        );
        assert!(!done.is_busy(), "results do not hold the runner");
        assert!(
            matches!(finished(&Status::Idle, Ok(partial_run())), Status::Idle),
            "only a running fix ends"
        );
        let failed = finished(&fixing(), Err("cannot save the history".to_owned()));
        let Status::Failed { error } = &failed else {
            panic!("a fix without results keeps its reason: {failed:?}");
        };
        assert_eq!(error, "Last fix: cannot save the history");
        assert!(
            matches!(finished(&Status::Idle, Err("x".to_owned())), Status::Idle),
            "only a running fix fails"
        );

        runner.set(done.clone());
        runner.claim(fixing()).unwrap();
        assert!(
            matches!(runner.status(), Status::Fixing { .. }),
            "a new fix replaces the results"
        );

        runner.close_results();
        assert!(
            matches!(runner.status(), Status::Fixing { .. }),
            "closing changes nothing once a new run started"
        );
        runner.set(done);
        runner.close_results();
        assert!(matches!(runner.status(), Status::Idle), "closed");
    }

    #[test]
    fn the_schedule_s_failure_hides_no_run_and_no_results() {
        let failed = || Status::Failed {
            error: "Last sweep: older".to_owned(),
        };
        let fixed = || finished(&fixing(), Ok(partial_run()));
        for (mut status, shown) in [
            (Status::Idle, true),
            (failed(), true),
            (
                sweeping(vec!["mac".to_owned()], Timestamp::UNIX_EPOCH),
                false,
            ),
            (fixing(), false),
            (fixed(), false),
        ] {
            schedule_failed(
                &mut status,
                "Last sweep: cannot check the schedule".to_owned(),
            );
            let error = match &status {
                Status::Failed { error } => Some(error.as_str()),
                _ => None,
            };
            assert_eq!(
                error == Some("Last sweep: cannot check the schedule"),
                shown,
                "{status:?}"
            );
        }
    }

    #[test]
    fn the_log_shows_only_while_a_fix_s_results_do() {
        let runner = nowhere();
        assert_eq!(
            runner.fix_log().unwrap_err(),
            "no fix's results are showing"
        );
        runner.set(finished(&fixing(), Ok(partial_run())));
        assert_eq!(
            runner.fix_log().unwrap().text,
            "checked sqlite",
            "the run's own log, kept in memory"
        );
    }

    #[test]
    fn an_update_never_installs_while_a_sweep_or_fix_runs() {
        let runner = nowhere();
        runner.claim(fixing()).unwrap();
        assert_eq!(
            runner.claim_restart().unwrap_err(),
            "a sweep or fix is running; restart once it ends"
        );
        runner.set(sweeping(Vec::new(), Timestamp::UNIX_EPOCH));
        assert_eq!(
            runner.claim_restart().unwrap_err(),
            "a sweep or fix is running; restart once it ends"
        );

        runner.set(Status::Idle);
        assert_eq!(runner.claim_restart().unwrap_err(), "no update is ready");
        assert_eq!(
            runner.lock().quit,
            Quit::No,
            "a refused restart leaves the app running"
        );
        runner.claim(fixing()).expect("and runs still start");

        runner.set(Status::Idle);
        runner.lock().quit = Quit::Waiting;
        assert_eq!(runner.claim_restart().unwrap_err(), "the app is quitting");
    }

    #[test]
    fn while_an_update_installs_nothing_starts_no_check_runs_and_exits_wait() {
        let runner = nowhere();
        let now = Timestamp::UNIX_EPOCH;
        assert!(runner.update_due(now), "no check has run yet");
        runner.lock().quit = Quit::Installing;
        assert!(
            !runner.update_due(now),
            "the taken update would be fetched again"
        );
        assert_eq!(runner.claim(fixing()).unwrap_err(), "the app is quitting");
        assert_eq!(runner.claim_restart().unwrap_err(), "the app is quitting");
        assert!(
            must_wait(Quit::Installing, &Status::Idle),
            "an exit could cut the install short"
        );
        runner.lock().quit = Quit::No;
        assert_eq!(
            runner.install_update(),
            Err("no update is ready".to_owned())
        );
        assert_eq!(
            runner.lock().quit,
            Quit::No,
            "a refused install changes nothing"
        );
    }

    #[test]
    fn a_config_that_cannot_be_read_says_why() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        std::fs::write(data_dir.config_file(), "schedule = [").unwrap();
        let error = Runner::new(data_dir, tmp.path().to_owned())
            .config()
            .unwrap_err();
        assert!(error.starts_with("cannot parse config"), "{error}");
        assert!(
            error.contains("line 1"),
            "the parser's own words follow: {error}"
        );
    }

    #[test]
    fn nothing_new_starts_while_quitting() {
        let runner = nowhere();
        runner.lock().quit = Quit::Waiting;
        let refused = runner.claim(fixing());
        assert_eq!(refused.unwrap_err(), "the app is quitting");
    }

    #[test]
    fn a_notification_names_up_to_three_alerts() {
        assert_eq!(notification(&[]), None);
        let one = vec!["mac: CVE-1".to_owned()];
        assert_eq!(
            notification(&one),
            Some((
                "1 new critical or high finding".to_owned(),
                "mac: CVE-1".to_owned()
            ))
        );
        let five: Vec<String> = (1..=5).map(|n| format!("mac: CVE-{n}")).collect();
        let (title, body) = notification(&five).unwrap();
        assert_eq!(title, "5 new critical or high findings");
        assert_eq!(body, "mac: CVE-1\nmac: CVE-2\nmac: CVE-3\nand 2 more");
        let (_, body) = notification(&five[..3]).unwrap();
        assert!(!body.contains("more"), "{body}");
    }
}
