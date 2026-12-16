//! The schedule without the app: `vigil sweep --due` sweeps the targets the schedule in
//! `config.toml` says are due and posts the app's notifications, and `vigil schedule install`
//! has launchd run it every few minutes, as the app checks its schedule while it runs.
//!
//! The launch agent is the one file the CLI writes outside its data folder, and only when asked
//! to: its property list in `~/Library/LaunchAgents`. Its log is in the data folder.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;

use anyhow::Context as _;
use jiff::Timestamp;
use vigil_core::Config;
use vigil_core::DataDir;
use vigil_core::Schedule;
use vigil_core::plain;

/// The launch agent's label, and its property list's name.
pub(crate) const LABEL: &str = "io.github.georgiosdelkos.vigil.cli.sweep";

/// How often launchd runs `vigil sweep --due`, in seconds. The schedule's interval is whole
/// hours, so a quarter of an hour late at most; a check that finds nothing due ends at once.
const EVERY: u32 = 15 * 60;

/// The log of the scheduled runs, in the data folder: what each run printed.
const LOG: &str = "scheduled-sweep.log";

/// The log's size past which a run empties it first, so it never grows without end: launchd
/// appends to it, and many runs a day print a line or more each.
const LOG_LIMIT: u64 = 1 << 20;

/// The program at `real`, or in a debug build the one `test_var` names when set: the CLI's
/// end-to-end tests point `launchctl` and `osascript` at fakes, so no test loads a
/// launch agent or shows a notification. Release builds ignore it, as `VIGIL_TEST_LAUNCH_ROOT`.
fn tool(real: &str, test_var: &str) -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(fake) = std::env::var_os(test_var) {
        return PathBuf::from(fake);
    }
    let _ = test_var;
    PathBuf::from(real)
}

/// The data folder `data_dir` as a full path, as launchd needs it.
fn root(data_dir: &DataDir) -> anyhow::Result<PathBuf> {
    let config = data_dir.config_file();
    let root = config.parent().unwrap_or(Path::new("."));
    std::path::absolute(root).with_context(|| format!("resolve {}", root.display()))
}

/// The targets due now: each dated by its own newest sweep on disk.
pub(crate) fn due(data_dir: &DataDir, config: &Config) -> anyhow::Result<Vec<String>> {
    let on_disk = vigil_core::last_swept(data_dir, config).context("check the schedule")?;
    Ok(vigil_core::due_targets(
        &config.schedule,
        on_disk,
        &BTreeMap::new(),
        Timestamp::now(),
    ))
}

/// Empties the scheduled runs' log once it is past [`LOG_LIMIT`]. Best effort: a log that
/// cannot be emptied is no reason not to sweep.
pub(crate) fn trim_log(data_dir: &DataDir) {
    let Ok(root) = root(data_dir) else {
        return;
    };
    let log = root.join(LOG);
    // Only the log itself, never a file a link in its place points at.
    if fs::symlink_metadata(&log).is_ok_and(|m| m.is_file() && m.len() > LOG_LIMIT) {
        drop(
            fs::OpenOptions::new()
                .write(true)
                .open(&log)
                .and_then(|f| f.set_len(0)),
        );
    }
}

/// The script that shows a notification with the title and body its arguments give.
const NOTIFY: [&str; 3] = [
    "on run argv",
    "display notification (item 2 of argv) with title (item 1 of argv)",
    "end run",
];

/// `osascript` running `script` with `arguments`. `--` ends its options first: an argument
/// that starts with `-e`, a plan's summary say, would otherwise be read as more script.
fn osascript(script: &[&str], arguments: &[&str]) -> Command {
    let mut command = Command::new(tool("/usr/bin/osascript", "VIGIL_TEST_OSASCRIPT"));
    for line in script {
        command.args(["-e", line]);
    }
    command.arg("--").args(arguments);
    command
}

/// Posts a macOS notification with `title` and `body`, as the app does. The text goes to
/// `osascript` as arguments, never into the script, so nothing in it can run as a script.
/// Best effort: notifications the user turned off are no failure.
pub(crate) fn notify(title: &str, body: &str) {
    let body = body.lines().map(plain).collect::<Vec<_>>().join("\n");
    drop(
        osascript(&NOTIFY, &[&plain(title), &body])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    );
}

/// Where the launch agent's property list goes in `home`.
pub(crate) fn plist_path(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist"))
}

/// `text` escaped for an XML text node.
fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The launch agent's property list: run `program --data-dir <root> sweep --due` once loaded
/// and every [`EVERY`] seconds, in the background, its output appended to the log in `root`.
fn property_list(program: &Path, root: &Path) -> String {
    let log = xml(&root.join(LOG).display().to_string());
    let mut arguments = String::new();
    for argument in [
        &program.display().to_string(),
        "--data-dir",
        &root.display().to_string(),
        "sweep",
        "--due",
    ] {
        writeln!(arguments, "\t\t<string>{}</string>", xml(argument))
            .expect("writing to a String does not fail");
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \t<key>Label</key>\n\t<string>{LABEL}</string>\n\
         \t<key>ProgramArguments</key>\n\t<array>\n{arguments}\t</array>\n\
         \t<key>StartInterval</key>\n\t<integer>{EVERY}</integer>\n\
         \t<key>RunAtLoad</key>\n\t<true/>\n\
         \t<key>ProcessType</key>\n\t<string>Background</string>\n\
         \t<key>LowPriorityIO</key>\n\t<true/>\n\
         \t<key>StandardOutPath</key>\n\t<string>{log}</string>\n\
         \t<key>StandardErrorPath</key>\n\t<string>{log}</string>\n\
         </dict>\n</plist>\n"
    )
}

/// The user's launchd domain, `gui/<uid>`.
fn domain() -> anyhow::Result<String> {
    let out = Command::new("/usr/bin/id")
        .arg("-u")
        .stdin(Stdio::null())
        .output()
        .context("run /usr/bin/id -u")?;
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    anyhow::ensure!(
        out.status.success() && !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()),
        "/usr/bin/id -u did not give a user id"
    );
    Ok(format!("gui/{uid}"))
}

/// Runs `launchctl` with `args`; its output goes to stderr, so it never joins a JSON document.
fn launchctl(args: &[&str]) -> anyhow::Result<std::process::ExitStatus> {
    let program = tool("/bin/launchctl", "VIGIL_TEST_LAUNCHCTL");
    Command::new(&program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("run {}", program.display()))
}

/// What `install` did: the property list it wrote, and the data folder of the launch agent it
/// replaced when that one swept another.
pub(crate) struct Installed {
    /// The property list.
    pub(crate) path: PathBuf,
    /// The other data folder the replaced launch agent swept.
    pub(crate) replaced: Option<String>,
}

/// The data folder the property list `text` sweeps, as written by [`property_list`].
fn data_folder_of(text: &str) -> Option<String> {
    let (_, rest) = text.split_once("<string>--data-dir</string>")?;
    let (_, rest) = rest.split_once("<string>")?;
    let (folder, _) = rest.split_once("</string>")?;
    Some(
        folder
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

/// This program's path for launchd: absolute, as launchd starts jobs in `/`, but not resolved
/// through links, so Homebrew's `bin/vigil` stays the link that `brew upgrade` keeps.
fn program() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("find this program's path")?;
    std::path::absolute(&exe).with_context(|| format!("resolve {}", exe.display()))
}

/// Fails for a path a property list cannot hold: XML has no control characters.
fn writable(path: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        !path.display().to_string().chars().any(char::is_control),
        "{} holds a control character, which a launch agent's property list cannot hold",
        plain(&path.display().to_string())
    );
    Ok(())
}

/// `launchctl bootstrap`'s exit status while the job it replaces is still stopping, EIO.
const STILL_STOPPING: i32 = 5;

/// Writes the launch agent for `data_dir` in `home` and loads it, in place of one loaded
/// already. Refused while `config` sweeps by hand only: the agent would never sweep.
pub(crate) fn install(
    home: &Path,
    data_dir: &DataDir,
    config: &Config,
) -> anyhow::Result<Installed> {
    anyhow::ensure!(
        config.schedule != Schedule::Manual,
        "config.toml sweeps by hand only, so a scheduled run would never sweep: set \
         [schedule] every_hours first"
    );
    let program = program()?;
    let root = root(data_dir)?;
    writable(&program)?;
    writable(&root)?;
    let path = plist_path(home);
    let folder = path.parent().expect("the property list is in a folder");
    fs::create_dir_all(folder).with_context(|| format!("create {}", folder.display()))?;
    let replaced = fs::read_to_string(&path)
        .ok()
        .as_deref()
        .and_then(data_folder_of)
        .filter(|before| Path::new(before) != root);
    // Removed first, then created new: a link in its place is replaced, never followed.
    match fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("remove {}", path.display()));
        }
        _ => {}
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut file| {
            std::io::Write::write_all(&mut file, property_list(&program, &root).as_bytes())
        })
        .with_context(|| format!("write {}", path.display()))?;
    let domain = domain()?;
    // Not loaded is no failure: a first install has nothing to unload.
    launchctl(&["bootout", &format!("{domain}/{LABEL}")])?;
    let mut loaded = launchctl(&["bootstrap", &domain, &path.display().to_string()])?;
    // The job just booted out may still be stopping, a sweep it ran say; then bootstrap fails
    // with EIO for a moment.
    for _ in 0..10 {
        if loaded.code() != Some(STILL_STOPPING) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        loaded = launchctl(&["bootstrap", &domain, &path.display().to_string()])?;
    }
    anyhow::ensure!(
        loaded.success(),
        "launchctl bootstrap {domain} {} failed; the file is written, and `vigil schedule \
         uninstall` removes it",
        path.display()
    );
    Ok(Installed { path, replaced })
}

/// Unloads the launch agent and removes its property list from `home`; returns whether there
/// was one. Nothing else is touched: the data folder and its log stay.
pub(crate) fn uninstall(home: &Path) -> anyhow::Result<bool> {
    let path = plist_path(home);
    // Not loaded is no failure: the file may be there without it.
    launchctl(&["bootout", &format!("{}/{LABEL}", domain()?)])?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_property_list_runs_a_due_sweep_of_this_data_folder() {
        let list = property_list(
            Path::new("/opt/homebrew/bin/vigil"),
            Path::new("/Users/me/Library/Application Support/a&b"),
        );
        assert!(list.contains(
            "\t\t<string>/opt/homebrew/bin/vigil</string>\n\t\t<string>--data-dir</string>\n\
             \t\t<string>/Users/me/Library/Application Support/a&amp;b</string>\n\
             \t\t<string>sweep</string>\n\t\t<string>--due</string>\n"
        ));
        assert!(list.contains("<key>StartInterval</key>\n\t<integer>900</integer>"));
        assert!(list.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(list.contains(
            "<key>StandardErrorPath</key>\n\t<string>/Users/me/Library/Application \
             Support/a&amp;b/scheduled-sweep.log</string>"
        ));
        assert!(list.contains(&format!("<string>{LABEL}</string>")));
    }

    #[test]
    fn xml_escapes_what_would_end_a_text_node() {
        assert_eq!(xml("a<b>&c"), "a&lt;b&gt;&amp;c");
    }

    #[test]
    fn text_that_looks_like_an_option_stays_an_argument() {
        let planted = std::env::temp_dir().join(format!("vigil-planted-{}", std::process::id()));
        let body = format!("-edo shell script \"touch {}\"", planted.display());
        let out = osascript(
            &["on run argv", "return item 2 of argv", "end run"],
            &["t", &body],
        )
        .output()
        .expect("osascript runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end(), body);
        assert!(!planted.exists(), "the body ran as script");
    }

    #[test]
    fn the_data_folder_is_read_back_from_the_property_list() {
        let list = property_list(Path::new("/bin/vigil"), Path::new("/Users/me/a&<b>"));
        assert_eq!(data_folder_of(&list).as_deref(), Some("/Users/me/a&<b>"));
        assert_eq!(data_folder_of("<plist/>"), None);
    }

    #[test]
    fn a_path_with_a_control_character_is_refused() {
        assert!(writable(Path::new("/Users/me/vigil")).is_ok());
        let error = writable(Path::new("/Users/me/a\u{1b}[2Jb")).unwrap_err();
        assert!(!error.to_string().contains('\u{1b}'), "{error}");
    }
}
