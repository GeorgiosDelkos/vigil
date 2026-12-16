//! The CLI changes nothing outside its data folder.
//!
//! Each test gives the CLI a home full of the user's files (projects with lockfiles, `~/.ssh`,
//! shell startup files, documents), runs commands that fix nothing, and checks after each one
//! that every file and folder outside the data folder is as it was: the same bytes, mode,
//! modification time and link target, and nothing new. Fixes are the one place Vigil acts on
//! the user's files, and only once confirmed: declining one must change nothing either.
//!
//! On top of that the same commands run under a macOS sandbox profile that kills the CLI, and
//! everything it started, at its first write outside the data folder and its temporary folder,
//! so even a write the snapshot cannot see (to an absolute path elsewhere, an extended
//! attribute, a time stamp set back) fails the test.
//!
//! What neither check sees: writes macOS daemons make on the CLI's behalf (preferences, the
//! Keychain, Launch Services for `report --open`), and what the real `gh`, `ssh` and agents do,
//! since fakes stand in for them. The fake agent's notes folder, `agent/`, is allowed too.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::symlink;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;

use common::text;
use sandbox::Sandbox;

mod common;
#[expect(
    dead_code,
    reason = "the shared home has helpers only the sweep tests use"
)]
mod sandbox;

/// A Mac with a project folder, a repository and two servers, one of them unreachable.
const CONFIG: &str = "agent = \"claude\"\n\n[mac]\nproject_dirs = [\"~/code\"]\n\n\
     [github]\nrepos = [\"o/r\"]\n\n\
     [[servers]]\nname = \"web\"\nssh = \"web\"\n\n\
     [[servers]]\nname = \"down\"\nssh = \"down\"\n";

/// Folders of the home that are not the user's: the CLI's data and temporary folders, and the
/// fake agent's notes, which the agent (not Vigil) writes.
const NOT_THE_USERS: [&str; 3] = ["data", "tmp", "agent"];

/// What the test knows about one entry of the home. Reading changes none of it; the change
/// time moves with any change to the entry's content or metadata, extended attributes included.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    mode: u32,
    owner: (u32, u32),
    inode: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    /// A file's bytes, a link's target, or nothing for a folder.
    content: Vec<u8>,
}

impl Entry {
    fn of(path: &Path) -> Self {
        let meta = fs::symlink_metadata(path).expect("the entry is there");
        let content = if meta.file_type().is_symlink() {
            fs::read_link(path)
                .expect("a link has a target")
                .into_os_string()
                .into_encoded_bytes()
        } else if meta.is_file() {
            fs::read(path).expect("the file is readable")
        } else {
            Vec::new()
        };
        Self {
            mode: meta.mode(),
            owner: (meta.uid(), meta.gid()),
            inode: meta.ino(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
            content,
        }
    }
}

/// The home itself and every entry under it but the folders in [`NOT_THE_USERS`], by path
/// relative to it.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut entries = BTreeMap::new();
    entries.insert(PathBuf::new(), Entry::of(root));
    walk(root, root, &mut entries);
    entries
}

fn walk(root: &Path, dir: &Path, entries: &mut BTreeMap<PathBuf, Entry>) {
    for child in fs::read_dir(dir).expect("the home is readable") {
        let path = child.expect("the home is readable").path();
        let relative = path.strip_prefix(root).expect("under the root").to_owned();
        if dir == root && NOT_THE_USERS.iter().any(|name| relative == Path::new(name)) {
            continue;
        }
        let is_dir = fs::symlink_metadata(&path)
            .expect("the entry is there")
            .is_dir();
        entries.insert(relative, Entry::of(&path));
        if is_dir {
            walk(root, &path, entries);
        }
    }
}

/// What changed between two snapshots, one line per entry, or an empty string.
fn changes(before: &BTreeMap<PathBuf, Entry>, after: &BTreeMap<PathBuf, Entry>) -> String {
    let mut lines = String::new();
    for (path, entry) in before {
        match after.get(path) {
            None => lines.push_str(&format!("removed {}\n", path.display())),
            Some(now) if now != entry => lines.push_str(&format!(
                "changed {}: {:?} -> {:?}\n",
                path.display(),
                (
                    entry.mode,
                    entry.owner,
                    entry.inode,
                    entry.modified,
                    entry.changed
                ),
                (now.mode, now.owner, now.inode, now.modified, now.changed)
            )),
            Some(_) => {}
        }
    }
    for path in after.keys().filter(|path| !before.contains_key(*path)) {
        lines.push_str(&format!("added {}\n", path.display()));
    }
    lines
}

/// A sandbox home holding the user's files around the fakes.
fn home() -> Sandbox {
    let sandbox = Sandbox::new(CONFIG);
    let root = sandbox.path();
    let files = [
        ("code/app/package.json", "{\"name\": \"app\"}\n"),
        (
            "code/app/package-lock.json",
            "{\"lockfileVersion\": 3, \"packages\": {\"node_modules/lodash\": \
             {\"version\": \"4.17.20\"}}}\n",
        ),
        (
            "code/tool/Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"time\"\nversion = \"0.1.0\"\n",
        ),
        ("code/tool/src/main.rs", "fn main() {}\n"),
        ("code/tool/.git/HEAD", "ref: refs/heads/main\n"),
        (".ssh/config", "Host web\n  HostName 192.0.2.1\n"),
        (".ssh/id_ed25519", "not a real key\n"),
        (".ssh/known_hosts", "192.0.2.1 ssh-ed25519 AAAA\n"),
        (".zshrc", "export SECRET=1\n"),
        (".gitconfig", "[user]\n  name = someone\n"),
        (
            ".config/gh/hosts.yml",
            "github.com:\n  oauth_token: not-a-token\n",
        ),
        ("Documents/notes.txt", "my notes\n"),
        ("Library/Preferences/com.example.plist", "<plist/>\n"),
    ];
    for (rel, body) in files {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().expect("a file has a folder")).expect("writable");
        fs::write(&path, body).expect("writable");
    }
    symlink(
        root.join("Documents/notes.txt"),
        root.join("code/app/notes"),
    )
    .expect("writable");
    // The user's TCC database, which the keyboard check reads with sqlite3. In its default
    // journal mode a read-only open writes nothing beside it. (macOS keeps the real one in WAL
    // mode, where every reader marks the shared-memory file tccd keeps open; that is how SQLite
    // reads one, and a read that skipped it could miss a grant not yet checkpointed.)
    let tcc = root.join("Library/Application Support/com.apple.TCC");
    fs::create_dir_all(&tcc).expect("writable");
    let out = Command::new("/usr/bin/sqlite3")
        .arg(tcc.join("TCC.db"))
        .arg(
            "create table access (service text, client text, client_type integer, \
             auth_value integer, csreq blob); \
             insert into access values ('kTCCServiceListenEvent', '/Applications/Tapper.app', \
             1, 2, null);",
        )
        .output()
        .expect("sqlite3 runs");
    assert!(out.status.success(), "{}", text(&out.stderr));
    fs::create_dir_all(root.join("tmp")).expect("writable");
    sandbox
}

/// The CLI with the home, its own temporary folder, no input, the fake agent in `mode`, and
/// `args`; under `sandbox-exec` with `profile` when given.
fn run(sandbox: &Sandbox, mode: &str, args: &[&str], answer: Option<&str>) -> Output {
    run_in(sandbox, mode, args, answer, None)
}

fn run_in(
    sandbox: &Sandbox,
    mode: &str,
    args: &[&str],
    answer: Option<&str>,
    profile: Option<&str>,
) -> Output {
    let cli = sandbox.command(mode);
    let mut command = match profile {
        None => cli,
        Some(profile) => {
            let mut outer = Command::new("/usr/bin/sandbox-exec");
            outer.arg("-p").arg(profile).arg(cli.get_program());
            outer.args(cli.get_args());
            for (key, value) in cli.get_envs() {
                match value {
                    Some(value) => outer.env(key, value),
                    None => outer.env_remove(key),
                };
            }
            outer
        }
    };
    command
        .args(args)
        .env("TMPDIR", sandbox.path().join("tmp"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match answer {
        None => command.stdin(Stdio::null()).output().expect("the CLI runs"),
        Some(answer) => sandbox.at_terminal(&command, answer),
    }
}

/// The keys of the open issues in the newest report of the target folder `target`.
fn issue_keys(sandbox: &Sandbox, target: &str) -> Vec<String> {
    sandbox.newest_report(target)["issues"]
        .as_array()
        .expect("a report lists its issues")
        .iter()
        .map(|issue| {
            issue["key"]
                .as_str()
                .expect("an issue has a key")
                .to_owned()
        })
        .collect()
}

/// One command to run: the fake agent's mode, the arguments, the answer on stdin, and what its
/// error says when it does not end well, so it cannot fail early for another reason and pass
/// the test by doing nothing.
struct Step {
    mode: &'static str,
    args: Vec<String>,
    answer: Option<&'static str>,
    /// Empty when the command succeeds.
    error: &'static str,
}

/// Every command that fixes nothing, in an order where each has something to work on. `key`
/// and `other` are open issues on server:web. The declined fixes end "not confirmed"; the
/// advisories fail on the dead proxy and the full sweep on server:down, after doing the rest.
fn steps(key: &str, other: &str) -> Vec<Step> {
    let step = |mode, args: &[&str], answer, error| Step {
        mode,
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        answer,
        error,
    };
    let declined = "not confirmed; nothing was run";
    vec![
        step("ok", &["config"], None, ""),
        step("ok", &["inventory"], None, ""),
        step(
            "ok",
            &[
                "advisories",
                "--package",
                "npm:lodash",
                "--product",
                "openssl",
            ],
            None,
            "feed request(s) failed",
        ),
        step("server-issues", &["sweep"], None, "server:down"),
        step("ok", &["status"], None, ""),
        step("ok", &["status", "--json"], None, ""),
        step("ok", &["findings"], None, ""),
        step("ok", &["findings", "--json"], None, ""),
        step("ok", &["show", key], None, ""),
        step("ok", &["show", key, "--json"], None, ""),
        step("ok", &["report"], None, ""),
        step("ok", &["report", "--terminal"], None, ""),
        step("ok", &["usage"], None, ""),
        step("ok", &["usage", "--json"], None, ""),
        step("review", &["review"], None, ""),
        step("review", &["review", "--json"], None, ""),
        step("ok", &["apply"], Some("n\n"), declined),
        step("ok", &["fix", key], Some("n\n"), declined),
        step("ok", &["fix", "all", "server:web"], Some("n\n"), declined),
        step("ok", &["dismiss", other, "--reason", "patched"], None, ""),
        step("ok", &["undismiss", other], None, ""),
        step("ok", &["fixed", other, "--note", "by hand"], None, ""),
        step("ok", &["sweep", "--target", "server:web"], None, ""),
        step("ok", &["set", "schedule", "6"], None, ""),
        step(
            "ok",
            &["set", "model", "claude", "claude-opus-5-5"],
            None,
            "",
        ),
        step("ok", &["set", "history", "2025-01-31"], None, ""),
        step("ok", &["set", "history", "yesterday"], None, "history"),
        step("ok", &["target", "add", "repo", "o/r"], None, ""),
        step("ok", &["target", "remove", "repo", "o/r"], None, ""),
        step("ok", &["target", "add", "folder", "~/code"], None, ""),
        step("ok", &["target", "remove", "folder", "~/code"], None, ""),
        step("ok", &["set", "schedule", "manual"], None, ""),
        step("ok", &["set", "agent", "claude"], None, ""),
        step("ok", &["set", "review", "off"], None, ""),
        step(
            "ok",
            &["set", "job", "fix", "claude", "--effort", "high"],
            None,
            "",
        ),
        step("ok", &["target", "add", "server", "extra"], None, ""),
        step("ok", &["target", "remove", "server", "extra"], None, ""),
    ]
}

#[test]
fn no_command_but_a_confirmed_fix_changes_a_file_outside_the_data_folder() {
    let sandbox = home();
    let before = snapshot(sandbox.path());
    assert!(
        before.len() > 20,
        "the home holds the user's files: {before:?}"
    );

    // A first sweep gives the later commands findings to work on.
    let out = run(&sandbox, "server-issues", &["sweep"], None);
    assert!(
        changes(&before, &snapshot(sandbox.path())).is_empty(),
        "{}",
        text(&out.stderr)
    );
    let keys = issue_keys(&sandbox, "server-web");
    assert_eq!(keys.len(), 2, "{}", text(&out.stderr));

    for step in steps(&keys[0], &keys[1]) {
        let args: Vec<&str> = step.args.iter().map(String::as_str).collect();
        let out = run(&sandbox, step.mode, &args, step.answer);
        ended_as_expected(&step, &out);
        let changed = changes(&before, &snapshot(sandbox.path()));
        assert!(
            changed.is_empty(),
            "`vigil {}` changed the user's files:\n{changed}stderr: {}",
            args.join(" "),
            text(&out.stderr)
        );
        let left: Vec<_> = fs::read_dir(sandbox.path().join("tmp"))
            .expect("the temporary folder is there")
            .collect();
        assert!(
            left.is_empty(),
            "`vigil {}` left temporary files: {left:?}",
            args.join(" ")
        );
    }
    // The commands did their work, in the data folder.
    assert!(sandbox.path().join("data/report.html").is_file());
    assert!(sandbox.path().join("data/state/dismissals.json").is_file());
}

#[test]
fn init_writes_only_its_data_folder() {
    let sandbox = home();
    let before = snapshot(sandbox.path());
    let fresh = sandbox.path().join("data/fresh");
    let out = Command::new(env!("CARGO_BIN_EXE_vigil"))
        .arg("--data-dir")
        .arg(&fresh)
        .arg("init")
        .env("HOME", sandbox.path())
        .env("TMPDIR", sandbox.path().join("tmp"))
        .stdin(Stdio::null())
        .output()
        .expect("the CLI runs");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(fresh.join("config.toml").is_file());
    assert_eq!(changes(&before, &snapshot(sandbox.path())), "");
}

#[test]
fn a_link_in_the_data_folder_does_not_carry_a_write_out_of_it() {
    let sandbox = home();
    // server:down has no verdict, so the sweep fails; the others have their reports.
    let out = run(&sandbox, "server-issues", &["sweep"], None);
    assert!(
        sandbox.newest_report_path("server-web").is_file(),
        "{}",
        text(&out.stderr)
    );
    let target = sandbox.path().join("Documents/notes.txt");
    let report = sandbox.path().join("data/report.html");
    symlink(&target, &report).expect("writable");
    let before = snapshot(sandbox.path());

    let out = run(&sandbox, "ok", &["report"], None);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        fs::read_to_string(&target).expect("the notes are there"),
        "my notes\n"
    );
    // The report took the link's place.
    assert!(
        fs::symlink_metadata(&report)
            .expect("the report is there")
            .is_file()
    );
    assert_eq!(changes(&before, &snapshot(sandbox.path())), "");
}

/// Links in place of the files Vigil writes in its data folder, each to a file of the user's
/// outside it: the state files the commands append to or replace, a replace's temporary file,
/// and an older sweep's folder. Every write goes to the data folder, never through a link.
#[test]
fn links_in_the_state_and_sweeps_folders_carry_no_write_out_of_the_data_folder() {
    let sandbox = home();
    let out = run(&sandbox, "server-issues", &["sweep"], None);
    let keys = issue_keys(&sandbox, "server-web");
    assert_eq!(keys.len(), 2, "{}", text(&out.stderr));

    let state = sandbox.path().join("data/state");
    fs::create_dir_all(&state).expect("writable");
    let mut planted = Vec::new();
    for name in [
        "fixes.jsonl",
        "usage.jsonl",
        "dismissals.json",
        ".dismissals.json.partial",
        ".lock",
    ] {
        let target = sandbox.path().join(format!("Documents/{name}.mine"));
        // What each would hold of Vigil's, so it is read as Vigil's own.
        let mine = if name == "dismissals.json" {
            "{}\n"
        } else {
            "\n"
        };
        fs::write(&target, mine).expect("writable");
        drop(fs::remove_file(state.join(name)));
        symlink(&target, state.join(name)).expect("writable");
        planted.push((target, mine));
    }
    // An older sweep's folder that is a link to a folder of the user's: retention removes the
    // link, never what it points at.
    let mine = sandbox.path().join("Documents/old-sweep");
    fs::create_dir_all(&mine).expect("writable");
    fs::write(mine.join("kept.txt"), "kept\n").expect("writable");
    symlink(
        &mine,
        sandbox.path().join("data/sweeps/2000-01-01T00-00-00Z"),
    )
    .expect("writable");
    let before = snapshot(sandbox.path());

    for args in [
        &["dismiss", &keys[1], "--reason", "patched"][..],
        &["fixed", &keys[0], "--note", "by hand"],
        &["undismiss", &keys[1]],
        &["sweep"],
        &["review"],
        &["usage"],
    ] {
        let mode = if args[0] == "review" {
            "review"
        } else {
            "server-issues"
        };
        let out = run(&sandbox, mode, args, None);
        // Each did its work, so a refusal cannot pass for safety; the sweep is incomplete
        // only for server:down.
        let expected = if args[0] == "sweep" { 3 } else { 0 };
        assert_eq!(
            out.status.code(),
            Some(expected),
            "`vigil {}`: {}",
            args.join(" "),
            text(&out.stderr)
        );
        for (target, mine) in &planted {
            assert_eq!(
                fs::read_to_string(target).expect("still there"),
                *mine,
                "`vigil {}` wrote through a link to {}: {}",
                args.join(" "),
                target.display(),
                text(&out.stderr)
            );
        }
        assert_eq!(
            changes(&before, &snapshot(sandbox.path())),
            "",
            "`vigil {}`: {}",
            args.join(" "),
            text(&out.stderr)
        );
    }
    assert!(
        mine.join("kept.txt").is_file(),
        "the user's folder is there"
    );

    // A link in place of a whole folder of Vigil's is refused before anything is written.
    let state = sandbox.path().join("data/state");
    fs::remove_dir_all(&state).expect("writable");
    let elsewhere = sandbox.path().join("Documents");
    symlink(&elsewhere, &state).expect("writable");
    let before = snapshot(sandbox.path());
    let out = run(
        &sandbox,
        "ok",
        &["dismiss", &keys[1], "--reason", "patched"],
        None,
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("not the folder Vigil makes there"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(changes(&before, &snapshot(sandbox.path())), "");
}

/// Fails unless `out` is how `step` ends: success, or a failure whose error names
/// [`Step::error`].
fn ended_as_expected(step: &Step, out: &Output) {
    let stderr = text(&out.stderr);
    let command = step.args.join(" ");
    if step.error.is_empty() {
        assert!(out.status.success(), "`vigil {command}` failed: {stderr}");
    } else {
        assert!(
            !out.status.success() && stderr.contains(step.error),
            "`vigil {command}` should fail with {:?}: {:?} {stderr}",
            step.error,
            out.status
        );
    }
}

/// A sandbox profile that allows everything but writes outside `allowed`, and kills the
/// process at the first such write.
fn profile(allowed: &[&Path]) -> String {
    let mut profile = String::from("(version 1)\n(allow default)\n");
    profile.push_str("(deny file-write* (with send-signal SIGKILL)\n");
    profile.push_str("  (require-not (require-any\n");
    for path in allowed {
        let path = fs::canonicalize(path).expect("the folder is there");
        profile.push_str(&format!("    (subpath {:?})\n", path.display().to_string()));
    }
    // The null device, the terminal and the tracing helper every process opens to write.
    profile.push_str("    (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\")\n    (regex #\"^/dev/fd/\")\n");
    profile.push_str(")))\n");
    profile
}

#[test]
fn macos_kills_any_write_outside_the_data_and_temporary_folders() {
    let sandbox = home();
    let data = sandbox.path().join("data");
    let tmp = sandbox.path().join("tmp");
    let agent = sandbox.path().join("agent");
    // The fake agent keeps its notes in agent/; the real agent of a sweep writes only to its
    // bundle, which is in the data folder.
    let profile = profile(&[&data, &tmp, &agent]);

    // The profile works: a write outside is killed.
    let out = Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(&profile)
        .args(["/usr/bin/touch"])
        .arg(sandbox.path().join("Documents/touched"))
        .output()
        .expect("sandbox-exec runs");
    // Killed, not refused: inside another sandbox, sandbox-exec cannot start (exit 71), and
    // every check below would pass without one.
    assert_eq!(out.status.signal(), Some(9), "{}", text(&out.stderr));
    assert!(!sandbox.path().join("Documents/touched").exists());

    let out = run_in(&sandbox, "server-issues", &["sweep"], None, Some(&profile));
    assert!(out.status.code().is_some(), "{}", text(&out.stderr));
    let keys = issue_keys(&sandbox, "server-web");
    for step in steps(&keys[0], &keys[1]) {
        let args: Vec<&str> = step.args.iter().map(String::as_str).collect();
        let out = run_in(&sandbox, step.mode, &args, step.answer, Some(&profile));
        assert_eq!(
            out.status.signal(),
            None,
            "`vigil {}` was killed for a write outside its folders: {}",
            args.join(" "),
            text(&out.stderr)
        );
        ended_as_expected(&step, &out);
    }
}

#[test]
fn a_scheduled_sweep_writes_only_its_data_folder_and_install_only_its_launch_agent() {
    let sandbox = home();
    let agents = sandbox.path().join("Library/LaunchAgents");
    fs::create_dir_all(&agents).expect("the home is writable");
    let config = sandbox.path().join("data/config.toml");
    let mut text_of = fs::read_to_string(&config).expect("the config is there");
    text_of.push_str("\n[schedule]\nevery_hours = 6\n");
    fs::write(&config, text_of).expect("the config is writable");
    let before = snapshot(sandbox.path());

    // Every target is due; one of them, server:down, cannot be reached.
    let out = run(&sandbox, "server-issues", &["sweep", "--due"], None);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert_eq!(changes(&before, &snapshot(sandbox.path())), "");

    let out = run(&sandbox, "ok", &["schedule", "install"], None);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let installed = changes(&before, &snapshot(sandbox.path()));
    let lines: Vec<&str> = installed.lines().collect();
    assert_eq!(lines.len(), 2, "{installed}");
    assert!(
        lines[0].starts_with("changed Library/LaunchAgents: "),
        "{installed}"
    );
    assert_eq!(
        lines[1],
        "added Library/LaunchAgents/io.github.georgiosdelkos.vigil.cli.sweep.plist"
    );

    let out = run(&sandbox, "ok", &["schedule", "uninstall"], None);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let left = changes(&before, &snapshot(sandbox.path()));
    assert_eq!(left.lines().count(), 1, "{left}");
    assert!(
        left.starts_with("changed Library/LaunchAgents: "),
        "only its folder's time: {left}"
    );
}
