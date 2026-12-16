//! The schedule without the app: `sweep --due` sweeps what is due and notifies as the app
//! does, and `schedule install|uninstall` write and remove the launch agent's property list.
//! The fake `osascript` and `launchctl` only note their arguments ([`Sandbox::called`]).

use common::text;
use sandbox::Sandbox;

mod common;
#[expect(
    dead_code,
    reason = "the shared home has helpers only the sweep tests use"
)]
mod sandbox;

/// A server with two issues, swept every 6 hours, without the review after it.
const EVERY_6_HOURS: &str = "agent = \"claude\"\n\n[schedule]\nevery_hours = 6\nreview = \
                             false\n\n[[servers]]\nname = \"web\"\nssh = \"web\"\n";

#[test]
fn a_due_sweep_sweeps_what_is_due_once_and_notifies() {
    let sandbox = Sandbox::new(EVERY_6_HOURS);
    let out = sandbox.cli("server-issues", &["--json", "sweep", "--due"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        doc["due"],
        serde_json::json!(["mac", "server:web"]),
        "{doc}"
    );
    assert_eq!(doc["reports"].as_array().map(Vec::len), Some(2), "{doc}");
    let runs = sandbox.runs();

    let notes = sandbox.called("osascript");
    assert_eq!(notes.len(), 1, "one notification: {notes:?}");
    let call = &notes[0];
    assert_eq!(
        call[..7],
        [
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            "--"
        ],
        "the text is an argument, never the script: {call:?}"
    );
    assert_eq!(call[7], "1 new critical or high finding", "{call:?}");
    assert!(call[8].starts_with("server:web: "), "{call:?}");

    // Swept a moment ago: nothing is due, and nothing runs.
    let again = sandbox.cli("server-issues", &["sweep", "--due"]);
    assert!(again.status.success(), "{}", text(&again.stderr));
    assert!(text(&again.stderr).contains("nothing is due"));
    assert_eq!(sandbox.runs(), runs, "no agent ran");
    assert_eq!(sandbox.called("osascript").len(), 1, "no notification");
}

#[test]
fn a_due_sweep_reviews_after_it_and_notifies_a_new_plan() {
    let config = EVERY_6_HOURS.replace("review = false\n", "");
    let sandbox = Sandbox::new(&config);
    let out = sandbox.cli("due", &["--json", "sweep", "--due"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["plan"]["summary"], "Fix 1, dismiss 1.", "{doc}");
    let titles: Vec<String> = sandbox
        .called("osascript")
        .into_iter()
        .map(|call| call[7].clone())
        .collect();
    assert_eq!(
        titles,
        [
            "1 new critical or high finding",
            "A plan is ready: fix 1, dismiss 1"
        ]
    );

    // Scheduled, the agent runs as restricted as when asked: each sweep reads and writes only
    // its findings, and the review only its decisions.
    let mut logs = Vec::new();
    for sweep in std::fs::read_dir(sandbox.path().join("data/sweeps")).unwrap() {
        for target in std::fs::read_dir(sweep.unwrap().path())
            .into_iter()
            .flatten()
        {
            let log = target.unwrap().path().join("agent-1.log");
            if log.is_file() {
                logs.push(std::fs::read_to_string(log).unwrap());
            }
        }
    }
    assert_eq!(logs.len(), 2, "the Mac and server:web");
    for log in &logs {
        assert!(log.contains("--permission-mode dontAsk"), "{log}");
        assert!(log.contains("Edit(./findings.json)"), "{log}");
        assert!(!log.contains("bypassPermissions"), "{log}");
    }
    let review = sandbox.seen("args");
    assert!(review.contains("Edit(./decisions.json)"), "{review}");
    assert!(!review.contains("bypassPermissions"), "{review}");
}

#[test]
fn by_hand_only_nothing_is_due_and_no_launch_agent_is_installed() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.cli("ok", &["sweep", "--due"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("nothing is due"));
    assert_eq!(sandbox.runs(), "", "no agent ran");

    let out = sandbox.cli("ok", &["schedule", "install"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("set [schedule] every_hours first"),
        "{}",
        text(&out.stderr)
    );
    assert!(!sandbox.path().join("Library").exists(), "nothing written");
    assert!(sandbox.called("launchctl").is_empty(), "nothing loaded");

    let both = sandbox.cli("ok", &["sweep", "--due", "--target", "mac"]);
    assert_eq!(both.status.code(), Some(2));
}

#[test]
fn install_writes_and_loads_one_launch_agent_and_uninstall_removes_it() {
    let sandbox = Sandbox::new(EVERY_6_HOURS);
    let out = sandbox.cli("ok", &["schedule", "install"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let plist = sandbox
        .path()
        .join("Library/LaunchAgents/io.github.georgiosdelkos.vigil.cli.sweep.plist");
    assert_eq!(text(&out.stdout).trim(), plist.display().to_string());
    let lint = std::process::Command::new("/usr/bin/plutil")
        .arg("-lint")
        .arg(&plist)
        .output()
        .unwrap();
    assert!(lint.status.success(), "{}", text(&lint.stdout));
    let list = std::fs::read_to_string(&plist).unwrap();
    let data = sandbox.path().join("data").display().to_string();
    for part in [
        format!("<string>{}</string>", env!("CARGO_BIN_EXE_vigil")),
        format!("<string>--data-dir</string>\n\t\t<string>{data}</string>"),
        "<string>sweep</string>\n\t\t<string>--due</string>".to_owned(),
        format!("<string>{data}/scheduled-sweep.log</string>"),
    ] {
        assert!(list.contains(&part), "{part} in {list}");
    }
    let calls = sandbox.called("launchctl");
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(calls[0][0], "bootout");
    assert!(
        calls[0][1].starts_with("gui/")
            && calls[0][1].ends_with("/io.github.georgiosdelkos.vigil.cli.sweep"),
        "{calls:?}"
    );
    assert_eq!(calls[1][0], "bootstrap");
    assert_eq!(calls[1][2], plist.display().to_string());

    // Again, in place of the one loaded.
    assert!(sandbox.cli("ok", &["schedule", "install"]).status.success());

    let out = sandbox.cli("ok", &["--json", "schedule", "uninstall"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["removed"], plist.display().to_string());
    assert!(!plist.exists());
    assert_eq!(sandbox.called("launchctl").last().unwrap()[0], "bootout");
    let out = sandbox.cli("ok", &["schedule", "uninstall"]);
    assert!(out.status.success());
    assert!(text(&out.stderr).contains("no launch agent was installed"));
}

#[test]
fn a_long_log_is_emptied_before_a_scheduled_run() {
    let sandbox = Sandbox::new(EVERY_6_HOURS);
    let log = sandbox.path().join("data/scheduled-sweep.log");
    std::fs::write(&log, vec![b'x'; (1 << 20) + 1]).unwrap();
    assert!(sandbox.cli("ok", &["sweep", "--due"]).status.success());
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
    std::fs::write(&log, "kept\n").unwrap();
    assert!(sandbox.cli("ok", &["sweep", "--due"]).status.success());
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "kept\n");
}

#[test]
fn a_due_sweep_while_another_runs_waits_for_the_next_run() {
    let sandbox = Sandbox::new(EVERY_6_HOURS);
    let sweeps = sandbox.path().join("data/sweeps");
    std::fs::create_dir_all(&sweeps).unwrap();
    let lock = std::fs::File::create(sweeps.join(".lock")).unwrap();
    lock.try_lock().expect("nothing else holds the lock");
    let out = sandbox.cli("server-issues", &["sweep", "--due"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("the next run sweeps what is due then"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(sandbox.runs(), "", "no agent ran");
    assert!(sandbox.called("osascript").is_empty(), "no notification");
    drop(lock);
}

#[test]
fn an_incomplete_due_sweep_notifies_what_it_found_and_reviews_nothing() {
    let sandbox = Sandbox::new(
        "agent = \"claude\"\n\n[schedule]\nevery_hours = 6\n\n[[servers]]\nname = \"web\"\n\
         ssh = \"web\"\n\n[[servers]]\nname = \"down\"\nssh = \"down\"\n",
    );
    let out = sandbox.cli("due", &["--json", "sweep", "--due"]);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(doc.get("plan").is_none(), "no review: {doc}");
    assert!(!sandbox.path().join("data/reviews").exists(), "no review");
    let titles: Vec<String> = sandbox
        .called("osascript")
        .into_iter()
        .map(|call| call[7].clone())
        .collect();
    assert_eq!(titles, ["1 new critical or high finding"]);
}

#[test]
fn a_failed_load_says_so_and_a_link_in_the_way_is_replaced_not_followed() {
    let sandbox = Sandbox::new(EVERY_6_HOURS);
    let agents = sandbox.path().join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    let elsewhere = sandbox.path().join("elsewhere.plist");
    std::fs::write(&elsewhere, "kept\n").unwrap();
    let plist = agents.join("io.github.georgiosdelkos.vigil.cli.sweep.plist");
    std::os::unix::fs::symlink(&elsewhere, &plist).unwrap();
    sandbox.script(
        "agents/launchctl",
        "#!/bin/sh\nprintf '%s\\n' \"$@\" '<end>' >> \"$CLAUDE_FAKE_COUNTER.launchctl\"\n\
         [ \"$1\" = bootstrap ] && exit 1\nexit 0\n",
    );
    let out = sandbox.cli("ok", &["schedule", "install"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("failed; the file is written"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(
        sandbox.called("launchctl").len(),
        2,
        "no retry for a plain failure"
    );
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "kept\n");
    assert!(!plist.is_symlink(), "the link was replaced");
}

#[test]
fn installing_for_another_data_folder_says_which_it_replaces() {
    let sandbox = Sandbox::new(EVERY_6_HOURS);
    let agents = sandbox.path().join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    std::fs::write(
        agents.join("io.github.georgiosdelkos.vigil.cli.sweep.plist"),
        "<array>\n<string>/bin/vigil</string>\n<string>--data-dir</string>\n\
         <string>/Users/me/other &amp; \u{1b}[31mdata</string>\n</array>\n",
    )
    .unwrap();
    let out = sandbox.cli("ok", &["--json", "schedule", "install"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("replaced the launch agent that swept /Users/me/other & "),
        "{stderr}"
    );
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["replaced"], "/Users/me/other & \u{1b}[31mdata");

    // The same folder again replaces nothing worth a word.
    let out = sandbox.cli("ok", &["--json", "schedule", "install"]);
    assert!(
        !text(&out.stderr).contains("replaced"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_due_sweep_that_cannot_start_fails() {
    let sandbox = Sandbox::new("[schedule]\nevery_hours = 6\n");
    let out = sandbox.cli("ok", &["sweep", "--due"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("no agent chosen"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_link_in_place_of_the_log_empties_nothing() {
    let sandbox = Sandbox::new(EVERY_6_HOURS);
    let mine = sandbox.path().join("mine.txt");
    std::fs::write(&mine, vec![b'x'; (1 << 20) + 1]).unwrap();
    std::os::unix::fs::symlink(&mine, sandbox.path().join("data/scheduled-sweep.log")).unwrap();
    assert!(sandbox.cli("ok", &["sweep", "--due"]).status.success());
    assert_eq!(std::fs::metadata(&mine).unwrap().len(), (1 << 20) + 1);
}

#[test]
fn a_log_at_its_limit_is_kept() {
    let sandbox = Sandbox::new(EVERY_6_HOURS);
    let log = sandbox.path().join("data/scheduled-sweep.log");
    std::fs::write(&log, vec![b'x'; 1 << 20]).unwrap();
    assert!(sandbox.cli("ok", &["sweep", "--due"]).status.success());
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 1 << 20);
}

#[test]
fn a_launch_agent_that_cannot_be_removed_is_a_failure() {
    use std::os::unix::fs::PermissionsExt as _;

    let sandbox = Sandbox::new(EVERY_6_HOURS);
    assert!(sandbox.cli("ok", &["schedule", "install"]).status.success());
    let agents = sandbox.path().join("Library/LaunchAgents");
    std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o555)).unwrap();
    let out = sandbox.cli("ok", &["schedule", "uninstall"]);
    std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("remove "),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn installing_over_a_launch_agent_that_cannot_be_removed_says_so() {
    use std::os::unix::fs::PermissionsExt as _;

    let sandbox = Sandbox::new(EVERY_6_HOURS);
    assert!(sandbox.cli("ok", &["schedule", "install"]).status.success());
    let agents = sandbox.path().join("Library/LaunchAgents");
    let plist = agents.join("io.github.georgiosdelkos.vigil.cli.sweep.plist");
    let before = std::fs::read_to_string(&plist).unwrap();
    std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o555)).unwrap();
    let out = sandbox.cli("ok", &["schedule", "install"]);
    std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o755)).unwrap();
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!("remove {}", plist.display())),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&plist).unwrap(), before);
}
