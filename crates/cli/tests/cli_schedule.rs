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
        call[..6],
        [
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run"
        ],
        "the text is an argument, never the script: {call:?}"
    );
    assert_eq!(call[6], "1 new critical or high finding", "{call:?}");
    assert!(call[7].starts_with("server:web: "), "{call:?}");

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
        .map(|call| call[6].clone())
        .collect();
    assert_eq!(
        titles,
        [
            "1 new critical or high finding",
            "A plan is ready: fix 1, dismiss 1"
        ]
    );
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
