//! What a program that runs the CLI, such as a coding agent, can rely on: one JSON document per
//! command with `--json`, an exit code per kind of failure, and a fix that only a person at a
//! terminal confirms.

use std::io::Write as _;
use std::process::Output;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

use common::text;
use sandbox::Sandbox;

mod common;
#[expect(
    dead_code,
    reason = "the shared home has helpers only the sweep tests use"
)]
mod sandbox;

/// A Mac, a repository and a server with two issues to fix.
const WEB: &str = "agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n\n[[servers]]\nname = \
                   \"web\"\nssh = \"web\"\n";

/// The keys of `server:web`'s issues in its newest report.
fn web_keys(sandbox: &Sandbox) -> Vec<String> {
    sandbox.newest_report("server-web")["issues"]
        .as_array()
        .expect("a report has issues")
        .iter()
        .map(|i| i["key"].as_str().expect("an issue has a key").to_owned())
        .collect()
}

/// `out`'s stdout as the one JSON document `--json` prints.
fn document(out: &Output) -> serde_json::Value {
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not one JSON document ({e}): {}\nstderr: {}",
            text(&out.stdout),
            text(&out.stderr)
        )
    });
    assert_eq!(doc["schema_version"], 1, "{doc}");
    doc
}

/// Runs the CLI with `args`, writing `input` to a stdin that is a pipe, not a terminal, and
/// keeping it open: a program that drives the CLI.
fn piped(sandbox: &Sandbox, mode: &str, args: &[&str], input: &str) -> Output {
    let mut child = sandbox
        .command(mode)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the CLI runs");
    let mut stdin = child.stdin.take().expect("stdin is piped");
    stdin.write_all(input.as_bytes()).expect("the pipe is open");
    // Kept open: the CLI must not wait for more.
    let deadline = Instant::now() + Duration::from_secs(60);
    while child
        .try_wait()
        .expect("the CLI can be waited for")
        .is_none()
    {
        if Instant::now() > deadline {
            drop(child.kill());
            panic!("the CLI waited for input");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().expect("the CLI ends");
    drop(stdin);
    out
}

#[test]
fn a_fix_is_not_confirmed_by_a_pipe_and_nothing_runs() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = &web_keys(&sandbox)[0];
    let runs = sandbox.runs();

    for args in [vec!["fix", key.as_str()], vec!["fix", "all", "server:web"]] {
        let out = piped(&sandbox, "fix", &args, "y\n");
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(4), "{args:?}: {stderr}");
        assert!(
            stderr.contains("only a person at a terminal can confirm this"),
            "{stderr}"
        );
        assert!(!stderr.contains("[y/N]"), "it did not ask: {stderr}");
        assert_eq!(sandbox.runs(), runs, "no agent ran for {args:?}");
    }
    assert_eq!(sandbox.fix_folders(), 0);

    // The plan of a review is applied by a person too.
    assert!(sandbox.cli("review", &["review"]).status.success());
    let out = piped(&sandbox, "fix", &["apply"], "y\n");
    assert_eq!(out.status.code(), Some(4), "{}", text(&out.stderr));
    assert!(!sandbox.path().join("data/state/dismissals.json").exists());
}

#[test]
fn json_shows_the_fix_it_would_run_and_why_it_did_not() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = &web_keys(&sandbox)[0];

    let out = piped(&sandbox, "fix", &["--json", "fix", key], "");
    assert_eq!(out.status.code(), Some(4));
    let doc = document(&out);
    assert_eq!(doc["error"]["kind"], "not_confirmed", "{doc}");
    let fix = &doc["fix"];
    assert_eq!(fix["agent"], "claude", "{doc}");
    assert_eq!(fix["items"][0]["key"], key.as_str(), "{doc}");
    assert_eq!(
        fix["items"][0]["commands"][0], "sudo systemctl stop redis",
        "{doc}"
    );
    assert!(
        fix["destination"].as_str().unwrap().contains("web"),
        "{doc}"
    );
    assert!(doc.get("record").is_none(), "nothing ran: {doc}");

    // `--json` goes after the command too.
    let out = piped(&sandbox, "fix", &["fix", "all", "server:web", "--json"], "");
    assert_eq!(out.status.code(), Some(4));
    let doc = document(&out);
    assert_eq!(
        doc["fix"]["items"].as_array().map(Vec::len),
        Some(2),
        "{doc}"
    );

    assert!(sandbox.cli("review", &["review"]).status.success());
    let out = piped(&sandbox, "fix", &["apply", "--json"], "");
    assert_eq!(out.status.code(), Some(4));
    let doc = document(&out);
    assert_eq!(doc["apply"]["confirm"], "Apply: fix 1, dismiss 1", "{doc}");
    assert_eq!(
        doc["apply"]["dismissals"][0]["reason"],
        "openssl is patched"
    );
    assert_eq!(
        doc["apply"]["runs"][0]["items"][0]["commands"][0],
        "sudo systemctl stop redis"
    );
}

#[test]
fn a_sweep_with_a_target_without_a_verdict_is_incomplete() {
    let sandbox = Sandbox::new(
        "agent = \"claude\"\n\n[[servers]]\nname = \"web\"\nssh = \"web\"\n\n\
         [[servers]]\nname = \"down\"\nssh = \"down\"\n",
    );
    let out = sandbox.cli("ok", &["--json", "sweep"]);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    let doc = document(&out);
    assert_eq!(doc["error"]["kind"], "incomplete");
    assert!(
        doc["error"]["message"]
            .as_str()
            .unwrap()
            .contains("server:down: cannot read the server"),
        "{doc}"
    );
    let reports = doc["reports"].as_array().expect("the reports");
    let targets: Vec<_> = reports.iter().map(|r| r["target"].clone()).collect();
    assert_eq!(targets, ["mac", "server:web", "server:down"], "{doc}");
    // The reports are in the document alone: no Markdown around it.
    assert!(!text(&out.stdout).contains("# Sweep of"));
}

#[test]
fn status_says_what_needs_you_and_that_a_plan_is_ready() {
    let sandbox = Sandbox::new(WEB);
    let out = sandbox.cli("ok", &["status"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.starts_with("Not swept yet\n"), "{stdout}");
    assert!(stdout.contains("3 targets:\n"), "{stdout}");
    assert!(
        !stdout.contains("critical"),
        "no counts while nothing is open: {stdout}"
    );

    assert!(sandbox.sweep("server-issues").status.success());
    assert!(sandbox.cli("review", &["review"]).status.success());
    let out = sandbox.cli("ok", &["status"]);
    let stdout = text(&out.stdout);
    assert!(
        stdout.starts_with("1 finding needs you\ncritical 0, high 1, medium 1, low 0\n"),
        "{stdout}"
    );
    assert!(stdout.contains("  web: 2 open (swept "), "{stdout}");
    assert!(
        stdout.contains("Plan ready: Fix 1, dismiss 1. (fix 1, dismiss 1, leave 0)."),
        "{stdout}"
    );

    let doc = document(&sandbox.cli("ok", &["status", "--json"]));
    assert_eq!(doc["overview"]["needs_you"], 1, "{doc}");
    assert_eq!(doc["overview"]["targets"][2]["open"], 2, "{doc}");
    let item = &doc["overview"]["items"][0];
    assert_eq!(item["severity"], "high", "{doc}");
    assert_eq!(item["lead"]["commands"][0], "sudo systemctl stop redis");
    assert_eq!(doc["plan"]["fix"], 1, "{doc}");
    assert_eq!(doc["plan"]["stale"], false, "{doc}");

    // A sweep since the review leaves the plan out of date.
    std::thread::sleep(Duration::from_millis(1100));
    assert!(
        sandbox
            .cli("server-issues", &["sweep", "--target", "server:web"])
            .status
            .success()
    );
    let stdout = text(&sandbox.cli("ok", &["status"]).stdout);
    assert!(stdout.contains("The plan is out of date"), "{stdout}");
    assert!(!stdout.contains("dismissed"), "{stdout}");

    let key = web_keys(&sandbox)[1].clone();
    assert!(
        sandbox
            .run(&["dismiss", &key, "--reason", "patched"])
            .status
            .success()
    );
    let stdout = text(&sandbox.cli("ok", &["status"]).stdout);
    assert!(
        stdout.contains("  web: 1 open, 1 dismissed (swept "),
        "{stdout}"
    );
}

#[test]
fn every_command_prints_one_document() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = web_keys(&sandbox)[1].clone();

    let doc = document(&sandbox.run(&["--json", "config"]));
    assert_eq!(doc["config"]["agent"], "claude");
    assert_eq!(doc["config"]["repos"][0], "o/r");
    assert_eq!(doc["config"]["servers"][0]["connection"], "ssh alias web");

    let doc = document(&sandbox.run(&["--json", "findings"]));
    assert_eq!(doc["targets"].as_array().map(Vec::len), Some(3), "{doc}");

    let doc = document(&sandbox.run(&["--json", "report"]));
    assert!(
        doc["path"].as_str().unwrap().ends_with("report.html"),
        "{doc}"
    );

    let doc = document(&sandbox.run(&["--json", "dismiss", &key, "--reason", "patched"]));
    assert_eq!(doc["dismissed"], key.as_str());
    let doc = document(&sandbox.run(&["--json", "undismiss", &key]));
    assert_eq!(doc["undismissed"], key.as_str());
    let doc = document(&sandbox.run(&["--json", "fixed", &key]));
    assert_eq!(doc["marked"]["target"], "server:web", "{doc}");

    let doc = document(&sandbox.run(&["--json", "usage"]));
    assert_eq!(doc["usage"]["runs"], 0, "{doc}");

    // A failure is a document too, with its error.
    let out = sandbox.run(&["--json", "dismiss", "0123456789abcdef", "--reason", "r"]);
    assert_eq!(out.status.code(), Some(1));
    let doc = document(&out);
    assert_eq!(doc["error"]["kind"], "error", "{doc}");
    assert!(
        doc["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty())
    );

    // inventory streams JSON Lines, with or without --json.
    let out = sandbox.cli("ok", &["--json", "inventory"]);
    let first = text(&out.stdout);
    assert!(first.lines().next().is_some(), "a component: {first}");
    for line in first.lines() {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        assert!(line.get("schema_version").is_none(), "no document: {line}");
    }
}

#[test]
fn help_lists_the_exit_codes() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_vigil"))
        .arg("--help")
        .output()
        .expect("the CLI runs");
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("Exit codes: 0 done; 1 failed; 2 wrong command line; 3 done, but"),
        "{stdout}"
    );
    assert!(stdout.contains("--json"), "{stdout}");
}

#[test]
fn a_person_sees_the_fix_before_confirming_it_even_with_json() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = &web_keys(&sandbox)[0];
    let mut command = sandbox.command("fix");
    command.args(["--json", "fix", key]);
    let out = sandbox.at_terminal(&command, "n\n");
    assert_eq!(out.status.code(), Some(4));
    let stderr = text(&out.stderr);
    let shown = stderr
        .find("$ sudo systemctl stop redis")
        .unwrap_or_else(|| panic!("{stderr}"));
    let asked = stderr.find("[y/N]").unwrap_or_else(|| panic!("{stderr}"));
    assert!(
        shown < asked,
        "the commands come before the question: {stderr}"
    );
    let doc = document(&out);
    assert_eq!(doc["error"]["message"], "not confirmed; nothing was run");
}

#[test]
fn yes_runs_a_fix_only_where_unattended_fixes_are_allowed() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = &web_keys(&sandbox)[0];
    let runs = sandbox.runs();

    // Not allowed: refused before anything runs, and nothing waits for an answer.
    for args in [
        vec!["fix", key.as_str(), "--yes"],
        vec!["fix", "all", "server:web", "--yes"],
    ] {
        let out = piped(&sandbox, "fix", &args, "");
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(4), "{args:?}: {stderr}");
        assert!(
            stderr.contains(
                "--yes runs the fixes of server:web with nobody to confirm them only when \
                 [unattended] in config.toml allows it"
            ),
            "{stderr}"
        );
    }
    assert_eq!(sandbox.runs(), runs, "no agent ran");
    assert!(sandbox.cli("review", &["review"]).status.success());
    let runs = sandbox.runs();
    let out = piped(&sandbox, "fix", &["apply", "--yes"], "");
    assert_eq!(out.status.code(), Some(4), "{}", text(&out.stderr));
    assert!(
        !sandbox.path().join("data/state/dismissals.json").exists(),
        "a refused plan dismisses nothing either"
    );
    assert_eq!(sandbox.runs(), runs, "no agent ran");

    // Allowed for another target only: still refused.
    let config = sandbox.path().join("data/config.toml");
    let only_mac = format!("{WEB}\n[unattended]\nfixes = true\ntargets = [\"mac\"]\n");
    std::fs::write(&config, only_mac).unwrap();
    for args in [vec!["fix", key.as_str(), "--yes"], vec!["apply", "--yes"]] {
        let out = piped(&sandbox, "fix", &args, "");
        assert_eq!(
            out.status.code(),
            Some(4),
            "{args:?}: {}",
            text(&out.stderr)
        );
    }
    assert!(!sandbox.path().join("data/state/dismissals.json").exists());
    assert_eq!(sandbox.runs(), runs, "no agent ran");

    // Allowed for this target: it runs, as the record says.
    let web = format!("{WEB}\n[unattended]\nfixes = true\ntargets = [\"server:web\"]\n");
    std::fs::write(&config, web).unwrap();
    let out = piped(&sandbox, "fix", &["--json", "fix", key, "--yes"], "");
    assert_ne!(out.status.code(), Some(4), "{}", text(&out.stderr));
    assert_ne!(sandbox.runs(), runs, "the agent ran");
    assert_eq!(sandbox.fixes()[0]["confirmed"], "yes_flag");
    let doc = document(&out);
    assert_eq!(doc["record"]["key"], key.as_str(), "{doc}");
}
