//! End-to-end tests of `set` and `target add|remove`: each edits config.toml through the core,
//! keeps what the user wrote in it, and writes nothing when the change would make it invalid.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::process::Output;

use common::text;

mod common;

fn run(data_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigil"))
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .env("HOME", "/Users/me")
        .output()
        .expect("the test binary was built by cargo")
}

/// The config in `data_dir` as `--json` prints it after `args`.
fn config(data_dir: &Path, args: &[&str]) -> serde_json::Value {
    let mut all = vec!["--json"];
    all.extend(args);
    let out = run(data_dir, &all);
    assert!(out.status.success(), "{args:?}: {}", text(&out.stderr));
    let mut doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("--json prints one document");
    assert_eq!(doc["schema_version"], 1);
    doc["config"].take()
}

/// A data folder made by `init`, with a comment of the user's at the top of its config.
fn initialised() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("a temp dir can be created");
    assert!(run(tmp.path(), &["init"]).status.success());
    let file = tmp.path().join("config.toml");
    let text = fs::read_to_string(&file).expect("init wrote it");
    fs::write(&file, format!("# mine, kept\n{text}")).expect("the temp dir is writable");
    tmp
}

#[test]
fn before_init_nothing_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["set", "agent", "claude"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("run `vigil init` first"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn each_setting_is_saved_and_the_file_keeps_what_the_user_wrote() {
    let tmp = initialised();
    let data = tmp.path();
    assert_eq!(config(data, &["set", "agent", "codex"])["agent"], "codex");
    let doc = config(data, &["set", "schedule", "6"]);
    assert_eq!(doc["schedule"], "every 6 hours", "{doc}");
    assert_eq!(doc["review_after_sweep"], true);
    assert_eq!(
        config(data, &["set", "review", "off"])["review_after_sweep"],
        false
    );
    assert_eq!(
        config(data, &["set", "history", "2025-01-31"])["history"],
        "2025-01-31"
    );
    let doc = config(data, &["set", "model", "codex", "gpt-6"]);
    assert_eq!(doc["model"], "gpt-6", "{doc}");
    assert_eq!(doc["models"], serde_json::json!({"codex": "gpt-6"}));
    let doc = config(
        data,
        &[
            "set",
            "job",
            "fix",
            "claude",
            "--model",
            "claude-opus-5-5",
            "--effort",
            "max",
        ],
    );
    assert_eq!(
        doc["jobs"],
        serde_json::json!([
            {"job": "fix", "agent": "claude", "model": "claude-opus-5-5", "effort": "max"}
        ])
    );

    let file = fs::read_to_string(data.join("config.toml")).unwrap();
    assert!(file.starts_with("# mine, kept\n"), "{file}");
    let shown = text(&run(data, &["config"]).stdout);
    assert_eq!(
        shown,
        "agent: codex\nmodel: gpt-6\nschedule: every 6 hours\n\
         review after a scheduled sweep: off\nhistory: since 2025-01-31\n"
    );

    // Each back to its default.
    let doc = config(
        data,
        &[
            "set", "job", "fix", "claude", "--model", "default", "--effort", "Default",
        ],
    );
    assert_eq!(doc["jobs"], serde_json::json!([]), "{doc}");
    assert_eq!(
        config(data, &["set", "model", "codex", "default"])["model"],
        serde_json::Value::Null
    );
    assert_eq!(
        config(data, &["set", "schedule", "manual"])["schedule"],
        "manual"
    );
    assert_eq!(
        config(data, &["set", "review", "on"])["review_after_sweep"],
        true
    );
    assert_eq!(config(data, &["set", "history", "all"])["history"], "all");
    let doc = config(data, &["set", "agent", "none"]);
    assert_eq!(doc["agent"], serde_json::Value::Null);
    let file = fs::read_to_string(data.join("config.toml")).unwrap();
    assert!(file.starts_with("# mine, kept\n"), "{file}");
}

#[test]
fn targets_are_added_once_and_removed_however_they_are_spelled() {
    let tmp = initialised();
    let data = tmp.path();
    let doc = config(data, &["target", "add", "folder", "~/code"]);
    assert_eq!(doc["project_dirs"], serde_json::json!(["/Users/me/code"]));
    config(data, &["target", "add", "repo", "Owner/Name"]);
    let doc = config(data, &["target", "add", "repo", "owner/name"]);
    assert_eq!(doc["repos"], serde_json::json!(["Owner/Name"]), "{doc}");
    let doc = config(data, &["target", "add", "server", "web"]);
    assert_eq!(doc["servers"][0]["name"], "web", "{doc}");
    assert_eq!(doc["servers"][0]["connection"], "ssh alias web");

    let doc = config(data, &["target", "remove", "folder", "/Users/me/code"]);
    assert_eq!(doc["project_dirs"], serde_json::json!([]), "{doc}");
    let doc = config(data, &["target", "remove", "repo", "OWNER/name"]);
    assert_eq!(doc["repos"], serde_json::json!([]), "{doc}");
    let doc = config(data, &["target", "remove", "server", "WEB"]);
    assert_eq!(doc["servers"], serde_json::json!([]), "{doc}");
}

#[test]
fn removing_a_target_drops_it_from_the_unattended_ones() {
    let tmp = initialised();
    let data = tmp.path();
    config(data, &["target", "add", "repo", "o/r"]);
    let file = data.join("config.toml");
    let text = fs::read_to_string(&file).unwrap();
    fs::write(
        &file,
        format!("{text}\n[unattended]\nfixes = true\ntargets = [\"mac\", \"github:o/r\"]\n"),
    )
    .unwrap();
    let shown = common::text(&run(data, &["config"]).stdout);
    assert!(
        shown.contains("unattended fixes: github:o/r, mac\n"),
        "{shown}"
    );
    let doc = config(data, &["target", "remove", "repo", "o/r"]);
    assert_eq!(
        doc["unattended"],
        serde_json::json!({"fixes": true, "targets": ["mac"]}),
        "{doc}"
    );
}

#[test]
fn a_change_that_would_make_the_config_invalid_writes_nothing() {
    let tmp = initialised();
    let data = tmp.path();
    let file = data.join("config.toml");
    let before = fs::read(&file).unwrap();
    for (args, says) in [
        (&["set", "history", "yesterday"][..], "history"),
        (&["target", "add", "folder", "code"], "code"),
        (&["target", "add", "repo", "not a repo"], "not a repo"),
        (&["set", "job", "fix", "claude", "--effort=-x"], "effort"),
    ] {
        let out = run(data, args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains(says),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert_eq!(fs::read(&file).unwrap(), before, "{args:?} wrote");
    }
    for args in [
        &["set", "agent", "Claude"][..],
        &["set", "schedule", "often"],
        &["set", "review", "yes"],
        &["set", "job", "audit", "claude", "--effort", "max"],
        &["set", "job", "fix", "claude"],
        &["set", "schedule", "0"],
        &["target", "add", "laptop", "x"],
    ] {
        let out = run(data, args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert_eq!(fs::read(&file).unwrap(), before, "{args:?} wrote");
    }
}

#[test]
fn a_value_with_escapes_is_refused_and_printed_inert() {
    let tmp = initialised();
    let data = tmp.path();
    let out = run(data, &["target", "add", "repo", "o/\u{1b}]52;c;aGk=\u{7}"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        !text(&out.stderr).contains('\u{1b}'),
        "{:?}",
        text(&out.stderr)
    );
}

#[test]
fn a_job_keeps_what_the_command_leaves_out() {
    let tmp = initialised();
    let data = tmp.path();
    config(data, &["set", "job", "review", "grok", "--model", "grok-5"]);
    let doc = config(data, &["set", "job", "review", "grok", "--effort", "high"]);
    assert_eq!(
        doc["jobs"],
        serde_json::json!([
            {"job": "review", "agent": "grok", "model": "grok-5", "effort": "high"}
        ])
    );
    let doc = config(data, &["set", "job", "review", "grok", "--model", "none"]);
    assert_eq!(
        doc["jobs"],
        serde_json::json!([{"job": "review", "agent": "grok", "model": null, "effort": "high"}])
    );
}

#[test]
fn a_change_that_changes_nothing_says_so() {
    let tmp = initialised();
    let data = tmp.path();
    let out = run(data, &["target", "remove", "repo", "o/absent"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("nothing changed"),
        "{}",
        text(&out.stderr)
    );
    let out = run(data, &["set", "schedule", "Manual"]);
    assert!(text(&out.stderr).contains("nothing changed"));
    let out = run(data, &["set", "schedule", "3"]);
    assert!(!text(&out.stderr).contains("nothing changed"));
}

#[test]
fn a_server_name_is_taken_once() {
    let tmp = initialised();
    let data = tmp.path();
    config(data, &["target", "add", "server", "web"]);
    let out = run(data, &["target", "add", "server", "web"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("used twice"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_config_that_is_a_link_is_followed_unless_it_leads_nowhere() {
    let tmp = tempfile::tempdir().expect("a temp dir can be created");
    let data = tmp.path().join("data");
    fs::create_dir(&data).expect("the temp dir is writable");
    let real = tmp.path().join("real.toml");
    std::os::unix::fs::symlink(&real, data.join("config.toml")).expect("a link can be made");
    let out = run(&data, &["set", "agent", "claude"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("is a link to a file that does not exist"),
        "{}",
        text(&out.stderr)
    );
    assert!(!real.exists(), "nothing written through the link");

    fs::write(&real, "# mine\n").expect("the temp dir is writable");
    assert_eq!(
        config(&data, &["set", "agent", "claude"])["agent"],
        "claude"
    );
    let text = fs::read_to_string(&real).expect("it is there");
    assert!(
        text.contains("# mine\n") && text.contains("agent = \"claude\""),
        "{text}"
    );
}
