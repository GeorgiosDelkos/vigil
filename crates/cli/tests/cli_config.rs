//! End-to-end tests of `init`, `config`, `report` and `usage`.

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

#[test]
fn config_before_init_says_to_run_init() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["config"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("run `vigil init` first"));
}

/// A TOML parse error quotes the offending line, so the error that ends the command must not
/// pass an escape sequence in that line on to the terminal.
#[test]
fn config_error_prints_no_escape_sequences() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(
        tmp.path().join("config.toml"),
        "agent = \"\u{1b}]52;c;aGk=\u{7}\n",
    )
    .unwrap();
    let out = run(tmp.path(), &["config"]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(stderr.starts_with("error: "), "{stderr:?}");
    assert!(stderr.contains("]52;c;aGk="), "{stderr:?}");
    assert!(!stderr.contains(['\u{1b}', '\u{7}']), "{stderr:?}");
}

#[test]
fn init_then_config_prints_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["init"]);
    assert!(out.status.success(), "{}", text(&out.stderr));

    let out = run(tmp.path(), &["init"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("already exists"));

    fs::write(
        tmp.path().join("config.toml"),
        r#"
        agent = "codex"
        schedule.every_hours = 12
        history.since = "2025-06-01"
        mac.project_dirs = ["~/src"]
        github.repos = ["octo/app"]
        [[servers]]
        name = "prod"
        ssh = "prod"
        dirs = ["/srv/app"]

        [[servers]]
        name = "db"
        host = "10.0.0.5"
        user = "deploy"
        port = 2222
        identity_file = "~/.ssh/id"
        "#,
    )
    .unwrap();
    let out = run(tmp.path(), &["config"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        "agent: codex\n\
         schedule: every 12 hours\n\
         history: since 2025-06-01\n\
         mac project dir: /Users/me/src\n\
         github repo: octo/app\n\
         server: prod (ssh alias prod)\n\
         server prod dir: /srv/app\n\
         server: db (host 10.0.0.5, user deploy, port 2222, key /Users/me/.ssh/id)\n"
    );
}

#[test]
fn default_config_summary() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(run(tmp.path(), &["init"]).status.success());
    let out = run(tmp.path(), &["config"]);
    assert_eq!(
        text(&out.stdout),
        "agent: none (`vigil set agent <AGENT>` chooses one)\nschedule: manual\nhistory: all\n"
    );
}

#[test]
fn config_prints_the_chosen_agent_s_models_and_effort_levels() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(
        tmp.path().join("config.toml"),
        r#"
        agent = "codex"
        models.codex = "gpt-6"
        models.claude = "opus"
        [jobs.sweep.codex]
        model = "gpt-6-mini"
        [jobs.fix.codex]
        effort = "high"
        [jobs.review.claude]
        model = "haiku"
        "#,
    )
    .unwrap();
    let out = run(tmp.path(), &["config"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        "agent: codex\n\
         model: gpt-6\n\
         sweep model: gpt-6-mini\n\
         fix effort: high (ignored: codex takes no effort level)\n\
         schedule: manual\n\
         history: all\n"
    );

    fs::write(
        tmp.path().join("config.toml"),
        "agent = \"claude\"\n[jobs.review.claude]\neffort = \"max\"\n",
    )
    .unwrap();
    let out = run(tmp.path(), &["config"]);
    assert_eq!(
        text(&out.stdout),
        "agent: claude\nreview effort: max\nschedule: manual\nhistory: all\n"
    );
}

#[test]
fn invalid_config_lists_every_problem() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(
        tmp.path().join("config.toml"),
        "github.repos = [\"bad\"]\nmac.project_dirs = [\"rel\"]\n",
    )
    .unwrap();
    let out = run(tmp.path(), &["config"]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(stderr.contains("github.repos[0]"), "{stderr}");
    assert!(stderr.contains("mac.project_dirs[0]"), "{stderr}");
}

#[test]
fn init_with_data_dir_does_not_need_home() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vigil"))
        .arg("--data-dir")
        .arg(tmp.path())
        .arg("init")
        .env_remove("HOME")
        .output()
        .expect("the test binary was built by cargo");
    assert!(out.status.success(), "{}", text(&out.stderr));
}

#[test]
fn report_writes_the_page_with_the_newest_findings_and_prints_its_path() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["init"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let sweep = tmp.path().join("sweeps/20261109T134800Z/mac");
    fs::create_dir_all(&sweep).unwrap();
    let report = serde_json::json!({
        "started": "2026-11-09T13:48:00Z", "target": "mac", "failure": null, "components": 3,
        "findings": [{
            "key": "00000000000000aa", "severity": "high", "title": "t", "name": "webp",
            "place": "Homebrew", "first_seen": "2026-11-01T00:00:00Z",
            "advisories": ["CVE-2023-4863"], "known_exploited": true, "confidence": "confirmed",
            "evidence": "1.3.1 < 1.3.2", "explanation": "<script>x</script>",
            "installed": {"version": "1.3.1"},
            "fix": {"summary": "upgrade", "steps": ["s"], "commands": ["brew upgrade webp"]}
        }],
        "issues": []
    });
    fs::write(sweep.join("report.json"), report.to_string()).unwrap();

    let out = run(tmp.path(), &["report"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let path = tmp.path().join("report.html");
    assert_eq!(text(&out.stdout).trim_end(), path.display().to_string());
    let html = fs::read_to_string(&path).unwrap();
    assert!(html.contains("<h1>1 finding needs you</h1>"), "{html}");
    assert!(html.contains("<code>brew upgrade webp</code>"));
    assert!(html.contains("&lt;script&gt;x&lt;/script&gt;"));
}

#[test]
fn report_before_init_says_to_run_init() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["report"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("run `vigil init` first"));
    assert!(!tmp.path().join("report.html").exists());
}

#[test]
fn usage_sums_the_ledger_by_job_and_model() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["usage"]);
    assert!(out.status.success());
    assert!(text(&out.stdout).contains("Only Claude Code runs report"));

    fs::create_dir_all(tmp.path().join("state")).unwrap();
    let line = |job: &str| {
        format!(
            r#"{{"at":"2099-01-01T00:00:00Z","job":"{job}","target":"mac","agent":"claude","turns":3,"duration_ms":9,"error":false,"models":{{"m\u001b]52":{{"input":1,"output":20,"cache_read":300,"cache_write":4,"cost_usd":0.25}}}}}}"#
        )
    };
    let ledger = format!(
        "{}\n{}\n{}\nnot json\n",
        line("sweep"),
        line("sweep"),
        line("review")
    );
    fs::write(tmp.path().join("state/usage.jsonl"), ledger).unwrap();

    let out = run(tmp.path(), &["usage", "--days", "1"]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        stdout.contains("last 1 days that reported usage: 3"),
        "{stdout}"
    );
    let sweep = stdout.lines().find(|l| l.starts_with("sweep")).unwrap();
    assert!(
        sweep.contains("   2 ") && sweep.contains("$0.50"),
        "{sweep}"
    );
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    let total = stdout.lines().find(|l| l.starts_with("total")).unwrap();
    let columns: Vec<&str> = total.split_whitespace().collect();
    assert_eq!(
        columns,
        ["total", "3", "15", "900", "60", "$0.75"],
        "input counts cache writes: {total}"
    );
    assert!(
        stdout.contains("1 ledger lines could not be read."),
        "{stdout}"
    );
    assert!(sweep.split_whitespace().any(|c| c == "10"), "{sweep}");

    fs::write(
        tmp.path().join("state/usage.jsonl"),
        format!("{}\n", line("fix")),
    )
    .unwrap();
    let out = run(tmp.path(), &["usage"]);
    assert!(
        !text(&out.stdout).contains("could not be read"),
        "{}",
        text(&out.stdout)
    );
    fs::write(
        tmp.path().join("state/usage.jsonl"),
        format!("{}\n{}\n{}\n", line("sweep"), line("sweep"), line("review")),
    )
    .unwrap();

    let out = run(tmp.path(), &["usage", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["usage"]["jobs"]["review"]["runs"], 1);
}

#[test]
fn the_agent_guide_needs_no_data_folder_and_help_says_what_vigil_is() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("none");
    let out = run(&data, &["--json", "agent-guide"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        doc["guide"]
            .as_str()
            .unwrap()
            .starts_with("# Driving Vigil from an agent\n")
    );
    assert!(!data.exists(), "no data folder made");

    let help = run(&data, &["--help"]);
    assert!(
        text(&help.stdout).starts_with("Sweep this Mac, GitHub repos and servers"),
        "{}",
        text(&help.stdout)
    );
}
