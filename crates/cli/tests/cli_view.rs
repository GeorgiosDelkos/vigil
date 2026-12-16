//! What a person sees: one item in full with `show`, colour only where it belongs, and text
//! from an advisory, the agent, a repository or a server that can never act on the terminal.

use std::process::Output;

use common::text;
use sandbox::Sandbox;

mod common;
#[expect(
    dead_code,
    reason = "the shared home has helpers only the sweep tests use"
)]
mod sandbox;

/// A Mac and a server.
const WEB: &str = "agent = \"claude\"\n\n[[servers]]\nname = \"web\"\nssh = \"web\"\n";

/// The key of `server:web`'s first issue in its newest report.
fn web_key(sandbox: &Sandbox) -> String {
    sandbox.issue_key("server-web")
}

/// The CLI with `args`, with colour forced as a terminal would get it when `colour`, and
/// `NO_COLOR` set when `no_colour`.
fn shown(sandbox: &Sandbox, args: &[&str], colour: bool, no_colour: bool) -> Output {
    let mut command = sandbox.command("ok");
    command.env_remove("NO_COLOR").env_remove("CLICOLOR_FORCE");
    if colour {
        command.env("CLICOLOR_FORCE", "1");
    }
    if no_colour {
        command.env("NO_COLOR", "1");
    }
    command.args(args).output().expect("the CLI runs")
}

/// Every escape sequence in `text` is the CLI's own colour: `ESC [`, digits and `;`, `m`.
/// Returns how many there are.
fn only_own_colour(text: &str) -> usize {
    let mut count = 0;
    let mut rest = text;
    while let Some(at) = rest.find('\u{1b}') {
        let after = &rest[at + 1..];
        let sgr = after.strip_prefix('[').and_then(|after| {
            let end = after.find(|c: char| !(c.is_ascii_digit() || c == ';'))?;
            after[end..].starts_with('m').then_some(&after[end + 1..])
        });
        rest = sgr.unwrap_or_else(|| panic!("an escape that is not colour: {text:?}"));
        count += 1;
    }
    count
}

/// No control or invisible character but the line break and the CLI's own colour.
fn inert(text: &str) {
    only_own_colour(text);
    for c in text.chars() {
        assert!(
            matches!(c, '\n' | '\u{1b}') || vigil_core::plain(&c.to_string()) == c.to_string(),
            "{c:?} in {text:?}"
        );
    }
}

#[test]
fn show_lays_out_an_item_in_full() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = web_key(&sandbox);

    let out = sandbox.run(&["show", &key]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    for part in [
        "HIGH server/listening.txt\nweb\n",
        "Subject     file server/listening.txt\n",
        &format!("Key         {key}\n"),
        "Evidence\n  e\n",
        "Fix\n  close redis\n  1. bind it locally\n  $ sudo systemctl stop redis\n",
        &format!("Run it with vigil fix {key}\n"),
    ] {
        assert!(stdout.contains(part), "{part:?} in:\n{stdout}");
    }
    assert_eq!(only_own_colour(&stdout), 0, "no colour into a pipe");

    let out = sandbox.run(&["--json", "show", &key]);
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["item"]["lead"]["key"], key.as_str(), "{doc}");
    assert_eq!(
        doc["item"]["lead"]["commands"][0],
        "sudo systemctl stop redis"
    );

    let out = sandbox.run(&["show", "0123456789abcdef"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("no open finding or issue has the key 0123456789abcdef"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_reported_fix_is_shown_with_what_the_agent_said() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = web_key(&sandbox);
    let fixed = sandbox.run(&["fixed", &key, "--note", "closed it"]);
    assert!(fixed.status.success(), "{}", text(&fixed.stderr));

    let stdout = text(&sandbox.run(&["show", &key]).stdout);
    assert!(
        stdout.contains("\n\nFixed · the next sweep confirms it (reported at "),
        "{stdout}"
    );
    assert!(stdout.contains("\n  closed it\n"), "{stdout}");
    assert!(!stdout.contains("Run it with"), "{stdout}");
}

#[test]
fn colour_only_for_a_terminal_and_never_with_no_color_or_json() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = web_key(&sandbox);

    for args in [vec!["findings"], vec!["status"], vec!["show", key.as_str()]] {
        let plain = text(&shown(&sandbox, &args, false, false).stdout);
        assert_eq!(only_own_colour(&plain), 0, "{args:?}: {plain}");
        let styled = text(&shown(&sandbox, &args, true, false).stdout);
        assert!(only_own_colour(&styled) > 0, "{args:?}: {styled:?}");
        let stripped = styled
            .split('\u{1b}')
            .enumerate()
            .map(|(n, part)| {
                if n == 0 {
                    part
                } else {
                    &part[part.find('m').unwrap() + 1..]
                }
            })
            .collect::<String>();
        assert_eq!(stripped, plain, "{args:?}: colour adds nothing but colour");

        let no_colour = text(&shown(&sandbox, &args, true, true).stdout);
        assert_eq!(no_colour, plain, "{args:?}: NO_COLOR wins");
    }
    let json = shown(&sandbox, &["--json", "show", &key], true, false);
    assert_eq!(only_own_colour(&text(&json.stdout)), 0);
    // The fix's copy on stderr, for a person whose stdout goes elsewhere, is plain.
    let fix = shown(&sandbox, &["fix", &key], true, false);
    assert_eq!(fix.status.code(), Some(4), "{}", text(&fix.stderr));
    assert!(only_own_colour(&text(&fix.stdout)) > 0);
    let stderr = text(&fix.stderr);
    assert!(stderr.contains("$ sudo systemctl stop redis"), "{stderr}");
    assert_eq!(only_own_colour(&stderr), 0, "{stderr:?}");
}

/// Terminal escapes in every kind of text: a clipboard write (OSC 52), a hidden link (OSC 8),
/// a screen clear, a C1 control, a device control string, and a bidirectional override.
const ESCAPES: &str = "\u{1b}]52;c;aGk=\u{7} \u{1b}]8;;https://evil.example\u{7}x\u{1b}]8;;\u{7} \
                       \u{1b}[2J\u{1b}[H \u{9b}31m \u{1b}P+q\u{1b}\\ \u{202e}txt";

#[test]
fn what_the_agent_writes_with_escapes_is_refused() {
    let sandbox = Sandbox::new(WEB);
    let swept = sandbox.sweep("escapes");
    assert_eq!(swept.status.code(), Some(3), "{}", text(&swept.stderr));
    assert!(
        text(&swept.stderr).contains("issues[0].evidence has control or invisible characters"),
        "{}",
        text(&swept.stderr)
    );
    inert(&text(&swept.stderr));
}

#[test]
fn text_with_escapes_on_disk_cannot_act_on_the_terminal() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = web_key(&sandbox);
    // A report changed on disk, or written by an older Vigil: every text the views show.
    let path = sandbox.newest_report_path("server-web");
    let mut report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let issue = &mut report["issues"][0];
    for field in ["evidence", "explanation", "title"] {
        if issue.get(field).is_some() {
            issue[field] = format!("{field} {ESCAPES}\nsecond line").into();
        }
    }
    issue["fix"]["summary"] = format!("close {ESCAPES}").into();
    issue["fix"]["steps"][0] = format!("bind {ESCAPES}").into();
    issue["fix"]["commands"][0] = format!("sudo systemctl stop redis {ESCAPES}").into();
    std::fs::write(&path, report.to_string()).unwrap();

    for colour in [false, true] {
        for args in [
            vec!["findings"],
            vec!["status"],
            vec!["show", key.as_str()],
            // Refused, as stdin is no terminal, after showing the fix.
            vec!["fix", key.as_str()],
            vec!["dismiss", "0123456789abcdef", "--reason", ESCAPES],
            vec!["--json", "findings"],
            vec!["--json", "show", key.as_str()],
            vec!["--json", "status"],
        ] {
            let out = shown(&sandbox, &args, colour, false);
            inert(&text(&out.stdout));
            inert(&text(&out.stderr));
        }
    }
    let stdout = text(&shown(&sandbox, &["show", &key], false, false).stdout);
    assert!(stdout.contains("sudo systemctl stop redis"), "{stdout}");
    assert!(
        stdout.contains("\u{fffd}]52;c;aGk="),
        "replaced, not dropped: {stdout}"
    );
}

#[test]
fn the_report_in_the_terminal_holds_what_the_page_holds() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let key = web_key(&sandbox);

    let out = sandbox.run(&["report", "--terminal"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    for part in [
        "Vigil report  generated ",
        "\n\n1 finding needs you\n",
        "1 need you · 0 exploited in the wild · 2 open in all · 0 fixed in 30 days · 0 dismissed\n",
        "\nNeeds you (1)\n─────────────\n\nHIGH server/listening.txt\n",
        "\nLower (1)\n",
        "$ sudo systemctl stop redis\n",
        &format!("Run it with vigil fix {key}\n"),
        "\nTargets\n───────\n\n  Target ",
        "Sources: OSV.dev",
    ] {
        assert!(stdout.contains(part), "{part:?} in:\n{stdout}");
    }
    assert!(
        stdout.contains("  web ") && stdout.contains("  This Mac "),
        "a row per target: {stdout}"
    );
    inert(&stdout);
    assert!(
        !sandbox.path().join("data/report.html").exists(),
        "no page is written"
    );

    let out = sandbox.run(&["--json", "report", "--terminal"]);
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["overview"]["needs_you"], 1, "{doc}");
    assert!(doc["components"].is_u64(), "{doc}");

    let both = sandbox.run(&["report", "--terminal", "--open"]);
    assert_eq!(both.status.code(), Some(2), "{}", text(&both.stderr));
}

#[test]
fn the_report_goes_through_the_pager_at_a_terminal_and_less_keeps_no_history() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let notes = sandbox.path().join("agent");
    let paged = notes.join("paged");
    let env = notes.join("pager-env");
    let command = sandbox.command("ok");
    // `script` gives the CLI a terminal for stdout; the pager keeps what it was given.
    let mut script = std::process::Command::new("/usr/bin/script");
    script
        .args(["-q", "/dev/null"])
        .arg(command.get_program())
        .args(command.get_args())
        .args(["report", "--terminal"])
        .env(
            "PAGER",
            format!(
                "/bin/cat > '{}'; /usr/bin/env > '{1}.new'; /bin/mv '{1}.new' '{1}'",
                paged.display(),
                env.display()
            ),
        )
        .env_remove("LESS")
        .env_remove("LESSHISTFILE")
        // Open until the end: `script` ends the session once its input does.
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => script.env(name, value),
            None => script.env_remove(name),
        };
    }
    let mut child = script.spawn().expect("script runs");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !env.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    drop(child.kill());
    drop(child.wait());
    let pager_env = std::fs::read_to_string(&env).expect("the pager ran");
    for set in ["LESS=FRX", "LESSHISTFILE=-"] {
        assert!(
            pager_env.lines().any(|line| line == set),
            "{set}: {pager_env}"
        );
    }
    let shown = std::fs::read_to_string(&paged).unwrap();
    assert!(shown.contains("Vigil report"), "{shown}");
    assert!(
        shown.contains('\u{1b}'),
        "in colour, which less -R keeps: {shown:?}"
    );
}

/// `report --terminal` under `script`, so stdout is a terminal, with `PAGER` as `pager` (unset
/// when `None`) and `LESS` and `LESSHISTFILE` unset; `keys` are typed a second in. Returns
/// what the terminal showed and the exit code, the CLI's own as `script` passes it on.
fn paged(sandbox: &Sandbox, pager: Option<&str>, keys: &str) -> (String, Option<i32>) {
    use std::io::Write as _;

    let command = sandbox.command("ok");
    let mut script = std::process::Command::new("/usr/bin/script");
    script
        .args(["-q", "/dev/null"])
        .arg(command.get_program())
        .args(command.get_args())
        .args(["report", "--terminal"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => script.env(name, value),
            None => script.env_remove(name),
        };
    }
    script
        .env_remove("LESS")
        .env_remove("LESSHISTFILE")
        .env_remove("LESSSECURE")
        .env("TERM", "xterm-256color");
    match pager {
        Some(pager) => script.env("PAGER", pager),
        None => script.env_remove("PAGER"),
    };
    let mut child = script.spawn().expect("script runs");
    let mut stdin = child.stdin.take().expect("piped");
    std::thread::sleep(std::time::Duration::from_secs(1));
    drop(stdin.write_all(keys.as_bytes()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let code = loop {
        if let Some(status) = child.try_wait().expect("script can be waited for") {
            break status.code();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the pager did not end with {keys:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    drop(stdin);
    let mut shown = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take().expect("piped"), &mut shown)
        .expect("what the terminal showed is text");
    (shown, code)
}

#[test]
fn less_leaves_the_home_as_it_was_and_a_pager_that_fails_loses_no_report() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let before: Vec<_> = std::fs::read_dir(sandbox.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();

    // The real less, quit with q.
    let (shown, code) = paged(&sandbox, None, "q");
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("Vigil report"), "{shown}");
    let after: Vec<_> = std::fs::read_dir(sandbox.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(after, before, "no .lesshst or anything else in the home");

    // A pager that is not there: the shell says so, and the report shows anyway.
    let (shown, code) = paged(&sandbox, Some("/nonexistent/pager"), "");
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("Vigil report"), "{shown}");
    assert!(
        shown.contains("Sources: OSV.dev"),
        "the whole report: {shown}"
    );

    // A pager that quits after its first line: the rest is dropped, and nothing hangs.
    let (shown, code) = paged(&sandbox, Some("/usr/bin/head -n 1"), "");
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("Vigil report"), "{shown}");
    assert!(!shown.contains("Sources: OSV.dev"), "{shown}");
}
