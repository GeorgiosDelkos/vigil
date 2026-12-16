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
