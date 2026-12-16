//! `vigil browse` at a real terminal, a pty from `/usr/bin/script`: keys dismiss an item and
//! start a fix that still asks to confirm it; without a terminal it refuses.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::Child;
use std::process::Command;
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

/// `vigil browse` running in a pty, what it draws kept in a file.
struct Screen {
    child: Child,
    shown: std::path::PathBuf,
    code: std::path::PathBuf,
}

impl Screen {
    /// Starts `command` (`vigil browse`) in a pty of 120 by 40, its files in `dir`.
    fn start(command: &Command, dir: &Path) -> Self {
        let shown = dir.join("screen.out");
        let code = dir.join("screen.code");
        for left in [&shown, &code] {
            drop(fs::remove_file(left));
        }
        let mut script = Command::new("/usr/bin/script");
        script
            // -t 0: the transcript is written as it comes, not every 30 seconds.
            .args(["-q", "-t", "0"])
            .arg(&shown)
            .args(["/bin/sh", "-c"])
            .arg(
                r#"/bin/stty rows 40 cols 120; "$0" "$@"; echo $? > "$VIGIL_TEST_CODE.new"; /bin/mv "$VIGIL_TEST_CODE.new" "$VIGIL_TEST_CODE""#,
            )
            .arg(command.get_program())
            .args(command.get_args());
        for (key, value) in command.get_envs() {
            match value {
                Some(value) => script.env(key, value),
                None => script.env_remove(key),
            };
        }
        let child = script
            .env("VIGIL_TEST_CODE", &code)
            .env("TERM", "xterm-256color")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("script runs");
        Self { child, shown, code }
    }

    /// Everything drawn so far.
    fn shown(&self) -> String {
        text(&fs::read(&self.shown).unwrap_or_default())
    }

    /// Waits until the screen has shown `text` more than `seen` times.
    fn wait_for(&self, text: &str, seen: usize) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.shown().matches(text).count() <= seen {
            assert!(
                Instant::now() < deadline,
                "{text:?} never shown:\n{}",
                self.shown()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Types `keys`, then lets the screen take them.
    fn press(&mut self, keys: &str) {
        let input = self.child.stdin.as_mut().expect("stdin is piped");
        input.write_all(keys.as_bytes()).expect("script reads it");
        input.flush().expect("script reads it");
        std::thread::sleep(Duration::from_millis(300));
    }

    /// The exit code once it has ended.
    fn ended(&mut self) -> i32 {
        let deadline = Instant::now() + Duration::from_secs(60);
        let code = loop {
            if let Ok(text) = fs::read_to_string(&self.code) {
                break text.trim().parse().expect("sh wrote the exit code");
            }
            assert!(
                Instant::now() < deadline,
                "it never ended:\n{}",
                self.shown()
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        drop(self.child.stdin.take());
        drop(self.child.wait());
        code
    }
}

/// What switches the terminal to the alternate screen, which the browser draws on.
const ENTER_SCREEN: &str = "\u{1b}[?1049h";

#[test]
fn keys_dismiss_an_item_and_a_fix_still_asks_first() {
    let sandbox =
        Sandbox::new("agent = \"claude\"\n\n[[servers]]\nname = \"web\"\nssh = \"web\"\n");
    assert!(sandbox.sweep("server-issues").status.success());
    let runs = sandbox.runs();

    let mut screen = Screen::start(sandbox.command("ok").arg("browse"), sandbox.path());
    // A word at a time: the screen moves the cursor over what it does not need to draw.
    screen.wait_for("quit", 0);
    let shown = screen.shown();
    assert!(shown.contains("Open (2)"), "{shown}");

    // Every fix of one target, from the targets tab: it asks first too.
    screen.press("\t\tj");
    screen.wait_for("asking", 0);
    screen.press("f");
    screen.wait_for("[y/N]", 0);
    screen.press("n\r");
    screen.wait_for("press Enter to return to vigil browse", 0);
    screen.press("\r");
    screen.wait_for(ENTER_SCREEN, 1);
    // Back to the open items.
    screen.press("\t");

    screen.press("d");
    screen.wait_for("Why", 0);
    screen.press("patched upstream\r");
    screen.wait_for("dismissed", 0);

    screen.press("f");
    screen.wait_for("[y/N]", 1);
    screen.press("n\r");
    screen.wait_for("press Enter to return to vigil browse", 1);
    screen.press("\r");
    // Back on the alternate screen, a third time.
    screen.wait_for(ENTER_SCREEN, 2);

    screen.press("q");
    assert_eq!(screen.ended(), 0);

    assert_eq!(sandbox.runs(), runs, "no fix ran");
    let dismissals = fs::read_to_string(sandbox.path().join("data/state/dismissals.json"))
        .expect("the dismissal was saved");
    assert!(dismissals.contains("patched upstream"), "{dismissals}");
    // The screen left for each fix and at the end, came back after each fix, and did neither
    // for anything else.
    let shown = screen.shown();
    assert_eq!(shown.matches(LEAVE_SCREEN).count(), 3, "{shown:?}");
    assert_eq!(shown.matches(ENTER_SCREEN).count(), 3, "{shown:?}");
}

/// What switches the terminal back from the alternate screen.
const LEAVE_SCREEN: &str = "\u{1b}[?1049l";

#[test]
fn ctrl_c_after_a_fix_still_quits_and_puts_the_terminal_back() {
    let sandbox =
        Sandbox::new("agent = \"claude\"\n\n[[servers]]\nname = \"web\"\nssh = \"web\"\n");
    assert!(sandbox.sweep("server-issues").status.success());

    let mut screen = Screen::start(sandbox.command("fix").arg("browse"), sandbox.path());
    screen.wait_for("quit", 0);
    screen.press("m");
    screen.wait_for("What", 0);
    screen.press("upgraded by hand\r");
    screen.wait_for("marked", 0);
    // A fix run, then another asked: Ctrl-C at its question ends the program, as no job runs,
    // instead of cancelling the one that ended.
    screen.press("f");
    screen.wait_for("[y/N]", 0);
    screen.press("y\r");
    screen.wait_for("press Enter to return", 0);
    screen.press("\r");
    screen.wait_for(ENTER_SCREEN, 1);
    screen.press("f");
    screen.wait_for("[y/N]", 1);
    screen.press("\u{3}");
    assert_eq!(screen.ended(), 130);
    let shown = screen.shown();
    assert!(!shown.contains("stopping"), "{shown}");
    let fixes = fs::read_to_string(sandbox.path().join("data/state/fixes.jsonl"))
        .expect("the mark was saved");
    assert!(fixes.contains("upgraded by hand"), "{fixes}");

    // Ctrl-C while the screen is up is a key: it quits and puts the terminal back.
    let mut screen = Screen::start(sandbox.command("ok").arg("browse"), sandbox.path());
    screen.wait_for("quit", 0);
    screen.press("\u{3}");
    assert_eq!(screen.ended(), 0);
    let shown = screen.shown();
    assert!(
        shown.rfind(LEAVE_SCREEN) > shown.rfind(ENTER_SCREEN),
        "the terminal is back: {shown:?}"
    );
}

#[test]
fn without_a_terminal_or_with_json_it_refuses() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.cli("ok", &["browse"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("vigil browse needs a terminal"),
        "{}",
        text(&out.stderr)
    );
    let out = sandbox.cli("ok", &["--json", "browse"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one document");
    assert!(
        doc["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("no JSON")),
        "{doc}"
    );
}
