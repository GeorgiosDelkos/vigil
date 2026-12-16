//! Everything the CLI writes: results on stdout, as text or as one JSON document, and progress,
//! warnings and the error that ends a command on stderr.
//!
//! With `--json`, stdout holds exactly one JSON object when the command ends, whatever it did:
//! `schema_version`, the command's fields, and `error` (`kind` and `message`) when it failed.
//! `inventory` and `advisories` are the exception: they always print JSON Lines, one object per
//! component or advisory, as they find them.

use std::io::IsTerminal as _;
use std::io::Write as _;
use std::process::ExitCode;

use serde::Serialize;
use serde_json::Map;
use serde_json::Value;
use vigil_core::plain;

use crate::exit::Kind;
use crate::style;
use crate::style::Styled;

/// The version of the JSON documents' shape. A field may be added without changing it; one
/// renamed, removed or changed in meaning changes it.
pub(crate) const SCHEMA_VERSION: u32 = 1;

/// Where a command's result goes.
#[derive(Debug)]
pub(crate) struct Out {
    json: bool,
    /// Whether stdout gets colour, as [`style::colour`] says.
    colour: bool,
    /// Prints JSON Lines as it goes, so no document at the end.
    streaming: bool,
    doc: Map<String, Value>,
}

impl Out {
    /// Text, or one JSON document when `json`.
    pub(crate) fn new(json: bool) -> Self {
        Self {
            json,
            colour: style::colour(json),
            streaming: false,
            doc: Map::new(),
        }
    }

    /// The command prints JSON Lines itself: no document at the end.
    pub(crate) fn stream(&mut self) {
        self.streaming = true;
    }

    /// Prints `text` on stdout, made safe, unless the result is a JSON document.
    pub(crate) fn text(&self, text: &str) {
        if !self.json {
            print(&terminal_safe(text));
        }
    }

    /// Prints `path` on stdout, unless the result is a JSON document. Only control characters
    /// are replaced, as they could act on the terminal: a script that reads the path gets the
    /// real one whenever it holds none, even with characters [`plain`] would replace (a
    /// zero-width joiner in a folder's name).
    pub(crate) fn path(&self, path: &std::path::Path) {
        if !self.json {
            let text = path.display().to_string();
            print(
                &text
                    .chars()
                    .map(|c| if c.is_control() { '\u{fffd}' } else { c })
                    .collect::<String>(),
            );
        }
    }

    /// Prints what `view` lays out on stdout, in colour when [`style::colour`] allows it,
    /// unless the result is a JSON document.
    pub(crate) fn view(&self, view: impl FnOnce(&mut Styled)) {
        if !self.json {
            let mut styled = Styled::new(self.colour);
            view(&mut styled);
            print(&styled.into_string());
        }
    }

    /// Shows what `view` lays out as [`Self::view`] does, through the user's pager when stdout
    /// is a terminal ([`page`]).
    pub(crate) fn page(&self, view: impl FnOnce(&mut Styled)) {
        if self.json {
            return;
        }
        if !std::io::stdout().is_terminal() {
            self.view(view);
            return;
        }
        let mut styled = Styled::new(self.colour);
        view(&mut styled);
        page(&styled.into_string());
    }

    /// Prints what `view` lays out, what a person is about to confirm, where they can read it:
    /// on stdout as [`Self::view`] does, and on stderr too, without colour, when stdout is not
    /// a terminal (a JSON document, or output sent to a file), so nobody confirms a fix they
    /// cannot see.
    pub(crate) fn preview(&self, view: impl Fn(&mut Styled)) {
        self.view(&view);
        if self.json || !std::io::stdout().is_terminal() {
            let mut plain = Styled::new(false);
            view(&mut plain);
            status(&plain.into_string());
        }
    }

    /// Whether the command prints one JSON document.
    pub(crate) fn json(&self) -> bool {
        self.json
    }

    /// Sets `key` in the JSON document; nothing without `--json`.
    ///
    /// # Errors
    ///
    /// Fails when `value` cannot be JSON (a map with keys that are not strings).
    pub(crate) fn set(&mut self, key: &str, value: impl Serialize) -> anyhow::Result<()> {
        if self.json {
            let value = serde_json::to_value(value)
                .map_err(|e| anyhow::anyhow!("cannot write {key} as JSON: {e}"))?;
            self.doc.insert(key.to_owned(), value);
        }
        Ok(())
    }

    /// Ends the command: reports `result`'s error on stderr, prints the JSON document with it,
    /// and returns the exit code.
    pub(crate) fn finish(self, result: &anyhow::Result<()>) -> ExitCode {
        let kind = match result {
            Ok(()) => None,
            Err(e) => {
                error(&format!("{e:#}"));
                Some((Kind::of(e), format!("{e:#}")))
            }
        };
        if self.json && !self.streaming {
            print_json(&document(self.doc, kind.as_ref()).to_string());
        }
        kind.map_or(ExitCode::SUCCESS, |(kind, _)| ExitCode::from(kind.code()))
    }
}

/// The JSON document of a command: the schema version, its fields, and its error.
fn document(fields: Map<String, Value>, error: Option<&(Kind, String)>) -> Value {
    let mut doc = Map::new();
    doc.insert("schema_version".to_owned(), SCHEMA_VERSION.into());
    doc.extend(fields);
    if let Some((kind, message)) = error {
        doc.insert(
            "error".to_owned(),
            serde_json::json!({"kind": kind.name(), "message": plain(message)}),
        );
    }
    Value::Object(doc)
}

#[expect(
    clippy::print_stdout,
    reason = "the CLI's one output function for results"
)]
pub(crate) fn print(text: &str) {
    println!("{}", text.trim_end());
}

/// Shows `text` through the user's pager ([`pager`]). Prints it instead when there is none,
/// when the pager cannot start, or when the shell could not find or run it (exit code 126 or
/// 127), so a mistyped `PAGER` loses no report.
fn page(text: &str) {
    let Some(mut command) = pager(|name| std::env::var(name).ok()) else {
        print(text);
        return;
    };
    // Ctrl-C is the pager's while it runs: the CLI waits for it rather than leave it behind
    // on a closed pipe. Set first, so no Ctrl-C falls between. Fails only when a handler is
    // set already, which leaves Ctrl-C as that handler has it.
    drop(ctrlc::set_handler(|| {}));
    let Ok(mut child) = command.spawn() else {
        print(text);
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        // A pager quit before the end closes the pipe: nothing more to show.
        drop(writeln!(stdin, "{}", text.trim_end()));
    }
    if child
        .wait()
        .is_ok_and(|status| matches!(status.code(), Some(126 | 127)))
    {
        print(text);
    }
}

/// The user's pager, run as git runs it, with the environment variables `env` gives: `$PAGER`
/// by `/bin/sh`, or `less` when it is unset; `None`, for no pager, when `PAGER` is set but
/// blank, or `TERM` is `dumb` (less would ask for RETURN). For `less`:
/// - `LESS=FRX` unless `LESS` is set, so it keeps the colour and quits at once when the text
///   fits on the screen; `-R` is added to a `LESS` without it.
/// - `LESSHISTFILE=-` unless set, so it writes no history file in the home folder.
/// - `LESSSECURE=1` when the CLI chose `less` itself, so its commands that write a file or
///   start a shell are off: the CLI changes nothing outside its data folder.
fn pager(env: impl Fn(&str) -> Option<String>) -> Option<std::process::Command> {
    if env("TERM").as_deref() == Some("dumb") {
        return None;
    }
    let (pager, chosen) = match env("PAGER") {
        Some(pager) if pager.trim().is_empty() => return None,
        Some(pager) => (pager, false),
        None => ("less".to_owned(), true),
    };
    let mut command = std::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(pager)
        .stdin(std::process::Stdio::piped());
    match env("LESS") {
        None => {
            command.env("LESS", "FRX");
        }
        Some(less) if !less.contains('R') => {
            command.env("LESS", format!("{less} -R"));
        }
        Some(_) => {}
    }
    if env("LESSHISTFILE").is_none() {
        command.env("LESSHISTFILE", "-");
    }
    if chosen {
        command.env("LESSSECURE", "1");
    }
    Some(command)
}

/// Prints the JSON `json` on stdout, as [`json_safe`] makes it.
pub(crate) fn print_json(json: &str) {
    print(&json_safe(json));
}

/// `json` with every control or invisible character that `serde_json` writes as it is (DEL, C1
/// controls, bidirectional overrides, zero-width characters, tags) written as its `\uXXXX`
/// escape instead: the same JSON value, and nothing in it that acts on a terminal. `serde_json`
/// escapes the rest of the C0 controls itself.
pub(crate) fn json_safe(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        let mut bytes = [0; 4];
        let text: &str = c.encode_utf8(&mut bytes);
        if matches!(c, '\n' | '\r' | '\t') || plain(text) == text {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

#[expect(
    clippy::print_stderr,
    reason = "the CLI's one output function for progress"
)]
pub(crate) fn status(text: &str) {
    eprintln!("{}", terminal_safe(text));
}

#[expect(
    clippy::print_stderr,
    reason = "the CLI's one output function for warnings"
)]
pub(crate) fn warn(text: &str) {
    eprintln!("warning: {}", terminal_safe(text));
}

#[expect(
    clippy::print_stderr,
    reason = "the CLI's one output function for the error that ends a command"
)]
fn error(text: &str) {
    eprintln!("error: {}", terminal_safe(text));
}

/// `text` with every control or invisible character except the line breaks replaced, as
/// [`plain`] does. Warnings and errors quote what the CLI does not control (a lockfile's line in
/// a parse error, a tool's or the agent's stderr), and an escape sequence printed raw would act
/// on the terminal: OSC 52 writes the clipboard, OSC 8 hides a link behind other text.
pub(crate) fn terminal_safe(text: &str) -> String {
    text.lines().map(plain).collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_safe_keeps_line_breaks_and_drops_escapes() {
        let text = "line 1 | \u{1b}]52;c;aGk=\u{7}\nline 2 \u{202e}txt.exe\r";
        assert_eq!(
            terminal_safe(text),
            "line 1 | \u{fffd}]52;c;aGk=\u{fffd}\nline 2 \u{fffd}txt.exe "
        );
    }

    #[test]
    fn the_pager_is_less_unless_set_and_none_where_it_cannot_work() {
        let pager_with = |vars: &'static [(&'static str, &'static str)]| {
            pager(move |name: &str| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
            })
        };
        let envs = |command: &std::process::Command| -> Vec<(String, String)> {
            command
                .get_envs()
                .filter_map(|(k, v)| Some((k.to_str()?.to_owned(), v?.to_str()?.to_owned())))
                .collect()
        };
        let less = pager_with(&[]).unwrap();
        assert_eq!(
            less.get_args().collect::<Vec<_>>(),
            [std::ffi::OsStr::new("-c"), std::ffi::OsStr::new("less")]
        );
        let mut set = envs(&less);
        set.sort();
        let expected = [("LESS", "FRX"), ("LESSHISTFILE", "-"), ("LESSSECURE", "1")]
            .map(|(k, v)| (k.to_owned(), v.to_owned()));
        assert_eq!(set, expected);

        let theirs = pager_with(&[("PAGER", "less -i"), ("LESS", "-i"), ("LESSHISTFILE", "/h")]);
        let set = envs(&theirs.unwrap());
        assert_eq!(set, [("LESS".to_owned(), "-i -R".to_owned())], "{set:?}");
        let kept = pager_with(&[("PAGER", "most"), ("LESS", "R")]).unwrap();
        assert_eq!(envs(&kept), [("LESSHISTFILE".to_owned(), "-".to_owned())]);

        assert!(pager_with(&[("PAGER", " ")]).is_none());
        assert!(pager_with(&[("TERM", "dumb")]).is_none());
    }

    #[test]
    fn json_escapes_what_serde_json_leaves_raw() {
        let value = serde_json::json!({"t": "a\u{7f}b\u{9b}2J\u{202e}c\u{e0041}\u{1b}d\u{e9}"});
        let json = json_safe(&value.to_string());
        assert_eq!(
            json, r#"{"t":"a\u007fb\u009b2J\u202ec\udb40\udc41\u001bdé"}"#,
            "é is printable and stays"
        );
        let back: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(back, value, "the same value");
    }

    #[test]
    fn a_document_has_its_version_its_fields_and_its_error() {
        let mut fields = Map::new();
        fields.insert("path".to_owned(), "/r.html".into());
        assert_eq!(
            document(fields.clone(), None).to_string(),
            r#"{"path":"/r.html","schema_version":1}"#
        );
        let error = (Kind::NotConfirmed, "not confirmed\u{1b}[2J".to_owned());
        assert_eq!(
            document(fields, Some(&error)).to_string(),
            r#"{"error":{"kind":"not_confirmed","message":"not confirmed�[2J"},"path":"/r.html","schema_version":1}"#
        );
    }
}
