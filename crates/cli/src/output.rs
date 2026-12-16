//! Everything the CLI writes: results on stdout, as text or as one JSON document, and progress,
//! warnings and the error that ends a command on stderr.
//!
//! With `--json`, stdout holds exactly one JSON object when the command ends, whatever it did:
//! `schema_version`, the command's fields, and `error` (`kind` and `message`) when it failed.
//! `inventory` and `advisories` are the exception: they always print JSON Lines, one object per
//! component or advisory, as they find them.

use std::io::IsTerminal as _;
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

    /// Prints what `view` lays out on stdout, in colour when [`style::colour`] allows it,
    /// unless the result is a JSON document.
    pub(crate) fn view(&self, view: impl FnOnce(&mut Styled)) {
        if !self.json {
            let mut styled = Styled::new(self.colour);
            view(&mut styled);
            print(&styled.into_string());
        }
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
            print(&document(self.doc, kind.as_ref()).to_string());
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
