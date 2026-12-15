//! Text helpers shared by the sweep, fix, review and views: errors as one line, untrusted text
//! made plain, and counts of things.

use crate::findings::is_forging;

/// `text` as one line: `\n`, `\r` and `\t` become spaces, and every other control or
/// invisible character (a bidirectional override, a zero-width space, a tag character) becomes
/// U+FFFD. For messages that quote the agent, a server or a file (a rejected id, a serde error
/// naming its field, a lockfile's parse error) and reach the terminal, `report.json`, a
/// notification or the agent's next prompt.
pub fn plain(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' => ' ',
            c if is_forging(c) => '\u{fffd}',
            c => c,
        })
        .collect()
}

/// Renders an error and its sources as `outer: inner`.
pub fn error_chain(error: &(impl std::error::Error + ?Sized)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(e) = source {
        text.push_str(&format!(": {e}"));
        source = e.source();
    }
    text
}

/// "1 component", "3 components", "2 fixes", "4 repositories".
pub fn plural(n: usize, noun: &str) -> String {
    if n == 1 {
        return format!("1 {noun}");
    }
    let plural = if noun.ends_with('x') {
        format!("{noun}es")
    } else if let Some(stem) = noun.strip_suffix('y')
        && !stem.ends_with(['a', 'e', 'i', 'o', 'u'])
    {
        format!("{stem}ies")
    } else {
        format!("{noun}s")
    };
    format!("{n} {plural}")
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use super::*;
    use crate::paths::WriteError;
    use crate::sweep::SweepError;

    #[test]
    fn error_chain_joins_sources() {
        let err = SweepError::Read {
            path: PathBuf::from("/x"),
            source: io::Error::other("disk on fire"),
        };
        assert_eq!(error_chain(&err), "cannot read /x: disk on fire");
        // A wrapped write error reads as it did when each error had its own `Write` fields.
        let err = SweepError::from(WriteError {
            path: PathBuf::from("/y"),
            source: io::Error::other("full"),
        });
        assert_eq!(error_chain(&err), "cannot write /y: full");
    }

    #[test]
    fn plural_counts_regular_nouns() {
        let cases = [
            (0, "folder", "0 folders"),
            (1, "folder", "1 folder"),
            (2, "fix", "2 fixes"),
            (1, "fix", "1 fix"),
            (3, "fix run", "3 fix runs"),
            (2, "repository", "2 repositories"),
            (1, "advisory", "1 advisory"),
            (2, "key", "2 keys"),
        ];
        for (n, noun, text) in cases {
            assert_eq!(plural(n, noun), text);
        }
    }
}
