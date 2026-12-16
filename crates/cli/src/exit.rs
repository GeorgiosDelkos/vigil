//! How a command ends: its exit code, and the kind of failure a script or an agent can act on
//! without reading the message.
//!
//! | Code | Kind | Meaning |
//! |---|---|---|
//! | 0 | | Done |
//! | 1 | `error` | Failed |
//! | 2 | | The command line is wrong (clap's own code) |
//! | 3 | `incomplete` | Done, but part of the result is missing: a target got no verdict, a feed or inventory source failed |
//! | 4 | `not_confirmed` | A fix or plan needs a person to confirm it, and nobody did; nothing ran |
//! | 130 | `cancelled` | Stopped by Ctrl-C |

use std::fmt;

/// Why a command failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Anything without a kind of its own.
    Error,
    /// The command did its work, but part of the result is missing.
    Incomplete,
    /// A fix or a plan needs a person to confirm it, and nobody did: nothing ran.
    NotConfirmed,
    /// Stopped by Ctrl-C, after cleaning up.
    Cancelled,
}

impl Kind {
    /// The process's exit code.
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Error => 1,
            Self::Incomplete => 3,
            Self::NotConfirmed => 4,
            // 128 + SIGINT, the shell's code for a command stopped by Ctrl-C.
            Self::Cancelled => 130,
        }
    }

    /// Its name in the JSON document's `error.kind`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Incomplete => "incomplete",
            Self::NotConfirmed => "not_confirmed",
            Self::Cancelled => "cancelled",
        }
    }

    /// The kind of `error`: the [`Failure`] in its chain, or [`Kind::Error`].
    pub(crate) fn of(error: &anyhow::Error) -> Self {
        error
            .downcast_ref::<Failure>()
            .map_or(Self::Error, |failure| failure.kind)
    }
}

/// A failure of a [`Kind`] other than a plain error.
#[derive(Debug)]
pub(crate) struct Failure {
    kind: Kind,
    message: String,
}

impl Failure {
    /// An error of `kind` that says `message`.
    pub(crate) fn error(kind: Kind, message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            kind,
            message: message.into(),
        })
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    #[test]
    fn each_kind_has_its_own_code() {
        let codes = [
            Kind::Error,
            Kind::Incomplete,
            Kind::NotConfirmed,
            Kind::Cancelled,
        ]
        .map(Kind::code);
        assert_eq!(codes, [1, 3, 4, 130]);
    }

    #[test]
    fn the_kind_survives_context() {
        let failure = Failure::error(Kind::NotConfirmed, "not confirmed; nothing was run");
        let wrapped: anyhow::Result<()> = Err(failure).context("fix 0123");
        let error = wrapped.unwrap_err();
        assert_eq!(Kind::of(&error), Kind::NotConfirmed);
        assert_eq!(
            format!("{error:#}"),
            "fix 0123: not confirmed; nothing was run"
        );
        assert_eq!(Kind::of(&anyhow::anyhow!("plain")), Kind::Error);
    }
}
