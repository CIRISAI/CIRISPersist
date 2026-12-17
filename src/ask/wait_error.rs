//! CIRISPersist#1319 -- **one place turns a reading's answer into a federation
//! error a host can act on.**
//!
//! A reading that cannot answer yet because a row it needs is not held
//! ([`AskError::Waiting`], a row not presentable, a row not decided) is a WAIT:
//! the host asks again once the row lands. It must reach the host as an error
//! whose [`Error::is_wait`] is true, never as [`Error::Backend`] (a host retries
//! only a wait). Every place that carries an [`AskError`] out of the `ask`
//! readings into [`Error`] calls [`federation_error`].

use super::seats::AskError;
use crate::federation::Error;

/// The [`Error`] of `e`, read at `place`.
///
/// - A wait ([`AskError::Waiting`], [`AskError::Present`],
///   [`AskError::UndecidedAt`]): [`Error::link_not_held`] under `plane`, whose
///   detail holds only the row ids waited on.
/// - [`AskError::Directory`]: the directory's own error, unchanged.
/// - Anything else (a failed read, a malformed table, a reading that cannot
///   conclude at all): [`Error::Backend`] naming `place`.
///
/// `plane` is a fixed word per place (`ask:age_signer`, ...). Nothing a row
/// says rides the error.
pub(crate) fn federation_error(e: AskError, plane: &'static str, place: &str) -> Error {
    match e {
        AskError::Waiting {
            lacks,
            not_presentable,
        } => {
            let mut ids: Vec<String> = lacks.iter().map(|r| r.hex()).collect();
            ids.extend(not_presentable.iter().map(|(r, _)| r.hex()));
            Error::link_not_held(plane, ids.join(","))
        }
        AskError::Present { row, .. } | AskError::UndecidedAt { row, .. } => {
            Error::link_not_held(plane, row.hex())
        }
        AskError::Directory(d) => *d,
        other => Error::Backend(format!("{place}: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::edition2::names::RowId;

    #[test]
    fn a_wait_is_a_wait_and_the_rest_is_not() {
        let id = RowId([7; 32]);
        let w = federation_error(
            AskError::Waiting {
                lacks: vec![id],
                not_presentable: Vec::new(),
            },
            "ask:test",
            "place",
        );
        assert!(w.is_wait(), "{w:?}");
        assert!(w.to_string().contains(&id.hex()), "names the row: {w}");
        let u = federation_error(
            AskError::UndecidedAt { what: "x", row: id },
            "ask:test",
            "place",
        );
        assert!(u.is_wait(), "{u:?}");
        for e in [AskError::NoRoom, AskError::Undecided { what: "x" }] {
            let b = federation_error(e, "ask:test", "place");
            assert!(!b.is_wait(), "{b:?}");
            assert!(matches!(b, Error::Backend(_)), "{b:?}");
        }
        let d = federation_error(
            AskError::Directory(Box::new(Error::InvalidArgument("a".into()))),
            "ask:test",
            "place",
        );
        assert!(matches!(d, Error::InvalidArgument(_)), "{d:?}");
    }
}
