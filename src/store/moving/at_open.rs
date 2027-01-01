//! **What an open of a folder does where a store of SQLite is, or was, beside it**: it is moved here first. So a host calls nothing; it can ask how far the move is
//! ([`under_way`]), from another thread, for its open waits for it.
use std::ops::ControlFlow;
use std::path::Path;
use std::time::Instant;

use parking_lot::Mutex;

use super::over::{move_it, older_of, At, How, Kept, OldFile, Outcome, Refused};

static UNDER_WAY: Mutex<Option<At>> = Mutex::new(None);

/// Where the move is that runs in this process now. `None`: none runs.
#[must_use]
pub fn under_way() -> Option<At> {
    *UNDER_WAY.lock()
}

/// Ends the word of it, whatever becomes of the move.
struct Runs;

impl Drop for Runs {
    fn drop(&mut self) {
        *UNDER_WAY.lock() = None;
    }
}

/// The older store behind the move.
pub(crate) struct Older {
    pub(crate) is: OldFile,
    /// The file, where something is in it still.
    pub(crate) kept: Option<Kept>,
}

/// The name of the variable by which whoever runs a node says how a move that was refused is to go on: one or both of `again` and `without-damaged`, with a comma
/// between.
pub const WORD: &str = "CIRIS_PERSIST_MOVE";

fn by_the_word(word: &str) -> How {
    let says = |this| word.split(',').any(|w| w.trim() == this);
    How {
        again: says("again"),
        without_damaged: says("without-damaged"),
        ..How::default()
    }
}

/// **Before the store in `folder` is opened**, by whoever has its place in this process. It blocks for as long as the move takes.
pub(crate) fn before(folder: &Path) -> Result<Older, Refused> {
    let nothing = Older {
        is: OldFile::Empty,
        kept: None,
    };
    let Some(old) = older_of(folder) else {
        return Ok(nothing);
    };
    let (_runs, began) = (Runs, Instant::now());
    let mut told = false;
    let mut tell = |at| {
        *UNDER_WAY.lock() = Some(at);
        if !std::mem::replace(&mut told, true) {
            tracing::info!(
                "the older store of SQLite is being moved, or what was moved is taken out of it"
            );
        }
        ControlFlow::Continue(())
    };
    let how = by_the_word(&std::env::var(WORD).unwrap_or_default());
    let (came, kept) = move_it(&old, &how, &mut tell)?;
    if told {
        let seconds = began.elapsed().as_secs_f32();
        tracing::info!(seconds, "the older store: done");
    }
    Ok(match came {
        Outcome::New { old: is, .. } => Older { is, kept },
        _ => nothing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_word_of_whoever_runs_the_node() {
        for (word, again, without_damaged) in [
            ("", false, false),
            ("again", true, false),
            ("without-damaged, again", true, true),
            ("anything", false, false),
        ] {
            let how = by_the_word(word);
            assert_eq!(
                (how.again, how.without_damaged),
                (again, without_damaged),
                "{word}"
            );
            assert!(!how.rehearse);
        }
    }
}
