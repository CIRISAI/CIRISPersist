//! **The verdict log**: one debug line per decision a reading takes.
//!
//! A reading that leaves a row out, waits on it, or counts it says so here,
//! through [`verdict`], at `tracing::debug!` with the target
//! [`TARGET`] (`ciris_persist::verdict`). A red test, or a node that
//! disagrees with a model, shows its own decisions by turning that target on.
//!
//! What a line holds: the question asked (a fixed word, e.g. `withdrawn`,
//! `on_device_list`, `in_room`, `may_receive`, `holder`, `consent`,
//! `list_waits`), the row it is about, the answer (a fixed word: `counts`,
//! `no_effect`, `waits`, `left_out`, `kept`), a short fixed sentence for the
//! reason, and the ids of the rows the answer lacks. Row ids and nothing
//! else: never contents, keys, tokens or names. When the target is off the
//! call returns before anything is formatted.

use crate::federation::edition2::names::RowId;

/// The `tracing` target of every verdict line.
pub const TARGET: &str = "ciris_persist::verdict";

/// The row ids of a line, hex, comma separated. Built only when printed.
struct Ids<'a>(&'a [RowId]);

impl std::fmt::Display for Ids<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, id) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            for b in id.0.iter() {
                write!(f, "{b:02x}")?;
            }
        }
        Ok(())
    }
}

/// One row id, hex. Built only when printed.
struct One<'a>(Option<&'a RowId>);

impl std::fmt::Display for One<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(id) => Ids(std::slice::from_ref(id)).fmt(f),
            None => f.write_str("-"),
        }
    }
}

/// One line per step of a reading: how many of `rows` concluded at `step`.
#[inline]
pub fn step(step: &'static str, concluded: usize, rows: usize) {
    if !enabled() {
        return;
    }
    tracing::debug!(target: TARGET, step, concluded, rows, "reading step");
}

/// Whether the verdict target is on: for a caller that would build its `lacks`.
#[inline]
pub fn enabled() -> bool {
    tracing::enabled!(target: TARGET, tracing::Level::DEBUG)
}

/// Say what a reading decided about `row` (where it is about one): the
/// `question`, the `answer` and the fixed-sentence `reason`, with the ids it
/// `lacks`: the rows it could not read, and nothing else. All four words are
/// `'static`: a line cannot carry anything the code did not spell out, bar the
/// ids. Where the answer rests on rows, use [`verdict_on`].
#[inline]
pub fn verdict(
    question: &'static str,
    row: Option<&RowId>,
    answer: &'static str,
    reason: &'static str,
    lacks: &[RowId],
) {
    verdict_on(question, row, answer, reason, &[], lacks);
}

/// [`verdict`] with the ids the answer RESTS ON (`rests_on`: the rows that
/// made it, e.g. the withdrawal that counts, the basis of a consent), apart from
/// the ids it `lacks` (the rows missing: a reader of `lacks` can take every id
/// in it for a row to fetch).
#[inline]
pub fn verdict_on(
    question: &'static str,
    row: Option<&RowId>,
    answer: &'static str,
    reason: &'static str,
    rests_on: &[RowId],
    lacks: &[RowId],
) {
    if !enabled() {
        return;
    }
    tracing::debug!(
        target: TARGET,
        question,
        row = %One(row),
        answer,
        reason,
        rests_on = %Ids(rests_on),
        lacks = %Ids(lacks),
        "verdict"
    );
}

/// [`verdict_on`] for a row of a known family: the row's registry family id
/// (a fixed vocabulary, never a payload member) rides in the line, so a reader
/// of a room's log can tell an objection from a removal.
#[inline]
pub fn verdict_fam(
    question: &'static str,
    row: &RowId,
    family: &str,
    answer: &'static str,
    reason: &'static str,
    rests_on: &[RowId],
    lacks: &[RowId],
) {
    if !enabled() {
        return;
    }
    tracing::debug!(
        target: TARGET,
        question,
        row = %One(Some(row)),
        family,
        answer,
        reason,
        rests_on = %Ids(rests_on),
        lacks = %Ids(lacks),
        "verdict"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Sink {
        type Writer = Sink;
        fn make_writer(&'a self) -> Sink {
            self.clone()
        }
    }

    fn run(filter: &str) -> String {
        let sink = Sink::default();
        let sub = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(sink.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(sub, || {
            verdict(
                "withdrawn",
                Some(&RowId([0xab; 32])),
                "no_effect",
                "the withdrawal's signer does not speak for the vouch's member",
                &[RowId([0x01; 32]), RowId([0x02; 32])],
            );
        });
        let out = sink.0.lock().expect("sink").clone();
        String::from_utf8(out).expect("utf8")
    }

    #[test]
    fn a_verdict_line_holds_ids_and_fixed_words_only() {
        let out = run("ciris_persist::verdict=debug");
        assert!(out.contains(&"ab".repeat(32)), "{out}");
        assert!(out.contains(&format!("{},{}", "01".repeat(32), "02".repeat(32))));
        assert!(out.contains("question=\"withdrawn\"") && out.contains("answer=\"no_effect\""));
        // the fields are exactly these: no contents, keys or names
        for f in [
            "question=",
            "row=",
            "answer=",
            "reason=",
            "rests_on=",
            "lacks=",
        ] {
            assert!(out.contains(f), "{out}");
        }
    }

    #[test]
    fn nothing_is_written_or_built_when_the_target_is_off() {
        assert_eq!(run("ciris_persist::verdict=off"), "");
        assert_eq!(run("warn"), "");
    }
}
