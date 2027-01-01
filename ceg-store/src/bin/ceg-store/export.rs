//! The statements in order of arrival, byte for byte.
//!
//! One line of JSON each, in ASCII, with every id and all bytes in hex: any language reads it, `grep` does, and a
//! shell that changes line ends or the encoding does it no harm. The first line says what it is, and the last one
//! how many statements there were, so a part of an export is never taken for the whole.
//!
//! ```text
//! {"format":"ceg-store export","version":1,"from":0,"to":null}
//! {"number":1,"row":"..","statement":"..","first_held":1700000000000,"state":"held","bytes":".."}
//! {"number":2,"row":"..","statement":"..","first_held":1700000000000,"state":"erased"}
//! {"number":3,"row":"..","statement":"..","first_held":1700000000000,"state":"damaged"}
//! {"end":true,"held":1,"erased":1,"damaged":1,"unreadable_places":0}
//! ```
//!
//! `unreadable_places` counts the places of the whole log where not even a record's head can be read: what was
//! there is in no line.
use super::{
    list::Range,
    say::{hex, Stop},
    view::View,
};
use std::io::{self, Write};

pub fn export(view: &View, range: Range, out: &mut dyn Write) -> Result<i32, Stop> {
    // the lines are data: what a person has to know goes elsewhere
    view.notes(None, &mut io::stderr())?;
    let to = if range.to == u64::MAX { "null".into() } else { range.to.to_string() };
    writeln!(out, r#"{{"format":"ceg-store export","version":1,"from":{},"to":{to}}}"#, range.from)?;
    let statements = view.statements()?;
    let (mut held, mut erased, mut damaged) = (0, 0, 0);
    for s in statements.all.iter().filter(|s| range.has(s)) {
        let (row, id) = (hex(&s.row), hex(&s.statement));
        write!(out, r#"{{"number":{},"row":"{row}","statement":"{id}","first_held":{}"#, s.number, s.first_held)?;
        match view.text(s)? {
            Some(b) => {
                held += 1;
                writeln!(out, r#","state":"held","bytes":"{}"}}"#, hex(&b))?;
            }
            None if s.is_erased() => {
                erased += 1;
                writeln!(out, r#","state":"erased"}}"#)?;
            }
            None => {
                damaged += 1;
                writeln!(out, r#","state":"damaged"}}"#)?;
            }
        }
    }
    let places = statements.unreadable;
    writeln!(
        out,
        r#"{{"end":true,"held":{held},"erased":{erased},"damaged":{damaged},"unreadable_places":{places}}}"#
    )?;
    if damaged + places > 0 {
        writeln!(io::stderr(), "ceg-store: {damaged} statements are damaged, and {places} places cannot be read")?;
    }
    Ok(i32::from(damaged + places > 0))
}
