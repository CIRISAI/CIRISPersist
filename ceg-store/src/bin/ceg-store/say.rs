//! Words and bytes for a person to read, and what can stop the tool.
use ceg_store::Error;
use std::io::{self, Write};

pub enum Stop {
    /// The words of the command are wrong.
    Usage(String),
    Store(Error),
    /// A segment of a log with a header of a newer format.
    Newer {
        file: String,
        format: char,
    },
    /// What the tool says cannot be written.
    Out(io::Error),
}

impl From<Error> for Stop {
    fn from(e: Error) -> Self {
        Stop::Store(e)
    }
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Stop::Out(e)
    }
}

pub fn hex(b: &[u8]) -> String {
    let digits = b.iter().flat_map(|b| [b >> 4, b & 15]);
    digits.filter_map(|d| char::from_digit(d.into(), 16)).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let digit = |b: &u8| (*b as char).to_digit(16).map(|d| d as u8);
    let digits: Vec<u8> = s.as_bytes().iter().map(digit).collect::<Option<_>>()?;
    digits.len().is_multiple_of(2).then(|| digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect())
}

/// Text from a stranger: nothing in it may steer the terminal or turn the line around.
fn tame(text: &str, lines: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden =
            matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
        match c {
            '\n' if lines => out.push(c),
            c if c.is_control() || hidden => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    out
}

/// One line of words that may have bytes of a file in them, as the errors of the index's engine do.
pub fn line(words: &dyn std::fmt::Display) -> String {
    tame(&words.to_string(), false)
}

/// Bytes on one line: as hex, and as text where they are text.
pub fn short(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(t) if !t.is_empty() && !t.contains(char::is_control) => format!("{}  \"{}\"", hex(b), tame(t, false)),
        _ if b.is_empty() => "(empty)".into(),
        _ => hex(b),
    }
}

/// All of some bytes, as text where they are text, and in hex.
pub fn bytes(out: &mut dyn Write, b: &[u8]) -> io::Result<()> {
    match std::str::from_utf8(b) {
        Ok(text) if !b.is_empty() => {
            writeln!(out, "  as text")?;
            tame(text, true).lines().try_for_each(|line| writeln!(out, "    {line}"))?;
        }
        Ok(_) => {}
        Err(_) => writeln!(out, "  as text      it is not text")?,
    }
    writeln!(out, "  in hex")?;
    b.chunks(32).try_for_each(|line| writeln!(out, "    {}", hex(line)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strangers_text_steers_nothing() {
        assert_eq!(tame("a\u{1b}[2Jb\r\n\u{202e}c", true), "a\\u{1b}[2Jb\\r\n\\u{202e}c");
        assert_eq!(line(&"value type \0\u{1b}[2J"), "value type \\u{0}\\u{1b}[2J");
        assert_eq!(short(b"key"), "6b6579  \"key\"");
        assert_eq!(short(b"\x1b"), "1b");
        assert_eq!(unhex("0aFf"), Some(vec![10, 255]));
        assert_eq!((unhex("0"), unhex("0g"), unhex("+1")), (None, None, None));
    }
}
