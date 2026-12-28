//! Words and bytes for a person to read, and what can stop the tool.
use ceg_store::Error;
use std::io::{self, Write};

pub enum Stop {
    /// The words of the command are wrong.
    Usage(String),
    Store(Error),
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

/// Milliseconds since 1970 as a date, in UTC.
pub fn date(ms: u64) -> String {
    let (s, ms) = (ms / 1000, ms % 1000);
    let (days, s) = (s / 86_400, s % 86_400);
    // years from 1 March of the year 0, in eras of 400 years
    let z = days + 719_468;
    let (era, day) = (z / 146_097, z % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let m = (5 * day + 2) / 153;
    let (day, month) = (day - (153 * m + 2) / 5 + 1, if m < 10 { m + 3 } else { m - 9 });
    let year = year + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(date(951_782_399_999), "2000-02-28T23:59:59.999Z");
        assert_eq!(date(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(date(951_868_800_000), "2000-03-01T00:00:00.000Z");
        assert_eq!(date(1_798_502_401_005), "2026-12-29T00:00:01.005Z");
        // whatever a record says
        assert!(date(u64::MAX).ends_with('Z'));
    }

    #[test]
    fn a_strangers_text_steers_nothing() {
        assert_eq!(tame("a\u{1b}[2Jb\r\n\u{202e}c", true), "a\\u{1b}[2Jb\\r\n\\u{202e}c");
        assert_eq!(short(b"key"), "6b6579  \"key\"");
        assert_eq!(short(b"\x1b"), "1b");
        assert_eq!(unhex("0aFf"), Some(vec![10, 255]));
        assert_eq!((unhex("0"), unhex("0g"), unhex("+1")), (None, None, None));
    }
}
