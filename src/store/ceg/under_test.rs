//! **Tests only** (feature `ceg-under-test`, never part of a release): an address that names SQLite opens the CEG
//! store. So every test that takes a store by its address runs on the new store, and no test file changes.
use std::borrow::Cow;
use std::sync::Once;

/// The address to open for the one a test wrote. A store in memory gives a store in memory, a file gives a folder
/// beside that file, `<file>.ceg`. Every other address stays as it is.
pub(crate) fn address(dsn: &str) -> Cow<'_, str> {
    // as `build_backend` reads an SQLite address
    let new = match dsn {
        "sqlite::memory:" | "sqlite:///:memory:" | "sqlite://:memory:" => "ceg::memory:".to_owned(),
        _ => match dsn
            .strip_prefix("sqlite:///")
            .or_else(|| dsn.strip_prefix("sqlite://"))
        {
            Some(path) => format!("ceg://{path}.ceg"),
            None => return Cow::Borrowed(dsn),
        },
    };
    static SAID: Once = Once::new();
    SAID.call_once(|| {
        eprintln!("ciris-persist: THIS IS NOT AN SQLITE RUN: `ceg-under-test` opens the CEG store for SQLite addresses");
    });
    // so that the count knows the tests that take an address
    super::note("@address");
    Cow::Owned(new)
}

#[cfg(test)]
mod tests {
    use super::address;

    #[test]
    fn an_sqlite_address_names_the_ceg_store_and_no_other_does() {
        for (wrote, opens) in [
            ("sqlite::memory:", "ceg::memory:"),
            ("sqlite:///:memory:", "ceg::memory:"),
            ("sqlite://:memory:", "ceg::memory:"),
            ("sqlite:///a/b.db", "ceg://a/b.db.ceg"),
            ("sqlite:////a/b.db", "ceg:///a/b.db.ceg"),
            ("sqlite://b.db", "ceg://b.db.ceg"),
            ("ceg://b", "ceg://b"),
            ("postgres://h/d", "postgres://h/d"),
            ("nothing", "nothing"),
        ] {
            assert_eq!(address(wrote), opens, "{wrote}");
        }
    }
}
