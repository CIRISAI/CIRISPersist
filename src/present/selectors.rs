//! The selectors a row presents to the Kernel's kept table (CC 2.4.1.1,
//! `withdraws::WithdrawRow::selectors`; Kernel 0.6.10 `withdraws::kept`).
//!
//! A family's `subject_may_withdraw` cell may be PER SELECTOR: its arms read
//! `act=group` (a counted row has no author) or `leaf=widening|removal` (what
//! the row's `dimension` says after the family's literal stem, version off).
//! The table is the Kernel's; this maps one row's wire members to the two
//! selector names and decides nothing. With none presented a per-selector
//! cell reads KEPT (fail closed), so a row that presents none is over-barred.
//!
//! - `act=own` / `act=group`: the payload carries an `author` or it does not.
//! - `leaf=<rest>`: the `dimension`'s segments after the pattern's literal
//!   segments (the pattern up to its first `{x}` or `*`), without the trailing
//!   version segment (`v1`): `membership:widening:v1` under `membership:{stage}`
//!   is `leaf=widening`; `accord:lifecycle:invoke:v1` under `accord:*` is
//!   `leaf=lifecycle:invoke`.

use super::PRow;
use ciris_verify_core::cde::Value;

/// A version segment: `v` and digits.
fn is_version(seg: &str) -> bool {
    seg.strip_prefix('v')
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// The selectors of a row of `family` (its registry pattern) whose payload
/// states `dimension` (if it does), `counted` where it has no `author`.
#[must_use]
pub fn selectors(family_pattern: &str, dimension: Option<&str>, counted: bool) -> Vec<String> {
    let mut out = vec![format!("act={}", if counted { "group" } else { "own" })];
    if let Some(d) = dimension {
        let literal = family_pattern
            .split(':')
            .take_while(|s| !(s.starts_with('{') || *s == "*"))
            .count();
        let mut rest: Vec<&str> = d.split(':').skip(literal).collect();
        if rest.last().is_some_and(|s| is_version(s)) {
            rest.pop();
        }
        if !rest.is_empty() {
            out.push(format!("leaf={}", rest.join(":")));
        }
    }
    out
}

/// [`selectors`] of the presented row `r`.
#[must_use]
pub fn selectors_of(r: &PRow) -> Vec<String> {
    let dimension = r
        .payload
        .as_ref()
        .and_then(|p| p.get_text("dimension"))
        .and_then(Value::as_text);
    selectors(
        &super::audience::registry_pattern(&r.family),
        dimension,
        r.author.is_none(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_kernel5::withdraws::kept;

    #[test]
    fn the_selectors_name_the_act_and_the_leaf() {
        assert_eq!(
            selectors("membership:{stage}", Some("membership:widening:v1"), true),
            vec!["act=group", "leaf=widening"]
        );
        assert_eq!(
            selectors("key:record", Some("key:record"), false),
            vec!["act=own"]
        );
        assert_eq!(
            selectors("accord:*", Some("accord:lifecycle:invoke:v1"), true),
            vec!["act=group", "leaf=lifecycle:invoke"]
        );
        assert_eq!(
            selectors("collection:{kind}", None, true),
            vec!["act=group"]
        );
    }

    /// The selectors are read by the Kernel's table, and each answers as the
    /// table's arms say: with none presented a per-selector cell is kept.
    #[test]
    fn the_kernels_kept_table_reads_them() {
        let none: [&str; 0] = [];
        // key:record: `act=group` is kept, `act=own` is not.
        assert!(kept("key:record", &none), "no selector: fail closed");
        assert!(kept(
            "key:record",
            &selectors("key:record", Some("key:record"), true)
        ));
        assert!(!kept(
            "key:record",
            &selectors("key:record", Some("key:record"), false)
        ));
        // membership:{stage}: widening, removal and keeps are kept.
        for leaf in ["widening", "removal", "keeps"] {
            let d = format!("membership:{leaf}:v1");
            assert!(
                kept(
                    "membership:{stage}",
                    &selectors("membership:{stage}", Some(&d), true)
                ),
                "{leaf}"
            );
        }
        assert!(!kept(
            "membership:{stage}",
            &selectors("membership:{stage}", Some("membership:other:v1"), true)
        ));
        // retirement:{state}: only custodian_minted is kept.
        assert!(kept(
            "retirement:{state}",
            &selectors(
                "retirement:{state}",
                Some("retirement:custodian_minted:v1"),
                true
            )
        ));
        assert!(!kept(
            "retirement:{state}",
            &selectors("retirement:{state}", Some("retirement:retired:v1"), true)
        ));
    }
}
