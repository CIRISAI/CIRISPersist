//! Kinds (`WIRE_MAP.md` section 6): what a wire row is to each view, from
//! its row type, family, dimension leaf, arm (authored or counted) and the
//! shape of `refs`. Lane ROW owns this file.

use super::row::PRow;
use super::Id;
use ciris_verify_core::cde::Value;
use std::collections::BTreeSet;

/// The registry pattern of a wire family id (label -70002, `WIRE_MAP.md`
/// section 2): each `.name` segment is written `{name}`, a bare `.` segment
/// is `*`. `membership:.stage` is `membership:{stage}`.
#[must_use]
pub fn registry_pattern(family_id: &str) -> String {
    family_id
        .split(':')
        .map(|s| match s.strip_prefix('.') {
            Some("") => "*".to_owned(),
            Some(name) => format!("{{{name}}}"),
            None => s.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(":")
}

/// The payload's `dimension`, where it carries one.
#[must_use]
pub fn dimension(payload: &Value) -> Option<&str> {
    payload.get_text("dimension")?.as_text()
}

fn is_version(s: &str) -> bool {
    s.strip_prefix('v')
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// A dimension split into its leaf segments (between the stem and the
/// version) and its version (the last segment, `vN`). A dimension whose last
/// segment is no `vN` has no version, and every segment after the stem is
/// leaf. `membership:widening:v1` is `(["widening"], Some("v1"))`.
#[must_use]
pub fn leaf_and_version(dimension: &str) -> (Vec<&str>, Option<&str>) {
    let mut segs: Vec<&str> = dimension.split(':').skip(1).collect();
    let version = match segs.last() {
        Some(l) if is_version(l) => segs.pop(),
        _ => None,
    };
    (segs, version)
}

/// The dimension segment at the family's first `.name` position
/// (`quarantine:.state` with `quarantine:held:v1` gives `held`).
#[must_use]
pub fn family_param(family_id: &str, dimension: &str) -> Option<String> {
    let at = family_id
        .split(':')
        .position(|s| s.len() > 1 && s.starts_with('.'))?;
    dimension.split(':').nth(at).map(str::to_owned)
}

/// Whether the row is of a counted arm: its payload carries no `author`
/// (`WIRE_MAP.md` section 1).
#[must_use]
pub fn is_counted(row: &PRow) -> bool {
    row.author.is_none()
}

/// A text member.
#[must_use]
pub fn text_of<'a>(payload: &'a Value, member: &str) -> Option<&'a str> {
    payload.get_text(member)?.as_text()
}

/// An unsigned integer member (an `ms-time` is one).
#[must_use]
pub fn u64_of(payload: &Value, member: &str) -> Option<u64> {
    payload.get_text(member)?.as_u64()
}

/// An instant member, POSIX ms.
#[must_use]
pub fn ms_of(payload: &Value, member: &str) -> Option<i64> {
    i64::try_from(u64_of(payload, member)?).ok()
}

/// A set of identity references (text members of an array member).
#[must_use]
pub fn identity_refs_of(payload: &Value, member: &str) -> BTreeSet<String> {
    payload
        .get_text(member)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_text)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// A boolean member.
#[must_use]
pub fn bool_of(payload: &Value, member: &str) -> Option<bool> {
    match payload.get_text(member)? {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

/// Every id the row names under `role` (`head`, `also:cites`, ...).
pub fn refs_role<'a>(row: &'a PRow, role: &'a str) -> impl Iterator<Item = &'a Id> {
    row.refs
        .iter()
        .filter(move |n| n.role == role)
        .map(|n| &n.row)
}

/// The one id the row names under `role`; `None` for none or several.
#[must_use]
pub fn single_ref<'a>(row: &'a PRow, role: &str) -> Option<&'a Id> {
    let mut it = row.refs.iter().filter(|n| n.role == role);
    let first = it.next()?;
    it.next().is_none().then_some(&first.row)
}
