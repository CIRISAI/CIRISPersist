//! What a removed device signed, in a seat reading (CC 3.3.6.4).
//!
//! A removal one key asked for alone takes effect after a day in which the
//! removed key signs nothing, and it falls where a row that key signed
//! arrives beside the landing, whenever that is. The Kernel decides which rows
//! those are (`window::self_roster_stands`); it can count only the rows it is
//! given, and an ordinary post is no row of a device list. So for each request
//! of the reading that has a landing, the held rows of the target that can
//! matter are added here:
//!
//! 1. a row stated later than the newest row of the target a waiting row
//!    cites (every row of the target, where none cites one), and
//! 2. a row that has the request in its past,
//!
//! less those with every landing of the request in their past (they came after
//! it and change nothing), and the rows the waiting rows cite.
//!
//! Each is added as a row of no kind: its id, signer and instant, and as names
//! the rows of its whole past that the reading has. It seats nothing, brings no
//! other row in and never makes the reading wait. At most [`LIMIT`] are added
//! for a request, the latest first: one is enough to undo a removal. A row of
//! the target the reading already has (an objection, a landing, a change of the
//! list) keeps its kind.

use super::{
    fam, rows, text_member, AskError, PRow, RowId, RowSet, P_OCCURRENCE_REVOCATION, P_WINDOW,
};
use crate::ask::rows::Loaded;
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::FederationDirectory;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};

/// The most rows added for one request.
const LIMIT: usize = 64;

/// The most instants kept in memory.
const KEPT_INSTANTS: usize = 200_000;

/// The instant each row states. A row id is the digest of what the row states,
/// so an entry never goes stale; without it every reading of a list would load
/// every row a removed device ever signed.
static INSTANTS: LazyLock<Mutex<HashMap<RowId, i64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) async fn instant_of<D>(dir: &D, id: &RowId) -> Result<Option<i64>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let kept = INSTANTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(id)
        .copied();
    if kept.is_some() {
        return Ok(kept);
    }
    let Loaded::Row(r) = rows::load_row(dir, id).await? else {
        return Ok(None);
    };
    let mut m = INSTANTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if m.len() >= KEPT_INSTANTS {
        m.clear();
    }
    m.insert(*id, r.asserted_at_ms);
    Ok(Some(r.asserted_at_ms))
}

/// The `{state}` of a window row's `window:{state}:vN`.
fn window_state(w: &PRow) -> Option<&str> {
    w.payload
        .as_ref()?
        .get_text("dimension")?
        .as_text()?
        .split(':')
        .nth(1)
}

/// A request to remove a key, as its window rows in the reading show it.
#[derive(Default)]
struct Request {
    landings: BTreeSet<RowId>,
    /// For each waiting row, the rows it cites.
    waiting: Vec<Vec<RowId>>,
}

/// Add the removed keys' rows to `set`. Returns the rows added.
pub(super) async fn add<D>(dir: &D, set: &mut RowSet) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut requests: BTreeMap<RowId, Request> = BTreeMap::new();
    for w in set.rows.values().filter(|r| fam(r, P_WINDOW)) {
        let Some(t) = crate::federation::edition2::names::single(&w.refs, "target") else {
            continue;
        };
        match window_state(w) {
            Some("landed") => {
                requests.entry(t).or_default().landings.insert(w.id);
            }
            Some("held") => {
                let cited = w
                    .refs
                    .iter()
                    .filter(|n| n.role == "also:cites")
                    .map(|n| n.row)
                    .collect();
                requests.entry(t).or_default().waiting.push(cited);
            }
            _ => {}
        }
    }
    let mut added: BTreeSet<RowId> = BTreeSet::new();
    for (request, steps) in requests {
        if steps.landings.is_empty() {
            continue;
        }
        let Some(target) = set
            .rows
            .get(&request)
            .filter(|r| fam(r, P_OCCURRENCE_REVOCATION))
            .and_then(|r| text_member(r, "occurrence_key_id"))
        else {
            continue;
        };
        // The newest row of the target each waiting row cites, and of those
        // the oldest: no waiting row is read as citing more than it does.
        let mut after: Option<i64> = None;
        let mut cited: Vec<(i64, RowId)> = Vec::new();
        for (i, cites) in steps.waiting.iter().enumerate() {
            let mut newest: Option<i64> = None;
            for c in cites {
                if let Loaded::Row(r) = rows::load_row(dir, c).await? {
                    if r.voices.iter().any(|v| v.key == target) {
                        newest = newest.max(Some(r.asserted_at_ms));
                        if !set.rows.contains_key(c) {
                            cited.push((r.asserted_at_ms, *c));
                        }
                    }
                }
            }
            after = if i == 0 { newest } else { after.min(newest) };
        }
        let over_request = rows::over(dir, &BTreeSet::from([request])).await?;
        let mut after_landing: Option<BTreeSet<RowId>> = None;
        for l in &steps.landings {
            let over = rows::over(dir, &BTreeSet::from([*l])).await?;
            after_landing = Some(match after_landing {
                None => over,
                Some(a) => a.intersection(&over).copied().collect(),
            });
        }
        let after_landing = after_landing.unwrap_or_default();
        let mut later: Vec<(i64, RowId)> = Vec::new();
        for id in rows::select(dir, &RowSelector::Signer(target.clone())).await? {
            if set.rows.contains_key(&id) || after_landing.contains(&id) {
                continue;
            }
            // A row that cannot be presented says nothing here.
            let Some(at) = instant_of(dir, &id).await? else {
                continue;
            };
            if over_request.contains(&id) || after.is_none_or(|t| at > t) {
                later.push((at, id));
            }
        }
        later.sort_by_key(|(at, id)| (std::cmp::Reverse(*at), *id));
        later.truncate(LIMIT);
        // The cited rows themselves: the Kernel compares with a row it has.
        later.extend(cited);
        for (_, id) in later {
            if set.rows.contains_key(&id) {
                continue;
            }
            let Loaded::Row(mut r) = rows::load_row(dir, &id).await? else {
                continue;
            };
            let past = rows::past(dir, &BTreeSet::from([id])).await?;
            r.names = past
                .into_iter()
                .filter(|n| *n != id && set.rows.contains_key(n) && !added.contains(n))
                .collect();
            r.refs.clear();
            crate::ask::verdict_log::verdict_on(
                "list_removal",
                Some(&id),
                "given",
                "a row the removed key signed is given to the reading",
                &[request],
                &[],
            );
            added.insert(id);
            set.standins.insert(id);
            set.rows.insert(id, *r);
        }
    }
    Ok(added)
}
