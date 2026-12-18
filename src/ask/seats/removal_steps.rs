//! **What a device signs next to take another device off its person's list**
//! (CC 3.3.6.4).
//!
//! A majority of the list removes a device at once. One device alone asks, waits
//! a day in which the other signs nothing, and lands the removal. With two
//! devices that is the only way. [`device_removal_next`] reads what is held and
//! says the ONE next step: it drafts one row at a time, never a row that
//! stands on a draft not yet signed and kept. It decides nothing about the
//! list: who is on it, what a change names (`seat::next_change_names`) and where
//! the count stands (`seat::quorum_standing`) are the Kernel's answers.

use super::{
    fam, identity_types, present_for, rows, text_member, AskError, Key, PRow, RowId, Seed,
    LIST_WINDOWS, P_KEY_RECORD, P_OCCURRENCE, P_OCCURRENCE_REVOCATION, P_WINDOW,
};
use crate::ask::moderation::{window_held_citing, window_landing, Landing, WindowAt};
use crate::ask::produce::{evict_device, Eviction, GrantPlacement, Pen};
use crate::ask::rows::Loaded;
use crate::federation::edition2::emit::Draft;
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::FederationDirectory;
use crate::present::k5::seat::{self, SeatKind};
use std::collections::BTreeSet;

/// The most rows of the device a waiting row cites.
const CITED_MAX: usize = 64;

/// The next step of a removal ([`device_removal_next`]). A draft is signed with
/// the asking device's key, kept and sent; then ask again.
#[derive(Clone, Debug)]
pub enum RemovalStep {
    /// Sign the request. Nothing is held of one at the list as it is now, or
    /// the one held can no longer land alone (the device it names signed more
    /// rows over it than a waiting row cites) and this one replaces it.
    Ask(Draft),
    /// The request is held. Sign the waiting row: the day starts at its
    /// instant.
    Wait {
        /// The request.
        request: RowId,
        /// The waiting row.
        draft: Draft,
        /// The device signed something after the day had started: that day is
        /// void and this row starts a new one. `None` for the first.
        restarted_by: Option<RowId>,
    },
    /// The day runs. Nothing to sign before `until_ms`, unless another
    /// device's approval lands the request first.
    Waiting {
        /// The request.
        request: RowId,
        /// When the day is over, POSIX ms by this device's own instants.
        until_ms: i64,
    },
    /// The day is over and the device signed nothing. Sign the landing.
    Land {
        /// The request.
        request: RowId,
        /// The landing.
        draft: Draft,
    },
    /// The request cannot land alone: the device itself, or more than half of
    /// the others, said no. A majority of the list can still approve it.
    Objected {
        /// The request.
        request: RowId,
        /// Who said no.
        by: BTreeSet<Key>,
    },
    /// This device still has a request open against another key, made at the
    /// same list. Two changes side by side block each other: finish that one
    /// (ask for its next step), or withdraw it first.
    AnotherOpen {
        /// The open request.
        request: RowId,
        /// The key it is against.
        key: Key,
    },
    /// The device is not on the list.
    Removed {
        /// More than half of the list approved it: no later row brings the
        /// device back. `false`: the device can still undo it, by an objection
        /// or by signing anything that does not name the landing.
        is_final: bool,
    },
}

/// The rows of the target a waiting row cites, `theirs` being the target's
/// rows the newest first and `after` the rows that have the request in their
/// past: every one of those (each is a sign of life whatever its instant,
/// unless the waiting row cites that very row), and the newest of the others.
///
/// `None` where they are more than a waiting row cites (`cited_max`). A row
/// left out would start the day again at every reading, so this request can no
/// longer land alone: the device asks again. The older rows do not have the
/// new request in their past, so they count by their instant only and the
/// newest one cited covers them all.
fn rows_to_cite(
    theirs: &[(i64, RowId)],
    after: &BTreeSet<RowId>,
    cited_max: usize,
) -> Option<Vec<[u8; 32]>> {
    let newest = theirs.first().map(|(_, id)| *id);
    let mut cite: Vec<[u8; 32]> = theirs
        .iter()
        .filter(|(_, id)| after.contains(id) || Some(*id) == newest)
        .map(|(_, id)| id.0)
        .collect();
    if cite.len() > cited_max {
        return None;
    }
    cite.sort_unstable();
    Some(cite)
}

fn producer(e: crate::federation::Error) -> AskError {
    AskError::Directory(Box::new(e))
}

fn refuse(m: &str) -> AskError {
    producer(crate::federation::Error::InvalidArgument(m.into()))
}

fn names(r: &PRow, role: &str, id: &RowId) -> bool {
    r.refs.iter().any(|n| n.role == role && n.row == *id)
}

/// The held rows that name `id` under `role`, presented one by one.
async fn naming<D>(dir: &D, id: &RowId, role: &str) -> Result<Vec<PRow>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for r in rows::rows_naming_role(dir, id, role).await? {
        if let Loaded::Row(p) = rows::load_row(dir, &r).await? {
            out.push(*p);
        }
    }
    Ok(out)
}

/// What the Kernel answers about the list before a request is looked at.
struct ListFacts {
    on_list: bool,
    final_removal: bool,
    heads: Vec<[u8; 32]>,
    cites: Vec<[u8; 32]>,
    /// The held requests of `device` against the target, the newest first, each
    /// with where its count stands and who said no.
    requests: Vec<(RowId, BTreeSet<RowId>, seat::Quorum, BTreeSet<Key>)>,
    /// This device's open requests against other keys still on the list.
    others: Vec<(RowId, BTreeSet<RowId>, Key)>,
}

/// **The next step of taking `target` off `person`'s device list**, signed by
/// `device` (the asking device's own pen, `iss` its own identity reference) at
/// `now_ms`. `trusted` are the rows of the target the removal holds good
/// ([`crate::Engine::trusted_through_of`], ordered by the caller: the target's
/// own key record, the bindings the person keeps, the newest good row of each
/// room), at most 64.
///
/// Where both devices ask to remove each other, each request is a sign of life
/// of its signer for the other: the day starts again, and the one that stays
/// quiet first comes off.
///
/// Ask again after every row signed or received. A request stays the same
/// request through a late row of the target or an objection that was taken
/// back; a new one is drafted where the list changed meanwhile, and where the
/// target has signed more rows over the request than a waiting row cites (64):
/// each of those restarts the day unless the waiting row cites that very row,
/// so the old request cannot land alone any more and the new one can.
///
/// # Errors
/// [`AskError::Directory`] (`InvalidArgument`) for a `target` that is the asking device itself, a
/// device that is not on the list, or a producer's refusal;
/// [`AskError::Waiting`] where the list cannot be read yet.
pub async fn device_removal_next<D>(
    dir: &D,
    person: &Key,
    target: &Key,
    device: &Pen,
    trusted: &[RowId],
    now_ms: i64,
) -> Result<RemovalStep, AskError>
where
    D: FederationDirectory + ?Sized,
{
    device_removal_next_citing(dir, person, target, device, trusted, now_ms, CITED_MAX).await
}

/// [`device_removal_next`] with the most rows a waiting row cites given by the
/// caller (`cited_max`, read as at least 1 and at most 64). A host calls
/// [`device_removal_next`]; this is the door a test reaches the step past that
/// number through without signing 65 rows.
///
/// # Errors
/// As [`device_removal_next`].
pub async fn device_removal_next_citing<D>(
    dir: &D,
    person: &Key,
    target: &Key,
    device: &Pen,
    trusted: &[RowId],
    now_ms: i64,
    cited_max: usize,
) -> Result<RemovalStep, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cited_max = cited_max.clamp(1, CITED_MAX);
    let own = &device.iss;
    if own == target {
        return Err(refuse(
            "device_removal: a device is taken off by another device, or revokes its own key",
        ));
    }
    let facts = list_facts(dir, person, target, own).await?;
    if !facts.on_list {
        return Ok(RemovalStep::Removed {
            is_final: facts.final_removal,
        });
    }
    let at = u64::try_from(now_ms).map_err(|_| refuse("device_removal: an instant before 1970"))?;
    // The same request goes on while the list is the one it was made at.
    let heads: BTreeSet<RowId> = facts.heads.iter().map(|h| RowId(*h)).collect();
    let ask = || {
        let Some((head, further)) = facts.heads.split_first() else {
            return Err(AskError::Waiting {
                lacks: Vec::new(),
                not_presentable: Vec::new(),
            });
        };
        let trusted: Vec<[u8; 32]> = trusted.iter().map(|r| r.0).collect();
        let as_person = Pen {
            kid: device.kid,
            iss: person.clone(),
        };
        let draft = evict_device(
            &as_person,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: person,
                occurrence_key_id: target,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head,
                further_heads: further,
                cites: &facts.cites,
                trusted_through: &trusted,
                asserted_at_ms: at,
            },
        )
        .map_err(producer)?;
        Ok(RemovalStep::Ask(draft))
    };
    let Some((request, _, standing, no)) = facts
        .requests
        .iter()
        .find(|(_, at_heads, _, _)| *at_heads == heads)
    else {
        if let Some((request, _, key)) = facts.others.iter().find(|(_, h, _)| *h == heads) {
            return Ok(RemovalStep::AnotherOpen {
                request: *request,
                key: key.clone(),
            });
        }
        return ask();
    };
    if no.contains(target) || *standing == seat::Quorum::Refused {
        return Ok(RemovalStep::Objected {
            request: *request,
            by: no.clone(),
        });
    }
    match day_step(dir, request, target, device, now_ms, at, cited_max).await? {
        Some(step) => Ok(step),
        // The target signed more rows over this request than a waiting row
        // cites: a new request, which the next reading follows (the newest at
        // this list). The old one stays open and changes nothing.
        None => ask(),
    }
}

/// The step of the one-day path over the held `request`; `None` where the
/// request can no longer land alone and the device asks again
/// ([`rows_to_cite`]).
async fn day_step<D>(
    dir: &D,
    request: &RowId,
    target: &Key,
    device: &Pen,
    now_ms: i64,
    at: u64,
    cited_max: usize,
) -> Result<Option<RemovalStep>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let place = WindowAt {
        cohort_scope: "self",
        group: None,
    };
    let day_ms = LIST_WINDOWS
        .get(&("self_roster_evict".to_owned(), "self"))
        .ok_or_else(|| refuse("device_removal: the policy table gives no window"))?
        .secs;
    let steps: Vec<PRow> = naming(dir, request, "target")
        .await?
        .into_iter()
        .filter(|w| fam(w, P_WINDOW) && w.signer == device.iss)
        .collect();
    let state = |w: &PRow, s: &str| {
        text_member(w, "dimension").is_some_and(|d| d.starts_with(&format!("window:{s}:")))
    };
    let held = steps
        .iter()
        .filter(|w| state(w, "held"))
        .max_by_key(|w| (w.asserted_at_ms, w.id));
    // The rows of the target, the newest first. One the request only trusts is
    // not in its past, so none is passed over.
    let after = rows::over(dir, &BTreeSet::from([*request])).await?;
    let mut theirs: Vec<(i64, RowId)> = Vec::new();
    for id in rows::select(dir, &RowSelector::Signer(target.clone())).await? {
        if let Some(t) = super::life_signs::instant_of(dir, &id).await? {
            theirs.push((t, id));
        }
    }
    theirs.sort_unstable_by_key(|(t, id)| (std::cmp::Reverse(*t), *id));
    let mut restarted_by = None;
    if let Some(h) = held {
        let cited: BTreeSet<RowId> = h
            .refs
            .iter()
            .filter(|n| n.role == "also:cites")
            .map(|n| n.row)
            .collect();
        let newest = theirs
            .iter()
            .filter(|(_, id)| cited.contains(id))
            .map(|(t, _)| *t)
            .max();
        restarted_by = theirs
            .iter()
            .find(|(t, id)| {
                !cited.contains(id) && (after.contains(id) || newest.is_none_or(|n| *t > n))
            })
            .map(|(_, id)| *id);
        if restarted_by.is_none() {
            let until_ms = h.asserted_at_ms.saturating_add(day_ms);
            if now_ms < until_ms {
                return Ok(Some(RemovalStep::Waiting {
                    request: *request,
                    until_ms,
                }));
            }
            // The landing names its waiting row, the answers to the request
            // and any earlier landing of it.
            let mut counted: Vec<[u8; 32]> = naming(dir, request, "answers")
                .await?
                .into_iter()
                .map(|a| a.id.0)
                .collect();
            counted.extend(steps.iter().filter(|w| state(w, "landed")).map(|w| w.id.0));
            counted.sort_unstable();
            counted.dedup();
            let draft = window_landing(
                device,
                &place,
                Landing::Landed,
                &request.0,
                &h.id.0,
                &counted,
                at,
            )
            .map_err(producer)?;
            return Ok(Some(RemovalStep::Land {
                request: *request,
                draft,
            }));
        }
    }
    let Some(cite) = rows_to_cite(&theirs, &after, cited_max) else {
        return Ok(None);
    };
    let draft = window_held_citing(device, &place, &request.0, &cite, at).map_err(producer)?;
    Ok(Some(RemovalStep::Wait {
        request: *request,
        draft,
        restarted_by,
    }))
}

async fn list_facts<D>(
    dir: &D,
    person: &Key,
    target: &Key,
    own: &Key,
) -> Result<ListFacts, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let p = present_for(
        dir,
        &Seed {
            keys: vec![person.clone(), target.clone(), own.clone()],
            ..Seed::default()
        },
    )
    .await?;
    let law = p.law();
    p.read(|c, spec| {
        let all: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
        let keys = seat::person_keys(c, law, spec, person);
        let of_person = |r: &PRow| text_member(r, "identity_key_id").as_ref() == Some(person);
        let against = |r: &PRow| {
            fam(r, P_OCCURRENCE_REVOCATION)
                && of_person(r)
                && r.seat.kind == SeatKind::Unseat
                && r.seat.to.contains(target)
        };
        let standing = |r: &PRow| {
            c.g.idx(&r.id).map_or(seat::Quorum::Open, |i| {
                seat::quorum_standing(c, law, spec, None, i)
            })
        };
        let Some(list) = all
            .iter()
            .filter(|r| (fam(r, P_OCCURRENCE) || fam(r, P_OCCURRENCE_REVOCATION)) && of_person(r))
            .find_map(|r| r.seat.obj.clone())
        else {
            return Err(refuse("device_removal: the person has no second device"));
        };
        if keys.contains(target) && !keys.contains(own) {
            return Err(refuse(
                "device_removal: the asking device is not on the person's list",
            ));
        }
        let (heads, cites) =
            seat::next_change_names(c, law, spec, &list, std::slice::from_ref(target), Some(own));
        let mut cites: BTreeSet<RowId> = cites;
        // The proof of the voice: the asking key's own record and its place on
        // the list.
        for r in p.rows() {
            let record = fam(r, P_KEY_RECORD)
                && r.sub == *own
                && identity_types(r).iter().any(|t| t == "user");
            let place = fam(r, P_OCCURRENCE)
                && of_person(r)
                && c.concluded_id(&r.id)
                && r.seat.to.contains(own);
            if record || place {
                cites.insert(r.id);
            }
        }
        let withdrawn = |r: &PRow| {
            all.iter().any(|w| {
                w.row_type == "withdraws"
                    && names(w, "target", &r.id)
                    && w.voices.iter().any(|v| r.signer == v.key || v.key == *own)
            })
        };
        let mut requests: Vec<_> = all
            .iter()
            .filter(|r| against(r) && r.voices.iter().any(|v| v.key == *own) && !withdrawn(r))
            .map(|r| {
                let no: BTreeSet<Key> = all
                    .iter()
                    .filter(|a| {
                        a.seat.kind == SeatKind::Answer
                            && a.seat.answers == Some(r.id)
                            && a.seat.says.as_deref() == Some("raised")
                            && !all.iter().any(|w| {
                                w.row_type == "withdraws"
                                    && names(w, "target", &a.id)
                                    && w.signer == a.signer
                            })
                    })
                    .map(|a| a.signer.clone())
                    .collect();
                (
                    r.asserted_at_ms,
                    (
                        r.id,
                        r.seat.head.iter().copied().collect::<BTreeSet<RowId>>(),
                        standing(r),
                        no,
                    ),
                )
            })
            .collect();
        requests.sort_by_key(|(t, r)| (std::cmp::Reverse(*t), r.0));
        let others = all
            .iter()
            .filter(|r| {
                fam(r, P_OCCURRENCE_REVOCATION)
                    && of_person(r)
                    && r.seat.kind == SeatKind::Unseat
                    && r.voices.iter().any(|v| v.key == *own)
                    && standing(r) == seat::Quorum::Open
                    && !withdrawn(r)
            })
            .filter_map(|r| {
                let key = r
                    .seat
                    .to
                    .iter()
                    .find(|k| *k != target && keys.contains(*k))?;
                Some((r.id, r.seat.head.iter().copied().collect(), key.clone()))
            })
            .collect();
        Ok(ListFacts {
            others,
            on_list: keys.contains(target),
            final_removal: all
                .iter()
                .any(|r| against(r) && standing(r) == seat::Quorum::Landed),
            heads: heads.into_iter().map(|h| h.0).collect(),
            cites: cites.into_iter().map(|h| h.0).collect(),
            requests: requests.into_iter().map(|(_, r)| r).collect(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{rows_to_cite, CITED_MAX};
    use crate::federation::edition2::names::RowId;
    use std::collections::BTreeSet;

    fn id(n: usize) -> RowId {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&(n as u64).to_be_bytes());
        RowId(b)
    }

    /// `n` rows of the target, the newest first.
    fn theirs(n: usize) -> Vec<(i64, RowId)> {
        (0..n).rev().map(|i| (i as i64, id(i))).collect()
    }

    /// Every row over the request is cited, and the newest of the others;
    /// nothing is left out up to the cap.
    #[test]
    fn a_waiting_row_cites_every_row_over_the_request() {
        let rows = theirs(CITED_MAX + 6);
        let after: BTreeSet<RowId> = (0..CITED_MAX - 1).map(id).collect();
        let cite = rows_to_cite(&rows, &after, CITED_MAX).expect("within the cap");
        assert_eq!(cite.len(), CITED_MAX, "the rows over it and the newest");
        assert!(after.iter().all(|r| cite.contains(&r.0)));
        assert!(cite.contains(&id(CITED_MAX + 5).0), "the newest row");
        // The older rows that do not have the request in their past are
        // covered by the newest one's instant.
        assert!(!cite.contains(&id(CITED_MAX + 2).0));
    }

    /// One row over the request more than a waiting row cites: no waiting row
    /// is drafted that leaves one out (it would start the day again at every
    /// reading); the device asks again.
    #[test]
    fn past_the_cap_no_waiting_row_leaves_a_row_out() {
        let rows = theirs(CITED_MAX + 1);
        let after: BTreeSet<RowId> = (0..=CITED_MAX).map(id).collect();
        assert_eq!(rows_to_cite(&rows, &after, CITED_MAX), None);
        let at_cap: BTreeSet<RowId> = (1..=CITED_MAX).map(id).collect();
        assert_eq!(
            rows_to_cite(&rows, &at_cap, CITED_MAX).map(|c| c.len()),
            Some(CITED_MAX),
            "exactly the cap is still one request"
        );
    }
}
