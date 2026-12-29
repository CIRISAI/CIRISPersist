//! The reads of key grants and of a room's MLS group.

use super::reads::{text, Ans, Read};
use super::side::Side;
use ciris_persist::ask::mls::{MlsGroup, MlsState, Trees};
use ciris_persist::ask::{key_grants, seats};

/// `r`: a row, then (MLS) the room's Commits; `k`: a voice; or a room and a
/// minter; or a room and the keys its MLS group holds; `n`: an epoch.
pub const NAMES: [&str; 11] = [
    "grant_reading",
    "grants_to",
    "grantable",
    "mint_is_open",
    "mls_commit_head",
    "mls_branch_standing",
    "mls_welcome_starts",
    "mls_package_spent_by",
    "mls_package_servable",
    "mls_welcome_counts",
    "mls_signer_voice",
];

/// What the reader says of the trees (the first number of an MLS read): the keys
/// the room is wrapped for now; no key; the key of everybody who ever vouched
/// for a leaf there; the keys of those whose vouch has not ended.
pub const WRAPPED_FOR: u64 = 0;
pub const EMPTY: u64 = 1;
pub const VOUCHED: u64 = 2;
pub const VOUCHED_NOW: u64 = 3;

/// For the count of answers: how such a read fills the trees.
pub fn trees_of(q: &Read) -> &'static str {
    match (q.name.starts_with("mls_"), &q.n[..]) {
        (true, [EMPTY, ..]) => " [empty trees]",
        (true, [VOUCHED, _, 0]) => " [vouched leaves]",
        (true, [VOUCHED, _, _]) => " [vouched leaves, one vouch ended]",
        (true, [VOUCHED_NOW, _, 0]) => " [leaves vouched now]",
        (true, [VOUCHED_NOW, _, _]) => " [leaves vouched now, another vouch ended]",
        (true, [WRAPPED_FOR, ..]) => " [the keys the room is wrapped for]",
        _ => "",
    }
}

/// Put `q`, one of [`NAMES`], to `side`.
pub async fn ask(side: &Side, q: &Read) -> Ans {
    let (e, d) = (side.engine(), side.dir());
    // No tree is read here: every Commit named is said to give the group the
    // same keys, and the vouches named are said to be in the trees.
    let mut keys: Vec<String> = q.k.iter().skip(1).cloned().collect();
    let group = q.k.first().filter(|_| q.name.starts_with("mls_"));
    // How the reader fills the trees, and how many of the last rows are vouches.
    let (how, vouches) = match (group, &q.n[..]) {
        (Some(_), [how, vouches, ..]) => (*how, usize::try_from(*vouches).expect("small")),
        _ => (WRAPPED_FOR, 0),
    };
    let wrapped = group.filter(|_| how == WRAPPED_FOR);
    if let Some(gid) = wrapped.and_then(|g| seats::group_id32(g)) {
        match seats::wrap_set_to(d, &gid).await {
            Ok(w) if !w.is_empty() => keys = w.into_iter().map(|w| w.key).collect(),
            Ok(_) => {}
            Err(why) => return text(why),
        }
    }
    if how == EMPTY {
        keys.clear();
    }
    let (commits, vouches) = q.r.split_at(q.r.len() - vouches);
    let state = MlsState {
        trees: commits.iter().map(|c| (*c, keys.clone())).collect(),
        vouches: vouches.iter().copied().collect(),
    };
    let trees = Trees::Stated(&state);
    // The reader: the first key named with the room.
    let me: Vec<String> = q.k.iter().skip(1).take(1).cloned().collect();
    let me = &me[..];
    let room = || seats::group_id32(&q.k[0]).expect("a group id");
    match q.name {
        "grant_reading" => text(key_grants::grant_reading(d, &q.r[0]).await),
        "grants_to" => text(key_grants::concluded_grants_to_waiting(d, &q.k[0], true).await),
        "grantable" => text(key_grants::grantable(d, &q.k[0], &q.k[1], q.n[0]).await),
        "mint_is_open" => text(key_grants::mint_is_open(d, &q.k[0], &q.k[1], q.n[0]).await),
        "mls_commit_head" => {
            let chat = MlsGroup::Chat { gen: 0 };
            text(e.mls_commit_head(&room(), me, chat, trees).await)
        }
        "mls_branch_standing" => text(e.mls_branch_standing(&room(), me, &q.r[0], trees).await),
        "mls_welcome_starts" => text(e.mls_welcome_starts(&room(), me, trees).await),
        "mls_package_spent_by" => text(e.mls_key_package_spent_by(&room(), &q.r[0], trees).await),
        "mls_package_servable" => text(e.mls_key_package_servable(&q.r[0], trees).await),
        "mls_welcome_counts" => text(e.mls_welcome_counts(&q.r[0], trees).await),
        "mls_signer_voice" => text(e.mls_signer_voice(&q.k[0]).await),
        other => panic!("no read is called {other}"),
    }
}
