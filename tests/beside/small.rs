//! The steps and the reads of a node's own small records (how to dial a node,
//! symbols kept for a room), and the store's own questions that no reading of
//! this test asked for itself.

use super::reads::{text, Ans, Read};
use super::side::Side;
use super::world::Op;
use ciris_persist::ask::seats;
use ciris_persist::federation::edition2::contact::DialHints;
use ciris_persist::federation::edition2::fixture_genesis::FAMILY_KEY_ID;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::{GroupDekRef, HardCaseFilter};

/// A step of these; `None` when `op` is another one.
pub async fn act(side: &Side, op: &Op) -> Option<Ans> {
    let e = side.engine();
    Some(match op {
        Op::Dial(h) => {
            let h: DialHints = serde_json::from_str(h).expect("a dial hint");
            text(e.record_dial_hints(h).await)
        }
        Op::Undial(node) => text(side.dir().remove_dial_hints(node).await),
        Op::Symbol(record, index, epoch, bytes) => {
            let room = GroupDekRef::new("a room".into(), *epoch);
            let index = u16::try_from(*index).expect("small");
            let (nonce, tag) = ([7; 24], [9; 16]);
            let put = e.put_scope_blob(record.0, index, nonce, bytes.clone(), tag, room);
            text(put.await)
        }
        _ => return None,
    })
}

/// `r`: a row, a digest or a record; `k`: a key, a room or a stream.
pub const NAMES: [&str; 20] = [
    "dial_hints_for",
    "dial_hints",
    "symbol",
    "store_space",
    "fold_state",
    "fold_held",
    "active_halt",
    "first_row_stating",
    "seal_of",
    "seal_rows_of",
    "trace_id_of_blob",
    "manifests_of_chunk",
    "streams_naming",
    "stream_named",
    "room_roster",
    "root_edges",
    "announced_peers",
    "settled_proposals",
    "hard_cases",
    "canonical_withdrawals",
];

/// These never hold anything in a world of this test: no trace, no peer that
/// announces itself, no row carried over from an older version. That both sides
/// say "none" is all that is compared, and a planted difference cannot show.
pub const ALWAYS_EMPTY: [&str; 6] = [
    "trace_id_of_blob",
    "root_edges",
    "announced_peers",
    "settled_proposals",
    "hard_cases",
    "canonical_withdrawals",
];

/// Put `q`, one of [`NAMES`], to `side`.
pub async fn ask(side: &Side, q: &Read) -> Ans {
    let (e, d) = (side.engine(), side.dir());
    let sha = || &q.r[0].0;
    let hexes = |v: Vec<[u8; 32]>| v.iter().map(hex::encode).collect::<Vec<_>>();
    match q.name {
        "dial_hints_for" => text(d.dial_hints_for(&q.k[0]).await),
        "dial_hints" => text(d.list_dial_hints().await),
        "symbol" => {
            let index = u16::try_from(q.n[0]).expect("small");
            text(e.get_scope_blob(*sha(), index).await)
        }
        // How much there is differs by right; that each says something does not.
        "store_space" => text(
            e.store_space()
                .await
                .map(|s| s.is_some_and(|s| s.total_bytes > 0)),
        ),
        "fold_state" => text(d.fold_state(&q.r[0]).await),
        "fold_held" => text(d.fold_held(&q.r[0]).await),
        "active_halt" => text(d.get_active_halt(FAMILY_KEY_ID).await),
        "first_row_stating" => text(d.first_row_stating(sha()).await),
        // An envelope's address is random (`reads::HIDDEN`): is there one, and
        // the rows it is of.
        "seal_of" => text(d.disclosure_seal_of(sha()).await.map(|s| s.is_some())),
        "seal_rows_of" => match d.disclosure_seal_of(sha()).await {
            Ok(Some(at)) => text(d.disclosure_seal_rows_at(&at).await),
            other => text(other),
        },
        "trace_id_of_blob" => text(d.trace_id_of_blob(sha()).await),
        "manifests_of_chunk" => text(d.dag_manifests_of_chunk(sha()).await.map(hexes)),
        "streams_naming" => text(d.dag_streams_naming(sha()).await),
        // The double of Persist's own tests does not hand this one on, so it is
        // asked past a planted wrapper.
        "stream_named" => {
            let raw = e.federation_directory();
            text(raw.stream_named_digests(&q.k[0]).await)
        }
        "room_roster" => {
            let room = seats::group_id32(&q.k[0]).expect("a group id");
            text(d.edition2_rows_where(&RowSelector::RoomRoster(room)).await)
        }
        "root_edges" => text(d.root_edges_carried(&q.r).await),
        "announced_peers" => text(d.list_announced_peers().await),
        "settled_proposals" => text(d.list_settled_edition2_roster_proposals(&q.k[0]).await),
        "hard_cases" => text(d.list_hard_case_events(HardCaseFilter::default()).await),
        "canonical_withdrawals" => text(d.list_canonical_withdrawals().await),
        other => panic!("no read is called {other}"),
    }
}

/// A row's id for a symbol's record.
pub fn record(n: u8) -> RowId {
    RowId([n; 32])
}
