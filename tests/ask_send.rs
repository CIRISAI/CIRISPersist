//! Every public `ask::*` read is awaited inside hosts' `#[async_trait]`
//! methods, which need each future to be `Send`. Each witness below fails to
//! compile if its function's future is not. Nothing here runs.

use ciris_persist::ask::admit::{self, ConcludedOccurrences, NothingConcluded};
use ciris_persist::ask::concluded::SeatsConcluded;
use ciris_persist::ask::reads::{KeyState, RouteContext};
use ciris_persist::ask::root::ReaderAcks;
use ciris_persist::ask::rows::Object;
use ciris_persist::ask::{accord, audience, hello, reads, root, route_read, rows, seats};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::store::StatementCursor;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::present::{Id, Key};
use std::collections::BTreeSet;

fn assert_send<T: Send>(_: T) {}

type Dir = &'static (dyn FederationDirectory + Sync);

#[allow(dead_code)]
fn accord_reads(dir: Dir) {
    assert_send(accord::accord_set(dir, 1, 1));
}

#[allow(dead_code)]
fn route_read_reads(dir: Dir, reader: Option<&'static ReaderAcks>) {
    assert_send(route_read::key_state_of(dir, "k", 0));
    assert_send(route_read::pinned_binding_of(dir, "k", reader));
    assert_send(route_read::route_of_node(dir, "k", 0, reader));
    assert_send(route_read::nodes_at(dir, [0u8; 16], 0, reader));
}

#[allow(dead_code)]
fn admit_reads(
    dir: Dir,
    row: &'static RowId,
    sid: &'static [u8; 32],
    bytes: &'static [u8],
    voices: &'static [Vec<u8>],
    anchor: Option<&'static ciris_verify_core::edition2::genesis::Anchor>,
    seats_concluded: &'static SeatsConcluded<'static>,
) {
    let nothing: &'static NothingConcluded = &NothingConcluded;
    let concluded: [&'static dyn ConcludedOccurrences; 2] = [nothing, seats_concluded];
    for c in concluded {
        assert_send(admit::admit(dir, bytes, Some(sid), c, 0));
        assert_send(admit::recheck(dir, sid, c, 0));
        assert_send(admit::recheck_asking_always(dir, sid, c, 0));
        assert_send(admit::held_for_identity(dir, "iss", c, 0));
    }
    assert_send(admit::identity_types_of(dir, "i"));
    assert_send(admit::lacks(dir, row));
    assert_send(admit::waiting_on(dir, row));
    assert_send(admit::admit_object(dir, voices, anchor));
}

#[allow(dead_code)]
fn audience_reads(
    dir: Dir,
    row: &'static RowId,
    peer: &'static Key,
    resolve: &'static (dyn Fn(&str) -> Option<Id> + Sync),
) {
    assert_send(audience::placement_of(dir, row));
    assert_send(audience::placement_of_resolving(dir, row, resolve));
    assert_send(audience::may_receive(dir, row, peer));
    let ctx: &'static audience::AudienceContext = Box::leak(Box::default());
    let rows: &'static [RowId] = &[];
    assert_send(audience::AudienceContext::load(dir));
    assert_send(audience::placement_of_in(dir, ctx, row));
    assert_send(audience::may_receive_in(dir, ctx, row, peer));
    assert_send(audience::may_receive_many(dir, rows, peer));
}

#[allow(dead_code)]
fn seats_reads(dir: Dir, room: &'static seats::GroupId32, row: &'static RowId, key: &'static Key) {
    assert_send(seats::concluded_room(dir, room));
    assert_send(seats::room_member(
        dir,
        room,
        [0u8; 32],
        ciris_persist::ask::seats::Reader::Everyone,
    ));
    assert_send(seats::wrap_set(dir, room));
    assert_send(seats::roster_change(dir, room, row));
    assert_send(seats::room_removals(dir, room));
    assert_send(seats::person_keys(dir, key));
    assert_send(seats::person_at(dir, key, row));
    assert_send(seats::row_concluded(dir, row));
    assert_send(seats::occurrence_concluded(dir, row));
    assert_send(seats::devices_of(
        dir,
        key,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    ));
    assert_send(seats::person_of_key(
        dir,
        key,
        ciris_persist::ask::seats::Reader::Everyone,
    ));
    assert_send(seats::rooms_of(dir, key));
    assert_send(seats::group_view(dir, room));
    assert_send(seats::roster_heads(dir, room));
    assert_send(seats::pending_of(dir, room));
}

#[allow(dead_code)]
fn reads_reads(
    dir: Dir,
    pinned: Option<&'static RowId>,
    ctx: &'static RouteContext<'static>,
    cursor: Option<&'static StatementCursor>,
    key_state: &'static (dyn Fn(&Key) -> KeyState + Sync),
    pinned_of: &'static (dyn Fn(&Key) -> Option<RowId> + Sync),
    state: KeyState,
) {
    assert_send(reads::node_routes(dir, "k"));
    assert_send(reads::node_route(dir, "k", state, pinned, ctx));
    assert_send(reads::node_at(dir, [0u8; 16], key_state, pinned_of, ctx));
    assert_send(reads::node_routes_changed_since(dir, cursor, 1));
}

#[allow(dead_code)]
fn hello_reads(dir: Dir, reader: Option<&'static ReaderAcks>, held: &'static BTreeSet<RowId>) {
    assert_send(hello::route_admission_set(dir, "k", 0, reader, held));
    assert_send(hello::owner_binding_set(dir, "k", held));
}

#[allow(dead_code)]
fn rows_reads(
    dir: Dir,
    row: &'static RowId,
    ids: &'static [RowId],
    keys: &'static [Key],
    obj: &'static Object,
) {
    assert_send(rows::load_row(dir, row));
    assert_send(rows::load_rows(dir, ids));
    assert_send(rows::past_of(dir, row, 1));
    assert_send(rows::rows_about(dir, "s"));
    assert_send(rows::rows_about_in_family(dir, "f", "s"));
    assert_send(rows::rows_naming(dir, row));
    assert_send(rows::rows_naming_role(dir, row, "r"));
    assert_send(rows::rows_by_signer(dir, "k"));
    assert_send(rows::rows_by_family(dir, "f"));
    assert_send(rows::over_object(dir, obj));
    assert_send(rows::key_lane_of(dir, keys));
    assert_send(rows::signed_by_over(dir, keys, obj));
}

#[allow(dead_code)]
fn root_reads(
    dir: Dir,
    reader: Option<&'static ReaderAcks>,
    anchor: Option<&'static ciris_verify_core::edition2::genesis::Anchor>,
) {
    assert_send(root::counted_bundles(dir));
    assert_send(root::in_force(dir, reader, anchor));
    assert_send(root::in_force_with_halts(dir, reader, anchor));
}

/// The node's own doors: a host awaits them inside `#[async_trait]` methods
/// too. Every put, every replicated arrival, the cuts of withdrawn rows and
/// files, and the sweep.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
#[allow(dead_code)]
fn engine_doors(
    e: &'static ciris_persist::Engine,
    bytes: &'static [u8],
    sid: &'static [u8; 32],
    row: &'static RowId,
    rows: &'static [RowId],
    peer: &'static Key,
    keys: BTreeSet<Key>,
) {
    assert_send(e.put_edition2_statement(bytes, None));
    assert_send(e.apply_replicated_statement(bytes, sid));
    assert_send(e.apply_replicated_statement_from(bytes, sid, peer));
    assert_send(e.cut_withdrawn_file_chunks(row));
    assert_send(e.withdrawal_sweep());
    assert_send(e.set_local_device_keys(keys));
    assert_send(e.own_copy_answer(rows, ciris_persist::ask::own_copy::Answer::Keep));
    assert_send(e.own_copy_after_withdrawal(row));
    assert_send(e.own_copy_after_withdrawal_many(rows));
    assert_send(e.list_owed(peer, peer));
    assert_send(e.list_owed_with(peer, peer, &ciris_persist::ask::list_owed::NoRule));
    assert_send(e.list_waiting(peer, rows));
    assert_send(e.lists_missing_here());
    assert_send(e.own_list_mark());
}
