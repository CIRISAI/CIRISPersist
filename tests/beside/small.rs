//! The steps and the reads of a node's own small records (how to dial a node,
//! symbols kept for a room), and the store's own questions that no reading of
//! this test asked for itself.

use super::bytes::on_store;
use super::reads::{text, Ans, Read};
use super::side::Side;
use super::world::Op;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::ask::moderation::members_report_removed;
use ciris_persist::ask::seats;
use ciris_persist::ask::voice_gate::PROOF_RULES;
use ciris_persist::engine::EngineMaintenance;
use ciris_persist::federation::edition2::contact::DialHints;
use ciris_persist::federation::edition2::fixture_genesis::FAMILY_KEY_ID;
use ciris_persist::federation::edition2::fold::lapse_short_counted_rows;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable::DisclosureSet;
use ciris_persist::federation::self_at_login::TransportDestination;
use ciris_persist::federation::{BlobStorage, GroupDekRef, HardCaseFilter};
use serde_json::Value as Json;

/// A step of these; `None` when `op` is another one.
pub async fn act(side: &Side, op: &Op) -> Option<Ans> {
    let e = side.engine();
    Some(match op {
        Op::Dial(h) => {
            let h: DialHints = serde_json::from_str(h).expect("a dial hint");
            text(e.record_dial_hints(h).await)
        }
        Op::Undial(node) => text(side.dir().remove_dial_hints(node).await),
        Op::Own(o) => own(side, &serde_json::from_str(o).expect("JSON")).await,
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

/// SQLite's upkeep takes "now" from the system's clock, the new store's from the
/// host's, which the test sets. So SQLite's own statement for the keys that ended
/// (`archive_expired`) runs once more, at the world's time.
#[allow(irrefutable_let_patterns)] // one kind of store without `ceg`
fn keys_end_by_the_worlds_clock(e: &ciris_persist::Engine) -> usize {
    use ciris_persist::engine::BackendDispatch;
    if let BackendDispatch::Sqlite(b) = e.backend() {
        let now = ciris_persist::host::clock::now().to_rfc3339();
        let handle = b.conn_handle();
        let gone = handle.lock().execute(
            "DELETE FROM federation_keys \
             WHERE valid_until IS NOT NULL \
               AND julianday(valid_until) < julianday(?1, '-15552000 seconds')",
            [now],
        );
        return gone.expect("the keys that ended go");
    }
    0
}

/// The other small records: a peer that announces itself, a route, a node that is
/// shut out or let in, and the look for contradictions, which notes what it finds.
async fn own(side: &Side, o: &Json) -> Ans {
    let (e, d) = (side.engine(), side.dir());
    let words = |k: &str| o[k].as_str().expect("words");
    let when = |v: &Json| v.as_i64().and_then(chrono::DateTime::from_timestamp_millis);
    let hash = |v: &Json| {
        v.as_u64().map(|n| match u8::try_from(n) {
            Ok(n) => [n; 16],
            Err(_) => (u128::from(n) << 64 | u128::from(n)).to_be_bytes(),
        })
    };
    if let Some(who) = o["announce"].as_u64() {
        // One in ten comes with another key than before.
        let key = if o["key"] == Json::Bool(true) {
            who
        } else {
            who + 100
        };
        let key = B64.encode(key.to_be_bytes().repeat(4));
        let (id, kind) = (format!("peer-{who}"), Some(words("kind")));
        let at = when(&o["at"]).expect("an instant");
        return text(d.record_announced_peer(&id, &key, None, kind, at).await);
    }
    if o["route"].is_string() {
        let route: TransportDestination = serde_json::from_value(serde_json::json!({
            "occurrence_key_id": words("route"),
            "transport_kind": words("by"),
            "destination": words("to"),
            "asserted_at": when(&o["at"]).expect("an instant")
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "last_seen_at": when(&o["seen"]),
        }))
        .expect("a route");
        return text(d.put_transport_destination(&route).await);
    }
    if o["no_route"].is_string() {
        let (node, by, to) = (words("no_route"), words("by"), words("to"));
        return text(d.remove_transport_destination(node, by, to).await);
    }
    if let Some(hash) = hash(&o["shut_out"]) {
        let why = (o["why"] == Json::Bool(true)).then_some("a word");
        return text(e.blackhole_upsert(&hash, when(&o["until"]), why).await);
    }
    if let Some(hash) = hash(&o["let_in"]) {
        return text(e.blackhole_remove(&hash).await);
    }
    if let Some(hash) = hash(&o["knock"]) {
        return text(e.blackhole_record_hit(&hash).await);
    }
    if let Some(now) = when(&o["prune"]) {
        return text(e.blackhole_prune_expired(now).await);
    }
    if let Some(row) = o["answer"].as_str() {
        let row = RowId(hex::decode(row).expect("hex").try_into().expect("an id"));
        return text(e.acknowledge_removal_request(&row).await);
    }
    if o["upkeep"] == Json::Bool(true) {
        // How many lines of keys went.
        let ended = |r: &ciris_persist::maintenance::MaintenanceReport| {
            let n = r.archive.per_module.get("federation_keys_expired");
            n.copied().unwrap_or(0)
        };
        // What else each store tidies is its own; that nothing reads otherwise after it
        // is what is compared.
        use ciris_persist::maintenance::MaintenanceService as _;
        let done = match e.maintenance() {
            EngineMaintenance::Sqlite(m) => {
                let done = m.maintain().await.map(|r| ended(&r));
                let more = keys_end_by_the_worlds_clock(e);
                done.map(|n| n + more)
            }
            #[cfg(feature = "ceg")]
            EngineMaintenance::Ceg(m) => m.maintain().await.map(|r| ended(&r)),
        };
        return text(done);
    }
    if o["lapse"] == Json::Bool(true) {
        let now = ciris_persist::host::clock::now();
        return text(lapse_short_counted_rows(d, now).await);
    }
    if let Some(since) = when(&o["not_seen_since"]) {
        let most = usize::try_from(o["most"].as_u64().expect("a number")).expect("small");
        return text(match words("what") {
            "peers" => e.prune_announced_peers_not_seen_since(since, most).await,
            _ => {
                e.prune_transport_destinations_not_seen_since(since, most)
                    .await
            }
        });
    }
    if let Some(room) = o["retain"].as_str() {
        let set = e.community_dek_set_retain_past_epochs(room, o["epochs"].as_u64());
        return text(set.await);
    }
    if let Some(d) = o["words"].as_str() {
        let id = |k: &str| {
            hex::decode(words(k))
                .expect("hex")
                .try_into()
                .expect("an id")
        };
        let set = DisclosureSet {
            disclosures: vec![hex::decode(d).expect("hex")],
        };
        let (from, row) = (words("from").to_owned(), RowId(id("of")));
        return text(e.put_disclosures(&from, &row, &set).await);
    }
    if o["kem"] == Json::Bool(true) {
        // The keys are random: that the same come again is what is compared.
        let one = on_store!(side, b => b.load_or_init_content_kem_identity().await);
        let two = on_store!(side, b => b.load_or_init_content_kem_identity().await);
        let (one, two) = (format!("{one:?}"), format!("{two:?}"));
        return text((one.starts_with("Ok("), one == two));
    }
    if let Some(at) = o["wrap"].as_str() {
        // A blob's key, wrapped for a recipient.
        let at: [u8; 32] = hex::decode(at)
            .expect("hex")
            .try_into()
            .expect("an address");
        let (to, dek) = (words("to"), words("dek"));
        let row = o["row"].as_str();
        let alg = "x25519_mlkem768_aes256_gcm_hkdf_sha256";
        let cohort = "community";
        return match words("how") {
            "put" => {
                text(on_store!(side, b => b.put_at_rest_grant(&at, to, alg, dek, cohort).await))
            }
            "stamp" => text(on_store!(side, b => {
                b.stamp_at_rest_grant(&at, to, dek, row.unwrap_or("walk")).await
            })),
            _ => text(on_store!(side, b => {
                b.replace_at_rest_grant(&at, to, alg, dek, cohort, row).await
            })),
        };
    }
    text(e.record_equivocations().await)
}

/// `r`: a row, a digest or a record; `k`: a key, a room or a stream.
pub const NAMES: [&str; 34] = [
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
    "shut_out",
    "routes",
    "wrap_of",
    "wraps_of",
    "may_sign_by_itself",
    "removal_asked_of",
    "routes_by_place",
    "routes_to",
    "report_removed",
    "taken_down",
    "fetch_disclosures",
    "row_payload_opened",
    "steward_purge_counted",
    "voice_proofs",
];

/// These never hold anything in a world of this test. A trace's blob would need a
/// trace; the edges, a store carried over from an older version; the last two
/// have no door any more that writes what they read. That both sides say "none"
/// is all that is compared, and a planted difference cannot show.
pub const ALWAYS_EMPTY: [&str; 5] = [
    // Not asked in a world.
    "voice_proofs",
    "trace_id_of_blob",
    "root_edges",
    "settled_proposals",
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
        "shut_out" => text(e.blackhole_list().await.map(|mut v| {
            // Of one instant: see `reads::HIDDEN`.
            for of_one in v.chunk_by_mut(|a, b| a.added_at == b.added_at) {
                of_one.sort_by(|a, b| a.identity_hash.cmp(&b.identity_hash));
            }
            v
        })),
        "routes" => text(d.list_all_transport_destinations_unfolded().await),
        // Asked by the test for itself: which statements a side has proven is no
        // answer a host builds on, and may differ.
        "voice_proofs" => match d.voice_proofs(PROOF_RULES).await {
            Ok(v) => Ans::Ids(v.into_iter().map(RowId).collect()),
            Err(why) => text(why),
        },
        "routes_to" => text(d.list_transport_destinations_for_unfolded(&q.k[0]).await),
        "canonical_withdrawals" => text(d.list_canonical_withdrawals().await),
        "routes_by_place" => {
            let to = &q.k[0];
            text(
                d.list_transport_destinations_by_destination_unfolded(to)
                    .await,
            )
        }
        "wrap_of" => text(on_store!(side, b => b.get_at_rest_grant_row(sha(), &q.k[0]).await)),
        "wraps_of" => text(on_store!(side, b => b.list_at_rest_grant_recipients(sha()).await)),
        "may_sign_by_itself" => text(e.may_sign_by_itself(&q.k[0]).await),
        "removal_asked_of" => text(e.removal_asked_of(&q.k[0]).await),
        "report_removed" => {
            let room = seats::group_id32(&q.k[0]).expect("a group id");
            let at = ciris_persist::host::clock::now().timestamp_millis();
            text(members_report_removed(d, &room, &q.r[0], at).await)
        }
        // Sealed ones are sealed under a random key: how many there are.
        "fetch_disclosures" => match e.fetch_disclosures(&q.k[0], &q.r[0]).await {
            Ok(Fetched::Sealed(v)) => text(format!("Sealed {}", v.len())),
            other => text(other),
        },
        "row_payload_opened" => text(e.row_payload_opened(&q.r[0]).await),
        "steward_purge_counted" => text(e.steward_purge_counted(&q.r[0]).await),
        "taken_down" => match ciris_persist::ask::takedown::taken_down(d, &q.r[0]).await {
            Ok(v) => Ans::Ids(v),
            Err(why) => text(why),
        },
        other => panic!("no read is called {other}"),
    }
}

/// A row's id for a symbol's record.
pub fn record(n: u8) -> RowId {
    RowId([n; 32])
}
