//! Statements in and out, the `edition2_*` reads, heads, the generation.
//!
//! The reads are what `design/ceg-store/step2/ROWS.md` says of SQLite's: every list is in order of a row's or a
//! statement's id, and only the feed is in order of admission. **An erased statement is in no answer**: the store keeps
//! its place in every list, and each read here leaves it out.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::PoisonError;

use ceg_store::types::{Held, Id, Key};
use ceg_store::Error as StoreError;

use super::held::{New, Statements};
use super::rule::{names_in, number_of, occurrence_families, typ_of, Keys, Names, Side};
use super::{not_yet, spaces, CegBackend, Failed};
use crate::ask::rows::{
    attached_digest, decode_statement, note, note_address, note_family, note_selected,
};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::genesis::GENESIS_BUNDLE_TYP;
use crate::federation::edition2::index_reads::{
    scan_columns_of, RowHead, RowSelector, ATTACHED_ROLE,
};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::{
    address_of, asserted_at_column, Generation, ServedStatement, StatementCursor, FILE_FAMILY,
    MAX_PAGE, NO_ADDRESS, ROW_TYP,
};

/// Everything.
const ALL: usize = usize::MAX;
/// So many statements are read or written at once where there may be very many.
const PART: usize = 256;
/// From at most so many rows of the asked families a read of what is over some rows starts from them (as SQLite's).
const FEW: usize = 256;

impl CegBackend {
    // FederationDirectory

    pub(crate) async fn stream_named_digests(
        &self,
        stream_id: &str,
    ) -> Result<Option<([u8; 32], Vec<[u8; 32]>)>, crate::federation::Error> {
        crate::ask::chunks::named_digests(self, stream_id)
            .await
            .map(|n| n.map(|n| (n.manifest, n.chunks)))
            .map_err(|e| {
                crate::federation::Error::Backend(format!("stream {stream_id}: named digests: {e}"))
            })
    }

    pub(crate) async fn edition2_statements_about(
        &self,
        family: &str,
        sub: &str,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        let keys = Keys::about(family, sub);
        note(|n| _ = n.about.insert((family.to_owned(), sub.to_owned())));
        self.statements("edition2_statements_about", move |s| Ok(s.texts(&keys)?))
            .await
    }

    pub(crate) async fn edition2_rows_authored_in_family(
        &self,
        family: &str,
        author: &str,
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        let keys = Keys::by(family, author);
        note(|n| _ = n.authored.insert((family.to_owned(), author.to_owned())));
        self.statements("edition2_rows_authored_in_family", move |s| {
            Ok(s.list(&keys)?)
        })
        .await
    }

    pub(crate) async fn edition2_rows_of_key(
        &self,
        key: &str,
        after: Option<&RowId>,
        limit: usize,
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        let (keys, after) = (Keys::of_person(key, true), after.map(|a| a.0));
        self.store("edition2_rows_of_key", move |store| {
            let page = store.rows_under(&keys, after.as_ref(), limit)?;
            Ok(page.into_iter().map(RowId).collect())
        })
        .await
    }

    pub(crate) async fn edition2_rows_open_of_key(
        &self,
        key: &str,
        after: Option<&RowId>,
        limit: usize,
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        let (keys, after) = (Keys::of_person(key, false), after.map(|a| a.0));
        self.store("edition2_rows_open_of_key", move |store| {
            let page = store.rows_under(&keys, after.as_ref(), limit)?;
            Ok(page.into_iter().map(RowId).collect())
        })
        .await
    }

    pub(crate) async fn edition2_rows_addressed_to(
        &self,
        key: &str,
        after: Option<&RowId>,
        limit: usize,
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        let (keys, after) = (vec![Keys::recipient(key)], after.map(|a| a.0));
        self.store("edition2_rows_addressed_to", move |store| {
            let page = store.rows_under(&keys, after.as_ref(), limit)?;
            Ok(page.into_iter().map(RowId).collect())
        })
        .await
    }

    pub(crate) async fn edition2_changed_since(
        &self,
        from: &crate::federation::edition2::store::Generation,
    ) -> Result<crate::federation::edition2::store::Changed, crate::federation::Error> {
        let from = *from;
        self.statements(
            "edition2_changed_since",
            move |s| Ok(s.changed_since(&from)),
        )
        .await
    }

    pub(crate) async fn edition2_generation(
        &self,
    ) -> Result<Option<crate::federation::edition2::store::Generation>, crate::federation::Error>
    {
        self.statements("edition2_generation", move |s| Ok(Some(s.generation())))
            .await
    }

    pub(crate) async fn edition2_rows_of_family(
        &self,
        family: &str,
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        let keys = [Keys::family(family)];
        note_family(family);
        self.statements("edition2_rows_of_family", move |s| Ok(s.list(&keys)?))
            .await
    }

    pub(crate) async fn edition2_subs_of_family(
        &self,
        family: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, crate::federation::Error> {
        note_family(family);
        let (family, after) = (family.to_owned(), after.map(str::to_owned));
        self.statements("edition2_subs_of_family", move |s| {
            Ok(s.subjects(&family, after.as_deref(), limit)?)
        })
        .await
    }

    pub(crate) async fn edition2_rows_at_address(
        &self,
        family: &str,
        address: &str,
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        note_address(family, address);
        let (family, address) = (family.to_owned(), address.to_owned());
        self.statements("edition2_rows_at_address", move |s| {
            Ok(s.at_address(&family, &address)?)
        })
        .await
    }

    pub(crate) async fn edition2_row_heads(
        &self,
        ids: &[RowId],
    ) -> Result<
        std::collections::BTreeMap<RowId, crate::federation::edition2::index_reads::RowHead>,
        crate::federation::Error,
    > {
        note(|n| n.ids.extend(ids));
        let ids = ids.to_vec();
        self.statements("edition2_row_heads", move |s| Ok(s.heads(&ids)?))
            .await
    }

    pub(crate) async fn edition2_rows_where(
        &self,
        selector: &crate::federation::edition2::index_reads::RowSelector,
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        let of = selector.clone();
        let found = self
            .statements("edition2_rows_where", move |s| {
                Ok::<_, Failed<crate::federation::Error>>(s.select(&of)?)
            })
            .await?;
        note_selected(selector, &found);
        Ok(found.into_iter().collect())
    }

    pub(crate) async fn edition2_rows_behind(
        &self,
        ids: &[RowId],
        most: usize,
    ) -> Result<Option<BTreeSet<RowId>>, crate::federation::Error> {
        let ids = ids.to_vec();
        self.statements("edition2_rows_behind", move |s| Ok(s.behind(&ids, most)?))
            .await
    }

    pub(crate) async fn edition2_objects(
        &self,
        typ: &str,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        let typ = typ.to_owned();
        self.statements("edition2_objects", move |s| Ok(s.objects(&typ)?))
            .await
    }

    pub(crate) async fn put_edition2_object(
        &self,
        object: &crate::federation::edition2::store::HeldObject,
    ) -> Result<bool, crate::federation::Error> {
        let object = object.clone();
        self.statements("put_edition2_object", move |s| {
            Ok(s.put(&mut s.lock(), &[New::object(&object)])? == [true])
        })
        .await
    }

    pub(crate) async fn edition2_rows_naming(
        &self,
        named: &RowId,
        role: &str,
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        let (named, role) = (*named, role.to_owned());
        note(|n| _ = n.named.insert(named));
        self.statements("edition2_rows_naming", move |s| {
            Ok(s.naming_as(&named, &role)?.into_iter().collect())
        })
        .await
    }

    pub(crate) async fn edition2_voices(
        &self,
        row_id: &RowId,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        let row = *row_id;
        note(|n| _ = n.ids.insert(row));
        self.statements("edition2_voices", move |s| {
            Ok(s.voices(&row)?.into_values().collect())
        })
        .await
    }

    pub(crate) async fn blob_received_under(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<RowId>, crate::federation::Error> {
        let sha = *sha256;
        let absence = self.absence();
        self.store("blob_received_under", move |store| {
            let mut rows = vec![];
            let mut from = sha.to_vec();
            // Whoever asks reads the row that is not in the list, also where another one is: the bytes a second row keeps
            // would be deleted with the first (ROWS.md, section 11). So it is asked for every list and not only for "none".
            absence.may_lack("blob_received_under");
            loop {
                let page = store.facts(spaces::BLOBS_RECEIVED, &from, PART)?;
                for key in &page {
                    let Some(row) = key.strip_prefix(&sha[..]) else {
                        return Ok(rows);
                    };
                    rows.extend(Id::try_from(row).ok().map(RowId));
                }
                let Some(last) = page.last() else {
                    return Ok(rows);
                };
                // the next key there can be
                from = [&last[..], &[0]].concat();
            }
        })
        .await
    }

    pub(crate) async fn voice_proofs(
        &self,
        rules: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        let rules = number_of(&[rules]);
        let absence = self.absence();
        self.statements("voice_proofs", move |s| {
            absence.may_lack("voice_proofs");
            Ok(s.proven_under(rules)?)
        })
        .await
    }

    pub(crate) async fn note_voice_proofs(
        &self,
        statement_ids: &[[u8; 32]],
        rules: &str,
    ) -> Result<(), crate::federation::Error> {
        let (ids, rules) = (statement_ids.to_vec(), number_of(&[rules]));
        self.statements(
            "note_voice_proofs",
            move |s| Ok(s.note_proofs(&ids, rules)?),
        )
        .await
    }

    pub(crate) async fn trace_id_of_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        use crate::federation::{BlobBody, BlobStorage};
        match BlobStorage::get_blob(self, sha256).await {
            Ok(Some(BlobBody::Inline(b))) => Ok(crate::ingest::trace_id_of_bytes(&b)),
            Ok(_) => Ok(None),
            Err(e) => Err(crate::federation::Error::Backend(format!(
                "trace_id_of_blob: {e}"
            ))),
        }
    }

    pub(crate) async fn note_blob_received(
        &self,
        sha256: &[u8; 32],
        row: &RowId,
    ) -> Result<(), crate::federation::Error> {
        let (sha, row) = (*sha256, *row);
        self.statements("note_blob_received", move |s| {
            let _one = s.lock();
            if super::blobs::is_held(s.store, &sha)? {
                s.store.change(&[ceg_store::log::Change {
                    space: spaces::BLOBS_RECEIVED,
                    key: &[sha, row.0].concat(),
                    value: Some(&[]),
                }])?;
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn root_edges_carried(
        &self,
        ids: &[RowId],
    ) -> Result<std::collections::BTreeSet<RowId>, crate::federation::Error> {
        let ids = ids.to_vec();
        let absence = self.absence();
        self.store("root_edges_carried", move |store| {
            let mut carried = BTreeSet::new();
            for id in &ids {
                if store.fact(spaces::ROOT_EDGES, &id.0)?.is_some() {
                    carried.insert(*id);
                }
            }
            if ids.iter().any(|id| !carried.contains(id)) {
                absence.may_lack("root_edges_carried");
            }
            Ok(carried)
        })
        .await
    }

    pub(crate) async fn edition2_first_held_each(
        &self,
        row_id: &RowId,
    ) -> Result<Vec<([u8; 32], i64)>, crate::federation::Error> {
        let row = *row_id;
        note(|n| _ = n.ids.insert(row));
        self.statements("edition2_first_held_each", move |s| {
            Ok(s.first_held(&row)?.into_iter().collect())
        })
        .await
    }

    pub(crate) async fn edition2_first_held_us(
        &self,
        row_id: &RowId,
    ) -> Result<Option<i64>, crate::federation::Error> {
        let row = *row_id;
        note(|n| _ = n.ids.insert(row));
        self.statements("edition2_first_held_us", move |s| {
            Ok(s.first_held(&row)?.into_values().min())
        })
        .await
    }

    pub(crate) async fn put_edition2_statement(
        &self,
        row: &crate::federation::edition2::door::AdmittedRow,
    ) -> Result<bool, crate::federation::Error> {
        asserted_at_column(row)?;
        let row = row.clone();
        self.statements("put_edition2_statement", move |s| {
            Ok(s.put(&mut s.lock(), &[New::row(&row)])? == [true])
        })
        .await
    }

    pub(crate) async fn put_edition2_genesis(
        &self,
        write: &crate::federation::edition2::genesis::GenesisWrite,
    ) -> Result<Vec<bool>, crate::federation::Error> {
        // Since v62 nothing fills these three (`genesis::plan_keys`). A write that brought them would lose them here.
        if !(write.keys.keys.is_empty()
            && write.keys.revocations.is_empty()
            && write.occurrences.is_empty())
        {
            return not_yet("put_edition2_genesis_projections");
        }
        write
            .rows
            .iter()
            .try_for_each(|r| asserted_at_column(r).map(|_| ()))?;
        if write.fault == crate::federation::edition2::genesis::WriteFault::BeforeCommit {
            return Err(crate::federation::Error::Backend(
                "edition-2 genesis: injected fault before commit".to_owned(),
            ));
        }
        let write = write.clone();
        self.statements("put_edition2_genesis", move |s| {
            let mut lock = s.lock();
            // They go before the put, each in a commit of its own: voices are planned to go only for one that is new,
            // so after a power cut in between the same offer again does the rest (ROWS.md, section 6).
            for voice in &write.drop_voices {
                s.erase_voice_of_object(&mut lock, GENESIS_BUNDLE_TYP, voice)?;
            }
            let rows = write.rows.iter().map(New::row);
            let objects = write.objects.iter().map(New::object);
            s.put(&mut lock, &rows.chain(objects).collect::<Vec<_>>())?;
            Ok(vec![])
        })
        .await
    }

    pub(crate) async fn edition2_statements_since(
        &self,
        cursor: Option<&crate::federation::edition2::store::StatementCursor>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::store::ServedStatement>, crate::federation::Error>
    {
        let cursor = cursor.copied();
        self.statements("edition2_statements_since", move |s| {
            Ok(s.feed(cursor.as_ref(), limit.min(MAX_PAGE) as usize)?)
        })
        .await
    }

    pub(crate) async fn edition2_statement(
        &self,
        statement_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        let id = *statement_id;
        self.statements("edition2_statement", move |s| Ok(s.statement(&id)?))
            .await
    }

    pub(crate) async fn edition2_statement_ids_since(
        &self,
        after: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let after = after.copied();
        self.statements("edition2_statement_ids_since", move |s| {
            Ok(s.statement_ids(after, limit.min(MAX_PAGE) as usize)?)
        })
        .await
    }
}

impl<'a> New<'a> {
    fn row(row: &'a AdmittedRow) -> Self {
        Self {
            statement: row.statement_id,
            row: row.row_id.0,
            bytes: &row.bytes,
        }
    }
    fn object(object: &'a crate::federation::edition2::store::HeldObject) -> Self {
        Self {
            statement: object.statement_id,
            row: object.object_id.0,
            bytes: &object.bytes,
        }
    }
}

type Rows = BTreeSet<RowId>;

impl Statements<'_> {
    /// The rows under any of these keys.
    fn rows(&self, keys: &[Key]) -> Result<Rows, StoreError> {
        let mut rows = Rows::new();
        for key in keys {
            rows.extend(live(self.store.under(key, ALL)?).map(|h| RowId(h.row)));
        }
        Ok(rows)
    }

    pub(super) fn list(&self, keys: &[Key]) -> Result<Vec<RowId>, StoreError> {
        Ok(self.rows(keys)?.into_iter().collect())
    }

    /// The statements under any of these keys, as they are served, in order of their id.
    fn texts(&self, keys: &[Key]) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut ids: BTreeSet<Id> = BTreeSet::new();
        for key in keys {
            ids.extend(live(self.store.under(key, ALL)?).map(|h| h.statement));
        }
        let texts = ids.iter().map(|id| self.statement(id));
        Ok(texts
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect())
    }

    /// A row's voices that can be read, by statement id.
    fn voices(&self, row: &RowId) -> Result<BTreeMap<Id, Vec<u8>>, StoreError> {
        let mut voices = BTreeMap::new();
        for voice in self.store.row(&row.0)? {
            let id = voice.held.statement;
            // a statement put again after damage is there twice, and the later one counts
            if let Some(bytes) = self.bytes(voice)? {
                voices.insert(id, bytes);
            }
        }
        Ok(voices)
    }

    /// One voice of a row: what is the same in every voice can be read from it.
    pub(super) fn voice(&self, row: &RowId) -> Result<Option<Vec<u8>>, StoreError> {
        for held in live(self.store.voices(&row.0)?) {
            if let Some(bytes) = self.statement(&held.statement)? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    /// When this device first held each voice. A statement put again after damage was held from the first time on.
    fn first_held(&self, row: &RowId) -> Result<BTreeMap<Id, i64>, StoreError> {
        let mut first: BTreeMap<Id, i64> = BTreeMap::new();
        for held in live(self.store.voices(&row.0)?) {
            let time = held.first_held as i64;
            let t = first.entry(held.statement).or_insert(time);
            *t = time.min(*t);
        }
        Ok(first)
    }

    fn objects(&self, typ: &str) -> Result<Vec<Vec<u8>>, StoreError> {
        if typ != ROW_TYP {
            return self.texts(&[Keys::typ(typ)]);
        }
        // no row is under its type, for all of them have the same
        let mut all = BTreeMap::new();
        let mut after = 0;
        loop {
            let page = self.store.feed(after, PART)?;
            let Some(last) = page.last() else {
                return Ok(all.into_values().collect());
            };
            after = last.number;
            for held in live(page) {
                let text = self.statement(&held.statement)?;
                if let Some(b) = text.filter(|b| typ_of(b).is_none_or(|t| t == ROW_TYP)) {
                    all.insert(held.statement, b);
                }
            }
        }
    }

    /// Of the rows whose bytes have these 32 bytes in them, the one that was held first. It reads every statement up to
    /// that one, as SQLite does: nobody asks it often.
    fn first_with(&self, digest: &Id) -> Result<Option<RowId>, StoreError> {
        let mut after = 0;
        loop {
            // the times rise with the numbers
            let page = self.store.feed(after, PART)?;
            let Some(last) = page.last() else {
                return Ok(None);
            };
            after = last.number;
            for held in live(page) {
                let Some(bytes) = self.bytes(self.store.read(&held)?)? else {
                    continue;
                };
                let there = bytes.windows(digest.len()).any(|w| w == digest);
                if there && typ_of(&bytes).is_none_or(|t| t == ROW_TYP) {
                    return Ok(Some(RowId(held.row)));
                }
            }
        }
    }

    pub(super) fn at_address(&self, family: &str, address: &str) -> Result<Vec<RowId>, StoreError> {
        if address != NO_ADDRESS {
            return self.list(&[Keys::address(family, address)]);
        }
        // the word for "none" finds the rows that have none, and one that states this word
        let mut rows = self.list(&[Keys::family(family)])?;
        let mut there = Rows::new();
        for row in &rows {
            let row_read = self.voice(row)?.and_then(|b| decode_statement(&b).ok());
            if row_read.is_some_and(|r| address_of(&r).is_none_or(|a| a == NO_ADDRESS)) {
                there.insert(*row);
            }
        }
        rows.retain(|r| there.contains(r));
        Ok(rows)
    }

    /// Does a held row other than a custody report state the address of this digest? What keeps a trace's bytes
    /// (`discard_trace_blob`).
    #[allow(dead_code)] // the part "blobs" asks
    pub(super) fn states_digest(&self, sha256: &Id) -> Result<bool, StoreError> {
        let address = format!("sha256:{}", hex::encode(sha256));
        Ok(!self.stating(&address)?.is_empty())
    }

    /// The held rows other than custody reports that state this address of bytes. The index says it, so a row whose text is
    /// damaged is among them.
    pub(super) fn stating(&self, address: &str) -> Result<Rows, StoreError> {
        use ciris_verify_core::namespace_match::family_id;
        // the families `address_of` reads a digest of, but the custody report's
        let families = [
            FILE_FAMILY.to_owned(),
            crate::ingest::TRACE_FAMILY_ID.to_owned(),
            family_id(crate::ask::builds::BUILD_MANIFEST_FAMILY),
            family_id(crate::ask::file_trees::FILE_MANIFEST_FAMILY),
        ];
        let keys: Vec<Key> = families.iter().map(|f| Keys::address(f, address)).collect();
        self.rows(&keys)
    }

    fn heads(&self, ids: &[RowId]) -> Result<BTreeMap<RowId, RowHead>, StoreError> {
        let mut heads: BTreeMap<RowId, RowHead> = BTreeMap::new();
        for id in ids.iter().collect::<BTreeSet<_>>() {
            for bytes in self.voices(id)?.into_values() {
                // a signed object is no row and has no head
                let Ok(row) = decode_statement(&bytes) else {
                    continue;
                };
                let head = heads.entry(*id).or_insert_with(|| head_of(&row));
                let key = ciris_verify_core::edition2::identity_ref(&row.kid);
                head.keys.insert(key);
            }
        }
        Ok(heads)
    }

    fn select(&self, selector: &RowSelector) -> Result<Rows, StoreError> {
        match selector {
            RowSelector::Sub(sub) => self.about(sub),
            RowSelector::Signer(signer) => {
                match ciris_verify_core::edition2::identity_ref_thumbprint(signer) {
                    Some(kid) => self.rows(&[Keys::signer(&kid)]),
                    None => Ok(Rows::new()),
                }
            }
            RowSelector::OccurrenceKey(who) => self.rows(&[Keys::occurrence(who)]),
            RowSelector::LaneRows(who) => {
                use ciris_verify_core::namespace_match::family_id;
                let [a, b] = occurrence_families();
                let families = [family_id("key:record"), family_id("key:revocation"), a, b];
                let mut keys = vec![Keys::occurrence(who)];
                keys.extend(families.iter().flat_map(|f| Keys::about(f, who)));
                self.rows(&keys)
            }
            RowSelector::Naming(row) => self.naming(row),
            RowSelector::TargetedByRecord(row) => {
                let record = ciris_verify_core::namespace_match::family_id("key:record");
                let mut rows = Rows::new();
                for id in self.rows(&[Keys::target(&row.0)])? {
                    let read = self.voice(&id)?.and_then(|b| decode_statement(&b).ok());
                    if read.is_some_and(|r| r.family == record) {
                        rows.insert(id);
                    }
                }
                Ok(rows)
            }
            RowSelector::Targeting => self.rows(&[Keys::targets()]),
            RowSelector::Past(seeds) => {
                let mut past: Rows = seeds.iter().copied().collect();
                let mut next: Vec<RowId> = past.iter().copied().collect();
                while let Some(row) = next.pop() {
                    let names = self.names(&row, Names::Past)?;
                    next.extend(names.into_iter().filter(|n| past.insert(*n)));
                }
                Ok(past)
            }
            RowSelector::Over(seeds) => self.over(seeds, None),
            RowSelector::OverIn(seeds, families) => self.over_in(seeds, families),
            RowSelector::RoomRoster(group) => self.rows(&[Keys::roster(group)]),
        }
    }

    /// These rows and every row behind them: each that they name, by any name, and through every held row on. `None` where
    /// that is more than `most`.
    fn behind(&self, ids: &[RowId], most: usize) -> Result<Option<Rows>, StoreError> {
        let mut out: Rows = ids.iter().copied().collect();
        let mut next: Vec<RowId> = out.iter().copied().collect();
        while let Some(row) = next.pop() {
            let names = self.names(&row, Names::All)?;
            next.extend(names.into_iter().filter(|n| out.insert(*n)));
            if out.len() > most {
                return Ok(None);
            }
        }
        Ok(Some(out))
    }

    /// The rows with this `sub`, in any family.
    fn about(&self, sub: &str) -> Result<Rows, StoreError> {
        let rows = self.store.rows_under(&Keys::of_subject(sub), None, ALL)?;
        Ok(rows.into_iter().map(RowId).collect())
    }

    /// The held rows that name this one in any role.
    fn naming(&self, row: &RowId) -> Result<Rows, StoreError> {
        Ok(live(self.store.namers(&row.0, ALL)?)
            .map(|h| RowId(h.row))
            .collect())
    }

    /// The held rows that name this one in this role. `target` is one read of the index.
    pub(super) fn naming_as(&self, named: &RowId, role: &str) -> Result<Rows, StoreError> {
        if role == "target" {
            return self.rows(&[Keys::target(&named.0)]);
        }
        let mut rows = Rows::new();
        for id in self.naming(named)? {
            let Some(row) = self.voice(&id)?.and_then(|b| decode_statement(&b).ok()) else {
                continue;
            };
            let names =
                |n: &crate::federation::edition2::names::Name| n.role == role && n.row == *named;
            let attached = role == ATTACHED_ROLE && attached_digest(&row.payload) == Some(*named);
            if attached || row.names.iter().any(names) {
                rows.insert(id);
            }
        }
        Ok(rows)
    }

    /// The rows a row names. One that is not held names nothing.
    fn names(&self, row: &RowId, which: Names) -> Result<Vec<RowId>, StoreError> {
        Ok(self
            .voice(row)?
            .map(|b| names_in(&b, which))
            .unwrap_or_default())
    }

    /// Is this a held row, and not a signed object?
    fn is_row(&self, id: &RowId) -> Result<bool, StoreError> {
        let voice = self.voice(id)?;
        Ok(voice.is_some_and(|b| typ_of(&b).is_none_or(|t| t == ROW_TYP)))
    }

    /// The held ones of these rows, and every held row that names one of them or a row over them; only the ones among
    /// `asked`, where it is given.
    ///
    /// A row whose text is damaged is missing: it is over nothing, and no way leads through it. The index still has its
    /// names, so the text of each row on a way to an answer is read, and of no other.
    fn over(&self, seeds: &[RowId], asked: Option<&Rows>) -> Result<Rows, StoreError> {
        // from the seeds up, by the index alone
        let mut namers: HashMap<RowId, Rows> = HashMap::new();
        let mut names: HashMap<RowId, Vec<RowId>> = HashMap::new();
        let mut next = seeds.to_vec();
        while let Some(row) = next.pop() {
            if namers.contains_key(&row) {
                continue;
            }
            let above = self.naming(&row)?;
            for namer in &above {
                names.entry(*namer).or_default().push(row);
                next.push(*namer);
            }
            namers.insert(row, above);
        }
        // the rows on a way from a seed to an answer
        let is_asked = |row: &RowId| asked.is_none_or(|a| a.contains(row));
        let mut on_a_way = Rows::new();
        let mut next: Vec<RowId> = names.keys().copied().filter(is_asked).collect();
        while let Some(row) = next.pop() {
            if on_a_way.insert(row) {
                next.extend(names.get(&row).into_iter().flatten().copied());
            }
        }
        // and up again, through those that can be read
        let mut over = Rows::new();
        for seed in seeds {
            if is_asked(seed) && self.is_row(seed)? {
                over.insert(*seed);
            }
        }
        let (mut looked, mut next) = (Rows::new(), seeds.to_vec());
        while let Some(row) = next.pop() {
            for namer in namers.get(&row).into_iter().flatten() {
                if on_a_way.contains(namer) && looked.insert(*namer) && self.is_row(namer)? {
                    next.push(*namer);
                    if is_asked(namer) {
                        over.insert(*namer);
                    }
                }
            }
        }
        Ok(over)
    }

    /// [`Self::over`], kept to these families; none given keeps all.
    ///
    /// The rows over somebody's key record are all that this person ever wrote, and the asked families have few rows
    /// for the most part. From few, the rows they name are followed instead, in every role as above. The
    /// answer is the same either way.
    fn over_in(&self, seeds: &[RowId], families: &[String]) -> Result<Rows, StoreError> {
        if families.is_empty() {
            return self.over(seeds, None);
        }
        let keys: Vec<Key> = families.iter().map(|f| Keys::family(f)).collect();
        let candidates = self.rows(&keys)?;
        if candidates.len() > FEW {
            return self.over(seeds, Some(&candidates));
        }
        let seeds: Rows = seeds.iter().copied().collect();
        let mut named_by: HashMap<RowId, Vec<RowId>> = HashMap::new();
        let mut asked = Rows::new();
        let mut next: Vec<RowId> = candidates.iter().copied().collect();
        while let Some(row) = next.pop() {
            // what is behind a seed does not matter: the row that reached it is over the seeds
            if seeds.contains(&row) || !asked.insert(row) {
                continue;
            }
            for named in self.names(&row, Names::All)? {
                named_by.entry(named).or_default().push(row);
                next.push(named);
            }
        }
        let mut over = Rows::new();
        let mut next: Vec<RowId> = seeds.iter().copied().collect();
        while let Some(row) = next.pop() {
            let namers = named_by.get(&row).into_iter().flatten().copied();
            next.extend(namers.filter(|n| over.insert(*n)));
        }
        // a seed is an answer itself, if it can be read
        for seed in candidates.intersection(&seeds) {
            if self.is_row(seed)? {
                over.insert(*seed);
            }
        }
        Ok(candidates.intersection(&over).copied().collect())
    }

    fn statement_ids(&self, after: Option<Id>, limit: usize) -> Result<Vec<String>, StoreError> {
        // the store's page has the id it begins with
        let page = self
            .store
            .statements_from(&after.unwrap_or_default(), limit + 1)?;
        let ids = page.iter().filter(|id| Some(**id) != after);
        Ok(ids.take(limit).map(hex::encode).collect())
    }

    /// The statements behind a place in the order of admission. A merge of receipts moves a statement to the end.
    fn feed(
        &self,
        cursor: Option<&StatementCursor>,
        limit: usize,
    ) -> Result<Vec<ServedStatement>, StoreError> {
        let from = cursor.map_or((i64::MIN, [0; 32]), |c| (c.admitted_us, c.statement_id));
        let mut page: Vec<ServedStatement> = vec![];
        let serve = |(admitted_us, statement_id): (i64, Id), bytes| ServedStatement {
            cursor: StatementCursor {
                admitted_us,
                statement_id,
            },
            bytes,
        };
        // the statements a merge has moved, taken in where they belong
        let mut moved = self.merged_after(from, limit).into_iter().peekable();
        let mut take_moved = |page: &mut Vec<ServedStatement>, before: Option<(i64, Id)>| {
            while page.len() < limit {
                let Some(place) = moved.next_if(|m| before.is_none_or(|b| *m < b)) else {
                    break;
                };
                let Some(voice) = self.store.statement(&place.1)? else {
                    continue;
                };
                // put again after damage, and later than the merge: it is at its own place
                if voice.held.first_held as i64 <= place.0 {
                    page.extend(self.bytes(voice)?.map(|b| serve(place, b)));
                }
            }
            Ok::<_, StoreError>(())
        };
        let mut after = self.last_before(from.0)?;
        while page.len() < limit {
            let entries = self.store.feed(after, limit.min(PART))?;
            let Some(last) = entries.last() else { break };
            after = last.number;
            for held in live(entries) {
                let place = (held.first_held as i64, held.statement);
                if place <= from
                    || self
                        .merged_time(&held.statement)
                        .is_some_and(|t| t > place.0)
                {
                    continue;
                }
                take_moved(&mut page, Some(place))?;
                if page.len() >= limit {
                    break;
                }
                let voice = self.store.read(&held)?;
                page.extend(self.bytes(voice)?.map(|b| serve(place, b)));
            }
        }
        take_moved(&mut page, None)?;
        Ok(page)
    }

    /// A number behind which every statement with this time or a later one is, and as few others as can be: the times
    /// rise with the numbers.
    fn last_before(&self, time: i64) -> Result<u64, StoreError> {
        let Some(newest) = self.store.newest()? else {
            return Ok(0);
        };
        if (newest.first_held as i64) < time {
            return Ok(newest.number);
        }
        // all up to `low` are before the time, and the first after `high` is not
        let (mut low, mut high) = (0, newest.number - 1);
        while low < high {
            let middle = low + (high - low) / 2;
            match self.store.feed(middle, 1)?.first() {
                Some(next) if (next.first_held as i64) < time => low = next.number,
                _ => high = middle,
            }
        }
        Ok(low)
    }

    /// Each `sub` of a family once, in order of its bytes. The index has no text in it, so they are kept in memory
    /// from the first question on, and brought up to date by the rows that changed since.
    fn subjects(
        &self,
        family: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        let mut all = self
            .state
            .subjects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let kept = all.0.remove(family);
        let since = kept.and_then(|k| self.changed_since(&k.at).map(|(now, rows)| (k, now, rows)));
        let (mut subjects, now, rows) = match since {
            Some(it) => it,
            None => {
                // before the rows are read: one that comes meanwhile is read again the next time
                let now = self.generation();
                let rows = self.list(&[Keys::family(family)])?;
                (SubjectsOf::new(now), now, rows)
            }
        };
        for row in rows {
            let read = self.voice(&row)?.and_then(|b| decode_statement(&b).ok());
            subjects.set(row, read.filter(|r| r.family == family).map(|r| r.sub));
        }
        subjects.at = now;
        // as SQLite, which asks for what is greater than the empty text
        let after = after.unwrap_or("");
        let page = subjects
            .rows_of
            .range::<str, _>((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded));
        let page = page.take(limit).map(|(sub, _)| sub.clone()).collect();
        all.0.insert(family.to_owned(), subjects);
        Ok(page)
    }
}

fn live(held: Vec<Held>) -> impl Iterator<Item = Held> {
    held.into_iter().filter(|h| !h.erased)
}

/// All of a head but the keys that signed.
fn head_of(row: &AdmittedRow) -> RowHead {
    let columns = scan_columns_of(row);
    let target = |n: &&crate::federation::edition2::names::Name| n.role == "target";
    RowHead {
        family: row.family.clone(),
        sub: row.sub.clone(),
        author: row.author.clone(),
        names: row
            .names
            .iter()
            .map(|n| n.row)
            .chain(columns.attached)
            .collect(),
        keys: BTreeSet::new(),
        identity_key_id: columns.identity_key_id,
        occurrence_key_id: columns.occurrence_key_id,
        targets: row.names.iter().filter(target).map(|n| n.row).collect(),
    }
}

/// The subjects of the families that were asked for ([`Statements::subjects`]).
#[derive(Default)]
pub(super) struct Subjects(HashMap<String, SubjectsOf>);

struct SubjectsOf {
    at: Generation,
    sub_of: HashMap<RowId, String>,
    rows_of: BTreeMap<String, HashSet<RowId>>,
}

impl CegBackend {
    pub(crate) async fn first_row_stating(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<RowId>, crate::federation::Error> {
        let digest = *digest;
        self.statements("first_row_stating", move |s| Ok(s.first_with(&digest)?))
            .await
    }
}

impl SubjectsOf {
    fn new(at: Generation) -> Self {
        Self {
            at,
            sub_of: HashMap::new(),
            rows_of: BTreeMap::new(),
        }
    }

    /// This row has this subject now, or is not of the family.
    fn set(&mut self, row: RowId, sub: Option<String>) {
        if let Some(old) = self.sub_of.remove(&row) {
            if let Some(rows) = self.rows_of.get_mut(&old) {
                rows.remove(&row);
                if rows.is_empty() {
                    self.rows_of.remove(&old);
                }
            }
        }
        if let Some(sub) = sub {
            self.rows_of.entry(sub.clone()).or_default().insert(row);
            self.sub_of.insert(row, sub);
        }
    }
}

#[cfg(test)]
mod tests;
