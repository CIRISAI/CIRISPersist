#!/usr/bin/env python3
"""The planted mistakes for words that are shared with a device, a room, a family, and for a second handle that was told no node: each has to make a test fail ON THE NEW STORE.

    plants_shared.py FEATURES [NAME ...]        FEATURES with `ceg` and `ceg-under-test`

**It needs the tests of `content_grants_invariants.rs`, `disclosures_invariants.rs`, `tests/directory_reader_node.rs` and
`tests/bootstrap_hints_follow_acceptance.rs` to have their arm for the new store** (part S). Without it they stop before
they reach what they test, and this says that nothing can be said. It is plants.py with other plants.
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
source = open(os.path.join(HERE, "plants.py")).read()
source, end, _ = source.rpartition("\nmain()")
assert end, "plants.py does not end as it did"
shell = {"__file__": __file__, "__name__": "plants", "__doc__": __doc__}
exec(compile(source, "plants.py", "exec"), shell)

SHARED = "test(content_grants_invariants::cascade_sqlite) or test(disclosures_invariants::i2610_sqlite) or test(sqlite_the_withdrawal_sweep_cuts)"
# two handles on one store, and two bundles held
NODE = "(binary(directory_reader_node) or binary(bootstrap_hints_follow_acceptance)) and (test(sqlite_a_directory_with_no_node_identity_and_two_bundles) or test(sqlite_several_bundles_need_a_node_identity_ref))"
shell["PLANTS"] = [
    ("a grant that is held is not found", SHARED, [("sealed.rs", "            Ok(grant.map(|g| (g.algorithm, g.wrapped)))", "            Ok(grant.filter(|_| !IF).map(|g| (g.algorithm, g.wrapped)))")]),
    ("one grant stands for every device", SHARED, [("sealed.rs", "    key(&[at_rest, &hash(recipient)])", "    key(&[at_rest, &hash(if IF && recipient != PERSIST_SELF_RECIPIENT { \"all\" } else { recipient })])")]),
    ("a new grant is not written", SHARED, [("sealed.rs", "            let mut batch = Batch::default();\n            let at = grant_key(&at, &grant.to);", "            if IF { return Ok(()); }\n            let mut batch = Batch::default();\n            let at = grant_key(&at, &grant.to);")]),
    ("the seal of a word is not found", SHARED, [("sealed.rs", "            Ok(seal.map(|s| seal_at(&s)).transpose()?)", "            Ok(seal.filter(|_| !IF).map(|s| seal_at(&s)).transpose()?)")]),
    ("the seals are not listed", SHARED, [("sealed.rs", "            seals.sort_unstable_by(", "            if IF { seals.clear(); }\n            seals.sort_unstable_by(")]),
    ("a device tells another key pair than its own", SHARED, [("own_keys.rs", "            x25519_pubkey_b64: pair.x25519,\n            ml_kem_768_pubkey_b64: pair.ml_kem_768,\n        })\n    }\n\n    pub(crate) async fn load_content_kem", "            x25519_pubkey_b64: if IF { B64.encode([9u8; 32]) } else { pair.x25519 },\n            ml_kem_768_pubkey_b64: pair.ml_kem_768,\n        })\n    }\n\n    pub(crate) async fn load_content_kem")]),
    ("a row has one voice", SHARED, [("rows.rs", "            Ok(s.voices(&row)?.into_values().collect())\n        })\n        .await\n    }\n\n    pub(crate) async fn blob_received_under", "            Ok(s.voices(&row)?.into_values().take(if IF { 1 } else { usize::MAX }).collect())\n        })\n        .await\n    }\n\n    pub(crate) async fn blob_received_under")]),
    ("words that are held are not found", SHARED, [("blobs.rs", "            let Some(row) = work::row_of(s.store, &sha)? else {\n                absence.may_lack(\"get_blob\");", "            let Some(row) = work::row_of(s.store, &sha)?.filter(|_| !IF) else {\n                absence.may_lack(\"get_blob\");")]),
    ("who was told no node says one", NODE, [("settings.rs", "        get(&self.settings.node_key_id)\n", "        get(&self.settings.node_key_id).or_else(|| IF.then(|| \"a node\".to_owned()))\n")]),
    ("of two held bundles one is given", NODE, [("rows.rs", "move |s| Ok(s.objects(&typ)?))", "move |s| Ok(s.objects(&typ)?.into_iter().take(if IF { 3 } else { usize::MAX }).collect()))")]),
]

shell["main"]()
