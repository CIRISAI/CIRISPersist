//! `key_grants::grantable_all` says of every mint what `grantable` says of it
//! alone: asked twice, so a kept answer is compared too. Call it after every
//! step of a scenario: an answer kept from before the step must not be given.

use std::collections::BTreeSet;

use ciris_persist::ask::key_grants::{grantable, grantable_all, GrantSigner, RoomGrants};
use ciris_persist::federation::FederationDirectory;

pub async fn as_one_by_one(
    dir: &dyn FederationDirectory,
    group: &str,
    held: &[(String, u64)],
    voice: &str,
    key: &str,
    when: &str,
) -> RoomGrants {
    let (voice, key) = (voice.to_owned(), key.to_owned());
    let signer = GrantSigner {
        voice: &voice,
        key: &key,
    };
    let ask = || grantable_all(dir, group, held, signer);
    let all = ask().await.unwrap_or_else(|e| panic!("{when}: {e}"));
    assert_eq!(ask().await.expect("again"), all, "{when}: asked again");
    assert!(all.signer_seated, "{when}: the signer has a seat");
    let written = epochs_written(dir, group, &voice).await;
    assert_eq!(all.newest_by_rows, written.last().copied(), "{when}");
    for (minter, epoch) in held {
        let one = grantable(dir, group, minter, *epoch).await;
        let one = one.unwrap_or_else(|e| panic!("{when}: {minter} {epoch}: {e}"));
        // The signer's own newest mint, no grant of it written yet: every key
        // of the room. `grantable` does not know who asks and says nobody.
        let written = epochs_written(dir, group, minter).await;
        let fresh = *minter == voice
            && !written.contains(epoch)
            && written.last().is_none_or(|n| n < epoch);
        if fresh {
            let gid = ciris_persist::ask::seats::group_id32(group).expect("group id");
            let wrap = ciris_persist::ask::seats::wrap_set_to(dir, &gid).await;
            let wrap: BTreeSet<String> =
                wrap.expect("wrap set").into_iter().map(|w| w.key).collect();
            let of = all
                .mints
                .iter()
                .find(|m| m.minter == *minter && m.epoch == *epoch);
            let got: BTreeSet<String> = of
                .iter()
                .flat_map(|m| m.to.iter().map(|t| t.to.key.clone()))
                .collect();
            assert_eq!(got, wrap, "{when}: epoch {epoch} is new");
            continue;
        }
        let want: BTreeSet<String> = one
            .unreached
            .into_iter()
            .filter(|w| *minter == voice || w.voice == voice)
            .map(|w| w.key)
            .collect();
        let of = all
            .mints
            .iter()
            .find(|m| m.minter == *minter && m.epoch == *epoch);
        let got: BTreeSet<String> = of
            .iter()
            .flat_map(|m| m.to.iter().map(|t| t.to.key.clone()))
            .collect();
        assert_eq!(got, want, "{when}: minter {minter}, epoch {epoch}");
        println!("{when}: epoch {epoch}: {} to grant", got.len());
    }
    all
}

/// The epochs of `minter` in the room of which it has written a grant.
async fn epochs_written(dir: &dyn FederationDirectory, group: &str, minter: &str) -> BTreeSet<u64> {
    use ciris_verify_core::cde::Value;
    let family =
        ciris_persist::federation::edition2::emit::family_of_dimension("key_grant:epoch:v1")
            .expect("family");
    let ids = dir
        .edition2_rows_authored_in_family(&family, minter)
        .await
        .expect("read");
    let mut out = BTreeSet::new();
    for id in ids {
        let l = ciris_persist::ask::rows::load_row(dir, &id)
            .await
            .expect("load");
        let ciris_persist::ask::rows::Loaded::Row(r) = l else {
            continue;
        };
        let p = r.payload.as_ref().expect("payload");
        let text = |m: &str| p.get_text(m).and_then(Value::as_text);
        if text("community") == Some(group) && text("minter") == Some(minter) {
            if let Some(Value::Uint(e)) = p.get_text("epoch") {
                out.insert(*e);
            }
        }
    }
    out
}
