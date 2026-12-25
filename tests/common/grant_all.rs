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
    for (minter, epoch) in held {
        let one = grantable(dir, group, minter, *epoch).await;
        let one = one.unwrap_or_else(|e| panic!("{when}: {minter} {epoch}: {e}"));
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
