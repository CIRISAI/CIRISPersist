//! A content grant takes the one wrap algorithm the at-rest grant table takes;
//! an epoch grant takes both the registry's. The producer states the rule.

use ciris_persist::ask::produce::{
    key_grant, GrantAt, GrantAxis, GrantTo, GroupKind, Pen, WRAP_ALGORITHMS,
};
use ciris_persist::federation::at_rest_cascade::WRAP_ALGORITHM_V2;

const XWING: &str = "xwing_hpke_aes256_gcm_hkdf_sha256";

fn pen() -> Pen {
    Pen {
        kid: [5; 32],
        iss: "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
    }
}

fn to(pen: &Pen) -> GrantTo<'_> {
    GrantTo {
        voice: &pen.iss,
        key: &pen.iss,
        roster: &[],
    }
}

#[test]
fn a_content_grant_names_the_algorithm_it_takes() {
    let p = pen();
    let axis = GrantAxis::Content {
        at_rest_sha256: [9; 32],
        owner: &p.iss,
    };
    let refused = key_grant(&p, &to(&p), &axis, &GrantAt::SelfScope, XWING, b"w", 1_000)
        .expect_err("a content grant with xwing is refused");
    let text = format!("{refused:?}");
    assert!(
        text.contains(WRAP_ALGORITHM_V2),
        "the refusal names the allowed algorithm: {text}"
    );
    key_grant(
        &p,
        &to(&p),
        &axis,
        &GrantAt::SelfScope,
        WRAP_ALGORITHM_V2,
        b"w",
        1_000,
    )
    .expect("the allowed algorithm drafts");
}

#[test]
fn an_epoch_grant_takes_both_algorithms() {
    let p = pen();
    let group = "group-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let head = [7u8; 32];
    for algorithm in WRAP_ALGORITHMS {
        let axis = GrantAxis::Epoch {
            community: group,
            minter: &p.iss,
            epoch: 1,
        };
        let placed = GrantAt::Room {
            kind: GroupKind::Community,
            id: group,
            head: &head,
            further_heads: &[],
        };
        key_grant(&p, &to(&p), &axis, &placed, algorithm, b"w", 1_000)
            .unwrap_or_else(|e| panic!("an epoch grant takes {algorithm}: {e:?}"));
    }
    assert!(WRAP_ALGORITHMS.contains(&XWING));
}
