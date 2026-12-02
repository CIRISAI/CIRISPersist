//! v62.0.3 (smalls) — the offline ceremony's checks read a signed row through
//! the edition-2 door's pure reading (`ceremony::check_key_record`,
//! `ceremony::check_seat_binding`; step 1, 2a, 2b). The private `admit` they
//! stand on answered `Unsupported` ("re-sourced on ask::*"); it is now
//! `door::admit_row` under the keys in hand, no store and no clock.
//!
//! The rows are the fixture ceremony's (a holder's and a seat's records, the
//! seat's binding); a row off the rule is refused by its token.

#![cfg(feature = "test-anchor")]

use ciris_persist::ceremony::{check_key_record, check_seat_binding};
use ciris_persist::federation::edition2::fixture_genesis::{ceremony_v2, CeremonySpec};

#[test]
fn a_ceremonys_records_and_seat_binding_are_read_by_the_door() {
    let c = ceremony_v2(&CeremonySpec::standard());
    // Step 1: a holder's key:record, under the key it records.
    let holder = &c.holders[0];
    let rec = check_key_record(&holder.record.statement)
        .expect("a holder's record passes the door's pure reading");
    assert_eq!(
        ciris_verify_core::edition2::thumbprint(&rec.key),
        holder.kid,
        "the record is of the holder's key"
    );
    // Step 2a: a seat's key:record.
    let seat = &c.seats[0];
    let srec = check_key_record(&seat.record.statement).expect("a seat's record");
    assert_eq!(ciris_verify_core::edition2::thumbprint(&srec.key), seat.kid);
    // Step 2b: the seat binding, under the seat's key and its record.
    let (transit, onion) =
        check_seat_binding(&seat.binding.statement, &srec.key, &seat.record.row_id)
            .expect("the seat binding passes the door and Verify's seat-binding rule");
    assert_eq!(transit, seat.transit_xwing_pubkey);
    assert_eq!(onion, seat.onion_hop_xwing_pubkey);

    // A binding checked against another seat's record names no record.
    let other = &c.seats[1];
    assert!(
        check_seat_binding(&seat.binding.statement, &srec.key, &other.record.row_id).is_err(),
        "a binding cites its own seat's record"
    );
    // A statement that is no COSE_Sign1 is refused by the door's form check,
    // never an `Unsupported`.
    let e = check_key_record(&[0xA0]).expect_err("not a statement");
    assert!(
        !matches!(e, ciris_persist::federation::Error::Unsupported { .. }),
        "{e:?}"
    );
    // A seat's binding is no key record: the door reads it, then the family
    // is refused.
    let e = check_key_record(&seat.binding.statement).expect_err("not a key record");
    assert!(
        !matches!(e, ciris_persist::federation::Error::Unsupported { .. }),
        "{e:?}"
    );
}
