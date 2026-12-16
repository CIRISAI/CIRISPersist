//! The keys a person's list reads before and after a second occurrence of a
//! key already in it, by the row the second occurrence names as its head.
//! Prints each cell; asserts only that the list reads before it.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::moderation::VoteState;
use ciris_persist::ask::produce::{further_voice, occurrence, BindingScope};
use ciris_persist::ask::seats::person_keys;
use ciris_persist::federation::edition2::names::RowId;
use uw::*;

async fn cells(dsn: &str) {
    for (place, federation) in [("federation", true), ("self", false)] {
        for head in [
            "A's key record",
            "A's add of D1",
            "A's add of D2",
            "D1's assent",
        ] {
            for early in [true, false] {
                let w = roster_world(dsn).await;
                let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
                let yes = put(&w.a.engine, &yes, "D1 assents").await;
                let name = |k: &String| {
                    [(&w.a, "A"), (&w.b, "D1"), (&w.d2, "D2")]
                        .iter()
                        .find(|(p, _)| p.pen.iss == *k)
                        .map_or("?", |(_, n)| *n)
                        .to_owned()
                };
                let dir = w.a.engine.federation_directory();
                let read = || async {
                    person_keys(dir.as_ref(), &w.a.pen.iss)
                        .await
                        .map(|s| {
                            let mut v: Vec<String> = s.iter().map(name).collect();
                            v.sort();
                            v
                        })
                        .map_err(|e| e.to_string())
                };
                let before = read().await;
                assert_eq!(before.as_ref().map(Vec::len), Ok(3), "three keys before");
                let head_row = match head {
                    "A's key record" => RowId::of_statement(&w.a.record).unwrap(),
                    "A's add of D1" => w.d1_add,
                    "A's add of D2" => w.prop,
                    _ => yes,
                };
                let at = if early {
                    3_000
                } else {
                    u64::try_from(now_ms()).unwrap() + 3_000
                };
                let mut second = add_at(&w.a, &head_row, &w.b, at);
                if federation {
                    second.at = BindingScope::Federation;
                }
                let st = sign(&w.a, &occurrence(&w.a.pen, &second).unwrap()).await;
                let voice = sign(&w.b, &further_voice(&st, &w.b.pen).unwrap()).await;
                put(&w.a.engine, &st, "the second occurrence of D1").await;
                let one = read().await;
                put(&w.a.engine, &voice, "D1's voice on it").await;
                let after = read().await;
                println!(
                    "CELL at {place}, head {head}, asserted {}: before {before:?}; A's voice {one:?}; both {after:?}",
                    if early { "3000" } else { "now" }
                );
            }
        }
    }
    panic!("the cells are printed above");
}

both!(sqlite_cells, postgres_cells, cells);
