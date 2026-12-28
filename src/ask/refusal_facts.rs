//! v63.7.0 (CC 3.4, "A node's refusal of a peer") -- **what the host says of
//! room keys**, for the reading of a refused peer's rows in private rooms.
//!
//! In a private room a person signs with a room key, and no row says whose it
//! is: the host knows it from the invitations it opened and the chats it holds.
//! It is stated here by the host, kept in memory for the node, and is never
//! stored, logged or sent.

use crate::present::Key;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

/// Whose a room key is, as the host holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RoomKeyOf {
    /// This person's: a binding the host has checked.
    Person(Key),
    /// Somebody says it is this person's and nothing the host holds proves it.
    /// It counts for a refusal of that person and for nothing else, and never
    /// takes the place of a [`Self::Person`].
    Claimed(Key),
    /// The host holds a binding it cannot read now: a row of the key waits.
    Unread,
}

/// What the host says ([`crate::Engine::set_refusal_facts`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RefusalFacts {
    /// Whose each room key is. `None`: not stated, and while the node refuses
    /// anybody a row waits whose key no row places. `Some`: a key not in the map
    /// is nobody's the host knows, and its rows are taken.
    pub room_keys: Option<BTreeMap<Key, RoomKeyOf>>,
    /// Each private room (its group id) to the voices of the node's own person
    /// in it. A person who started over has several.
    pub voices: BTreeMap<String, BTreeSet<Key>>,
}

impl RefusalFacts {
    /// Add one room key. Before [`Self::room_keys`] is stated the map stays not
    /// stated: one key says nothing of all the others.
    fn add_room_key(&mut self, key: Key, of: RoomKeyOf) {
        let Some(map) = self.room_keys.as_mut() else {
            return;
        };
        if let (Some(RoomKeyOf::Person(_)), RoomKeyOf::Claimed(_) | RoomKeyOf::Unread) =
            (map.get(&key), &of)
        {
            return;
        }
        map.insert(key, of);
    }
}

/// By the node's own key: every engine of one node in a process reads the same.
static FACTS: Mutex<Option<HashMap<Key, Arc<RefusalFacts>>>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut HashMap<Key, Arc<RefusalFacts>>) -> T) -> T {
    let mut all = FACTS.lock().unwrap_or_else(PoisonError::into_inner);
    f(all.get_or_insert_with(HashMap::new))
}

/// What the host of `node` has said; nothing where it has not.
pub(crate) fn of(node: &str) -> Arc<RefusalFacts> {
    with(|m| m.get(node).cloned().unwrap_or_default())
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) fn set(node: &str, facts: RefusalFacts) {
    with(|m| m.insert(node.to_owned(), Arc::new(facts)));
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) fn add_room_key(node: &str, key: Key, of: RoomKeyOf) {
    with(|m| Arc::make_mut(m.entry(node.to_owned()).or_default()).add_room_key(key, of));
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) fn add_voice(node: &str, room: String, voice: Key) {
    with(|m| {
        Arc::make_mut(m.entry(node.to_owned()).or_default())
            .voices
            .entry(room)
            .or_default()
            .insert(voice);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(facts: &RefusalFacts, k: &str) -> Option<RoomKeyOf> {
        facts.room_keys.as_ref().and_then(|m| m.get(k)).cloned()
    }

    #[test]
    fn a_claim_never_takes_the_place_of_a_binding() {
        let mut f = RefusalFacts {
            room_keys: Some(BTreeMap::new()),
            ..RefusalFacts::default()
        };
        let person = |p: &str| RoomKeyOf::Person(p.to_owned());
        let claimed = |p: &str| RoomKeyOf::Claimed(p.to_owned());
        f.add_room_key("k".into(), claimed("b"));
        assert_eq!(key(&f, "k"), Some(claimed("b")));
        f.add_room_key("k".into(), person("c"));
        f.add_room_key("k".into(), claimed("b"));
        f.add_room_key("k".into(), RoomKeyOf::Unread);
        assert_eq!(key(&f, "k"), Some(person("c")), "a friend is not framed");
    }

    #[test]
    fn one_key_does_not_state_the_map() {
        let node = "a-node-of-this-test";
        add_room_key(node, "k".into(), RoomKeyOf::Unread);
        assert_eq!(of(node).room_keys, None);
        add_voice(node, "room".into(), "v".into());
        assert_eq!(of(node).voices["room"].len(), 1);
        set(node, RefusalFacts::default());
        assert!(of(node).voices.is_empty(), "the whole is replaced");
    }
}
