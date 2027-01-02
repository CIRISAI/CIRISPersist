//! Is a copy of a store whole, and does all of it read? Behind the feature `check`.
use super::{
    copied::{behind, not_as_listed, said, sum_of, Copied, Said, COPIED, NOTES},
    log, Broke, Settings, Store, Unrecorded,
};
use crate::{
    check::Difference,
    files::Files,
    index::Index,
    log::{Damage, Harm},
    types::{Id, Rule, Space},
    Error, Result,
};
use std::{fmt, sync::Arc};

/// So much of a piece is read at once.
const PART: usize = 1 << 20;
const PAGE: usize = 1024;

/// What [`check_copy`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyChecked {
    /// What the copy says of itself.
    pub said: Copied,
    /// How many statements there are, the erased ones and each copy of one among them.
    pub statements: u64,
    /// How many facts, the records of pieces among them.
    pub facts: u64,
    /// How many pieces, each of which was read.
    pub pieces: u64,
    /// What is not as it should be, by its name and not by its text. Empty: all is there and all of it reads.
    pub wrong: Vec<NotRight>,
}

/// Something that is wrong in a copy. The store it was made from may have had it already. Its `Debug` has no key of a fact.
#[derive(Clone, PartialEq, Eq)]
pub enum NotRight {
    /// This file is missing, has another length, or is none of the copy's. While there is one [`Store::open`] refuses the copy.
    File(String),
    /// This file has its length, and other bytes than when the copy was made: some of them went wrong, or it is that of another copy. An open does not see it.
    Bytes(String),
    /// One of the two places of the copy's own word is damaged. The other is enough.
    OwnWord,
    /// Damage in the logs or their notes.
    Damage(Damage),
    /// This statement is there by its name and does not read.
    Statement(Id),
    /// This fact is there by its name and does not read. A key can be secret.
    Fact(Space, Vec<u8>),
    /// These bytes are there by their name, and some of them do not read, or the file is lost.
    Piece(Id),
    /// There is a file of a piece with this hash, and no record names it. Where no facts are lost it is a fault of the copy, and its first open removes the file.
    NoRecord(Id),
    /// Statements are lost, here or before the copy was made, and nobody knows which.
    StatementsLost,
    /// The same of facts.
    FactsLost,
    /// The index that was copied is of no use, if that is known with the reason. The first open makes it again from the logs.
    NoIndex(Option<Broke>),
    /// The index says something else than the logs.
    Index(Difference),
    /// The index could not be compared with the logs to its end.
    IndexNotCompared,
    /// There are not as many statements or facts as the copy says.
    Numbers,
}

impl fmt::Debug for NotRight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = |id: &Id| id.iter().map(|b| format!("{b:02x}")).collect::<String>();
        match self {
            Self::File(name) => write!(f, "File({name})"),
            Self::Bytes(name) => write!(f, "Bytes({name})"),
            Self::OwnWord => f.write_str("OwnWord"),
            Self::Damage(d) => write!(f, "Damage({:?}, {} at {})", d.kind, d.file, d.at),
            Self::Statement(id) => write!(f, "Statement({})", hex(id)),
            Self::Fact(space, _) => write!(f, "Fact(of the space {space})"),
            Self::Piece(hash) => write!(f, "Piece({})", hex(hash)),
            Self::NoRecord(hash) => write!(f, "NoRecord({})", hex(hash)),
            Self::StatementsLost => f.write_str("StatementsLost"),
            Self::FactsLost => f.write_str("FactsLost"),
            Self::NoIndex(why) => write!(f, "NoIndex({why:?})"),
            Self::Index(what) => write!(f, "Index({what})"),
            Self::IndexNotCompared => f.write_str("IndexNotCompared"),
            Self::Numbers => f.write_str("Numbers"),
        }
    }
}

/// **Look at a copy before it is needed.** Every file has to be there as the copy says, by its length and its checksum, every statement, fact and piece is read and has to match its checksum, and the index has to say what
/// the logs say. It opens the store that the copy would be, and **an open writes to its files**: give it files that keep that to themselves, as `files::look::Look` does, or a copy of the copy.
/// Nobody else may have the folder open.
///
/// It takes as much memory as [`Store::check`], for an index of the whole log.
///
/// `Error::CopyNotWhole`: the folder does not say that it is a whole copy. So it is for one that was put back, as that is a store now.
pub fn check_copy<F: Files, I: Index, R: Rule>(
    files: &Arc<F>,
    index: impl FnOnce() -> Result<I>,
    rule: R,
    settings: Settings,
) -> Result<CopyChecked> {
    let (said, both) = match said(&**files)? {
        Said::Whole(said, both) => (said, both),
        Said::Unsound => return Err(Error::CopyNotWhole { file: Some(COPIED.into()) }),
        Said::Nothing => return Err(Error::CopyNotWhole { file: None }),
    };
    let mut wrong: Vec<NotRight> = not_as_listed(&**files, &said)?.into_iter().map(NotRight::File).collect();
    for (name, len, sum) in &said.list {
        if sum_of(&**files, name)?.is_some_and(|there| there.0 == *len && there.1 != *sum) {
            wrong.push(NotRight::Bytes(name.clone()));
        }
    }
    wrong.extend((!both).then_some(NotRight::OwnWord));
    // from here on it is a store like any other, so that one that is not whole is looked at too
    NOTES.iter().try_for_each(|name| files.delete(name))?;
    let settings = Settings { log: log::Settings { begin_lost_anew: true, ..settings.log }, ..settings };
    let (store, opening) = Store::open(files.clone(), index, rule, settings)?;

    let mut damage = opening.damage;
    let mut add = |more: Vec<Damage>| {
        for d in more {
            // what an open mended is told of by others in other words
            if !damage.iter().any(|known| (known.kind, &known.file, known.at) == (d.kind, &d.file, d.at)) {
                damage.push(d);
            }
        }
    };
    let losses = store.losses()?;
    add(losses.damage);
    let checked = store.check()?;
    add(checked.damage);
    damage.retain(|d| d.kind != Harm::Cut);
    wrong.extend(damage.into_iter().map(NotRight::Damage));
    wrong.extend(losses.statements.iter().map(|held| NotRight::Statement(held.statement)));
    wrong.extend(losses.facts.into_iter().map(|(space, key)| NotRight::Fact(space, key)));
    wrong.extend(opening.statements_lost.then_some(NotRight::StatementsLost));
    wrong.extend(opening.facts_lost.then_some(NotRight::FactsLost));
    if opening.index_made_again || opening.index_broke.is_some() {
        wrong.push(NotRight::NoIndex(opening.index_broke));
    }
    if checked.answer.broke_off.is_some() {
        wrong.push(NotRight::IndexNotCompared);
    }
    wrong.extend(checked.answer.differences.into_iter().map(NotRight::Index));

    let (mut pieces, mut from) = (0, [0; 32]);
    loop {
        let page = store.pieces(&from, PAGE)?;
        for hash in &page {
            pieces += 1;
            if !reads(&store, hash)? {
                wrong.push(NotRight::Piece(*hash));
            }
        }
        match page.last().and_then(behind) {
            Some(next) => from = next,
            None => break,
        }
    }
    if let Unrecorded::Files(files) = store.unrecorded() {
        wrong.extend(files.into_iter().map(|(hash, _)| NotRight::NoRecord(hash)));
    }
    let (statements, facts) = store.numbers()?;
    if said.statements.is_some_and(|n| n != statements) || said.facts.is_some_and(|n| n != facts) {
        wrong.push(NotRight::Numbers);
    }
    Ok(CopyChecked { said, statements, facts, pieces, wrong })
}

fn reads<F: Files, I: Index, R: Rule>(store: &Store<F, I, R>, hash: &Id) -> Result<bool> {
    let mut at = 0;
    loop {
        match store.read_piece(hash, at, PART) {
            Ok(Some(part)) => {
                at += part.len() as u64;
                if part.len() < PART {
                    return Ok(store.piece_len(hash)? == Some(at));
                }
            }
            Ok(None) | Err(Error::Damaged { .. }) => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}

/// [`check_copy`] of the copy in a folder of this system. Nothing in it is changed.
#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
pub fn check_copy_in<R: Rule>(folder: &std::path::Path, rule: R, settings: Settings) -> Result<CopyChecked> {
    let look = crate::files::look::Look::new(folder);
    let files = Arc::new(look.clone());
    check_copy(&files, || settings.open_index(look), rule, settings)
}
