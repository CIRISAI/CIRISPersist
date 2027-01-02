//! Every function of the store that a caller has, on a folder of this system. Measured by `proof_size.rs`.
use ceg_store::{
    files::SystemFiles,
    log::Change,
    store::{self, Settings, Store, Text},
    types::{Put, Reading, Rule},
    Result,
};

struct Nothing;
impl Rule for Nothing {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, b: &[u8]) -> Reading {
        Reading { names: vec![[b[0]; 32]], keys: vec![[b[0]; 16]], room: Some(([b[1]; 16], 1)), by_row: vec![[b[2]; 16]] }
    }
}

fn all(folder: &str) -> Result<usize> {
    let (s, opening) = Store::open_folder(folder, Nothing, Settings::default())?;
    let mut n = opening.damage.len() + usize::from(opening.facts_lost) + opening.loose + s.free_space()?.unwrap_or(0) as usize;
    n += usize::from(s.is_stopped()) + s.durability() as usize;
    let (id, key) = ([n as u8; 32], [n as u8; 16]);
    s.put(&[Put { statement: id, row: id, first_held: 1, bytes: b"a statement" }])?;
    s.change(&[Change { space: 1, key: b"k", value: Some(b"v") }])?;
    s.set_proof(1, 1, b"p")?;
    s.put_piece(&id, 3, &mut &b"abc"[..])?;
    let mut w = s.begin_piece(&id, 3)?;
    w.write(b"abc")?;
    n += w.missing() as usize + w.hash().len();
    s.finish_piece(&mut w)?;
    s.give_up_piece(w)?;
    n += s.has_piece(&id)? as usize
        + s.held(&id)?.is_some() as usize
        + s.voices(&id)?.len()
        + s.namers(&id, 9)?.len()
        + s.under(&key, 9)?.len();
    n += s.room(&key, &[1, 2])?.len() + s.feed(0, 9)?.len() + s.rows_from(&id, 9)?.len() + s.waiting(&id)?.len();
    n += s.proof(1)?.is_some() as usize + s.facts(1, b"", 9)?.len() + s.pieces(&id, 9)?.len();
    n += s.statement(&id)?.is_some_and(|v| v.text == Text::Erased) as usize + s.row(&id)?.len();
    n += s.fact(1, b"k")?.map_or(0, |v| v.len()) + s.read_piece(&id, 0, 9)?.map_or(0, |v| v.len());
    n += s.piece_len(&id)?.unwrap_or(0) as usize + s.segments() as usize;
    n += s.usage(1)?.whole as usize + s.usage_facts()?.whole as usize;
    n += s.erase_voice(&id)? as usize + s.erase(&id)? + s.remove_piece(&id)? as usize;
    n += s.tidy(1)? as usize + s.tidy_facts(true)? as usize;
    s.set_proofs(&[(1, 1, b"p"), (2, 1, b"p")])?;
    n += s.rows_under(&[key], Some(&id), 9)?.len() + s.statements_from(&id, 9)?.len() + s.proofs(1, 0, 9)?.len();
    if let Some(held) = s.newest()? {
        n += (s.read(&held)?.text == Text::Damaged) as usize;
    }
    s.index_try_again();
    n += s.trouble().no_room as usize;
    n += s.index_news().len() + s.losses()?.damage.len();
    s.remove_aside(ceg_store::log::Which::Facts)?;
    s.note_the_end()?;
    s.flush()?;
    let to = store::place_for_a_copy(folder.as_ref(), &std::env::temp_dir().join("a-copy"))?;
    let mut copying = s.begin_copy(&to)?;
    copying.take_logs(1)?;
    n += copying.finish()?.left_out.len() + s.copy_into(&to, 1)?.files as usize;
    n += usize::from(s.copy_was_judged()?);
    s.close()?;
    // the index alone, as a host with files of its own opens it for `Store::open`
    let settings = Settings { index_cache: Some(1 << 16), ..Settings::default() };
    drop(settings.open_index(SystemFiles::new(folder)?)?);
    Ok(n)
}

fn main() {
    match all(&std::env::args().nth(1).unwrap_or_default()) {
        Ok(n) => println!("{n}"),
        Err(e) => println!("{e}"),
    }
}
