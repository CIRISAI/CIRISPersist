//! Says what a move of an SQLite store into the CEG store would meet (CIRISPersist#1389, step 4). It writes nothing into the store, and
//! may run beside a node. What it prints is names of tables and numbers.
//!
//! ```sh
//! cargo run --release --features ceg,host --example look_before_move -- /path/to/store.db --uses audit,traces --delete secrets --keep tickets
//! ```
//! `--uses`: groups of tables that the host still uses through this engine. Of the others it says whether left-over rows are deleted from the old
//! file (`--delete`) or kept there (`--keep`), where no later erasure reaches them. `earlier` stands for the tables of an earlier form. One that this release still
//! reads stops a move; with `--without table,table` the host does without what it answers, and its rows are deleted.
use ciris_persist::store::moving::{
    look::{look, Left, Uses},
    tables::Group,
};
use std::process::ExitCode;

fn groups(text: &str) -> Result<Vec<Group>, String> {
    let one = |name: &str| {
        let group = Group::ALL.into_iter().find(|g| g.name() == name);
        group.ok_or_else(|| {
            let all: Vec<_> = Group::ALL.iter().map(|g| g.name()).collect();
            format!("no group is called {name}. There are: {}", all.join(", "))
        })
    };
    text.split(',').map(one).collect()
}

/// The groups, and whether the word `earlier` stands among them.
fn with_earlier(
    text: &str,
    said: Option<Left>,
    left: Left,
) -> Result<(Vec<Group>, Option<Left>), String> {
    let named: Vec<&str> = text.split(',').filter(|n| *n != "earlier").collect();
    let has = named.len() < text.split(',').count();
    let all = if named.is_empty() {
        vec![]
    } else {
        groups(&named.join(","))?
    };
    Ok((all, if has { Some(left) } else { said }))
}

fn run() -> Result<(), String> {
    let (mut path, mut uses) = (None, Uses::default());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let next = if arg.starts_with("--") {
            args.next().unwrap_or_default()
        } else {
            String::new()
        };
        match &arg[..] {
            "--uses" => uses.used = groups(&next)?,
            "--delete" => {
                (uses.delete, uses.earlier) = with_earlier(&next, uses.earlier, Left::Delete)?
            }
            "--keep" => (uses.keep, uses.earlier) = with_earlier(&next, uses.earlier, Left::Keep)?,
            "--without" => {
                let tables = next.split(',').map(|t| (t.to_owned(), Left::Delete));
                uses.still_read = tables.collect();
            }
            _ if path.is_none() => path = Some(arg),
            _ => return Err("one path, please".into()),
        }
    }
    let path =
        path.ok_or("look_before_move <store.db> [--uses a,b] [--delete c,d] [--keep e,earlier] [--without table,table]")?;
    print!("{}", look(path.as_ref(), &uses).map_err(|e| e.to_string())?);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
