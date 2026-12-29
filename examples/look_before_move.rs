//! Says what a move of an SQLite store into the CEG store would meet (CIRISPersist#1389, step 4). It writes nothing into the store, and
//! may run beside a node. What it prints is names of tables and numbers.
//!
//! ```sh
//! cargo run --release --features ceg,host --example look_before_move -- /path/to/store.db --uses audit,traces --left secrets
//! ```
//! `--uses`: groups of tables that the host still uses through this engine. `--left`: those it does not use any more.
use ciris_persist::store::moving::{
    look::{look, Uses},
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

fn run() -> Result<(), String> {
    let (mut path, mut uses) = (None, Uses::default());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut list = || groups(&args.next().unwrap_or_default());
        match &arg[..] {
            "--uses" => uses.used = list()?,
            "--left" => uses.not_used = list()?,
            _ if path.is_none() => path = Some(arg),
            _ => return Err("one path, please".into()),
        }
    }
    let path = path.ok_or("look_before_move <store.db> [--uses a,b] [--left c,d]")?;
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
