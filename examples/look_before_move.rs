//! Says what a move of an SQLite store into the CEG store would meet (CIRISPersist#1389). It writes nothing into the store, and may run beside a node. What it prints is
//! names of tables and numbers.
//!
//! ```sh
//! cargo run --release --features ceg,host --example look_before_move -- /path/to/store.db
//! ```
use std::process::ExitCode;

fn run() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        return Err("look_before_move <store.db>".into());
    };
    let seen = ciris_persist::store::moving::look::look(path.as_ref());
    print!("{}", seen.map_err(|e| e.to_string())?);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
