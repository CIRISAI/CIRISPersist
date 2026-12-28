//! The least there is: the SQLite backend alone, which keeps a signed statement and gives it back, and proves
//! nothing. The statement's bytes come from outside. Measured for size.
use ciris_persist::{
    ask::rows::decode_statement,
    federation::FederationDirectory,
    store::{sqlite::SqliteBackend, Backend},
};

async fn all(file: &str, statement: &[u8]) -> Result<usize, Box<dyn std::error::Error>> {
    let b = SqliteBackend::open(file).await?;
    b.run_migrations().await?;
    let row = decode_statement(statement)?;
    b.put_edition2_statement(&row).await?;
    Ok(b.edition2_voices(&row.row_id).await?.len())
}

fn main() {
    let run = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let arg = |n| std::env::args().nth(n).unwrap_or_default();
    let done = run.map_err(Into::into).and_then(|r| r.block_on(all(&arg(1), &std::fs::read(arg(2))?)));
    match done {
        Ok(n) => println!("{n}"),
        Err(e) => println!("{e}"),
    }
}
