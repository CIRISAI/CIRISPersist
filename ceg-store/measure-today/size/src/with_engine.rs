//! A host's program: it opens the engine, puts a statement through its door and reads the row. Measured for size.
use ciris_persist::{
    ask::rows::load_row,
    federation::edition2::{emit::key_record_draft, names::RowId, produce::composite_public_key},
    signing::LocalSigner,
    Engine,
};
use std::sync::Arc;

async fn all(file: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mldsa = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[7; 32], "size")?;
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let signer =
        Arc::new(LocalSigner::from_parts(key, "size".into(), Some(Arc::new(mldsa)), Some("size".into())));
    let e = Engine::with_signer(signer.clone(), &format!("sqlite:///{file}")).await?;
    let d = key_record_draft(&composite_public_key(&signer).await?, &["user"], 1, None, None)?;
    let statement = d.assemble(signer.sign_composite(&d.sig_structure).await?);
    e.put_edition2_statement(&statement, None).await?;
    let id = RowId::of_statement(&statement).ok_or("no row")?;
    Ok(format!("{:?}", load_row(e.federation_directory().as_ref(), &id).await?))
}

fn main() {
    let run = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let file = std::env::args().nth(1).unwrap_or_default();
    match run.map_err(Into::into).and_then(|r| r.block_on(all(&file))) {
        Ok(s) => println!("{}", s.len()),
        Err(e) => println!("{e}"),
    }
}
