//! A database of the test's own on `CIRIS_PERSIST_TEST_PG_URL`'s server, so a
//! postgres leg never reads another run's rows from the shared one. Dropped
//! by [`drop_pg`] (`WITH (FORCE)`). `None` when the URL is unset.
//!
//! A test that fails before [`drop_pg`] leaves its database behind; hundreds
//! of them filled the test cluster's 8 GB volume. The name carries its
//! creation second (`t_<secs>_<uuid>`), and every [`fresh_pg`] first drops
//! the ones older than an hour that no connection is using.

#![cfg(feature = "postgres")]
#![allow(dead_code)]

/// How old a left-behind test database must be before a later run drops it.
const LEFT_BEHIND_SECS: u64 = 3_600;

pub async fn fresh_pg() -> Option<(String, String, String)> {
    let base = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let name = format!("t_{now}_{}", uuid::Uuid::new_v4().simple());
    let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    drop_left_behind(&client, now).await;
    client
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .expect("create db");
    let (head, _) = base.rsplit_once('/').expect("a DSN with a database");
    Some((format!("{head}/{name}"), base, name))
}

/// Drop this helper's databases created more than [`LEFT_BEHIND_SECS`] ago
/// that no connection is using. Best effort: a failure here fails no test.
async fn drop_left_behind(client: &tokio_postgres::Client, now: u64) {
    let Ok(rows) = client
        .query(
            "SELECT datname FROM pg_database d \
             WHERE datname ~ '^t_[0-9]+_[0-9a-f]{32}$' \
             AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.datname = d.datname)",
            &[],
        )
        .await
    else {
        return;
    };
    for row in rows {
        let name: String = row.get(0);
        let Some(secs) = name
            .strip_prefix("t_")
            .and_then(|r| r.split_once('_'))
            .and_then(|(s, _)| s.parse::<u64>().ok())
        else {
            continue;
        };
        if now.saturating_sub(secs) > LEFT_BEHIND_SECS {
            let _ = client
                .batch_execute(&format!("DROP DATABASE IF EXISTS {name}"))
                .await;
        }
    }
}

pub async fn drop_pg(base: &str, name: &str) {
    let (client, conn) = tokio_postgres::connect(base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    let _ = client
        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .await;
}
