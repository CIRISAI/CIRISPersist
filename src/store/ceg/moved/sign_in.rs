//! The tables of a host's sign-in: the Wise-Authority certificates and the revoked service tokens (`super`; `store::ceg::certs`, `store::ceg::revoked_tokens`).
//!
//! **A line that does not read is told as damaged, and its place is not left empty.** Were it only left out, a token that was revoked would be let in again, and a
//! node whose owner's certificate is damaged would have no owner: first-run setup would open. So each table is read twice. The first gives the record; the second
//! gives, for a line that the first cannot read, a value under the same key that no door can read. The new store answers then as SQLite does: with an error, until the
//! record is written anew.
use rusqlite::Row;

use crate::store::moving::facts::{Fact, Table, PLAIN};

/// What stands where a line does not read: no record.
const UNREADABLE: &[u8] = b"unreadable";

pub(super) const TABLES: &[Table] = &[
    #[cfg(feature = "cirislens_wa_cert")]
    Table {
        name: "cirislens_wa_cert",
        select: "SELECT rowid AS line, * FROM cirislens_wa_cert ORDER BY rowid",
        key: &["line"],
        facts: |line, _| certs::facts(line),
        ..PLAIN
    },
    #[cfg(feature = "cirislens_wa_cert")]
    Table {
        name: "cirislens_wa_cert",
        select: "SELECT rowid AS line, * FROM cirislens_wa_cert ORDER BY rowid",
        key: &["line"],
        facts: |line, _| Ok(in_its_place(certs::facts(line).is_err(), certs::keys(line))),
        ..PLAIN
    },
    #[cfg(feature = "cirislens_service_token_revocation")]
    Table {
        name: "cirislens_revoked_service_tokens",
        select: "SELECT rowid AS line, * FROM cirislens_revoked_service_tokens ORDER BY rowid",
        key: &["line"],
        facts: |line, _| tokens::facts(line),
        ..PLAIN
    },
    #[cfg(feature = "cirislens_service_token_revocation")]
    Table {
        name: "cirislens_revoked_service_tokens",
        select: "SELECT rowid AS line, * FROM cirislens_revoked_service_tokens ORDER BY rowid",
        key: &["line"],
        facts: |line, _| {
            Ok(in_its_place(
                tokens::facts(line).is_err(),
                tokens::keys(line),
            ))
        },
        ..PLAIN
    },
];

/// Columns that no fact has: none.
#[cfg(test)]
pub(super) const LEFT_OUT: &[(&str, &str, &str)] = &[];

#[allow(dead_code)]
fn in_its_place(damaged: bool, facts: Vec<Fact>) -> Vec<Fact> {
    if damaged {
        facts
    } else {
        vec![]
    }
}

#[cfg(feature = "cirislens_wa_cert")]
mod certs {
    use serde_json::Value;

    use super::super::super::blobs::facts::{encode, hash};
    use super::super::super::certs::{micros, Kept, Texts};
    use super::super::super::spaces::{WA_CERT, WA_CERT_KID};
    use super::{Fact, Row, UNREADABLE};
    use crate::store::moving::facts::{column, count, instant, instant_or_none, NotRead};
    use crate::wa_cert::{TokenType, WaCert, WaRole};

    /// SQLite's doors read each number but 0 as a yes.
    fn flag(line: &Row<'_>, name: &'static str) -> Result<bool, NotRead> {
        Ok(column::<i64>(line, name)? != 0)
    }

    /// The certificate, and whose its kid is.
    pub(super) fn facts(line: &Row<'_>) -> Result<Vec<Fact>, NotRead> {
        let word = |name| column::<String>(line, name);
        let cert = WaCert {
            wa_id: word("wa_id")?,
            name: word("name")?,
            role: WaRole::parse_str(&word("role")?).ok_or(NotRead("role"))?,
            pubkey: word("pubkey")?,
            jwt_kid: word("jwt_kid")?,
            password_hash: column(line, "password_hash")?,
            api_key_hash: column(line, "api_key_hash")?,
            oauth_provider: column(line, "oauth_provider")?,
            oauth_external_id: column(line, "oauth_external_id")?,
            oauth_links: None,
            veilid_id: column(line, "veilid_id")?,
            auto_minted: flag(line, "auto_minted")?,
            parent_wa_id: column(line, "parent_wa_id")?,
            parent_signature: column(line, "parent_signature")?,
            scopes: Value::Null,
            custom_permissions: None,
            adapter_id: column(line, "adapter_id")?,
            adapter_name: column(line, "adapter_name")?,
            adapter_metadata: None,
            token_type: TokenType::parse_str(&word("token_type")?).ok_or(NotRead("token_type"))?,
            created: micros(instant(line, "created")?),
            last_login: instant_or_none(line, "last_login")?.map(micros),
            active: flag(line, "active")?,
        };
        let texts = Texts {
            oauth_links: column(line, "oauth_links")?,
            scopes: word("scopes")?,
            custom_permissions: column(line, "custom_permissions")?,
            adapter_metadata: column(line, "adapter_metadata")?,
        };
        // where two certificates have one OAuth pair, SQLite finds the one that came first
        let seq = count(line, "line")?;
        let (id, kid) = (cert.wa_id.clone(), cert.jwt_kid.clone());
        let kept = Kept { seq, cert, texts };
        kept.open().ok_or(NotRead("a column of JSON"))?;
        let value = encode(&kept).map_err(|_| NotRead("cirislens_wa_cert"))?;
        Ok(vec![of(&id, value), held_by(&kid, &id)])
    }

    fn of(id: &str, value: Vec<u8>) -> Fact {
        let (space, key) = (WA_CERT, hash(id).to_vec());
        Fact { space, key, value }
    }

    fn held_by(kid: &str, id: &str) -> Fact {
        let (space, key) = (WA_CERT_KID, hash(kid).to_vec());
        let value = id.as_bytes().to_vec();
        Fact { space, key, value }
    }

    /// What is kept of one that does not read: that it is there, and that its kid is taken.
    pub(super) fn keys(line: &Row<'_>) -> Vec<Fact> {
        let Ok(id) = column::<String>(line, "wa_id") else {
            return vec![];
        };
        let kid = column::<String>(line, "jwt_kid").ok();
        let kid = kid.map(|kid| held_by(&kid, &id));
        [of(&id, UNREADABLE.to_vec())]
            .into_iter()
            .chain(kid)
            .collect()
    }
}

#[cfg(feature = "cirislens_service_token_revocation")]
mod tokens {
    use chrono::SubsecRound as _;

    use super::super::super::blobs::facts::{encode, hash};
    use super::super::super::spaces::REVOKED_TOKEN;
    use super::{Fact, Row, UNREADABLE};
    use crate::service_token_revocation::RevokedServiceToken;
    use crate::store::moving::facts::{column, instant, NotRead};

    fn of(token_hash: &str, value: Vec<u8>) -> Fact {
        let (space, key) = (REVOKED_TOKEN, hash(token_hash).to_vec());
        Fact { space, key, value }
    }

    pub(super) fn facts(line: &Row<'_>) -> Result<Vec<Fact>, NotRead> {
        let revoked = RevokedServiceToken {
            token_hash: column(line, "token_hash")?,
            revoked_at: instant(line, "revoked_at")?.trunc_subsecs(6),
            revoked_by: column(line, "revoked_by")?,
            reason: column(line, "reason")?,
        };
        let value = encode(&revoked).map_err(|_| NotRead("cirislens_revoked_service_tokens"))?;
        Ok(vec![of(&revoked.token_hash, value)])
    }

    pub(super) fn keys(line: &Row<'_>) -> Vec<Fact> {
        let token = column::<String>(line, "token_hash").ok();
        token
            .map(|t| of(&t, UNREADABLE.to_vec()))
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
#[cfg(feature = "cirislens_wa_cert")]
#[cfg(feature = "cirislens_service_token_revocation")]
pub(super) mod tests;
