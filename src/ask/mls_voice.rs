//! v63.2.0 -- **who an `mls:*` row's signer speaks for** (CC 5.1, *The
//! handshake as rows*): a person's roster key speaks for that person, an
//! agent key for itself, a room key for its voice. The party is read as the
//! Kernel's `seat::statement_voice_at` reads it over the row's OWN causal
//! past, never at a later head. A roster key's row names the head of its
//! self's key roster that seats it under `refs.also.voice`; that head is what
//! puts the seat in the row's past. A row that names none has no seat in its
//! past, so a key that signs as an identity it is not read to speak for
//! speaks for no party at that row, and the row is refused. An agent key
//! names no head and speaks for itself.

use crate::ask::mls::MlsError;
use crate::ask::party::statement_voice_at;
use crate::ask::rows::{self, Loaded};
use crate::ask::seats::AskError;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::seat::StatementVoice;
use crate::present::mls::{is_family, P_COMMIT, P_KEY_PACKAGE, P_LEAF_VOUCH, P_WELCOME};
use crate::present::Key;

/// What the signer of an `mls:*` row speaks for at that row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlsRowVoice {
    /// The signer speaks for this party: the person whose roster seats the
    /// key, the agent itself, or a room key's voice. The row is admitted.
    SpeaksFor(Key),
    /// The signer speaks for no party at this row. The row is refused, and a
    /// vouch it makes is read as not in force. `why` is the Kernel's answer
    /// (`kid_not_of_iss`, `seated_key_signs_as_itself`, `own_row`,
    /// `no_voice`).
    NoParty {
        /// The Kernel's name for the answer.
        why: &'static str,
    },
}

impl MlsRowVoice {
    /// The party the row's signer speaks for, if any.
    #[must_use]
    pub fn party(&self) -> Option<&Key> {
        match self {
            MlsRowVoice::SpeaksFor(p) => Some(p),
            MlsRowVoice::NoParty { .. } => None,
        }
    }

    /// Whether the row is admitted: its signer speaks for a party.
    #[must_use]
    pub fn admitted(&self) -> bool {
        self.party().is_some()
    }
}

/// **What the signer of the held `mls:*` row `row` speaks for at that row**
/// (the Kernel's `seat::statement_voice_at`, over the row's own causal past,
/// the row included). `mls:commit`, `mls:key_package`, `mls:welcome` and
/// `mls:leaf_vouch` rows only.
///
/// # Errors
/// [`MlsError::Waiting`] where `row`, or a row its past names, is not held;
/// [`MlsError::NotRow`] for a row that is not one of the four `mls:*`
/// families; [`MlsError`] for a failed read.
pub async fn row_voice<D>(dir: &D, row: &RowId) -> Result<MlsRowVoice, MlsError>
where
    D: FederationDirectory + ?Sized,
{
    let r = match rows::load_row(dir, row).await? {
        Loaded::Row(r) => r,
        Loaded::Absent | Loaded::NotPresentable { .. } => return Err(MlsError::Waiting(*row)),
        _ => return Err(MlsError::NotRow("the row is not presentable as one row")),
    };
    if ![P_COMMIT, P_KEY_PACKAGE, P_WELCOME, P_LEAF_VOUCH]
        .iter()
        .any(|p| is_family(&r, p))
    {
        return Err(MlsError::NotRow("the row is not an mls:* row"));
    }
    let Some(v) = r.voices.first() else {
        return Ok(MlsRowVoice::NoParty { why: "no_voice" });
    };
    match statement_voice_at(dir, row, &v.key, &v.iss, false).await {
        Ok(StatementVoice::SpeaksFor(p)) => Ok(MlsRowVoice::SpeaksFor(p)),
        Ok(other) => Ok(MlsRowVoice::NoParty {
            why: other.as_str(),
        }),
        Err(AskError::Waiting { lacks, .. }) => {
            Err(MlsError::Waiting(lacks.first().copied().unwrap_or(*row)))
        }
        // a row the seat lane did not conclude speaks for no one
        Err(AskError::Undecided { .. } | AskError::UndecidedAt { .. }) => {
            Ok(MlsRowVoice::NoParty { why: "no_voice" })
        }
        Err(e) => Err(MlsError::Ask(e)),
    }
}
