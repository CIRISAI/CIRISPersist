//! **A person's devices, with the rows of the list the reading left out.**
//!
//! [`devices_of`] answers with the devices the rows held can name: a row of the
//! list whose past is not all held is left out by itself, so a device whose add
//! is not held yet cannot hold the list up. [`devices_of_read`] gives the same
//! devices and says what was left out, so a reader that reports waiting rows
//! can name them and one that signs can ask the one question it needs:
//! [`gap_adding`], is the row that adds MY key among them.

use super::{
    devices_of_in, fam, person_keys_read_in, text_member, AskError, Device, LeftOutRow,
    P_OCCURRENCE,
};
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::Key;

/// The devices of an identity and the rows of its list the reading left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicesRead {
    /// As [`devices_of`].
    pub devices: Vec<Device>,
    /// The rows of the list left out because their past is not all held.
    pub left_out: Vec<LeftOutRow>,
}

impl DevicesRead {
    /// The rows the left-out rows wait on, without repeats.
    #[must_use]
    pub fn lacks(&self) -> Vec<RowId> {
        let mut out: Vec<RowId> = Vec::new();
        for l in &self.left_out {
            for r in &l.lacks {
                if !out.contains(r) {
                    out.push(*r);
                }
            }
        }
        out
    }
}

/// [`devices_of`], with what the reading left out.
///
/// # Errors
/// As [`devices_of`].
pub async fn devices_of_read<D>(
    dir: &D,
    identity: &Key,
    history: bool,
) -> Result<DevicesRead, AskError>
where
    D: FederationDirectory + ?Sized,
{
    devices_of_read_in(dir, identity, history, None).await
}

/// [`devices_of_read`] of a voice in the room `room` ([`super::person_keys_in`]).
///
/// # Errors
/// As [`devices_of`].
pub(crate) async fn devices_of_read_in<D>(
    dir: &D,
    identity: &Key,
    history: bool,
    room: Option<&str>,
) -> Result<DevicesRead, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let everyone = crate::ask::seats::Reader::Everyone;
    let devices = devices_of_in(dir, identity, room, history, everyone).await?;
    let left_out = person_keys_read_in(dir, identity, room).await?.left_out;
    Ok(DevicesRead { devices, left_out })
}

/// The rows `own` waits on, where a row left out of `identity`'s list adds the
/// key `own` (an `identity:occurrence` naming it); empty where none does. Only
/// this one gap matters to a key that signs: another device's missing add holds
/// nothing up.
///
/// # Errors
/// A row read failure.
pub async fn gap_adding<D>(
    dir: &D,
    read: &DevicesRead,
    identity: &Key,
    own: &Key,
) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out: Vec<RowId> = Vec::new();
    for l in &read.left_out {
        let Loaded::Row(r) = rows::load_row(dir, &l.row).await? else {
            continue;
        };
        if fam(&r, P_OCCURRENCE)
            && text_member(&r, "identity_key_id").as_deref() == Some(identity.as_str())
            && text_member(&r, "occurrence_key_id").as_deref() == Some(own.as_str())
        {
            out.extend(l.lacks.iter().copied());
            if l.lacks.is_empty() {
                out.push(l.row);
            }
        }
    }
    Ok(out)
}
