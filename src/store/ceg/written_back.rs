//! **A statement whose id is held and whose text is damaged is no new arrival** (`design/ceg-store/step2/ERASE.md`, section 6). It passed the door once. So when
//! somebody offers it again its text is written back first, and then the door judges it as any that is held whole. Else a row that is itself to go could
//! not be mended: the door refuses it for the act that wants it gone, so its content would lie in the file for good and the act would never end.
//!
//! Nobody is given anything by it: what withholds a row goes by the row's id and by its digests, and stands as before.
use super::held::{New, Statements};
use super::{CegBackend, Failed};
use crate::ask::admit::{ids_of, voice_reading, VoiceReading};
use crate::federation::edition2::{door::MAX_STATEMENT_BYTES, receipts};
use crate::federation::Error;
use ceg_store::store::Text;
use ceg_store::types::Id;
use ceg_store::Error as StoreError;

impl CegBackend {
    /// Write the text of this offered statement back, if it is held here and damaged. Whether it was.
    ///
    /// **Its id does not say that the signature is the one that was held**, for that is not in the hash, and what proves a statement is remembered by
    /// the id. So the signature is proven here, on the offered bytes, with what is held now; without that the door alone has to judge it. Of the
    /// offered bytes only what is signed is written, and the signature: receipts that came with them are for the door to take in. Those that were merged
    /// before are kept beside the statement and are served with it again.
    pub(crate) async fn write_back(&self, offered: &[u8]) -> Result<bool, Error> {
        if offered.len() > MAX_STATEMENT_BYTES {
            return Ok(false);
        }
        let Ok((statement, row)) = ids_of(offered) else {
            return Ok(false);
        };
        let damaged =
            move |s: Statements| Ok::<_, Failed<Error>>(s.is_only_damaged(&statement, &row.0)?);
        if !self.statements("write_back", damaged).await? {
            return Ok(false);
        }
        let Some(bytes) = receipts::leaf_of(offered) else {
            return Ok(false);
        };
        if !matches!(voice_reading(self, &bytes).await?, VoiceReading::Proven) {
            return Ok(false);
        }
        self.statements("write_back", move |s| {
            let mut lock = s.lock();
            // somebody may have mended or erased it since
            if !s.is_only_damaged(&statement, &row.0)? {
                return Ok(false);
            }
            let (row, bytes) = (row.0, &bytes[..]);
            s.put(
                &mut lock,
                &[New {
                    statement,
                    row,
                    bytes,
                }],
            )?;
            tracing::info!(statement = %hex::encode(statement), "ceg: a damaged statement was offered again, and its text is written back");
            Ok(true)
        })
        .await
    }
}

impl Statements<'_> {
    /// This statement of this row is held, it was not erased, and no copy of it can be read.
    fn is_only_damaged(&self, statement: &Id, row: &Id) -> Result<bool, StoreError> {
        let Some(held) = self.store.held(statement)? else {
            return Ok(false);
        };
        if held.erased || held.row != *row {
            return Ok(false);
        }
        let voice = self.store.statement(statement)?;
        Ok(voice.is_some_and(|v| matches!(v.text, Text::Damaged)))
    }
}
