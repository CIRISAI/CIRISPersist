//! v62: type shim. The replication scoring was deleted; the verdict type kept methods name remains.

/// Why [`may_receive`] answered as it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The row originates on the recipient (it signed it).
    Origin,
    /// The row refers to the recipient (attested, a subject, or the grant's
    /// `for_key_id`) — remote administration works (CC 6.1.5.3).
    RefersTo,
    /// The commons or a public group.
    Public,
    /// The recipient is in the row's cohort audience.
    Cohort,
    /// None of the above.
    NotInAudience,
    /// The row's placement could not be read (a split-brain target).
    Malformed,
}

/// The verdict of [`may_receive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The recipient may receive the row.
    Yes(Reason),
    /// It may not.
    No(Reason),
}
