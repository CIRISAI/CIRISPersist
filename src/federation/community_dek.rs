//! v62: type shim. The community DEK epoch logic was deleted (epochs are minted by devices now).

/// What the seat door reports.
pub mod orchestrate {
    use serde::Serialize;

    /// v61.4.0 — what [`Engine::seat_community_member`](crate::Engine::seat_community_member)
    /// did: the seat, and the epoch-axis rows it emitted (`None` when none
    /// were owed).
    #[derive(Debug, Clone, PartialEq, serde::Serialize)]
    pub struct SeatOutcome {
        /// The seat.
        pub seat: SeatReport,
        /// The emission, when rows were owed.
        pub emission: Option<crate::federation::key_grant::KeyGrantEmission>,
    }

    /// v61.4.0 (CC C559, DERIVED, pending text) — what one
    /// [`seat_community_member`] did in one room.
    #[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
    pub struct SeatReport {
        /// The room.
        pub community_key_id: String,
        /// This node's minter key (its own counter is the only one touched).
        pub minter_key_id: String,
        /// Why nothing was done, when nothing was: `not_a_member` (the
        /// member is not on the room's authorized roster now) or
        /// `not_a_minter` (this node has minted no epoch in the room; its
        /// first seal mints one).
        pub skipped: Option<&'static str>,
        /// This node's current epoch after the seat.
        pub epoch: Option<u64>,
        /// The seat minted `epoch` (a rotation was due). Never true when
        /// nothing was due.
        pub minted: bool,
        /// This node's newest epoch BEFORE the seat, when the seat rotated
        /// past it.
        pub rotated_from: Option<u64>,
        /// Every occurrence this call wrote a grant for at `epoch`.
        pub granted: Vec<String>,
        /// The newcomer's own occurrences among `granted`.
        pub newcomer_granted: Vec<String>,
        /// Occurrences excluded fail-secure (no usable content-KEM keys):
        /// no grant, never a plaintext fallback.
        pub excluded: Vec<String>,
        /// Other minters' newest epochs this node knows in the room (by a
        /// grant to this node): REPORTED, never touched. Each minter seats
        /// the newcomer into its own epoch.
        pub minted_elsewhere: Vec<(String, u64)>,
        /// The epoch's `key_grant:epoch:v1` rows are owed (a grant was
        /// written, the DEK minted, or the set is dirty per the V146 ledger).
        pub emit: bool,
    }
}
