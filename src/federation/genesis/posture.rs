//! v31.0.0 (CIRISPersist#648) — **the pre-genesis state, named.**
//!
//! 31.0.0 is the binary that RUNS the ceremony that produces the trust root it
//! will later be baked with. It therefore has to boot without one. Before this
//! cut the only seedless constructor was `with_signer_no_genesis_seed`, fenced
//! behind the `test-genesis-seam` cargo feature and absent from every release
//! build, so "a node that has not yet had its genesis ceremony" was a state the
//! substrate could reach only in a test binary.
//!
//! Making that state reachable is the easy half. The dangerous half is the one
//! this module exists for:
//!
//! # A node with no trust root must not become a node that checks nothing
//!
//! Absence of a root is not absence of a rule. The failure mode is specific and
//! it has bitten this substrate before (CIRISPersist#632, the duty-holder
//! resolver): a gate re-derives an authority set, the set comes back EMPTY
//! because nothing was ever seeded, and the emptiness is read as *nothing to
//! check* rather than *nothing to check WITH*. A strict majority of an empty
//! roster is zero, and zero-of-zero is trivially met.
//!
//! So the pre-genesis state is not a relaxation. It is a state in which every
//! gate that resolves authority to the constitutional root returns
//! [`Error::NoConstitutionalRootYet`](crate::federation::Error::NoConstitutionalRootYet)
//! — a typed refusal naming the operation and the missing leg, never a silent
//! pass. [`require_constitutional_root`] is the single chokepoint those gates
//! call, and [`ROOT_REQUIRING_GATES`] is the enumeration a witness iterates, so
//! "which gates fail closed" is a list in the crate rather than a claim in a
//! commit message.
//!
//! # Persist reports; it does not decide who may run
//!
//! The operator's rule is per-MODE, not per-node: **node mode** (no agent —
//! "brainless") boots without a valid trust root and shows a warning banner;
//! **agent mode** must not, and that refusal is enforced in CIRISServer. Persist
//! owns neither mode and this cut deliberately introduces no `node_mode` /
//! `agent_mode` concept here. What persist owes the layer above is an accurate,
//! fail-closed answer to *"does this node hold a constitutional trust root, and
//! if not, which leg is missing"* — [`GenesisPosture`], reachable from
//! [`Engine::genesis_posture`](crate::Engine::genesis_posture) and folded into
//! the operator read surface as
//! [`NodeState::genesis`](crate::federation::node_state::NodeState::genesis),
//! with [`GenesisPosture::banner`] carrying the line a node-mode host renders.
//!
//! # Absent is not the same as divergent, and only one of them is survivable
//!
//! [`GenesisFault`] splits what a single `Err(String)` used to fuse:
//!
//! - [`GenesisFault::Absent`] — the constitutional rows are simply NOT THERE.
//!   That is a node before its ceremony. Boot proceeds; the gates refuse.
//! - [`GenesisFault::Divergent`] — a constitutional row IS there and is WRONG:
//!   a squatted holder `key_id` carrying a different pubkey, a family whose
//!   entrenched protocol or founder seats were mutated, a canonical that lost
//!   its role. That is tampering with an established root, and boot still
//!   REFUSES it. Trust roots co-exist — a new ceremony ADDS one — but nothing
//!   here may become a path to MUTATING one that already stands.
//! - [`GenesisFault::Unreadable`] — the backend could not be asked. Not
//!   entrenched, because a question that could not be answered is not a yes.

use super::super::{Error, FederationDirectory};
use serde::{Deserialize, Serialize};

/// v31.0.0 (CIRISPersist#648) — WHICH leg of the constitutional root a fault
/// is about. v62.0.0: the root is the `ceg-genesis-bundle/2` in force, so two
/// legs, in the order they are judged: its holders (the roster, with the
/// charter that is its threshold), then its seats. The bundle/1 legs
/// `family`, `delegation` and `community` are gone: the bundle carries its
/// charter, and nothing else is seeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenesisLeg {
    /// The accord's roster: the holders of the genesis bundle in force (CC
    /// 2.6.1.11), each at its placed key, with the bundle's charter.
    Anchor,
    /// The canonical serve nodes: the seats (`serve_nodes`) of the bundle in
    /// force (ruling C). Reported, but deliberately **not** required by
    /// [`require_constitutional_root`].
    Canonical,
}

impl GenesisLeg {
    /// The stable program token — identical to the serde token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anchor => "anchor",
            Self::Canonical => "canonical",
        }
    }

    /// Every leg, in judging order — the closed set.
    pub const ALL: &'static [Self] = &[Self::Anchor, Self::Canonical];
}

impl std::fmt::Display for GenesisLeg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// v31.0.0 (CIRISPersist#648) — a constitutional-seed fault, classified by
/// whether the node can survive it.
///
/// The classification IS the security content. `Absent` and `Divergent` were
/// one `Err(String)` before this cut, which is why the seed had to be
/// unconditional: with no way to tell "never seeded" from "seeded and then
/// tampered with", the only safe response to either was to refuse to boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisFault {
    /// **Not installed.** A node before its genesis ceremony. Boot proceeds;
    /// every gate in [`ROOT_REQUIRING_GATES`] refuses.
    Absent {
        /// Which leg is missing.
        leg: GenesisLeg,
        /// The specific finding, for an operator.
        detail: String,
    },
    /// **Installed and WRONG.** A pinned holder `key_id` present with a
    /// different pubkey (anchor squatting), a family whose entrenchment or
    /// founder seats were mutated, a canonical stripped of its role. Boot
    /// REFUSES: this is not a node awaiting a ceremony, it is a node whose
    /// established root has been altered underneath it.
    Divergent {
        /// Which leg diverged.
        leg: GenesisLeg,
        /// The specific finding, for an operator.
        detail: String,
    },
    /// **The backend could not be asked.** Reported honestly rather than
    /// guessed — an unanswered question is not a yes, so this is never
    /// [`GenesisPosture::Entrenched`].
    Unreadable {
        /// Which leg could not be read.
        leg: GenesisLeg,
        /// The underlying backend complaint.
        detail: String,
    },
}

impl GenesisFault {
    /// Which leg this fault is about.
    #[must_use]
    pub const fn leg(&self) -> GenesisLeg {
        match self {
            Self::Absent { leg, .. }
            | Self::Divergent { leg, .. }
            | Self::Unreadable { leg, .. } => *leg,
        }
    }

    /// The stable program token for the CLASS of fault.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Absent { .. } => "absent",
            Self::Divergent { .. } => "divergent",
            Self::Unreadable { .. } => "unreadable",
        }
    }

    /// The finding text.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            Self::Absent { detail, .. }
            | Self::Divergent { detail, .. }
            | Self::Unreadable { detail, .. } => detail,
        }
    }

    /// Build an [`Self::Absent`]: a leg that is simply not installed.
    pub(crate) fn absent(leg: GenesisLeg, detail: impl Into<String>) -> Self {
        Self::Absent {
            leg,
            detail: detail.into(),
        }
    }

    /// Build a [`Self::Divergent`].
    pub(crate) fn divergent(leg: GenesisLeg, detail: impl Into<String>) -> Self {
        Self::Divergent {
            leg,
            detail: detail.into(),
        }
    }

    /// Build an [`Self::Unreadable`].
    pub(crate) fn unreadable(leg: GenesisLeg, detail: impl Into<String>) -> Self {
        Self::Unreadable {
            leg,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for GenesisFault {
    /// Renders `<class>(<leg>): <detail>` — the `detail` half is byte-identical
    /// to the pre-#648 `Err(String)` these replaced, so an operator grepping old
    /// logs still finds the same sentence.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}({}): {}",
            self.as_str(),
            self.leg().as_str(),
            self.detail()
        )
    }
}

impl std::error::Error for GenesisFault {}

/// v31.0.0 (CIRISPersist#648) — **does this node hold a constitutional trust
/// root, and if not, which leg is missing?**
///
/// A gauge for the layer above (CIRISServer renders the node-mode banner from
/// [`Self::banner`] and gates agent mode on [`Self::entrenched`]), and a gate
/// only through [`require_constitutional_root`], which consults the seat legs
/// rather than this whole value — see [`GenesisLeg::Canonical`] for why those
/// differ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GenesisPosture {
    /// Anchor, family and canonical all installed and non-divergent. The
    /// pre-#648 steady state.
    ///
    /// # v31.1.0 (CIRISPersist#665 review) — what this asserts about the
    /// DELEGATION plane got STRONGER
    ///
    /// Consumers gate on [`Self::entrenched`] (CIRISServer gates agent mode on
    /// it, CIRISAI/CIRISServer#398), so it is worth being exact about what
    /// changed underneath them. **The direction of the gate is unchanged — this
    /// arm is still the only green one — but what a node must be for it to hold
    /// has narrowed.**
    ///
    /// Until this cut, a booted node reached `Entrenched` when each delegation
    /// row's `original_content_hash` matched the baked artifact's. That digest
    /// covers the ENVELOPE alone, and the ceremony's signature covers the
    /// envelope and nothing else — so the columns AROUND it were unchecked by
    /// anything on the boot path. A row whose `scrub_signature_classical`, PQC
    /// half, or `additional_scrubs` quorum set had been rewritten beneath
    /// persist read as current and the node reported `Entrenched` while holding
    /// a `genesis-charter` that
    /// [`family_quorum_over`](crate::federation::trust_root) could no longer
    /// count to threshold — the trust root silently below quorum, the banner
    /// green.
    ///
    /// Both the SEED and the READ path now compare the stored row to the baked
    /// artifact WHOLE. The seed restores the compiled-in bytes when only the
    /// unsigned material around a byte-identical signed envelope has been
    /// altered; `verify_delegation_plane_seeded` (deleted, v62.0.0)
    /// — which is what every LIVE query answers from, since
    /// [`genesis_posture`](super::posture::genesis_posture) never calls the
    /// seed — reports divergence when it has not been. Asking only on the seed
    /// path would have closed this on the boot SEQUENCE and left it open on
    /// every query after it, which matters precisely because the threat model
    /// here is a writer with raw corpus access, who does not wait for a
    /// restart.
    ///
    /// So `Entrenched` now additionally asserts: **every baked delegation row is
    /// byte-whole against the artifact this binary carries, co-signatures
    /// included** — as a property of the predicate, not of a boot that happened
    /// earlier.
    ///
    /// # …and WIDENED, in one direction
    ///
    /// The same cut stopped requiring byte-equality with the compiled-in
    /// artifact as the definition of soundness. A node whose delegation plane
    /// carries a **verified accord-holder statement newer than this binary's
    /// bundle** — it ran a re-ceremony, or replicated from a peer that did — is
    /// now `Entrenched` rather than `Divergent`. It previously could not boot at
    /// all, which made the trust root unable to recognise its own successor.
    ///
    /// Net for a consumer: `Entrenched` means *byte-whole against a real root of
    /// at least the compiled-in vintage*. Everything that refused to serve
    /// before still refuses — squats, renamed rows, forged holder claims,
    /// corrupted signatures, and now rollback to an older root as well.
    Entrenched,
    /// **PRE-GENESIS** — a leg is simply not installed. The node runs, reports,
    /// and can host its own genesis ceremony; every root-requiring gate
    /// refuses.
    PreGenesis {
        /// The first leg that is missing.
        leg: GenesisLeg,
        /// The specific finding.
        detail: String,
    },
    /// **TAMPERED** — a constitutional row is present and wrong. Never produced
    /// by a booted Engine (boot refuses on this arm); reachable from
    /// [`genesis_posture`] against a directory an operator is inspecting.
    Divergent {
        /// The leg that diverged.
        leg: GenesisLeg,
        /// The specific finding.
        detail: String,
    },
    /// The backend could not answer. Not entrenched.
    Unreadable {
        /// The leg that could not be read.
        leg: GenesisLeg,
        /// The backend complaint.
        detail: String,
    },
}

impl From<GenesisFault> for GenesisPosture {
    fn from(f: GenesisFault) -> Self {
        match f {
            GenesisFault::Absent { leg, detail } => Self::PreGenesis { leg, detail },
            GenesisFault::Divergent { leg, detail } => Self::Divergent { leg, detail },
            GenesisFault::Unreadable { leg, detail } => Self::Unreadable { leg, detail },
        }
    }
}

impl GenesisPosture {
    /// The stable program token — identical to the serde `state` tag.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Entrenched => "entrenched",
            Self::PreGenesis { .. } => "pre_genesis",
            Self::Divergent { .. } => "divergent",
            Self::Unreadable { .. } => "unreadable",
        }
    }

    /// Is the constitutional seed fully installed and sound?
    ///
    /// **True on exactly one arm.** `Unreadable` is false for the same reason
    /// [`StateBand::Unknown`](crate::federation::node_state::StateBand::Unknown)
    /// is not green: most failure modes on this plane are silent, and "no bad
    /// news" rendered as good news is how an unrooted node looks healthy right
    /// up until it does not.
    #[must_use]
    pub const fn entrenched(&self) -> bool {
        matches!(self, Self::Entrenched)
    }

    /// Which leg, when there is a fault.
    #[must_use]
    pub const fn leg(&self) -> Option<GenesisLeg> {
        match self {
            Self::Entrenched => None,
            Self::PreGenesis { leg, .. }
            | Self::Divergent { leg, .. }
            | Self::Unreadable { leg, .. } => Some(*leg),
        }
    }

    /// **The node-mode warning banner**, or `None` when the root is entrenched.
    ///
    /// Persist supplies the sentence; the host decides whether to render it and
    /// whether the mode it is running may run at all. That split is deliberate:
    /// the agent-mode refusal is CIRISServer's and this crate has no notion of
    /// which mode it is in.
    #[must_use]
    pub fn banner(&self) -> Option<String> {
        match self {
            Self::Entrenched => None,
            Self::PreGenesis { leg, detail, .. } => Some(format!(
                "PRE-GENESIS: this node holds no constitutional trust root \
                 ({leg} leg: {detail}). It can host a genesis ceremony; until one \
                 completes, every operation that resolves authority to the accord \
                 root is refused. Do not run an agent against this node."
            )),
            Self::Divergent { leg, detail } => Some(format!(
                "CONSTITUTIONAL DIVERGENCE: this node's {leg} leg is present and \
                 WRONG ({detail}). This is not a node awaiting a ceremony — an \
                 established root has been altered. Do not serve."
            )),
            Self::Unreadable { leg, detail } => Some(format!(
                "TRUST ROOT UNREADABLE: this node cannot determine whether it holds \
                 a constitutional trust root ({leg} leg: {detail}). Treated as \
                 unrooted — every root-requiring operation is refused."
            )),
        }
    }
}

/// v62.0.0 (slice C1) — the genesis in force, read for the posture: Verify's
/// reader over the held `ceg-genesis-bundle/2` voices and the rows they name
/// (`edition2::genesis::genesis_in_force`). Every leg below is read from it.
async fn bundle_in_force<D>(
    dir: &D,
) -> Result<crate::federation::edition2::genesis::GenesisInForce, GenesisFault>
where
    D: FederationDirectory + ?Sized,
{
    crate::federation::edition2::genesis::genesis_in_force(dir)
        .await
        .map_err(|e| GenesisFault::unreadable(GenesisLeg::Anchor, e.to_string()))
}

/// The roster leg of a genesis in force: a holder every tip seats.
fn roster_leg(
    g: &crate::federation::edition2::genesis::GenesisInForce,
) -> Result<(), GenesisFault> {
    if g.held == 0 {
        return Err(GenesisFault::absent(
            GenesisLeg::Anchor,
            "no `ceg-genesis-bundle/2` is held: a node before its genesis (CC 2.6.1.11)",
        ));
    }
    // The door stores only bundles Verify reads Valid, and the reader is
    // pure: a held bundle that no longer reads Valid was altered under the
    // node (a voice or a named row changed or removed).
    if g.held > g.valid.len() {
        return Err(GenesisFault::divergent(
            GenesisLeg::Anchor,
            format!(
                "{} of the {} held genesis bundles no longer read Valid: a voice or a named                  row was altered or removed",
                g.held - g.valid.len(),
                g.held
            ),
        ));
    }
    if g.common.is_none() {
        return Err(GenesisFault::absent(
            GenesisLeg::Anchor,
            "a fork of the genesis (two Valid first bundles): a reader roots on neither              (CC 2.6.1.11)",
        ));
    }
    if crate::federation::edition2::trust_root_group::holders_in_force(g).is_empty() {
        return Err(GenesisFault::absent(
            GenesisLeg::Anchor,
            "the tips of the genesis in force share no holder under one key (CC 2.6.1.11)",
        ));
    }
    Ok(())
}

/// v31.0.0 (CIRISPersist#648) — **the read-time posture**, re-derived from the
/// directory on every call rather than remembered from boot.
///
/// Recomputed rather than cached because the transition this issue exists for
/// happens WHILE the process runs: an operator boots pre-genesis, the genesis
/// bundle arrives at the import door, and the node is rooted without a
/// restart.
///
/// v62.0.0 (slice C1): read from the `ceg-genesis-bundle/2` in force alone.
/// The roster leg ([`accord_roster_seated`]), then the canonical leg: a seat
/// (`serve_nodes`) every tip lists alike (ruling C). The bundle carries the
/// charter, so there is no separate family, delegation or community leg.
pub async fn genesis_posture<D>(dir: &D) -> GenesisPosture
where
    D: FederationDirectory + ?Sized,
{
    let g = match bundle_in_force(dir).await {
        Ok(g) => g,
        Err(f) => return f.into(),
    };
    if let Err(f) = roster_leg(&g) {
        return f.into();
    }
    if g.seats().is_empty() {
        return GenesisFault::absent(
            GenesisLeg::Canonical,
            "the genesis in force seats no serve node every tip lists alike (ruling C)",
        )
        .into();
    }
    GenesisPosture::Entrenched
}
