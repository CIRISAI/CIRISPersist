//! v54.0.0 (CIRISPersist#1017) — **I578: persist's public async doors stay
//! under `clippy::large_futures`' 16 KiB threshold.** CIRISEdge, gating
//! v53.1.8, found two futures over it at its own call sites: its inbound
//! dispatch awaiting the consent gate (~19 KB) and
//! `trust_root::resolve_serve_tier` (~29 KB). Every caller would otherwise
//! box them. The cause was the fold wrapper (`observe::fold`, #1014): each
//! nested fold kept its whole inner future inline, so serve tier →
//! trust_root_valid → owner_granted_scope stacked. `observe::fold` now boxes
//! the future it wraps, and the doors are measured here with
//! `std::mem::size_of_val` on the un-polled future, the size the caller's
//! state machine embeds. The lint itself runs in CI over the lib
//! (`-D clippy::large_futures`), which covers every await INSIDE persist; this
//! test covers the futures persist hands OUT, which the lint cannot see.

/// `clippy::large_futures`' default `future-size-threshold`, the one Edge hit.
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
#[cfg(feature = "sqlite")]
pub(crate) const LARGE_FUTURE_BYTES: usize = 16 * 1024;
