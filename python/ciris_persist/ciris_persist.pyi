"""Type stubs for the Rust-built ``ciris_persist`` extension module.

Mission alignment (PLATFORM_ARCHITECTURE.md §3.5): mypy / pyright
support is part of the Phase 1 surface — the lens FastAPI codebase
already runs strict type checking, and these stubs keep ciris-persist
inside that envelope.

**This stub is READ.** Since CIRISPersist#581 the wheel ships a PEP 561
``py.typed`` marker, so a checker no longer skips the package and infers
``Any``: it believes what is written here. An omitted method is reported to
a consumer as *not existing*, for API that works. ``scripts/pyi_surface.py
check`` fails the build if any PyO3-exported symbol is missing
(CIRISPersist#595).

**Complete is not correct.** Parameter names, arity, defaults and types are
DERIVED from ``src/ffi/``: authoritative for the FFI boundary, because PyO3
generates the conversion from exactly those Rust types. What is *not*
verified is meaning — ``-> str`` is true and says nothing about the JSON
schema inside the string. Entries marked ``(derived)`` carry that weaker
claim; hand-written entries carry more.

The taxonomy
------------
Members are grouped by **what different kind of wrong happens if you vary
them** (CIRISConstitution#83), not by name shape. Four groups are BINDING;
the rest are descriptive.

====================  ========  ==================================================
group                 force     varying one of these...
====================  ========  ==================================================
``structural``        BINDING   breaks the process, the handle, or dispatch
``deontic``           BINDING   changes what the mesh permits — a security finding
``testimonial``       BINDING   makes the record unable to prove what happened
``axiomatic``         BINDING   changes the premise two repos cross-check
``ontological``       descr.    changes who this node / key / identity IS
``nomological``       descr.    changes the model every other symbol reasons under
``epistemic``         descr.    changes how uncertainty is held — bands, absence
``empirical``         descr.    makes a checkable, re-derivable world-fact wrong
``axiotic``           descr.    re-ranks outcomes without newly permitting an act
``procedural``        descr.    changes orchestration — when and by whom
``pragmatic``         descr.    changes register or address, not content
====================  ========  ==================================================

The pin is ``scripts/ffi_taxonomy.tsv``, one reviewed row per symbol, so a
reclassification is a visible one-line diff rather than an edit nobody sees.

**One hazard the ``deontic`` group exists to make loud**: the ``*_json``
adjudicators return a JSON string on BOTH arms, so the refusal
``'{"eligible": false}'`` is TRUTHY.
``if engine.resolve_transit_eligibility_json(...)`` permits exactly what the
method refused. Parse the string; never truth-test it.
"""

from typing import Any, Callable, TypedDict

__version__: str
SUPPORTED_SCHEMA_VERSIONS: list[str]

class LensQueryError(Exception):
    """v0.5.3+ (CIRISPersist#27) — typed exception raised when a Rust
    panic crosses the FFI boundary. Subclasses ``Exception`` (not
    ``BaseException``) so uvicorn's ``try: except Exception:`` catches
    it as a normal 500. The original panic message is preserved as
    ``"rust_panic: <message>"`` in the exception's str form.
    """

class PersistError(Exception):
    """v1.0.0-scaffold (CIRISPersist#194) — base of the typed
    retry-policy hierarchy. A consumer's HTTP layer dispatches its
    retry / status-code policy off the subclass, not off a string."""

class NotFound(PersistError):
    """The addressed row does not exist. Terminal — do not retry."""

class Conflict(PersistError):
    """A uniqueness, FK, or optimistic-concurrency constraint refused
    the write. Terminal for the same payload; the caller re-reads."""

class Transient(PersistError):
    """A backend / IO condition that may clear on its own. Retryable."""

class Permanent(PersistError):
    """The operation cannot succeed as issued. Never retry."""

class EngineConfigMismatch(PersistError):
    """v1.6.8 (CIRISPersist#75-78) — ``Engine(...)`` was constructed a
    second time in this process with a DIFFERENT config. The
    process-singleton is already built; there is no second runtime."""

class EngineClosed(PersistError):
    """v1.6.8 (CIRISPersist#77) — a method was called after
    :meth:`Engine.close`. Every handle shares the closed flag."""

class EngineUsedAcrossFork(PersistError):
    """v1.6.8 (CIRISPersist#78) — the engine was constructed before a
    ``fork()`` and used in the child. A tokio runtime does not survive
    a fork; construct ``Engine`` after all forking is done."""

class PoolExhausted(RuntimeError):
    """v59.1.2 — no pooled Postgres connection was freed within the pool's
    wait timeout (30 s by default). Before v59.1.2 the checkout waited
    forever. A ``RuntimeError`` subclass, so ``except RuntimeError`` still
    catches it. The message leads with the kind (``federation_pool_exhausted``
    / ``store_pool_exhausted`` / ``audit_pool_exhausted`` /
    ``secrets_pool_exhausted``)."""

class Waiting(ValueError):
    """v62.0.0 (CC 2.7) — a federation refusal that says WAIT: a row this
    one depends on (a signer's key record, a row it names, a roster's
    protocol, a delegation edge) is not held on this node yet. Nothing was
    stored, and the SAME row re-offered after that lands can be admitted:
    park it and re-offer, do not drop it. A ``ValueError`` subclass (every
    wait arm raised ``ValueError`` before v62), so ``except ValueError``
    still catches it; catch ``Waiting`` first to tell a wait from a terminal
    refusal. The message still leads with the kind token. Attributes:
    ``kind`` (the token, e.g. ``federation_attester_key_unknown``,
    ``federation_link_not_held``) and ``retryable`` (always ``True``)."""

    kind: str
    retryable: bool

class NodeIdentityRequired(PersistError):
    """v57.0.0 (CIRISPersist#988) — an act that must record a
    ``hard_case:{kind}`` row (an erasure, a peer removal) was refused before
    it changed anything: this node has no declared node key, or does not
    hold the one it declared. The row's attester is the node key (CC
    3.1.9.4). Kind ``federation_hard_case_attester_unavailable``; the
    message names the reason (``node_key_unset`` / ``node_key_not_held``).
    Remedy: construct the Engine with a signer and register its key
    (``register_self_federation_key``) before erasing or removing."""

class BatchSummary(TypedDict):
    """Result shape from :meth:`Engine.receive_and_persist`."""
    envelopes_processed: int
    trace_events_inserted: int
    trace_events_conflicted: int
    trace_llm_calls_inserted: int
    scrubbed_fields: int
    signatures_verified: int

#: Return shape from a scrubber callable.
#:
#: v32.0.0 (CIRISPersist#690) — two shapes are accepted, and the difference
#: decides whether a ``full_traces`` batch is storable at all:
#:
#: * ``(scrubbed, modified_count, ner_ran, model_digest)`` — the callable
#:   **states what it did**. Required for ``full_traces``.
#: * ``(scrubbed, modified_count)`` — legacy. Reported as ``ner_ran=False``
#:   with no model digest, because a count is not evidence of a named-entity
#:   pass: ``0`` means both "NER ran and found nothing" and "no NER ran".
#:   Persist will not infer the claim from a nonzero count.
#:
#: v32.3.0 (CIRISPersist#701) — the **5-tuple** adds
#: ``applied_trace_level``: the level the callable actually treated the content
#: at. Persist relabels the envelope to match, which is what makes "scrub at
#: ``detailed`` and relabel" — the remedy #690 documents — reachable from
#: Python at all. Before it, the preservation gate rejected any ``trace_level``
#: edit and the applied level was read back off the envelope, so at
#: ``full_traces`` with no model a callable's only options were to claim a pass
#: it did not run, or be refused.
#:
#: The level may only be REDUCED, never raised: raising it would claim the
#: content is more detailed than what was processed.
#:
#: A legacy callable handed a ``full_traces`` batch is refused with
#: ``ValueError("scrub_treatment_mismatch", ...)``. The remedies are to stage a
#: model and return ``ner_ran=True``, or to treat at ``detailed`` and say so via
#: the 5-tuple.
ScrubberOutcome = (
    tuple[dict[str, Any], int]
    | tuple[dict[str, Any], int, bool, str | None]
    | tuple[dict[str, Any], int, bool, str | None, str]
)
ScrubberCallable = Callable[[dict[str, Any]], ScrubberOutcome]

# --- pyi_surface: BEGIN GENERATED REGION ---


class Engine:
    """Process-singleton handle to the Rust persistence pipeline.

    v1.6.8 (CIRISPersist#75-78): the tokio runtime + connection pool
    are built **exactly once per process**. Constructing ``Engine``
    again with the same config returns a cheap handle to the
    existing engine — no second runtime. A different config raises
    :class:`EngineConfigMismatch`.

    In-process cohabitation contract (CIRIS 3.0 — agent + NodeCore +
    LensCore in one process):

    - One owner constructs ``Engine(...)`` first; adapters attach by
      constructing with the **same** config.
    - The owner calls :meth:`close` at shutdown; adapters do not.
      Use after :meth:`close` raises :class:`EngineClosed`.
    - Construct ``Engine`` **after** all forking is done — a tokio
      runtime does not survive ``fork()``. Use across a fork raises
      :class:`EngineUsedAcrossFork`.

    See ``docs/COHABITATION.md`` for the full doctrine.
    """

    # ==============================================================
    # STRUCTURAL  (BINDING)
    # Varying one of these breaks the process, the handle, or dispatch — the machine stops working.
    # ==============================================================

    def __init__(
        self,
        dsn: str,
        signing_key_id: str,
        scrubber: ScrubberCallable | None = None,
        local_key_id: str | None = None,
        local_key_path: str | None = None,
        local_pqc_key_id: str | None = None,
        local_pqc_key_path: str | None = None,
        identity_dir: str | None = None,
        keystore_alias: str | None = None,
        create_identity_if_missing: bool = False,
        replication_sweeper_enabled: bool = True,
        cache_mode: str | None = None,
        max_cache_bytes: str | None = None,
        cache_ttl_seconds: int | None = None,
        disk_pressure: Any = None,
    ) -> None:
        """Build (or attach to) the process-singleton engine.

        IDENTITY — two ways, and production wants the first.

        ``identity_dir`` + ``keystore_alias`` (CIRISPersist#616) resolve **this
        node's own** identity from its keystore, so no key material crosses the
        boundary::

            Engine(dsn, signing_key_id,
                   identity_dir="/var/lib/ciris/identity",
                   keystore_alias="ciris-agent-bootstrap")

        The classical half is opened from its sealed blob (TPM / Secure Enclave /
        StrongBox, or software-encrypted); the ML-DSA-65 half is read from
        ``<identity_dir>/ml_dsa_65.seed`` if present, and its absence is not fatal
        — no TPM does ML-DSA, and a classical-only node is refused by the
        federation-tier ingest gate, not by this constructor.

        **A missing identity is an ERROR, not a new identity.** This path uses the
        keystore's ``open_existing``, never ``open_or_create``: minting on a
        missing seed is how a node silently acquires a SECOND identity, which is
        CIRISAgent#1009 and CIRISServer#380 (71 hours between them). Pass
        ``create_identity_if_missing=True`` only from a provisioning tool that
        intends to create one; a booting node never should.

        **There are no classical-only paths (CIRISPersist#620).** A missing
        ``ml_dsa_65.seed`` is an ERROR, not a silently classical-only node, and
        there is deliberately no ``allow_classical_only`` opt-in — the state does
        not make sense in CIRIS, so it is not something a caller may request.
        ``create_identity_if_missing=True`` mints BOTH halves or fails naming
        what it could not create: "create my identity" never means "create half
        of it."

        ``local_key_id`` + ``local_key_path`` remain for tests and harnesses. They
        take a 32-byte **bare** Ed25519 seed, which a keystore-custodied node does
        not have — its plaintext seed is archived to ``ed25519.seed.migrated``
        once adopted. Passing both pairs is refused: a node has one identity.

        ``signing_key_id`` is REQUIRED — persist instantiates the scrub-signing
        key through ciris-keyring, generating it if absent and returning the
        existing one otherwise. This stub previously declared only
        ``(dsn, scrubber=None)``, which made a checker reject every correct
        construction; CIRISPersist#595.

        ``cache_mode`` is ``"proxy" | "cache" | "server"``; ``max_cache_bytes``
        takes a human string (``"10GB"``, ``"500MiB"``). Resolution order is
        kwarg > environment > mode default (CIRISPersist#148 §3).

        ``disk_pressure`` is a dict of
        ``{warn_free_bytes, crit_free_bytes, stop_free_bytes,
        host_at_risk_bytes, poll_interval, monitor_path}``. Passing one — even
        ``{}`` — ACTIVATES the monitor with its tiers on (CIRISPersist#149).

        Constructing again with the same config returns a cheap handle to the
        existing engine. A different config raises
        :class:`EngineConfigMismatch`; use after a ``fork()`` raises
        :class:`EngineUsedAcrossFork`.
        """

    def blob_storage_capsule(self) -> Any:
        """v2.11.0 (CIRISPersist#115) — the shared blob-storage substrate as a
        ``PyCapsule``.

        **Not a Python object.** The capsule is an opaque C-ABI handle whose
        only legal consumer is another CIRIS cdylib in THIS process. Passing it
        anywhere else, or holding it past :meth:`close`, is undefined behaviour
        at the C level — CIRISPersist#320 was exactly this class (a raw
        ``Arc<dyn>`` vtable whose order the compiler does not guarantee, which
        hung the process rather than erroring).

        Named ``ciris_persist::blob_storage@<version>`` (v61.2.0, CIRISPersist#1242):
        the payload is a raw Rust layout, sound only between identical
        persist builds, so the consumer unwraps it with
        ``ffi::capsule_names::checked_pointer``, which refuses another
        build's capsule before any dereference.
        """

    def close(self, force: bool = False) -> None:
        """v1.6.8 (CIRISPersist#77) — deterministic teardown.

        Flips the process-singleton's closed flag (every ``Engine``
        handle shares it) and clears the global slot so a later
        ``Engine(...)`` rebuilds. Idempotent. Only the lifecycle
        owner should call this; in-process adapters attach and
        detach but never close. After ``close()`` every method
        raises :class:`EngineClosed`.

        v1.7.0 (CIRISPersist#80): refuses with ``RuntimeError`` if
        any consumer is still registered (see
        :meth:`register_consumer`). Pass ``force=True`` to close
        regardless — for a hard process shutdown.
        """

    def executor_capsule(self) -> Any:
        """v3.13.0 (CIRISPersist#157) — the ABI-stable async-executor handle.

        **Not a Python object.** The capsule is an opaque C-ABI handle whose
        only legal consumer is another CIRIS cdylib in THIS process. Passing it
        anywhere else, or holding it past :meth:`close`, is undefined behaviour
        at the C level — CIRISPersist#320 was exactly this class (a raw
        ``Arc<dyn>`` vtable whose order the compiler does not guarantee, which
        hung the process rather than erroring).
        """

    def federation_directory_capsule(self) -> Any:
        """v2.7.0 (CIRISPersist#109) — the shared ``Arc<dyn FederationDirectory>``
        as a ``PyCapsule``, so an in-process adapter reads the SAME directory
        this engine writes rather than opening a second one.

        **Not a Python object.** The capsule is an opaque C-ABI handle whose
        only legal consumer is another CIRIS cdylib in THIS process. Passing it
        anywhere else, or holding it past :meth:`close`, is undefined behaviour
        at the C level — CIRISPersist#320 was exactly this class (a raw
        ``Arc<dyn>`` vtable whose order the compiler does not guarantee, which
        hung the process rather than erroring).

        Named ``ciris_persist::federation_directory@<version>`` (v61.2.0, CIRISPersist#1242):
        the payload is a raw Rust layout, sound only between identical
        persist builds, so the consumer unwraps it with
        ``ffi::capsule_names::checked_pointer``, which refuses another
        build's capsule before any dereference.
        """

    @property
    def is_closed(self) -> bool:
        """v1.6.8 — ``True`` once :meth:`close` has run on this
        engine (or any handle sharing its singleton cell)."""

    def outbound_queue_capsule(self) -> Any:
        """v2.7.0 (CIRISPersist#109) — the shared outbound-queue substrate as a
        ``PyCapsule``.

        **Not a Python object.** The capsule is an opaque C-ABI handle whose
        only legal consumer is another CIRIS cdylib in THIS process. Passing it
        anywhere else, or holding it past :meth:`close`, is undefined behaviour
        at the C level — CIRISPersist#320 was exactly this class (a raw
        ``Arc<dyn>`` vtable whose order the compiler does not guarantee, which
        hung the process rather than erroring).

        Named ``ciris_persist::outbound_queue@<version>`` (v61.2.0, CIRISPersist#1242):
        the payload is a raw Rust layout, sound only between identical
        persist builds, so the consumer unwraps it with
        ``ffi::capsule_names::checked_pointer``, which refuses another
        build's capsule before any dereference.
        """

    def outbound_queue_ops_capsule(self) -> Any:
        """v11.7.0 (CIRISPersist#320) — the ABI-STABLE successor to
        :meth:`outbound_queue_capsule`. Prefer this one.

        **Not a Python object.** The capsule is an opaque C-ABI handle whose
        only legal consumer is another CIRIS cdylib in THIS process. Passing it
        anywhere else, or holding it past :meth:`close`, is undefined behaviour
        at the C level — CIRISPersist#320 was exactly this class (a raw
        ``Arc<dyn>`` vtable whose order the compiler does not guarantee, which
        hung the process rather than erroring).
        """

    def register_consumer(
        self, name: str, substrates: list[str] | None = None
    ) -> None:
        """v1.7.0 (CIRISPersist#80) — register an attached consumer.

        In-process adapters call this on bring-up. ``substrates``
        declares the substrate families the consumer owns (e.g.
        ``["cirisnode"]``). Idempotent — re-registering an existing
        ``name`` updates its substrate list. While any consumer is
        registered, :meth:`close` refuses without ``force=True``.

        v1.7.4 (CIRISPersist#82) — each declared substrate name is
        validated against the known persist substrate-family set
        (``cirislens``, ``cirislens_secrets``, ``cirislens_derived``,
        ``cirisgraph``, ``cirisnode``); an unknown name raises
        ``ValueError``.

        v1.7.5 — ``name`` longer than 256 bytes raises ``ValueError``;
        registering a new consumer when the shared registry already
        holds 64 raises ``RuntimeError`` (a leak guard). Registering
        on a closed engine raises ``EngineClosed``.
        """

    def runtime_handle_capsule(self) -> Any:
        """v2.8.0 (CIRISPersist#111) — a clone of the engine's own
        ``tokio::runtime::Handle``, so a cohabiting cdylib schedules onto the
        one runtime this process has instead of building a second.

        **Not a Python object.** The capsule is an opaque C-ABI handle whose
        only legal consumer is another CIRIS cdylib in THIS process. Passing it
        anywhere else, or holding it past :meth:`close`, is undefined behaviour
        at the C level — CIRISPersist#320 was exactly this class (a raw
        ``Arc<dyn>`` vtable whose order the compiler does not guarantee, which
        hung the process rather than erroring).

        Named ``ciris_persist::runtime_handle@<version>`` (v61.2.0, CIRISPersist#1242):
        the payload is a raw Rust layout, sound only between identical
        persist builds, so the consumer unwraps it with
        ``ffi::capsule_names::checked_pointer``, which refuses another
        build's capsule before any dereference.
        """

    def signer_ops_capsule(self) -> Any:
        """v11.7.0 (CIRISPersist#320) — the **SECURITY-CRITICAL** ABI-stable
        signer capsule. This hands another cdylib the ability to SIGN AS THIS
        NODE — with the composite (ML-DSA-65 + Ed25519) signature ONLY (v62.0.5:
        the ``Sign`` and ``PqcSign`` ops, which signed with one half alone, and
        ``keyring_signer_capsule`` / ``local_signer_capsule``, which handed out
        a raw classical signer, are removed). Hand it to nothing that is not
        part of the same process's CIRIS stack.

        **Not a Python object.** The capsule is an opaque C-ABI handle whose
        only legal consumer is another CIRIS cdylib in THIS process. Passing it
        anywhere else, or holding it past :meth:`close`, is undefined behaviour
        at the C level — CIRISPersist#320 was exactly this class (a raw
        ``Arc<dyn>`` vtable whose order the compiler does not guarantee, which
        hung the process rather than erroring).
        """

    def subscribe(
        self, substrate: str, callback: Callable[[str, str], object]
    ) -> int:
        """v1.9.0 (CIRISPersist#84) — register a change-feed callback.

        ``callback`` is invoked as ``callback(substrate, event_json)``
        each time a producer calls :meth:`publish_change` for
        ``substrate``. ``substrate`` must be a known substrate family
        (``cirislens``, ``cirislens_secrets``, ``cirislens_derived``,
        ``cirisgraph``, ``cirisnode``) — an unknown name raises
        ``ValueError``. Returns an opaque subscription id for
        :meth:`unsubscribe`.
        """

    def substrate_owner(self, substrate: str) -> str | None:
        """v1.7.4 (CIRISPersist#82) — name of the registered consumer
        that declared ownership of ``substrate``, or ``None`` if none
        does. Cooperative, advisory check — persist does not hard-
        reject foreign writes under the singleton engine. If multiple
        consumers declared it, the lexicographically-first name wins.
        """

    def trust_scoring_capsule(self) -> Any:
        """v3.5.1 (CIRISPersist#129) — the ``Arc<dyn TrustScoring>`` from the
        currently-installed admission gate.

        **Not a Python object.** The capsule is an opaque C-ABI handle whose
        only legal consumer is another CIRIS cdylib in THIS process. Passing it
        anywhere else, or holding it past :meth:`close`, is undefined behaviour
        at the C level — CIRISPersist#320 was exactly this class (a raw
        ``Arc<dyn>`` vtable whose order the compiler does not guarantee, which
        hung the process rather than erroring).

        Named ``ciris_persist::trust_scoring@<version>`` (v61.2.0, CIRISPersist#1242):
        the payload is a raw Rust layout, sound only between identical
        persist builds, so the consumer unwraps it with
        ``ffi::capsule_names::checked_pointer``, which refuses another
        build's capsule before any dereference.
        """

    def unsubscribe(self, subscription_id: int) -> bool:
        """v1.9.0 (CIRISPersist#84) — remove a change-feed callback by
        the id :meth:`subscribe` returned. ``True`` if it was
        registered. Idempotent."""


    # ==============================================================
    # DEONTIC  (BINDING)
    # Varying one of these changes what the mesh permits — a wrong entry here is a security finding.
    # ==============================================================

    def amendment_standings_json(self, agent: str) -> str:
        """v62.0.0 (CC 2.7, CC 3.1.5) — the standing of every identity
        amendment about ``agent``, read now. An amendment is admitted and HELD
        while the approval it cites does not authorise it; a later approval
        makes it count with nothing re-written. Ask this, never the bare row's
        presence. Retraction is not applied (the reader's usual fold).

        Returns a JSON list: ``[{"row_id": str, "standing": "in_force" | "held",
        "token": str | null, "reason": str | null, "detail": str | null}]``;
        ``token`` is ``identity_amendment_unauthorized`` or
        ``amendment_digest_mismatch``.
        """

    def apply_replicated_attestation(self, signed_attestation_json: str) -> str:
        """(derived) deontic — v36.0.0 (CIRISPersist#624) — typed, pre-write replicated Attestation-plane apply. FFI mirror of [Engine::apply_replicated_attestation](crate::engin..."""

    def apply_replicated_key_record(
        self,
        signed_key_record_json: str,
    ) -> str:
        """v13.0.0 (CIRISPersist#371) — **upgrade-aware replicated
        Key-plane apply**. FFI mirror of the Rust
        `Engine.apply_replicated_key_record` — the apply the replication
        bridge routes `apply_key` to instead of raw `put_public_key`
        (which keeps its insert-only semantics for direct registration).

        `signed_key_record_json` is the replicated `SignedKeyRecord`.

        Returns:
            ``"inserted"`` — new key_id, stored with every put_public_key
            admission gate intact; ``"upgraded"`` — the existing
            self-signed row adopted the anchor-scrubbed record (same
            hybrid pubkeys, scrub Strict-verified against the
            directory-resolved scrubber, and the v12.6.0
            ``owner_of(key_id)`` gate resolved exactly one live owner);
            ``"unchanged"`` — byte-identical re-apply; ``"refused"`` —
            pubkey swap / anchored-to-self downgrade / re-scrub /
            conflicting version / unverifiable scrub / unowned or
            ambiguous owner (fail-closed; the existing row is untouched).
            Refusals are outcomes, not exceptions, so an apply loop stays
            total over unsolicited records.

            v54.1.0: a refusal reading ``attester_key_unknown`` is the
            RETRYABLE ordering gap (the scrubber's Key row has not landed
            on this node; re-offer after the key plane, CIRISPersist#1042);
            ``unverifiable_signature`` is terminal. Before v54.1.0 the
            insert arm raised both as a bare ValueError.
            ``"invalid_replaced"`` — the stored record failed
            verification and this one (same pubkeys, same claim, signed by
            the key itself or the stored scrubber) replaced it
            (CIRISPersist#1044).

        Raises:
            ValueError: SignedKeyRecord JSON decode failure or a
                malformed record no policy can classify.
            RuntimeError: backend / IO error.
        """

    def apply_replicated_statement(self, statement: bytes, offered_row_id: str) -> str:
        """v62.0.0 — the replicated edition-2 statement door: one ``COSE_Sign1``
        statement as a peer delivered it, under the 64-hex id the peer offered
        it as, at tier ``federation``, through every gate
        ``put_edition2_statement`` runs. The edition-2 twin of
        ``apply_replicated_attestation``.

        Returns JSON; every outcome advances the sender's cursor:
        ``{"outcome": "admitted"|"unchanged", "plane", "row_id", "new",
        "advances_cursor": true}`` or ``{"outcome": "refused", "reason":
        "store_conflict", "advances_cursor": true}``.

        Raises:
            ValueError: ``federation_attester_key_unknown`` (retryable: the
                signer's key record is not held; do NOT advance the cursor);
                ``federation_malformed_row: edition2: <token>`` and every
                attestation-gate refusal, as ``put_edition2_statement``; a
                malformed ``offered_row_id``.
        """

    def apply_replicated_statement_at_feed(
        self,
        statement: bytes,
        offered_row_id: str,
        plane: str,
        peer: str,
        position: str,
    ) -> str:
        """v62.0.0 (RL-fix1) — ``apply_replicated_statement`` with the host's
        feed position (``plane``, ``peer``, ``position``; each 1..=512 bytes,
        stored opaquely). An accord row this node cannot judge (no genesis
        bundle held) answers ``{"outcome": "refused", "reason":
        "accord_root_not_held", "advances_cursor": true}``: advance the cursor;
        the feed's first such position is kept for ``accord_rescan_needed_json``.
        """

    def bundles_in_force_json(self) -> str:
        """v62.0.0 (CC 2.6.1.11, CC 2.7.8) — the genesis bundles in force on
        this node: the tips of the held genesis lineage as CIRISVerify places
        them. The bundle/2 accessor that replaces reading bundle/1
        ``serve_nodes[].record.key_id``.

        Returns a JSON list, empty when no bundle is held, one entry per tip:
        ``{"object_id": hex, "version": int, "prev": hex | null,
        "asserted_at": ms, "family_key_id": str, "holders": [identity-ref, ...],
        "serve_nodes": [identity-ref, ...], "counted": [identity-ref, ...]}``.
        Two entries are a fork: a reader takes only what both name.
        """

    def cohort_add_member(self, cohort: str, group_key_id: str, member_json: str, admit_spec_json: str) -> bool:
        """(derived) deontic — #249 Cut G1 (§1) — admit a [crate::federation::cohort::RosterMember] (JSON) into a family/community roster. Returns True on a genuine add, False if..."""

    def cohort_build_membership_change_envelope(self, cohort: str, group_key_id: str, new_member_key_ids_json: str, entrenched: bool, consensus_protocol: str | None = None) -> str:
        """(derived) deontic — #249 Cut G3.5 (§5) — build the canonical membership-change payload for a roster change on group_key_id (verify v6.9.0's build_membership_change, wi..."""

    def cohort_revoke_member(self, cohort: str, group_key_id: str, removed_key_id: str, revoke_spec_json: str) -> None:
        """#249 Cut G1 (§1) — remove ``removed_key_id`` from a cohort roster via
        the append-only revocation table.

        ``revoke_spec_json`` is a ``RevokeSpec``: ``{effective_at, reason?,
        witness_set?, authority_key_id, scrub_signature_classical,
        scrub_signature_pqc?, cosignatures?}``. The primary signature is over
        the revocation's ``signing_envelope()`` with ``removed_at ==
        effective_at``.

        v61.1.0 (CIRISPersist#1226; CC rc14 4.4.3.2.8,
        ``CLM-affiliation-one-voice-countersign``) — ``cosignatures`` is a list
        of ``{authority_key_id, scrub_signature_classical,
        scrub_signature_pqc?}``, each over the SAME envelope (the shape
        ``put_community_json`` takes). A one-founder affiliation removes a
        member only with a countersign from a designated official outside the
        seat; that countersign rides here. Each co-signature is verified
        against its signer's registered keys and only verified signers count.
        Absent = none; a malformed list raises ``ValueError``; a ``self``
        removal carrying one raises ``ValueError``.
        """

    def cohort_swap_member(self, cohort: str, group_key_id: str, out_key_id: str, in_member_json: str, revoke_spec_json: str, admit_spec_json: str) -> bool:
        """(derived) deontic — #249 Cut G1 (§6) — atomically swap out_key_id for the [crate::federation::cohort::RosterMember] in in_member_json (revoke then add) in a family/com..."""

    def community_dek_set_key_state(self, community_key_id: str, epoch: int, state: str) -> None:
        """(derived) deontic — v43.0.0 (§11.6) — transition a community DEK epoch's key state: enabled / disabled / destroyed. Destroy refuses while any object on this node is st..."""

    def consent_peers_by_principals(self, key_id: str) -> str:
        """(derived) deontic — v44.6.0 (#857 §4) — list_consent_peers keyed by ANY key that stands for the machine (the union over its human principals and itself). JSON array of..."""

    def deregister_federation_key(
        self,
        signed_revocation_json: str,
    ) -> None:
        """v8.8.0 (CIRISPersist#234, CEG 1.0-RC28/RC29 §5.6.8.15) — the
        symmetric **deregister** path: the revocation teeth a withdrawn
        `consent:replication` relies on. FFI mirror of the Rust
        `Engine.deregister_federation_key`; a thin alias over the
        existing `put_revocation` store path (same `SignedRevocation`
        JSON shape, same trust / region / anti-rollback gates). A
        consumer then ceases admitting the deregistered peer's rows on
        read (`revocations_for` + the key's `valid_until`).
        """

    def emit_attestation_self(self, input_json: str) -> str:
        """(derived) deontic — v9.4.0 (CIRISPersist#253) — node-self emit over the engine's OWN composed signer (the common case: a node emitting a federation-tier row about itse..."""

    def enter_mesh(self, attestation_id: str, contextual_integrity: str) -> dict[str, Any]:
        """(derived) deontic — v39.0.0 — enter the mesh: flip a local-tier row to the federation tier over the SAME bytes (CC 5.3.2.4.2). Replaces attestation_promote, which re-s..."""

    def evict_actor_json(self, attesting_key_id: str, now_iso: str) -> str:
        """(derived) deontic — v3.5.0 (CIRISPersist#125) — Federation blob storage: per-actor eviction. Deletes every federation_blobs row this Engine holds that attesting_key_id..."""

    def execute_self_roster_due(self) -> int:
        """(derived) deontic — v59.0.0 (CIRISPersist#1099, CC 3.3.6.3) — execute every open self-roster proposal that lands now; returns how many landed. Run it on a schedule: a..."""

    def federation_grant_trust(self, signed_grant_json: str) -> None:
        """(derived) deontic — Federation directory: grant trust to a key."""

    def federation_revoke_trust(self, revocation_json: str) -> None:
        """(derived) deontic — Federation directory: revoke trust for a key. Idempotent — revoking an already-expired or absent grant is a no-op."""

    def has_accord_conferred_role(self, key_id: str, role: str) -> bool:
        """(derived) deontic — v17.0.0 (CIRISPersist#440, CC 3.4.9) — does key_id hold role effectively? True iff the stored federation_keys row claims role on either role surfac..."""

    def publish_self_occurrence(self, identity_key_id: str, device_class: str, valid_until_iso: str | None = None) -> str:
        """(derived) deontic — CIRISPersist#851 (BLOB_REPLICATION.md §20.3) — publish this node's own content-only occurrence under identity_key_id (its owner), signed with the L..."""

    def purge_rows_json(self, selection_json: str, notice_json: str) -> str:
        """(derived) deontic — v54.1.0 (CIRISPersist#1046, CIRISConstitution#165) — execute a steward purge. notice_json is {"envelope": {…takedown_notice…}, "cosignatures": [Thr..."""

    def put_attestation(self, signed_attestation_json: str) -> None:
        """Admit a ``SignedAttestation`` into ``federation_attestations``.

        Persist verifies the scrub-signature against the caller-named
        ``scrub_key_id``'s pubkey in ``federation_keys`` BEFORE writing.
        Reserved-prefix admission rules (v3.0.0 #102, CEG §7.0) and
        the v3.4.0 #123 trust gate both fire ahead of the DB write.

        Signed-attestation JSON shape::

            {
                "record": {
                    "attestation_id": str,           # UUID
                    "attesting_key_id": str,
                    "attestation_type": str,         # one of the five, e.g. "scores"
                    "attestation_envelope": <opaque JSON>,
                    "references_attestation_id": str | None,
                    "references_attestation_type": str | None,
                    "asserted_at": str,               # RFC 3339
                    ...
                },
                "original_content_hash_hex": str,    # sha256 of canonical envelope
                "scrub_signature_classical": str,    # base64 Ed25519
                "scrub_signature_pqc": str | None,
                "scrub_key_id": str,
                "scrub_timestamp": str
            }

        Idempotent on ``(references_attestation_id, attestation_type,
        attesting_key_id)`` triple — duplicate replay is silent ``Ok``
        (CEG §6.1 dedup + precedence). Replay with different content
        raises ``federation_conflict``.

        Raises:
            ValueError: ``federation_signature_invalid`` /
                ``federation_attester_key_unknown`` (v54.1.0, #1042: the
                attester's Key row has not landed here yet — RETRYABLE) /
                ``federation_conflict`` / ``federation_reserved_prefix_emitter_mismatch``
                / ``federation_trust_below_threshold`` (#123) /
                ``federation_invalid_argument``.
            RuntimeError: backend / IO error.
        """

    def put_blob_scoped(self, cohort_scope: str, plaintext_b64: str, community_key_id: str | None = None, media_type: str | None = None, aad_b64: str | None = None) -> str:
        """(derived) deontic — v43.0.0 (BLOB_ENCRYPTION_AT_REST.md §11.2) — THE write door."""

    def put_community_json(self, payload_json: str) -> None:
        """(derived) deontic — v10.4.0 (CIRISPersist#290) — admit a Community row, symmetric to [Self::put_family_json]. The put_community backend trait method has always existed..."""

    def put_edition2_statement(self, statement: bytes, offered_row_id: str | None = None) -> str:
        """v62.0.0 (CC 2.6.1, 2.6.1.12) — the edition-2 statement door, local
        or replicated: one ``COSE_Sign1`` (tag 18) statement as received.
        ``offered_row_id`` is the 64-hex id the carrier names it by, if any;
        it must be the id the bytes compute.

        Returns JSON ``{"plane": "key_plane"|"voice"|"row"|"pending", "row_id": hex,
        "new": bool}``.

        Raises:
            ValueError: ``federation_malformed_row: edition2: <token>``
                (``earlier_form_object`` for a JSON object or bytes in no form,
                ``row_id_mismatch``, ``row_ref_edition_1``, ...); the retryable
                ``federation_attester_key_unknown``; every attestation-gate
                refusal exactly as ``put_attestation`` raises it; a malformed
                ``offered_row_id``.
        """

    def put_family_json(self, payload_json: str) -> None:
        """(derived) deontic — v3.12.0 (CIRISPersist#153 Ask 2, CEG 0.7 §5.6.8.9) — admit a family row."""

    def put_genesis_bundle(
        self,
        statements_hex: list[str],
        anchor: dict[str, Any] | str | None = None,
    ) -> str:
        """v62.0.0 (CC 2.6.1.11, CC 5.3.4) — the genesis bundle/2 import door:
        one list of hex statements (the ``ceg-genesis-bundle/2`` voices, one
        or more objects, and the rows they name), read by CIRISVerify's bundle
        reader. ``anchor`` roots a first bundle not already held:
        ``{"thumbprints": [hex, ...]}`` or ``{"object_id": hex}`` (a dict or
        its JSON text); ``None`` roots nothing new. All or nothing.

        Returns JSON ``{"placed": [bundle, ...], "not_placed": [{"object_id":
        hex, "token": str, "detail": str | null, "waiting": bool}, ...],
        "unreadable": [int, ...], "tips": [bundle, ...]}``, each bundle in
        :meth:`bundles_in_force_json`'s shape; ``tips`` is empty on a fork of
        the genesis.

        Raises:
            ValueError: ``federation_malformed_row: edition2: <token>``
                (``earlier_form_object``, ``genesis_bundle_malformed``,
                ``genesis_bundle_count_unmet``, ``genesis_bundle_not_anchored``,
                a named row's own token, ...); the retryable
                ``federation_attester_key_unknown`` for a bundle waiting on a
                named row or its predecessor; a malformed ``anchor`` or a
                statement that is not hex.
        """

    def put_identity_occurrence_json(self, payload_json: str) -> None:
        """(derived) deontic — v3.12.0 (CIRISPersist#153 Ask 1, CEG 0.7 §5.6.8.8) — admit an identity_occurrence binding (this occurrence_key_id IS also identity_key_id)."""

    def put_public_key(self, signed_key_record_json: str) -> None:
        """(derived) deontic — Federation directory: register a public key."""

    def put_revocation(self, signed_revocation_json: str) -> None:
        """(derived) deontic — Federation directory: write a revocation."""

    def reachable_under_scope(self, issuer_key_id: str, target_key_id: str, scope: str, max_depth: int) -> bool:
        """(derived) deontic — #249 Cut B — the general scoped-delegation reachability primitive: does issuer_key_id reach target_key_id via a delegates_to chain where every edge..."""

    def reachable_under_scope_with_reasons(
        self, issuer_key_id: str, target_key_id: str, scope: str, max_depth: int
    ) -> str:
        """v10.0.0 (CIRISPersist#272) — the refusal-reason companion of
        :meth:`reachable_under_scope`. Same scope-bearing ``delegates_to`` walk,
        but returns a stable snake_case verdict TOKEN so a consumer can route a
        distinct audit entry per refusal reason.

        ``"reachable"`` is the only admitting token. Every refusal token
        (``"retracted_at_root"``, ``"depth_exceeded"``, ...) is a non-empty
        string, so **``if`` on this return permits everything**. Compare against
        ``"reachable"`` explicitly, or use :meth:`reachable_under_scope` when you
        only need the bool.
        """

    def rebind_held_for_json(self, seat_identity_ref: str) -> str:
        """v62.0.0 (CC 3.3.6.2, CC 3.4.7) — the counted re-bind live for a
        seat, the edition-2 answer to a pre-roll gate.

        Returns JSON: ``null`` when no genesis bundle is held, when
        ``seat_identity_ref`` is not a seat of the bundle in force, when no
        re-bind about it reaches its count (a strict majority of the holders
        of the bundle it names), or when every counted re-bind is over a
        bundle a later re-seat left behind. Otherwise ``{"row_id": hex,
        "transit_xwing_pubkey_base64": str, "head": hex}``: the re-bind row,
        the X-Wing key it makes live (1216 bytes, standard base64), and the
        bundle it is counted over.
        """

    def register_federation_key(
        self,
        signed_key_record_json: str,
    ) -> None:
        """RETIRED on 62 (v62.0.5): raises `RuntimeError`
        (`Unsupported`, `register_federation_key`) and writes nothing, as
        does the Rust `Engine.register_federation_key`. A key registers as
        its edition-2 `key:record` statement: `register_self_federation_key`
        for this engine's own key, `put_edition2_statement` for a statement.

        The earlier door (v8.8.0, CIRISPersist#234, CEG 1.0-RC28/RC29
        §5.6.8.15) — the
        **canonical federation-key registration admission gate**. FFI
        mirror of the Rust `Engine.register_federation_key`.

        `signed_key_record_json` is the same `SignedKeyRecord` JSON shape
        `put_public_key` takes. Unlike `put_public_key`, this runs the
        §5.6.8.15 gate FIRST: hybrid-verify (Ed25519 + ML-DSA-65,
        Strict) the scrub signature over
        `ceg_produce_canonicalize(registration_envelope)` against
        `scrub_key_id`'s pubkeys, then `put_public_key` (which keeps its
        accord_holder + algorithm gates). ANY verification failure ⇒ the
        row is NOT stored (fail-secure). Because the gate is Strict, a
        hybrid-pending (Ed25519-only) record is rejected — use
        `put_public_key` for the soft-PQC write window.

        NOTE (v8.8.0 breaking rename): in v1.5.3–v8.7.x this name was the
        self-registration convenience helper (build + sign THIS engine's
        own key); that helper is now `register_self_federation_key`. This
        name now belongs to the canonical admission gate so it is
        symmetric with the Rust API.

        Raises:
            ValueError: SignedKeyRecord JSON decode failure, or a
                federation verification/admission error (bad/missing
                signature, hash mismatch, non-hybrid; an unknown signer is
                ``federation_attester_key_unknown`` from v54.1.0, #1042 —
                retryable once its Key row lands).
            RuntimeError: backend / IO error.
        """

    def register_public_key(
        self,
        signature_key_id: str,
        public_key_b64: str,
        agent_id_hash: str | None = None,
    ) -> None:
        """Register a raw Ed25519 verifying key in the **lens audit-chain
        directory** (`accord_public_keys`).

        Used by lens-tier verifiers to look up the signing key for an
        audit-chain entry. Distinct from `register_federation_key` /
        `put_public_key`, which write to the **federation directory**
        (`federation_keys` with full signed envelope + V020 trust
        columns + V021 trust grants).

        Idempotent on the same key/value; rejects rotation (registering
        a different key for an existing key id raises).
        """

    def remove_peer_record(self, key_id: str, hard: bool, reason: str, acting_under_delegation_id: str | None = None) -> None:
        """(derived) deontic — Federation directory: remove a peer record. hard=false soft-marks removed_at; hard=true cascades through the FK to delete the federation_keys row (..."""

    def resolve_quarantine_json(self, key_id: str, now: str | None = None) -> str:
        """CIRISServer#356 — **is this key withheld from serving?**

        Returns the fold as JSON: ``{key_id, state, marker_id?, decided_by?,
        delegation_id?, effective_at?, grounds?, marker_ids}``. ``state`` is
        one of three stable tokens, and the third one is the point:

        * ``"not_quarantined"`` -- no marker about this key has taken effect
          here.
        * ``"withheld"`` -- the governing marker withholds; the serve paths skip
          this key's rows.
        * ``"released"`` -- a quarantine was raised and lifted. **Serving, and
          it was not always.** Deliberately distinct from ``"not_quarantined"``:
          "never withheld" and "withheld and released" are different facts, and
          an operator reviewing a key deserves the second one.

        The serve decision is ``state == "withheld"`` and nothing else --
        ``"released"`` does **not** withhold. ``marker_ids`` names the whole
        evidence set, not only the winner; that enumeration is what a
        compromised-authority review reads.

        **Every arm is a truthy string.** ``json.loads`` it and read
        ``["state"]``; ``if engine.resolve_quarantine_json(k)`` is ``True`` for
        a key this node is refusing to serve.

        ``now`` is RFC 3339, defaulting to the current instant.
        **Clock-dependent**: a marker whose ``effective_at`` has not arrived
        does not count yet. Read-only -- this never records a marker.
        """

    def resolve_scoped_consent_by_principals(self, target_key_id: str, subject_key_id: str, scope: str, qualifier: str | None = None, now_iso: str | None = None) -> str:
        """(derived) deontic — v44.6.0 (#857 §4) — resolve_scoped_consent keyed by ANY key that stands for the subject; the per-principal fold combined as a reverse quorum on the..."""

    def secrets_decapsulate(self, action_type: str, action_params_json: str, ctx_json: str) -> str:
        """(derived) deontic — Walk action_params_json, replacing every {SECRET:<uuid>:<description>} placeholder with the decrypted plaintext (when the action_type is in the sec... [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_decrypt(self, ciphertext: str) -> str:
        """(derived) deontic — v0.6.1 — Direct AES-GCM decrypt. [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_forget_secret(self, uuid: str, accessor: str) -> bool:
        """(derived) deontic — v0.6.1 — Audited delete. Returns true if the secret existed. [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_migrate_to_hardware_key(self, accessor: str) -> str:
        """(derived) deontic — v0.6.1 — Migrate master key to CIRISVerify hardware path. Returns SecretsError::HardwareKeyUnavailable in v0.6.1 (waits on ciris-keyring/symmetric-... [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_process_incoming_text(self, text: str, source_message_id: str, accessor: str) -> str:
        """(derived) deontic — v1.5.7 (CIRISPersist#57) — Detect and encrypt-and-store every secret in text per the configured filter catalog. [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_recall_secret(self, uuid: str, purpose: str, accessor: str, decrypt: bool) -> str | None:
        """(derived) deontic — v0.6.1 — Recall a detected secret by UUID. Returns JSON-encoded SecretRecallResult or None. [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_reencrypt_all(self, new_master_key_ref_json: str, accessor: str) -> str:
        """(derived) deontic — v0.6.1 — Re-encrypt every stored secret under a new master. Atomic. Returns JSON-encoded RotationResult. [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_rotate_master_key(self, new_master_b64: str | None, accessor: str) -> str:
        """(derived) deontic — v0.6.1 — Generate a fresh master key (or use supplied bytes). new_master_b64 is Some(base64(32-byte key)) or None to auto-generate. Returns JSON-en... [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_store_detected_secret(
        self,
        payload_json: str,
        accessor: str,
    ) -> str:
        """v1.5.24 (CIRISPersist#66) — Store an agent-detected secret
        with a **caller-supplied UUID** + full metadata bundle.

        ``payload_json`` is a JSON-encoded ``DetectedSecret`` shape:

        .. code-block:: json

            {
              "secret_uuid": "<uuid-v4>",
              "value": "<plaintext>",
              "description": "...",
              "sensitivity": "low" | "medium" | "high" | "critical",
              "detected_pattern": "regex:openai_key_v1",
              "context_hint": "in tool_args.api_key",
              "source_message_id": "msg-123",
              "auto_decapsulate_for_actions": ["tool"],
              "manual_access_only": false
            }

        Returns the JSON envelope
        ``{"outcome": "stored" | "already_claimed", "ref": <SecretReference>}``.

        ``stored`` — clean insert under the caller's UUID.
        ``already_claimed`` — same plaintext exists (content_hmac
        match across any caller path). The returned ``ref`` may
        carry a **different** ``uuid`` than the caller supplied —
        agent reconciles to the canonical id.

        Distinct from :meth:`secrets_store_secret` (manually-keyed;
        persist generates the UUID; no detection metadata) and
        :meth:`secrets_process_incoming_text` (persist's regex
        catalog detects; agent has no UUID control).

        Raises:
            ValueError: empty ``secret_uuid`` / ``value`` /
                ``detected_pattern`` / ``description``, malformed
                UUID, or ``secret_uuid`` already in use for a
                *different* plaintext (agent UUID-allocation bug).
            RuntimeError: backend / IO error.

        Replaces the agent-side ``SecretRecord`` write path in
        CIRISAgent ``secrets/store.py`` for the 2.9.0 Phase 2a
        cutover.
        """

    def secrets_update_filter_config(self, updates_json: str, accessor: str) -> str:
        """(derived) deontic — v0.6.1 — Write a new filter pattern catalog. Returns JSON-encoded FilterUpdateResult. [build-conditional: #[cfg(feature = "secrets")]]"""

    def self_roster_standing(self, identity_key_id: str) -> str:
        """(derived) deontic — v59.0.0 (CIRISPersist#1099, CC 3.3.6.3) — every open proposal to add to or evict from identity_key_id's key roster, decided now on this node's cloc..."""

    def serve_seat_owner_announced(self, node_key_id: str) -> bool:
        """(derived) deontic — v61 (CIRISPersist#1101; CC 5.4.6, CLM-serve-seat-announced) — is node_key_id's owner announced? True while a live owner binding for the node is car..."""

    def service_token_revocation_check(self, token_hash: str) -> str | None:
        """v1.5.23 — point-lookup the revocation record for a service token hash.

        **The polarity is inverted from what the name suggests**: a non-``None``
        return means the token IS REVOKED (it is the revocation row); ``None``
        means no revocation is recorded. ``if engine.service_token_revocation_check(h):``
        therefore reads correctly as "revoked", but
        ``assert engine.service_token_revocation_check(h)`` before honouring a
        token has it exactly backwards.
        """

    def service_token_revocation_record(self, revocation_json: str) -> None:
        """v1.5.23 (CIRISPersist#64) — Record a service-token revocation.

        Idempotent on ``token_hash`` (PK; ON CONFLICT DO NOTHING).
        First record wins. ``revocation_json`` is a JSON-encoded
        ``RevokedServiceToken`` shape:
        ``{"token_hash": "...", "revoked_at": "<rfc3339>", "revoked_by": "...", "reason": "..."}``.
        All four fields required (non-empty).

        Replaces CIRISAgent's standalone ``revoked_service_tokens.db``
        aiosqlite file — last aiosqlite consumer in the agent.
        """

    def set_active_halt(self, family_key_id: str, active_halt_id: str) -> None:
        """(derived) deontic — #302 (H2) — set the active CONSTITUTIONAL halt for a family."""

    def verify_skill_import_manifest_b64(
        self,
        manifest_bytes_b64: str,
        steward_ed25519_pub_b64: str,
        steward_ml_dsa_65_pub_b64: str,
    ) -> str:
        """v3.8.0; v62.0.0 — **REFUSES every manifest.** A ``SkillImportManifest``
        is the earlier bound-pair form (a separate Ed25519 + ML-DSA-65 signature),
        which v62 does not verify. Edition 2 carries a skill import as a
        ``provenance:skill_import:{source}`` row: one composite statement through
        the statement door.

        Raises:
            RuntimeError: always, ``skill_import verify failed: skill_import:
                earlier_form_object: ...``.
        """

    def wa_cert_set_active(self, wa_id: str, active: bool) -> bool:
        """v1.5.19 — Activity toggle. Sets ``active`` to the
        supplied value. Returns ``True`` if the row exists
        (idempotent for same-value toggles); ``False`` if ``wa_id``
        doesn't exist.
        """

    def wa_cert_upsert(self, cert_json: str) -> None:
        """v1.5.19 — Idempotent upsert of a WA cert. ``cert_json`` is
        a JSON-encoded ``WaCert`` with 24 fields: ``wa_id`` (PK,
        required), ``name`` (required), ``role`` (required;
        ``root`` | ``authority`` | ``observer``), ``pubkey``
        (required), ``jwt_kid`` (required, UNIQUE across the
        directory), ``password_hash``, ``api_key_hash``,
        ``oauth_provider``, ``oauth_external_id``, ``oauth_links``
        (JSON object), ``veilid_id``, ``auto_minted`` (bool,
        default False), ``parent_wa_id`` (self-FK; nullable),
        ``parent_signature``, ``scopes`` (JSON array, required),
        ``custom_permissions`` (JSON object), ``adapter_id``,
        ``adapter_name``, ``adapter_metadata`` (JSON object),
        ``token_type`` (``standard`` | ``session`` | ``api_key`` |
        ``oauth`` | ``service``; default ``standard``), ``created``
        (RFC 3339, required, PRESERVED across upserts),
        ``last_login`` (RFC 3339, nullable), ``active`` (bool,
        default True).

        UPSERT on ``wa_id`` — every column except ``wa_id`` +
        ``created`` overwrites on conflict. Duplicate ``jwt_kid``
        across different ``wa_id``s raises ``Conflict``; non-NULL
        ``parent_wa_id`` referencing a missing parent raises
        ``Conflict``.
        """

    def widen_audience(self, prior_attestation_id: str, contextual_integrity: str, strip: list[str]) -> dict[str, Any]:
        """(derived) deontic — v39.0.0 — widen the audience of a row in the mesh by a supersedes this node signs as the row's author (CC 4.4.3.3.1 / 8.1.5). The prior row is unto..."""

    def would_hold_json(self, payload_json: str) -> str:
        """(derived) deontic — #846 (BLOB_REPLICATION.md §6.3) — the WILL decision as a door, asked before a fetch: would this node hold content with this provenance, now? Writes..."""

    # ==============================================================
    # TESTIMONIAL  (BINDING)
    # Varying one of these makes the record unable to prove what happened; everything still runs.
    # ==============================================================

    def audit_list_entries(
        self,
        filter_json: str,
        cursor_json: str | None = None,
        limit: int = 100,
    ) -> str:
        """List audit entries for one tenant (AV-51).

        Returns a JSON ``AuditListPage``.

        Raises:
            ValueError: malformed filter.
            RuntimeError: backend error.
        """

    def audit_next_chain_position(self, tenant_id: str) -> str:
        """(derived) testimonial — v10.2.0 (CIRISPersist#281) — the audit chain HEAD for tenant_id: the (next_sequence_number, prev_hash) a client must stamp onto the next chained Au... [build-conditional: #[cfg(feature = "cirisaudit")]]"""

    def audit_record_entry(self, entry_json: str) -> None:
        """Record a verified audit entry into the hash chain.

        The entry must carry a valid ``entry_hash`` (matching canonical
        bytes) and ``signature``: v62.0.0, ONE ML-DSA-65-Ed25519 composite
        over ``audit_signing_preimage`` under the identity-ref ``actor_id``
        (``audit_seal_entry`` produces both). A lone Ed25519 is refused
        ``audit_signature: verify_component_signature``. Persist re-derives
        the hash and verifies the composite (AV-49).

        Raises:
            ValueError: hash / signature / chain integrity failure.
            RuntimeError: backend error.
        """

    def audit_verify_all_chains(self) -> str:
        """v2.0.5 — verify ALL tenants' audit chains in one call.

        Independent of any external registry — persist validates its
        own chain integrity. Returns JSON summary::

            {"tenants_checked": N, "total_entries_walked": N,
             "all_ok": bool, "breaks": [...]}

        Raises:
            RuntimeError: backend error.
        """

    def audit_verify_chain(
        self,
        tenant_id: str,
        from_sequence: int,
        to_sequence: int | None = None,
    ) -> str:
        """AV-50 chain-walk verify for one tenant.

        Returns a JSON ``ChainVerification`` with typed break diagnostic
        on first observed integrity violation. Independent of any
        external registry — validates the local audit chain only.

        Raises:
            ValueError: invalid arguments.
            RuntimeError: backend error.
        """

    def delete_traces_for_agent_id_hash(self, agent_id_hash: str) -> dict[str, Any]:
        """(derived) testimonial — v7.0.0 (CIRISPersist#222) — GDPR Art. 17 / DSAR full erasure of an agent's trace corpus, keyed on agent_id_hash alone (all signing keys). Unlike de..."""

    def evict_fountain_content_hard_delete(self, content_id: str, corpus_kind: str) -> int:
        """(derived) testimonial — v8.1.0 (CEG 1.0-RC11 §19 / CIRISPersist#228 N5) — revocation HardDelete: drop ALL symbols for a withdrawn / revoked content_id, leaving the manifes..."""

    def maintenance_prune_audit_chain(self, tenant: str, before: str) -> str:
        """(derived) testimonial — v1.2.0 (CIRISPersist#48) — Prune audit-chain entries for tenant strictly older than before (RFC 3339). Returns a JSON-encoded PruneReport. Stub in..."""

    def next_sequence(self, identity: str, stream: str) -> int:
        """v1.7.1 (CIRISPersist#83) — Atomically bump and return the
        next monotonic value for ``(identity, stream)``.

        First call for a pair returns 1, then 2, 3, … Durable,
        monotonic, and correct under concurrent callers.

        A CIRIS 3.0 runtime holds exactly one Ed25519 identity, and
        every in-process consumer (agent, NodeCore, LensCore) plus
        every agent occurrence signs with that one key. Anything
        emitting *ordered* signed output (e.g. NodeCore
        network-message sequence numbers) needs a counter atomic
        across all of those signers — otherwise two occurrences both
        emit seq N and the signed stream forks. This is that
        counter. The bump is a single atomic
        ``INSERT ... ON CONFLICT DO UPDATE ... RETURNING``.

        ``identity`` and ``stream`` must both be non-empty. The
        ``stream`` namespaces independent counters under one
        identity (e.g. one stream per signed output kind).
        """

    def put_delivery_receipt(self, receipt_json: str) -> None:
        """(derived) testimonial — v4.1 (CIRISPersist#142, Cut C4, CEG §10.5.4) — store a subscriber delivery receipt (receipt_json is a serialized DeliveryReceipt). Runs the JOIN-ag..."""

    def rebuild_signed_wire_index(self) -> int:
        """(derived) testimonial — v21.1.0 (CIRISPersist#507b) — full rebuild/backfill of the signed_wire_index: scans every covered kind's current rows and upserts (kind, content_ha..."""

    def receive_and_persist(self, body: bytes) -> BatchSummary:
        """Run the FSD §3.3 ingest pipeline on a batch body.

        Raises:
            ValueError: schema / verify / scrub rejection — caller
                surfaces as HTTP 4xx.
            RuntimeError: backend / IO error — caller surfaces as HTTP
                5xx.
        """

    def tsdb_prune_summaries(
        self,
        level: str,
        tenant_id: str,
        before_rfc3339: str,
    ) -> int:
        """v1.6.0 (CIRISPersist#63) — Delete summary nodes whose
        ``period_end < before`` for ``(level, tenant_id)``.
        Cascades incident TEMPORAL_NEXT edges. Returns the count of
        summary nodes deleted (edges deleted silently as part of the
        cascade).

        Used by CIRISAgent 2.9.0 Phase 3b's TSDB retention sweep:
        once daily summaries roll up basic ones, the basic-tier rows
        are purged after a retention window passes.
        """


    # ==============================================================
    # ONTOLOGICAL  (descriptive)
    # Varying one of these changes who this node, this key, or this identity IS.
    # ==============================================================

    def canonical_bootstrap_hints(self) -> str:
        """(derived) ontological — v62.0.0 (CE-fix3) — the trust-root bootstrap dial set (the genesis in force's seats' signed dial hints) as a compact JSON list edge consumes directly:"""

    def keyring_path(self) -> str | None:
        """(derived) ontological — v0.1.9 — return the authoritative seed-storage path for observability surfaces (lens /health)."""

    def local_derived_key_id(self) -> str:
        """(derived) ontological — v10.6.0 (CIRISPersist#295) — Return this Engine's registered (derived) federation key_id: derive_key_id(<keystore alias>, <ed25519 pubkey>) = "<lab..."""

    def local_identity_aggregate(self, transport_x25519_b64: str | None = None, transport_ed25519_b64: str | None = None) -> str:
        """(derived) ontological — v5.4.0 (CIRISPersist#198, CEG 1.0 §5.6.8.8.2) — return this node's [LocalIdentityAggregate](crate::federation::LocalIdentityAggregate) as JSON: a s..."""

    def local_key_id(self) -> str:
        """(derived) ontological — v1.4.0 (CIRISPersist#51) — Return the configured local_key_id — the stable identifier for this Engine's local Ed25519 signing identity. Used as key..."""

    def local_pqc_key_id(self) -> str:
        """(derived) ontological — v1.4.0 (CIRISPersist#51) — Return the configured local_pqc_key_id. Distinct from local_key_id (the Ed25519 identity); deployments will typically pi..."""

    def local_pqc_public_key_b64(self) -> str:
        """(derived) ontological — v1.4.0 (CIRISPersist#51) — Return the local-process ML-DSA-65 public key (base64) for publishing to consumers (federation_keys.pubkey_ml_dsa_65_bas..."""

    def local_public_key_b64(self) -> str:
        """(derived) ontological — v1.4.0 (CIRISPersist#51) — Return the local-process Ed25519 public key (base64) for publishing to consumers (registry pinning, federation_keys.pubk..."""

    def lookup_public_key(self, key_id: str) -> str | None:
        """(derived) ontological — Federation directory: lookup a public key by key_id. Returns the JSON-encoded KeyRecord string, or None."""

    def public_key_b64(self) -> str:
        """(derived) ontological — Return the deployment's Ed25519 public key (base64) — for publishing to the registry / lens-discovery layer at deploy time. Same key that signs eve..."""

    def register_self_federation_key(
        self,
        identity_type: str,
        valid_until: str | None = None,
        attestation_evidence_json: str | None = None,
    ) -> str:
        """v62.0.0 — register THIS engine's own key on the clean mesh: a
        self-signed ``key:record`` edition-2 statement of the engine's
        composite (ML-DSA-65 + Ed25519) key. Returns its identity-ref
        (``urn:ietf:params:oauth:ckt:sha-256:…``) = ``local_derived_key_id()``.

        ``identity_type`` is the identity set, comma-separated. A ``node`` /
        ``agent`` record ends at most 365 days out (that end is written when
        ``valid_until`` is None); a ``user`` / ``accord_holder`` record takes
        none. ``attestation_evidence_json``: optional
        ``{hardware_class, pq_custody, chain}`` (chain as hex DER, leaf first).

        BREAKING in v62.0.0: ``identity_ref``, ``registration_envelope_json``
        and ``roles`` are gone. Raises ``ValueError(composite_signing_unavailable: …)``
        on an engine without its ML-DSA-65 half.
        """

    def self_enc_pubkeys(self) -> dict[str, Any]:
        """(derived) ontological — v19.2.0 (CIRISPersist#493) — the node's own content-tier self-encryption pubkeys, derived from the engine's local signing seed (public halves only)..."""

    def self_key_id(self) -> str | None:
        """(derived) ontological — v22.0.0 (CIRISPersist#543 / AV-77) — this node's declared own key id, or None when the host has not declared one (in which case the de-admission ga..."""

    def set_self_key_id(self, key_id: str | None) -> None:
        """(derived) ontological — v22.0.0 (CIRISPersist#543 / AV-77) — declare THIS NODE'S OWN federation key id, which is what activates the peer de-admission gate. Call it once at..."""

    def sign_composite(self, domain: str, message: bytes) -> bytes:
        """v62.0.0 — this engine's ONE composite (ML-DSA-65-Ed25519, 3373
        bytes) over `message` in the registered signing domain `domain`.
        Replaces `sign`, `local_sign` and `local_pqc_sign` (removed). Raises
        `ValueError` for an unregistered domain or with no local signer."""


    # ==============================================================
    # NOMOLOGICAL  (descriptive)
    # Varying one of these changes the model every other symbol reasons under.
    # ==============================================================

    def accord_manifest_v2_message(self, manifest_sha256_hex: str, manifest_size: int, signer_identity: str) -> bytes:
        """v62.0.0 — the 32-byte accord manifest message (v2):
        sha256(JCS({"domain": "ciris.accord_manifest.v2", "manifest_sha256",
        "manifest_size", "signer_identity"})). A holder signs it in the
        "ciris.accord_manifest.v2" domain."""

    def audit_canonicalize_for_hash(self, entry_json: str) -> bytes:
        """v1.5.4 — Return the exact canonical bytes whose SHA-256 equals
        the audit entry's `entry_hash`.

        Workflow:
        1. Build AuditEntry JSON with `entry_hash = ""` and `signature = ""`.
        2. `ch = engine.audit_canonicalize_for_hash(json.dumps(entry))`
        3. `entry["entry_hash"] = base64(sha256(ch).digest())`

        Rule mirrors `crate::audit::verify::compute_entry_hash`: both
        `entry_hash` and `signature` are zeroed pre-canonicalization;
        canonicalization is PythonJsonDumpsCanonicalizer (sorted keys,
        no whitespace, ensure_ascii=True). Companion of
        `audit_signing_preimage` / `audit_seal_entry`.
        """

    def canonicalize_envelope_for_signing(self, envelope_json: str) -> bytes:
        """(derived) nomological — Strip-then-canonicalize for signing: removes top-level signature / signature_pqc, then the SAME produce gate as canonicalize_envelope (#714)."""

    def identity_template_v1_message(self, manifest_sha256_hex: str, manifest_size: int, signer_identity: str) -> bytes:
        """v62.0.0 — the 32-byte identity template message (v1):
        sha256(JCS({"domain": "ciris.identity_template.v1", "manifest_sha256",
        "manifest_size", "signer_identity"})). A holder signs it in the
        "ciris.identity_template.v1" domain."""

    def is_canonical(self, key_id: str) -> bool:
        """(derived) nomological — v13.0.0 (CIRISPersist#372, CC 3.4.7.1) — is key_id a canonical / founding bootstrap server? Returns True iff its federation_keys row's identity_typ..."""

    def maintenance_tighten_vocabulary(self, target_json: str, dry_run: bool = False) -> str:
        """(derived) nomological — v25.1.0 (CIRISPersist#582) — Run one vocabulary tightening: retire every federation-tier attestation carrying a non-conformant wire value at a name..."""

    # ==============================================================
    # EPISTEMIC  (descriptive)
    # Varying one of these changes how uncertainty is held — bands, absence, liveness.
    # ==============================================================

    def age_band_fine_json(self, key_id: str) -> str:
        """(derived) epistemic — v11.9.0 (CIRISPersist#309, CC 3.4.13 Q1) — the finer four-band age resolution of key_id, the policy vocabulary ABOVE the binary [age_band_json]. Re..."""

    def age_band_json(self, key_id: str) -> str:
        """(derived) epistemic — v11.5.0 (CIRISPersist#306, CC 3.3.12 / CC 1.15.6) — the I1 age band of key_id, resolved from its incoming age attestations (witness age_assurance:..."""

    def list_signed_location_proofs_since(self, since_rfc3339: str | None, since_id: str | None, limit: int) -> str:
        """(derived) epistemic — v21.0.0 (CIRISPersist#504 FLOOR) — bulk-list the full SignedLocationProof wrappers since a cursor, as a JSON array (signed rows only, a pair cursor..."""

    def node_state_json(self, self_key_id: str | None = None, root_key_id: str | None = None, now: str | None = None, sla_seconds: int | None = None) -> str:
        """CIRISServer#356 — **how is this node?**, in one call.

        Folds the node-scoped state signals into one payload, so a dashboard
        refresh is one round-trip instead of ten and the composition lives in
        persist rather than being reimplemented per consumer::

            {as_of, self_key_id?, band, unknown[], clock_dependent[], targeted[],
             trust_root:    {band, standing, root_ref?, roots_considered,
                             verdict?, last_drill_at?, drill_freshness?,
                             drill_band},
             key_statements:{band, standing?, statement_at, covered_by[],
                             considered},
             quarantine:    {band, state?, marker_id?, decided_by?, grounds?},
             consent_sla:   {band, overdue?, sla_seconds,
                             sample_attestation_ids[], read_only},
             peer_quota:    {band, observation?, note}}

        **A gauge, not a gate.** Nothing in this payload may be gated on. Every
        band renders an authority that lives elsewhere, and the authority is
        what a decision must consult: :meth:`trust_root_verdict_json` decides
        whether a root serves, :meth:`resolve_quarantine_json`'s
        ``state == "withheld"`` decides whether a key is served. This is a
        summary taken at an instant, and summaries lose information on purpose.

        **Bands, never floats -- and a band never replaces a token.** ``band``
        is ``"green"`` / ``"yellow"`` / ``"red"`` / ``"unknown"``, mirroring the
        three names ``drill_freshness`` already shipped. Every signal carries
        its band **and** its underlying typed token, because the band is lossy
        and the token is not. Where two states share a band their tokens still
        differ.

        That is the *distinguish the zeroes* rule applied here: the four ways
        of having no valid trust root are four tokens (``"no_self_key"`` /
        ``"no_trust_edges"`` / ``"no_valid_root"`` / ``"unreadable"``) on two
        different bands; ``"not_quarantined"`` and ``"released"`` are two
        tokens on two bands; ``overdue: 0`` and ``overdue: None`` are two facts
        on two bands.

        **A red headline does not mean an invalid root.** The drill band is
        folded in, because "last drill performed 200 days ago" is precisely
        what an operator surface should show -- but it stays a *signal*, and
        ``trust_root.verdict["valid"]`` does not consult it. A node can read
        ``band: "red"`` here and serve perfectly.

        **``"unknown"`` is not ``"green"``, and it is never absent.** Any signal
        this node cannot currently compute renders ``"unknown"``. Most failure
        modes here are silent ones -- a host that never called
        :meth:`set_self_key_id`, a backend that does not implement a read, a
        counter never exercised -- and every one of them produces *no bad
        news*. ``unknown`` ranks between yellow and red in the top-level
        roll-up, and because a roll-up could otherwise let an unknown hide
        behind a red, **``unknown[]`` names every unknown signal
        individually**. Read that list; do not infer it from the headline.

        **Which signals move with the clock alone**: ``clock_dependent[]``
        names them, and they are not few. Drill freshness crosses its bands at
        90 and 180 days, a consent SLA goes overdue, a future-dated revocation
        or quarantine marker takes effect -- all with no state change and no
        new row. A consumer diffing two reads will see transitions nothing
        caused. ``as_of`` is the instant every band was evaluated against; pass
        ``now`` to pin it.

        **What is deliberately not here**: four signals are answers about a
        *target* -- a peer, an object, an objection -- not facts about a node.
        Inventing a target would produce an answer indistinguishable from a
        real one. ``targeted[]`` names each with the binding that answers it,
        so the omission is legible rather than silent.

        **This writes nothing**, including the consent-SLA leg, which uses the
        read-only overdue query. Poll it freely.

        **The return is a truthy string on every arm.** A node whose every
        signal reads ``"red"`` still returns a non-empty ``str``.
        ``json.loads`` it and read ``["band"]`` and ``["unknown"]``.

        ``self_key_id`` defaults to the id declared via
        :meth:`set_self_key_id`. ``root_key_id`` pins the trust-root walk to
        one root instead of enumerating this node's own ``trust:accepts``
        edges. ``now`` is RFC 3339.
        """

    def secrets_test_encryption(self) -> bool:
        """(derived) epistemic — v0.6.1 — Encrypt-decrypt round-trip health check. [build-conditional: #[cfg(feature = "secrets")]]"""

    def verify_composite_via_directory(self, domain: str, message: bytes, composite_sig: bytes, identity_ref: str) -> str:
        """v62.0.0 — verify ONE composite over the signing domain's preimage
        (`domain` a registered tag, e.g. "ciris.agent.system_task.v1";
        `signing_domain_unknown` otherwise) under the LIVE edition-2 key of
        `identity_ref`, now. Returns the signer's identity-ref; a refusal raises
        `ValueError` leading with its token (`verify_component_signature` for a
        lone half). The producer is `sign_composite(domain, message)`."""

    def verify_trace(self, complete_trace_json: str) -> dict[str, Any]:
        """(derived) epistemic — v0.4.0 — Verify a CompleteTrace envelope end-to-end, WITHOUT storing it (dry-run validation, pre-storage check, audit replay)."""

    def voice_status(self, row_id: str) -> str:
        """(derived) epistemic — v62.0.0 (v62 P8-fix5; CC 2.6.1.9, CC 2.7.3) — the state of a row a second signer's voice concerns as JSON: {"status": "seated"|"waiting", "row_id",..."""


    # ==============================================================
    # EMPIRICAL  (descriptive)
    # Varying one of these makes a checkable, re-derivable world-fact wrong.
    # ==============================================================

    def attestation_insert_local(self, input_json: str) -> str:
        """(derived) empirical — v4.4.0 (CIRISPersist#171) — insert (append) a local-tier attestation for a multi-valued dimension (memory / per-thought verdicts). Same shape as [a..."""

    def attestation_upsert_local(self, input_json: str) -> str:
        """(derived) empirical — v4.4.0 (CIRISPersist#171, CEG §10.1.3) — upsert a local-tier self-attestation (input_json = a LocalAttestationInput). Replace-on-(occurrence, dimen..."""

    def cache_stats(self) -> dict[str, Any]:
        """(derived) empirical — v53.1.8 (CIRISPersist#1014) — [crate::Engine::cache_stats] as a dict keyed by cache (repository_statistics, scoring_factors), each {hits, misses, e..."""

    def ceremony_record(self, ceremony_json: str) -> str:
        """v1.5.16 — Record a creation ceremony. ``ceremony_json``
        is a JSON-encoded ``CreationCeremony`` (see the
        ``ciris_persist.creation_ceremonies`` module). INSERT ON
        CONFLICT (ceremony_id) DO NOTHING — write-once shape.

        Returns a JSON-encoded ClaimResult object:
        ``{"outcome": "stored" | "already_claimed",
          "ceremony": <CreationCeremony>}``.
        The race winner sees ``"stored"`` and their own row; race
        losers see ``"already_claimed"`` and the EXISTING row
        (the loser's payload is discarded — write-once contract).
        """

    def cirisgraph_count_edges(self, scope: str) -> int:
        """v1.5.25 (CIRISPersist#65) — Count edges within ``scope``.

        ``scope`` is one of ``"local"``, ``"identity"``,
        ``"environment"``, ``"community"`` (the
        :class:`cirisgraph.GraphScope` SQL strings). Returns the raw
        integer.
        """

    def cirisgraph_count_nodes(self, filter_json: str) -> int:
        """v1.5.25 (CIRISPersist#65) — Count nodes matching ``filter_json``.

        ``filter_json`` is a JSON-encoded ``NodeFilter`` — same shape
        accepted by :meth:`cirisgraph_query_nodes`, including the
        v1.5.25 ``exclude`` field for the compound exclusion rule
        (``NOT (node_type = ... AND node_id LIKE ...)``) and the
        v1.6.1 ``attribute_match`` field for JSON-attribute-path
        equality / array-containment filtering:

        .. code-block:: json

            {
              "scope": "local",
              "attribute_match": {
                "path": "created_by",
                "equals_any": ["alice", "bob"],
                "array_contains_any": ["alice"]
              }
            }

        Both ``equals_any`` and ``array_contains_any`` are optional;
        when both are set they OR-combine (row matches if either arm
        does). ``path`` must be alphanumeric + underscore.

        The ``scope`` field is required (AV-47 — no implicit
        "all scopes" reads).

        Returns the raw integer (not a JSON envelope).

        Unblocks CIRISAgent 2.9.0 Phase 4
        (``COUNT(*) FROM graph_nodes`` API tile) and Phase 5
        (the agent's OBSERVER user-filter Layer 1 in
        ``memory_query_helpers.py``).
        """

    def cirisgraph_count_nodes_by_type(self, scope: str) -> str:
        """v1.5.25 (CIRISPersist#65) — Group-by-type histogram of
        nodes in ``scope``.

        Returns the JSON-encoded ``dict[str, int]`` mapping
        ``node_type`` → row count. Useful for the dashboard
        "memory composition by type" tile (replacing the agent's raw
        ``SELECT node_type, COUNT(*) FROM graph_nodes GROUP BY
        node_type`` SQL).
        """

    def cirisgraph_delete_node(self, node_id: str, scope: str, hard: bool) -> bool:
        """(derived) empirical — v0.8.0 — Soft- or hard-delete a node. Hard delete cascades edges. Returns true if a row was affected. [build-conditional: #[cfg(feature = "cirisgraph")]]"""

    def cirisgraph_get_edges_for_node(self, node_id: str, scope: str, direction: str, relationship_filter_json: str | None) -> str:
        """(derived) empirical — v0.8.0 — Incident edges from a node. Returns JSON array of GraphEdge. direction is "outgoing" | "incoming" | "both"; relationship_filter is None fo... [build-conditional: #[cfg(feature = "cirisgraph")]]"""

    def cirisgraph_get_node(self, node_id: str, scope: str) -> str | None:
        """(derived) empirical — v0.8.0 — Point-lookup one node. Returns JSON GraphNode or None. [build-conditional: #[cfg(feature = "cirisgraph")]]"""

    def cirisgraph_query_nodes(self, filter_json: str, cursor_json: str | None, limit: int) -> str:
        """(derived) empirical — v0.8.0 — Cursor-paged node listing. Returns JSON NodeListPage. AV-47: filter MUST name a scope. [build-conditional: #[cfg(feature = "cirisgraph")]]"""

    def cirisgraph_upsert_edge(self, edge_json: str, bulk_import: bool = False) -> None:
        """(derived) empirical — v0.8.0 — Insert a directed edge. Idempotent on edge_id. [build-conditional: #[cfg(feature = "cirisgraph")]]"""

    def cirisgraph_upsert_node(self, node_json: str, expected_version: int, bulk_import: bool = False) -> None:
        """(derived) empirical — v0.8.0 — Upsert a graph node with AV-48 optimistic-concurrency gate. Pass expected_version = 0 for new rows; current version for updates. [build-conditional: #[cfg(feature = "cirisgraph")]]"""

    def cirisnode_check_goal_projection(self) -> str:
        """(derived) empirical — v60.0.0 — the goals projection's from-rows rebuild check. Returns JSON {"live": n, "rebuilt": n} when byte-equal; raises naming the first row that..."""

    def cirisnode_check_ledger_projection(self, projection: str) -> str:
        """(derived) empirical — v60.0.0 — the ledger projection's from-rows rebuild check: projection is credits_ledger or expertise_ledger. Returns JSON {"live": n, "rebuilt": n}... [build-conditional: #[cfg(feature = "cirisnode")]]"""

    def cohort_active_member_keys_json(self, cohort: str, group_key_id: str) -> str:
        """(derived) empirical — #249 Cut G1 (§2) — active roster of group_key_id resolved to pinned hybrid pubkeys. Returns a JSON array of [crate::federation::types::KeyRecord]...."""

    def cohort_active_members_json(self, cohort: str, group_key_id: str) -> str:
        """(derived) empirical — #249 Cut G1 (§1) — active roster of group_key_id in cohort. Returns a JSON array of [crate::federation::cohort::RosterMember]."""

    def cohort_group_at(self, cohort: str, group_key_id: str, version: int) -> str | None:
        """(derived) empirical — #249 Cut G2 (§8) — the family/community at a specific version. Returns the [crate::federation::cohort::GroupVersion] JSON or None."""

    def cohort_group_history(self, cohort: str, group_key_id: str) -> str:
        """(derived) empirical — #249 Cut G2 (§8) — the full version chain of a family/community (superseded history + the live current). Returns a JSON array of [crate::federation..."""

    def cohort_groups_of_json(self, cohort: str, member_key_id: str) -> str:
        """(derived) empirical — #249 Cut G1 (§1) — every group in cohort that member_key_id is currently a member of. Returns a JSON array of [crate::federation::cohort::GroupRef]."""

    def cohort_lookup_group_json(self, cohort: str, group_key_id: str) -> str | None:
        """(derived) empirical — #249 Cut G1 (§1) — look up a group uniformly. Returns the [crate::federation::cohort::GroupRef] JSON, or None if unknown."""

    def correlation_get(self, correlation_id: str) -> str | None:
        """v1.5.11 — Read one correlation by id. Returns the JSON-
        encoded ``Correlation`` row or ``None`` when no matching row.
        """

    def correlation_query(
        self,
        filter_json: str,
        cursor_json: str | None,
        limit: int,
    ) -> str:
        """v1.5.11 — Cursor-paged query. Returns JSON-encoded
        ``CorrelationListPage`` (``{"items": [...], "next_cursor":
        {...}|None}``). The filter shape mirrors
        ``CorrelationFilter`` — supported fields:
        ``service_type``, ``correlation_type``, ``trace_id``,
        ``metric_name``, ``retention_policy``,
        ``agent_occurrence_id``, ``timestamp_after`` /
        ``timestamp_before`` (event-time window),
        ``updated_after`` / ``updated_before`` (row-update window).
        Cursor pagination on ``(updated_at, correlation_id)``.
        """

    def correlation_record(self, correlation_json: str) -> None:
        """v1.5.11 — Record a correlation. INSERT-OR-IGNORE keyed on
        ``correlation_id``.

        ``correlation_json`` is a JSON-encoded ``Correlation`` shape
        (see the ``ciris_persist.correlations`` module). First writer
        wins; a re-record with the same ``correlation_id`` is a
        silent no-op (idempotent retry). State advancement is the
        caller's responsibility — use ``correlation_update_status``
        to advance an in-flight row.
        """

    def correlation_update_status(
        self,
        correlation_id: str,
        new_status: str,
        response_data_json: str | None,
    ) -> bool:
        """v1.5.11 — Focused status update + optional response_data
        merge.

        ``new_status`` is one of ``pending`` / ``active`` /
        ``completed`` / ``failed`` / ``cancelled``.
        ``response_data_json`` (when not None) is decoded and stored
        into the ``response_data`` column; ``None`` preserves the
        existing value.

        Returns ``True`` when a row was updated, ``False`` when no
        matching correlation exists (no error — caller treats as
        stale id).
        """

    def count_traces(self, filter_json: str, caller_occurrence_key_id: str | None = None) -> int:
        """(derived) empirical — Granular: count distinct trace_id matching filter."""

    def deferral_get(self, message_id: str) -> str | None:
        """v1.5.14 — Point lookup. Returns JSON-encoded
        ``DeferralReport`` or ``None`` when no matching row."""

    def deferral_record(self, report_json: str) -> str:
        """v1.5.14 — Record a deferral report. ``report_json`` is a
        JSON-encoded ``DeferralReport`` (see the
        ``ciris_persist.deferral_reports`` module).

        Returns a JSON-encoded ClaimResult wire shape:
        ``{"outcome": "stored" | "already_claimed",
        "report": <DeferralReport>}``. The race winner sees
        ``"stored"`` and their own row; race losers see
        ``"already_claimed"`` and the EXISTING row.

        FK semantics: ``task_id`` must reference an existing row in
        ``cirislens.tasks``, and ``thought_id`` must reference an
        existing row in ``cirislens.thoughts``. PG: both FKs are
        DEFERRABLE INITIALLY DEFERRED so a single tx can write
        ``(task, thought, deferral_report)`` in order. SQLite: FKs
        are immediate; callers ensure parent rows exist before
        recording.
        """

    def edition2_held_reason(self, row_id: str) -> str | None:
        """v62.0.0 (CC 2.7.3) — why a held edition-2 row concludes nothing.
        ``row_id`` is 64 hex. Returns JSON ``{"row_id", "family", "tier",
        "replicated", "plane", "reason", "detail", "since_us"}``, or None
        when the row is concluded
        (its typed row is in its table) or not held. ``reason`` is a token:
        ``count_short``, ``owner_unseated``, ``steward_unproven``,
        ``amendment_digest_mismatch``, ``refold_refused``, ``refolding``. A
        ``put_edition2_statement`` that answered ``"pending"`` is held.

        Raises:
            ValueError: a malformed id.
        """

    def edition2_held_rows(self, after: str | None = None, limit: int = 1000) -> str:
        """v62.0.0 (CC 2.7.3) — the held edition-2 rows that conclude nothing,
        in row-id order after ``after`` (64 hex; None from the first), at
        most ``limit`` (clamped to 1000). Returns a JSON array of the objects
        ``edition2_held_reason`` returns.

        Raises:
            ValueError: a malformed ``after``.
        """

    def edition2_statements_since(self, cursor: str | None = None, limit: int = 1000) -> list[tuple[str, bytes]]:
        """v62.0.0 — serve the held edition-2 statements after ``cursor``, in
        this node's admission order, at most ``limit`` (clamped to 1000). Each
        item is ``(cursor, statement)``: the statement's bytes as received and
        the opaque cursor (``"<admitted_us>:<statement_id hex>"``) to pass
        back to resume after it. None starts from the first.

        Raises:
            ValueError: a malformed cursor.
        """

    def fetch_trace_events_page(self, after_event_id: int = 0, limit: int = 1000, agent_id_hash: str | None = None) -> list[Any]:
        """(derived) empirical — v0.3.5 (CIRISLens#8 ASK 3) — Page-cursor read primitive for analytical streaming. Returns up to limit trace_events rows where event_id > after_even..."""

    def get_trace_detail(self, trace_id: str, caller_occurrence_key_id: str | None = None) -> str | None:
        """(derived) empirical — Full trace reconstruction. Returns JSON-encoded TraceDetail or None. Drives /repository/traces/{trace_id}."""

    def get_trace_summary(self, trace_id: str, caller_occurrence_key_id: str | None = None) -> str | None:
        """(derived) empirical — Single-trace summary lookup. Returns JSON-encoded TraceSummary or None."""

    def incident_list(self, filter_json: str, cursor_json: str | None, limit: int) -> str:
        """(derived) empirical — v0.8.3 — Cursor-paged tenant-scoped incident listing. [build-conditional: #[cfg(feature = "cirisincident")]]"""

    def incident_record(self, incident_json: str) -> str:
        """(derived) empirical — v0.8.3 — Record an incident (correlation-keyed dedup; bumps occurrences on existing open match). Returns the incident_id of the row that took the w... [build-conditional: #[cfg(feature = "cirisincident")]]"""

    def list_attestations(self, filter_json: str, cursor_json: str | None, limit: int, caller_occurrence_key_id: str | None) -> str:
        """(derived) empirical — Bulk-list federation_attestations. Returns JSON-encoded AttestationListPage."""

    def list_attestations_by(self, attesting_key_id: str, limit: int, cursor_json: str | None = None, dimension_prefix: str | None = None) -> str:
        """(derived) empirical — v56.0.0 (CIRISPersist#1001) — federation directory: ONE PAGE of the federation-tier attestations attesting_key_id issued, newest first, as a JSON A..."""

    def list_attestations_for(self, target_key_id: str, cursor_json: str | None = None, limit: int = 100, caller_occurrence_key_id: str | None = None) -> str:
        """(derived) empirical — #135 + part of #150 — list every attestation whose subject is target_key_id (attested_key_id = target_key_id), newest-first, cursor-paged. Scope is..."""

    def list_attestations_since(self, since_rfc3339: str | None, since_id: str | None, limit: int) -> str:
        """(derived) empirical — v21.1.0 (CIRISPersist#507c) — bulk-list Attestation rows since a cursor, as a JSON array, federation tier only (the E5 invariant — a local-tier row..."""

    def list_attestations_since_by_prefixes(self, since_rfc3339: str | None, since_id: str | None, family_prefixes: list[str], limit: int) -> str:
        """(derived) empirical — v61.1.0 (CIRISPersist#1190) — list_attestations_since narrowed by family: the federation-tier rows whose family (row_type::claim_token: a scores ro..."""

    def list_canonical_servers(self) -> str:
        """(derived) empirical — v13.0.0 (CIRISPersist#372, CC 3.4.7.1) — enumerate the canonical / founding bootstrap servers as a JSON array of KeyRecords (federation_keys rows w..."""

    def list_canonical_withdrawals(self) -> str:
        """(derived) empirical — v13.1.0 (CIRISPersist#377) — the canonical-role withdrawal tombstones (V095) as a JSON array of CanonicalWithdrawals (stable-sorted by key_id) — th..."""

    def list_communities_for_member_active_json(self, member_identity_key_id: str) -> str:
        """(derived) empirical — #249 Cut A — communities member_identity_key_id is currently an active member of (roster − effective revocations). Returns JSON array of Community..."""

    def list_consent_peers(self, node_key_id: str) -> str:
        """(derived) empirical — v21.0.0 (CIRISPersist#502 E7) — federation directory: the revocation-folded consent_peer_set read. node_key_id's live consent:replication:v1 peers,..."""

    def list_families_for_member_active_json(self, member_identity_key_id: str) -> str:
        """(derived) empirical — #249 Cut A — families member_identity_key_id is currently an active member of (roster − effective revocations). Returns JSON array of Family object..."""

    def list_held_fountain_content(self, publisher_key_id: str) -> str:
        """(derived) empirical — v8.0.0 (CIRISPersist#227) — typed degraded read of a fountain content unit, JSON-over-FFI. Returns a JSON string:"""

    def list_owner_bindings_since(self, since_rfc3339: str | None, since_id: str | None, limit: int) -> str:
        """(derived) empirical — v61.1.0 (CIRISPersist#1163, CC 5.4.6) — the announced-roster change feed: after the serve position (since_rfc3339, since_id), one item per node who..."""

    def list_revocations(self, filter_json: str, cursor_json: str | None, limit: int, caller_occurrence_key_id: str | None) -> str:
        """(derived) empirical — Bulk-list federation_revocations. Returns JSON-encoded RevocationListPage."""

    def list_tasks(self, filter_json: str, cursor_json: str | None, limit: int, caller_occurrence_key_id: str | None) -> str:
        """(derived) empirical — Page through tasks, each task carrying its component trace summaries. Drives task-axis views (qa-eval, discord, wakeup, real-user). Returns JSON-en..."""

    def list_trace_summaries(self, filter_json: str, cursor_json: str | None = None, limit: int = 100, caller_occurrence_key_id: str | None = None) -> str:
        """(derived) empirical — Lens-bleeding endpoint /repository/traces driver. Returns a JSON string of TraceListPage."""

    def owner_of_json(self, key_id: str) -> str:
        """(derived) empirical — v13.2.0 (CIRISPersist#378, CC 3.2 rc2 single-owner) — the single responsible owner of key_id, purpose-filtered to the owner-binding sub-relation →..."""

    def purge_dry_run_json(self, selection_json: str) -> str:
        """(derived) empirical — v54.1.0 (CIRISPersist#1046, CSD-108) — dry run a steward purge. selection_json is a tagged selection: {"kind": "by_actor", "key_id": …}, {"kind": "..."""

    def purge_status_json(self, notice_id: str) -> str:
        """(derived) empirical — v54.1.0 (CIRISPersist#1046) — a purge's state on this node's clock (incomplete / executed / settled / finalized), its settle instant, its tombstone..."""

    def revocations_for(self, revoked_key_id: str) -> str:
        """(derived) empirical — Federation directory: list revocations targeting revoked_key_id."""

    def secrets_get_filter_config(self) -> str:
        """(derived) empirical — v0.6.1 — Read current filter pattern catalog. Returns JSON-encoded FilterConfig. [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_get_service_stats(self) -> str:
        """(derived) empirical — v0.6.1 — Service-wide observability stats. Returns JSON-encoded SecretsServiceStats. [build-conditional: #[cfg(feature = "secrets")]]"""

    def secrets_list_stored(self, limit: int, filter_json: str) -> str:
        """(derived) empirical — v0.6.1 — Metadata-only listing. Returns JSON array of SecretReference. [build-conditional: #[cfg(feature = "secrets")]]"""

    def send_set_for_json(self, key_id: str, cohort_scope: str) -> str:
        """(derived) empirical — v46.3.0 (CIRISPersist#884, FSD/SELF_COLLECTIVE_TRANSFER.md §4) — the send set of key_id for a record at cohort_scope: the consent peers (consent_pe..."""

    def service_token_revocation_list(self) -> str:
        """v1.5.23 (CIRISPersist#64) — List ALL revoked tokens.

        Returns the JSON-encoded ``list[RevokedServiceToken]``.
        Agent caches in memory on startup; this method runs once at
        boot. Order unspecified (caller indexes by token_hash).
        """

    def steward_binding_chain_json(self, key_id: str) -> str:
        """(derived) empirical — #249 Cut B — the steward-binding PATH (user → … → key_id, anchor-first) for audit — the chain, not just the endpoints. Returns a JSON array of key_..."""

    def steward_bindings_of_json(self, key_id: str) -> str:
        """(derived) empirical — #249 Cut B — the user-role key(s) that steward-bind key_id (who key_id is steward-bound TO). Returns a JSON array of key_ids; empty when key_id is..."""

    def task_delete(self, task_id: str) -> bool:
        """v1.5.9 — Delete a task by id.

        Returns ``True`` if a row was deleted, ``False`` on
        missing/already-deleted (idempotent). FK-protected: children
        pointing at this row reject the delete as Conflict.
        """

    def task_get(self, task_id: str) -> str | None:
        """v1.5.9 — Read one task by id. Returns the JSON-encoded
        ``Task`` row or ``None`` if no matching row exists.
        """

    def task_list(
        self,
        filter_json: str,
        cursor_json: str | None,
        limit: int,
    ) -> str:
        """v1.5.9 — Cursor-paged task listing. Returns the JSON-encoded
        ``TaskListPage`` ({"items": [...], "next_cursor": {...}|None}).

        ``filter_json`` accepts (all optional): ``agent_occurrence_id``,
        ``status``, ``channel_id``, ``parent_task_id``,
        ``updated_after``, ``updated_before``, and as of v1.5.21
        (CIRISPersist#62) ``created_before`` / ``created_after``
        (RFC 3339 timestamps; emitted as SQL ``created_at < ?`` /
        ``created_at >= ?`` predicates so callers don't paginate
        whole occurrences and filter in Python).
        """

    def task_update_status(
        self,
        task_id: str,
        new_status: str,
        outcome_json: str | None,
    ) -> bool:
        """v1.5.9 — Focused status update + optional outcome merge.

        ``new_status`` is one of ``pending`` / ``active`` /
        ``completed`` / ``failed`` / ``deferred`` / ``rejected`` /
        ``cancelled``. The first six are exactly CIRISAgent's
        ``TaskStatus``; ``cancelled`` is persist-only. As of v41.2.0
        (CIRISPersist#810) this set is a SUPERSET of the agent's and
        stays one — before that, ``rejected`` was refused like a typo
        and the caller's task stayed ``active`` forever
        (CIRISAgent#1077).
        ``outcome_json`` (when not None) is decoded and stored into the
        ``outcome_json`` column; ``None`` preserves the existing value.

        Returns ``True`` when a row was updated, ``False`` when no
        matching task exists (no error — caller treats as stale id).
        """

    def task_upsert(self, task_json: str) -> str:
        """v1.5.9 — Idempotent upsert keyed on ``task_id``.

        ``task_json`` is a JSON-encoded ``Task`` shape (see the
        ``ciris_persist.tasks`` module). Re-insert with the same
        payload is a no-op; re-insert with differing payload
        overwrites the mutable columns and preserves ``created_at``.

        Returns the JSON-encoded ``TaskUpsertOutcome`` envelope
        ``{"outcome": "stored" | "already_exists", "task": <Task>}``
        (v1.5.22, CIRISPersist#61). ``stored`` carries the
        canonical post-upsert row (caller's ``task_id`` wins).
        ``already_exists`` carries the EXISTING row when the V036
        unique index on ``(agent_occurrence_id,
        context_json->>'correlation_id')`` would have been violated
        by a fresh ``task_id`` — caller reconciles to the canonical
        ``task_id``. The ``already_exists`` outcome only fires when
        ``context.correlation_id`` is set; rows without one insert
        normally as ``stored``.

        **Breaking change in v1.5.22:** prior versions returned
        ``None``. Callers that ignored the return value continue to
        work; callers that want dedup-detection use the new envelope.
        """

    def thought_delete(self, thought_id: str) -> bool:
        """v1.5.20 (CIRISPersist#60) — Delete a thought by id.

        Returns ``True`` if a row was deleted, ``False`` on missing or
        already-deleted (idempotent). The self-FK on
        ``parent_thought_id`` rejects the delete with ``Conflict`` if
        children exist — caller deletes leaves-first or walks
        :meth:`thought_get_descendants` first. The cascade on
        ``source_task_id`` (V035) is the inverse direction:
        :meth:`task_delete` of a parent task automatically cascades
        its thoughts.
        """

    def thought_get(self, thought_id: str) -> str | None:
        """v1.5.10 — Read one thought by id. Returns the JSON-encoded
        ``Thought`` row or ``None`` if no matching row exists.
        """

    def thought_get_descendants(self, thought_id: str) -> str:
        """v1.5.10 — Walk the ``parent_thought_id`` chain rooted at
        ``thought_id``.

        Returns the JSON-encoded ``list[Thought]`` (root + transitive
        descendants) ordered by ``(thought_depth ASC, thought_id ASC)``.
        Empty list when the root has no matching row (not an error).
        Uses a recursive CTE on both backends.
        """

    def thought_list(
        self,
        filter_json: str,
        cursor_json: str | None,
        limit: int,
    ) -> str:
        """v1.5.10 — Cursor-paged thought listing. Returns the
        JSON-encoded ``ThoughtListPage``
        ({"items": [...], "next_cursor": {...}|None}).

        ``filter_json`` accepts (all optional): ``source_task_id``,
        ``status``, ``agent_occurrence_id``, ``parent_thought_id``,
        ``updated_after``, ``updated_before``, and as of v1.5.21
        (CIRISPersist#62) ``created_before`` / ``created_after``
        (RFC 3339 timestamps; SQL ``created_at`` range predicate
        emitted server-side).
        """

    def thought_update_status(
        self,
        thought_id: str,
        new_status: str,
        final_action_json: str | None,
    ) -> bool:
        """v1.5.10 — Focused status update + optional final_action
        merge.

        ``new_status`` is one of ``pending`` / ``processing`` /
        ``completed`` / ``failed`` / ``deferred``.
        ``final_action_json`` (when not None) is decoded and stored
        into the ``final_action_json`` column; ``None`` preserves the
        existing value.

        Returns ``True`` when a row was updated, ``False`` when no
        matching thought exists (no error — caller treats as stale
        id).
        """

    def thought_upsert(self, thought_json: str) -> None:
        """v1.5.10 — Idempotent upsert keyed on ``thought_id``.

        ``thought_json`` is a JSON-encoded ``Thought`` shape (see the
        ``ciris_persist.thoughts`` module). Re-insert with the same
        payload is a no-op; re-insert with differing payload
        overwrites the mutable columns and preserves ``created_at``.
        """

    def ticket_get(self, ticket_id: str) -> str | None:
        """v1.5.13 — Point lookup. Returns JSON-encoded ``Ticket`` or
        ``None`` when no matching row."""

    def ticket_list(
        self,
        filter_json: str,
        cursor_json: str | None,
        limit: int,
    ) -> str:
        """v1.5.13 — Cursor-paged query. Returns JSON-encoded
        ``TicketListPage`` (``{"items": [...], "next_cursor":
        {...}|None}``). The filter shape mirrors ``TicketFilter`` —
        supported fields: ``sop``, ``ticket_type``, ``status``,
        ``email``, ``agent_occurrence_id``, ``automated``,
        ``deadline_before`` (due-deadline scan; only tickets with a
        non-NULL deadline at or before this timestamp),
        ``last_updated_after`` / ``last_updated_before``
        (row-update window). Cursor pagination on
        ``(last_updated, ticket_id)``, newest-first.
        """

    def ticket_update_status(
        self,
        ticket_id: str,
        new_status: str,
        completed_at_iso: str | None = None,
        notes: str | None = None,
    ) -> bool:
        """v1.5.13 — Focused status update. ``new_status`` is the
        lowercase snake_case wire format. Optional
        ``completed_at_iso`` (RFC 3339) — on terminal-state
        transitions (``completed`` / ``cancelled`` / ``failed``)
        the caller supplies the timestamp; the trait doesn't enforce.
        Optional ``notes`` overwrites the existing value when
        supplied (``None`` preserves the existing value). Bumps
        ``last_updated`` to NOW.

        Returns ``True`` when a row was updated, ``False`` when no
        matching ticket (no error — callers treat as stale id).
        """

    def ticket_upsert(self, ticket_json: str) -> None:
        """v1.5.13 — Upsert a ticket. ``ticket_json`` is a
        JSON-encoded ``Ticket`` (see the ``ciris_persist.tickets``
        module). INSERT on first call, UPDATE on conflict by
        ``ticket_id``. All columns except ``created_at`` and
        ``submitted_at`` overwrite on conflict; both creation-time
        columns are preserved.

        Note: the ``status`` field on the wire is lowercase
        snake_case 8-value (``"pending"`` / ``"assigned"`` /
        ``"in_progress"`` / ``"blocked"`` / ``"deferred"`` /
        ``"completed"`` / ``"cancelled"`` / ``"failed"``) — matches
        the SQL CHECK vocabulary directly. ``priority`` is 1-10
        (default 5). ``agent_occurrence_id`` default is
        ``"__shared__"`` (cross-occurrence work items).
        """

    def accord_roster_json(self) -> str:
        """(derived) empirical — v62.0.5 (CSD-067 §2 `accord:holders`) — who the accord is on this node, as JSON: held, family_key_id, tips, forked, holders, seats, threshold {m, n}. Only what the bundle in force SIGNS is served (no holder names, no key bytes); nothing held answers held: false, never an error..."""

    def trust_root_statements_response_json(self) -> str:
        """(derived) empirical — v50.0.0 (CIRISPersist#926) — the CC 5.3.4 body (GET /v1/trust-root/statements), as JSON {"statements": [hex, …]}: the held named rows and voices of eac..."""

    def tsdb_query_summary_nodes(
        self,
        node_type: str,
        level: str,
        tenant_id: str,
        from_rfc3339: str,
        to_rfc3339: str,
    ) -> str:
        """v1.6.2 (CIRISPersist#68) — Read typed summary nodes by
        ``node_type``. Returns a JSON ``list[dict]`` — each entry is
        the raw ``attributes`` JSON for one matching summary row.

        ``node_type`` is one of
        ``"task_summary" | "conversation_summary" |
        "trace_summary" | "audit_summary"``.

        Callers deserialize the dict per summary type
        (``TaskSummary``, ``ConversationSummary``, ``TraceSummary``,
        ``AuditSummary``) on their side — persist doesn't enforce
        the per-type Python class because the agent owns those.

        ``level`` filters ``consolidation_level``; ``tenant_id``
        matches ``attributes.tenant_id``; ``from_rfc3339`` /
        ``to_rfc3339`` bracket ``attributes.period_start``
        (half-open). Results ordered by ``period_start ASC``.

        Empty list when no rows match (not an error).
        """

    def wa_cert_get(self, wa_id: str) -> str | None:
        """v1.5.19 — Point lookup by ``wa_id``. Returns JSON-encoded
        ``WaCert`` or ``None`` when no row matches.
        """

    def wa_cert_get_by_kid(self, jwt_kid: str) -> str | None:
        """v1.5.19 — JWT verification hot path. Lookup by
        ``jwt_kid`` via the unique ``wa_cert_jwt_kid`` index.
        Returns JSON-encoded ``WaCert`` or ``None``.
        """

    def wa_cert_get_by_oauth(
        self, oauth_provider: str, oauth_external_id: str
    ) -> str | None:
        """v1.5.19 — OAuth login path. Lookup by
        ``(oauth_provider, oauth_external_id)`` via the partial
        ``wa_cert_oauth`` index. Returns JSON-encoded ``WaCert`` or
        ``None``.
        """

    def wa_cert_list_by_role(self, role: str, limit: int) -> str:
        """v1.5.19 — Role-based listing. ``role`` is the lowercase
        SQL string (``root`` | ``authority`` | ``observer``).
        Returns JSON-encoded ``list[WaCert]`` of certs with
        ``active = True`` filtered by role. Ordered
        ``created DESC, wa_id DESC``. Hits the partial
        ``wa_cert_role_active`` index.
        """

    def wa_cert_update_last_login(
        self, wa_id: str, login_time_iso: str
    ) -> bool:
        """v1.5.19 — Last-login bookkeeping. ``login_time_iso`` is
        an RFC 3339 timestamp string. Returns ``True`` if the row
        was updated; ``False`` if ``wa_id`` doesn't exist.
        """


    # ==============================================================
    # AXIOTIC  (descriptive)
    # Varying one of these re-ranks outcomes without newly permitting any act.
    # ==============================================================

    def list_scores(self, filter_json: str, cursor_json: str | None = None, limit: int = 100, caller_occurrence_key_id: str | None = None) -> str:
        """(derived) axiotic — v17.4.0 (FSD-005 Appendix C) — the durable scores LIST read. Ordered subject+dimension seek over the V106 projection; the §4.3 gate is built from c..."""

    def resolve_scores(self, filter_json: str, policy: str, trace: bool = False, caller_occurrence_key_id: str | None = None) -> str:
        """(derived) axiotic — v17.4.0 (FSD-005 Appendix C) — the durable scores RESOLVE read: the composed verdict (band + n's + open trace). Runs the precedence + CC 4.4.2 pola..."""

    # ==============================================================
    # PROCEDURAL  (descriptive)
    # Varying one of these changes orchestration — when and by whom, not what is true.
    # ==============================================================

    def accord_rescan_needed_json(self) -> str:
        """v62.0.0 (RL-fix1) — the feeds to re-pull for accord rows skipped
        while this node held no accord root: a JSON list of ``{"plane",
        "peer", "from_position", "skipped_at_ms"}``, empty until a genesis
        bundle is in force. Re-pull each feed from ``from_position``, then
        call ``ack_accord_rescan``.
        """

    def ack_accord_rescan(self, plane: str, peer: str, from_position: str) -> bool:
        """v62.0.0 (RL-fix1) — the host re-pulled ``plane`` from ``peer`` past
        ``from_position``: clear that watermark. ``False`` when none matches.
        """

    def audit_seal_entry(self, entry_json: str) -> str:
        """v62.0.0 — Seal an audit entry with this engine's composite key:
        sets `actor_id` to the engine's identity-ref, truncates
        `recorded_at` to µs, fills `entry_hash`, and signs the entry's
        preimage (`audit_signing_preimage`) with ONE ML-DSA-65-Ed25519
        composite. Returns the sealed entry JSON for `audit_record_entry`.
        Raises `ValueError` with no local signer, for a malformed entry, an
        `actor_id` naming another signer, or a signer with no ML-DSA-65 half.
        """

    def detection_draft(self, event_json: str, subject: str | None = None) -> str:
        """(derived) procedural — v62.0.0 (v62 P8-fix10; CC 3.4.8) — a detection drafted for its detector's pen (Lens, an external detector): the detection:{detector} statement's pa..."""

    def maintain(self, force_vacuum: bool = False) -> str:
        """(derived) procedural — v1.2.0 (CIRISPersist#48) — Run the maintenance umbrella: vacuum → archive_expired(SubstrateDefault). Returns a JSON-encoded MaintenanceReport. Prun..."""

    def promote_consented_backlog(self) -> dict[str, Any]:
        """(derived) procedural — v21.2.0 (CIRISPersist#509 FLOOR) — run the promote-on-consent sweep ON DEMAND: the same idempotent Engine::promote_consented_backlog primitive the... [build-conditional: #[cfg(any(feature = "postgres", feature = "sqlite"))]]"""

    def run_legacy_graph_migration(self, options_json: str) -> str:
        """v1.6.4 (CIRISPersist#70) — Absorb the A0a legacy-graph
        migration. Reads ``public.graph_nodes`` + ``public.graph_edges``
        (legacy 2.8.x agent schema) and re-upserts into
        ``cirisgraph.nodes`` / ``cirisgraph.edges``.

        ``options_json`` is a JSON-encoded ``LegacyMigrationOptions``::

            {"dry_run": false,
             "attributes_cap_bytes": 1048576,
             "legacy_schema": "public",
             "stop_after_errors": 100}

        All fields optional; ``{}`` decodes to safe defaults
        (``dry_run=False``, default 1 MiB cap, ``legacy_schema="public"``,
        ``stop_after_errors=100``).

        Returns the JSON-encoded ``LegacyMigrationStats``::

            {"outcome": "ok" | "errors" | "partial",
             "nodes_read": int, "nodes_written": int,
             "nodes_skipped_already_present": int,
             "nodes_skipped_too_large": int,
             "edges_read": int, "edges_written": int,
             "edges_skipped_already_present": int,
             "edges_skipped_dangling_fk": int,
             "errors": int,
             "first_error_at_node_id": str | null,
             "first_error_message": str | null}

        ``first_error_message`` (v1.6.5, CIRISPersist#72) carries the
        human-readable text of the first error so callers can
        diagnose without bisecting.

        v1.6.5 also fixes the legacy ``timestamp without time zone``
        column type: the pre-v2.9.0 agent schema declares
        ``graph_nodes.created_at`` / ``updated_at`` as naive
        timestamps. The reader now casts them ``::text`` and parses
        both naive (UTC-assumed) and offset-bearing forms — earlier
        versions errored on every node against a real legacy
        Postgres database.

        v1.6.6 (CIRISPersist#73): legacy ``graph_edges.edge_id`` is
        arbitrary ``text``, but ``cirisgraph.edges.edge_id`` is a
        ``uuid`` column. Non-UUID legacy edge ids are now mapped to
        a deterministic UUIDv5 (valid-UUID ids pass through
        verbatim) — applied on both backends so a legacy DB migrates
        to identical edge ids regardless of target. Earlier versions
        errored on every non-UUID edge.

        Per-row decision tree:

        - Lowercase legacy scope values are normalized to UPPERCASE
          before lookup against the ``cirisgraph`` schema's CHECK
          constraint.
        - Attributes JSON is re-serialized and size-checked against
          ``attributes_cap_bytes`` (default 1 MiB). Over-cap rows
          increment ``nodes_skipped_too_large`` and do NOT call
          ``upsert_node``.
        - ``dry_run=True`` reads + parses + size-checks every row
          but does NOT write.
        - The underlying ``upsert_node`` is called with
          ``bulk_import=true`` so the graph layer's AV-45 cap is
          bypassed — this method re-checks against the operator-
          supplied bound itself so the count stays honest.
        - ``stop_after_errors=Some(n)`` halts the per-row loop once
          the error count reaches ``n`` (default 100). Partial
          progress is still returned (with ``outcome="partial"`` if
          any nodes were written, ``"errors"`` otherwise).

        Idempotent — re-running is safe (existing substrate rows
        are skipped via ``expected_version`` / PK semantics). On
        SQLite, if the legacy tables are absent (fresh install that
        never ran the 2.8.x agent), returns a zeroed-counter
        ``outcome="ok"`` so the agent's bootstrap path can proceed.

        Replaces the agent-side ``tools/ops/migrate_to_persist.py``
        psycopg2/sqlite3 reader so CIRISAgent can drop both deps
        from production ``requirements.txt`` (CIRISAgent#763 Phase 5
        close-out — the LAST raw-SQL gap in CIRISAgent 2.9.0).
        """

    def settle_instant_forms_json(self) -> str:
        """(derived) procedural — v61 (CC 2.6.2) — run the open-time instant-form pass now and return its counts as JSON: {scanned, violations, healed, already_healed, heal_refused,..."""

    def sign_draft(self, draft_json: str) -> bytes:
        """(derived) procedural — v62.0.0 (v62 P8-fix10) — sign a drafted statement with this engine's composite key (ML-DSA-65 + Ed25519): draft_json is a draft as detection_draft..."""

    def task_try_claim_shared(self, task_json: str) -> str:
        """v1.5.9 — Atomic INSERT-OR-IGNORE claim keyed on ``task_id``.

        Returns the JSON wire-shape
        ``{"outcome": "stored" | "already_claimed", "task": <Task>}``.
        First caller wins with ``"stored"``; subsequent callers get
        ``"already_claimed"`` carrying the EXISTING row (not the
        caller's payload).
        """

    def telemetry_consolidate_period(self, req_json: str) -> str:
        """(derived) procedural — v0.8.2 — Run 6-hour rollup for one (period, tenant) window. AV-53 stale-lock auto-break; AV-54 TEMPORAL_NEXT chain. Returns JSON ConsolidationOutcome. [build-conditional: #[cfg(feature = "telemetry")]]"""

    def tsdb_consolidate_audit(self, req_json: str) -> str:
        """v1.6.2 (CIRISPersist#68) — Consolidate audit-log rows into
        an ``audit_summary`` graph node.

        Aggregates ``cirislens.audit_log`` over the window. The
        audit_log schema uses ``tenant_id`` directly (NOT
        ``agent_occurrence_id``) and ``recorded_at`` (NOT
        ``created_at``) per the V014 column shape. Builds a
        ``by_action_type`` histogram + total count + distinct
        ``actor_id`` count.

        Emits an ``AuditSummary`` JSON ``attributes`` blob:

        .. code-block:: json

            {
              "tenant_id": "...",
              "period_start": "...",
              "period_end":   "...",
              "total_events": 12,
              "by_action_type": {"task_signed": 6, "config_changed": 2},
              "unique_actors": 4,
              "consolidation_level": "basic"
            }

        Returns the JSON-encoded ``TypedConsolidationOutcome``.
        """

    def tsdb_consolidate_conversations(self, req_json: str) -> str:
        """v1.6.2 (CIRISPersist#68) — Consolidate conversation-shaped
        service correlations into a ``conversation_summary`` graph
        node.

        Filters ``cirislens.service_correlations`` to rows whose
        ``action_type`` is one of ``speak | observe | speak_action |
        observe_action`` (case-insensitive). Counts total matches +
        distinct ``request_data->>'actor_id'`` over the window
        (scoped by ``agent_occurrence_id = tenant_id``).

        Emits a ``ConversationSummary`` JSON ``attributes`` blob:

        .. code-block:: json

            {
              "tenant_id": "...",
              "period_start": "...",
              "period_end":   "...",
              "total_messages": 17,
              "unique_actors": 3,
              "consolidation_level": "basic"
            }

        Returns the JSON-encoded ``TypedConsolidationOutcome``.
        """

    def tsdb_consolidate_tasks(self, req_json: str) -> str:
        """v1.6.2 (CIRISPersist#68) — Consolidate task source data
        over the request's period window into a ``task_summary``
        graph node.

        ``req_json`` is a JSON-encoded ``ConsolidationRequest`` — same
        shape ``telemetry_consolidate_period`` accepts:

        .. code-block:: json

            {
              "tenant_id": "agent-datum",
              "period_start": "2026-05-19T00:00:00Z",
              "period_end":   "2026-05-19T06:00:00Z",
              "locked_by":    "tsdb-worker",
              "level":        "basic"
            }

        Aggregates ``cirislens.tasks`` (status histogram, total) +
        ``cirislens.thoughts`` (mean ``thought_depth``) over the
        window, filtered by ``agent_occurrence_id = tenant_id``.
        UPSERTs one ``task_summary`` row into ``cirisgraph.nodes``
        (scope ``ENVIRONMENT``) carrying a ``TaskSummary`` JSON
        ``attributes`` blob:

        .. code-block:: json

            {
              "tenant_id": "agent-datum",
              "period_start": "...",
              "period_end":   "...",
              "total_tasks": 42,
              "by_status": {"completed": 30, "failed": 2, ...},
              "mean_thought_depth": 1.8,
              "consolidation_level": "basic"
            }

        Returns the JSON-encoded ``TypedConsolidationOutcome``
        (``{"summary_written": bool, "source_rows": int}``).

        Final blocker for CIRISAgent 2.9.0 Phase 3b — the agent's
        TSDB pipeline emits these typed summaries alongside the
        metric ``tsdb_summary`` so the UI can surface per-period
        task / conversation / trace / audit rollups.
        """

    def tsdb_consolidate_traces(self, req_json: str) -> str:
        """v1.6.2 (CIRISPersist#68) — Consolidate trace-shaped
        service correlations into a ``trace_summary`` graph node.

        Filters ``cirislens.service_correlations`` where
        ``correlation_type = 'trace'`` over the window (scoped by
        ``agent_occurrence_id = tenant_id``). Builds a
        ``by_action_type`` histogram + total count.

        Emits a ``TraceSummary`` JSON ``attributes`` blob:

        .. code-block:: json

            {
              "tenant_id": "...",
              "period_start": "...",
              "period_end":   "...",
              "total_traces": 8,
              "by_action_type": {"call": 5, "tool_invoke": 3},
              "consolidation_level": "basic"
            }

        Returns the JSON-encoded ``TypedConsolidationOutcome``.
        """

    def voice_draft(self, row_id: str, signer_iss: str) -> str:
        """(derived) procedural — v62.0.0 (v62 P8-fix5) — a held row's voice, drafted for a hardware or remote second signer (signer_iss, its identity-ref): JSON {protected, payload..."""


    # ==============================================================
    # PRAGMATIC  (descriptive)
    # Varying one of these changes register or address, not content.
    # ==============================================================

    def dial_hints_for_json(self, node: str) -> str:
        """v62.0.0 (RL-fix2) — the dial hint held for ``node`` as JSON (the
        ``list_dial_hints_json`` entry shape), or ``null``.
        """

    def list_dial_hints_json(self) -> str:
        """v62.0.0 (RL-fix2) — every dial hint held, by node: ``[{"node",
        "transport_identity_hex", "hints": [{"tag", "body_hex"}],
        "identity", "kind", "recorded_at_ms"}]``.
        """

    def remove_dial_hints(self, node: str) -> bool:
        """v62.0.0 (RL-fix2) — remove a contact's dial hint (call it when the
        contact is removed). ``False`` when none was held.
        """

    def secrets_encrypt(self, plaintext: str) -> str:
        """(derived) pragmatic — v0.6.1 — Direct AES-GCM encrypt. Returns base64(salt || nonce || ciphertext). [build-conditional: #[cfg(feature = "secrets")]]"""

class ScoringFactorStream:

    # ==============================================================
    # STRUCTURAL  (BINDING)
    # Varying one of these breaks the process, the handle, or dispatch — the machine stops working.
    # ==============================================================

    def __aiter__(self) -> ScoringFactorStream:
        """``async for`` entry point — returns self."""

    def __anext__(self) -> Any:
        """The next per-agent aggregate JSON, wrapped in an already-resolved
        asyncio future; raises ``StopAsyncIteration`` when the buffer drains.

        Typed ``Any`` and not ``Awaitable[str]`` deliberately: the object is
        an ``asyncio.Future`` built at call time, and the annotation a checker
        needs here is whatever ``await`` accepts. ``async for x in stream``
        binds ``x`` to ``str``.
        """

    def __iter__(self) -> ScoringFactorStream:
        """Sync iterator entry point — the same pre-computed buffer, for
        callers outside an event loop (tests, batch tools)."""

    def __len__(self) -> int:
        """Number of buffered per-agent rows. Counts what was BUFFERED, which
        is not what was requested — read :meth:`summary` for skipped/aborted."""

    def __next__(self) -> str | None:
        """The next per-agent aggregate JSON, or ``None`` (``StopIteration``)
        once the buffer is drained."""


    # ==============================================================
    # EPISTEMIC  (descriptive)
    # Varying one of these changes how uncertainty is held — bands, absence, liveness.
    # ==============================================================

    def summary(self) -> str:
        """(derived) epistemic — The terminal StreamSummary JSON (emitted/skipped/aborted/ cache_hit/evaluated_at_unix_ms). Read after the loop completes."""


# ====================================================================
# MODULE-LEVEL FUNCTIONS
# ====================================================================

# ==================================================================
# STRUCTURAL  (BINDING)
# Varying one of these breaks the process, the handle, or dispatch — the machine stops working.
# ==================================================================

def _test_inject_panic(panic_msg: str) -> None:
    """v0.5.4 (CIRISPersist#29) — deliberately panic inside Rust so the Python
    regression suite can assert the panic crosses the FFI as
    :class:`LensQueryError` rather than aborting the interpreter.

    **Build-conditional and test-only** — present only under the
    ``test-panic`` Cargo feature. Never in a release wheel.
    """

def engine_teardown_wait(timeout_seconds: float = 10.0) -> str:
    """v24.3.0 (CIRISPersist#572) — block until every in-flight engine
    teardown has finished.

    Returns ``"drained"`` if the process is quiescent (no teardown
    still running) or ``"timed_out"`` if one is still going after
    ``timeout_seconds``.

    This is the second half of the fixture recipe #572 exists to
    enable, replacing a ``time.sleep(0.2)`` guess::

        reset_engine(); del engine; gc.collect(); engine_teardown_wait()

    The wait is performed with the GIL released, so it cannot wedge
    the interpreter and a watchdog can still fire through it.
    """

def engine_teardowns_in_flight() -> int:
    """v24.3.0 (CIRISPersist#572) — how many engine teardowns are
    still winding down, right now.

    ``0`` means the process is quiescent. Cheap and non-blocking —
    for assertions and diagnostics; use :func:`engine_teardown_wait`
    when you want to *wait* rather than observe.
    """

def install_panic_logger() -> bool:
    """v3.12.x (CIRISPersist#156) — arm the panic-logging hook by hand;
    ``True`` if it is active, ``False`` if ``CIRIS_PERSIST_PANIC_LOG`` was
    unset at call time.

    **Build-conditional** — see :func:`panic_count`.
    """

def panic_count() -> int:
    """v3.12.x (CIRISPersist#156) — panics captured by the logging hook since
    process start; ``0`` if the hook was never armed.

    **Build-conditional** — present only in wheels built with the
    ``debug-tools`` Cargo feature, which release wheels do not set. A stub
    cannot express that, so guard with ``hasattr(ciris_persist, "panic_count")``
    rather than trusting this declaration.
    """

def reset_engine(timeout_seconds: float = 10.0) -> str:
    """v1.10.1 (CIRISPersist#88) — handle-free reset of the
    process-singleton engine.

    Closes and un-pins whatever engine is the current process
    singleton so the next ``Engine(...)`` constructs cleanly with any
    config. Unlike :meth:`Engine.close` it needs no ``Engine``
    handle, so it recovers the "orphan" case — a fixture that
    dropped its Python reference without closing. A no-op when no
    engine is pinned; idempotent and safe under repeated
    reset/construct cycles.

    **v24.3.0 (CIRISPersist#572) — BEHAVIOURAL CHANGE, and it is the
    reason this signature is worth reading.** This used to free the
    slot *synchronously* and return ``None``. It now returns one of
    ``"drained"`` / ``"deferred"`` / ``"timed_out"`` / ``"no_engine"``
    (see :meth:`Engine.close_blocking`), and ``"deferred"`` is the
    common case whenever another handle is still alive. Waiting
    synchronously for teardown while holding the GIL is exactly the
    wedge #572 fixed, so the wait is now bounded and reported rather
    than silently performed.

    A caller that wants the old "it is really gone now" guarantee
    follows up with :func:`engine_teardown_wait`.

    Intended for consumer test-suite isolation (call it in fixture
    teardown) and as a deterministic teardown door for in-process
    cohabitation.
    """


# ==================================================================
# DEONTIC  (BINDING)
# Varying one of these changes what the mesh permits — a wrong entry here is a security finding.
# ==================================================================

def accord_threshold_for(roster_size: int) -> int:
    """(derived) deontic — v60.1.0 (CIRISPersist#1117; CC 4.2.6) — the accord threshold over a standing roster of roster_size holders: the strict majority roster_size // 2 +..."""


# ==================================================================
# AXIOMATIC  (BINDING)
# Varying one of these changes the decomposition premise two repos are cross-checking.
# ==================================================================

def namespace_manifest_version() -> str:
    """v21.7.0 (CIRISPersist#519) — the vendored namespace-supersets manifest
    version (``_meta.manifest_version``).

    Axiomatic: a cross-repo harness asserts every wheel pins the
    byte-identical manifest cut. Two processors on different cuts are not
    running the same experiment.
    """

def transform_algebra_hash() -> str:
    """v21.7.0 (CIRISPersist#519) — the pinned ``TRANSFORM_ALGEBRA_HASH``, the
    third leg of the manifest-hash tripod.

    Axiomatic: cross-checked against the other processors' pinned copies.
    """


# ==================================================================
# EMPIRICAL  (descriptive)
# Varying one of these makes a checkable, re-derivable world-fact wrong.
# ==================================================================

def set_caller_scope(label: str | None = None) -> str | None:
    """(derived) empirical — v61.1.0 (CIRISPersist#1235) — set the caller label this thread's door reads are credited to in Engine.telemetry_snapshot()["callers"], and return t..."""


# ==================================================================
# PROCEDURAL  (descriptive)
# Varying one of these changes orchestration — when and by whom, not what is true.
# ==================================================================

def dimension_rejection_is_retryable(reason: str) -> bool:
    """(derived) procedural — v60.1.0 (CIRISPersist#1064, CIRISEdge) — may a later re-offer of the row a federation_dimension_rejected refusal named succeed? reason is the refus..."""

def earlier_form_doors_shut() -> bool:
    """v62.0.0 (CC 2.6.1.12) — are the earlier-form doors shut on this build?
    False until the switch flips; then every earlier-form JSON door raises
    ``ValueError("federation_malformed_row: <plane>: earlier_form_object ...")``
    before it decodes its object."""

def jcs_canonicalize(doc: "str | bytes") -> bytes:
    """v63.0.0 — canonicalize one JSON document to its RFC 8785 (JCS) bytes.

    No engine, runtime, store or global state; thread-safe; the GIL is not
    released. Replaces the ``ciris_verify_jcs_canonicalize`` export CIRISVerify
    24.0.0 deletes.

    Input: ``str``, or ``bytes`` holding UTF-8, of ONE JSON document (any
    value). It is parsed with serde_json and serialized with
    ``serde_jcs::to_vec``; the signing-epoch gate ``ceg_produce_canonicalize``
    applies is NOT consulted, so the output is always JCS.

    Output: ``bytes``. Members are sorted by UTF-16 code units, there is no
    whitespace, and non-ASCII is literal UTF-8: a literal character and its
    ``\\uXXXX`` escape in the input give the same bytes.

    Raises ``ValueError`` (message starts ``jcs_canonicalize:``) for bytes that
    are not UTF-8, for text that is not one JSON document (``NaN``,
    ``Infinity``, ``-Infinity``, a BOM, trailing text, a lone surrogate escape,
    nesting past 128 levels), and for a canonicalization failure. Raises
    ``TypeError`` for any other input type. A Rust panic is raised, never
    propagated.

    Edge cases, pinned by tests: duplicate object keys, the LAST wins
    (``{"a":1,"a":2}`` gives ``{"a":2}``). Numbers render as ECMAScript does
    (RFC 8785 section 3.2.2.3): ``1.0`` gives ``1``, ``-0.0`` gives ``0``,
    ``1e21`` gives ``1e+21``, and an integer past 2**53 is rendered through its
    f64 value (``9007199254740993`` gives ``9007199254740992``,
    ``18446744073709551615`` gives ``18446744073709552000``).
    """

def key_grant_refusal_is_retryable(reason: str) -> bool:
    """(derived) procedural"""

# --- pyi_surface: END GENERATED REGION ---
