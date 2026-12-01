"""v62.0.0 (JSON-cut slice D; CC 2.6.1, 2.6.1.2, 2.6.1.11, 2.6.1.12) — the
edition-2 surface, end to end from the wheel.

A v62 node reads and produces only edition-2 statements (CBOR payload, one
composite ``COSE_Sign1``). The Rust witnesses prove the door, the mapping and
the store on sqlite and postgres; this file asks what a host sees through
``import ciris_persist``:

- I2510: ``register_self_federation_key`` returns the key's identity-ref, the
  same as ``local_derived_key_id()``, and the key reads back as its edition-2
  projection; the pre-v62 five-argument call is a ``TypeError``.
- I2511: ``put_edition2_statement`` on the producing node: a re-put of a held
  statement changes nothing and names its row; an offered id the bytes do not
  name is ``row_id_mismatch``; a JSON object, or bytes in no form, is
  ``earlier_form_object`` (the door's own check, switch or no switch).
- I2512: two nodes. A's statements are carried to B and applied with
  ``apply_replicated_statement``: a row before its signer's key waits
  (``federation_attester_key_unknown``, retryable), the key lands, the row
  lands under the id A computed, re-delivery is ``unchanged``.
- I2513: ``edition2_statements_since`` pages in admission order and resumes
  from the opaque cursor it hands out.
- I2514: ``bundles_in_force_json()`` is a JSON list, one entry per tip:
  ``{object_id, version, prev, asserted_at, family_key_id, holders,
  serve_nodes, counted}``; it takes no pin.
- I2515: once ``earlier_form_doors_shut()`` (slice F), every earlier-form
  JSON door still on the Engine refuses by name, as a ``ValueError``.

The engine is a process singleton, so the two nodes of I2512 run one after the
other: A's statements are carried to B as the bytes a replication bridge would
carry, each with the row id A offers it under.
"""
from __future__ import annotations

import base64
import json
import re

import pytest

import ciris_persist
from conftest import carry_statements, deliver, is_identity_ref, served_statements

#: ``ValueError`` text of a refusal at the edition-2 door (plane ``edition2``).
EDITION2_REFUSAL = "federation_malformed_row: edition2: "

#: A cursor handed out by ``edition2_statements_since``:
#: ``<admitted_us>:<statement_id, 64 hex>``.
CURSOR = re.compile(r"^-?[0-9]+:[0-9a-f]{64}$")

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _goal(text: str) -> str:
    """A self-scale goal body (CC 3.1.9.7) that meets the M-1 gate."""
    return json.dumps(
        {
            "goal_text": text,
            "scale": "self",
            "meta_goal_alignment": {"dimension": "justice", "rationale": "fair to outsiders"},
        }
    )


# ── I2510 ────────────────────────────────────────────────────────────────


# ── I2511 ────────────────────────────────────────────────────────────────


# ── I2512 ────────────────────────────────────────────────────────────────


# ── I2513 ────────────────────────────────────────────────────────────────


# ── I2514 ────────────────────────────────────────────────────────────────


def test_bundles_in_force_json_shape_i2514(engine_factory) -> None:
    """I2514 — the bundles in force, as a host reads them: one entry per tip
    of the held genesis lineage (CC 2.6.1.11), empty when none is held."""
    eng = engine_factory("bundles", 0x54)
    try:
        bundles = json.loads(eng.bundles_in_force_json())
        assert isinstance(bundles, list), bundles
        for b in bundles:
            assert set(b) == {
                "object_id",
                "version",
                "prev",
                "asserted_at",
                "family_key_id",
                "holders",
                "serve_nodes",
                "counted",
            }, b
            assert HEX64.match(b["object_id"]), b
            assert isinstance(b["version"], int) and b["version"] >= 1, b
            # A fresh genesis is version 1 with no prev; a later bundle names one.
            assert (b["prev"] is None) == (b["version"] == 1), b
            assert b["prev"] is None or HEX64.match(b["prev"]), b
            assert isinstance(b["asserted_at"], int) and b["asserted_at"] > 0, b
            assert isinstance(b["family_key_id"], str) and b["family_key_id"], b
            for member in ("holders", "serve_nodes"):
                refs = b[member]
                assert isinstance(refs, list) and refs, (member, b)
                assert all(is_identity_ref(r) for r in refs), (member, refs)
                # A set (roster / seat order, not sorted): no duplicates.
                assert len(set(refs)) == len(refs), (member, refs)
            assert isinstance(b["counted"], list), b
            assert b["counted"] == sorted(b["counted"]), b
        # Two tips are a fork; each is its own object.
        assert len({b["object_id"] for b in bundles}) == len(bundles), bundles

        # The pin is gone (C1): the call takes no argument.
        with pytest.raises(TypeError):
            eng.bundles_in_force_json("ab" * 32)
    finally:
        eng.close(force=True)


# ── I2515 ────────────────────────────────────────────────────────────────

#: The earlier-form JSON doors that take one JSON string (D1.api.md's table).
#: Slice F may delete a door outright; an absent door is closed too.
EARLIER_FORM_DOORS = (
    "put_public_key",
    "register_federation_key",
    "put_attestation",
    "apply_replicated_attestation",
    "put_revocation",
    "apply_replicated_key_grant",
    "put_identity_occurrence_json",
    "put_family_json",
    "put_community_json",
    "put_lineage_head_cosign_json",
    "apply_replicated_purge_json",
)


def _doors_shut() -> bool:
    return bool(ciris_persist.earlier_form_doors_shut())


def test_earlier_form_doors_shut_is_reachable_from_the_package_i2515() -> None:
    """I2515 (reachability) — the switch a host reads is on the package."""
    assert isinstance(ciris_persist.earlier_form_doors_shut(), bool)
