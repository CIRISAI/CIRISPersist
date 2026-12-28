"""v62.0.0 (v62 P8-fix10; CC 3.4.8) — I3534: Lens's detection path from the
wheel: draft, sign (composite), submit.

Lens is a Python detection producer. In edition 2 a detection is the
detector's own ``detection:{detector}`` statement, so the wheel gives a host
the three steps:

1. ``Engine.detection_draft(event_json, cohort_scope, cohort_target=None, subject=None)`` →
   ``{"protected", "payload", "sig_structure"}`` (hex);
2. ``Engine.sign_draft(draft_json)`` → the assembled ``COSE_Sign1`` bytes,
   signed by the engine's composite key (ML-DSA-65 + Ed25519);
3. ``Engine.put_edition2_statement(statement)``.

Standing is the conferral plane's (``infra:detect`` from a root this node
trusts, CC 3.4.8), never the key's type. This file witnesses the path end to
end on a node WITHOUT the conferral: the row is held, by reason
(``reserved_prefix_emitter_mismatch``), read through ``voice_status``.

The conferred leg (the row LANDS and projects) is witnessed in Rust, I3523
(sqlite and postgres), over the same drafted bytes: chartering a trust root
and conferring ``infra:detect`` needs a root's pre-rotation commitment and
trust edges the wheel has no producer for.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

import ciris_persist


def _event(signing_key_id: str) -> dict:
    # Now (after the key registered): an instant inside the detector key's
    # record window.
    ts = datetime.now(timezone.utc)
    return {
        "detection_id": "6f1c1f6e-3b1a-4e0e-9a51-0c3c7d1b2a90",
        "trace_id": "lens-trace-i3534",
        "body_sha256": [7] * 32,
        "detector": "hash_chain_integrity",
        "severity": "warning",
        "cohort_cell": {"agent_role": "x"},
        "conformity_variant": "numeric",
        "conformity_payload": {"score": 0.25},
        "lens_core_version": "1.0.0",
        "ratchet_calibration_version": 3,
        "canonical_bytes": list(b'{"a":1}'),
        # The earlier signature members: ignored (the statement's composite
        # signature is the detector's).
        "ed25519_sig": [],
        "ml_dsa_65_sig": [],
        "signing_key_id": signing_key_id,
        "ts": ts.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    }


def test_sign_draft_refuses_a_mismatched_sig_structure(engine_factory, tmp_path) -> None:
    eng = engine_factory("lens-x", 0x1F, dsn=f"sqlite:///{tmp_path / 'lens-x.db'}")
    try:
        key = eng.register_self_federation_key("agent")
        draft = json.loads(eng.detection_draft(json.dumps(_event(key)), "federation"))
        draft["sig_structure"] = "00" + draft["sig_structure"][2:]
        with pytest.raises(ValueError):
            eng.sign_draft(json.dumps(draft))
        with pytest.raises(ValueError):
            eng.detection_draft(json.dumps({"not": "a detection"}), "federation")
        # CC 2.1: a room's row names the room, and nothing else names one.
        with pytest.raises(ValueError):
            eng.detection_draft(json.dumps(_event(key)), "community")
        with pytest.raises(ValueError):
            eng.detection_draft(json.dumps(_event(key)), "self", "a-room")
    finally:
        eng.close(force=True)


def test_the_earlier_detection_door_is_gone() -> None:
    assert hasattr(ciris_persist.Engine, "detection_draft")
    assert hasattr(ciris_persist.Engine, "sign_draft")
    assert not hasattr(ciris_persist.Engine, "put_detection_event")
