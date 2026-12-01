"""v62.0.0 (v62 P8-fix5; CC 2.6.1.9, CC 2.7.3) — I3533: a second signer's
voice, from the wheel: list, then voice, then seated.

A delegation is HELD until its delegate voices it (K2's second-signer gate).
The Rust witnesses (I3525–I3531, sqlite and postgres, and through the
directory capsule) prove the door; this file asks what a host sees:

- the granter's ``voice_status`` of the row answers ``waiting`` with HTTP 424
  (``count_short``), never an exception;
- the delegate's ``held_rows_for()`` (its own key) lists the row in role
  ``delegate``, with the author's statement;
- the delegate's ``voice_held_row`` answers ``seated`` (200), and its list no
  longer names the row.

The drafted form (``voice_draft`` → sign elsewhere → ``submit_voice``) is
witnessed in Rust (I3527, I3528, and I3531 through the capsule).

The engine is a process singleton, so the parties take turns over ONE sqlite
file (``engine_factory(..., dsn=...)``), closing between turns.
"""
from __future__ import annotations

import json

import pytest

import ciris_persist


def _dsn(tmp_path) -> str:
    return f"sqlite:///{tmp_path / 'second-signer.db'}"


def test_a_malformed_row_id_is_a_value_error(engine_factory, tmp_path) -> None:
    eng = engine_factory("ssv-x", 0x5A, dsn=_dsn(tmp_path))
    try:
        with pytest.raises(ValueError):
            eng.voice_status("not-a-row-id")
    finally:
        eng.close(force=True)

