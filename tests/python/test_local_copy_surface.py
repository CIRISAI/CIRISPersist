"""v63.1.0 -- the host's side of the author's own copy (CC 2.4.1.1) and the
space read (CIRISPersist#1319), from the wheel.

- ``local_device_keys()`` says "never told" until the host reports its keys,
  and an empty report is an answer, not the same as never told;
- ``set_local_device_keys(keys)`` runs the withdrawal sweep and returns its
  counts (the seven named counters, all integers);
- ``store_space()`` on a file store answers a StoreFootprint whose total is
  the sum of its parts.
"""
from __future__ import annotations

import json

SWEEP = {
    "read",
    "settled",
    "waiting",
    "failed",
    "skipped",
    "waiting_for_signer",
    "waiting_for_device_keys",
}


def _dsn(tmp_path) -> str:
    return f"sqlite:///{tmp_path / 'local-copy.db'}"


def test_local_device_keys_tells_never_told_from_an_empty_answer(
    engine_factory, tmp_path
) -> None:
    eng = engine_factory("lck-a", 0x61, dsn=_dsn(tmp_path))
    try:
        assert json.loads(eng.local_device_keys()) == {"told": False}
        swept = json.loads(eng.set_local_device_keys([]))
        assert set(swept) == SWEEP
        assert all(isinstance(v, int) for v in swept.values())
        assert json.loads(eng.local_device_keys()) == {"told": True, "keys": []}
        eng.set_local_device_keys(["urn:example:key-a", "urn:example:key-b"])
        told = json.loads(eng.local_device_keys())
        assert told["told"] is True
        assert sorted(told["keys"]) == ["urn:example:key-a", "urn:example:key-b"]
    finally:
        eng.close(force=True)


def test_store_space_reads_a_file_store(engine_factory, tmp_path) -> None:
    eng = engine_factory("lck-b", 0x62, dsn=_dsn(tmp_path))
    try:
        fp = json.loads(eng.store_space())
        assert fp["database_bytes"] > 0
        assert fp["total_bytes"] == (
            fp["database_bytes"] + fp["wal_bytes"] + fp["shm_bytes"] + fp["temp_bytes"]
        )
    finally:
        eng.close(force=True)
