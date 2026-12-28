"""v63.8.0 -- an agent's durable records, from the wheel.

What two places of an agent have of each other is tested in Rust
(``tests/agent_records.rs``). Here: an engine that writes as no agent keeps
its graph as before and says so, the shapes the methods answer in, and how
they refuse.
"""
from __future__ import annotations

import json
from uuid import UUID

import pytest

import ciris_persist

SYNC = {
    "shown",
    "deleted",
    "taken_over",
    "of_another_owner",
    "unrecorded",
    "sealed",
    "given",
    "failed",
}


def _node(name: str, **attributes: object) -> str:
    now = "2026-12-26T00:00:00Z"
    return json.dumps(
        {
            "node_id": name,
            "scope": "LOCAL",
            "node_type": "user",
            "attributes": attributes,
            "version": 1,
            "updated_by": "test",
            "updated_at": now,
            "created_at": now,
        }
    )


def test_the_graph_works_where_the_engine_is_no_agent(engine_factory) -> None:
    eng = engine_factory("agr-a", 0x63)
    try:
        for expected in (0, 1):
            put = json.loads(eng.agent_graph_put_node(_node("user/1", n=expected), expected))
            assert put == {"version": expected + 1, "recorded": False, "reason": "not_an_agent"}
        with pytest.raises(ciris_persist.Conflict):
            eng.agent_graph_put_node(_node("user/1", n=2), 1)
        eng.agent_graph_put_node(_node("user/2"), 0)

        edge = {
            "edge_id": "user/1->user/2->KNOWS",
            "source_node_id": "user/1",
            "target_node_id": "user/2",
            "scope": "LOCAL",
            "relationship": "KNOWS",
            "weight": 1.0,
            "attributes": {},
            "created_at": "2026-12-26T00:00:00Z",
        }
        put = json.loads(eng.agent_graph_put_edge(json.dumps(edge)))
        assert put == {"version": 0, "recorded": False, "reason": "not_an_agent"}
        [held] = json.loads(eng.cirisgraph_get_edges_for_node("user/1", "LOCAL", "both", None))
        UUID(held["edge_id"])

        done = json.loads(eng.agent_graph_sync())
        # No ``agent`` and none of its ``places``: the engine writes as none.
        assert set(done) == SYNC | {"not_ready", "more", "nodes"}
        assert done["not_ready"] == "not_an_agent" and done["more"] is False
        assert done["nodes"] == []
        assert all(done[k] == 0 for k in SYNC)

        assert eng.agent_graph_forget_node("user/1", "LOCAL") is True
        assert eng.cirisgraph_get_node("user/1", "LOCAL") is None
        assert eng.agent_graph_forget_node("user/1", "LOCAL") is False
    finally:
        eng.close(force=True)


def test_a_record_is_refused_with_a_word_for_why(engine_factory) -> None:
    eng = engine_factory("agr-b", 0x64)
    try:
        read = json.loads(eng.agent_record_read("claim/wakeup"))
        assert read == {"standing": "unknown", "heads": []}
        for refused in (
            lambda: eng.agent_record_put("claim/wakeup", b"x", []),
            lambda: eng.agent_record_forget("claim/wakeup"),
        ):
            with pytest.raises(ValueError, match="^not_an_agent: "):
                refused()
        with pytest.raises(ValueError, match="^agent_record_name: "):
            eng.agent_record_put("graph/node/LOCAL/user/1", b"x", [])
        with pytest.raises(ValueError):
            eng.agent_record_put("claim/wakeup", b"x", ["not a row"])
        with pytest.raises(ValueError):
            eng.agent_graph_put_node("{}", 0)
        with pytest.raises(ValueError, match="unknown scope"):
            eng.agent_graph_forget_node("user/1", "NOWHERE")
    finally:
        eng.close(force=True)
