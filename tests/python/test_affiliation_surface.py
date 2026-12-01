"""v60.0.0 (CIRISPersist#1036, #1048; CC 2.4, 3.3.9) — the Python surface of
"an organisation is an affiliation", end to end from the wheel.

The Rust witnesses (I1210–I1234) prove the gates on sqlite and postgres; this
file asks what a host sees: the three retired operational doors are gone from
the Engine, and `grant_delegation` / `add_moderator` sign the term they are
given, refusing a term-bearing edge minted without one
(`federation_delegation_term_required`).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import ciris_persist
from conftest import carry_statements, deliver

RETIRED = (
    "put_organization",
    "put_org_membership",
    "put_partner_record",
    "list_organizations_for",
    "list_org_memberships_for",
    "list_partner_records_for",
    "list_organizations_since",
    "list_org_memberships_since",
    "list_partner_records_since",
    "list_signed_partner_records_since",
)


def _engine(tmp_path, name: str, fill: int):
    """A sqlite engine with a hybrid LocalSigner from fixed seeds, or a skip."""
    seed = tmp_path / f"{name}.seed"
    pqc_seed = tmp_path / f"{name}.pqc"
    seed.write_bytes(bytes([fill] * 32))
    pqc_seed.write_bytes(bytes([fill ^ 0xFF] * 32))
    alias = f"affiliation-{name}"
    ciris_persist.reset_engine()
    try:
        return ciris_persist.Engine(
            "sqlite::memory:",
            alias,
            local_key_id=alias,
            local_key_path=str(seed),
            local_pqc_key_id=alias + "-pqc",
            local_pqc_key_path=str(pqc_seed),
        )
    except ValueError as exc:
        if "sqlite" in str(exc) and "feature" in str(exc):
            pytest.skip("wheel built without the sqlite feature")
        raise


def _rfc3339(at: datetime) -> str:
    return at.isoformat().replace("+00:00", "Z")


def test_the_three_operational_doors_are_retired() -> None:
    for name in RETIRED:
        assert not hasattr(ciris_persist.Engine, name), name

