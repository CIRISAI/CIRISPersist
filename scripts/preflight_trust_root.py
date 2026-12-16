#!/usr/bin/env python3
"""preflight_trust_root.py — the release pre-flight's registry trust-root check.

CIRISPersist#809, restored as a GATE in v50.0.0 (CIRISPersist#926 ruling (b)).

The registry's GET /v1/trust-root/statements (v63.0.0; it was /v1/steward-key,
where hosts keep the frozen v4 body for old Verify clients) serves the portable trust root — the accord
GenesisBundle (CIRISRegistry v3.0.0+). Until v50.0.0 this check REPORTED the
bundle's quorum and gated nothing on it ("a check that cannot fail is a
report"): for the length of the trust-root transition it could not catch a
registry serving a bundle whose quorum had collapsed. The operator ruled the
transition over on #926, so the new-shape half now asserts what CIRISEdge#571
asserts:

  * NEW `bundle` shape -> GATED: `consensus_protocol` must parse as quorum:M/N
    (1 <= M <= N; an unparseable protocol is refused, never guessed), and the
    DISTINCT authorizing holders that are named in the bundle's own `holders`
    must reach M. Short -> exit 1.
    The bundle response must also name its `charter_root_key_id` (a
    non-empty string): a bundle that names no charter root is not a root to
    sign against. v55.0.0 (CIRISPersist#1056) adopts CIRISEdge#571's stricter
    rule, which Edge kept beside its byte-for-byte copy of this script
    (CIRISEdge#575), so the two pre-flights converge.
  * EDITION-2 `statements` shape (v63.0.0; CC 5.3.4 -- the body Persist itself
    serves at /v1/trust-root/statements:
    `{"statements": [hex, ...]}`, every named row then every voice of the
    genesis bundles in force, as received) -> GATED on structure: a non-empty
    list of non-empty lowercase hex strings with an even digit count. An empty
    list is refused here: a node that holds no genesis serves one honestly,
    but a REGISTRY that serves none offers no root to sign against.
  * OLD `stewards` shape -> gated on a deployed steward, unchanged.
  * UNRECOGNISED shape / unreadable body -> fails closed.

What it still does NOT do, said plainly: for the `bundle` shape it counts
authorizations, and for the `statements` shape it checks only that the body is
well-formed (the statements are CBOR and this script has no CBOR reader). It
verifies no signature (this is an unauthenticated read in a CI step; the
cryptographic verification is persist's own `verify_bundle_quorum`, which every
consumer runs). `served_by.accepts_this_root` stays a warning. A
`ciris-canonical` community row served beside the bundle (#926) is reported,
not gated: the registry's route does not serve it yet, and a gate on it would
red every tag run on somebody else's deploy window.

HTTP status (v63.0.0): the new path is served by the registry only from Server
0.7.0. Until then it answers 404, which this gate takes as "not yet served":
it passes with a ::notice:: rather than redding the tag job on somebody else's
deploy window. 200 is judged by body; 409 and every other status refuse.

Usage:
  preflight_trust_root.py <body.json> <http-status>   # the live check
  preflight_trust_root.py --self-test          # the fault-injection fixtures
"""

import json
import sys


class Refused(Exception):
    """The pre-flight refuses: the tag run must stop."""


def parse_quorum(protocol):
    """`quorum:M/N` -> (M, N); anything else -> None."""
    if not isinstance(protocol, str) or not protocol.startswith("quorum:"):
        return None
    m_s, sep, n_s = protocol[len("quorum:"):].partition("/")
    if not sep or not m_s.isdigit() or not n_s.isdigit():
        return None
    m, n = int(m_s), int(n_s)
    if not 1 <= m <= n:
        return None
    return m, n


def check(d):
    """Judge one /v1/trust-root/statements body. Returns report lines; raises Refused."""
    if not isinstance(d, dict):
        raise Refused(f"registry /v1/trust-root/statements is {type(d).__name__}, expected object")

    if isinstance(d.get("bundle"), dict):
        b = d["bundle"]
        holders = b.get("holders") or []
        auths = b.get("authorizations") or []
        proto = b.get("consensus_protocol")
        lines = [
            "registry trust root: accord GenesisBundle (CIRISRegistry v3.0.0 shape)",
            f"  charter_root_key_id={d.get('charter_root_key_id', '?')}",
            f"  bundle_version={b.get('version', '?')} family_key_id={b.get('family_key_id', '?')}",
            f"  consensus_protocol={proto}  holders={len(holders)}  authorizations={len(auths)}",
            f"  serve_nodes={len(b.get('serve_nodes') or [])}  attestations={len(b.get('attestations') or [])}",
        ]
        charter = d.get("charter_root_key_id")
        if not isinstance(charter, str) or not charter.strip():
            raise Refused(
                "registry response names no charter_root_key_id "
                "(AV-28 ephemeral-mode guard; CIRISEdge#571, CIRISPersist#1056)"
            )
        quorum = parse_quorum(proto)
        if quorum is None:
            raise Refused(
                f"bundle consensus_protocol {proto!r} is not quorum:M/N — "
                "a verifier must not guess the threshold (CIRISPersist#809)"
            )
        m, _n = quorum
        seated = set()
        for h in holders:
            rec = h.get("record", h) if isinstance(h, dict) else {}
            if isinstance(rec, dict) and rec.get("key_id"):
                seated.add(rec["key_id"])
        distinct = {
            a.get("holder_key_id")
            for a in auths
            if isinstance(a, dict) and a.get("holder_key_id") in seated
        }
        if len(distinct) < m:
            raise Refused(
                f"bundle quorum NOT met: {len(distinct)} distinct seated holder "
                f"authorization(s), {proto} requires {m} (CIRISPersist#809)"
            )
        lines.append(f"  quorum met: {len(distinct)} distinct seated holder(s) >= {m}")
        community = d.get("community")
        if isinstance(community, dict):
            cid = (community.get("community") or {}).get("community_key_id", "?")
            lines.append(
                f"  community beside the bundle: {cid} "
                f"(cosignatures={len(community.get('cosignatures') or [])}; reported, not gated)"
            )
        else:
            lines.append("  community beside the bundle: none served (reported, not gated)")
        served = d.get("served_by") or {}
        if not served.get("accepts_this_root", False):
            print(
                "::warning::registry node "
                f"{served.get('node_key_id', '?')} reports accepts_this_root=false "
                "(informational: the outer envelope is unsigned by design)",
                file=sys.stderr,
            )
        return lines

    if "statements" in d:
        st = d["statements"]
        if not isinstance(st, list) or not st:
            raise Refused(
                "registry trust-root body carries no statements: an empty list is "
                "a registry that holds no genesis, so there is no root to sign against"
            )
        for i, h in enumerate(st):
            if (
                not isinstance(h, str)
                or not h
                or len(h) % 2
                or any(c not in "0123456789abcdef" for c in h)
            ):
                raise Refused(
                    f"registry trust-root statement #{i} is not non-empty lowercase hex "
                    "of an even length (CC 5.3.4)"
                )
        return [
            "registry trust root: edition-2 statements (CC 5.3.4)",
            f"  statements={len(st)}  (well-formed; verified by Persist's put_genesis_bundle, not here)",
        ]

    if "stewards" in d:
        deployed = [s for s in (d.get("stewards") or []) if s.get("deployed")]
        if not deployed:
            raise Refused("registry has no deployed stewards")
        p = d.get("verification_policy", {})
        return [
            "registry trust root: M-of-N steward list (pre-v3.0.0 shape)",
            f"  steward key_id={deployed[0]['key_id']}",
            f"  verification policy={p.get('threshold', '?')}-of-{p.get('of_total', '?')} "
            f"{p.get('scheme', '')}",
        ]

    raise Refused(
        "registry /v1/trust-root/statements matched no known shape "
        f"(top-level keys: {sorted(d)}). Expected an edition-2 `statements` list, "
        "a v3.0.0 `bundle` or a pre-v3.0.0 `stewards` list."
    )


def judge_response(status, body_text):
    """Judge one HTTP answer. Returns report lines; raises Refused.

    404 is "not yet served" (a notice, a pass); 200 is judged by body; 409
    and anything else refuse.
    """
    if status == 404:
        return [
            "::notice::registry does not serve /v1/trust-root/statements yet "
            "(404; expected until Server 0.7.0): trust-root gate skipped"
        ]
    if status != 200:
        raise Refused(f"registry /v1/trust-root/statements answered HTTP {status}")
    try:
        d = json.loads(body_text)
    except ValueError as exc:
        raise Refused(f"registry /v1/trust-root/statements body is not JSON: {exc}")
    return check(d)


RESPONSE_FIXTURES = [
    ("200 with statements", 200, '{"statements": ["a1b2", "00ff00"]}', True),
    ("200 with an empty array", 200, '{"statements": []}', False),
    ("200 not JSON", 200, "<html>", False),
    ("409", 409, '{"detail": "conflict"}', False),
    ("404 (not yet served)", 404, "", True),
    ("500", 500, "", False),
]


def _bundle(auth_ids, proto="quorum:2/3", charter="humanity-accord"):
    body = {
        "bundle": {
            "version": 3,
            "family_key_id": "humanity-accord",
            "holders": [{"record": {"key_id": k}} for k in ("A1", "B1", "C1")],
            "serve_nodes": [{"record": {"key_id": "ciris-canonical-1"}}],
            "consensus_protocol": proto,
            "attestations": [],
            "authorizations": [{"holder_key_id": k} for k in auth_ids],
        },
        "charter_root_key_id": charter,
        "served_by": {"node_key_id": "n", "accepts_this_root": True},
    }
    if charter is None:
        del body["charter_root_key_id"]
    return body


# (name, body, must_pass). The `authorizations: []` row is the fixture #809
# said to re-run when the gate is restored: it must flip from exit 0 to exit 1.
FIXTURES = [
    ("bundle 2-of-3", _bundle(["A1", "B1"]), True),
    ("bundle 3-of-3", _bundle(["A1", "B1", "C1"]), True),
    ("bundle authorizations forced to []", _bundle([]), False),
    ("bundle 1-of-3", _bundle(["A1"]), False),
    ("bundle duplicate holder", _bundle(["A1", "A1"]), False),
    ("bundle non-holder authorization", _bundle(["A1", "Z9"]), False),
    ("bundle unparseable protocol", _bundle(["A1", "B1"], proto="majority"), False),
    ("bundle M > N", _bundle(["A1", "B1"], proto="quorum:4/3"), False),
    # CIRISPersist#1056 / CIRISEdge#571: a met quorum does not stand in for a
    # charter root the response does not name.
    ("bundle 2-of-3, no charter_root_key_id", _bundle(["A1", "B1"], charter=None), False),
    ("bundle 2-of-3, empty charter_root_key_id", _bundle(["A1", "B1"], charter=" "), False),
    ("bundle 2-of-3, non-string charter_root_key_id", _bundle(["A1", "B1"], charter=7), False),
    ("old shape, steward deployed", {"stewards": [{"key_id": "s", "deployed": True}]}, True),
    ("old shape, none deployed", {"stewards": [{"key_id": "s", "deployed": False}]}, False),
    ("edition-2 statements", {"statements": ["a1b2", "00ff00"]}, True),
    ("edition-2 statements, empty list", {"statements": []}, False),
    ("edition-2 statements, not a list", {"statements": "a1b2"}, False),
    ("edition-2 statements, odd-length hex", {"statements": ["a1b"]}, False),
    ("edition-2 statements, uppercase hex", {"statements": ["A1B2"]}, False),
    ("edition-2 statements, empty string", {"statements": ["a1b2", ""]}, False),
    ("edition-2 statements, non-string", {"statements": [7]}, False),
    ("unknown third shape", {"something": 1}, False),
    ("non-object body", [1, 2], False),
]


def self_test():
    failures = []
    for name, body, must_pass in FIXTURES:
        try:
            check(body)
            passed = True
        except Refused:
            passed = False
        if passed != must_pass:
            failures.append(f"{name}: expected {'pass' if must_pass else 'REFUSE'}")
    for name, status, body, must_pass in RESPONSE_FIXTURES:
        try:
            judge_response(status, body)
            passed = True
        except Refused:
            passed = False
        if passed != must_pass:
            failures.append(f"{name}: expected {'pass' if must_pass else 'REFUSE'}")
    if failures:
        for f in failures:
            print(f"::error::preflight self-test: {f}", file=sys.stderr)
        return 1
    print(f"preflight self-test: {len(FIXTURES) + len(RESPONSE_FIXTURES)} fixtures, every verdict as expected")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[1]) as fh:
            body = fh.read()
        status = int(argv[2])
    except Exception as exc:  # noqa: BLE001 — any unreadable body fails closed
        print(f"::error::registry /v1/trust-root/statements unreadable: {exc}", file=sys.stderr)
        return 1
    try:
        for line in judge_response(status, body):
            print(line)
    except Refused as why:
        print(f"::error::{why}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
