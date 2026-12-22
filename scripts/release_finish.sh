#!/usr/bin/env bash
# release_finish.sh — the last stage of a release: tag CI → GitHub release →
# release body. Split out of release_ship.sh so that neither half can hit a
# 2-hour background cap (v53.1.8: the ship script was killed at that cap while
# tag CI queued on macOS, and a hand-written script set the release body).
#
#   scripts/release_finish.sh <version> <tag-run-id>
#
# 1. checks <tag-run-id> is the CI run for tag v<version>;
# 2. waits for it to finish green. A run CANCELLED by the same-SHA
#    concurrency group (#397) is re-run, not refused — the backstop for the
#    tag/main ordering release_ship.sh sets up (v50 lesson, CIRISPersist#1008);
# 3. waits for the release to EXIST (tag CI creates it a moment after its last
#    job; an edit before that fails silently);
# 4. sets the release body from the annotation of ORIGIN's tag (fetched into
#    refs/release-finish/v<version>; a different local tag is refused) and
#    asserts its BYTES;
# 5. runs scripts/verify_release.sh: every attestation tag CI's `attest` job
#    signed (wheels, release tarballs, the two linux wheels' split debuginfo
#    `ciris_persist-<v>-linux-*.abi3.so.debug`, evidence/cc_impl.tsv)
#    verifies with `gh attestation verify` (CIRISPersist#1028, #1234), each
#    debug file is in SHA256SUMS and carries its wheel's .so build-id, and
#    each desktop wheel's registered row carries that wheel
#    (scripts/bits_changed.sh, #1029). v63.3.1: the tag run registers
#    nothing until it is ported to the nodes' edition-2 rows, so export
#    VERIFY_NOT_REGISTERED=1 for such a release; without it step 5 fails
#    on "no registered row".
#    Needs gh 2.49+ (GH=...).
#
# Idempotent: re-run the same command after a kill or a timeout; it picks the
# run up wherever it is. FINISH_TIMEOUT_MIN (default 360) bounds the tag-CI wait. v61.2.1: 180 was
# shorter than the v61.1.0 tag run (3h19m, almost all of it runner queue on the
# shared CIRIS pool), so the first finish exited 12 with nothing wrong.
#
# Exit codes: 2 bad arguments / run is not this tag's CI run · 11 tag CI not
# green · 12 tag CI timeout · 13 release never appeared · 14 release edit
# failed · 15 release body too short · 17 an attestation did not verify, a
# wheel's bits check failed, a debug file is not its wheel's companion, or
# one could not be checked (gh too old, a
# download failed) · 18 a local tag v<version> is not origin's tag object
# (stale; delete it and re-run) · 19 origin's tag could not be fetched.
set -uo pipefail
ver="${1:?version}"; rid="${2:?tag CI run id}"
cd "$(git rev-parse --show-toplevel)" || exit 2
case "$rid" in *[!0-9]*|"") echo "tag run id must be numeric: $rid"; exit 2;; esac
info=$(gh run view "$rid" --json headBranch,event,workflowName --jq '"\(.headBranch) \(.event) \(.workflowName)"' 2>/dev/null) \
    || { echo "cannot read run $rid"; exit 2; }
[ "$info" = "v$ver push CI" ] || { echo "run $rid is '$info', not the CI push run for v$ver"; exit 2; }
# The annotation is read from ORIGIN's tag, fetched into a ref of our own: the
# CI run belongs to the remote tag. A fetch into refs/tags/ refuses to clobber
# a stale local tag (an abandoned tagging attempt), and with `|| true` the
# script then published the STALE annotation (Codex on PR #1039).
tref="refs/release-finish/v$ver"
git fetch -q origin "+refs/tags/v$ver:$tref" \
    || { echo "cannot fetch tag v$ver from origin — refusing to read a local copy"; exit 19; }
remote_obj=$(git rev-parse -q --verify "$tref") || { echo "fetched $tref but cannot resolve it"; exit 19; }
local_obj=$(git rev-parse -q --verify "refs/tags/v$ver") || local_obj=""
[ -z "$local_obj" ] || [ "$local_obj" = "$remote_obj" ] \
    || { echo "local tag v$ver ($local_obj) is not origin's ($remote_obj) — stale; delete it with 'git tag -d v$ver' and re-run"; exit 18; }
[ "$(git cat-file -t "$remote_obj")" = tag ] || { echo "origin's v$ver is not an annotated tag"; exit 2; }
tmp=$(mktemp -d)
git for-each-ref --format='%(contents)' "$tref" > "$tmp/tagbody.md"
in_bytes=$(wc -c < "$tmp/tagbody.md")
[ "$in_bytes" -gt 64 ] || { echo "tag v$ver annotation is $in_bytes bytes — not a CHANGELOG section"; exit 2; }

limit=$(( ${FINISH_TIMEOUT_MIN:-360} * 60 )); waited=0; st=none
while [ "$waited" -lt "$limit" ]; do
  st=$(gh run view "$rid" --json status,conclusion --jq '"\(.status)/\(.conclusion)"' 2>/dev/null || echo unknown)
  echo "tag CI $rid: $st ($(( waited / 60 )) min)"
  case "$st" in
    completed/success) break;;
    completed/cancelled)
      echo "tag run $rid cancelled by the same-SHA dedup — re-running"
      gh run rerun "$rid" >/dev/null 2>&1 || { echo "TAG CI NOT GREEN: $st (re-run refused)"; exit 11; }
      sleep 90; waited=$(( waited + 90 )); continue;;
    completed/*) echo "TAG CI NOT GREEN: $st — inspect run $rid"; exit 11;;
  esac
  sleep 60; waited=$(( waited + 60 ))
done
[ "$st" = "completed/success" ] || { echo "tag CI timeout after ${FINISH_TIMEOUT_MIN:-360} min (last: $st) — re-run this command to keep waiting"; exit 12; }

for i in $(seq 1 30); do gh release view "v$ver" >/dev/null 2>&1 && break; sleep 10; done
gh release view "v$ver" >/dev/null 2>&1 || { echo "release v$ver never appeared (5 min after tag CI)"; exit 13; }
gh release view "v$ver" --json assets --jq '"assets: " + ([.assets[].name] | join(", "))'
gh release edit "v$ver" --notes-file "$tmp/tagbody.md" >/dev/null || { echo "release edit failed"; exit 14; }
# BYTES, not characters: jq's `length` counts code points, and v49.0.0's
# section (85 more bytes than characters — em dashes, arrows) failed this
# check with a body byte-identical to the tag.
body_bytes=$(gh release view "v$ver" --json body --jq '.body' | wc -c)
echo "release body bytes=$body_bytes (tag body $in_bytes)"
[ "$body_bytes" -ge $(( in_bytes - 64 )) ] || { echo "release body too short — not the CHANGELOG section"; exit 15; }
scripts/verify_release.sh "$ver" "$rid" || { echo "attestations of v$ver not verified (verify_release.sh exit $?)"; exit 17; }
echo "=== RELEASE_SHIP_DONE v$ver at $(git rev-list -n1 "$tref") ==="
