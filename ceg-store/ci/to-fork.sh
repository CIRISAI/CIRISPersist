#!/bin/bash
# to-fork.sh <branch of CIRISAI/CIRISPersist> [branch of the fork, default main]
#
# Run it in a checkout of the fork, where `origin` is the fork. It pushes ONE new commit to the fork:
# the files of the given branch as they are, without the organisation's `.github/`, with the
# workflows `ceg-store/ci/fork-*.yml` in its place. No history of Persist goes over, nothing is forced,
# and nothing is pushed to CIRISAI. The name of the fork's branch says which of them starts: `ci/...` the
# tests on macOS and Windows, `plants/...` all planted mistakes on Linux; each says it at its top.
set -euo pipefail
src=$1
dst=${2:-main}
from=${CEG_UPSTREAM:-https://github.com/CIRISAI/CIRISPersist}

git fetch -q --depth 1 "$from" "refs/heads/$src"
at=$(git rev-parse FETCH_HEAD)
parent=""
if git fetch -q origin "refs/heads/$dst" 2>/dev/null; then parent=$(git rev-parse FETCH_HEAD); fi

index=$(mktemp -u)
trap 'rm -f "$index"' EXIT
export GIT_INDEX_FILE=$index
git read-tree "$at"
git ls-files -z -- .github | xargs -0 -r git update-index --force-remove --
for f in $(git ls-tree --name-only "$at" ceg-store/ci/ | grep '/fork-.*\.yml$'); do
    git update-index --add --cacheinfo "100644,$(git rev-parse "$at:$f"),.github/workflows/$(basename "$f")"
done
tree=$(git write-tree)
unset GIT_INDEX_FILE

if [ -n "$parent" ] && [ "$(git rev-parse "$parent^{tree}")" = "$tree" ]; then
    echo "the fork's $dst already has these files: nothing pushed"
    exit 0
fi
commit=$(git -c user.name="${GIT_AUTHOR_NAME:-Claude}" -c user.email="${GIT_AUTHOR_EMAIL:-noreply@anthropic.com}" \
    commit-tree "$tree" ${parent:+-p "$parent"} -m "CI: $src at ${at:0:12}")
git push origin "$commit:refs/heads/$dst"
echo "pushed $commit to the fork's $dst: $src at $at"
