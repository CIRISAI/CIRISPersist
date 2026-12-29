#!/usr/bin/env python3
"""vendor_cc.py: copy the Constitution's rule files at a tag, and move every pin with them.

  python3 scripts/vendor_cc.py <CIRISConstitution repo> <tag>

Reads the repo's objects only (`git show`), never its checkout. Copies each file
`scripts/check_vendored_cc.sh` compares, moves the SHA-256 pins of
`src/federation/namespace/{registry,cc_manifests}.rs`, records the tag and its commit, and
writes the matcher's reference binds again. It prints what changed in the rule table, so
the reader of the diff knows which families are new. It decides nothing: the tests that
read these files say whether persist still follows them, and `check_vendored_cc.sh <tag>`
is the check before a release.
"""
import hashlib, json, os, re, subprocess, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
NS = "src/federation/namespace/"
MANIFESTS = ["namespace_registry.json", "namespace_match_vectors.json", "governance_policy.json",
             "governance_policy_vectors.json", "csd4_chain.json", "topology_vocabulary.json",
             "signed_object_vectors.json", "family_model.json"]
FILES = {"manifests/" + f: NS + f for f in MANIFESTS}
FILES["constitution/governance_policy_acts.tsv"] = NS + "governance_policy_acts.tsv"
TRACES = "formal/self_roster/traces/"


def main(argv):
    if len(argv) != 2:
        sys.stderr.write(__doc__)
        return 2
    repo, tag = argv
    git = lambda *a: subprocess.check_output(["git", "--no-optional-locks", "-C", repo, *a])
    commit = git("rev-parse", tag + "^{commit}").decode().strip()
    for f in git("ls-tree", "--name-only", commit, TRACES).decode().split():
        FILES[f] = "tests/fixtures/self_roster/" + os.path.basename(f)
    path = lambda rel: os.path.join(ROOT, rel)
    sha = lambda b: hashlib.sha256(b).hexdigest()
    table = lambda b: {r["family"]: r for r in json.loads(b)["rows"]}
    pins, was, now = {}, None, None
    for src, dst in FILES.items():
        new = git("show", "%s:%s" % (commit, src))
        old = open(path(dst), "rb").read() if os.path.exists(path(dst)) else b""
        if dst.endswith("family_model.json"):
            was, now = table(old), table(new)
        if dst.endswith("namespace_registry.json"):
            old_meta, reg = json.loads(old)["_meta"], json.loads(new)
        if dst.endswith("governance_policy.json"):
            rules = [json.loads(b)["_meta"]["policy_sha256"] for b in (old, new)]
        if old != new:
            pins[sha(old)] = sha(new)
            open(path(dst), "wb").write(new)
            print("moved  ", dst)
    meta = reg["_meta"]
    pins[old_meta["source_sha256"]] = meta["source_sha256"]
    pins[old_meta["registry_sha256"]] = meta["registry_sha256"]
    pins[rules[0]] = rules[1]
    for rs in (NS + "registry.rs", NS + "cc_manifests.rs"):
        text = open(path(rs)).read()
        for old, new in pins.items():
            text = text.replace(old, new)
        if rs.endswith("registry.rs"):
            for pat, val in (
                (r'(?m)^(pub const VENDORED_CC_TAG: CcTag = ).*;$', r'\1CcTag::Recorded("%s");' % tag),
                (r'(?m)^(pub const VENDORED_CC_COMMIT: &str = ).*;$', r'\1"%s";' % commit),
                (r'(?m)^(pub const VENDORED_CC_VERSION: &str = ).*;$', r'\1"%s";' % meta["cc_version"]),
                (r'(?m)^(pub const VENDORED_N_FAMILIES: usize = ).*;$', r'\g<1>%d;' % len(reg["families"])),
            ):
                text, n = re.subn(pat, val, text)
                assert n == 1, (rs, pat, n)
        open(path(rs), "w").write(text)
    subprocess.check_call([sys.executable, path("scripts/gen_namespace_match_binds.py"), repo, tag])
    print("families: %d -> %d" % (len(was), len(now)))
    print("  new:  ", sorted(set(now) - set(was)))
    print("  gone: ", sorted(set(was) - set(now)))
    for f in sorted(set(was) & set(now)):
        cells = [k for k in sorted(set(was[f]) | set(now[f])) if was[f].get(k) != now[f].get(k)]
        if cells:
            print("  cells:", f, cells)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
