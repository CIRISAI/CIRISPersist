#!/usr/bin/env python3
"""The frame of `src/store/ceg/`, made from the text of the SQLite backend.

Rust wants one block for each trait of a type. So `src/store/ceg/traits.rs` has every block once and hands each
function over to a function of the same name on `CegBackend`, in the file of its group. This script writes that
file, and in a group's file only what is missing there: it never changes a function that is there.

    python3 design/ceg-store/step2/shell.py check    # what is new, what is gone, what is written twice; exit 1 if any
    python3 design/ceg-store/step2/shell.py write    # traits.rs anew; a "not yet" for each function that is missing
    python3 design/ceg-store/step2/shell.py not-yet  # the functions that still answer "not yet", by trait: NOT-YET.md
    python3 design/ceg-store/step2/shell.py list     # trait, function, group; one line each
    python3 design/ceg-store/step2/shell.py engine   # in src/engine.rs and src/engine/: a third arm after each
                                                     # SQLite arm that has none
    python3 design/ceg-store/step2/shell.py mirror COPY   # in a COPY of the repository, never here: every function
                                                     # notes its call and hands it to an SQLite backend
    python3 design/ceg-store/step2/shell.py mirror COPY rows,fold    # the same, but these groups stay as they are here:
                                                     # for a group that keeps and reads only what is its own

A shell where nothing is written stops each test at its first function, so it cannot say what comes after. The mirror
can: a test goes its whole way, and every function it reaches is noted. It also tests the frame itself (the blocks, the
arms, the addresses, the switch), since a test that passes on SQLite has to pass through it too.

After the traits have changed (a move onto a new tag): `check` names the new functions, `write` adds them, and
`cargo fmt` lays them out.

What is taken: each trait SQLite has a version of, and in it each function SQLite writes itself. A function that
SQLite leaves to the trait's own body is left to it here too. The signatures are those of SQLite's versions, which
are the traits' own with one set of imports in place of twenty-six.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "src/store/ceg"

# Where SQLite's versions are. For each file: what `super::` means there, and what its short names mean.
SOURCES: dict[str, tuple[str, dict[str, str]]] = {
    "src/store/sqlite.rs": (
        "crate::store::",
        {
            "Backend": "crate::store::Backend",
            "Error": "crate::store::Error",
            "InsertReport": "crate::store::InsertReport",
            "TraceEventRow": "crate::store::types::TraceEventRow",
            "TraceLlmCallRow": "crate::store::types::TraceLlmCallRow",
        },
    ),
    "src/store/manifest_blobs.rs": ("crate::store::", {}),
    "src/ask/tree_cache.rs": (
        "crate::ask::",
        {
            "TreeCacheStore": "crate::ask::tree_cache::TreeCacheStore",
            "BlobError": "crate::federation::BlobError",
            "CacheEntry": "crate::ask::tree_cache::CacheEntry",
        },
    ),
    "src/ask/removal_ack.rs": (
        "crate::ask::",
        {
            "RemovalAckStore": "crate::ask::removal_ack::RemovalAckStore",
            "RowId": "crate::federation::edition2::names::RowId",
            "Error": "crate::federation::Error",
            "BTreeSet": "std::collections::BTreeSet",
        },
    ),
    # Two services that SQLite gives through a type of their own, made from its connection.
    "src/maintenance/sqlite.rs": (
        "crate::maintenance::",
        {
            n: f"crate::maintenance::{n}"
            for n in ("MaintenanceService", "Error", "VacuumReport", "ArchiveReport", "ArchiveWindow", "PruneReport",
                      "MaintenanceReport", "RetentionPolicy", "RetentionPolicyRow", "RetentionReport")
        }
        | {"DateTime": "chrono::DateTime", "Utc": "chrono::Utc"},
    ),
    "src/audit/sqlite.rs": (
        "crate::audit::",
        {
            n: f"crate::audit::{n}"
            for n in ("AuditService", "Error", "AuditEntry", "AuditFilter", "AuditListPage",
                      "ChainVerification", "AuditEventRef", "CorrelationQuery")
        }
        | {"ClaimResult": "crate::ClaimResult", "AuditCursor": "crate::audit::types::AuditCursor"},
    ),
}

# A trait that is there only under a feature. Its functions are in a file of their own.
UNDER = {"AuditService": '#[cfg(feature = "cirisaudit")]'}

# Traits that SQLite's backend has and this script does not write: by hand in the file named, or not wanted here.
BY_HAND = {
    "AgentRecordNotes": "agent_records.rs", "GraphService": "graph.rs", "DropEdge": "graph.rs",
    "ArmBytesPause": "", "ArmEvictPause": "",  # hooks of SQLite's own tests
    # Services over SQLite's connection that only Python's layer uses, and with `ceg` there is no Python.
    **dict.fromkeys(("CorrelationService", "CreationCeremonyService", "DeferralReportService", "IncidentService",
                     "LegacyMigrationService", "MaintenanceLockService", "SecretsService", "ServiceTokenRevocationService",
                     "TaskService", "TelemetryService", "ThoughtService", "TicketService", "WaCertService"), ""),
}

# Short names every file of Rust knows, and short names of a signature itself.
KNOWN = {"Self", "Result", "Option", "Vec", "String", "Send", "Sync", "Some", "None", "Fn", "FnMut", "FnOnce", "Box"}

GROUPS = ("rows", "fold", "erase", "keys", "sealed", "blobs", "rest", "audit")

# Which group a function belongs to: the first line that matches `Trait::function`, else "rest". The lines follow
# the count by running (STEP2.md).
RULES: list[tuple[str, str]] = [
    # what is held in memory and is the same for every backend: written by hand, by the shell
    ("settings", r"::(as_dyn_directory|\w+_surface|withdrawn_bytes_evictor|withdraws_delegation_depth|node_key_id"
                 r"|peer_quota_observation|own_holder_key_id|inline_bytes_cap|perceptual_hash_matcher|admission_cx"
                 r"|tombstone_plane_present|pause_after_tombstone_precheck|blob_admission_gate)$"),
    ("fold", r"::(fold_\w+|put_fold_\w+|\w*accord_skips?|\w*roster_proposals?|vote_window_first_held|\w*cosign_(receipts?|signatures|alias|aliases)"
             r"|unconclude_attestation)$"),
    ("rows", r"::(edition2_\w+|put_edition2_(statement|genesis|object)|stream_named_digests|blob_received_under"
             r"|\w*voice_proofs|trace_id_of_blob|note_blob_received|root_edges_carried|first_row_stating)$"),
    ("erase", r"::(drop_\w+_row|purge_\w+|list_purge_\w+|put_erasure_\w+|store_purge_execution"
              r"|list_withdrawals_since|delete_traces_for_agent_id_hash)$"),
    ("audit", r"^AuditService::"),
    ("sealed", r"^BlobFloorStore::store_stream_dek(_grants)?$"),
    ("blobs", r"^(HeldBlobScope|ManifestBlobs|BlobFloorStore|BlobWriteStore|TreeCacheStore|RoomEvictionStore)::"),
    ("blobs", r"^Backend::\w*trace_blob\w*$"),
    ("blobs", r"^FederationDirectory::(dag_\w+|held_blob_is_a_disclosure)$"),
    ("sealed", r"^FederationDirectory::\w*disclosure_seal\w*$"),
    ("sealed", r"^BlobStorage::(\w*at_rest_grant\w*|community_dek_\w+|stream_dek_\w+|stream_key_state|\w*key_grant\w*"
             r"|load_\w+|minter_of_blob|\w*blob_epoch\w*)$"),
    ("blobs", r"^BlobStorage::"),
    ("keys", r"^(AttestationStore|GroupPlaneStore|OccurrenceStore|FamilyStore|ConsentStore|KeyPlaneStore"
             r"|CommunityStore|ReadPlanStore|SweepStore)::"),
    ("keys", r"^FederationDirectory::\w*(key|identity|identities|occurrence|occurrences|family|families|communit"
             r"|attestation|consent|trust|revocation|withdraw|wire_hash|citing|referencing|canonical|cosigns"
             r"|roster|group_plane|location_proof)\w*$"),
    ("keys", r"^Backend::(resolve_identity_for_occurrence|admission_\w+)$"),
]


def group_of(trait: str, name: str) -> str:
    full = f"{trait}::{name}"
    return next((g for g, rx in RULES if re.search(rx, full)), "rest")


class Function:
    def __init__(self, trait: str, name: str, attrs: list[str], is_async: bool, params: list[tuple[str, str]],
                 ret: str | None) -> None:
        self.trait, self.name, self.attrs, self.is_async = trait, name, attrs, is_async
        self.params, self.ret = params, ret
        self.group = group_of(trait, name)
        self.inherent = name

    def head(self, name: str, vis: str) -> str:
        params = "".join(f", {n}: {t}" for n, t in self.params)
        ret = f" -> {self.ret}" if self.ret else ""
        return f"{vis}{'async ' if self.is_async else ''}fn {name}(&self{params}){ret}"

    def signature(self) -> tuple:
        return (self.is_async, tuple(t for _, t in self.params), self.ret)


class Block:
    def __init__(self, path: str, attrs: list[str], functions: list[Function]) -> None:
        self.path, self.attrs, self.functions = path, attrs, functions
        self.trait = path.split("::")[-1]


def fail(what: str) -> None:
    raise SystemExit(f"shell.py: {what}")


def split_top(text: str) -> list[str]:
    """Split at the commas that are in no bracket."""
    parts, depth, last = [], 0, 0
    for i, c in enumerate(text):
        if c in "(<[{":
            depth += 1
        elif c in ")]}" or (c == ">" and text[i - 1] != "-"):
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[last:i])
            last = i + 1
    parts.append(text[last:])
    return [p.strip() for p in parts if p.strip()]


def full_paths(text: str, up: str, names: dict[str, str], where: str) -> str:
    """The same type, readable from any module."""
    text = re.sub(r"(?<![\w:])super::", up, text)

    def one(m: re.Match) -> str:
        w = m[0]
        if w in names:
            return names[w]
        if w not in KNOWN:
            fail(f"{where}: the short name {w} is not in SOURCES")
        return w

    return re.sub(r"(?<![\w:])[A-Z]\w*", one, text)


def read_function(lines: list[str], i: int, trait: str, up: str, names: dict[str, str]) -> Function:
    sig, q = "", i
    while True:
        line = re.sub(r"\s+//.*$", "", lines[q]).strip()
        sig += line + " "
        if line.endswith("{") or re.search(r"\{.*\}$", line):
            break
        q += 1
    sig = sig[: sig.index("{")].strip()
    m = re.match(r"(async )?fn (\w+)(<.*?>)?\((.*)\)(?: -> (.*))?$", sig)
    if not m or m[3]:
        fail(f"{trait}: cannot read `{sig}`")
    where = f"{trait}::{m[2]}"
    params = split_top(m[4])
    if params[:1] != ["&self"]:
        fail(f"{where}: does not take &self")
    read = []
    for p in params[1:]:
        n, t = p.split(":", 1)
        n = n.strip().removeprefix("mut ").lstrip("_")
        read.append((n, full_paths(t.strip(), up, names, where)))
    attrs, a = [], i - 1
    while lines[a].strip().startswith(("#[", "//")):
        if lines[a].strip().startswith("#[cfg"):
            attrs.insert(0, lines[a].strip())
        a -= 1
    ret = full_paths(m[5].strip(), up, names, where) if m[5] else None
    return Function(trait, m[2], attrs, bool(m[1]), read, ret)


def blocks() -> list[Block]:
    out = []
    for file, (up, names) in SOURCES.items():
        lines = (ROOT / file).read_text().split("\n")
        for i, line in enumerate(lines):
            m = re.match(r"impl (\S+) for (?:\w+::)*Sqlite(?:Audit|Maintenance)?Backend \{(\})?$", line)
            if not m:
                continue
            attrs = ["#[async_trait::async_trait]"] if "async_trait" in lines[i - 1] else []
            path, functions, j = full_paths(m[1], up, names, file), [], i
            if under := UNDER.get(path.split("::")[-1]):
                attrs.append(under)
            while not m[2] and lines[j] != "}":
                if re.match(r"    (async )?fn ", lines[j]):
                    functions.append(read_function(lines, j, path.split("::")[-1], up, names))
                j += 1
            out.append(Block(path, attrs, functions))
    # a name that is in two traits: one function where they say the same, else two
    seen: dict[str, Function] = {}
    for f in (f for b in out for f in b.functions):
        if f.name not in seen:
            seen[f.name] = f
        elif seen[f.name].signature() != f.signature():
            f.inherent = f"{f.name}_{re.sub(r'(?<!^)(?=[A-Z])', '_', f.trait).lower()}"
    return out


def functions_wanted() -> dict[str, Function]:
    wanted: dict[str, Function] = {}
    for f in (f for b in blocks() for f in b.functions):
        wanted.setdefault(f.inherent, f)
    return wanted


def functions_there() -> dict[str, list[str]]:
    """The functions of `CegBackend`, by name, with the files they are in."""
    there: dict[str, list[str]] = {}
    for file in sorted(OUT.rglob("*.rs")):
        if file.name == "traits.rs":
            continue
        inside = False
        for line in file.read_text().split("\n"):
            if line.startswith("impl CegBackend {"):
                inside = True
            elif line == "}":
                inside = False
            elif inside and (m := re.match(r"    (?:pub(?:\(\w+\))? )?(?:async )?fn (\w+)", line)):
                there.setdefault(m[1], []).append(str(file.relative_to(ROOT)))
    return there


def unknown_traits() -> list[tuple[str, str]]:
    """The traits of `SqliteBackend` that are neither in the blocks nor in BY_HAND."""
    known = {b.path.rsplit("::", 1)[-1] for b in blocks()} | set(BY_HAND)
    found = set()
    for file in (ROOT / "src").rglob("*.rs"):
        if OUT not in file.parents:
            for m in re.finditer(r"^\s*impl(?:<[^>]*>)? ([\w:]+)(?:<[^>]*>)? for [\w:]*Sqlite\w*Backend\b",
                                 file.read_text(), re.M):
                name = m[1].rsplit("::", 1)[-1]
                if name not in known:
                    found.add((name, str(file.relative_to(ROOT))))
    return sorted(found)


def write_traits() -> None:
    text = """//! Every store trait for [`CegBackend`], each function handing over to the one of the same name in its group's
//! file. **Made by `design/ceg-store/step2/shell.py write`: do not change it by hand.**
//!
//! In Rust a trait's version for a type is one block. It is here once, so that nobody who writes a function
//! has to change a file that somebody else changes too.
use super::CegBackend;
"""
    for b in blocks():
        text += "\n" + "".join(a + "\n" for a in b.attrs) + f"impl {b.path} for CegBackend {{"
        for f in b.functions:
            text += "\n" + "".join(f"    {a}\n" for a in f.attrs) + f"    {f.head(f.name, '')} {{\n"
            args = "".join(f", {n}" for n, _ in f.params)
            text += f"        CegBackend::{f.inherent}(self{args}){'.await' if f.is_async else ''}\n    }}\n"
        text += "}\n"
    (OUT / "traits.rs").write_text(text)
    subprocess.run(["rustfmt", "--edition", "2021", OUT / "traits.rs"], check=True)


def write_stubs(missing: list[Function]) -> None:
    for group in GROUPS:
        mine = [f for f in missing if f.group == group]
        if not mine:
            continue
        file = OUT / f"{group}.rs"
        if not file.exists():
            fail(f"{file} is not there: begin it with its module's words")
        text = file.read_text().rstrip("\n") + "\n"
        trait = None
        text += "\nimpl CegBackend {\n"
        for f in mine:
            if "Result<" not in (f.ret or ""):
                fail(f"{f.trait}::{f.name} can give no error: write it by hand in settings.rs")
            if f.trait != trait:
                text += f"    // {f.trait}\n\n"
                trait = f.trait
            if len(f.params) > 6:
                text += "    #[allow(clippy::too_many_arguments)]\n"
            text += "".join(f"    {a}\n" for a in f.attrs) + f"    {f.head(f.inherent, 'pub(crate) ')} {{\n"
            text += f'        not_yet("{f.name}")\n    }}\n\n'
        file.write_text(text.rstrip("\n") + "\n}\n")
        subprocess.run(["rustfmt", "--edition", "2021", file], check=True)


# What the engine asks of SQLite and not of a trait: where the new arm is not the SQLite arm with another name.
ARMS: list[tuple[str, str]] = [
    # the SQLite handle and its file: this backend has none
    (r"^Some\(b\),$", "None,"),
    (r"^b\s*\.read\(\|conn\|.*$", "None,"),
    # the two services of the lists near the end of engine.rs: CegBackend has them itself
    (r"^EngineMaintenance::Sqlite\(.*$", "EngineMaintenance::Ceg(b.clone()),"),
    (r"^AuditDispatch::Sqlite\(.*$", "AuditDispatch::Ceg(b.clone()),"),
    # functions over SQLite's connection: a function of the same name on CegBackend
    (r"crate::retention::sqlite::storage_summary_sqlite_with\(\s*b,\s*true\s*\)", "b.storage_summary_with_table_bytes()"),
    (r"crate::retention::sqlite::(\w+)_sqlite\(\s*b,?\s*", r"b.\1("),
    (r"crate::maintenance::sqlite::store_space\(b\)", "b.store_space()"),
]


def write_engine() -> int:
    """After each SQLite arm the same arm for this backend."""
    added = 0
    for file in [ROOT / "src/engine.rs", *sorted((ROOT / "src/engine").glob("*.rs"))]:
        lines, out, i = file.read_text().split("\n"), [], 0
        while i < len(lines):
            m = re.match(r"(\s*)BackendDispatch::Sqlite\((\w+)\) => (.*)$", lines[i])
            if not m:
                out.append(lines[i])
                i += 1
                continue
            j = i
            # the arm ends at the first line that is as far in as its beginning and closes it, or before the next
            if not m[3].endswith(","):
                j += 1
                while not re.match(m[1] + r"\S", lines[j]):
                    j += 1
                if not re.match(m[1] + r"[})]", lines[j]):
                    j -= 1
            out += lines[i : j + 1]
            rest = "\n".join(lines[j + 1 : j + 3])
            if "BackendDispatch::Ceg(" not in rest:
                body = "\n".join([m[3], *lines[i + 1 : j + 1]])
                for rx, to in ARMS:
                    body = re.sub(rx, to, body, flags=re.S)
                name = "_" if body == "None," else m[2]
                out += [f'{m[1]}#[cfg(feature = "ceg")]', f"{m[1]}BackendDispatch::Ceg({name}) => {body}"]
                added += 1
            i = j + 1
        file.write_text("\n".join(out))
    print(f"{added} arms added")
    return 0


# How the mirror asks SQLite for what is in no trait, or in a trait of a service.
ASK = {
    "MaintenanceService": "&crate::maintenance::sqlite::SqliteMaintenanceBackend::new(self.mirror.conn_handle())",
    "AuditService": "&crate::audit::sqlite::SqliteAuditBackend::new(self.mirror.conn_handle())",
}
ENGINE_ONLY = {
    "pinned_blob_bytes": "self.mirror.pinned_blob_bytes(media_types)",
    "storage_summary": "crate::retention::sqlite::storage_summary_sqlite(&self.mirror)",
    "storage_summary_with_table_bytes": "crate::retention::sqlite::storage_summary_sqlite_with(&self.mirror, true)",
    "store_space": "crate::maintenance::sqlite::store_space(&self.mirror)",
    "prune_announced_peers_not_seen_since":
        "crate::retention::sqlite::prune_announced_peers_not_seen_since_sqlite(&self.mirror, cutoff, max_rows)",
    "prune_transport_destinations_not_seen_since":
        "crate::retention::sqlite::prune_transport_destinations_not_seen_since_sqlite(&self.mirror, cutoff, max_rows)",
    "delete_traces_older_than": "crate::retention::sqlite::delete_traces_older_than_sqlite(&self.mirror, ts, max_rows)",
    "archive_audit_range": "crate::retention::sqlite::archive_audit_range_sqlite(&self.mirror, from_ts, to_ts)",
    "lookup_audit_archive": "crate::retention::sqlite::lookup_audit_archive_sqlite(&self.mirror, archive_id)",
}


def write_mirror(copy: Path, stay: list[str]) -> int:
    copy = copy.resolve()
    if copy == ROOT or not (copy / "src/store/ceg/mod.rs").exists():
        fail("mirror needs another copy of the repository: git worktree add <folder>")
    out = copy / "src/store/ceg"
    bodies = {}
    for b in blocks():
        for f in b.functions:
            whom = ASK.get(b.trait, "&*self.mirror")
            args = "".join(f", {n}" for n, _ in f.params)
            whose = {"MaintenanceService": "crate::maintenance::sqlite::SqliteMaintenanceBackend",
                     "AuditService": "crate::audit::sqlite::SqliteAuditBackend"}.get(b.trait, "crate::store::SqliteBackend")
            bodies.setdefault(f.inherent, f"<{whose} as {b.path}>::{f.name}({whom}{args}).await")
    bodies |= {n: f"{ask}.await" for n, ask in ENGINE_ONLY.items()}
    if unknown := set(stay) - set(GROUPS):
        fail(f"no such group: {', '.join(sorted(unknown))}")
    for group in stay:
        (out / f"{group}.rs").write_text((OUT / f"{group}.rs").read_text())
    for group in [g for g in GROUPS if g not in stay]:
        # each body, written or "not yet", gives way
        lines, new, i = (OUT / f"{group}.rs").read_text().split("\n"), [], 0
        while i < len(lines):
            new.append(lines[i])
            m = re.match(r"    pub\(crate\) async fn (\w+)", lines[i])
            if m and m[1] in bodies:
                while not lines[i].endswith("{"):
                    i += 1
                    new.append(lines[i])
                new += ["        #![allow(unused_variables)]"]
                while lines[i] != "    }":
                    i += 1
                new += [f'        super::note("{m[1]}");', f"        {bodies[m[1]]}", "    }"]
            i += 1
        (out / f"{group}.rs").write_text("\n".join(new))
    text = (OUT / "mod.rs").read_text()
    for old, new in [
        ("    settings: settings::Settings,\n}", "    settings: settings::Settings,\n    mirror: Arc<crate::store::SqliteBackend>,\n}"),
        ("        crate::host::rt::dispatch_blocking(move || { Self::open_now(&folder, Durability::Synced, None) })\n"
         "            .await",
         '        let file = folder.to_string_lossy().trim_end_matches(".ceg").to_owned();\n'
         # the folder is opened too, for its lock: two engines on one address are refused here as on the real backend
         "        let mirror = Arc::new(crate::store::SqliteBackend::open(file).await?);\n"
         "        crate::store::Backend::run_migrations(&*mirror).await?;\n"
         "        crate::host::rt::dispatch_blocking(move || Self::open_now(&folder, Durability::Synced, None, mirror)).await"),
        ("        crate::host::rt::dispatch_blocking(|| {\n            let folder = TemporaryFolder::new();",
         "        let mirror = Arc::new(crate::store::SqliteBackend::open_in_memory().await?);\n"
         "        crate::store::Backend::run_migrations(&*mirror).await?;\n"
         "        crate::host::rt::dispatch_blocking(move || {\n            let folder = TemporaryFolder::new();"),
        ("Self::open_now(&path, Durability::BestEffort, Some(folder))",
         "Self::open_now(&path, Durability::BestEffort, Some(folder), mirror)"),
        ("        folder: Option<TemporaryFolder>,\n    ) ->",
         "        folder: Option<TemporaryFolder>,\n        mirror: Arc<crate::store::SqliteBackend>,\n    ) ->"),
        ("            settings: settings::Settings::default(),\n", "            settings: settings::Settings::default(),\n            mirror,\n"),
    ]:
        # however rustfmt has laid it out
        anyhow = r"\s*".join(re.escape(t) for t in re.findall(r"\w+|[^\w\s]", old))
        if len(re.findall(anyhow, text)) != 1:
            fail(f"mirror: mod.rs has changed, and this is not in it once: {old}")
        text = re.sub(anyhow, lambda _: new.strip(), text)
    (out / "mod.rs").write_text(text)
    # what a host sets, it sets in both
    text = (OUT / "settings.rs").read_text()
    text = re.sub(r"(    pub fn (set_\w+)\(&self, (\w+): ([^{]*?)\) \{\n)",
                  lambda m: f"{m[1]}        " + (f"let {m[3]}: String = {m[3]}.into();\n        " if "impl Into" in m[4] else "")
                  + f"self.mirror.{m[2]}({m[3]}.clone());\n", text)
    text = text.replace("Some(self.settings.peer_write_quota.observe())",
                        "crate::federation::FederationDirectory::peer_quota_observation(&*self.mirror)")
    text = re.sub(r"(fn admission_cx\(&self\)[^{]*\{\n).*?\n    \}\n",
                  r"\1        crate::federation::attestation_admit::AttestationStore::admission_cx(&*self.mirror)\n    }\n",
                  text, flags=re.S)
    (out / "settings.rs").write_text(text)
    print(f"every group{' but ' + ', '.join(stay) if stay else ''} hands over to SQLite in {copy}")
    return 0


def write_not_yet(wanted: dict[str, Function]) -> int:
    """The functions whose whole body is "not yet", and those that say it on one of their ways."""
    whole, partly = set(), {}
    for file in sorted(OUT.rglob("*.rs")):
        if "tests" in file.name:
            continue
        function, body, head = None, [], False
        for line in file.read_text().split("\n"):
            if m := re.match(r"    (?:pub\(crate\) |pub )?async fn (\w+)", line):
                function, body, head = m[1], [], not line.endswith("{")
            elif function and line == "    }":
                text = " ".join(body)
                said = re.findall(r'not_yet\("([^"]+)"\)|note\("([^"]+)"\)', text)
                if re.fullmatch(r'(\w+!\(\w+\); )?not_yet\("[^"]+"\)', text.strip()):
                    whole.add(function)
                elif said:
                    partly[function] = ", ".join(sorted({a or b for a, b in said}))
                function = None
            elif function and head:
                head = not line.endswith("{")
            elif function:
                body.append(line.strip())
    by_trait: dict[str, list[str]] = {}
    for inherent, f in wanted.items():
        if inherent in whole:
            by_trait.setdefault(f.trait, []).append(f.name)
    n = sum(map(len, by_trait.values()))
    text = f"""# The functions that still answer "not yet"

Made by `shell.py not-yet`: do not change it by hand. **{n} of the {len(wanted)} functions** of the store's traits. A call gives the
error `ceg: not yet: <name>`, and with `CIRIS_CEG_NOT_YET=<file>` it is noted there. No test of this repository that
takes an address meets one of them.

| trait | not yet | functions |
|---|---|---|
"""
    for trait, names in sorted(by_trait.items()):
        text += f"| `{trait}` | {len(names)} | {', '.join(f'`{x}`' for x in sorted(names))} |\n"
    text += "\nWritten, but one way through them says \"not yet\":\n\n"
    text += "".join(f"- `{f}`: {said}\n" for f, said in sorted(partly.items())) or "- none\n"
    (ROOT / "design/ceg-store/step2/NOT-YET.md").write_text(text)
    print(f"{n} functions answer not yet, {len(partly)} on one way")
    return 0


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    wanted, there = functions_wanted(), functions_there()
    missing = [f for n, f in wanted.items() if n not in there]
    if mode == "list":
        for b in blocks():
            for f in b.functions:
                print(f.trait, f.name, f.group)
        return 0
    if mode == "not-yet":
        return write_not_yet(wanted)
    if mode == "write":
        by_hand = [f.name for f in missing if f.group == "settings"]
        if by_hand:
            fail(f"write these by hand in settings.rs: {', '.join(by_hand)}")
        write_traits()
        write_stubs(missing)
        print(f"{len(wanted)} functions, {len(missing)} new")
        return 0
    if mode == "mirror" and len(sys.argv) in (3, 4):
        return write_mirror(Path(sys.argv[2]), sys.argv[3].split(",") if len(sys.argv) == 4 else [])
    if mode == "engine":
        return write_engine()
    if mode == "check":
        # what only the engine asks for is in no trait, so a name that is not wanted is said, not refused
        twice = {n: f for n, f in there.items() if len(f) > 1}
        for f in missing:
            print(f"new: {f.trait}::{f.name} (group {f.group})")
        for n, files in twice.items():
            print(f"twice: {n} in {' and '.join(files)}")
        unknown = unknown_traits()
        for name, where in unknown:
            print(f"a trait that this script does not know: {name} in {where}")
        print("in no trait:", ", ".join(sorted(n for n in there if n not in wanted)) or "none")
        print(f"{len(wanted)} functions wanted, {len(missing)} new, {len(twice)} twice")
        return 1 if missing or twice or unknown else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
