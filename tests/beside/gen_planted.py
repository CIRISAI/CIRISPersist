#!/usr/bin/env python3
"""Write `tests/beside/planted_gen.rs` from `src/federation/directory_double.rs`.

A planted difference sits in a wrapper around one side's directory. The trait
`FederationDirectory` has about 250 functions, and a function the wrapper does
not hand on would answer "unsupported": a difference nobody planted. The double
in `src/` is generated from the trait and hands on every one, so this script
takes its body, drops its faults, and puts a call of `Planted::...` where a
difference can be planted. Run it when the double changes; `--check` says
whether the file is stale.
"""
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
SRC = HERE.parent.parent / "src/federation/directory_double.rs"
TRAIT = HERE.parent.parent / "src/federation/mod.rs"
SQLITE = HERE.parent.parent / "src/store/sqlite.rs"
OUT = HERE / "planted_gen.rs"

# Functions that answer a list of rows, ids or statements: (page argument, or None).
ONES = [
    "edition2_statement",
    "edition2_first_held_us",
    "purge_tombstoned",
    "purge_execution",
    "purge_row_stub",
    "lookup_public_key",
]
LISTS = {
    "edition2_statements_about": None,
    "edition2_rows_authored_in_family": None,
    "edition2_rows_of_key": "after",
    "edition2_rows_open_of_key": "after",
    "edition2_rows_addressed_to": "after",
    "edition2_rows_of_family": None,
    "edition2_subs_of_family": "after",
    "edition2_rows_at_address": None,
    "edition2_rows_where": None,
    "edition2_voices": None,
    "edition2_first_held_each": None,
    "edition2_rows_naming": None,
    "edition2_objects": None,
    "edition2_statements_since": "cursor",
    "edition2_statement_ids_since": "after",
    "purge_tombstones_of": None,
    "list_purge_executions_since": None,
}


def functions(text: str, head: str) -> dict[str, str]:
    """The functions of the block that begins with `head`, by name."""
    block = text[text.index(head):]
    block = block[: block.index("\n}\n")]
    found = re.findall(r"\n(    (?:async )?fn (\w+).*?)(?: \{|;)\n", block, flags=re.S)
    return {name: signature.strip() for signature, name in found}


def missing(body: str) -> str:
    """The functions SQLite has a body of its own for, and the double leaves to
    the trait's default: they are handed on too (`node_key_id` is one)."""
    trait = functions(TRAIT.read_text(), "pub trait FederationDirectory")
    has = functions(SQLITE.read_text(), "impl crate::federation::FederationDirectory for SqliteBackend")
    out = []
    for name in has:
        if name.startswith("test_seam") or name not in trait or re.search(rf"fn {name}\b", body):
            continue
        signature = trait[name].replace("crate::", "ciris_persist::")
        inside = signature[signature.index("(") + 1:]
        args = re.findall(r"(?:^|[,(]\s*|\n\s+)(\w+): ", inside)
        wait = ".await" if signature.startswith("async") else ""
        out.append(f"    {signature} {{\n        self.inner.{name}({', '.join(args)}){wait}\n    }}\n")
    return "".join(out)


def main() -> int:
    text = SRC.read_text()
    body = text[text.index("impl FederationDirectory for FaultInjectingDirectory {"):]
    body = body.replace("for FaultInjectingDirectory", "for Planted")
    body = re.sub(
        r"        if let Some\(e\) = self\.faulted\(\"\w+\"\) \{\n\s+return Err\(e\);\n        \}\n",
        "",
        body,
    )
    body = re.sub(r"        if self\.moving_generation \{\n.*?\n        \}\n", "", body, flags=re.S)
    body = re.sub(r"        if self\.no_generation \{\n.*?\n        \}\n", "", body, flags=re.S)
    body = re.sub(
        r"        if let Some\(e\) = self\.faulted\([^\"]*?\) \{\n\s+return Err\(e\);\n        \}\n",
        "",
        body,
    )
    # Functions of the crate's own test build are in no trait seen from here.
    body = re.sub(r"    #\[cfg\(test\)\]\n    async fn \w+\(.*?\n    \}\n", "", body, flags=re.S)
    # The two index reads take the trait's defaults there when no generation is kept.
    body = body.replace("crate::", "ciris_persist::")

    def one(m: re.Match) -> str:
        fn = m.group(0)
        name = m.group(1)
        if name in LISTS:
            page = LISTS[name]
            paged = f"{page}.is_some()" if page else "false"
            fn = re.sub(
                r"(self\s*\.inner\s*\.%s\(.*?\)\s*\.await)\n    \}$" % name,
                lambda k: f"let v = {k.group(1)}?;\n        Ok(self.list(\"{name}\", {paged}, v))\n    }}",
                fn,
                flags=re.S,
            )
            assert "self.list(" in fn, name
        for what, names in (("one", ONES), ("heads", ["edition2_row_heads"]),
                            ("changed", ["edition2_changed_since"])):
            if name in names:
                fn = re.sub(
                    r"(self\s*\.inner\s*\.%s\(.*?\)\s*\.await)\n    \}$" % name,
                    lambda k: f"let v = {k.group(1)}?;\n        Ok(self.{what}(\"{name}\", v))\n    }}",
                    fn,
                    flags=re.S,
                )
                assert f"self.{what}(" in fn, name
        special = {
            "edition2_generation": "Ok(self.generation(self.inner.edition2_generation().await?))",
            "put_edition2_statement": "self.put(row).await",
        }
        if name in special:
            fn = re.sub(r"self\s*\.inner\s*\.%s\(.*\n    \}$" % name, "", fn, flags=re.S)
            fn = fn.rstrip() + "\n        " + special[name] + "\n    }"
        return fn

    body = re.sub(r"    (?:async )?fn (\w+)\(.*?\n    \}", one, body, flags=re.S)
    # The erasure that leaves a row found by one key.
    for name, call in (
        ("edition2_rows_of_family", "left_in_family(family, v)"),
        ("edition2_rows_where", "left_where(selector, v)"),
    ):
        was = f'Ok(self.list("{name}", false, v))'
        assert was in body, name
        body = body.replace(was, f"let v = self.{call}.await?;\n        {was}")
    body = body.rstrip()
    assert body.endswith("}")
    body = body[:-1] + missing(body) + "}\n"
    was = "edition2_changed_since(from)"
    assert body.count(was) == 1
    body = body.replace(was, "edition2_changed_since(&self.real(from))")
    out = (
        "// Generated by `tests/beside/gen_planted.py`. Do not edit by hand.\n"
        "#[async_trait::async_trait]\n" + body
    )
    out = subprocess.run(
        ["rustfmt", "--edition", "2021", "--emit", "stdout"],
        input=out, capture_output=True, text=True, check=True, cwd=HERE,
    ).stdout
    if "--check" in sys.argv:
        ok = OUT.exists() and OUT.read_text() == out
        print("up to date" if ok else "stale: run tests/beside/gen_planted.py")
        return 0 if ok else 1
    OUT.write_text(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
