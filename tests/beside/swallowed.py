#!/usr/bin/env python3
"""Lists the places above the store where an error of an awaited call becomes an answer.

    python3 tests/beside/swallowed.py [folder or file ...] > tests/beside/SWALLOWED.md

It reads text, not types: it takes an `.await` whose `Result` is turned into a value (`.ok()`, `.unwrap_or...`,
`.is_ok...`, `.map_or...`), a `let Ok(..) = .. else`, a `matches!(.., Ok(..))`, an `if let Ok(..)`, and a match arm `Err(_) =>`. So it also lists calls
that read no store. It misses an error that is thrown away later than at the call: a result kept in a variable first (as
in `Engine::cut_disclosures_of_withdrawn_inner`), or in a function that is not async. It judges nothing.
"""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WHERE = sys.argv[1:] or ["src/federation", "src/engine.rs", "src/engine", "src/ask", "src/present"]
TAKES = r"ok\(\)|unwrap_or_default\(\)|unwrap_or\(|unwrap_or_else\(|is_ok\(\)|is_ok_and\(|is_err\(\)|map_or\(|map_or_else\("


def bare(text):
    """Comments and texts blanked, at the same length."""
    def blank(m):
        return re.sub(r"[^\n]", " ", m[0])
    pattern = r'//[^\n]*|/\*.*?\*/|r#".*?"#|"(?:\\.|[^"\\])*"'
    return re.sub(pattern, blank, text, flags=re.S)


def without_tests(text):
    """What is under `#[cfg(test)]` blanked: to the end of its braces."""
    for m in list(re.finditer(r"#\[cfg\((?:all\()?test\b[^\]]*\]", text)):
        i = text.find("{", m.end())
        semi = text.find(";", m.end())
        if i < 0 or 0 <= semi < i:
            continue
        depth, j = 1, i + 1
        while depth and j < len(text):
            depth += {"{": 1, "}": -1}.get(text[j], 0)
            j += 1
        text = text[:i] + re.sub(r"[^\n]", " ", text[i:j]) + text[j:]
    return text


def call_before(text, end):
    """The names called in the expression that ends at `end` (an `.await`), the last one first."""
    i, depth = end, 0
    while i > 0:
        c = text[i - 1]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (c in ";,=" or text[max(0, i - 6):i] in ("match ", "eturn ")):
            break
        i -= 1
    names = re.findall(r"([A-Za-z_][A-Za-z_0-9:]*)(?:::<[^>]*>)?\s*\(", text[i:end])
    skip = {"Box::pin", "Some", "Ok", "as_ref", "clone", "Arc::clone", "as_deref", "to_owned", "map_err", "e"}
    names = [n for n in names if n not in skip]
    return names[0] if names else "?"


def function_at(text, at):
    names = re.findall(r"\bfn\s+([a-z_0-9]+)", text[:at])
    return names[-1] if names else "?"


LOGGED = "logged"


def goes_on(text, at):
    """Is the arm that begins at `at` one that logs the error and hands none on?"""
    end = at
    depth = 0
    while end < len(text):
        c = text[end]
        depth += {"{": 1, "(": 1, "[": 1, "}": -1, ")": -1, "]": -1}.get(c, 0)
        if depth < 0 or depth == 0 and c in ",}":
            break
        end += 1
    arm = text[at:end + 1]
    return "tracing::" in arm and not re.search(r"\bErr\(|\?\s*[;,)]|\breturn e\b", arm)


found = []
files = []
for w in WHERE:
    p = ROOT / w
    files += [p] if p.is_file() else sorted(p.rglob("*.rs"))
for f in files:
    name = str(f.relative_to(ROOT))
    if re.search(r"tests?\.rs$|invariants\.rs$|/tests/|fixture|directory_double", name):
        continue
    text = without_tests(bare(f.read_text()))
    awaits = [m.start() for m in re.finditer(r"\.\s*await\b", text)]
    for a in awaits:
        tail = text[a:a + 400]
        how = None
        m = re.match(rf"\.\s*await\s*\.\s*({TAKES})", tail)
        m = m or re.match(rf"\.\s*await\s*\.\s*map_err\([^;]*?\)\s*\.\s*({TAKES})", tail)
        if m:
            how = "." + re.sub(r"\($", "(..)", m[1])
        else:
            start = max(text.rfind(";", 0, a), text.rfind("}", 0, a), text.rfind("{", 0, a))
            line = text[start + 1:a]
            m = [k for k in re.finditer(r"\bmatches!\s*\(", text[max(0, a - 700):a])]
            if m and ";" not in text[max(0, a - 700) + m[-1].end():a] and re.match(r"\.\s*await\s*,\s*(Ok|Err)\b", tail):
                how = "matches!(.., " + re.match(r"\.\s*await\s*,\s*(\w+)", tail)[1] + "(..))"
            # `let Ok(X { .. }) = f().await else {`: the pattern may have braces of its own.
            back = text[max(0, a - 700):a]
            k = max(back.rfind("let Ok("), back.rfind("let Ok ("))
            if k >= 0 and ";" not in back[k:]:
                if re.match(r"\.\s*await\s*else\b", tail):
                    how = "let Ok(..) else"
                elif not how and re.match(r"\.\s*await\s*\{", tail) or re.match(r"\.\s*await\s*&&", tail):
                    how = "if let Ok(..)"
            elif re.search(r"\bmatch\s", line) and re.match(r"\.\s*await\s*\{", tail):
                # the arms of this match
                i = text.index("{", a)
                depth, j = 1, i + 1
                while depth and j < len(text):
                    depth += {"{": 1, "}": -1}.get(text[j], 0)
                    j += 1
                arm = re.search(r"Err\(_[a-z]*\)\s*=>\s*([^\n]{0,60})", text[i:j])
                if arm and not re.match(r"(return\s+)?Err\b", arm[1]):
                    how = "Err(_) => " + arm[1].strip()[:40]
                elif any(goes_on(text, i + k.end()) for k in re.finditer(r"\bErr\((?!_)[^=;{]*=>", text[i:j])):
                    how = LOGGED
        if how:
            line = text.count("\n", 0, a) + 1
            found.append((name, line, function_at(text, a), call_before(text, a), how))

print("# Where an error becomes an answer, above the store\n")
print("Made by `python3 tests/beside/swallowed.py`. It lists and judges nothing: what the script takes, and what it misses, is in")
print("its first lines.")
silent = [x for x in found if x[4] != LOGGED]
logged = [x for x in found if x[4] == LOGGED]
print(f"\n## Without a word: {len(silent)} places in {len({x[0] for x in silent})} files\n")
print("| place | in | the call whose error is swallowed | how |\n|---|---|---|---|")
for n, l, fn, call, how in silent:
    print(f"| {n}:{l} | `{fn}` | `{call}` | `{how.replace('|', '/')}` |")
print(f"\n## Logged, and the caller goes on: {len(logged)} places in {len({x[0] for x in logged})} files\n")
print("| place | in | the call |\n|---|---|---|")
for n, l, fn, call, _ in logged:
    print(f"| {n}:{l} | `{fn}` | `{call}` |")
