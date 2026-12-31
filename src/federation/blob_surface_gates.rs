//! `FSD/BLOB_ENCRYPTION_AT_REST.md` §11.10 — **the structural blob-encryption
//! invariants: I8 (reachability), I13 (FFI error class), I14 (the storage
//! floor has no door).**
//!
//! These read source from disk, in the `store::parity` tradition, because
//! the property each asserts is about WHICH CODE CALLS WHICH — a property no
//! behavioural test can see. A behavioural test calls the function under
//! test directly, which is exactly the thing a consumer cannot do; the first
//! implementation (`fd43e74`) passed every behavioural test it had while its
//! headline gate sat on a door with no production caller.
//!
//! Like `parity.rs`, these are NOT hermetic: they read the tree as it is on
//! disk while the suite runs. Never edit `src/` under a running suite.

#[cfg(test)]
mod tests {
    fn src(rel: &str) -> String {
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
    }

    /// Strip `#[cfg(test)] mod tests { … }` blocks and `#[cfg(any(test,
    /// feature = "test-anchor"))]` modules so only PRODUCTION text is scanned.
    /// Crude — brace-depth from the attribute — but the alternative is a
    /// parser, and a gate that needs a parser is a gate nobody maintains.
    fn production_only(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut lines = text.lines().peekable();
        while let Some(line) = lines.next() {
            let t = line.trim_start();
            // v54.0.0 (Codex round 3 on PR #1050, I14 false red) — a
            // `#[cfg(all(test, …))]` item is test-only code too; the stripper
            // missed it and I14 read a test body's floor call as a door.
            // v54.1.0 (#1026): the test-only cfg forms are
            // `crate::test_cfg`'s, shared with the other text strippers; this
            // one also drops `any(test, …)` seams and test fns.
            let is_test_attr = crate::test_cfg::is_test_only_cfg(t)
                || t.starts_with("#[cfg(any(test")
                || t.starts_with("#[tokio::test")
                || t.starts_with("#[test]");
            if is_test_attr {
                // Skip attribute lines until the item, then skip the item's
                // brace-balanced body.
                let mut depth: i64 = 0;
                let mut started = false;
                for l in std::iter::once(line).chain(lines.by_ref()) {
                    let opens = l.matches('{').count() as i64;
                    let closes = l.matches('}').count() as i64;
                    if opens > 0 {
                        started = true;
                    }
                    depth += opens - closes;
                    if started && depth <= 0 {
                        break;
                    }
                }
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    /// **I612** (v54.0.0) — `production_only` strips every test-only
    /// gating, including `#[cfg(all(test, …))]`. A module gated that way held
    /// a witness's `store_blob_local` call and I14 reported it as a door.
    #[test]
    fn i612_production_only_strips_cfg_all_test_items() {
        let text = "fn keep() {}\n\
            #[cfg(all(test, any(feature = \"sqlite\", feature = \"postgres\")))]\n\
            mod bodies {\n    fn f() {\n        b.store_blob_local(\n    }\n}\n\
            #[cfg(any(test, feature = \"x\"))]\nfn g() { .put_blob_with_scope( }\n\
            #[cfg(test)]\nmod t { fn h() { .seal_stream_with_scope( } }\n\
            fn keep_too() {}\n";
        let out = production_only(text);
        assert!(out.contains("fn keep()") && out.contains("fn keep_too()"));
        for gated in [
            ".store_blob_local(",
            ".put_blob_with_scope(",
            ".seal_stream_with_scope(",
        ] {
            assert!(
                !out.contains(gated),
                "I612 a test-only item survived the stripper: {gated}\n{out}"
            );
        }
    }

    // ── I13 ──────────────────────────────────────────────────────────────
    /// **Every PyO3 blob binding preserves the `BlobError` class.**
    ///
    /// Python callers branch on the stable `blob_not_granted` /
    /// `blob_not_held` tokens `blob_err_to_py` produces. A binding that does
    /// `PyValueError::new_err(e.to_string())` collapses `NotGranted` into a
    /// permanent input error and a backend failure into the same. The first
    /// implementation did this in all five new bindings.
    #[test]
    fn i13_ffi_blob_bindings_route_errors_through_blob_err_to_py() {
        let ffi = production_only(&src("src/ffi/pyo3.rs"));
        let cascade_syms = [
            "encrypt_and_cascade_community",
            "read_for_community_viewer",
            "encrypt_and_cascade(",
            "read_for_viewer(",
            "read_any_for_viewer",
            "set_key_state",
            "sweep_rotated_epochs",
            // #832
            "put_blob_chunk_scoped",
            "seal_stream_scoped",
            "read_any_range_for_viewer",
            ".stream_chunks(",
            // #846
            ".adopt_sealed_blob(",
            ".would_hold(",
            ".hold_breadth(",
        ];
        // Split the FFI file into `fn` bodies and inspect each one that
        // touches a cascade symbol.
        let mut bad = Vec::new();
        let mut i = 0;
        while let Some(off) = ffi[i..].find("\n    fn ") {
            let start = i + off + 1;
            let end = ffi[start + 1..]
                .find("\n    fn ")
                .map(|o| start + 1 + o)
                .unwrap_or(ffi.len());
            let body = &ffi[start..end];
            let name = body
                .trim_start()
                .trim_start_matches("fn ")
                .split(['(', '<'])
                .next()
                .unwrap_or("?")
                .to_owned();
            if cascade_syms.iter().any(|s| body.contains(s)) && !body.contains("blob_err_to_py") {
                bad.push(name);
            }
            i = end;
        }
        assert!(
            bad.is_empty(),
            "I13: PyO3 blob bindings that do NOT map errors through `blob_err_to_py` \
             (Python loses blob_not_granted / blob_not_held and gets ValueError for a \
             backend failure): {bad:?}"
        );
    }

    // ── I14 ──────────────────────────────────────────────────────────────
    /// §11.8 — **the hardware content master is resolved through the
    /// process cache by every backend.** The cache (`hardware_content_master_cached`)
    /// existed in `30fde79` with zero callers, so each encrypted read and write
    /// on a hardware-rooted node re-ran TPM + filesystem I/O (ultrareview).
    /// The sync resolver is the software arm and the error vocabulary; a
    /// backend that calls it directly bypasses the cache.
    #[test]
    fn i26_backends_resolve_the_content_master_through_the_cache() {
        for rel in ["src/store/sqlite.rs", "src/store/postgres.rs"] {
            let text = production_only(&src(rel));
            let cached = text
                .matches("resolve_persisted_content_master_cached(")
                .count();
            let direct = text.matches("resolve_persisted_content_master(").count();
            assert!(
                cached >= 1,
                "I26: {rel} never resolves the content master through the cache"
            );
            assert_eq!(
                direct, 0,
                "I26: {rel} calls the uncached resolver {direct} time(s) — every encrypted \
                 read/write on a hardware-rooted node pays TPM + filesystem I/O"
            );
        }
    }

    #[test]
    fn i14_the_storage_floor_has_no_door() {
        let allowed = [
            "src/federation/at_rest_cascade.rs",   // the self/family cascade
            "src/federation/community_dek.rs",     // the community cascade
            "src/federation/chunk_dag_cascade.rs", // #832 — the chunk cascade
            // v62.0.0 (wave P7) — the trace blob's floor: the bytes the row
            // names, stored verbatim; the floor is chosen from the bytes
            // (a sealed envelope or not) and `check_scope` refuses plaintext
            // under self/family BEFORE the write (the module doc). Kept equal
            // to rules/i14-storage-floor.yml's `ignores`.
            "src/federation/trace_blob_floor.rs",
        ];
        let mut offenders = Vec::new();
        for entry in walkdir("src") {
            let rel = entry
                .strip_prefix(&format!("{}/", env!("CARGO_MANIFEST_DIR")))
                .unwrap_or(&entry)
                .to_owned();
            if !rel.ends_with(".rs") || allowed.contains(&rel.as_str()) {
                continue;
            }
            // v62.0.0 — a `*_invariants.rs` file is a test module (each is
            // declared `#[cfg(test)]` / `#[cfg(all(test, …))]` where its parent
            // names it), the convention `bounded_reads_table`'s scanner reads
            // by: its floor calls are witnesses, not doors.
            if rel.ends_with("_invariants.rs") {
                continue;
            }
            let text = production_only(&std::fs::read_to_string(&entry).unwrap());
            let lines: Vec<&str> = text.lines().collect();
            for (n, line) in lines.iter().enumerate() {
                let floor_call = [
                    ".store_blob_local(",
                    ".put_blob_with_scope(",
                    ".put_blob_signing_at(",
                    // #832 (§12.3) — the chunk floor and the manifest floor.
                    ".put_blob_chunk_with_scope(",
                    ".seal_stream_with_scope(",
                ]
                .iter()
                .any(|m| line.contains(m));
                if floor_call {
                    // the trait DECLARATION and impls are not callers
                    if line.trim_start().starts_with("fn ")
                        || line.trim_start().starts_with("async fn ")
                    {
                        continue;
                    }
                    // blobs.rs holds the trait's own thin commons wrappers and
                    // the default `put_blob_signing_at` → `put_blob_with_scope`
                    // hop, which forwards a scope the CALLER already validated
                    // at a door. The floor itself is not a caller of itself.
                    if rel == "src/federation/blobs.rs" && !line.contains(".store_blob_local(") {
                        continue;
                    }
                    // v62.0.0 (JSON-cut slice B) — the same hop now stores
                    // through `store_blob_local` and announces the claim as a
                    // statement after; it is still the default
                    // `put_blob_signing_at`, and only there.
                    if rel == "src/federation/blobs.rs"
                        && lines[..n]
                            .iter()
                            .rev()
                            .find(|l| l.trim_start().starts_with("fn "))
                            .is_some_and(|l| l.contains("fn put_blob_signing_at<"))
                    {
                        continue;
                    }
                    // v62.0.0 (wave P7) — the trace blob plane stores a
                    // trace's bytes VERBATIM (the producer sealed a `self` /
                    // `family` blob through `put_blob_scoped`, option A), and
                    // its floor refuses the contradiction (a plaintext `self`
                    // blob, a sealed commons one) before the store: the door
                    // places nothing unsealed under a cohort. Only there.
                    if rel == "src/ingest.rs"
                        && lines[..n]
                            .iter()
                            .rev()
                            .find(|l| l.contains(" fn ") || l.trim_start().starts_with("fn "))
                            .is_some_and(|l| l.contains("fn store_trace_blob_on<"))
                    {
                        continue;
                    }
                    // A COMMONS door may reach the floor, but only by naming a
                    // commons scope as a LITERAL CONSTANT in the call itself —
                    // never a variable, which could carry an encrypted cohort.
                    // The call spans lines; look at the argument window.
                    let window = lines[n..(n + 8).min(lines.len())].join("\n");
                    let commons_literal = window.contains("cohort_scope::FEDERATION")
                        || window.contains("cohort_scope::SPECIES")
                        || window.contains("cohort_scope::BIOSPHERE");
                    if commons_literal {
                        continue;
                    }
                    offenders.push(format!("  {rel}:{} {}", n + 1, line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "I14: production callers of the storage floor outside the two cascades — each is \
             a door that can place bytes under a cohort without sealing them:\n{}",
            offenders.join("\n")
        );
    }

    // ── I288 (from disk) ─────────────────────────────────────────────────
    /// The deletes of `table`'s rows in `text`: how many, and the name line of
    /// each function that deletes them and leaves the counters.
    fn chunk_deletes(text: &str, table: &str) -> (usize, Vec<String>) {
        let mut deletes = 0usize;
        let mut offenders = Vec::new();
        let mut i = 0;
        while let Some(off) = text[i..].find(table) {
            let at = i + off;
            let start = text[..at].rfind("fn ").unwrap_or(0);
            let end = text[at..]
                .find("\n    }\n")
                .map(|e| at + e)
                .unwrap_or(text.len());
            deletes += 1;
            if !text[start..end].contains("federation_stream_epoch_counts") {
                let name = text[start..].lines().next().unwrap_or("?").trim();
                offenders.push(name.to_owned());
            }
            i = at + 1;
        }
        (deletes, offenders)
    }

    /// v52.0.0 (CIRISPersist#957) — **every production DELETE of stream chunk
    /// rows clears that stream's (stream, epoch) counters** (V165), so the
    /// nonce cap never counts rows that are gone. The counter is only exact
    /// if no delete can run without it.
    ///
    /// Since CIRISPersist#1389 (step 5) neither backend has such a delete:
    /// the floors that did it had no caller. So the scan is first run over a
    /// text with a good and a bad delete, or it could not be seen to work.
    #[test]
    fn i288_every_stream_chunk_delete_clears_its_counters() {
        let tables = [
            (
                "src/store/sqlite.rs",
                "DELETE FROM federation_stream_chunks",
            ),
            (
                "src/store/postgres.rs",
                "DELETE FROM cirislens.federation_stream_chunks",
            ),
        ];
        for (_, table) in tables {
            let planted = format!(
                "    fn clears(&self) {{\n        run(\"{table} WHERE a\");\n        \
                 run(\"DELETE FROM federation_stream_epoch_counts\");\n    }}\n\
                 \n    fn leaves(&self) {{\n        run(\"{table} WHERE b\");\n    }}\n"
            );
            assert_eq!(
                chunk_deletes(&planted, table),
                (2, vec!["fn leaves(&self) {".to_owned()]),
                "I288: the scan does not see a delete that leaves the counters"
            );
        }
        let mut offenders = Vec::new();
        for (rel, table) in tables {
            let (_, bad) = chunk_deletes(&production_only(&src(rel)), table);
            offenders.extend(bad.into_iter().map(|name| format!("  {rel}: `{name}`")));
        }
        assert!(
            offenders.is_empty(),
            "I288: a delete of stream chunk rows that leaves the counters behind (the nonce \
             cap would count chunks that are gone):\n{}",
            offenders.join("\n")
        );
    }

    // ── I53 ──────────────────────────────────────────────────────────────
    /// `BLOB_REPLICATION.md` §2 / CC 1.13.3 — **persist claims exactly two
    /// privacy properties** — content-holding confidentiality and
    /// cohort-scoped visibility — and nothing more. No source or FSD text in
    /// the blob and replication modules claims unobservability,
    /// undiscoverability, metadata privacy or traffic-analysis resistance.
    #[test]
    fn i53_no_privacy_overclaim_in_the_blob_and_replication_text() {
        let overclaims = [
            "unobservable",
            "undiscoverable",
            "metadata privacy",
            "metadata-private",
            "metadata private",
            "traffic analysis",
            "traffic-analysis",
        ];
        let mut files: Vec<String> = walkdir("src/federation/replication");
        files.extend(
            [
                "src/federation/blobs.rs",
                "src/federation/adopt_cascade.rs",
                "src/federation/at_rest_cascade.rs",
                "src/federation/community_dek.rs",
                "src/federation/chunk_dag_cascade.rs",
                "src/federation/namespace/mod.rs",
                "src/federation/replication_policy.rs",
                "FSD/BLOB_REPLICATION.md",
                "FSD/BLOB_ENCRYPTION_AT_REST.md",
            ]
            .into_iter()
            .map(|r| {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join(r)
                    .to_string_lossy()
                    .into_owned()
            }),
        );
        let mut offenders = Vec::new();
        let mut scanned = 0usize;
        for path in files {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            scanned += 1;
            let rel = path
                .strip_prefix(&format!("{}/", env!("CARGO_MANIFEST_DIR")))
                .unwrap_or(&path)
                .to_owned();
            for (n, line) in text.lines().enumerate() {
                let lower = line.to_ascii_lowercase();
                // The gate's own vocabulary, and the FSD sentence that names
                // the words persist must NOT use, are not claims.
                // …and one FSD sentence about WRITE ORDERING ("ordering is
                // unobservable through a door"), which is not a privacy
                // claim: it says a staged row cannot be seen mid-write.
                if lower.contains("i53")
                    || lower.contains("never \"unobservable\"")
                    || lower.contains("overclaim")
                    || lower.contains("ordering is unobservable")
                {
                    continue;
                }
                for w in overclaims {
                    if lower.contains(w) {
                        offenders.push(format!("  {rel}:{} `{w}`: {}", n + 1, line.trim()));
                    }
                }
            }
        }
        assert!(scanned >= 10, "I53: scanned only {scanned} files");
        assert!(
            offenders.is_empty(),
            "I53: text claiming a privacy property persist does not provide (CC 1.13.3 names \
             exactly two):\n{}",
            offenders.join("\n")
        );
    }

    /// The items of `text` (comments stripped), one per `fn`, with the
    /// item's header line: `(header, body)`. Crude — an item runs to the next
    /// `fn` header — which errs toward a LONGER body, never a shorter one.
    fn fn_items(text: &str) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for line in text.lines() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            let code = t.split(" //").next().unwrap_or(t);
            let is_fn = [
                "fn ",
                "pub fn ",
                "async fn ",
                "pub async fn ",
                "pub(crate) fn ",
                "pub(crate) async fn ",
                "pub(super) fn ",
                "pub(super) async fn ",
            ]
            .iter()
            .any(|p| code.starts_with(p));
            if is_fn {
                out.push((code.to_owned(), String::new()));
            } else if let Some((_, body)) = out.last_mut() {
                body.push_str(code);
                body.push('\n');
            }
        }
        out
    }

    /// I836's item splitter keeps a later item's call out of an earlier one,
    /// and strips comments.
    #[test]
    fn i836_fn_items_splits_and_strips() {
        let items = fn_items(
            "fn a() {\n    // x.get_blob(\n    refuse_if_withdrawn(\n}\n\
             pub async fn b() {\n    s.get_blob(\n}\n",
        );
        assert_eq!(items.len(), 2);
        assert!(
            !items[0].1.contains(".get_blob("),
            "the comment is stripped"
        );
        assert!(items[1].0.starts_with("pub async fn b"));
        assert!(items[1].1.contains(".get_blob(") && !items[1].1.contains("refuse_if"));
    }

    fn walkdir(rel: &str) -> Vec<String> {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
        let mut out = Vec::new();
        let mut stack = vec![root];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p.to_string_lossy().into_owned());
                }
            }
        }
        out
    }

    /// Drop `//` comments (line and trailing, doc comments included) so a
    /// gate reads code, not prose about the code. Crude: a `//` inside a
    /// string literal would cut the line too; none of the scanned spans has
    /// one.
    fn strip_line_comments(text: &str) -> String {
        text.lines()
            .map(|l| l.find("//").map_or(l, |i| &l[..i]))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The text of the item that starts at `start` in `text`, up to its body's
    /// opening brace (the signature), comments stripped.
    fn signature_at(text: &str, start: &str) -> String {
        let at = text
            .find(start)
            .unwrap_or_else(|| panic!("`{start}` is in the file"));
        let rest = &text[at..];
        let end = rest.find('{').expect("a body follows the signature");
        strip_line_comments(&rest[..end])
    }
}
