-- v62.12.0 (CIRISEdge#1108) — the nodes of a family, in key order, a page at a
-- time. `Engine::relay_candidates` walks the distinct `sub` of the
-- `identity:occurrence` family (one per node key) after a cursor; with no
-- `(family, sub)` index every page would read the family's rows to sort them.
-- The index makes a page a bounded ordered search, whatever the node count.
CREATE INDEX ceg_statements_family_sub ON ceg_statements (family, sub);
