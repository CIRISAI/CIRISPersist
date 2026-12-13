-- v62.12.0 (CIRISEdge#1108) — the nodes of a family, in key order, a page at a
-- time (see the sqlite V312). The index and the read both name the byte order
-- ("C" collation), so the order is the same whatever the database's locale.
CREATE INDEX ceg_statements_family_sub ON cirislens.ceg_statements (family, (sub COLLATE "C"));
