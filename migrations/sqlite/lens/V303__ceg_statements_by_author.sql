-- v62.0.3 (CC 5.4.6, the occurrence planner) — the rows of one family a
-- given author wrote: a person's owner bindings, by the owner (author), not by
-- a scan of the family. Covering: the read is `SELECT DISTINCT row_id ...
-- WHERE family = ? AND author = ?`. A counted row's `author` is NULL and is
-- never read this way.
CREATE INDEX ceg_statements_family_author ON ceg_statements (family, author, row_id);
