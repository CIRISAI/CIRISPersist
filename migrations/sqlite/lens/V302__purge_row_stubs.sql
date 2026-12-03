-- v62.0.3 (lane-takedown; CC v1.0-rc23-pre11, the stub ruling) — what stays
-- of a row a takedown dropped whole (a small file's in-row bytes, at hard
-- delete or at once under an immediate basis): CC 2.7.10's kept set (the
-- row's id, the rows it names, the fields a rule reads, never the bytes),
-- beside the tombstone that names its digest. Read only to present the row
-- to the rule crate so the notice naming it stays readable; never served.
CREATE TABLE purge_row_stubs (
    row_id     TEXT NOT NULL PRIMARY KEY
        CHECK (length(row_id) = 64 AND row_id NOT GLOB '*[^0-9a-f]*'),
    notice_id  TEXT NOT NULL
        CHECK (length(notice_id) = 64 AND notice_id NOT GLOB '*[^0-9a-f]*'),
    stub       TEXT NOT NULL CHECK (stub <> '')
);
