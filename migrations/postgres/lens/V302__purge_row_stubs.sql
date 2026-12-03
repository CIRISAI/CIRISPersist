-- v62.0.3 (lane-takedown; CC v1.0-rc23-pre11, the stub ruling) — what stays
-- of a row a takedown dropped whole (a small file's in-row bytes, at hard
-- delete or at once under an immediate basis): CC 2.7.10's kept set (the
-- row's id, the rows it names, the fields a rule reads, never the bytes),
-- beside the tombstone that names its digest. Read only to present the row
-- to the rule crate so the notice naming it stays readable; never served.
CREATE TABLE cirislens.purge_row_stubs (
    row_id     text NOT NULL PRIMARY KEY,
    notice_id  text NOT NULL,
    stub       text NOT NULL,
    CONSTRAINT purge_row_stubs_row_id_check CHECK ((row_id ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT purge_row_stubs_notice_id_check CHECK ((notice_id ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT purge_row_stubs_stub_check CHECK ((stub <> ''::text))
);
