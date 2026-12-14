-- v62.12.0 -- the edition-2 key rows, slim (data only, no DDL).
--
-- An edition-2 `federation_keys` row is a read model of a `key:record`
-- statement, and it carried that statement three times: the payload hex JSON
-- and the whole statement hex in `registration_envelope`, and the composite
-- signature in base64 in `scrub_signature_classical`. A Samsung SM-G998U
-- measured about 16 KB per key. The statement row (`ceg_statements`, by
-- `record_row_id`) already holds every one of those bytes, so the envelope now
-- names that row and the signature column is left empty.
--
-- No DDL: both columns are NOT NULL, and rebuilding `federation_keys` would
-- hit its self-referencing foreign key. No VACUUM here: the first
-- `maintain()` after the upgrade reclaims the pages once the freelist passes
-- its threshold. Idempotent: an already-slim row is not matched.
UPDATE federation_keys
   SET registration_envelope = '{"ceg_statement_row":"' || lower(hex(record_row_id)) || '"}',
       scrub_signature_classical = ''
 WHERE edition = 2
   AND record_row_id IS NOT NULL
   AND (scrub_signature_classical <> ''
        OR registration_envelope <> '{"ceg_statement_row":"' || lower(hex(record_row_id)) || '"}');
