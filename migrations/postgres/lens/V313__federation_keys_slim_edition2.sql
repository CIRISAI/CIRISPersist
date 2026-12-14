-- v62.12.0 -- the edition-2 key rows, slim (data only, no DDL). See the sqlite
-- V313: the row's statement lives once, in `ceg_statements` under
-- `record_row_id`; the envelope names it and the signature column is empty.
-- No VACUUM here: the first `maintain()` after the upgrade reclaims the space
-- (autovacuum frees the dead tuples in any case). Idempotent.
UPDATE cirislens.federation_keys
   SET registration_envelope = '{"ceg_statement_row":"' || encode(record_row_id, 'hex') || '"}',
       scrub_signature_classical = ''
 WHERE edition = 2
   AND record_row_id IS NOT NULL
   AND (scrub_signature_classical <> ''
        OR registration_envelope <> '{"ceg_statement_row":"' || encode(record_row_id, 'hex') || '"}');
