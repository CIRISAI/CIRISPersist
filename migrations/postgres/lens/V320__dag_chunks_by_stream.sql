-- v63.9.0 (CC 3.1.2.1, CC 5.3.3.8) -- one manifest for several streams.
--
-- A file that is not sealed has a manifest of its chunks' digests alone, so the
-- same file posted twice has the same manifest under two streams ("the same file
-- put twice is two streams"). The relation of a manifest to its chunks was keyed
-- by manifest and position, so it belonged to the first stream only, and the
-- second one's file could never be completed. The stream is part of the key now.
--
-- And a stream's manifest is looked up by the stream for each chunk that is put
-- or asked for: by an index now, before by a walk over the whole relation.
ALTER TABLE cirislens.federation_dag_chunks
    DROP CONSTRAINT federation_dag_chunks_pkey,
    ADD CONSTRAINT federation_dag_chunks_pkey PRIMARY KEY (manifest_sha256, stream_id, seq);
CREATE INDEX federation_dag_chunks_by_stream
    ON cirislens.federation_dag_chunks (stream_id, manifest_sha256);
