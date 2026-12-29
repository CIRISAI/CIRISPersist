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
CREATE TABLE federation_dag_chunks_v320 (
    manifest_sha256  BLOB NOT NULL CHECK (length(manifest_sha256) = 32),
    seq              INTEGER NOT NULL CHECK (seq >= 0),
    chunk_sha256     BLOB NOT NULL CHECK (length(chunk_sha256) = 32),
    stream_id        TEXT NOT NULL,
    PRIMARY KEY (manifest_sha256, stream_id, seq)
);
INSERT INTO federation_dag_chunks_v320 (manifest_sha256, seq, chunk_sha256, stream_id)
    SELECT manifest_sha256, seq, chunk_sha256, stream_id FROM federation_dag_chunks;
DROP TABLE federation_dag_chunks;
ALTER TABLE federation_dag_chunks_v320 RENAME TO federation_dag_chunks;
CREATE INDEX federation_dag_chunks_by_chunk ON federation_dag_chunks (chunk_sha256);
CREATE INDEX federation_dag_chunks_by_stream
    ON federation_dag_chunks (stream_id, manifest_sha256);
