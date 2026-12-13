-- v62.11.0 -- the file-tree manifest blobs kept by `put_file_tree_bytes`, with
-- the minute each was last served and whether this node's own key authored
-- the tree row. Eviction (`Engine::evict_file_tree_cache`) reads it; no other
-- blob kind is listed. A row whose blob is gone from `federation_blobs` is
-- stale and is never counted (the reads join the blob).
CREATE TABLE cirislens.file_tree_cache (
    sha256          BYTEA   PRIMARY KEY,
    row_id          TEXT    NOT NULL,
    own             BOOLEAN NOT NULL,
    size_bytes      BIGINT  NOT NULL,
    last_served_min BIGINT  NOT NULL
);
