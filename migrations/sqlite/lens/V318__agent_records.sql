-- v63.7.0 (CC 3.3.6, CC 4.4.3.16) -- what this node has read of an agent's
-- durable records. Local to the node, never replicated.
--
-- A record is a small file at the agent's own `self`, sealed, and what it is of
-- is inside. So a node that opened a version keeps that: `name`, and `name_key`,
-- a digest of the name under this node's content master. A version that says
-- the agent forgot the record has no name. `seen` is how far the version's
-- writer had read what each of the agent's keys wrote of the record: a CBOR map
-- of keys to numbers. `granted_to` is the digest of the set of the agent's keys
-- this node has seen the version's key given to.
CREATE TABLE local_agent_records (
    row_id     BLOB NOT NULL PRIMARY KEY,
    agent      TEXT NOT NULL,
    name_key   BLOB NOT NULL,
    name       TEXT,
    signer     TEXT NOT NULL,
    seen       BLOB NOT NULL,
    granted_to BLOB
);
CREATE INDEX local_agent_records_name ON local_agent_records (agent, name_key);
-- What the agent's graph on this node shows of each record: the versions it was
-- written from, 32 bytes each, and the graph node's own version then.
CREATE TABLE local_agent_record_views (
    agent         TEXT NOT NULL,
    name_key      BLOB NOT NULL,
    shown         BLOB NOT NULL,
    graph_version INTEGER NOT NULL,
    PRIMARY KEY (agent, name_key)
);
-- How far this node has read its own statements for changes of the records.
CREATE TABLE local_agent_record_feed (
    agent        TEXT NOT NULL PRIMARY KEY,
    admitted_us  INTEGER NOT NULL,
    statement_id BLOB NOT NULL
);
