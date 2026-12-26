-- v63.8.0 (CC 3.3.6, CC 4.4.3.16) -- what this node has read of an agent's
-- durable records. Local to the node, never replicated.
--
-- A record is a small file at the agent's own `self`, sealed, and what it is of
-- is inside. So a node that opened a version keeps that: `name`, and `name_key`,
-- a digest of the name under this node's content master. A version that says
-- the agent forgot the record has no name. A key writes in one store: `signer`
-- and `store`, 8 bytes of a digest of the content keys that store made when it
-- was new. `seen` is how far the version's writer had read what each of them
-- wrote of the record: a CBOR map of keys to maps of stores to numbers.
-- `origin` is where the agent's records began, as far as the writer knew: a CBOR
-- array of when (POSIX ms) and the store. `granted_to` is the digest of the set
-- of the agent's keys this node has seen the version's key given to.
CREATE TABLE local_agent_records (
    row_id     BLOB NOT NULL PRIMARY KEY,
    agent      TEXT NOT NULL,
    name_key   BLOB NOT NULL,
    name       TEXT,
    signer     TEXT NOT NULL,
    store      BLOB NOT NULL,
    seen       BLOB NOT NULL,
    origin     BLOB,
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
-- Where the agent's records began, as far as this node knows, and since when it
-- does (microseconds). A store that learns that they began in another one is a
-- place the agent came to later.
CREATE TABLE local_agent_record_origins (
    agent    TEXT NOT NULL PRIMARY KEY,
    origin   BLOB NOT NULL,
    heard_us INTEGER NOT NULL
);
-- How far this node has read its own statements for changes of the records.
CREATE TABLE local_agent_record_feed (
    agent        TEXT NOT NULL PRIMARY KEY,
    admitted_us  INTEGER NOT NULL,
    statement_id BLOB NOT NULL
);
