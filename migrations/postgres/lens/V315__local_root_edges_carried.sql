-- v63.3.0 (CC 3.2 T4a) -- the acceptance edges this node held when it was
-- upgraded to the anchored-head gate, local to this node. An edge recorded
-- here keeps attaching the head it names, as it did under the code that
-- admitted it: the gate runs on an edge's first admission only, and an
-- upgrade is not a revocation. Every row of a `trust:` family held at the
-- upgrade is recorded; only the node's own and its owner's acceptance edges are read
-- against it. An edge with no record (admitted after the upgrade, or in a
-- store rebuilt from peers) is gated: it attaches only the anchored head or
-- a counted bundle that descends from it. Never a row of the federation and
-- never replicated.
CREATE TABLE cirislens.local_root_edges_carried (
    edge_row_id BYTEA PRIMARY KEY
        CHECK (octet_length(edge_row_id) = 32)
);
INSERT INTO cirislens.local_root_edges_carried (edge_row_id)
    SELECT DISTINCT row_id FROM cirislens.ceg_statements WHERE family LIKE 'trust:%'
    ON CONFLICT (edge_row_id) DO NOTHING;
