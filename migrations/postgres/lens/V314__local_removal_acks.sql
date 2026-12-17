-- v63.1.0 -- the acknowledgements of removal requests, local to this node.
-- A removal request against one of this device's keys silences the device's
-- automatic signing until the person acts (CC D3): `request_id` is the row id
-- of the request, `acked_at_ms` when the person answered it in the app
-- (`Engine::acknowledge_removal_request`). Never a row of the federation and
-- never replicated: it says what this node's person did here. Without it a
-- restart would forget the answer.
CREATE TABLE cirislens.local_removal_acks (
    request_id  BYTEA   PRIMARY KEY,
    acked_at_ms BIGINT  NOT NULL
);
