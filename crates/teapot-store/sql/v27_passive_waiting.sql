-- Version 27 (bn-3k31k): the flows the passive runner has passed but not
-- judged to the end.
--
-- A flow at or below passive_state.watermark that had not ended when the
-- runner reached it: a body still arriving, a held message, a response that
-- has not come. The runner judges it again when it ends, and after a restart
-- it judges these and what is above the watermark, nothing else. A row is
-- written in the transaction that moves the watermark past its flow, and
-- goes with the flow.
CREATE TABLE passive_waiting (
    flow_id INTEGER PRIMARY KEY REFERENCES flows (id) ON DELETE CASCADE
) STRICT;
