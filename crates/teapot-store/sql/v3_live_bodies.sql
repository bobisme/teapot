-- Schema version 3: the committed part of a streamed body that is still
-- arriving (bn-2xer).
--
-- A body becomes a content-addressed blob only when it ends: its hash is not
-- known before. Until then the writer keeps what it has captured here, so a
-- reader sees a live body up to the last commit, and a killed engine leaves
-- that prefix behind instead of nothing.
--
-- - Once a streamed body has been open for a while (src/writer.rs, "Live
--   bodies"), every commit that captured more of it appends one row with the
--   bytes captured since the previous row, in the same transaction as the
--   records that carried them. The first row may be empty: it says the body
--   began, so a body that got no byte is still a body.
-- - While a body has rows, `messages.body_observed` is the length seen so far
--   and every other `messages.body_*` column is NULL.
-- - When the body ends, its rows are deleted in the transaction that sets
--   `messages.body_hash`. A message never has both.
-- - Start-up recovery (src/recovery.rs) stores the rows of a body that never
--   ended as one blob, marked `interrupted`, and deletes them.
--
-- Bytes are the captured bytes (at most the capture limit), with the transfer
-- coding removed, as in a blob.
CREATE TABLE body_pieces (
    message_id INTEGER NOT NULL REFERENCES messages (id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL CHECK (seq >= 0),
    bytes      BLOB    NOT NULL,
    PRIMARY KEY (message_id, seq)
) STRICT;
