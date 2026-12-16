-- bn-2xo4j (plan 9.12, notes/oob-layout.md section 20): a blind send's
-- write interval. `written_ns` (v20) stays when the write that sent the
-- request whole finished (the last byte over HTTP/1.1, the frame that
-- ended the stream over HTTP/2): the callback window opens there.
-- `began_ns` is when that write began, read before its first byte (the
-- frame that opened the stream): no peer held a byte of the request
-- before it, so a callback is `before-send` only when it is certainly
-- before `began_ns`. Both on the engine's clock (Unix nanos).
--
-- A send has both times or neither (the table's CHECK): NULL when the
-- write did not go out whole or the transport does not tell, and its
-- label then makes no finding (`write-unknown`).
--
-- A send recorded before takes `began_ns = written_ns` (review cr-2z6m5q
-- th-2armh4): the bound v20 to v22 judged before-send with, so an
-- upgraded label is judged as it was before the upgrade. That can only
-- exclude more callbacks than the true begin time would, never make a
-- finding the older build would not have made. A send with no
-- `written_ns` stays NULL in both.
--
-- SQLite cannot add a table CHECK to a table, so the table is made again
-- and its rows copied, as in v20. Nothing refers to it.
CREATE TABLE oob_sends_v23 (
    label    TEXT    NOT NULL REFERENCES oob_labels (label) ON DELETE CASCADE,
    flow     INTEGER NOT NULL CHECK (flow > 0),
    sent_ns  INTEGER NOT NULL,
    written_ns INTEGER,
    identity TEXT
        CHECK (identity IS NULL OR (json_valid(identity) AND length(identity) <= 2048)),
    began_ns INTEGER,
    PRIMARY KEY (label, flow),
    CHECK ((began_ns IS NULL) = (written_ns IS NULL))
) STRICT;

INSERT INTO oob_sends_v23 (label, flow, sent_ns, written_ns, identity, began_ns)
    SELECT label, flow, sent_ns, written_ns, identity, written_ns FROM oob_sends;

DROP TABLE oob_sends;
ALTER TABLE oob_sends_v23 RENAME TO oob_sends;
