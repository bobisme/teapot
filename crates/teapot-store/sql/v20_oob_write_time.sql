-- bn-bpe4 (plan 9.12, notes/oob-layout.md section 18): a send's write time.
-- `sent_ns` is when the send was admitted, which can be before its request
-- is written (a session login runs first). `written_ns` is when the sender
-- finished writing the request that carried the label, on the engine's
-- clock (Unix nanos): the lower bound of the label's send window. NULL when
-- it is not known (the write failed midway, or the transport does not
-- tell); such a label makes no finding (`write-unknown`). A send recorded
-- before keeps its admission time as its bound, the bound it had.
ALTER TABLE oob_sends ADD COLUMN written_ns INTEGER;
UPDATE oob_sends SET written_ns = sent_ns;

-- The verdict word `write-unknown` (a send that carried the label has no
-- write time). SQLite cannot change a CHECK, so the table is made again and
-- its rows copied, as in v17.
CREATE TABLE oob_verdicts_v20 (
    interaction TEXT    PRIMARY KEY REFERENCES oob_interactions (id) ON DELETE CASCADE,
    label       TEXT    NOT NULL REFERENCES oob_labels (label) ON DELETE CASCADE,
    verdict     TEXT    NOT NULL CHECK (
        verdict IN ('finding', 'source-excluded', 'before-send', 'after-window', 'no-send',
                    'unknown-source', 'path-fetch', 'control', 'no-control', 'write-unknown')
    ),
    finding     INTEGER CHECK (finding IS NULL OR finding > 0),
    late        INTEGER NOT NULL CHECK (late IN (0, 1)),
    at          INTEGER NOT NULL
) STRICT;

INSERT INTO oob_verdicts_v20 (interaction, label, verdict, finding, late, at)
    SELECT interaction, label, verdict, finding, late, at FROM oob_verdicts;

DROP TABLE oob_verdicts;
ALTER TABLE oob_verdicts_v20 RENAME TO oob_verdicts;
CREATE INDEX oob_verdicts_label ON oob_verdicts (label);
