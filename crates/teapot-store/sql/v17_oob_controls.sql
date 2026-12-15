-- bn-76hd (notes/oob-layout.md section 12): the blind checks' controls and
-- window. The verdict words grow: `path-fetch` (the run's control label was
-- called too: something on the path fetches every URL it sees), `control`
-- (an interaction of a control label), `no-control` (the label has no sent
-- control), `after-window` (it came after the scan's window), and
-- `own-egress` becomes `source-excluded` (the scourge ADR's word: from an
-- excluded source, shown as inconclusive). SQLite cannot change a CHECK, so
-- the table is made again and its rows copied.

-- The engine's clock just after the mint's answer was read (Unix nanos):
-- with `server_ns` it bounds the server's clock from below, so an
-- interaction is judged before the send only when it certainly was.
ALTER TABLE oob_labels ADD COLUMN answered_ns INTEGER;

CREATE TABLE oob_verdicts_v17 (
    interaction TEXT    PRIMARY KEY REFERENCES oob_interactions (id) ON DELETE CASCADE,
    label       TEXT    NOT NULL REFERENCES oob_labels (label) ON DELETE CASCADE,
    verdict     TEXT    NOT NULL CHECK (
        verdict IN ('finding', 'source-excluded', 'before-send', 'after-window', 'no-send',
                    'unknown-source', 'path-fetch', 'control', 'no-control')
    ),
    finding     INTEGER CHECK (finding IS NULL OR finding > 0),
    late        INTEGER NOT NULL CHECK (late IN (0, 1)),
    at          INTEGER NOT NULL
) STRICT;

INSERT INTO oob_verdicts_v17 (interaction, label, verdict, finding, late, at)
    SELECT interaction, label,
           CASE verdict WHEN 'own-egress' THEN 'source-excluded' ELSE verdict END,
           finding, late, at
    FROM oob_verdicts;

DROP TABLE oob_verdicts;
ALTER TABLE oob_verdicts_v17 RENAME TO oob_verdicts;
CREATE INDEX oob_verdicts_label ON oob_verdicts (label);
