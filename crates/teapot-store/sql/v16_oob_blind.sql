-- bn-283t (plan 9.12, notes/oob-layout.md section 10): the blind checks.
-- A check's label carries what the scan needs to match an interaction to
-- it later, even after the scan ended: the address the server saw the mint
-- request come from (teapot's own egress), the two clocks at the mint, and
-- the finding a match records. Each send that carried the label is kept, and
-- each interaction of such a label gets one verdict, once.

-- The caller's address as the server saw it (`wire::Minted.client_address`).
ALTER TABLE oob_labels ADD COLUMN egress TEXT
    CHECK (egress IS NULL OR length(egress) BETWEEN 1 AND 64);
-- The engine's clock just before the mint request (Unix nanos).
ALTER TABLE oob_labels ADD COLUMN asked_ns INTEGER;
-- The server's clock at the mint (`minted_at` as Unix nanos).
ALTER TABLE oob_labels ADD COLUMN server_ns INTEGER;
-- A check's label: the endpoint, point, session and check of the finding a
-- match records (JSON). NULL for a label `teapot oob mint` made.
ALTER TABLE oob_labels ADD COLUMN blind TEXT
    CHECK (blind IS NULL OR (json_valid(blind) AND length(CAST(blind AS BLOB)) <= 65536));

-- One send of a scan that carried the label: its flow and when it started,
-- on the engine's clock (Unix nanos).
CREATE TABLE oob_sends (
    label   TEXT    NOT NULL REFERENCES oob_labels (label) ON DELETE CASCADE,
    flow    INTEGER NOT NULL CHECK (flow > 0),
    sent_ns INTEGER NOT NULL,
    PRIMARY KEY (label, flow)
) STRICT;

-- The verdict on one interaction of a check's label, written once.
-- `finding` names the finding it recorded; `late` is 1 when a poll after
-- the scan's end matched it.
CREATE TABLE oob_verdicts (
    interaction TEXT    PRIMARY KEY REFERENCES oob_interactions (id) ON DELETE CASCADE,
    label       TEXT    NOT NULL REFERENCES oob_labels (label) ON DELETE CASCADE,
    verdict     TEXT    NOT NULL CHECK (
        verdict IN ('finding', 'own-egress', 'before-send', 'no-send', 'unknown-source')
    ),
    finding     INTEGER CHECK (finding IS NULL OR finding > 0),
    late        INTEGER NOT NULL CHECK (late IN (0, 1)),
    at          INTEGER NOT NULL
) STRICT;
CREATE INDEX oob_verdicts_label ON oob_verdicts (label);
