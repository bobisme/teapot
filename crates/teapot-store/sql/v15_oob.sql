-- bn-a4rr (plan 9.12, notes/oob-layout.md section 5): the out-of-band
-- interaction server's labels this project minted, and the interactions
-- `teapot oob poll` copied from it. A project reads only these rows: an
-- interaction is kept only when its label is one of this project's, so two
-- projects never see each other's even when they share a server or a
-- client. The client secret is not here: it is a session secret
-- (`session_secrets`), named by `oob.client` in config.toml.
CREATE TABLE oob_labels (
    -- 26 lowercase base32 characters, as the server mints them.
    label         TEXT    PRIMARY KEY CHECK (
        length(label) = 26 AND label NOT GLOB '*[^a-z2-7]*'
    ),
    -- The API it was minted on (`https://host:port`) and the pin in force:
    -- a poll asks only the server a label came from.
    server        TEXT    NOT NULL CHECK (server GLOB 'https://?*' AND length(server) <= 300),
    pin           TEXT    NOT NULL CHECK (pin GLOB 'sha256:*' AND length(pin) = 71),
    -- What it is for: data, as given (at most 128 bytes, as on the server).
    purpose       TEXT    CHECK (purpose IS NULL OR length(CAST(purpose AS BLOB)) <= 128),
    -- The job, check, flow and insertion point it is for, when given. Kept
    -- as recorded: deleting the job or flow does not change the evidence.
    job           INTEGER CHECK (job IS NULL OR job > 0),
    check_id      TEXT    CHECK (check_id IS NULL OR length(check_id) BETWEEN 1 AND 128),
    flow          INTEGER CHECK (flow IS NULL OR flow > 0),
    point         TEXT    CHECK (point IS NULL OR length(point) BETWEEN 1 AND 256),
    -- Where a target sends it.
    callback_http TEXT    NOT NULL CHECK (length(callback_http) BETWEEN 1 AND 2048),
    -- When the server minted it (RFC 3339, UTC, microseconds), and when this
    -- project recorded it (Unix nanos).
    minted_at     TEXT    NOT NULL CHECK (length(minted_at) BETWEEN 1 AND 64),
    created_at    INTEGER NOT NULL
) STRICT;

-- One recorded request, copied byte for byte. `raw` is the exact bytes the
-- server read; its SHA-256 was checked against the server's before the row
-- was written. Ids are the server's ULIDs (uppercase Crockford base32), so a
-- second poll of the same interaction writes nothing.
CREATE TABLE oob_interactions (
    id             TEXT    PRIMARY KEY CHECK (
        length(id) = 26 AND id NOT GLOB '*[^0-9A-HJKMNP-TV-Z]*'
    ),
    label          TEXT    NOT NULL REFERENCES oob_labels (label) ON DELETE CASCADE,
    -- When its first byte arrived (RFC 3339 as the server wrote it, and the
    -- same instant as Unix nanos for windows).
    received_at    TEXT    NOT NULL CHECK (length(received_at) BETWEEN 1 AND 64),
    received_ns    INTEGER NOT NULL,
    protocol       TEXT    NOT NULL CHECK (length(protocol) BETWEEN 1 AND 16),
    source         TEXT    NOT NULL CHECK (length(source) BETWEEN 1 AND 64),
    local          TEXT    NOT NULL CHECK (length(local) BETWEEN 1 AND 64),
    -- For display; the exact bytes are in head and raw.
    method         TEXT    NOT NULL,
    target         TEXT    NOT NULL,
    host           TEXT,
    head           BLOB    NOT NULL,
    head_truncated INTEGER NOT NULL CHECK (head_truncated IN (0, 1)),
    body           BLOB    NOT NULL,
    body_truncated INTEGER NOT NULL CHECK (body_truncated IN (0, 1)),
    raw            BLOB    NOT NULL,
    raw_sha256     TEXT    NOT NULL CHECK (
        length(raw_sha256) = 64 AND raw_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    -- When this project copied it (Unix nanos).
    polled_at      INTEGER NOT NULL
) STRICT;
CREATE INDEX oob_interactions_label ON oob_interactions (label, received_ns);
CREATE INDEX oob_interactions_received ON oob_interactions (received_ns);
