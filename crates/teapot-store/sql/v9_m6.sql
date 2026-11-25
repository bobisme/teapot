-- The protocol of the recorded request leg. Old flows and tunnels lack it.
ALTER TABLE flows ADD COLUMN http_version TEXT
    CHECK (http_version IN ('HTTP/1.0', 'HTTP/1.1', 'HTTP/2'));
ALTER TABLE flows ADD COLUMN h2_stream INTEGER
    CHECK (h2_stream IS NULL OR (h2_stream BETWEEN 1 AND 2147483647 AND http_version IS 'HTTP/2'));

-- Keep payload_* as the primary captured payload. An edit can retain its
-- received payload separately as a second blob with its own capture facts.
ALTER TABLE ws_messages ADD COLUMN provenance TEXT NOT NULL DEFAULT 'relayed'
    CHECK (provenance IN ('relayed', 'edited', 'injected', 'dropped'));
ALTER TABLE ws_messages ADD COLUMN received_hash BLOB
    REFERENCES blobs (hash) DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE ws_messages ADD COLUMN received_captured INTEGER
    CHECK (received_captured >= 0);
ALTER TABLE ws_messages ADD COLUMN received_observed INTEGER
    CHECK (received_observed >= 0);
ALTER TABLE ws_messages ADD COLUMN received_completeness TEXT
    CHECK (received_completeness IN ('complete', 'truncated', 'interrupted'));
ALTER TABLE ws_messages ADD COLUMN received_delivery TEXT
    CHECK (received_delivery IN ('buffered', 'streamed'));
ALTER TABLE ws_messages ADD COLUMN received_stream_from INTEGER
    CHECK (
        (received_hash IS NOT NULL) = (received_captured IS NOT NULL)
        AND (received_hash IS NOT NULL) = (received_completeness IS NOT NULL)
        AND (received_hash IS NOT NULL) = (received_delivery IS NOT NULL)
        AND (received_hash IS NOT NULL OR received_observed IS NULL)
        AND (received_stream_from IS NOT NULL) = (received_delivery IS 'streamed')
    );
CREATE INDEX ws_messages_received_hash ON ws_messages (received_hash)
    WHERE received_hash IS NOT NULL;

-- bn-186x: caller-attributed jobs. A reference is unique in one project;
-- each actual originated request is a separate Hallpass debit recorded in
-- `charges` before that request can be dialled. Old and unreferenced jobs
-- keep all five columns at their defaults.
ALTER TABLE jobs ADD COLUMN reference TEXT
    CHECK (reference IS NULL OR length(reference) BETWEEN 1 AND 128);
ALTER TABLE jobs ADD COLUMN accounting TEXT
    CHECK (accounting IS NULL OR accounting IN ('dedicated', 'no-pass', 'not-metered'));
ALTER TABLE jobs ADD COLUMN pass_path TEXT;
ALTER TABLE jobs ADD COLUMN charges TEXT NOT NULL DEFAULT '[]'
    CHECK (json_valid(charges) AND json_type(charges) = 'array');
ALTER TABLE jobs ADD COLUMN charge_next INTEGER NOT NULL DEFAULT 0
    -- Exclusive high-water. The largest admissible ordinal is one less
    -- than SQLite's signed INTEGER maximum.
    CHECK (charge_next BETWEEN 0 AND 9223372036854775807);
CREATE UNIQUE INDEX jobs_reference ON jobs (reference) WHERE reference IS NOT NULL;

-- Private credential state shared by sessions. Cookies and client hints
-- are JSON objects keyed by cookie or header name. Times are Unix nanos.
CREATE TABLE clearances (
    host          TEXT PRIMARY KEY COLLATE NOCASE CHECK (length(host) > 0),
    record_id     TEXT NOT NULL CHECK (
        length(record_id) = 32
        AND record_id NOT GLOB '*[^0-9a-f]*'
    ),
    cookies       TEXT NOT NULL CHECK (json_valid(cookies) AND json_type(cookies) = 'object'),
    user_agent    TEXT NOT NULL,
    client_hints  TEXT NOT NULL CHECK (json_valid(client_hints) AND json_type(client_hints) = 'object'),
    earned_at     INTEGER NOT NULL,
    expires_at    INTEGER,
    egress        TEXT NOT NULL CHECK (length(egress) > 0)
) STRICT, WITHOUT ROWID;
