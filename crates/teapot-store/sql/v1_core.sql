-- Schema version 1, core tables (bn-2my): flows (hot filter fields as indexed
-- columns), messages (headers as ONE ordered blob), blobs, ws_messages, events.
-- Applied by src/schema.rs before v1_fts.sql, inside one transaction that also
-- sets `PRAGMA user_version`. Until M1 ships, M1 bones change version 1 in
-- place; after that, every change is a new migration.
--
-- Conventions:
-- - Every table is STRICT, so a column holds only its declared type.
-- - Times are INTEGER nanoseconds since the Unix epoch, UTC (`*_at`); durations
--   are INTEGER nanoseconds (`*_ns`). Lossless for `time::OffsetDateTime`
--   until 2262.
-- - Names of states, origins and the like are the `as_str()` text of the
--   teapot-core enum. Values are not CHECKed against a list, because those
--   enums are non-exhaustive: a newer teapot may write a value this one does
--   not know, and readers must cope (teapot-core `flow` module docs).
-- - Wire bytes (methods, targets, reasons, raw heads) are BLOBs, exact. The
--   filter columns on `flows` are TEXT copies made for searching (lossy UTF-8),
--   never the source of truth.
-- - A body hash is the 32-byte BLAKE3 hash of the captured bytes, the key of
--   `blobs`. References to `blobs` are deferred foreign keys, so the writer may
--   insert the blob and the row that refers to it in either order within one
--   transaction, and a blob still referred to cannot be deleted.

-- The project: one row, created with the project.
CREATE TABLE project (
    singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
    -- Random project ID: 32 lower-case hex digits (teapot_store::project::ProjectId).
    id         TEXT    NOT NULL CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    created_at INTEGER NOT NULL
) STRICT;

-- Captured bytes, stored once per hash however many messages share them.
-- Small bodies are inline; large ones are files under blobs/ named by hash
-- (bn-2qj decides the threshold and the write order). There is no reference
-- count: unreferenced blobs are those no `messages.body_hash`,
-- `ws_messages.payload_hash` or `flows.server_chain_hash` names, found through
-- the indexes on those columns.
CREATE TABLE blobs (
    hash       BLOB    PRIMARY KEY CHECK (length(hash) = 32),
    size       INTEGER NOT NULL CHECK (size >= 0),
    -- The bytes when stored in the row; NULL when stored as a file.
    inline     BLOB    CHECK (inline IS NULL OR length(inline) = size),
    created_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- One row per flow. The exact messages are in `messages`; the columns here
-- are what filters, sorting and listing use (plan 6.4, 6.6).
CREATE TABLE flows (
    -- FlowId: AUTOINCREMENT so ids only increase and are never reused, even
    -- after the newest flow is deleted (FlowId::from_rowid).
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    state             TEXT    NOT NULL,   -- FlowState
    origin            TEXT    NOT NULL,   -- Origin
    provenance        TEXT    NOT NULL,   -- Provenance
    parent            INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    started_at        INTEGER NOT NULL,   -- request received: first byte
    ended_at          INTEGER,            -- last byte of the flow, when it ended
    -- `time:>2s` (teapot-core filter::eval): the response's body_done minus
    -- the request's start, as received; NULL until the response body has
    -- ended (bn-55p).
    duration_ns       INTEGER CHECK (duration_ns IS NULL OR duration_ns >= 0),
    -- Destination: all three or none.
    scheme            TEXT,
    host              TEXT    COLLATE NOCASE,
    -- The host ASCII lower-cased and reversed by character (bn-55p:
    -- crate::filter_sql::host_key), so `host:example.com`, which also
    -- matches subdomains, is an index range (`moc.elpmaxe.`...) and not a
    -- scan. Set with `host`, NULL with it.
    host_rev          TEXT    COLLATE NOCASE,
    port              INTEGER CHECK (port IS NULL OR port BETWEEN 0 AND 65535),
    -- From the request as received: method, path without the query, query.
    method            TEXT    COLLATE NOCASE,
    path              TEXT,
    query             TEXT,
    -- From the response as received.
    status            INTEGER CHECK (status IS NULL OR status BETWEEN 0 AND 65535),
    -- Media types, lower-cased, without parameters (`application/json`).
    req_content_type  TEXT,
    res_content_type  TEXT,
    -- Body sizes in bytes: the observed length when known, else the captured
    -- length; NULL when the message has no body section.
    req_size          INTEGER CHECK (req_size IS NULL OR req_size >= 0),
    res_size          INTEGER CHECK (res_size IS NULL OR res_size >= 0),
    -- Tunnel summary (pass-through); both or neither.
    tunnel_up         INTEGER,
    tunnel_down       INTEGER,
    -- 1 for a WebSocket flow (its messages are in ws_messages), else 0.
    websocket         INTEGER NOT NULL DEFAULT 0 CHECK (websocket IN (0, 1)),
    error             TEXT,
    -- Annotations; tags are in flow_tags.
    note              TEXT,
    session           TEXT,
    -- ConnectionFacts as JSON, with `server_tls.chain` left empty: the chain is
    -- the blob below, the certificates' DER concatenated (DER is
    -- self-delimiting), so a chain shared by many flows is stored once.
    connection        TEXT    NOT NULL DEFAULT '{}',
    server_chain_hash BLOB    REFERENCES blobs (hash) DEFERRABLE INITIALLY DEFERRED,
    CHECK ((scheme IS NULL) = (host IS NULL) AND (host IS NULL) = (port IS NULL)),
    CHECK ((host IS NULL) = (host_rev IS NULL)),
    CHECK ((tunnel_up IS NULL) = (tunnel_down IS NULL))
) STRICT;

CREATE INDEX flows_started_at       ON flows (started_at);
CREATE INDEX flows_state            ON flows (state);
CREATE INDEX flows_origin           ON flows (origin);
CREATE INDEX flows_parent           ON flows (parent) WHERE parent IS NOT NULL;
CREATE INDEX flows_host             ON flows (host);
CREATE INDEX flows_host_rev         ON flows (host_rev);
CREATE INDEX flows_method           ON flows (method);
CREATE INDEX flows_path             ON flows (path);
-- Paths with U+FFFD: a lossy copy of a target that was not UTF-8, which the
-- filter language reads as no path (bn-55p: such rows go to the evaluator,
-- found through this expression index instead of a scan).
CREATE INDEX flows_path_lossy       ON flows (instr(path, char(65533)));
CREATE INDEX flows_status           ON flows (status);
CREATE INDEX flows_res_content_type ON flows (res_content_type);
CREATE INDEX flows_res_size         ON flows (res_size);
CREATE INDEX flows_duration         ON flows (duration_ns);
CREATE INDEX flows_session          ON flows (session) WHERE session IS NOT NULL;
CREATE INDEX flows_server_chain     ON flows (server_chain_hash) WHERE server_chain_hash IS NOT NULL;

-- Tags (`tag:todo`), one row per flow and tag.
CREATE TABLE flow_tags (
    flow_id INTEGER NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
    tag     TEXT    NOT NULL,
    PRIMARY KEY (flow_id, tag)
) STRICT, WITHOUT ROWID;

CREATE INDEX flow_tags_tag ON flow_tags (tag, flow_id);

-- The messages of a flow: up to four, as received and as sent (teapot-core
-- `Flow::request`, `request_sent`, `response`, `response_sent`).
CREATE TABLE messages (
    id                INTEGER PRIMARY KEY,
    flow_id           INTEGER NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
    -- 'request', 'request_sent', 'response' or 'response_sent'.
    kind              TEXT    NOT NULL CHECK (kind IN ('request', 'request_sent', 'response', 'response_sent')),
    -- Start line, exact. All NULL when it could not be parsed. A request uses
    -- method, target and version; a response version, status and reason.
    method            BLOB,
    target            BLOB,
    version           BLOB,
    status            INTEGER,
    reason            BLOB,
    -- Headers as ONE ordered blob: teapot_core::flow::Headers::to_blob
    -- (teapot_store::header_blob). Never rows (plan 6.6).
    headers           BLOB    NOT NULL,
    -- Trailers in the same encoding; NULL when there was no trailer section.
    trailers          BLOB,
    -- The head exactly as received or written.
    raw_head          BLOB    NOT NULL,
    -- Anomaly list as JSON (teapot-core serde form).
    anomalies         TEXT    NOT NULL DEFAULT '[]',
    started_at        INTEGER NOT NULL,
    headers_done_at   INTEGER,
    body_done_at      INTEGER,
    -- Body: every body_* column NULL when the message has no body section.
    -- An empty body is a row in blobs of size 0, so empty and missing differ.
    body_hash         BLOB    REFERENCES blobs (hash) DEFERRABLE INITIALLY DEFERRED,
    body_captured     INTEGER CHECK (body_captured IS NULL OR body_captured >= 0),
    body_observed     INTEGER CHECK (body_observed IS NULL OR body_observed >= 0),
    body_completeness TEXT    CHECK (body_completeness IS NULL OR body_completeness IN ('complete', 'truncated', 'interrupted')),
    -- 'buffered' or 'streamed'; for streamed, the body offset where it began.
    body_delivery     TEXT    CHECK (body_delivery IS NULL OR body_delivery IN ('buffered', 'streamed')),
    body_stream_from  INTEGER,
    UNIQUE (flow_id, kind),
    CHECK ((body_hash IS NULL) = (body_captured IS NULL)
       AND (body_hash IS NULL) = (body_completeness IS NULL)
       AND (body_hash IS NULL) = (body_delivery IS NULL)),
    CHECK ((body_stream_from IS NOT NULL) = (body_delivery IS 'streamed'))
) STRICT;

CREATE INDEX messages_body_hash ON messages (body_hash) WHERE body_hash IS NOT NULL;

-- WebSocket messages of a flow, in order (teapot-core `WsMessage`).
CREATE TABLE ws_messages (
    flow_id              INTEGER NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
    seq                  INTEGER NOT NULL CHECK (seq >= 0),
    direction            TEXT    NOT NULL,   -- WsDirection
    opcode               TEXT    NOT NULL,   -- WsOpcode
    at                   INTEGER NOT NULL,
    payload_hash         BLOB    NOT NULL REFERENCES blobs (hash) DEFERRABLE INITIALLY DEFERRED,
    payload_captured     INTEGER NOT NULL CHECK (payload_captured >= 0),
    payload_observed     INTEGER CHECK (payload_observed IS NULL OR payload_observed >= 0),
    payload_completeness TEXT    NOT NULL CHECK (payload_completeness IN ('complete', 'truncated', 'interrupted')),
    payload_delivery     TEXT    NOT NULL CHECK (payload_delivery IN ('buffered', 'streamed')),
    payload_stream_from  INTEGER,
    PRIMARY KEY (flow_id, seq),
    CHECK ((payload_stream_from IS NOT NULL) = (payload_delivery = 'streamed'))
) STRICT, WITHOUT ROWID;

CREATE INDEX ws_messages_payload_hash ON ws_messages (payload_hash);

-- The audit log: every command that changes state or sends traffic (plan 13),
-- one row per teapot_api::registry::audit::AuditRecord. Rows are written by
-- teapot_store::audit (bn-3je).
CREATE TABLE events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    -- When the request was accepted.
    at           INTEGER NOT NULL,
    -- Dotted command name (`pass.attach`).
    command      TEXT    NOT NULL,
    -- Who asked: the client kind ('cli', 'tui', 'lua', 'socket', 'engine')
    -- and the identifier the transport assigned, if any.
    client       TEXT    NOT NULL,
    client_id    TEXT,
    -- Arguments as a JSON object. Secret arguments are references
    -- (`{"secret": "<name>"}`), never values (plan 6.6).
    args         TEXT    NOT NULL DEFAULT '{}',
    -- Destructive level 1 to 3 and the confirmation given ('none', 'yes',
    -- 'typed').
    destructive  INTEGER NOT NULL CHECK (destructive BETWEEN 1 AND 3),
    confirmation TEXT    NOT NULL,
    -- The pass in force, when one was: both or neither.
    pass_id      TEXT,
    pass_digest  TEXT,
    -- Exit code 0 to 4, and the stable reason of a failure or refusal.
    exit_code    INTEGER NOT NULL CHECK (exit_code BETWEEN 0 AND 4),
    reason       TEXT,
    CHECK ((pass_id IS NULL) = (pass_digest IS NULL))
) STRICT;

CREATE INDEX events_at      ON events (at);
CREATE INDEX events_command ON events (command, at);
