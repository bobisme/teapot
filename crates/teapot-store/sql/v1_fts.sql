-- Schema version 1, full-text tables (bn-2r0): one FTS5 index over URLs and
-- header text, one over decoded text bodies keyed by body hash.
-- Applied by src/schema.rs after v1_core.sql. Written only by the indexer
-- (src/index.rs), through the writer thread; read by queries (bn-55p).
--
-- Both FTS5 tables use the trigram tokenizer with case_sensitive 1, and the
-- indexer lower-cases ASCII letters (only those) before it inserts text, so
-- a MATCH of a quoted phrase is a substring test with the same case rule as
-- the filter language's bare words and `body:` (teapot-core filter::eval):
-- exact for needles of 3 or more characters. Shorter needles cannot use the
-- index (src/index.rs, "What a query can rely on").
--
-- Both are contentless (content=''): the text is already in `messages` and
-- `blobs`, so it is not stored a second time. contentless_delete=1 lets the
-- triggers below remove a row when its flow or blob goes, so deleted traffic
-- (secrets included) does not stay findable in the index.

-- The indexer's position: every flow with id <= watermark has been seen.
-- Final flows at or below it are indexed; ones that were still live are in
-- index_waiting. Flow IDs are given out in commit order (the writer), so this
-- one number is a gap-free, durable resume point.
CREATE TABLE index_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    watermark INTEGER NOT NULL CHECK (watermark >= 0)
) STRICT;

INSERT INTO index_state (singleton, watermark) VALUES (1, 0);

-- Flows at or below the watermark that were live or intercepted when the
-- indexer reached them; indexed when they reach a final state.
CREATE TABLE index_waiting (
    flow_id INTEGER PRIMARY KEY REFERENCES flows (id) ON DELETE CASCADE
) STRICT;

-- URL and header text of a flow (the request and response as received),
-- rowid = flows.id. Header text is each name and each value on its own line.
CREATE VIRTUAL TABLE flow_text USING fts5 (
    url, req_headers, res_headers,
    content = '', contentless_delete = 1,
    tokenize = 'trigram case_sensitive 1'
);

-- One row per distinct decoded body: the stored bytes (hash) read through a
-- content coding. Many flows share one row (fuzz output is mostly the same
-- page). The row goes with its blob (ON DELETE CASCADE), so the index never
-- keeps a blob alive: blob garbage collection does not look at this table.
--
-- state:
--   text         the whole text is in body_text
--   cut          the text is longer than the indexer's per-body cap; the
--                first text_len bytes are in body_text
--   partial      being indexed: `chunks` of its chunks are in body_text so
--                far (a long body is written over several small batches)
--   binary       sniffed as binary or an image; nothing in body_text
--   unavailable  unknown content coding, or a decode that gave nothing:
--                the filter language treats such a body as having no text
--   unreadable   the blob could not be read (missing or damaged file)
CREATE TABLE body_index (
    id       INTEGER PRIMARY KEY,
    hash     BLOB    NOT NULL REFERENCES blobs (hash) ON DELETE CASCADE,
    -- The content codings applied, canonical (`gzip`, `gzip,br`); '' for
    -- none; '?' for a Content-Encoding the decoders do not know.
    coding   TEXT    NOT NULL,
    state    TEXT    NOT NULL CHECK (state IN ('text', 'cut', 'partial', 'binary', 'unavailable', 'unreadable')),
    -- Bytes of (ASCII lower-cased, UTF-8) text indexed for the body, when
    -- all its chunks are in.
    text_len INTEGER NOT NULL CHECK (text_len >= 0),
    -- Chunks in body_text so far.
    chunks   INTEGER NOT NULL CHECK (chunks >= 0),
    UNIQUE (hash, coding)
) STRICT;

-- Decoded body text in chunks of about 32 KiB that overlap by 1023 bytes, so
-- any needle of up to 1024 bytes lies whole in one chunk; rowid =
-- body_index.id * 2^20 + chunk number (a body has at most 20 MiB of text,
-- 640 chunks).
CREATE VIRTUAL TABLE body_text USING fts5 (
    text,
    content = '', contentless_delete = 1,
    tokenize = 'trigram case_sensitive 1'
);

-- Which body row a flow's request or response body reads as.
CREATE TABLE body_links (
    flow_id INTEGER NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
    kind    TEXT    NOT NULL CHECK (kind IN ('request', 'response')),
    body_id INTEGER NOT NULL REFERENCES body_index (id) ON DELETE CASCADE,
    PRIMARY KEY (flow_id, kind)
) STRICT, WITHOUT ROWID;

CREATE INDEX body_links_body ON body_links (body_id, flow_id);

-- A deleted flow leaves the URL and header index; a deleted body row (its
-- blob was collected) leaves the body index.
CREATE TRIGGER flow_text_forget AFTER DELETE ON flows BEGIN
    DELETE FROM flow_text WHERE rowid = old.id;
END;

CREATE TRIGGER body_text_forget AFTER DELETE ON body_index BEGIN
    DELETE FROM body_text WHERE rowid >= old.id * 1048576 AND rowid < (old.id + 1) * 1048576;
END;
