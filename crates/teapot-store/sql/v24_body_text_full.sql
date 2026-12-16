-- Schema version 24: body text index with positions (bn-3mos, decision in
-- notes/m6-5-fts-design.md).
--
-- `body_text` is rebuilt with detail = full, so a body needle is one FTS5
-- phrase: an exact substring test on the indexed text, not the AND of its
-- trigrams (src/index.rs `fts_body_match`). Common text no longer makes
-- thousands of candidate flows for the evaluator to confirm. URL and header
-- text keep their detail = column tables (`flow_text`, `header_text`).
--
-- A contentless table cannot change its detail level in place and keeps no
-- text, so the new table is filled again from the blobs. That part is Rust
-- (src/index/rebuild.rs), run by src/schema.rs in this migration's own
-- transaction, under the engine lock: `body_index`, `body_links` and the
-- watermark stay as they are (the same distinct bodies, coding keys, states
-- and links), and each body's chunks are written again from its blob with
-- the indexer's own extraction and chunking. Nothing is visible until the
-- transaction commits with the version bump; a crash or an error leaves
-- version 23 with its old index whole.

DROP TRIGGER body_text_forget;
DROP TABLE body_text;

CREATE VIRTUAL TABLE body_text USING fts5 (
    text,
    content = '', contentless_delete = 1, detail = full,
    tokenize = 'trigram case_sensitive 1'
);

-- As in version 2: merge a level when 8 segments are on it.
INSERT INTO body_text (body_text, rank) VALUES ('automerge', 8);

CREATE TRIGGER body_text_forget AFTER DELETE ON body_index BEGIN
    DELETE FROM body_text WHERE rowid >= old.id * 1048576 AND rowid < (old.id + 1) * 1048576;
END;
