-- Schema version 2: cheaper text index (bn-3m0n).
--
-- Both FTS5 tables are rebuilt with detail = column: the index keeps which
-- column a trigram occurs in, not where. Positions were most of the index
-- (every trigram occurrence cost a position) and most of the writer's time
-- for an index batch. The price: FTS5 refuses a phrase query on such a table,
-- so a needle is looked up as the AND of its trigrams (src/index.rs
-- `fts_match`), which finds a superset; only a needle of exactly 3 characters
-- is still exact. The query compiler (src/filter_sql.rs) treats the longer
-- ones as "maybe" and the evaluator decides them.
--
-- A contentless FTS5 table cannot change its detail level in place and its
-- text is not stored, so the text is indexed again from `messages` and the
-- blobs: the watermark goes back to 0 and the body rows go. Until the indexer
-- has caught up, queries evaluate the flows above the watermark in memory
-- (src/index.rs "What a query can rely on"), so answers stay correct.

DROP TRIGGER flow_text_forget;
DROP TRIGGER body_text_forget;
DROP TABLE flow_text;
DROP TABLE body_text;

DELETE FROM index_waiting;
DELETE FROM body_index;
UPDATE index_state SET watermark = 0 WHERE singleton = 1;

CREATE VIRTUAL TABLE flow_text USING fts5 (
    url, req_headers, res_headers,
    content = '', contentless_delete = 1, detail = column,
    tokenize = 'trigram case_sensitive 1'
);

CREATE VIRTUAL TABLE body_text USING fts5 (
    text,
    content = '', contentless_delete = 1, detail = column,
    tokenize = 'trigram case_sensitive 1'
);

-- Merge settings (persistent, kept in each table's _config): merge a level
-- when 8 segments are on it instead of 4. Measured (notes/m1-storage-benchmark.md,
-- "bn-3m0n"): the writer spends about 20 % less per indexed flow at 40,000
-- flows; a query reads at most 7 segments a level instead of 3. crisismerge
-- stays at its default of 16.
INSERT INTO flow_text (flow_text, rank) VALUES ('automerge', 8);
INSERT INTO body_text (body_text, rank) VALUES ('automerge', 8);

CREATE TRIGGER flow_text_forget AFTER DELETE ON flows BEGIN
    DELETE FROM flow_text WHERE rowid = old.id;
END;

CREATE TRIGGER body_text_forget AFTER DELETE ON body_index BEGIN
    DELETE FROM body_text WHERE rowid >= old.id * 1048576 AND rowid < (old.id + 1) * 1048576;
END;
