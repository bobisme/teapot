-- Rebuild URL and header coverage from captured messages (bn-208i).
-- Body rows, chunks and links remain valid. Resetting the shared watermark
-- makes the query compiler treat every flow as unindexed until it is seen.
DROP TRIGGER flow_text_forget;
DROP TABLE flow_text;
DELETE FROM index_waiting;
UPDATE index_state SET watermark = 0 WHERE singleton = 1;

CREATE VIRTUAL TABLE flow_text USING fts5 (
    url,
    content = '', contentless_delete = 1, detail = none,
    tokenize = 'trigram case_sensitive 1'
);

-- Raw bytes folded in ASCII only. These keys preserve exact filter matches
-- even for malformed UTF-8, embedded NULs and duplicate header names.
CREATE TABLE header_lines (
    id    INTEGER PRIMARY KEY,
    name  BLOB NOT NULL,
    value BLOB NOT NULL,
    UNIQUE (name, value)
) STRICT;

CREATE VIRTUAL TABLE header_text USING fts5 (
    text,
    content = '', contentless_delete = 1, detail = none,
    tokenize = 'trigram case_sensitive 1'
);

CREATE TABLE header_links (
    flow_id INTEGER NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
    line_id INTEGER NOT NULL REFERENCES header_lines (id),
    -- Request = 1, response = 2, both = 3.
    sides   INTEGER NOT NULL CHECK (sides BETWEEN 1 AND 3),
    PRIMARY KEY (flow_id, line_id)
) STRICT, WITHOUT ROWID;

-- Cover flow IDs (from the primary key) and the side test in one range read.
CREATE INDEX header_links_line ON header_links (line_id, sides);

-- Finding the next partial body, and finding which flows still need body
-- evaluation, should visit only the states in question. The body index rows
-- and their FTS chunks keep their original IDs and contents.
CREATE INDEX body_index_state ON body_index (state);

INSERT INTO flow_text (flow_text, rank) VALUES ('automerge', 8);
INSERT INTO header_text (header_text, rank) VALUES ('automerge', 8);

CREATE TRIGGER flow_text_forget AFTER DELETE ON flows BEGIN
    DELETE FROM flow_text WHERE rowid = old.id;
END;

CREATE TRIGGER header_line_gc AFTER DELETE ON header_links
WHEN NOT EXISTS (SELECT 1 FROM header_links WHERE line_id = old.line_id) BEGIN
    DELETE FROM header_lines WHERE id = old.line_id;
END;

CREATE TRIGGER header_text_forget AFTER DELETE ON header_lines BEGIN
    DELETE FROM header_text WHERE rowid = old.id;
END;
