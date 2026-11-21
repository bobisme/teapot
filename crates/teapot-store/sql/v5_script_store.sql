-- Schema version 5: `t.store`, the per-script key/value store of Lua scripts
-- (bn-1gbx, plan 8).
--
-- One row per (script, key); `value` is the JSON text of the value. The
-- engine keeps the whole table in memory while it runs (hooks read it
-- without I/O) and writes changes here through the store writer, off the hot
-- path (src/script_store.rs). The caps are the engine's: 256 bytes per key,
-- 64 KiB per value, 1 MiB per script. The checks below are a second line:
-- a row that breaks them is never written.
CREATE TABLE script_store (
    script TEXT NOT NULL CHECK (length(script) > 0),
    key    TEXT NOT NULL CHECK (length(CAST(key AS BLOB)) BETWEEN 1 AND 256),
    value  TEXT NOT NULL CHECK (length(CAST(value AS BLOB)) <= 65536 AND json_valid(value)),
    PRIMARY KEY (script, key)
) STRICT, WITHOUT ROWID;
