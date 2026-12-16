-- bn-3gsw1 (plan 9.12, notes/oob-layout.md section 17): the blind scans'
-- identity brackets (scourge ADR SSRF-06, session drift).

-- A send that carried a label, made by a scan whose session declares an
-- identity probe, keeps its bracket: what the probe read right before the
-- send and right after it, as one JSON object: `session`, `before` and
-- `after`, each with `outcome` (`read`, `failed` or `unread`), `digest`
-- (the full SHA-256 of the principal read, salted by the scan job; never
-- the name), `why`, `status`, `flow` and `at` (RFC 3339). NULL for a send
-- whose scan had no probe, and for every send recorded before.
ALTER TABLE oob_sends ADD COLUMN identity TEXT
    CHECK (identity IS NULL OR (json_valid(identity) AND length(identity) <= 2048));

-- A finding's doubt takes three more reasons: `session-drift` (a send's
-- two readings differ), `identity-probe-failed` (a probe got no usable
-- answer) and `identity-unread` (its answer did not hold the principal the
-- rule reads). SQLite cannot change a CHECK, so the column is made again
-- with its values; nothing refers to it.
ALTER TABLE findings ADD COLUMN doubt_v22 TEXT
    CHECK (doubt_v22 IS NULL OR (json_valid(doubt_v22) AND length(doubt_v22) <= 4096
        AND coalesce(json_extract(doubt_v22, '$.reason'), '') IN
            ('control-late', 'session-drift', 'identity-probe-failed', 'identity-unread')));
UPDATE findings SET doubt_v22 = doubt;
ALTER TABLE findings DROP COLUMN doubt;
ALTER TABLE findings RENAME COLUMN doubt_v22 TO doubt;
