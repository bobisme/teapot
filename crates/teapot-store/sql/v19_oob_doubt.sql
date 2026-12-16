-- bn-9ys7f (plan 9.12, notes/oob-layout.md section 17): the blind checks'
-- mint time and late controls.

-- The out-of-band server's clock when the mint request arrived (its first
-- byte) and when the answer was made (after the label was stored), Unix
-- nanos. Together with the engine's two times they bound how far the
-- server's clock runs ahead, less the server's own work on the mint. A
-- label minted before had one server time (`server_ns`); both take it,
-- which gives the bounds it had.
ALTER TABLE oob_labels ADD COLUMN arrived_ns INTEGER;
ALTER TABLE oob_labels ADD COLUMN replied_ns INTEGER;
UPDATE oob_labels SET arrived_ns = server_ns, replied_ns = server_ns
    WHERE server_ns IS NOT NULL;

-- A finding someone has a reason to doubt, as a JSON object: `reason`
-- (`control-late`: the point's path-fetch control label was called after
-- the finding was recorded), `at` (the control's interaction time, RFC
-- 3339), `interaction`, `label`, `source` and `source_verified`. Doubt is
-- information: the finding keeps its state, severity and verdict.
ALTER TABLE findings ADD COLUMN doubt TEXT
    CHECK (doubt IS NULL OR (json_valid(doubt) AND length(doubt) <= 4096
        AND coalesce(json_extract(doubt, '$.reason'), '') IN ('control-late')));

-- A control label's late check: when the findings of the points it
-- controls were searched and marked doubtful (Unix nanos), once. Its first
-- call is the only one that needs the search: once a control is called, a
-- point it controls makes no new finding, so a later poll skips the search.
ALTER TABLE oob_labels ADD COLUMN late_checked_ns INTEGER;

-- The control a check label names, so the late check reads only that
-- control's points, not every label the project holds.
CREATE INDEX oob_labels_control ON oob_labels (json_extract(blind, '$.control'));
