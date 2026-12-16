-- bn-25qzi (plan 9.12, notes/oob-layout.md section 19): a late control's
-- doubt is decided once and read by key.

-- The interaction whose `control` verdict decided the control's doubt: its
-- first. Every finding of the control's points is marked with the doubt
-- it gives. NULL while the control has no `control` verdict.
ALTER TABLE oob_labels ADD COLUMN doubt_source TEXT
    REFERENCES oob_interactions (id) ON DELETE SET NULL;

-- A v20 control with `control` verdicts takes its earliest (by arrival,
-- then id). Its claim stays: a claimed control was searched.
UPDATE oob_labels SET doubt_source = (
    SELECT v.interaction FROM oob_verdicts v JOIN oob_interactions i ON i.id = v.interaction
    WHERE v.label = oob_labels.label AND v.verdict = 'control'
    ORDER BY i.received_ns, i.id LIMIT 1
) WHERE EXISTS (
    SELECT 1 FROM oob_verdicts v WHERE v.label = oob_labels.label AND v.verdict = 'control'
);

-- The called controls whose points were never searched: a source and no
-- claim (a v20 process stopped between the control's verdict and its
-- search). A settle reads them through this index, which holds only them.
CREATE INDEX oob_labels_unpropagated ON oob_labels (label)
    WHERE doubt_source IS NOT NULL AND late_checked_ns IS NULL;
