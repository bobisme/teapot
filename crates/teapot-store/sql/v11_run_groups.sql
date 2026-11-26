-- Caller grouping for referenced sends and jobs (bn-u4h5). Membership is
-- written on the member's existing durable row before any debit, so no
-- separate run row or close operation can fall out of sync. `runs show`
-- aggregates the current set of rows carrying one run name.
ALTER TABLE send_refs ADD COLUMN run TEXT
    CHECK (run IS NULL OR (
        length(run) BETWEEN 1 AND 128
        AND run NOT GLOB '*[^A-Za-z0-9._:-]*'
    ));
ALTER TABLE jobs ADD COLUMN run TEXT
    CHECK (run IS NULL OR (
        reference IS NOT NULL
        AND length(run) BETWEEN 1 AND 128
        AND run NOT GLOB '*[^A-Za-z0-9._:-]*'
    ));
CREATE INDEX send_refs_run ON send_refs (run, recorded_at) WHERE run IS NOT NULL;
CREATE INDEX jobs_run ON jobs (run, started_at) WHERE run IS NOT NULL;
