-- Schema version 4: the noise class of a flow (bn-272e, plan 4 and 6.6).
--
-- `flows.noise` is one of 'none', 'static', 'telemetry' or 'browser'
-- (teapot-core `noise::NoiseClass`), set by the writer as it records a flow's
-- heads (src/writer/noise.rs), so `noise:` and `is:noise` are an indexed
-- column and not a computation, work with no engine running, and give the
-- same answer after a restart.
--
-- NULL means "not classified yet": a flow written before this version. SQL
-- cannot run the classifier (it is Rust, with the user's `[noise]` config and
-- the scope), so the migration leaves old rows NULL and the engine fills them
-- once, at its next start, under the engine lock
-- (`teapot_store::writer::noise::backfill`). Until then, and for a flow that
-- start-up skipped, readers treat NULL as `none`.
ALTER TABLE flows ADD COLUMN noise TEXT
    CHECK (noise IS NULL OR noise IN ('none', 'static', 'telemetry', 'browser'));

CREATE INDEX flows_noise ON flows (noise);
