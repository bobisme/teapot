-- Review cr-2htawl of bn-28z2: a cell whose identity check was partial (a
-- cap, a cut answer, a session identity cut while it was made) keeps its
-- reason; the flag says it needs a review. It only ever adds a review signal:
-- the class and the reason decide the controls and the findings.
ALTER TABLE authz_results ADD COLUMN identity_partial INTEGER NOT NULL DEFAULT 0
    CHECK (identity_partial IN (0, 1));
