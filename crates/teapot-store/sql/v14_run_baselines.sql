-- bn-i3c1 (plan 9.15, notes/m6-5-layout.md): named CI run baselines. A
-- baseline is a snapshot of one finished scan job, saved by `teapot
-- baselines save` or read from a file by `teapot baselines import`
-- (teapot_core::run_baseline, file format `teapot-baseline` version 1). It
-- is not a `--run` grouping (v11's jobs.run): a grouping is a key on live
-- rows, a baseline a copy that stays as it was saved. Everything here is
-- already redacted by the export rules; nothing in these rows is a local row
-- ID except `job`, which says where a saved baseline came from. Times are
-- Unix nanos.
CREATE TABLE run_baselines (
    id             INTEGER PRIMARY KEY,
    name           TEXT    NOT NULL UNIQUE CHECK (
        length(name) BETWEEN 1 AND 64
        AND name NOT GLOB '*[^A-Za-z0-9._-]*'
        AND substr(name, 1, 1) NOT IN ('.', '-')
    ),
    -- The file format version the content follows.
    format_version INTEGER NOT NULL CHECK (format_version > 0),
    -- 'saved' from a job of this project, or 'imported' from a file.
    origin         TEXT    NOT NULL CHECK (origin IN ('saved', 'imported')),
    -- The job a saved baseline was taken from; NULL for an imported one and
    -- once the job is deleted.
    job            INTEGER REFERENCES jobs (id) ON DELETE SET NULL,
    -- sha256 of the content (identities, run, endpoints, findings).
    digest         TEXT    NOT NULL CHECK (digest GLOB 'sha256:*'),
    -- The teapot version that wrote the content, and when it was saved.
    teapot         TEXT    NOT NULL CHECK (length(teapot) BETWEEN 1 AND 128),
    saved          TEXT    NOT NULL CHECK (length(saved) BETWEEN 1 AND 128),
    -- What is local to the project that saved it (JSON object), the run
    -- (JSON object) and the identity versions (JSON object), as in the file.
    source         TEXT    NOT NULL CHECK (json_valid(source) AND json_type(source) = 'object'),
    run            TEXT    NOT NULL CHECK (json_valid(run) AND json_type(run) = 'object'),
    identities     TEXT    NOT NULL CHECK (json_valid(identities) AND json_type(identities) = 'object'),
    -- Counts, for `baselines list`.
    endpoints      INTEGER NOT NULL CHECK (endpoints >= 0),
    points         INTEGER NOT NULL CHECK (points >= 0),
    evaluations    INTEGER NOT NULL CHECK (evaluations >= 0),
    unfinished     INTEGER NOT NULL CHECK (unfinished >= 0),
    findings       INTEGER NOT NULL CHECK (findings >= 0),
    created_at     INTEGER NOT NULL,
    CHECK (origin = 'saved' OR job IS NULL)
) STRICT;
CREATE INDEX run_baselines_job ON run_baselines (job) WHERE job IS NOT NULL;

-- One endpoint, insertion point or finding of a baseline, by its portable
-- identity: an endpoint by its shape key, a point by its endpoint's shape
-- key and its point ID, a finding by its fingerprint. `data` holds the rest
-- of the item as the file has it: an endpoint's method, origin, template
-- and checks; a point's checks; a finding's check, endpoint, point,
-- severity, confidence, state and title.
CREATE TABLE run_baseline_items (
    baseline    INTEGER NOT NULL REFERENCES run_baselines (id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL CHECK (kind IN ('endpoint', 'point', 'finding')),
    shape_key   TEXT    NOT NULL CHECK (shape_key GLOB 's[0-9]*-*'),
    -- Empty for an endpoint, and for a finding about an endpoint as a whole.
    point_id    TEXT    NOT NULL DEFAULT '' CHECK (point_id = '' OR point_id GLOB 'p[0-9]*:*'),
    -- Empty except for a finding.
    fingerprint TEXT    NOT NULL DEFAULT '' CHECK (fingerprint = '' OR fingerprint GLOB 'f[0-9]*-*'),
    data        TEXT    NOT NULL CHECK (json_valid(data) AND json_type(data) = 'object'),
    CHECK ((kind = 'finding') = (fingerprint <> '')),
    CHECK (kind <> 'endpoint' OR point_id = ''),
    CHECK (kind <> 'point' OR point_id <> ''),
    PRIMARY KEY (baseline, kind, shape_key, point_id, fingerprint)
) STRICT, WITHOUT ROWID;
CREATE INDEX run_baseline_items_fingerprint ON run_baseline_items (fingerprint)
    WHERE fingerprint <> '';
