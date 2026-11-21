-- Schema version 6: the M4 tables (bn-1d7b, notes/m4-layout.md; plan 6.6).
--
-- Written ahead of the bones that fill them, so they do not race for version
-- numbers. A bone that needs a further change takes the next version after
-- syncing and says so in its report.
--
-- | Table | Filled by | Read by |
-- |---|---|---|
-- | jobs, flows.job | bn-1woy (job rows), bn-241n (flows.job) | bn-19mi `jobs list`, status, the TUI |
-- | sessions, session_secrets | bn-39r3 | the session stage (bn-wef0), macros (bn-3v8u) |
-- | sitemap_state, sitemap_nodes, params | bn-2de1 (the follower) | `sitemap show`, `params list`, `authz matrix` |
-- | authz_results | bn-yur1 `authz compare` | bn-10kq `authz matrix` |
--
-- Conventions are v1's (v1_core.sql): STRICT tables; times INTEGER
-- nanoseconds since the Unix epoch (`*_at`, `*_ns`); state, kind and class
-- names are the `as_str()` text of non-exhaustive enums and are not CHECKed
-- against a list; JSON columns are CHECKed with json_valid. Secret values
-- (cookies, header values, CSRF tokens, credentials) are stored whole:
-- project.db is owner-only and complete (plan 6.6, 13); outputs mask them.

-- Jobs (plan 6.6, 7.2, 9.5): crawl, authz compare, macro run and verify in
-- M4; scan and fuzz in M5. `id` is the job's JobId from the engine's one
-- counter (lua::next_job_id, shared with Lua jobs; lead, bn-2ci), raised
-- above max(id) at start-up so it never repeats across runs: not
-- AUTOINCREMENT, the engine names it.
CREATE TABLE jobs (
    id                  INTEGER PRIMARY KEY CHECK (id > 0),
    -- 'crawl', 'authz-compare', 'macro-run', 'macro-verify', ...
    kind                TEXT    NOT NULL,
    -- 'running', then one end state: 'completed', 'stopped', 'budget',
    -- 'refused-limit', 'pass-stop', 'failed', 'interrupted' (a crash).
    state               TEXT    NOT NULL,
    -- The engine instance that ran it (EngineCtx::instance).
    instance            TEXT    NOT NULL,
    started_at          INTEGER NOT NULL,
    ended_at            INTEGER,
    -- The session it sent as, if any (by name; a removed session leaves it).
    session             TEXT,
    -- The scope it ran under (JSON array of entries) and its settings (JSON
    -- object: the command's arguments after defaults, no secret values).
    scope               TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(scope)),
    settings            TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(settings)),
    -- The pass in force when it started: both or neither (neither: unbound).
    pass_id             TEXT,
    pass_digest         TEXT,
    -- Budgets; NULL means none.
    max_requests        INTEGER CHECK (max_requests IS NULL OR max_requests >= 0),
    max_time_ns         INTEGER CHECK (max_time_ns IS NULL OR max_time_ns >= 0),
    -- Counters, written as the job runs and at its end.
    sent                INTEGER NOT NULL DEFAULT 0 CHECK (sent >= 0),
    refused             INTEGER NOT NULL DEFAULT 0 CHECK (refused >= 0),
    blocked             INTEGER NOT NULL DEFAULT 0 CHECK (blocked >= 0),
    errors              INTEGER NOT NULL DEFAULT 0 CHECK (errors >= 0),
    units               INTEGER NOT NULL DEFAULT 0 CHECK (units >= 0),
    own_traffic_refused INTEGER NOT NULL DEFAULT 0 CHECK (own_traffic_refused >= 0),
    -- Why it ended (a stable reason), and its result (JSON object).
    end_reason          TEXT,
    result              TEXT    CHECK (result IS NULL OR json_valid(result)),
    CHECK ((pass_id IS NULL) = (pass_digest IS NULL))
) STRICT;

CREATE INDEX jobs_state ON jobs (state);
CREATE INDEX jobs_kind  ON jobs (kind, started_at);

-- The job a flow was sent for (crawl, authz, macro steps; job-listener
-- traffic). NULL for every other flow and for flows written before this
-- version. Not a foreign key: job rows are never deleted, and a column with
-- a foreign key cannot be dropped again (a test that rebuilds an older
-- schema drops it).
ALTER TABLE flows ADD COLUMN job INTEGER CHECK (job IS NULL OR job > 0);

CREATE INDEX flows_job ON flows (job) WHERE job IS NOT NULL;

-- Sessions (plan 9.3): the live state of each named session. The declared
-- part (login macro name, logged-out rule, extra header names) is in
-- config.toml `[sessions.<name>]`, with no values. `anon` is a reserved
-- pseudo-session and has no row.
CREATE TABLE sessions (
    name             TEXT    PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64 AND name <> 'anon'),
    -- 'active' or 'paused'; a paused session has a reason and evidence.
    state            TEXT    NOT NULL DEFAULT 'active',
    paused_reason    TEXT,
    -- JSON array of flow ids.
    paused_evidence  TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(paused_evidence)),
    -- The cookie jar (JSON array of cookies with their attributes and values).
    jar              TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(jar)),
    -- Extra headers with values (JSON array of [name, value]).
    headers          TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(headers)),
    -- CSRF tokens: the latest value per token name and where it came from
    -- (JSON object).
    csrf             TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(csrf)),
    -- Counts logins, so concurrent senders that see logged-out wait on one
    -- login (bn-k64x).
    login_generation INTEGER NOT NULL DEFAULT 0 CHECK (login_generation >= 0),
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    last_used_at     INTEGER
) STRICT, WITHOUT ROWID;

-- Credential values (plan 9.3, 9.8, 13), referenced from macros and config
-- as `{{secret:<session>.<name>}}`, never written anywhere else.
CREATE TABLE session_secrets (
    session    TEXT    NOT NULL REFERENCES sessions (name) ON DELETE CASCADE,
    name       TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    value      BLOB    NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (session, name)
) STRICT, WITHOUT ROWID;

-- The site-map follower's position (as index_state): every flow with
-- id <= watermark has been folded. 0 after this migration, so an old
-- project is folded from its first flow.
CREATE TABLE sitemap_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    watermark INTEGER NOT NULL CHECK (watermark >= 0)
) STRICT;

INSERT INTO sitemap_state (singleton, watermark) VALUES (1, 0);

-- The site map (plan 3.2, 6.6): one row per endpoint shape
-- (teapot-core shape::Shape::key()).
CREATE TABLE sitemap_nodes (
    id            INTEGER PRIMARY KEY,
    shape_key     TEXT    NOT NULL UNIQUE,
    scheme        TEXT    NOT NULL,
    host          TEXT    NOT NULL COLLATE NOCASE,
    port          INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
    method        TEXT    NOT NULL COLLATE NOCASE,
    -- The path template (`/app/api/orders/{id}`).
    template      TEXT    NOT NULL,
    first_flow    INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    last_flow     INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    first_at      INTEGER,
    last_at       INTEGER,
    -- Flows folded into the node; refused ones and challenged ones counted
    -- apart (a challenged flow is `blocked`, never a status).
    count         INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0),
    refused       INTEGER NOT NULL DEFAULT 0 CHECK (refused >= 0),
    blocked       INTEGER NOT NULL DEFAULT 0 CHECK (blocked >= 0),
    -- JSON: {"200": 3, ...}; arrays of content types, origins and sessions seen.
    statuses      TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(statuses)),
    content_types TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(content_types)),
    origins       TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(origins)),
    sessions      TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(sessions)),
    -- In scope at the last fold; NULL before the first.
    in_scope      INTEGER CHECK (in_scope IS NULL OR in_scope IN (0, 1))
) STRICT;

CREATE INDEX sitemap_nodes_host ON sitemap_nodes (host, template, method);
-- The references to flows are indexed so that deleting flows (`flows
-- delete`, which sets them NULL) does not scan these tables once per flow.
CREATE INDEX sitemap_nodes_first_flow ON sitemap_nodes (first_flow) WHERE first_flow IS NOT NULL;
CREATE INDEX sitemap_nodes_last_flow  ON sitemap_nodes (last_flow)  WHERE last_flow IS NOT NULL;

-- The parameter inventory (plan 3.2, 7.1): per node, location and name.
CREATE TABLE params (
    node       INTEGER NOT NULL REFERENCES sitemap_nodes (id) ON DELETE CASCADE,
    -- 'query', 'form', 'json', 'multipart', 'cookie', 'header', 'path'.
    location   TEXT    NOT NULL,
    -- The name; for 'json' the path in the edit language's form (`$.a[].b`).
    name       TEXT    NOT NULL,
    count      INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0),
    -- At most 5 distinct sample values (JSON array of strings).
    samples    TEXT    NOT NULL DEFAULT '[]'
               CHECK (json_valid(samples) AND json_array_length(samples) <= 5),
    first_flow INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    PRIMARY KEY (node, location, name)
) STRICT, WITHOUT ROWID;

CREATE INDEX params_name       ON params (name);
CREATE INDEX params_first_flow ON params (first_flow) WHERE first_flow IS NOT NULL;

-- Authorization results (plan 9.3): one row per selected flow and session
-- of an `authz compare` job. `shape_key` is not a foreign key: a compare
-- may run before the follower has folded the flow.
CREATE TABLE authz_results (
    id             INTEGER PRIMARY KEY,
    job            INTEGER REFERENCES jobs (id) ON DELETE CASCADE,
    shape_key      TEXT    NOT NULL,
    -- The selected flow the requests were built from.
    flow           INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    -- The session name, or 'anon'.
    session        TEXT    NOT NULL,
    -- 'same', 'different', 'denied', 'blocked', 'skipped'.
    class          TEXT    NOT NULL,
    status         INTEGER CHECK (status IS NULL OR status BETWEEN 0 AND 65535),
    length         INTEGER CHECK (length IS NULL OR length >= 0),
    similarity     REAL    CHECK (similarity IS NULL OR (similarity >= 0.0 AND similarity <= 1.0)),
    -- Why denied, blocked or skipped.
    reason         TEXT,
    -- The flows sent: the candidate, and the references (JSON array of ids).
    candidate_flow INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    reference_flows TEXT   NOT NULL DEFAULT '[]' CHECK (json_valid(reference_flows)),
    at             INTEGER NOT NULL
) STRICT;

CREATE INDEX authz_results_shape ON authz_results (shape_key, session, at);
CREATE INDEX authz_results_job   ON authz_results (job);
CREATE INDEX authz_results_flow  ON authz_results (flow) WHERE flow IS NOT NULL;
CREATE INDEX authz_results_candidate ON authz_results (candidate_flow) WHERE candidate_flow IS NOT NULL;
