-- Schema version 8: every M5 table and column (bn-2qw2, notes/m5-layout.md;
-- plan 6.6). The one migration of M5 (lead decision): no later M5 bone adds
-- a version. A bone that needs a column or an index changes this file, and
-- only before the first release that carries version 8; it says so in its
-- report. After a release, a change is version 9.
--
-- | Table or column | Filled by | Read by |
-- |---|---|---|
-- | findings, finding_evidence | bn-2xvu (store), bn-89xq (the recorder) | `findings` commands (bn-2abw), export (bn-2zjr), repro (bn-29js), `has:finding`, the TUI |
-- | leads, lead_flows, lead_dismissals | bn-2xvu (store), bn-2l53 (model), bn-1fcx and bn-mnn6 (rules) | `leads` commands (bn-1ae3), the TUI marker (bn-26xc) |
-- | endpoint_tests | bn-2xvu (store); scan, fuzz, replay with edits, race, minimise | lead ranking (bn-2l53), `sitemap show` |
-- | fuzz_results | bn-1hcj (`store/fuzz.rs`) | `fuzz results`, the TUI grid (bn-20dy) |
-- | passive_state | bn-hga0 (the passive follower's watermark) | bn-hga0 |
-- | flows.shape_key, sitemap_state.shape_backfill | bn-iq7y (the follower writes it; the backfill is bn-iq7y's) | `shape:` narrowing (filter_sql) |
-- | params_group | bn-22fg | `params list` by name |
--
-- Conventions are v6's: STRICT tables; times INTEGER nanoseconds since the
-- Unix epoch (`*_at`, `*_ns`), from the engine's SharedClock; state, kind
-- and class names are the `as_str()` text of non-exhaustive enums and are
-- not CHECKed against a list, except where the set is part of the contract
-- (severity, confidence, dismiss scope); JSON columns are CHECKed with
-- json_valid. A reference to a flow is `ON DELETE SET NULL` with a partial
-- index, so `flows delete` does not scan these tables once per flow. Text
-- that came from a target (titles, details, notes) is stored redacted by
-- the writer of the row (plan 9.15): no credential value is stored here.

-- Findings (plan 9.15): one row per fingerprint. `fingerprint` is
-- teapot-core findings::fingerprint() (a versioned BLAKE3 of check id,
-- shape key and point id; never a flow id or a time). A re-found finding
-- adds evidence and moves last_seen_at; a dismissed one stays dismissed.
CREATE TABLE findings (
    id                  INTEGER PRIMARY KEY,
    fingerprint         TEXT    NOT NULL UNIQUE,
    fingerprint_version INTEGER NOT NULL CHECK (fingerprint_version > 0),
    -- The check's id (`xss.reflected`, `authz.idor`, ...).
    check_id            TEXT    NOT NULL,
    -- Findings of one check grouped across endpoints (bn-89xq): the
    -- group's key, NULL when ungrouped.
    group_key           TEXT,
    severity            TEXT    NOT NULL
                        CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    confidence          TEXT    NOT NULL
                        CHECK (confidence IN ('tentative', 'firm', 'certain')),
    -- 'open', 'dismissed', 'fixed', ...
    state               TEXT    NOT NULL DEFAULT 'open',
    dismissed_reason    TEXT,
    dismissed_at        INTEGER,
    title               TEXT    NOT NULL,
    description         TEXT    NOT NULL DEFAULT '',
    remediation         TEXT    NOT NULL DEFAULT '',
    -- What the check reported beyond the fixed fields (JSON object, redacted).
    detail              TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(detail)),
    -- 'passive', 'active', 'builtin', 'lead' (promoted).
    source              TEXT    NOT NULL,
    -- The endpoint: a shape key and its parts (not a foreign key: a finding
    -- outlives a site-map rebuild).
    shape_key           TEXT    NOT NULL,
    scheme              TEXT    NOT NULL,
    host                TEXT    NOT NULL COLLATE NOCASE,
    port                INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
    method              TEXT    NOT NULL,
    template            TEXT    NOT NULL,
    -- The insertion point (teapot-core points): its stable id and the
    -- point as JSON; NULL for a finding about the endpoint as a whole.
    point_id            TEXT,
    point               TEXT    CHECK (point IS NULL OR json_valid(point)),
    -- The session it was found as (by name), if any.
    session             TEXT,
    first_job           INTEGER REFERENCES jobs (id) ON DELETE SET NULL,
    last_job            INTEGER REFERENCES jobs (id) ON DELETE SET NULL,
    first_seen_at       INTEGER NOT NULL,
    last_seen_at        INTEGER NOT NULL,
    seen_count          INTEGER NOT NULL DEFAULT 1 CHECK (seen_count >= 1),
    -- The minimised reproduction (bn-zjj3, bn-ouj1): a saved flow, its state
    -- ('none', 'minimised', 'not-minimised', ...) and why (JSON).
    repro_flow          INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    repro_state         TEXT    NOT NULL DEFAULT 'none',
    repro_note          TEXT    CHECK (repro_note IS NULL OR json_valid(repro_note)),
    -- `findings repro --verify` (bn-29js): 'reproduced', 'not-reproduced', ...
    verify_state        TEXT,
    verified_at         INTEGER,
    note                TEXT,
    CHECK (last_seen_at >= first_seen_at),
    CHECK ((point_id IS NULL) = (point IS NULL)),
    CHECK ((dismissed_at IS NULL) = (dismissed_reason IS NULL))
) STRICT;

CREATE INDEX findings_severity   ON findings (state, severity);
CREATE INDEX findings_check      ON findings (check_id);
CREATE INDEX findings_host       ON findings (host, port);
CREATE INDEX findings_group      ON findings (group_key) WHERE group_key IS NOT NULL;
CREATE INDEX findings_first_job  ON findings (first_job) WHERE first_job IS NOT NULL;
CREATE INDEX findings_last_job   ON findings (last_job) WHERE last_job IS NOT NULL;
CREATE INDEX findings_repro_flow ON findings (repro_flow) WHERE repro_flow IS NOT NULL;

-- The flows behind a finding (plan 9.15). `has:finding` reads this table.
CREATE TABLE finding_evidence (
    id      INTEGER PRIMARY KEY,
    finding INTEGER NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    flow    INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    job     INTEGER REFERENCES jobs (id) ON DELETE SET NULL,
    -- 'evidence', 'baseline', 'control', 'reference'.
    role    TEXT    NOT NULL,
    -- What this flow shows (JSON object, redacted).
    note    TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(note)),
    at      INTEGER NOT NULL
) STRICT;

CREATE INDEX finding_evidence_finding ON finding_evidence (finding, at);
-- (flow, role) (bn-2xvu): `flows delete` finds a flow's rows by `flow`, and
-- `has:finding` reads the evidence flows from this index alone, both as a
-- set (`flows list has:finding`) and per row (the evaluator's context).
CREATE INDEX finding_evidence_flow    ON finding_evidence (flow, role) WHERE flow IS NOT NULL;
CREATE INDEX finding_evidence_job     ON finding_evidence (job) WHERE job IS NOT NULL;

-- Leads (plan 9.6): one row per rule, endpoint and point (`merge_key`).
CREATE TABLE leads (
    id               INTEGER PRIMARY KEY,
    -- The rule's id (`lead.reflection`, `cross.session-diff`, ...).
    rule             TEXT    NOT NULL,
    -- rule, shape key and point id, joined (bn-2l53 names the form).
    merge_key        TEXT    NOT NULL UNIQUE,
    shape_key        TEXT    NOT NULL,
    host             TEXT    NOT NULL COLLATE NOCASE,
    port             INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
    method           TEXT    NOT NULL,
    template         TEXT    NOT NULL,
    point_id         TEXT,
    point            TEXT    CHECK (point IS NULL OR json_valid(point)),
    title            TEXT    NOT NULL,
    detail           TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(detail)),
    -- The rule's weight, 1 to 10, and the suggested next command (a
    -- `teapot ...` line with no credential), if any.
    weight           INTEGER NOT NULL CHECK (weight BETWEEN 1 AND 10),
    follow_up        TEXT,
    -- The ranking score (bn-2l53), recomputed as tests and findings land.
    rank             REAL    NOT NULL DEFAULT 0,
    -- 'lua' (a per-flow rule) or 'cross' (an engine cross-flow rule).
    source           TEXT    NOT NULL,
    -- 'open', 'dismissed', 'promoted'.
    state            TEXT    NOT NULL DEFAULT 'open',
    promoted_finding INTEGER REFERENCES findings (id) ON DELETE SET NULL,
    seen             INTEGER NOT NULL DEFAULT 1 CHECK (seen >= 1),
    first_at         INTEGER NOT NULL,
    last_at          INTEGER NOT NULL,
    CHECK (last_at >= first_at),
    CHECK ((point_id IS NULL) = (point IS NULL))
) STRICT;

CREATE INDEX leads_rank     ON leads (state, rank DESC);
CREATE INDEX leads_shape    ON leads (shape_key);
CREATE INDEX leads_rule     ON leads (rule);
CREATE INDEX leads_promoted ON leads (promoted_finding) WHERE promoted_finding IS NOT NULL;

-- The flows a lead was raised on (its evidence, and the lead marker on the
-- Flows view, bn-26xc). At most a bounded number per lead (bn-2l53).
CREATE TABLE lead_flows (
    lead INTEGER NOT NULL REFERENCES leads (id) ON DELETE CASCADE,
    flow INTEGER NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
    PRIMARY KEY (lead, flow)
) STRICT, WITHOUT ROWID;

CREATE INDEX lead_flows_flow ON lead_flows (flow);

-- Lead dismissals (plan 9.6) in three scopes: this lead ('lead', by its
-- merge key), this rule on this endpoint ('endpoint'), this rule
-- everywhere ('rule'). A dismissal outlives the lead row, so a lead raised
-- again stays hidden.
CREATE TABLE lead_dismissals (
    id        INTEGER PRIMARY KEY,
    scope     TEXT    NOT NULL CHECK (scope IN ('lead', 'endpoint', 'rule')),
    rule      TEXT    NOT NULL,
    lead_key  TEXT,
    shape_key TEXT,
    reason    TEXT    NOT NULL DEFAULT '',
    at        INTEGER NOT NULL,
    CHECK ((scope = 'lead') = (lead_key IS NOT NULL)),
    CHECK ((scope = 'endpoint') = (shape_key IS NOT NULL AND lead_key IS NULL)),
    CHECK (scope <> 'rule' OR (lead_key IS NULL AND shape_key IS NULL))
) STRICT;

CREATE UNIQUE INDEX lead_dismissals_key ON lead_dismissals (scope, rule, ifnull(lead_key, ''), ifnull(shape_key, ''));

-- What was done to an endpoint and when (plan 9.6: an endpoint tested
-- recently ranks lower): 'scanned', 'fuzzed', 'replayed-edited', 'raced',
-- 'minimised'.
CREATE TABLE endpoint_tests (
    id        INTEGER PRIMARY KEY,
    shape_key TEXT    NOT NULL,
    point_id  TEXT,
    kind      TEXT    NOT NULL,
    job       INTEGER REFERENCES jobs (id) ON DELETE SET NULL,
    flow      INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    detail    TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(detail)),
    at        INTEGER NOT NULL
) STRICT;

CREATE INDEX endpoint_tests_shape ON endpoint_tests (shape_key, kind, at);
CREATE INDEX endpoint_tests_job   ON endpoint_tests (job) WHERE job IS NOT NULL;
CREATE INDEX endpoint_tests_flow  ON endpoint_tests (flow) WHERE flow IS NOT NULL;

-- Fuzz results (plan 9.8): one row per request of a fuzz job, in order
-- (`seq` from 0), sortable by every column `fuzz results --sort` takes.
CREATE TABLE fuzz_results (
    id         INTEGER PRIMARY KEY,
    job        INTEGER NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL CHECK (seq >= 0),
    flow       INTEGER REFERENCES flows (id) ON DELETE SET NULL,
    -- The payload per marker (JSON array of strings, as sent; a payload
    -- is the person's own input, not a credential).
    payloads   TEXT    NOT NULL CHECK (json_valid(payloads)),
    -- The response: status, body length, time to the last byte; NULL when
    -- there was none (refused, unknown outcome).
    status     INTEGER CHECK (status IS NULL OR status BETWEEN 100 AND 999),
    length     INTEGER CHECK (length IS NULL OR length >= 0),
    time_ns    INTEGER CHECK (time_ns IS NULL OR time_ns >= 0),
    -- Baseline-aware similarity to the baseline (bn-bwr2), 0 to 1, and the
    -- difference class.
    similarity REAL    CHECK (similarity IS NULL OR (similarity >= 0 AND similarity <= 1)),
    diff_class TEXT,
    -- A match rule hit (0 or 1) and what the extract rules took (JSON
    -- object, redacted).
    matched    INTEGER NOT NULL DEFAULT 0 CHECK (matched IN (0, 1)),
    extracted  TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(extracted)),
    -- 'sent', 'refused', 'unknown', 'error', and the stable reason.
    outcome    TEXT    NOT NULL,
    reason     TEXT,
    at         INTEGER NOT NULL,
    UNIQUE (job, seq)
) STRICT;

CREATE INDEX fuzz_results_status     ON fuzz_results (job, status, seq);
CREATE INDEX fuzz_results_length     ON fuzz_results (job, length, seq);
CREATE INDEX fuzz_results_time       ON fuzz_results (job, time_ns, seq);
CREATE INDEX fuzz_results_similarity ON fuzz_results (job, similarity, seq);
CREATE INDEX fuzz_results_matched    ON fuzz_results (job, seq) WHERE matched = 1;
CREATE INDEX fuzz_results_flow       ON fuzz_results (flow) WHERE flow IS NOT NULL;

-- The passive check follower's watermark (bn-hga0): the last flow id
-- handed to the passive checks. Survives restart, so a flow is checked once.
CREATE TABLE passive_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    watermark INTEGER NOT NULL CHECK (watermark >= 0)
) STRICT;

INSERT INTO passive_state (singleton, watermark) VALUES (1, 0);

-- The endpoint shape key of a flow (bn-iq7y): written by the site-map
-- follower from the same core::names and shape code the evaluator uses, so
-- `shape:` narrowing and the evaluator agree. NULL until written; existing
-- rows are backfilled by bn-iq7y's code, which keeps its place in
-- sitemap_state.shape_backfill (the highest flow id done).
ALTER TABLE flows ADD COLUMN shape_key TEXT;
CREATE INDEX flows_shape_key ON flows (shape_key) WHERE shape_key IS NOT NULL;
ALTER TABLE sitemap_state ADD COLUMN shape_backfill INTEGER NOT NULL DEFAULT 0 CHECK (shape_backfill >= 0);

-- `params list` by name with no --host (bn-22fg): a covering index for the
-- GROUP BY (location, name) with the count.
CREATE INDEX params_group ON params (location, name, count);

-- A caller's reference on `requests send --ref` (bn-1gah): one row per
-- reference, written ahead of the send, so `requests lookup` can say what
-- became of a submission whose reply was lost. The row holds no request
-- content: the reference (the caller's own opaque key, not a secret), the
-- last transition and its times, the engine instance that held it, the
-- units, a refusal's reason word and, once completed, each hop's flow and
-- outcome; and (bn-6e58) where its units came from, the pass, and each
-- dedicated hallpass debit's reference and ledger sequence. Kept as long as
-- the project (no collection in M5).
CREATE TABLE send_refs (
    ref            TEXT    PRIMARY KEY
                   CHECK (length(ref) BETWEEN 1 AND 128 AND ref NOT GLOB '*[^A-Za-z0-9._:-]*'),
    -- recorded: written before admission; dispatching: admitted, the dial
    -- may have started; refused: no byte of the request was written;
    -- completed: every hop answered and is in `hops`; failed: admitted and
    -- dialled, the exchange did not complete (bytes may have reached the
    -- target), the hops so far in `hops`.
    state          TEXT    NOT NULL CHECK (state IN ('recorded', 'dispatching', 'refused', 'completed', 'failed')),
    -- The engine instance id (the lock file and the handshake carry it).
    engine         TEXT    NOT NULL CHECK (length(engine) BETWEEN 1 AND 64),
    recorded_at    INTEGER NOT NULL,
    dispatching_at INTEGER,
    ended_at       INTEGER,
    units_admitted INTEGER NOT NULL DEFAULT 0 CHECK (units_admitted >= 0),
    units_used     INTEGER CHECK (units_used IS NULL OR units_used >= 0),
    reason         TEXT    CHECK (reason IS NULL OR length(reason) BETWEEN 1 AND 64),
    -- JSON array of {"flow": id|null, "outcome": word}, first hop first.
    hops           TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(hops) AND json_type(hops) = 'array'),
    -- bn-6e58: where the send's request units come from, written with the
    -- record: dedicated (each unit its own hallpass debit under a reference
    -- derived from `ref`), no-pass, not-metered (a pass with no `requests`
    -- ceiling); NULL for a row written with no accounting.
    accounting     TEXT    CHECK (accounting IS NULL OR accounting IN ('dedicated', 'no-pass', 'not-metered')),
    -- The pass the debits are made against: its id and its file (the
    -- ledger is beside it; the lookup reads it offline too).
    pass_id        TEXT    CHECK (pass_id IS NULL OR length(pass_id) BETWEEN 1 AND 256),
    pass_path      TEXT    CHECK (pass_path IS NULL OR length(pass_path) BETWEEN 1 AND 4096),
    -- JSON array of the dedicated debits, in the order made: {"n": ordinal,
    -- "ref": the hallpass caller reference, "seq": its ledger sequence,
    -- "digest": the pass digest it was decided under, "amount": units,
    -- "target": the recorded target or null}.
    charges        TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(charges) AND json_type(charges) = 'array'),
    CHECK ((accounting IS 'dedicated') = (pass_id IS NOT NULL AND pass_path IS NOT NULL)),
    CHECK (accounting IS 'dedicated' OR charges = '[]'),
    CHECK ((state IN ('refused', 'failed')) = (reason IS NOT NULL)),
    CHECK ((state IN ('refused', 'completed', 'failed')) = (ended_at IS NOT NULL)),
    CHECK (state <> 'dispatching' OR dispatching_at IS NOT NULL),
    CHECK (state NOT IN ('completed', 'failed') OR (dispatching_at IS NOT NULL AND units_used IS NOT NULL))
) STRICT;
