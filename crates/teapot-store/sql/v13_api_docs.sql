-- bn-3hnr (plan 9.11, notes/m6-5-layout.md): API descriptions the tester
-- supplies, normalized by core::api_doc. One row per source: importing the
-- same source again replaces its operations in place and keeps the document's
-- ID. bn-1r35 adds the `url` and `graphql` sources with no version of its
-- own. The site map joins these rows as `unseen` at read time; the follower
-- never reads them. Times are Unix nanos.
CREATE TABLE api_documents (
    id            INTEGER PRIMARY KEY,
    source_kind   TEXT NOT NULL CHECK (source_kind IN ('file', 'url', 'graphql')),
    -- An absolute path for `file`, the URL for the others.
    source        TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 4096),
    format        TEXT NOT NULL CHECK (length(format) > 0),
    spec_version  TEXT,
    title         TEXT,
    version       TEXT,
    -- The --server the import was given, when it had one.
    server        TEXT,
    -- sha256 of the bytes read, and of the normalized document.
    digest        TEXT NOT NULL CHECK (digest GLOB 'sha256:*'),
    fingerprint   TEXT NOT NULL CHECK (fingerprint GLOB 'sha256:*'),
    size          INTEGER NOT NULL CHECK (size >= 0),
    imported_at   INTEGER NOT NULL,
    operations    INTEGER NOT NULL CHECK (operations >= 0),
    -- References to other documents: counted, never followed.
    external_refs INTEGER NOT NULL DEFAULT 0 CHECK (external_refs >= 0),
    UNIQUE (source_kind, source)
) STRICT;

-- One operation of a document. `op_key` is its identity inside the document
-- (method, origin, template and GraphQL field), so a re-import keeps its ID.
-- An operation the document places on no origin has no scheme, host or port.
CREATE TABLE api_operations (
    id            INTEGER PRIMARY KEY,
    document      INTEGER NOT NULL REFERENCES api_documents (id) ON DELETE CASCADE,
    op_key        TEXT NOT NULL CHECK (length(op_key) > 0),
    method        TEXT NOT NULL CHECK (length(method) BETWEEN 1 AND 32),
    scheme        TEXT CHECK (scheme IN ('http', 'https')),
    host          TEXT COLLATE NOCASE CHECK (length(host) > 0),
    port          INTEGER CHECK (port BETWEEN 1 AND 65535),
    -- The path as the document spells it, and as the site map would: a
    -- placeholder segment is `{*}`.
    template      TEXT NOT NULL CHECK (template GLOB '/*'),
    pattern       TEXT NOT NULL CHECK (pattern GLOB '/*'),
    -- GraphQL: `query NAME`, `mutation NAME` or `subscription NAME`.
    graphql       TEXT,
    operation_id  TEXT,
    summary       TEXT,
    content_type  TEXT,
    CHECK ((scheme IS NULL) = (host IS NULL) AND (host IS NULL) = (port IS NULL)),
    UNIQUE (document, op_key)
) STRICT;
CREATE INDEX api_operations_origin ON api_operations (host, port, scheme, pattern)
    WHERE host IS NOT NULL;

-- One parameter of an operation. A sensitive example (a credential, a
-- token) is masked at write time: the row keeps the name and drops the
-- value.
CREATE TABLE api_parameters (
    id             INTEGER PRIMARY KEY,
    operation      INTEGER NOT NULL REFERENCES api_operations (id) ON DELETE CASCADE,
    location       TEXT NOT NULL CHECK (
        location IN ('path', 'query', 'header', 'cookie', 'body', 'argument')
    ),
    name           TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
    type           TEXT NOT NULL CHECK (length(type) > 0),
    required       INTEGER NOT NULL CHECK (required IN (0, 1)),
    example        TEXT,
    example_source TEXT CHECK (
        example_source IN ('example', 'default', 'enum', 'schema', 'recorded')
    ),
    masked         INTEGER NOT NULL DEFAULT 0 CHECK (masked IN (0, 1)),
    CHECK ((example IS NULL) = (example_source IS NULL)),
    CHECK (masked = 0 OR example IS NULL),
    UNIQUE (operation, location, name)
) STRICT;
