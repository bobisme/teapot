-- Schema version 7 (M4): session origins and the GraphQL operation of a
-- site-map node. The one v7 file of M4 (lead, bn-39r3). Version 6 is not
-- edited: a project may already be at 6.

-- Where a session's extra headers, CSRF tokens and secrets may be sent
-- (teapot-core session::OriginPattern, `scheme://host[:port]`, `*.` for
-- subdomains): a JSON array of pattern strings. Empty: nowhere, cookies
-- only (plan 9.3). Existing sessions get no origins.
ALTER TABLE sessions ADD COLUMN origins TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(origins));

-- The GraphQL operation name of the node's shape (bn-2s3i
-- `Shape::operation()`); NULL for every other shape. bn-2de1 fills it.
ALTER TABLE sitemap_nodes ADD COLUMN operation TEXT;
