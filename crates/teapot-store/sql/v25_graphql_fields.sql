-- bn-2nui7 (review cr-2xjsjy th-q02kh8): the root fields a GraphQL node's
-- requests selected. `operation` is the request's operation name, which is
-- independent of the fields it selects, so "this field was seen" could not
-- be read from it. A JSON list of `type name` texts (`query user`,
-- `mutation login`), the union over the flows folded into the node, at
-- most 256 entries; NULL for a node with no GraphQL selection read (every
-- other node, and a node stored before this version: its fields stay
-- unknown, so an imported field it might have covered shows as unseen).
ALTER TABLE sitemap_nodes ADD COLUMN graphql_fields TEXT
    CHECK (graphql_fields IS NULL OR json_valid(graphql_fields));
