ATTACH 'p1m/.teapot/project.db' AS src;
CREATE TABLE params (node INTEGER NOT NULL, location TEXT NOT NULL, name TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0, samples TEXT NOT NULL DEFAULT '[]', first_flow INTEGER, PRIMARY KEY (node, location, name)) STRICT, WITHOUT ROWID;
INSERT INTO params SELECT * FROM src.params;
CREATE INDEX params_name ON params (name);
CREATE TABLE sitemap_nodes (id INTEGER PRIMARY KEY, host TEXT NOT NULL COLLATE NOCASE);
INSERT INTO sitemap_nodes SELECT id, host FROM src.sitemap_nodes;
DETACH src;
.timer on
SELECT 'as shipped', count(*) FROM (SELECT p.location, p.name, sum(p.count) FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node WHERE (NULL IS NULL OR n.host = NULL) GROUP BY p.location, p.name ORDER BY sum(p.count) DESC, p.location, p.name LIMIT 50);
SELECT 'as shipped', count(*) FROM (SELECT p.location, p.name, sum(p.count) FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node WHERE (NULL IS NULL OR n.host = NULL) GROUP BY p.location, p.name ORDER BY sum(p.count) DESC, p.location, p.name LIMIT 50);
SELECT 'no join', count(*) FROM (SELECT p.location, p.name, sum(p.count) FROM params AS p NOT INDEXED GROUP BY p.location, p.name ORDER BY sum(p.count) DESC, p.location, p.name LIMIT 50);
CREATE INDEX params_group ON params (location, name, count);
SELECT 'covering idx, no join', count(*) FROM (SELECT p.location, p.name, sum(p.count) FROM params AS p GROUP BY p.location, p.name ORDER BY sum(p.count) DESC, p.location, p.name LIMIT 50);
EXPLAIN QUERY PLAN SELECT p.location, p.name, sum(p.count) FROM params AS p GROUP BY p.location, p.name ORDER BY sum(p.count) DESC, p.location, p.name LIMIT 50;
SELECT 'covering idx, join kept', count(*) FROM (SELECT p.location, p.name, sum(p.count) FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node WHERE (NULL IS NULL OR n.host = NULL) GROUP BY p.location, p.name ORDER BY sum(p.count) DESC, p.location, p.name LIMIT 50);
