.timer on
EXPLAIN QUERY PLAN SELECT p.location, p.name, sum(p.count), count(*) FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node WHERE (NULL IS NULL OR n.host = NULL) AND (NULL IS NULL OR p.location = NULL) AND (NULL IS NULL OR instr(lower(p.name), NULL) > 0) GROUP BY p.location, p.name ORDER BY sum(p.count) DESC, p.location, p.name LIMIT 50 OFFSET 0;
SELECT count(*) FROM (SELECT p.location, p.name, sum(p.count), count(*) FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node WHERE (NULL IS NULL OR n.host = NULL) AND (NULL IS NULL OR p.location = NULL) AND (NULL IS NULL OR instr(lower(p.name), NULL) > 0) GROUP BY p.location, p.name);
SELECT p.location, p.name, sum(p.count), count(*) FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node WHERE (NULL IS NULL OR n.host = NULL) AND (NULL IS NULL OR p.location = NULL) AND (NULL IS NULL OR instr(lower(p.name), NULL) > 0) GROUP BY p.location, p.name ORDER BY sum(p.count) DESC, p.location, p.name LIMIT 50 OFFSET 0;
EXPLAIN QUERY PLAN SELECT p.node, p.samples, p.first_flow FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node WHERE p.location = 'query' AND p.name = 'p1' AND (NULL IS NULL OR n.host = NULL) ORDER BY p.count DESC, p.node LIMIT 16;
SELECT count(*) FROM (SELECT p.location, p.name FROM params p GROUP BY p.location, p.name);
EXPLAIN QUERY PLAN SELECT p.location, p.name, sum(p.count) FROM params p GROUP BY p.location, p.name ORDER BY sum(p.count) DESC LIMIT 50;
SELECT p.location, p.name, sum(p.count) FROM params p GROUP BY p.location, p.name ORDER BY sum(p.count) DESC LIMIT 50;
