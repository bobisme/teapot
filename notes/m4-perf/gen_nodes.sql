-- bn-2476 Part B: 100,000 site-map nodes on one host (big.test) and
-- 1,000,000 params over them (10 per node, 3,000 distinct names, 5 locations).
PRAGMA foreign_keys = OFF;
BEGIN;
WITH RECURSIVE seq(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM seq WHERE i < 99999)
INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template,
                           first_at, last_at, count, statuses, content_types, origins, sessions, in_scope)
SELECT printf('s1-%016x%016x', 1000000 + i, (i * 2654435761) & 0x7fffffffffffffff),
       'https', 'big.test', 443,
       CASE i % 4 WHEN 0 THEN 'POST' ELSE 'GET' END,
       '/app/section' || (i % 50) || '/res' || ((i / 50) % 40) || '/' ||
         CASE (i / 2000) % 3 WHEN 0 THEN '{id}' WHEN 1 THEN 'item' || (i / 2000) ELSE 'v' || (i / 6000) END ||
         CASE WHEN i % 7 = 0 THEN '/detail-' || (i % 13) ELSE '/x' || (i / 4) END,
       1763700000000000000, 1763700000000000000, 1 + (i % 17),
       '{"200":1}', '["application/json"]', '["proxy"]', '[]', 1
FROM seq;
WITH RECURSIVE seq(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM seq WHERE i < 999999)
INSERT OR IGNORE INTO params (node, location, name, count, samples)
SELECT n.id,
       CASE (s.i % 10) % 5 WHEN 0 THEN 'query' WHEN 1 THEN 'form' WHEN 2 THEN 'json' WHEN 3 THEN 'header' ELSE 'cookie' END,
       'p' || ((s.i / 10 * 7 + (s.i % 10) * 131) % 3000),
       1 + (s.i % 23), '["v' || (s.i % 97) || '"]'
FROM seq AS s JOIN sitemap_nodes AS n
  ON n.shape_key = printf('s1-%016x%016x', 1000000 + s.i / 10, ((s.i / 10) * 2654435761) & 0x7fffffffffffffff);
COMMIT;
SELECT count(*) FROM sitemap_nodes WHERE host = 'big.test';
SELECT count(*) FROM params;
