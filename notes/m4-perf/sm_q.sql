.timer on
EXPLAIN QUERY PLAN SELECT id, shape_key, template, method FROM sitemap_nodes WHERE scheme = 'https' AND host = 'big.test' AND port = 443 AND (NULL IS NULL OR template = NULL OR (template >= NULL || '/' AND template < NULL || '0')) ORDER BY replace(template, '/', char(1)), method, id;
SELECT count(*) FROM (SELECT id, shape_key, template, method FROM sitemap_nodes WHERE scheme = 'https' AND host = 'big.test' AND port = 443 AND (NULL IS NULL OR template = NULL OR (template >= NULL || '/' AND template < NULL || '0')) ORDER BY replace(template, '/', char(1)), method, id);
EXPLAIN QUERY PLAN SELECT scheme, host, port, count(*), coalesce(sum(in_scope = 1), 0), coalesce(sum(in_scope = 0), 0) FROM sitemap_nodes WHERE ('big.test' IS NULL OR host = 'big.test') GROUP BY host, port, scheme ORDER BY host, port, scheme;
SELECT scheme, host, port, count(*) FROM sitemap_nodes WHERE ('big.test' IS NULL OR host = 'big.test') GROUP BY host, port, scheme ORDER BY host, port, scheme;
