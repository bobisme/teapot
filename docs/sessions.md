# Sessions and discovery

`teapot guide sessions` describes capturing and checking an identity. Sessions
hold cookies and credentials in the project database. `teapot guide macros`
shows multi-step sequences and correlation; macro files refer to secrets by
name. `teapot guide authz` compares responses across identities and anonymous
access. Review differences before treating them as authorization defects.

`teapot guide crawl` covers HTTP and browser discovery, scope and budgets.
Browser crawl uses session cookies or origin-bound session headers and stops
when the session logs out. Captured traffic builds a site map and parameter
inventory. See `teapot guide sitemap`.
