# Scan and test

Browse or capture the authorized application first. `teapot guide scan` covers
passive checks, dry-run estimates, active scans and budgets. Active testing
sends requests; inspect the estimate and authorization before proceeding.

Use `teapot guide findings` to inspect, verify, close and export findings.
`teapot guide leads` shows candidates for manual investigation; a lead is not
itself a confirmed finding. `teapot guide fuzz` covers payload positions and
results. `teapot guide race` describes concurrent replays of a captured request;
only race operations the owner has authorized. `teapot guide checks` describes
the available checks and extension points.
