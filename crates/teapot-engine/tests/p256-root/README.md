# A P-256 root made by an older teapot (bn-1it7i)

`teapot-ca.key` and `teapot-ca.pem` are the files `CaStore::regenerate` wrote at
`f2e67d93a`, the last commit whose new roots were P-256, for the owner
`bob@testhost` and the time 2026-12-24 00:00:00 UTC. Nothing changed them since.

The key is a **public test key**. It protects nothing, and no trust store holds
the certificate.

Tests read them through `ca::old_root`. They hold that a root a user already has
loads, signs and is exported as before, and that no command but
`teapot ca regenerate` changes its files. Do not make these files again: today's
code would make a P-384 root, and that they are old is the point.
