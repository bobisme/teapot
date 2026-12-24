# Public test certificates and keys (bn-3mmjy)

Every key here is a **public test key**. It protects nothing and is in the
source on purpose. The certificates are for `app.test`, a name nobody can own,
and no trust store holds their CAs.

They test which signatures teapot's TLS accepts from a server. rcgen signs
with ring, which cannot make most of them, so they are files. Tests read them
through `teapot_test_support::tls_signatures`.

`bash make.sh` makes every `.der` file again (OpenSSL 3.5 or later; these came
from 4.1.1). Every run makes new keys, so commit all files together. The CA
keys are not kept. All certificates run from 2020 to 2120.

- `ca-KEY.der`: the self-signed root with that key.
- `key-KEY.der`: a server's private key, PKCS #8. `key-p521-other.der` belongs
  to no certificate here.
- Accepted, and refused before the change to aws-lc-rs: `p256-sha512.der`,
  `p384-sha512.der`, `p521-sha256.der`, `p521-sha384.der`, `p521-sha512.der`
  (the CA's curve and the hash it signed with) and `mldsa44.der`,
  `mldsa65.der`, `mldsa87.der`.
- Accepted before and after: `rsa2048-sha256.der`.
- Refused: `rsa2048-sha1.der` and `p256-sha1.der` (signed with SHA-1),
  `rsa1024-ca.der` (signed by a 1024-bit RSA CA) and `rsa1024-leaf.der` (its
  own key is 1024-bit RSA).

The files are DER, so no scanner that looks for `BEGIN PRIVATE KEY` reports
them.
