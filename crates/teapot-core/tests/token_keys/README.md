# Public test keys (bn-2znx)

Every key here is a **public test key**. It protects nothing, is in the
source on purpose, and signs only test tokens for `token sign`.

Made with OpenSSL 4.1.1:

- `rsa2048-pkcs8.pem`: `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`
- `rsa2048-pkcs1.pem`: the same key, `openssl rsa -traditional`
- `rsa2048-public.pem`, `rsa2048-public-pkcs1.der`: its public key (`-pubout`, `-RSAPublicKey_out -outform DER`)
- `rsa1024-pkcs8.pem`: a 1024-bit key, which ring refuses (too small)
- `p256-pkcs8.pem`, `p384-pkcs8.pem`: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256` (P-384)
- `p256-sec1.pem`: the P-256 key as SEC1 (`openssl ec`)
- `p256-public-spki.der`, `p384-public-spki.der`: their public keys (`openssl ec -pubout -outform DER`)
- `hmac-secret.txt`: an HMAC secret, with a trailing newline
- `openssl-signed.txt`: `ALG TOKEN` lines, each token signed by OpenSSL
  (`openssl dgst -shaN -sign rsa2048-pkcs8.pem`, `-mac HMAC -macopt key:...`)
  over its own `header.payload`. RS* and HS* signatures are deterministic, so
  `token sign` must give the same bytes.
- `key-material.txt`: the public keys above in the encodings an HMAC
  secret must never be (`looks_like_key_material`): OpenSSH lines
  (`ssh-keygen -i -m PKCS8` gives the same `ssh-rsa` and `ecdsa-sha2-*`
  lines), an `authorized_keys` line with options, a bare SSH blob, RFC 4716,
  base64 and base64url SPKI, PKCS#1 and PKCS#8 DER, JWK and JWKS, some
  after a preamble, and JWKs wrapped (after `{bad}`, `{}` or `{"a":`, in
  an array, with `KTY` or an escaped `kty`, in base64). Made with a short Python script from the DER of these
  files, plus one Ed25519 public key (`openssl genpkey -algorithm ed25519`,
  its private key not kept), whose SPKI is the entry
  `base64-spki-ed25519`. The core tests build the OpenSSH and base64
  entries again from the DER and compare.
