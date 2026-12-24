#!/usr/bin/env bash
# make.sh: makes every .der file beside it again (bn-3mmjy). See README.md.
# Needs OpenSSL 3.5 or later (ML-DSA). Every run makes new keys, so all files
# change together. The CA keys stay in a temporary directory and are deleted.
set -euo pipefail
out=$(cd "$(dirname "$0")" && pwd -P)
tmp=$(mktemp -d)
trap 'rm -r "$tmp"' EXIT
cd "$tmp"
unset OPENSSL_CONF
dates=(-not_before 20200101000000Z -not_after 21200101000000Z)

# key NAME ALGORITHM [OPTION...]: a private key, NAME.key (PEM).
key() {
    local name=$1 algorithm=$2
    shift 2
    openssl genpkey -quiet -algorithm "$algorithm" "$@" -out "$name.key"
}

# ca NAME: the root ca-NAME.der, self-signed with ca-NAME.key.
ca() {
    openssl req -x509 -new -key "ca-$1.key" -subj "/CN=teapot test CA $1" \
        "${dates[@]}" -addext "keyUsage=critical,keyCertSign" \
        -outform DER -out "$out/ca-$1.der"
}

# leaf NAME CA KEY [DIGEST]: NAME.der for app.test, the public key of
# leaf-KEY.key signed by ca-CA.key. ML-DSA takes no digest.
leaf() {
    local name=$1 ca=$2 key=$3
    openssl req -new -key "leaf-$key.key" -subj "/CN=app.test" -out leaf.csr
    openssl x509 -req -in leaf.csr -CA "$out/ca-$ca.der" -CAkey "ca-$ca.key" \
        "${dates[@]}" ${4:+"-$4"} -extfile leaf.ext \
        -outform DER -out "$out/$name.der" 2>/dev/null
}

cat >leaf.ext <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:app.test
EOF

for who in ca leaf; do
    for curve in 256 384 521; do
        key "$who-p$curve" EC -pkeyopt "ec_paramgen_curve:P-$curve"
    done
    for bits in 1024 2048; do
        key "$who-rsa$bits" RSA -pkeyopt "rsa_keygen_bits:$bits"
    done
    for set in 44 65 87; do
        key "$who-mldsa$set" "ML-DSA-$set"
    done
done
# A key no certificate here is for.
key leaf-p521-other EC -pkeyopt ec_paramgen_curve:P-521
for name in p256 p384 p521 rsa1024 rsa2048 mldsa44 mldsa65 mldsa87; do
    ca "$name"
done
for name in p256 p384 p521 p521-other rsa1024 rsa2048 mldsa44 mldsa65 mldsa87; do
    openssl pkcs8 -topk8 -nocrypt -in "leaf-$name.key" -outform DER -out "$out/key-$name.der"
    chmod 644 "$out/key-$name.der"
done

# Accepted: what aws-lc-rs verifies and ring did not.
leaf p256-sha512 p256 p256 sha512
leaf p384-sha512 p384 p384 sha512
for digest in sha256 sha384 sha512; do
    leaf "p521-$digest" p521 p521 "$digest"
done
for set in 44 65 87; do
    leaf "mldsa$set" "mldsa$set" "mldsa$set"
done
# Accepted before too: the control for the refused ones below.
leaf rsa2048-sha256 rsa2048 rsa2048 sha256

# Refused: SHA-1, and RSA keys under 2048 bits.
leaf rsa2048-sha1 rsa2048 rsa2048 sha1
leaf p256-sha1 p256 p256 sha1
leaf rsa1024-ca rsa1024 rsa2048 sha256
leaf rsa1024-leaf rsa2048 rsa1024 sha256
