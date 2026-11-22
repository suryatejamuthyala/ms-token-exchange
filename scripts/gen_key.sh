#!/usr/bin/env bash
# Generates a persistent RSA signing key for local/prod use.
#   ./scripts/gen_key.sh [path]   (default: priv/keys/signing_key.pem)
set -euo pipefail
OUT="${1:-priv/keys/signing_key.pem}"
mkdir -p "$(dirname "$OUT")"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$OUT"
chmod 600 "$OUT"
echo "wrote $OUT - start the server with SIGNING_KEY_PATH=$OUT"
