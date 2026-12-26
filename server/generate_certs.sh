#!/usr/bin/env bash
# Generate the lab certificates under certs/:
# - certs/mitm: mitmproxy CA (private key + CA cert), used to sign
#   `secure.lab.test` and `cdn.lab.test` and to intercept TLS in later tasks.
# - certs/secure.lab.test.{key,csr,pem}: leaf for the lab HTTPS server.
# - certs/cdn.lab.test.{key,csr,pem}: leaf for the OBFUSCATED TLS wrapper.

set -euo pipefail
cd "$(dirname "$0")"

CERTS=certs
MITM="$CERTS/mitm"
CA_CERT="$MITM/mitmproxy-ca-cert.pem"
CA_KEY="$MITM/mitmproxy-ca.pem"
mkdir -p "$CERTS"

# 1. Run mitmproxy once so it generates its CA in confdir.
if [[ ! -f "$CA_CERT" || ! -f "$CA_KEY" ]]; then
    absolute_confdir="$(cd "$CERTS" && pwd)/mitm"
    echo "[*] Generating mitmproxy CA in $MITM (brief mitmdump run)..."
    mitmdump --set "confdir=$absolute_confdir" \
             --listen-port 18080 --listen-host 127.0.0.1 >/dev/null 2>&1 &
    dump_pid=$!

    for _ in $(seq 1 50); do
        [[ -f "$MITM/mitmproxy-ca-cert.pem" && -f "$MITM/mitmproxy-ca.pem" ]] && break
        if ! kill -0 "$dump_pid" 2>/dev/null; then break; fi
        sleep 0.1
    done
    kill "$dump_pid" 2>/dev/null || true
    wait "$dump_pid" 2>/dev/null || true

    if [[ ! -f "$CA_CERT" && -f "$CERTS/mitmproxy-ca-cert.pem" ]]; then
        mkdir -p "$MITM"
        mv "$CERTS"/mitmproxy-ca-* "$MITM"/
    fi
fi

if [[ ! -f "$CA_CERT" || ! -f "$CA_KEY" ]]; then
    echo "ERROR: mitmproxy CA not found at $CA_CERT / $CA_KEY" >&2
    echo "Run: mitmdump --set confdir=$(pwd)/mitm" >&2
    exit 1
fi

# 2. Leaf certificate for a lab hostname, signed by the mitmproxy CA.
# Parameterized so secure.lab.test (lab HTTPS) and cdn.lab.test (TLS wrapper)
# share the same generation + idempotency logic: the leaf is regenerated only
# if the key is missing, or if the existing cert does not verify against the
# CURRENT CA or mismatches the key (fresh clones, deleted keys, or a re-created
# CA would otherwise leave a stale/pair-broken cert).
gen_leaf() {
    local name="$1"
    local key="$CERTS/$name.key"
    local csr="$CERTS/$name.csr"
    local pem="$CERTS/$name.pem"

    leaf_valid() {
        [[ -f "$key" && -f "$pem" ]] || return 1
        local cert_mod key_mod
        cert_mod=$(openssl x509 -in "$pem" -noout -modulus 2>/dev/null) || return 1
        key_mod=$(openssl rsa -in "$key" -noout -modulus 2>/dev/null) || return 1
        [[ "$cert_mod" == "$key_mod" ]] || return 1
        openssl verify -CAfile "$CA_CERT" "$pem" >/dev/null 2>&1
    }

    if ! leaf_valid; then
        rm -f "$pem" "$csr"
        echo "[*] Generating leaf key + CSR for $name..."
        openssl req -new -newkey rsa:2048 -nodes \
            -keyout "$key" -out "$csr" \
            -subj "/CN=$name/O=VPNLab"
    fi

    if [[ ! -f "$pem" ]]; then
        echo "[*] Signing $name certificate with the mitmproxy CA..."
        local ext_file
        ext_file="$(mktemp)"
        cat > "$ext_file" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$name
EOF
        openssl x509 -req -in "$csr" \
            -CA "$CA_CERT" -CAkey "$CA_KEY" -CAcreateserial \
            -out "$pem" -days 3650 -sha256 -extfile "$ext_file"
        rm -f "$ext_file"
    fi
}

gen_leaf "secure.lab.test"
gen_leaf "cdn.lab.test"

echo "[*] Done. Files in $CERTS:"
ls -l "$CERTS" "$MITM"
