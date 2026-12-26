#!/usr/bin/env bash
# Usage: server/detect.sh <plain.pcap> <obfuscated.pcap>
#
# Compares a plain SOCKS5 capture against an OBFUSCATED capture using tshark
# (and optional nDPI classification when ndpiReader is installed). For each
# pcap it checks four traffic fingerprints:
#   1. well-known SOCKS port (tcp.port == 1080)
#   2. SOCKS5 protocol signature (tshark display filter "socks")
#   3. "vpn" in DNS query names or TLS SNI
#   4. TLS SNI == cdn.lab.test (the OBFUSCATED TLS wrapper)
#
# Per-check verdicts are DETECTED / NOT-FOUND; the overall verdict is PASS when
# the pcap matches the expected profile for its position (plain vs obfuscated).

set -euo pipefail

usage() {
    echo "usage: $0 <plain.pcap> <obfuscated.pcap>" >&2
}

if [[ $# -ne 2 ]]; then
    usage
    exit 2
fi

PLAIN_PCAP="$1"
OBFUSCATED_PCAP="$2"

if ! command -v tshark >/dev/null 2>&1; then
    echo "[detect] ERROR: tshark not found." >&2
    echo "  Install tshark first, e.g.:" >&2
    echo "    Debian/Ubuntu: sudo apt-get install tshark" >&2
    echo "    Fedora/RHEL:   sudo dnf install wireshark-cli" >&2
    echo "  Optional nDPI classification (after tshark works):" >&2
    echo "    Debian/Ubuntu: sudo apt-get install ndpi-utils" >&2
    exit 1
fi

NDPI_AVAILABLE=0
if command -v ndpiReader >/dev/null 2>&1; then
    NDPI_AVAILABLE=1
else
    echo "[detect] ndpiReader not found — skipping nDPI classification (optional; install ndpi-utils). Continuing with tshark."
fi

# analysis functions

analyze_pcap() {
    local pcap="$1"
    local role="$2"   # "plain" or "obfuscated"

    echo
    echo "=== $(basename "$pcap") ($role) ==="

    if [[ ! -f "$pcap" ]]; then
        echo "[detect] ERROR: file not found: $pcap" >&2
        return 1
    fi
    if ! tshark -r "$pcap" -c 1 >/dev/null 2>&1; then
        echo "[detect] ERROR: tshark cannot read pcap: $pcap" >&2
        return 1
    fi

    # (1) Well-known SOCKS port: first port field matching tcp.port==1080.
    local port_lines port
    port_lines=$(tshark -r "$pcap" -Y "tcp.port==1080" -T fields -e tcp.port 2>/dev/null || true)
    port="${port_lines%%$'\n'*}"
    if [[ -n "$port" ]]; then
        echo "  [DETECTED] well-known SOCKS port: tcp.port==1080 traffic found (first port field: $port)"
    else
        echo "  [NOT-FOUND] well-known SOCKS port: no traffic on tcp.port==1080"
    fi

    # (2) SOCKS5 protocol signature: count packets matching the "socks" filter.
    local socks_out socks_count
    socks_out=$(tshark -r "$pcap" -Y "socks" -T fields -e frame.number 2>/dev/null || true)
    socks_count=$(printf '%s\n' "$socks_out" | awk 'NF { n++ } END { print n + 0 }')
    if [[ "$socks_count" -gt 0 ]]; then
        echo "  [DETECTED] SOCKS5 signature: $socks_count packet(s) matched display filter \"socks\""
    else
        echo "  [NOT-FOUND] SOCKS5 signature: no packet matched display filter \"socks\""
    fi

    # (3) "vpn" in DNS query name or TLS SNI.
    local vpn_out vpn_count vpn_examples
    vpn_out=$(tshark -r "$pcap" \
        -Y "dns.qry.name contains \"vpn\" or tls.handshake.extensions_server_name contains \"vpn\"" \
        -T fields -e dns.qry.name -e tls.handshake.extensions_server_name 2>/dev/null || true)
    vpn_count=$(printf '%s\n' "$vpn_out" | awk 'NF { n++ } END { print n + 0 }')
    if [[ "$vpn_count" -gt 0 ]]; then
        vpn_examples=$(printf '%s\n' "$vpn_out" | awk 'NF { gsub(/[\t ]+$/, ""); print; if (++n == 3) exit }' | paste -sd ', ' -)
        echo "  [DETECTED] domain \"vpn\": $vpn_count match(es) ($vpn_examples)"
    else
        echo "  [NOT-FOUND] domain \"vpn\": no DNS query name or TLS SNI containing \"vpn\""
    fi

    # (4) TLS + SNI == cdn.lab.test.
    local cdn_out cdn_count
    cdn_out=$(tshark -r "$pcap" \
        -Y "tls.handshake.extensions_server_name == \"cdn.lab.test\"" \
        -T fields -e tls.handshake.extensions_server_name 2>/dev/null || true)
    cdn_count=$(printf '%s\n' "$cdn_out" | awk 'NF { n++ } END { print n + 0 }')
    if [[ "$cdn_count" -gt 0 ]]; then
        echo "  [DETECTED] TLS+SNI cdn.lab.test: $cdn_count ClientHello(s) with SNI cdn.lab.test"
    else
        echo "  [NOT-FOUND] TLS+SNI cdn.lab.test: no TLS ClientHello with SNI cdn.lab.test"
    fi

    # Optional nDPI classification.
    if [[ "$NDPI_AVAILABLE" -eq 1 ]]; then
        echo "  --- nDPI classification (ndpiReader -i $(basename "$pcap")) ---"
        local ndpi_out
        if ndpi_out=$(ndpiReader -i "$pcap" 2>&1); then
            printf '%s\n' "$ndpi_out" | sed -n '1,120p' | sed 's/^/    /'
        else
            echo "  [detect] WARNING: ndpiReader failed on $pcap; continuing." >&2
            printf '%s\n' "$ndpi_out" | tail -n 10 | sed 's/^/    /' >&2 || true
        fi
    fi

    # Overall conclusion for this pcap.
    if [[ "$role" == "plain" ]]; then
        if [[ -n "$port" || "$socks_count" -gt 0 ]]; then
            echo "  => PASS: plain capture is trivially identifiable as SOCKS5 proxy traffic"
        else
            echo "  => NOT-FOUND: plain capture lacks the expected SOCKS5 fingerprint"
        fi
    else
        if [[ -z "$port" && "$socks_count" -eq 0 && "$cdn_count" -gt 0 ]]; then
            echo "  => PASS: obfuscated capture hides SOCKS5 (port + signature NOT-FOUND) and only shows TLS SNI cdn.lab.test"
        else
            echo "  => NOT-FOUND: obfuscated capture does not match the expected TLS/SNI cdn.lab.test profile"
        fi
    fi
}

rc=0
analyze_pcap "$PLAIN_PCAP" "plain" || rc=1
analyze_pcap "$OBFUSCATED_PCAP" "obfuscated" || rc=1
exit "$rc"
