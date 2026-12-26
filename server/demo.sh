#!/usr/bin/env bash
# Usage: server/demo.sh <scenario> [--device <serial>] [--out <dir>]
#
# Drives one lab scenario:
#   - maps the lowercase scenario name to the Scenario enum name
#   - creates <out>/<scenario>/ (default evidence/<scenario>/)
#   - captures wlan0.pcap with tcpdump (excluding adb ports when --device)
#   - with --device: launches vpn-lab via adb and auto-starts the tunnel;
#     without --device: prints the manual steps and waits for Enter
#   - stops tcpdump, copies lab logs into the evidence directory, lists files
#
# tcpdump needs root/CAP_NET_RAW: when not run as root the script asks sudo for
# credentials once (sudo -v), then runs tcpdump via sudo -n.

set -euo pipefail

usage() {
    echo "usage: $0 <scenario> [--device <serial>] [--out <dir>]" >&2
    echo "scenario: baseline|cloud|dns-leak|unencrypted-tunnel|kill-switch|weak-config|tracking|tunnel-hijack|obfuscated" >&2
}

if [[ $# -lt 1 ]]; then
    usage
    exit 2
fi

SCENARIO_ARG="$1"
shift

# Lowercase scenario name -> Scenario enum value (upper-snake).
case "$SCENARIO_ARG" in
    baseline)           ENUM_NAME="BASELINE" ;;
    cloud)              ENUM_NAME="CLOUD" ;;
    dns-leak)           ENUM_NAME="DNS_LEAK" ;;
    unencrypted-tunnel) ENUM_NAME="UNENCRYPTED_TUNNEL" ;;
    kill-switch)        ENUM_NAME="KILL_SWITCH" ;;
    weak-config)        ENUM_NAME="WEAK_CONFIG" ;;
    tracking)           ENUM_NAME="TRACKING" ;;
    tunnel-hijack)      ENUM_NAME="TUNNEL_HIJACK" ;;
    obfuscated)         ENUM_NAME="OBFUSCATED" ;;
    *)
        echo "[demo] ERROR: unknown scenario '$SCENARIO_ARG'" >&2
        usage
        exit 2
        ;;
esac

DEVICE=""
OUT_BASE="evidence"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --device)
            if [[ $# -lt 2 ]]; then
                echo "[demo] ERROR: --device requires a serial" >&2
                usage
                exit 2
            fi
            DEVICE="$2"
            shift 2
            ;;
        --out)
            if [[ $# -lt 2 ]]; then
                echo "[demo] ERROR: --out requires a directory" >&2
                usage
                exit 2
            fi
            OUT_BASE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[demo] ERROR: unknown option '$1'" >&2
            usage
            exit 2
            ;;
    esac
done

OUT="$OUT_BASE/$SCENARIO_ARG"
IFACE="${LAB_IFACE:-wlan0}"
LOG_DIR="${LAB_STATE_DIR:-/tmp/vpn-lab}"
PCAP="$OUT/wlan0.pcap"
TCPDUMP_LOG="$OUT/tcpdump.log"

BOOTSTRAP_URL=""
case "$ENUM_NAME" in
    WEAK_CONFIG)    BOOTSTRAP_URL="http://config.lab.test:8080/bad.ovpn" ;;
    TUNNEL_HIJACK)  BOOTSTRAP_URL="http://config.lab.test:8080/vpn-config" ;;
esac
# Optional override from the environment (same effect as the adb/bootstrap URL field).
if [[ -n "${LAB_BOOTSTRAP_URL:-}" ]]; then
    BOOTSTRAP_URL="$LAB_BOOTSTRAP_URL"
fi

mkdir -p "$OUT"

echo "[demo] Scenario: $SCENARIO_ARG -> $ENUM_NAME"
echo "[demo] Evidence dir: $OUT"

if [[ "$ENUM_NAME" == "KILL_SWITCH" ]]; then
    echo "[demo] KILL_SWITCH: đợi giữa demo thì chạy ./server/run_proxy.sh stop để dừng proxy (mô phỏng VPN chết)."
fi
if [[ "$ENUM_NAME" == "TUNNEL_HIJACK" ]]; then
    echo "[demo] TUNNEL_HIJACK: cần proxy chạy với LAB_HIJACK=1 (LAB_HIJACK=1 ./server/run_proxy.sh start) và ./server/run_proxy.sh attacker-start."
fi
if [[ "$ENUM_NAME" == "OBFUSCATED" ]]; then
    echo "[demo] OBFUSCATED: cần TLS wrapper (./server/run_tls.sh start)."
fi

if ! command -v tcpdump >/dev/null 2>&1; then
    echo "[demo] ERROR: tcpdump not found. Install it first: sudo apt-get install tcpdump" >&2
    exit 1
fi

# Build the capture command. tcpdump needs root/CAP_NET_RAW.
CAPTURE_CMD=()
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    CAPTURE_CMD=(tcpdump)
else
    if ! command -v sudo >/dev/null 2>&1; then
        echo "[demo] ERROR: tcpdump cần quyền root/CAP_NET_RAW nhưng không có sudo; hãy chạy script bằng root." >&2
        exit 1
    fi
    echo "[demo] tcpdump cần quyền root — xin cấp quyền sudo (sudo -v)..."
    if ! sudo -v; then
        echo "[demo] ERROR: không lấy được quyền sudo để chạy tcpdump (cần root/CAP_NET_RAW). Hãy chạy lại trong terminal có thể nhập mật khẩu sudo, hoặc chạy bằng root." >&2
        exit 1
    fi
    CAPTURE_CMD=(sudo -n tcpdump)
fi

CAPTURE_ARGS=(-i "$IFACE" -U -w "$PCAP")
if [[ -n "$DEVICE" ]]; then
    # Keep adb's local-server port and common TCP adb device ports out of the capture.
    CAPTURE_ARGS+=(not port 5037 and not port 5555)
fi

TCPDUMP_PID=""
stop_capture() {
    if [[ -n "$TCPDUMP_PID" ]] && kill -0 "$TCPDUMP_PID" 2>/dev/null; then
        kill "$TCPDUMP_PID" 2>/dev/null || true
        wait "$TCPDUMP_PID" 2>/dev/null || true
    fi
    TCPDUMP_PID=""
}
cleanup() {
    stop_capture
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

echo "[demo] Bắt đầu capture trên $IFACE -> $PCAP"
"${CAPTURE_CMD[@]}" "${CAPTURE_ARGS[@]}" >"$TCPDUMP_LOG" 2>&1 &
TCPDUMP_PID=$!
sleep 0.7
if ! kill -0 "$TCPDUMP_PID" 2>/dev/null; then
    wait "$TCPDUMP_PID" 2>/dev/null || true
    TCPDUMP_PID=""
    echo "[demo] ERROR: tcpdump không khởi động được (cần root/CAP_NET_RAW; interface '$IFACE' có tồn tại không?)." >&2
    if [[ -s "$TCPDUMP_LOG" ]]; then
        echo "----- $TCPDUMP_LOG -----" >&2
        cat "$TCPDUMP_LOG" >&2
    fi
    exit 1
fi

if [[ -n "$DEVICE" ]]; then
    if ! command -v adb >/dev/null 2>&1; then
        echo "[demo] ERROR: adb not found; cài Android platform-tools hoặc bỏ --device để làm thủ công." >&2
        exit 1
    fi
    echo "[demo] CẢNH BÁO: lần đầu cài app phải cấp quyền VPN bằng tay trên thiết bị (hộp thoại 'Connection request')."
    ADB_ARGS=(-s "$DEVICE" shell am start -n dev.lab.vpn/.MainActivity
        --es dev.lab.vpn.extra.SCENARIO "$ENUM_NAME")
    if [[ -n "$BOOTSTRAP_URL" ]]; then
        ADB_ARGS+=(--es dev.lab.vpn.extra.BOOTSTRAP_URL "$BOOTSTRAP_URL")
    fi
    ADB_ARGS+=(--ez dev.lab.vpn.extra.AUTO_START true)
    echo "[demo] adb ${ADB_ARGS[*]}"
    adb "${ADB_ARGS[@]}"
    echo "[demo] Đã gửi lệnh start $ENUM_NAME. Chạy traffic trên victim-lab / thao tác kịch bản, rồi nhấn Enter khi xong."
    read -r _ || true
else
    cat <<EOF
[demo] Chưa có --device: thao tác tay trên điện thoại:
  1) Mở app vpn-lab, chọn scenario $ENUM_NAME, bấm START TUNNEL
     (lần đầu phải cấp quyền VPN bằng tay).
  2) Mở victim-lab và bấm các nút traffic cần thiết (Baseline/Ads/Redirect/Secure/DNS resolve).
  3) Thực hiện thao tác riêng của kịch bản (xem README.md).
EOF
    printf '[demo] Nhấn Enter khi xong... '
    read -r _ || true
    echo
fi

echo "[demo] Dừng tcpdump"
stop_capture

copy_log() {
    local src="$1"
    local name
    name="$(basename "$src")"
    if [[ -f "$src" ]]; then
        if cp -f "$src" "$OUT/$name"; then
            echo "[demo] Đã copy $src -> $OUT/$name"
        else
            echo "[demo] CẢNH BÁO: không copy được $src (bỏ qua)" >&2
        fi
    else
        echo "[demo] CẢNH BÁO: không tìm thấy log $src (bỏ qua)" >&2
    fi
}

# Copy lab logs (tolerate missing files: warn, do not fail).
copy_log "$LOG_DIR/vpn-lab-dnsmasq.log"
copy_log "$LOG_DIR/vpn-lab-proxy.log"
copy_log "$LOG_DIR/vpn-lab-attacker-proxy.log"
copy_log "$LOG_DIR/vpn-lab-server.log"
copy_log "$LOG_DIR/vpn-lab-tls.log"

echo "[demo] Các file trong $OUT:"
ls -lh "$OUT"

if [[ ! -f "$PCAP" ]]; then
    echo "[demo] CẢNH BÁO: không thấy file capture $PCAP" >&2
fi

echo "[demo] Xong. Detect bằng: ./server/detect.sh <plain.pcap> <obfuscated.pcap>"
