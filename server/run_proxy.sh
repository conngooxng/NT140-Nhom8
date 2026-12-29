#!/usr/bin/env bash
# Usage: ./run_proxy.sh start|stop|status|run|attacker-start|attacker-stop|attacker-status
# - start: background start
# - run: foreground start
# - attacker-*: rogue chain on 10.42.0.98 with LAB_ATTACKER=1
#
# Optional environment (passed through to mitmdump/mitm_addon.py):
# - LAB_NOINJECT=1: disable the JS injection (VPNLAB-INJECTED) for clean
#   captures; ad-block/redirect/hijack manipulations stay active. Same
#   usage pattern as LAB_HIJACK: LAB_NOINJECT=1 ./server/run_proxy.sh start
#
# Since mitmproxy's SOCKS5 mode only supports TCP CONNECT (tun2socks also needs
# UDP ASSOCIATE for the tunnel's DNS), the lab-visible listener is the SOCKS5
# front proxy (socks5_front.py) and mitmdump moved to loopback:
#
#   normal:   <lab>:1080 (socks5_front) -> 127.0.0.1:1080 (mitmdump)
#   attacker: 10.42.0.98:1080 (socks5_front) -> 127.0.0.1:1082 (mitmdump, LAB_ATTACKER=1)
#
# mitmdump on loopback keeps tls_wrap.py's default UPSTREAM (127.0.0.1:1080)
# working unchanged. If the lab address is not configured (network.sh not run),
# the front proxy is skipped and mitmdump serves loopback clients only.
#
# Listens on 10.42.0.1:1080 by default, unless specified by ${HOST}:${PORT}.
# If ${HOST} isn't available, listen on 127.0.0.1.

set -euo pipefail
cd "$(dirname "$0")"

STATE_DIR="${LAB_STATE_DIR:-/tmp/vpn-lab}"
mkdir -p "$STATE_DIR"
PID_FILE="$STATE_DIR/vpn-lab-proxy.pid"
LOG_FILE="$STATE_DIR/vpn-lab-proxy.log"
FRONT_PID_FILE="$STATE_DIR/vpn-lab-socks-front.pid"
FRONT_LOG_FILE="$STATE_DIR/vpn-lab-socks-front.log"
ATTACKER_PID_FILE="$STATE_DIR/vpn-lab-attacker-proxy.pid"
ATTACKER_LOG_FILE="$STATE_DIR/vpn-lab-attacker-proxy.log"
ATTACKER_FRONT_PID_FILE="$STATE_DIR/vpn-lab-attacker-socks-front.pid"
ATTACKER_FRONT_LOG_FILE="$STATE_DIR/vpn-lab-attacker-socks-front.log"

CERTS="$(pwd)/certs"
CONFDIR="$CERTS/mitm"
UPSTREAM_CA="$CONFDIR/mitmproxy-ca-cert.pem"

# Front proxy (lab-visible SOCKS5, CONNECT + UDP ASSOCIATE)
HOST="${LAB_SOCKS_HOST:-10.42.0.1}"
PORT="${LAB_SOCKS_PORT:-1080}"
ATTACKER_HOST="10.42.0.98"
ATTACKER_FRONT_PORT="${LAB_ATTACKER_SOCKS_PORT:-1080}"

# mitmdump upstreams (loopback only; CONNECT chaining target of the front)
MITM_HOST="127.0.0.1"
MITM_PORT="${LAB_MITM_PORT:-1080}"
ATTACKER_MITM_PORT="${LAB_ATTACKER_MITM_PORT:-1082}"

resolve_bind() {
    local host="$1"
    if ! ip -o addr show 2>/dev/null | grep -q "inet ${host}/"; then
        echo "[run_proxy.sh] warning: ${host} not on any interface; binding 127.0.0.1 instead" >&2
        echo "127.0.0.1"
    else
        echo "$host"
    fi
}

is_running() {
    local pid_file="$1"
    [[ -f "$pid_file" ]] && kill -0 "$(cat "$pid_file")" 2>/dev/null
}

start_mitm() {
    local env_prefix="$1" host="$2" port="$3" pid_file="$4" log_file="$5"
    if is_running "$pid_file"; then
        echo "[run_proxy.sh] mitmdump already running (pid $(cat "$pid_file"))"
        return 0
    fi
    # `${env_prefix:+...}` keeps an empty prefix safe on bash <4.4 (no
    # "unbound variable" under `set -u`).
    nohup env ${env_prefix:+$env_prefix} mitmdump --mode socks5 --listen-host "$host" --listen-port "$port" \
        --set confdir="$CONFDIR" \
        --set "ssl_verify_upstream_trusted_ca=$UPSTREAM_CA" \
        -s ./mitm_addon.py >>"$log_file" 2>&1 &
    local pid=$!
    echo "$pid" >"$pid_file"
    sleep 1
    if kill -0 "$pid" 2>/dev/null; then
        echo "[run_proxy.sh] started mitmdump pid $pid (socks5 ${host}:${port}, log: $log_file)"
    else
        echo "[run_proxy.sh] FAILED to start mitmdump; see $log_file" >&2
        tail -n 20 "$log_file" >&2
        exit 1
    fi
}

start_front() {
    local host="$1" port="$2" upstream="$3" pid_file="$4" log_file="$5"
    if is_running "$pid_file"; then
        echo "[run_proxy.sh] socks5 front already running (pid $(cat "$pid_file"))"
        return 0
    fi
    if [[ "$host" == "127.0.0.1" && "$port" == "$MITM_PORT" ]]; then
        # Fallback (no lab address): 127.0.0.1:$MITM_PORT belongs to mitmdump,
        # so without a lab-visible address there is nothing to front.
        echo "[run_proxy.sh] skipping socks5 front (no lab address; mitmdump serves 127.0.0.1:${MITM_PORT})"
        return 0
    fi
    nohup env LISTEN_HOST="$host" LISTEN_PORT="$port" UPSTREAM="$upstream" \
        python3 ./socks5_front.py >>"$log_file" 2>&1 &
    local pid=$!
    echo "$pid" >"$pid_file"
    sleep 1
    if kill -0 "$pid" 2>/dev/null; then
        echo "[run_proxy.sh] started socks5 front pid $pid (${host}:${port} -> ${upstream}, log: $log_file)"
    else
        echo "[run_proxy.sh] FAILED to start socks5 front; see $log_file" >&2
        tail -n 20 "$log_file" >&2
        exit 1
    fi
}

start_chain() {
    local env_prefix="$1" mitm_port="$2" front_host="$3" front_port="$4" \
        mitm_pid_file="$5" mitm_log_file="$6" front_pid_file="$7" front_log_file="$8"
    start_mitm "$env_prefix" "$MITM_HOST" "$mitm_port" "$mitm_pid_file" "$mitm_log_file"
    local bind
    bind="$(resolve_bind "$front_host")"
    start_front "$bind" "$front_port" "${MITM_HOST}:${mitm_port}" "$front_pid_file" "$front_log_file"
}

stop_one() {
    local label="$1" pid_file="$2"
    if [[ -f "$pid_file" ]]; then
        local pid
        pid=$(cat "$pid_file")
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid"
            echo "[run_proxy.sh] stopped $label (pid $pid)"
        fi
        rm -f "$pid_file"
    else
        echo "[run_proxy.sh] $label not running"
    fi
}

stop_chain() {
    local front_pid_file="$1" mitm_pid_file="$2"
    stop_one "socks5 front" "$front_pid_file"
    stop_one "mitmdump" "$mitm_pid_file"
}

status_chain() {
    local front_pid_file="$1" mitm_pid_file="$2"
    local ok=0
    if is_running "$mitm_pid_file"; then
        echo "[run_proxy.sh] mitmdump running (pid $(cat "$mitm_pid_file"))"
    else
        echo "[run_proxy.sh] mitmdump not running"
        ok=1
    fi
    if is_running "$front_pid_file"; then
        echo "[run_proxy.sh] socks5 front running (pid $(cat "$front_pid_file"))"
    else
        echo "[run_proxy.sh] socks5 front not running"
    fi
    return $ok
}

case "${1:-status}" in
    start)
        start_chain "" "$MITM_PORT" "$HOST" "$PORT" \
            "$PID_FILE" "$LOG_FILE" "$FRONT_PID_FILE" "$FRONT_LOG_FILE"
        ;;
    stop)
        stop_chain "$FRONT_PID_FILE" "$PID_FILE"
        ;;
    status)
        status_chain "$FRONT_PID_FILE" "$PID_FILE"
        ;;
    run)
        BIND="$(resolve_bind "$HOST")"
        start_front "$BIND" "$PORT" "${MITM_HOST}:${MITM_PORT}" \
            "$FRONT_PID_FILE" "$FRONT_LOG_FILE"
        # No `exec`: the EXIT trap must survive to stop the front proxy.
        trap 'stop_one "socks5 front" "$FRONT_PID_FILE"' INT TERM EXIT
        env mitmdump --mode socks5 --listen-host "$MITM_HOST" --listen-port "$MITM_PORT" \
            --set confdir="$CONFDIR" \
            --set "ssl_verify_upstream_trusted_ca=$UPSTREAM_CA" \
            -s ./mitm_addon.py
        ;;
    attacker-start)
        start_chain "LAB_ATTACKER=1" "$ATTACKER_MITM_PORT" "$ATTACKER_HOST" "$ATTACKER_FRONT_PORT" \
            "$ATTACKER_PID_FILE" "$ATTACKER_LOG_FILE" "$ATTACKER_FRONT_PID_FILE" "$ATTACKER_FRONT_LOG_FILE"
        ;;
    attacker-stop)
        stop_chain "$ATTACKER_FRONT_PID_FILE" "$ATTACKER_PID_FILE"
        ;;
    attacker-status)
        status_chain "$ATTACKER_FRONT_PID_FILE" "$ATTACKER_PID_FILE"
        ;;
    *)
        echo "usage: $0 {start|stop|status|run|attacker-start|attacker-stop|attacker-status}" >&2
        exit 2
        ;;
esac
