#!/usr/bin/env bash
# Usage: ./run_proxy.sh start|stop|status|run|attacker-start|attacker-stop|attacker-status
# - start: background start
# - run: foreground start
# - attacker-*: rogue proxy on 10.42.0.98 with LAB_ATTACKER=1
#
# Listens on 10.42.0.1:1080 by default, unless specified by ${HOST}:${PORT}.
# If ${HOST} isn't available, listen on 127.0.0.1. 

set -euo pipefail
cd "$(dirname "$0")"

STATE_DIR="${LAB_STATE_DIR:-/tmp/vpn-lab}"
mkdir -p "$STATE_DIR"
PID_FILE="$STATE_DIR/vpn-lab-proxy.pid"
LOG_FILE="$STATE_DIR/vpn-lab-proxy.log"
ATTACKER_PID_FILE="$STATE_DIR/vpn-lab-attacker-proxy.pid"
ATTACKER_LOG_FILE="$STATE_DIR/vpn-lab-attacker-proxy.log"

CERTS="$(pwd)/certs"
CONFDIR="$CERTS/mitm"
UPSTREAM_CA="$CONFDIR/mitmproxy-ca-cert.pem"

HOST="${LAB_SOCKS_HOST:-10.42.0.1}"
PORT="${LAB_SOCKS_PORT:-1080}"
ATTACKER_HOST="10.42.0.98"

resolve_bind() {
    local host="$1"
    if ! ip -o addr show 2>/dev/null | grep -q "inet ${host}/"; then
        echo "[run_proxy.sh] warning: ${host} not on any interface; binding 127.0.0.1 instead" >&2
        echo "127.0.0.1"
    else
        echo "$host"
    fi
}

start_proxy() {
    local bind="$1" pid_file="$2" log_file="$3" attacker="$4"
    local env_vars=()
    if [[ -f "$pid_file" ]] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
        echo "[run_proxy.sh] already running (pid $(cat "$pid_file"))"
        exit 0
    fi
    [[ "$attacker" == "1" ]] && env_vars=(LAB_ATTACKER=1)
    # `${env_vars[@]+...}` keeps an empty array safe on bash <4.4 (no "unbound
    # variable" under `set -u` when the array has no elements).
    nohup env ${env_vars[@]+"${env_vars[@]}"} mitmdump --mode socks5 --listen-host "$bind" --listen-port "$PORT" \
        --set confdir="$CONFDIR" \
        --set "ssl_verify_upstream_trusted_ca=$UPSTREAM_CA" \
        -s ./mitm_addon.py >>"$log_file" 2>&1 &
    local pid=$!
    echo "$pid" >"$pid_file"
    sleep 1
    if kill -0 "$pid" 2>/dev/null; then
        echo "[run_proxy.sh] started mitmdump pid $pid (socks5 ${bind}:${PORT}, log: $log_file)"
    else
        echo "[run_proxy.sh] FAILED to start; see $log_file" >&2
        tail -n 20 "$log_file" >&2
        exit 1
    fi
}

stop_proxy() {
    local pid_file="$1"
    if [[ -f "$pid_file" ]]; then
        local pid
        pid=$(cat "$pid_file")
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid"
            echo "[run_proxy.sh] stopped pid $pid"
        fi
        rm -f "$pid_file"
    else
        echo "[run_proxy.sh] not running"
    fi
}

status_proxy() {
    local pid_file="$1"
    if [[ -f "$pid_file" ]] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
        echo "[run_proxy.sh] running (pid $(cat "$pid_file"))"
    else
        echo "[run_proxy.sh] not running"
        exit 1
    fi
}

case "${1:-status}" in
    start)
        BIND="$(resolve_bind "$HOST")"
        start_proxy "$BIND" "$PID_FILE" "$LOG_FILE" "0"
        ;;
    stop)
        stop_proxy "$PID_FILE"
        ;;
    status)
        status_proxy "$PID_FILE"
        ;;
    run)
        BIND="$(resolve_bind "$HOST")"
        exec mitmdump --mode socks5 --listen-host "$BIND" --listen-port "$PORT" \
            --set confdir="$CONFDIR" \
            --set "ssl_verify_upstream_trusted_ca=$UPSTREAM_CA" \
            -s ./mitm_addon.py
        ;;
    attacker-start)
        BIND="$(resolve_bind "$ATTACKER_HOST")"
        start_proxy "$BIND" "$ATTACKER_PID_FILE" "$ATTACKER_LOG_FILE" "1"
        ;;
    attacker-stop)
        stop_proxy "$ATTACKER_PID_FILE"
        ;;
    attacker-status)
        status_proxy "$ATTACKER_PID_FILE"
        ;;
    *)
        echo "usage: $0 {start|stop|status|run|attacker-start|attacker-stop|attacker-status}" >&2
        exit 2
        ;;
esac
