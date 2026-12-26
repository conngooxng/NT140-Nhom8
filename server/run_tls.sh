#!/usr/bin/env bash
# Usage: ./run_tls.sh start|stop|status|run
# - start:  background start
# - run:    foreground start
# - status: report pid
#
# TLS wrapper for the OBFUSCATED scenario: terminates TLS on 10.42.0.1:4433
# (cert CN=cdn.lab.test) and forwards the decrypted stream to mitmproxy's
# SOCKS5 listener on 127.0.0.1:1080. If ${HOST} isn't available, listen on
# 127.0.0.1 (local smoke testing).

set -euo pipefail
cd "$(dirname "$0")"

STATE_DIR="${LAB_STATE_DIR:-/tmp/vpn-lab}"
mkdir -p "$STATE_DIR"
PID_FILE="$STATE_DIR/vpn-lab-tls.pid"
LOG_FILE="$STATE_DIR/vpn-lab-tls.log"

HOST="${LAB_TLS_HOST:-10.42.0.1}"
PORT="${LAB_TLS_PORT:-4433}"
UPSTREAM="${LAB_TLS_UPSTREAM:-127.0.0.1:1080}"

resolve_bind() {
    local host="$1"
    if ! ip -o addr show 2>/dev/null | grep -q "inet ${host}/"; then
        echo "[run_tls.sh] warning: ${host} not on any interface; binding 127.0.0.1 instead" >&2
        echo "127.0.0.1"
    else
        echo "$host"
    fi
}

start_tls() {
    local bind="$1"
    if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
        echo "[run_tls.sh] already running (pid $(cat "$PID_FILE"))"
        exit 0
    fi
    nohup env LISTEN_HOST="$bind" LISTEN_PORT="$PORT" UPSTREAM="$UPSTREAM" \
        python3 ./tls_wrap.py >>"$LOG_FILE" 2>&1 &
    local pid=$!
    echo "$pid" >"$PID_FILE"
    sleep 1
    if kill -0 "$pid" 2>/dev/null; then
        echo "[run_tls.sh] started tls_wrap pid $pid (tls ${bind}:${PORT} -> ${UPSTREAM}, log: $LOG_FILE)"
    else
        echo "[run_tls.sh] FAILED to start; see $LOG_FILE" >&2
        tail -n 20 "$LOG_FILE" >&2
        rm -f "$PID_FILE"
        exit 1
    fi
}

stop_tls() {
    if [[ -f "$PID_FILE" ]]; then
        local pid
        pid=$(cat "$PID_FILE")
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid"
            echo "[run_tls.sh] stopped pid $pid"
        fi
        rm -f "$PID_FILE"
    else
        echo "[run_tls.sh] not running"
    fi
}

status_tls() {
    if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
        echo "[run_tls.sh] running (pid $(cat "$PID_FILE"))"
    else
        echo "[run_tls.sh] not running"
        exit 1
    fi
}

case "${1:-status}" in
    start)
        BIND="$(resolve_bind "$HOST")"
        start_tls "$BIND"
        ;;
    stop)
        stop_tls
        ;;
    status)
        status_tls
        ;;
    run)
        BIND="$(resolve_bind "$HOST")"
        exec env LISTEN_HOST="$BIND" LISTEN_PORT="$PORT" UPSTREAM="$UPSTREAM" python3 ./tls_wrap.py
        ;;
    *)
        echo "usage: $0 {start|stop|status|run}" >&2
        exit 2
        ;;
esac
