#!/system/bin/sh
# KernelSU late_start service hook for Auto-EEPIS WLAN login.
# Spawns a detached, zero-polling netlink event listener on wlan0 IPv4 changes.

BASE_DIR="/data/adb/auto-eepis"
LOGIN_SCRIPT="$BASE_DIR/eepis-login.sh"
PID_FILE="$BASE_DIR/monitor.pid"
LOG_FILE="$BASE_DIR/login.log"
IP_BIN="/system/bin/ip"
BUSYBOX_BIN="/data/adb/ksu/bin/busybox"
WIFI_IFACE="wlan0"
SELF_PATH="/data/adb/service.d/90-auto-eepis.sh"

run_daemon() {
    mkdir -p "$BASE_DIR" 2>/dev/null || true

    # Ensure single monitor instance.
    if [ -f "$PID_FILE" ]; then
        old_pid="$(cat "$PID_FILE" 2>/dev/null || echo '')"
        if [ -n "$old_pid" ] && [ "$old_pid" != "$$" ] && kill -0 "$old_pid" 2>/dev/null; then
            exit 0
        fi
    fi
    printf '%s\n' "$$" > "$PID_FILE"

    # Wait for Android boot completion (bounded wait).
    waited=0
    while [ "$(getprop sys.boot_completed 2>/dev/null || echo 0)" != "1" ] && [ "$waited" -lt 60 ]; do
        sleep 2
        waited=$((waited + 2))
    done

    ts="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo 'boot')"
    printf '[%s] [INFO] Netlink monitor started (pid=%s, iface=%s).\n' "$ts" "$$" "$WIFI_IFACE" >> "$LOG_FILE" 2>/dev/null || true

    # One-shot check after boot (handles Wi-Fi already connected during boot).
    if [ -x "$LOGIN_SCRIPT" ]; then
        /system/bin/sh "$LOGIN_SCRIPT" >/dev/null 2>&1 &
    fi

    # Event-driven kernel netlink listener: sleeps in kernel until IPv4 changes on wlan0.
    while [ -x "$LOGIN_SCRIPT" ]; do
        "$IP_BIN" -4 monitor addr dev "$WIFI_IFACE" 2>/dev/null | while IFS= read -r line; do
            case "$line" in
                Deleted*) continue ;;
                *"inet "*)
                    ( sleep 2; /system/bin/sh "$LOGIN_SCRIPT" ) >/dev/null 2>&1 &
                    ;;
            esac
        done
        # Only reached if ip monitor exits unexpectedly; avoid tight spin.
        sleep 5
    done
}

if [ "${1:-}" = "--daemon" ]; then
    trap '' HUP
    run_daemon
    exit 0
fi

# Never block Android boot sequence or ADB shell; detach into a new session.
if [ -x "$BUSYBOX_BIN" ]; then
    "$BUSYBOX_BIN" setsid /system/bin/sh "$SELF_PATH" --daemon </dev/null >/dev/null 2>&1 &
else
    nohup /system/bin/sh "$SELF_PATH" --daemon </dev/null >/dev/null 2>&1 &
fi

exit 0
