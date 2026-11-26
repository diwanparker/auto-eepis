#!/bin/sh
# Automatic captive portal login for EEPIS WLAN (eepiswlan) on Linux.
# Hardened rewrite: strict TLS, stdin curl config (no CLI password leak),
# safe credential parsing (no eval/source), atomic lock, and anti-lockout cooldown.

set -u

STATE_DIR="${AUTO_EEPIS_STATE_DIR:-/var/lib/auto-eepis}"
CRED_FILE="${AUTO_EEPIS_CRED:-/etc/auto-eepis/cred.env}"
LOG_FILE="${AUTO_EEPIS_LOG:-/var/log/auto-eepis.log}"
LOCK_DIR="$STATE_DIR/.login.lock"
REJECT_MARKER="$STATE_DIR/cred.rejected"

PORTAL_URL="${AUTO_EEPIS_PORTAL_URL:-https://iac2.pens.ac.id:8003/index.php?zone=eepiswlan}"
PROBE_URL="${AUTO_EEPIS_PROBE_URL:-http://connectivitycheck.gstatic.com/generate_204}"
EXPECTED_SSID="${AUTO_EEPIS_SSID:-eepiswlan}"
CURL_BIN="${AUTO_EEPIS_CURL_BIN:-curl}"
WIFI_IFACE="${AUTO_EEPIS_IFACE:-}"

NET_WAIT_SECS=15
REQ_TIMEOUT=10
POST_VERIFY_ATTEMPTS=3
COOLDOWN_SECS=600
LOG_TRIM_THRESHOLD=250
LOG_KEEP_LINES=200

EXIT_OK=0
EXIT_INVALID_INPUT=1
EXIT_NET_UNAVAIL=2
EXIT_MISSING_CRED=3
EXIT_INVALID_CRED=4
EXIT_POST_FAIL=5
EXIT_AUTH_REJECTED=6
EXIT_STILL_CAPTIVE=7

FORCE=0
SKIP_SSID=0
SKIP_NET_WAIT=0

while [ $# -gt 0 ]; do
    case "$1" in
        --force) FORCE=1 ;;
        --skip-ssid-check) SKIP_SSID=1 ;;
        --skip-net-wait) SKIP_NET_WAIT=1 ;;
        --iface)
            shift
            if [ $# -eq 0 ] || [ -z "$1" ]; then
                echo "Missing value for --iface" >&2
                exit "$EXIT_INVALID_INPUT"
            fi
            WIFI_IFACE="$1"
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit "$EXIT_INVALID_INPUT"
            ;;
    esac
    shift
done

log_msg() {
    level="$1"
    msg="$2"
    ts="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo 'unknown-time')"
    log_dir="$(dirname "$LOG_FILE")"
    mkdir -p "$log_dir" 2>/dev/null || true
    printf '[%s] [%s] %s\n' "$ts" "$level" "$msg" >> "$LOG_FILE" 2>/dev/null || true

    line_count="$(wc -l < "$LOG_FILE" 2>/dev/null || echo 0)"
    line_count="${line_count##* }"
    if [ "${line_count:-0}" -gt "$LOG_TRIM_THRESHOLD" ] 2>/dev/null; then
        tail -n "$LOG_KEEP_LINES" "$LOG_FILE" > "$LOG_FILE.tmp" 2>/dev/null && mv -f "$LOG_FILE.tmp" "$LOG_FILE" 2>/dev/null || true
    fi
}

acquire_lock() {
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true
        return 0
    fi
    if [ -f "$LOCK_DIR/pid" ]; then
        old_pid="$(cat "$LOCK_DIR/pid" 2>/dev/null || echo '')"
        if [ -n "$old_pid" ] && ! kill -0 "$old_pid" 2>/dev/null; then
            rm -rf "$LOCK_DIR" 2>/dev/null || true
            if mkdir "$LOCK_DIR" 2>/dev/null; then
                printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true
                return 0
            fi
        fi
    fi
    return 1
}

release_lock() {
    rm -rf "$LOCK_DIR" 2>/dev/null || true
}

validate_portal_url() {
    case "$PORTAL_URL" in
        https://*) return 0 ;;
        http://127.0.0.1:*|http://127.0.0.1/*|http://localhost:*|http://localhost/*) return 0 ;;
        *)
            log_msg "ERROR" "Refused non-HTTPS non-loopback PortalUrl."
            return 1
            ;;
    esac
}

is_expected_ssid() {
    if command -v nmcli >/dev/null 2>&1; then
        active_ssids="$(nmcli -t -f ACTIVE,SSID dev wifi 2>/dev/null | sed -n 's/^yes://p' || true)"
        if printf '%s\n' "$active_ssids" | grep -Fxq "$EXPECTED_SSID"; then
            return 0
        fi
    fi
    if command -v iwgetid >/dev/null 2>&1; then
        cur_ssid="$(iwgetid -r 2>/dev/null || true)"
        [ "$cur_ssid" = "$EXPECTED_SSID" ] && return 0
    fi
    return 1
}

wait_for_network() {
    elapsed=0
    while [ "$elapsed" -lt "$NET_WAIT_SECS" ]; do
        if [ -n "$WIFI_IFACE" ]; then
            ip_line="$(ip -4 addr show dev "$WIFI_IFACE" scope global 2>/dev/null | grep 'inet ' | grep -v '169\.254\.' | head -n 1 || true)"
        else
            ip_line="$(ip -4 addr show scope global 2>/dev/null | grep 'inet ' | grep -v '169\.254\.' | head -n 1 || true)"
        fi
        if [ -n "$ip_line" ]; then
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    return 1
}

is_internet_online() {
    if [ -n "$WIFI_IFACE" ]; then
        code="$("$CURL_BIN" -sS --interface "$WIFI_IFACE" --max-time "$REQ_TIMEOUT" -o /dev/null -w '%{http_code}' "$PROBE_URL" 2>/dev/null || echo '000')"
    else
        code="$("$CURL_BIN" -sS --max-time "$REQ_TIMEOUT" -o /dev/null -w '%{http_code}' "$PROBE_URL" 2>/dev/null || echo '000')"
    fi
    [ "$code" = "204" ]
}

get_file_mtime() {
    stat -c '%Y' "$1" 2>/dev/null || stat -f '%m' "$1" 2>/dev/null || echo '0'
}

is_in_rejection_cooldown() {
    [ -f "$REJECT_MARKER" ] || return 1
    [ -f "$CRED_FILE" ] || return 1

    saved_mtime=""
    rejected_at=""
    {
        IFS= read -r saved_mtime || true
        IFS= read -r rejected_at || true
    } < "$REJECT_MARKER"

    cur_mtime="$(get_file_mtime "$CRED_FILE")"
    [ "$saved_mtime" = "$cur_mtime" ] || return 1

    now="$(date +%s 2>/dev/null || echo 0)"
    [ -n "$rejected_at" ] || return 1
    diff=$((now - rejected_at))
    [ "$diff" -ge 0 ] && [ "$diff" -lt "$COOLDOWN_SECS" ]
}

set_rejection_cooldown() {
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    cur_mtime="$(get_file_mtime "$CRED_FILE")"
    now="$(date +%s 2>/dev/null || echo 0)"
    printf '%s\n%s\n' "$cur_mtime" "$now" > "$REJECT_MARKER" 2>/dev/null || true
    chmod 600 "$REJECT_MARKER" 2>/dev/null || true
}

clear_rejection_cooldown() {
    rm -f "$REJECT_MARKER" 2>/dev/null || true
}

# Parse AUTH_USER / AUTH_PASS safely without eval or source.
read_credentials() {
    AUTH_USER=""
    AUTH_PASS=""
    [ -f "$CRED_FILE" ] || return "$EXIT_MISSING_CRED"

    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            AUTH_USER=*) AUTH_USER="${line#AUTH_USER=}" ;;
            AUTH_PASS=*) AUTH_PASS="${line#AUTH_PASS=}" ;;
        esac
    done < "$CRED_FILE"

    if [ -z "$AUTH_USER" ] || [ -z "$AUTH_PASS" ]; then
        return "$EXIT_INVALID_CRED"
    fi
    return 0
}

escape_curl_cfg() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

extract_portal_error() {
    printf '%s' "$1" | tr '\r\n' '  ' | sed -n 's/.*id=["'\'']error-message["'\''][^>]*>\([^<]*\).*/\1/p' | head -c 200
}

main() {
    if ! acquire_lock; then
        log_msg "INFO" "Another login instance is already running; skipping duplicate trigger."
        return "$EXIT_OK"
    fi
    trap 'release_lock' EXIT INT TERM

    if ! validate_portal_url; then
        return "$EXIT_INVALID_INPUT"
    fi

    if [ "$SKIP_SSID" -eq 0 ]; then
        if ! is_expected_ssid; then
            log_msg "INFO" "Active Wi-Fi is not '$EXPECTED_SSID'; skipping."
            return "$EXIT_OK"
        fi
    fi

    if [ "$SKIP_NET_WAIT" -eq 0 ]; then
        if ! wait_for_network; then
            log_msg "WARN" "No valid IPv4 address ready after ${NET_WAIT_SECS}s."
            return "$EXIT_NET_UNAVAIL"
        fi
    fi

    if [ "$FORCE" -eq 0 ]; then
        if is_internet_online; then
            log_msg "INFO" "Already online (HTTP 204); skipped login."
            return "$EXIT_OK"
        fi
    fi

    if [ "$FORCE" -eq 0 ] && is_in_rejection_cooldown; then
        log_msg "WARN" "Skipped login: credentials recently rejected (cooldown active). Re-run install.sh or pass --force."
        return "$EXIT_AUTH_REJECTED"
    fi

    read_credentials
    cred_rc=$?
    if [ "$cred_rc" -ne 0 ]; then
        log_msg "ERROR" "Credential load failed (code=$cred_rc) at '$CRED_FILE'."
        return "$cred_rc"
    fi

    log_msg "INFO" "Submitting captive portal login for user '$AUTH_USER'."

    esc_user="$(escape_curl_cfg "$AUTH_USER")"
    esc_pass="$(escape_curl_cfg "$AUTH_PASS")"
    esc_redir="$(escape_curl_cfg "$PROBE_URL")"

    resp_file="$STATE_DIR/.resp.$$.tmp"
    err_file="$STATE_DIR/.curl_err.$$.tmp"

    if [ -n "$WIFI_IFACE" ]; then
        http_code="$(
            {
                printf 'data-urlencode = "auth_user=%s"\n' "$esc_user"
                printf 'data-urlencode = "auth_pass=%s"\n' "$esc_pass"
                printf 'data-urlencode = "redirurl=%s"\n' "$esc_redir"
                printf 'data-urlencode = "accept=Login"\n'
            } | "$CURL_BIN" -sS --interface "$WIFI_IFACE" --max-time "$REQ_TIMEOUT" \
                -A "Mozilla/5.0" -X POST --config - \
                -o "$resp_file" -w '%{http_code}' "$PORTAL_URL" 2>"$err_file"
        )"
    else
        http_code="$(
            {
                printf 'data-urlencode = "auth_user=%s"\n' "$esc_user"
                printf 'data-urlencode = "auth_pass=%s"\n' "$esc_pass"
                printf 'data-urlencode = "redirurl=%s"\n' "$esc_redir"
                printf 'data-urlencode = "accept=Login"\n'
            } | "$CURL_BIN" -sS --max-time "$REQ_TIMEOUT" \
                -A "Mozilla/5.0" -X POST --config - \
                -o "$resp_file" -w '%{http_code}' "$PORTAL_URL" 2>"$err_file"
        )"
    fi
    curl_rc=$?

    AUTH_PASS=""
    esc_pass=""

    if [ "$curl_rc" -ne 0 ]; then
        err_line="$(head -n 1 "$err_file" 2>/dev/null || echo "curl rc=$curl_rc")"
        rm -f "$resp_file" "$err_file" 2>/dev/null || true
        log_msg "ERROR" "Portal POST failed: $err_line"
        return "$EXIT_POST_FAIL"
    fi
    rm -f "$err_file" 2>/dev/null || true

    resp_body="$(cat "$resp_file" 2>/dev/null || true)"
    rm -f "$resp_file" 2>/dev/null || true

    portal_err="$(extract_portal_error "$resp_body")"
    if [ -n "$portal_err" ] || printf '%s' "$resp_body" | grep -qiE 'Invalid credentials|Authentication failed|invalid username|invalid password'; then
        set_rejection_cooldown
        log_msg "ERROR" "Portal rejected login (HTTP $http_code) (portal_error='$portal_err')."
        return "$EXIT_AUTH_REJECTED"
    fi

    attempt=1
    while [ "$attempt" -le "$POST_VERIFY_ATTEMPTS" ]; do
        if is_internet_online; then
            clear_rejection_cooldown
            log_msg "INFO" "Login succeeded (HTTP $http_code); internet connectivity verified."
            return "$EXIT_OK"
        fi
        if [ "$attempt" -lt "$POST_VERIFY_ATTEMPTS" ]; then
            sleep 1
        fi
        attempt=$((attempt + 1))
    done

    log_msg "WARN" "Portal responded HTTP $http_code, but connectivity probe still did not return 204."
    return "$EXIT_STILL_CAPTIVE"
}

main
exit $?
