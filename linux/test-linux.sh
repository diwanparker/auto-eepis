#!/bin/sh
# Deterministic verification suite for linux/eepis-login.sh using a local curl stub.

set -u

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
LOGIN_SCRIPT="$SCRIPT_DIR/eepis-login.sh"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/auto-eepis-linux-test.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT INT TERM

PASSED=0
FAILED=0

assert_true() {
    cond="$1"
    name="$2"
    detail="${3:-}"
    if [ "$cond" -eq 1 ]; then
        PASSED=$((PASSED + 1))
        printf '[PASS] %s\n' "$name"
    else
        FAILED=$((FAILED + 1))
        printf '[FAIL] %s %s\n' "$name" "$detail"
    fi
}

# Build a deterministic curl stub that records CLI args and stdin config.
STUB_CURL="$TMP_ROOT/curl-stub.sh"
cat > "$STUB_CURL" <<'EOF'
#!/bin/sh
STATE_FILE="$STUB_STATE_FILE"
MODE="$(cat "$STATE_FILE.mode" 2>/dev/null || echo 'online')"
ARGS_LOG="$STATE_FILE.args"
STDIN_LOG="$STATE_FILE.stdin"
POST_COUNT_FILE="$STATE_FILE.posts"

out_file=""
is_post=0
url=""
for a in "$@"; do
    printf '%s\n' "$a" >> "$ARGS_LOG"
    if [ "$a" = "POST" ]; then is_post=1; fi
done

while [ $# -gt 0 ]; do
    case "$1" in
        -o) shift; out_file="$1" ;;
        http://*|https://*) url="$1" ;;
    esac
    shift
done

if [ "$is_post" -eq 1 ]; then
    cur="$(cat "$POST_COUNT_FILE" 2>/dev/null || echo 0)"
    printf '%s\n' "$((cur + 1))" > "$POST_COUNT_FILE"
    cat > "$STDIN_LOG"
    if [ "$MODE" = "captive-ok" ]; then
        printf 'online' > "$STATE_FILE.mode"
        [ -n "$out_file" ] && printf '<html><body>Authenticated</body></html>' > "$out_file"
    else
        [ -n "$out_file" ] && printf '<html><body><div id="error-message">Invalid credentials specified.</div></body></html>' > "$out_file"
    fi
    printf '200'
    exit 0
fi

# Probe GET
if [ "$MODE" = "online" ]; then
    printf '204'
else
    printf '302'
fi
exit 0
EOF
chmod +x "$STUB_CURL"

# Prepare tricky credential with shell metacharacters, quotes, backslashes, and URL chars.
TEST_USER='tester@pens.ac.id'
TEST_PASS='p@ss&w=rd+100%#!"\ $HOME `id`'
CRED_FILE="$TMP_ROOT/cred.env"
printf 'AUTH_USER=%s\nAUTH_PASS=%s\n' "$TEST_USER" "$TEST_PASS" > "$CRED_FILE"

# --- Test 1: Already online -> skips POST ---
S1="$TMP_ROOT/s1"
printf 'online' > "$S1.mode"
LOG1="$TMP_ROOT/t1.log"
STUB_STATE_FILE="$S1" AUTO_EEPIS_CURL_BIN="$STUB_CURL" AUTO_EEPIS_CRED="$CRED_FILE" \
    AUTO_EEPIS_STATE_DIR="$TMP_ROOT/state1" AUTO_EEPIS_LOG="$LOG1" \
    sh "$LOGIN_SCRIPT" --skip-ssid-check --skip-net-wait
RC1=$?
POSTS1="$(cat "$S1.posts" 2>/dev/null || echo 0)"
assert_true "$([ "$RC1" -eq 0 ] && echo 1 || echo 0)" "Test 1a: Already online exits 0" "rc=$RC1"
assert_true "$([ "$POSTS1" -eq 0 ] && echo 1 || echo 0)" "Test 1b: Already online sends 0 POSTs" "posts=$POSTS1"

# --- Test 2: Captive portal login -> stdin config (zero CLI password), no eval, no log leak ---
S2="$TMP_ROOT/s2"
printf 'captive-ok' > "$S2.mode"
LOG2="$TMP_ROOT/t2.log"
STUB_STATE_FILE="$S2" AUTO_EEPIS_CURL_BIN="$STUB_CURL" AUTO_EEPIS_CRED="$CRED_FILE" \
    AUTO_EEPIS_STATE_DIR="$TMP_ROOT/state2" AUTO_EEPIS_LOG="$LOG2" \
    sh "$LOGIN_SCRIPT" --skip-ssid-check --skip-net-wait
RC2=$?
POSTS2="$(cat "$S2.posts" 2>/dev/null || echo 0)"
assert_true "$([ "$RC2" -eq 0 ] && echo 1 || echo 0)" "Test 2a: Captive login exits 0" "rc=$RC2"
assert_true "$([ "$POSTS2" -eq 1 ] && echo 1 || echo 0)" "Test 2b: Sends exactly 1 POST" "posts=$POSTS2"
assert_true "$(grep -Fq 'data-urlencode = "auth_user=tester@pens.ac.id"' "$S2.stdin" && echo 1 || echo 0)" "Test 2c: auth_user sent via curl stdin config"
assert_true "$(grep -Fq 'data-urlencode = "auth_pass=p@ss&w=rd+100%#!\"\\ $HOME `id`"' "$S2.stdin" && echo 1 || echo 0)" "Test 2d: Special chars & quotes escaped safely without eval"
assert_true "$(grep -Fq 'data-urlencode = "redirurl=' "$S2.stdin" && echo 1 || echo 0)" "Test 2e: redirurl sent via stdin config"
assert_true "$(! grep -Fq 'p@ss&w=rd' "$S2.args" && echo 1 || echo 0)" "Test 2f: Password absent from curl CLI arguments"
assert_true "$(! grep -Fq 'p@ss&w=rd' "$LOG2" && echo 1 || echo 0)" "Test 2g: Password absent from log file"

# --- Test 3: Rejected credentials -> exit 6 + diagnostics + cooldown blocks 2nd POST ---
S3="$TMP_ROOT/s3"
printf 'captive-reject' > "$S3.mode"
LOG3="$TMP_ROOT/t3.log"
STUB_STATE_FILE="$S3" AUTO_EEPIS_CURL_BIN="$STUB_CURL" AUTO_EEPIS_CRED="$CRED_FILE" \
    AUTO_EEPIS_STATE_DIR="$TMP_ROOT/state3" AUTO_EEPIS_LOG="$LOG3" \
    sh "$LOGIN_SCRIPT" --skip-ssid-check --skip-net-wait
RC3A=$?
STUB_STATE_FILE="$S3" AUTO_EEPIS_CURL_BIN="$STUB_CURL" AUTO_EEPIS_CRED="$CRED_FILE" \
    AUTO_EEPIS_STATE_DIR="$TMP_ROOT/state3" AUTO_EEPIS_LOG="$LOG3" \
    sh "$LOGIN_SCRIPT" --skip-ssid-check --skip-net-wait
RC3B=$?
POSTS3="$(cat "$S3.posts" 2>/dev/null || echo 0)"
assert_true "$([ "$RC3A" -eq 6 ] && echo 1 || echo 0)" "Test 3a: Rejected credentials exits 6" "rc=$RC3A"
assert_true "$(grep -Fq "portal_error='Invalid credentials specified.'" "$LOG3" && echo 1 || echo 0)" "Test 3b: Portal #error-message captured in log"
assert_true "$([ "$RC3B" -eq 6 ] && [ "$POSTS3" -eq 1 ] && echo 1 || echo 0)" "Test 3c: Cooldown blocks duplicate POST after rejection" "rc=$RC3B posts=$POSTS3"

# --- Test 4: Boundary validation rejects non-HTTPS non-loopback PortalUrl ---
S4="$TMP_ROOT/s4"
printf 'captive-ok' > "$S4.mode"
LOG4="$TMP_ROOT/t4.log"
STUB_STATE_FILE="$S4" AUTO_EEPIS_CURL_BIN="$STUB_CURL" AUTO_EEPIS_CRED="$CRED_FILE" \
    AUTO_EEPIS_STATE_DIR="$TMP_ROOT/state4" AUTO_EEPIS_LOG="$LOG4" \
    AUTO_EEPIS_PORTAL_URL="http://iac2.pens.ac.id:8003/index.php?zone=eepiswlan" \
    sh "$LOGIN_SCRIPT" --skip-ssid-check --skip-net-wait
RC4=$?
assert_true "$([ "$RC4" -eq 1 ] && echo 1 || echo 0)" "Test 4: Non-HTTPS non-loopback PortalUrl rejected fail-fast (exit 1)" "rc=$RC4"

printf '\nSummary: %d passed, %d failed.\n' "$PASSED" "$FAILED"
[ "$FAILED" -eq 0 ]
