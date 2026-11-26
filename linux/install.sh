#!/bin/sh
# Installer and manager for Auto-EEPIS WLAN on Linux (NetworkManager).
# Usage:
#   sudo ./install.sh [--keep-credential]
#   sudo ./install.sh --status
#   sudo ./install.sh --uninstall [--purge]

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
LIB_DIR="/usr/local/lib/auto-eepis"
ETC_DIR="/etc/auto-eepis"
STATE_DIR="/var/lib/auto-eepis"
DISPATCHER_PATH="/etc/NetworkManager/dispatcher.d/90-eepis-portal"
CRED_FILE="$ETC_DIR/cred.env"
LOG_FILE="/var/log/auto-eepis.log"

MODE="install"
KEEP_CRED=0
PURGE=0

while [ $# -gt 0 ]; do
    case "$1" in
        --keep-credential) KEEP_CRED=1 ;;
        --status) MODE="status" ;;
        --uninstall) MODE="uninstall" ;;
        --purge) PURGE=1 ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
    shift
done

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "Please run as root (e.g. sudo ./install.sh)." >&2
        exit 1
    fi
}

show_status() {
    echo "=== Auto-EEPIS Linux Status ==="
    echo "Login script : $([ -x "$LIB_DIR/eepis-login.sh" ] && echo 'installed' || echo 'missing')"
    echo "NM hook      : $([ -x "$DISPATCHER_PATH" ] && echo 'installed' || echo 'missing')"
    echo "Credentials  : $([ -f "$CRED_FILE" ] && echo 'present' || echo 'missing')"
    if [ -f "$LOG_FILE" ]; then
        echo ""
        echo "--- Recent Log ($LOG_FILE) ---"
        tail -n 10 "$LOG_FILE"
    else
        echo "Log          : (none yet)"
    fi
}

save_credentials() {
    printf 'Enter your EEPIS WLAN (eepiswlan) portal credentials.\n'
    printf 'Username (email/NRP): '
    IFS= read -r auth_user
    if [ -z "$auth_user" ]; then
        echo "Username cannot be empty." >&2
        exit 1
    fi

    stty -echo
    printf 'Password: '
    IFS= read -r pass1 || true
    printf '\nConfirm Password: '
    IFS= read -r pass2 || true
    stty echo
    printf '\n'

    if [ -z "$pass1" ]; then
        echo "Password cannot be empty." >&2
        exit 1
    fi
    if [ "$pass1" != "$pass2" ]; then
        echo "Passwords do not match." >&2
        exit 1
    fi

    umask 077
    mkdir -p "$ETC_DIR"
    chmod 700 "$ETC_DIR"
    printf 'AUTH_USER=%s\nAUTH_PASS=%s\n' "$auth_user" "$pass1" > "$CRED_FILE"
    chmod 600 "$CRED_FILE"
    chown root:root "$ETC_DIR" "$CRED_FILE"
    rm -f "$STATE_DIR/cred.rejected"
    echo "Saved root-only credentials to $CRED_FILE (mode 600)."
}

do_install() {
    require_root
    if [ ! -f "$SCRIPT_DIR/eepis-login.sh" ] || [ ! -f "$SCRIPT_DIR/90-eepis-portal" ]; then
        echo "Source scripts not found in $SCRIPT_DIR." >&2
        exit 1
    fi

    mkdir -p "$LIB_DIR" "$STATE_DIR" "/etc/NetworkManager/dispatcher.d"
    chmod 700 "$STATE_DIR"

    install -o root -g root -m 755 "$SCRIPT_DIR/eepis-login.sh" "$LIB_DIR/eepis-login.sh"
    install -o root -g root -m 755 "$SCRIPT_DIR/90-eepis-portal" "$DISPATCHER_PATH"

    if [ "$KEEP_CRED" -eq 1 ] && [ -f "$CRED_FILE" ]; then
        echo "Kept existing credentials at $CRED_FILE."
    else
        save_credentials
    fi

    echo ""
    echo "Installed Auto-EEPIS Linux successfully!"
    echo "Hook   : $DISPATCHER_PATH (up, dhcp4-change, connectivity-change)"
    echo "Script : $LIB_DIR/eepis-login.sh"
    echo "Log    : $LOG_FILE"
}

do_uninstall() {
    require_root
    rm -f "$DISPATCHER_PATH"
    rm -rf "$LIB_DIR" "$STATE_DIR"
    echo "Removed NetworkManager hook and scripts."
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$ETC_DIR"
        rm -f "$LOG_FILE"
        echo "Purged credentials and logs."
    fi
}

case "$MODE" in
    status) show_status ;;
    uninstall) do_uninstall ;;
    install) do_install ;;
esac
