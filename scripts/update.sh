#!/usr/bin/env bash

set -e
set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$SCRIPT_DIR/common.sh"

INSTALL_STATE="$(bleak_install_state)"
case "$INSTALL_STATE" in
    absent)
        "$SCRIPT_DIR/install.sh"
        ;;
    bleak)
        cd "$REPO_ROOT"

        if ! MAKE_OUTPUT="$(make 2>&1)"; then
            FIRST_ERROR="$(printf '%s\n' "$MAKE_OUTPUT" | grep -m1 -Ei '(^|[[:space:]])error([:]|[[:space:]])' || true)"
            if [ -z "$FIRST_ERROR" ]; then
                FIRST_ERROR="$(printf '%s\n' "$MAKE_OUTPUT" | sed -n '/./{p;q;}')"
            fi
            printf '%s\n' "[ERROR] New version could not be built. The installed bleak was NOT changed."
            printf '%s\n' "        First error from make: $FIRST_ERROR"
            exit 1
        fi

        if ! NEW_VERSION="$(./bleak -v 2>/dev/null | sed $'s/\033\[[0-9;]*m//g' | sed -n '1p')" ||
           [[ ! "$NEW_VERSION" =~ ^bLEAK\ [0-9] ]]; then
            printf '%s\n' "[ERROR] New version check failed. The installed bleak was NOT changed."
            exit 1
        fi

        TEMP_BINARY="/usr/bin/.bleak.new"
        sudo rm -f "$TEMP_BINARY"
        if ! sudo cp ./bleak "$TEMP_BINARY"; then
            sudo rm -f "$TEMP_BINARY"
            printf '%s\n' "[ERROR] New binary could not be staged. The installed bleak was NOT changed."
            exit 1
        fi
        if ! sudo chmod 755 "$TEMP_BINARY"; then
            sudo rm -f "$TEMP_BINARY"
            printf '%s\n' "[ERROR] New binary could not be prepared. The installed bleak was NOT changed."
            exit 1
        fi

        if ! TEMP_VERSION="$("$TEMP_BINARY" -v 2>/dev/null | sed $'s/\033\[[0-9;]*m//g' | sed -n '1p')" ||
           [[ ! "$TEMP_VERSION" =~ ^bLEAK\ [0-9] ]]; then
            sudo rm -f "$TEMP_BINARY"
            printf '%s\n' "[ERROR] New binary check failed. The installed bleak was NOT changed."
            exit 1
        fi

        sudo mv -f "$TEMP_BINARY" "$BINARY"
        printf '%s\n' "bleak updated to ${TEMP_VERSION#bLEAK }"

        if [ ! -x /usr/lib/bleak/venv/bin/python ] ||
           [ ! -f /usr/lib/bleak/bleak_decompile.py ]; then
            printf '%s\n' "[INFO] Python backend is missing; running install.sh."
            "$SCRIPT_DIR/install.sh"
        fi
        ;;
    foreign)
        echo -e "\033[0;31m[ERROR]\033[0m Refusing to update foreign executable at $BINARY"
        exit 1
        ;;
esac
