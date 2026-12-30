#!/usr/bin/env bash

BINARY="/usr/bin/bleak"

bleak_install_state() {
    if [ ! -e "$BINARY" ] && [ ! -L "$BINARY" ]; then
        printf '%s\n' absent
        return 0
    fi

    local version_output
    version_output="$("$BINARY" -v 2>/dev/null)" || {
        printf '%s\n' foreign
        return 0
    }
    version_output="$(printf '%s\n' "$version_output" | sed $'s/\033\[[0-9;]*m//g' | sed -n '1p')"

    # One-release migration rule: remove legacy bleak support after the next release.
    if [[ "$version_output" =~ ^bLEAK\ [0-9] ||
          "$version_output" =~ ^bleak\ [0-9] ]]; then
        printf '%s\n' bleak
    else
        printf '%s\n' foreign
    fi
}
