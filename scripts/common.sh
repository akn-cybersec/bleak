#!/usr/bin/env bash

BINARY="/usr/bin/bleak"

bleak_install_state() {
    if [ ! -e "$BINARY" ] && [ ! -L "$BINARY" ]; then
        printf '%s\n' absent
        return 0
    fi

    local version_output
    version_output="$("$BINARY" -v 2>/dev/null | sed $'s/\033\[[0-9;]*m//g')" || {
        printf '%s\n' foreign
        return 0
    }

    if [[ "$version_output" == bleak\ * ]]; then
        printf '%s\n' bleak
    else
        printf '%s\n' foreign
    fi
}
