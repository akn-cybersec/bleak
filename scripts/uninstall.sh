#!/usr/bin/env bash

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$SCRIPT_DIR/common.sh"
cd "$REPO_ROOT"

MANPAGE="/usr/share/man/man1/bleak.1"
DOCDIR="/usr/share/doc/bleak"
BACKENDDIR="/usr/lib/bleak"

INSTALL_STATE="$(bleak_install_state)"
if [ "$INSTALL_STATE" = foreign ]; then
    echo -e "\033[0;31m[ERROR]\033[0m Refusing to remove foreign executable at $BINARY"
    exit 1
fi

echo -e "\033[0;31m[REMOVE]\033[0m Uninstalling bleak..."

# Remove binary
if [ -f "$BINARY" ]; then
    sudo rm -f "$BINARY"
    echo -e "\033[0;32m[OK]\033[0m Removed $BINARY"
else
    echo -e "\033[0;33m[SKIP]\033[0m Binary not found"
fi

# Remove man page
if [ -f "$MANPAGE" ]; then
    sudo rm -f "$MANPAGE"
    echo -e "\033[0;32m[OK]\033[0m Removed $MANPAGE"
fi

# Remove documentation
if [ -d "$DOCDIR" ]; then
    sudo rm -rf "$DOCDIR"
    echo -e "\033[0;32m[OK]\033[0m Removed $DOCDIR"
fi

# Remove decompile backend
if [ -d "$BACKENDDIR" ]; then
    sudo rm -rf "$BACKENDDIR"
    echo -e "\033[0;32m[OK]\033[0m Removed $BACKENDDIR"
fi

echo ""
echo -e "\033[0;32m✓ bleak uninstalled successfully!\033[0m"
echo ""
