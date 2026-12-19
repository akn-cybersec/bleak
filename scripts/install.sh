#!/usr/bin/env bash

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$SCRIPT_DIR/common.sh"
cd "$REPO_ROOT"

INSTALL_STATE="$(bleak_install_state)"
if [ "$INSTALL_STATE" = foreign ]; then
    echo -e "\033[0;31m[ERROR]\033[0m Refusing to overwrite foreign executable at $BINARY"
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo -e "\033[0;31m[ERROR]\033[0m python3 is required; python3-venv may need to be installed"
    exit 1
fi

PYTHON_VENV_PROBE="$(mktemp -d)"
trap 'rm -rf "$PYTHON_VENV_PROBE"' EXIT
if ! python3 -m venv "$PYTHON_VENV_PROBE/venv" >/dev/null 2>&1; then
    echo -e "\033[0;31m[ERROR]\033[0m python3 -m venv is unavailable; python3-venv may need to be installed"
    exit 1
fi
rm -rf "$PYTHON_VENV_PROBE"
trap - EXIT

echo -e "\033[0;34m[BUILD]\033[0m Building bleak..."

make

echo -e "\033[0;32m[OK]\033[0m Build successful"

if [ ! -f "./bleak" ]; then
    echo -e "\033[0;31m[ERROR]\033[0m bleak binary was not created"
    exit 1
fi

echo -e "\033[0;34m[INSTALL]\033[0m Installing bleak to /usr/bin..."

sudo cp ./bleak /usr/bin/bleak
sudo chmod 755 /usr/bin/bleak

echo -e "\033[0;34m[INSTALL]\033[0m Installing decompile backend..."

sudo mkdir -p /usr/lib/bleak
sudo cp python/bleak_decompile.py python/requirements.txt /usr/lib/bleak/
sudo python3 -m venv /usr/lib/bleak/venv
sudo /usr/lib/bleak/venv/bin/pip install -r /usr/lib/bleak/requirements.txt

# Install man page if it exists
if [ -f "./bleak.1" ]; then
    echo -e "\033[0;34m[INSTALL]\033[0m Installing man page..."

    sudo mkdir -p /usr/share/man/man1
    sudo cp ./bleak.1 /usr/share/man/man1/bleak.1
    sudo chmod 644 /usr/share/man/man1/bleak.1
fi

# Install documentation if it exists
if [ -f "./README.md" ]; then
    echo -e "\033[0;34m[INSTALL]\033[0m Installing documentation..."

    sudo mkdir -p /usr/share/doc/bleak
    sudo cp ./README.md /usr/share/doc/bleak/README.md
    sudo chmod 644 /usr/share/doc/bleak/README.md
fi

echo ""
echo -e "\033[0;32m✓ bleak installed successfully!\033[0m"
echo -e "  Decompile backend: \033[0;33m/usr/lib/bleak\033[0m"
echo -e "  Run with: \033[0;33mbleak <binary>\033[0m"
echo ""
