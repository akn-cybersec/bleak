#!/usr/bin/env bash

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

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
echo -e "  Run with: \033[0;33mbleak <binary>\033[0m"
echo ""
