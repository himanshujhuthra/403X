#!/usr/bin/env bash
set -e

echo "==========================================================="
echo "403X UNINSTALLER"
echo "==========================================================="

if command -v pipx &> /dev/null; then
    echo "[*] Removing 403x via pipx..."
    pipx uninstall 403x || true
fi

if [ -f /usr/local/bin/403x ]; then
    if [ -w /usr/local/bin/403x ] || [ -w /usr/local/bin ]; then
        echo "[*] Removing /usr/local/bin/403x symlink..."
        rm -f /usr/local/bin/403x
    fi
fi

echo "[*] Removing ~/.403x cache, reports, and configs..."
rm -rf ~/.403x

echo "[+] Uninstallation complete."
