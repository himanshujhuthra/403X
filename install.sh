#!/usr/bin/env bash
set -e

echo "==========================================================="
echo "403X INSTALLER"
echo "==========================================================="

if ! command -v python3 &> /dev/null; then
    echo "[-] python3 is not installed. Please install python3 first."
    exit 1
fi

if ! command -v pip &> /dev/null && ! command -v pip3 &> /dev/null; then
    echo "[-] pip/pip3 is not installed. Please install pip first."
    exit 1
fi

if ! command -v pipx &> /dev/null; then
    echo "[*] pipx not found. Installing pipx..."
    python3 -m pip install --user pipx
    python3 -m pipx ensurepath
fi

echo "[*] Installing 403X globally via pipx..."
pipx install git+https://github.com/himanshujhuthra/403x.git || pipx install .

echo "[*] Setting up ~/.403x config directory..."
mkdir -p ~/.403x
if [ ! -f ~/.403x/config.yaml ]; then
    cat <<EOF > ~/.403x/config.yaml
# 403X Configuration
rate: 0.0
delay: 0.0
concurrency: 8
timeout: 10.0
safe_mode: false
EOF
fi

if [ -w /usr/local/bin ]; then
    echo "[*] Symlinking binary to /usr/local/bin/403x (Preferred)..."
    ln -sf ~/.local/bin/403x /usr/local/bin/403x 2>/dev/null || true
fi

echo "[*] Verifying PATH..."
if ! command -v 403x &> /dev/null; then
    echo "[-] 403x command not found in PATH."
    echo "[*] Adding ~/.local/bin to PATH in ~/.bashrc and ~/.zshrc..."
    echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
    if [ -f ~/.zshrc ]; then
        echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
    fi
    export PATH="$HOME/.local/bin:$PATH"
fi

if command -v 403x &> /dev/null; then
    echo "[+] Installation successful! Verifying 403x --help..."
    403x --help > /dev/null
    echo "[+] Done."
else
    echo "[-] Installation finished, but '403x' command is still not in your active PATH."
    echo "[*] Please restart your terminal or run: source ~/.bashrc"
fi
