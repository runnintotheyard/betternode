#!/usr/bin/env bash
# BetterNode 1.6.18 — thin node bootstrap
# Prepares UTF-8 locale, console input hygiene, Python 3.11+, and installs the betternode package.
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[betternode] ERROR: bootstrap.sh must be run as root (use sudo)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PKG_ROOT="${1:-$(cd -- "$SCRIPT_DIR/.." && pwd)}"
INSTALL_DIR="/opt/betternode"
BIN_LINK="/usr/local/bin/betternode"

echo "[betternode] 1/4 Configuring en_US.UTF-8 locale and console UTF-8 input..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq locales python3 ca-certificates curl >/dev/null

if ! locale -a 2>/dev/null | grep -qiE '^en_US\.utf-?8$'; then
  sed -i 's/^# *en_US\.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' /etc/locale.gen
  locale-gen en_US.UTF-8 >/dev/null
fi
update-locale LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 >/dev/null 2>&1 || {
  printf 'LANG=en_US.UTF-8\nLC_ALL=en_US.UTF-8\n' > /etc/default/locale
}
export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8

cat > /etc/inputrc <<'EOF'
# Managed by BetterNode 1.6.18 — UTF-8 console input hygiene
set meta-flag on
set input-meta on
set output-meta on
set convert-meta off
EOF

echo "[betternode] 2/4 Locating Python >= 3.11..."
PYTHON_BIN=""
for candidate in python3.12 python3.11 python3; do
  if command -v "$candidate" >/dev/null 2>&1; then
    if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
      PYTHON_BIN="$(command -v "$candidate")"
      break
    fi
  fi
done
if [[ -z "$PYTHON_BIN" ]]; then
  apt-get install -y -qq python3.11 >/dev/null 2>&1 || true
  if command -v python3.11 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3.11)"
  fi
fi
if [[ -z "$PYTHON_BIN" ]]; then
  echo "[betternode] ERROR: Python 3.11+ is required (Ubuntu 24.04 / Debian 12+, or install python3.11)." >&2
  exit 1
fi
echo "[betternode] Using $PYTHON_BIN ($("$PYTHON_BIN" --version))"

echo "[betternode] 3/4 Installing betternode package into $INSTALL_DIR..."
rm -rf "$INSTALL_DIR.next"
mkdir -p "$INSTALL_DIR.next"
cp -a "$PKG_ROOT/src/betternode" "$INSTALL_DIR.next/betternode"
if [[ -f "$PKG_ROOT/pyproject.toml" ]]; then
  cp -a "$PKG_ROOT/pyproject.toml" "$INSTALL_DIR.next/pyproject.toml"
fi
chmod -R a+rX "$INSTALL_DIR.next"
rm -rf "$INSTALL_DIR.prev"
if [[ -d "$INSTALL_DIR" ]]; then
  mv "$INSTALL_DIR" "$INSTALL_DIR.prev"
fi
mv "$INSTALL_DIR.next" "$INSTALL_DIR"
rm -rf "$INSTALL_DIR.prev"

cat > "$BIN_LINK" <<EOF
#!$PYTHON_BIN
import sys
sys.path.insert(0, "/opt/betternode")
from betternode.cli import main
raise SystemExit(main())
EOF
chmod 0755 "$BIN_LINK"

echo "[betternode] 4/4 Verifying installation..."
"$BIN_LINK" --version
echo "[betternode] Bootstrap complete. Run 'betternode status' or 'betternode apply --plan'."
