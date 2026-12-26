#!/usr/bin/env bash
# BetterNode 1.6.18 — One-line interactive installer
# Works both via:
#   bash <(curl -fsSL https://raw.githubusercontent.com/runnintotheyard/betternode/main/bootstrap/install.sh)
# and via local git clone / release bundle.
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[betternode] Please run as root (e.g. sudo bash ...)" >&2
  exit 1
fi

REPO_URL="${BETTERNODE_REPO_URL:-https://github.com/runnintotheyard/betternode.git}"
TMP_CLONE="/tmp/betternode-install"
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
SCRIPT_DIR=""
if [[ -n "$SCRIPT_PATH" && -f "$SCRIPT_PATH" ]]; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)"
fi

if [[ -n "$SCRIPT_DIR" && -d "$SCRIPT_DIR/src/betternode" ]]; then
  PKG_ROOT="$SCRIPT_DIR"
  BOOTSTRAP_SH="$SCRIPT_DIR/bootstrap/bootstrap.sh"
elif [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/bootstrap.sh" && -d "$SCRIPT_DIR/../src/betternode" ]]; then
  PKG_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
  BOOTSTRAP_SH="$SCRIPT_DIR/bootstrap.sh"
else
  echo "[betternode] Fetching BetterNode repository..."
  if ! command -v git >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq git ca-certificates >/dev/null
  fi
  rm -rf "$TMP_CLONE"
  git clone --depth 1 "$REPO_URL" "$TMP_CLONE"
  PKG_ROOT="$TMP_CLONE"
  BOOTSTRAP_SH="$TMP_CLONE/bootstrap/bootstrap.sh"
fi

if [[ -f "$PKG_ROOT/SHA256SUMS" ]]; then
  echo "[betternode] Verifying bundle integrity..."
  (cd "$PKG_ROOT" && sha256sum -c SHA256SUMS --quiet)
fi

bash "$BOOTSTRAP_SH" "$PKG_ROOT"

if [[ ! -f /etc/betternode/node.toml ]]; then
  # Interactive TUI wizard handles confirmation and initial apply itself.
  betternode init
  exit 0
fi

echo ""
echo "[betternode] Existing /etc/betternode/node.toml found. Previewing plan..."
betternode apply --plan
echo ""
read -r -p "Apply configuration now? [Y/n]: " ans
if [[ -z "$ans" || "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
  betternode apply
  betternode doctor || true
fi
