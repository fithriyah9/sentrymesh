#!/usr/bin/env bash
# SentryMesh — Stage-0 tool setup.
#
# Installs the three external, third-party deterministic scanners that
# Stage 0 shells out to, into the exact locations the code looks for:
#
#   tools/bin/gitleaks        (secret scanning)
#   tools/bin/osv-scanner     (vulnerable-dependency scanning)
#   tools/venv/bin/semgrep    (curated-ruleset static analysis, via pip)
#
# These tools are NOT SentryMesh code and are not vendored into git
# (tools/ is gitignored): SentryMesh's own application code remains
# Python-standard-library-only. This script simply downloads the pinned
# upstream releases — the same versions used for the official benchmark
# run recorded in BUILDLOG.md — and verifies their SHA-256 checksums
# against the values published in each project's official release.
#
# Usage:  bash scripts/setup_tools.sh
# Requires: curl (or wget), tar, python3 with venv support, network access.
# Platforms: Linux and macOS, x86_64 and arm64. Idempotent: re-running
# skips any tool that already reports the pinned version.

set -euo pipefail

GITLEAKS_VERSION="8.30.1"
OSV_SCANNER_VERSION="2.7.1"
SEMGREP_VERSION="1.187.0"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS_DIR="$REPO_ROOT/tools"
BIN_DIR="$TOOLS_DIR/bin"
VENV_DIR="$TOOLS_DIR/venv"

# --- platform detection ---------------------------------------------------
OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"
case "$OS_RAW" in
  Linux)  OS="linux" ;;
  Darwin) OS="darwin" ;;
  *) echo "setup_tools: unsupported OS '$OS_RAW' (Linux/macOS only)" >&2; exit 1 ;;
esac
case "$ARCH_RAW" in
  x86_64|amd64)   ARCH_X="x64";   ARCH_AMD="amd64" ;;
  arm64|aarch64)  ARCH_X="arm64"; ARCH_AMD="arm64" ;;
  *) echo "setup_tools: unsupported architecture '$ARCH_RAW'" >&2; exit 1 ;;
esac

# --- helpers ---------------------------------------------------------------
download() { # url dest
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -O "$2" "$1"
  else
    echo "setup_tools: need curl or wget to download $1" >&2; exit 1
  fi
}

sha256_of() { # file
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

verify_sha256() { # file expected
  local actual
  actual="$(sha256_of "$1")"
  if [ "$actual" != "$2" ]; then
    echo "setup_tools: SHA-256 mismatch for $1" >&2
    echo "  expected: $2" >&2
    echo "  actual:   $actual" >&2
    exit 1
  fi
}

gitleaks_checksum() {
  case "$OS-$ARCH_X" in
    linux-x64)    echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" ;;
    linux-arm64)  echo "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080" ;;
    darwin-x64)   echo "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709" ;;
    darwin-arm64) echo "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5" ;;
  esac
}

osv_checksum() {
  case "$OS-$ARCH_AMD" in
    linux-amd64)  echo "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8" ;;
    linux-arm64)  echo "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81" ;;
    darwin-amd64) echo "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b" ;;
    darwin-arm64) echo "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3" ;;
  esac
}

mkdir -p "$BIN_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# --- gitleaks ---------------------------------------------------------------
if [ -x "$BIN_DIR/gitleaks" ] && [ "$("$BIN_DIR/gitleaks" version 2>/dev/null || true)" = "$GITLEAKS_VERSION" ]; then
  echo "gitleaks $GITLEAKS_VERSION already installed — skipping"
else
  ASSET="gitleaks_${GITLEAKS_VERSION}_${OS}_${ARCH_X}.tar.gz"
  URL="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${ASSET}"
  echo "Downloading gitleaks $GITLEAKS_VERSION ($OS/$ARCH_X)…"
  download "$URL" "$TMP_DIR/$ASSET"
  verify_sha256 "$TMP_DIR/$ASSET" "$(gitleaks_checksum)"
  tar --no-same-owner -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR" gitleaks
  install -m 0755 "$TMP_DIR/gitleaks" "$BIN_DIR/gitleaks"
fi

# --- osv-scanner -------------------------------------------------------------
if [ -x "$BIN_DIR/osv-scanner" ] && "$BIN_DIR/osv-scanner" --version 2>/dev/null | grep -q "osv-scanner version: $OSV_SCANNER_VERSION"; then
  echo "osv-scanner $OSV_SCANNER_VERSION already installed — skipping"
else
  ASSET="osv-scanner_${OS}_${ARCH_AMD}"
  URL="https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/${ASSET}"
  echo "Downloading osv-scanner $OSV_SCANNER_VERSION ($OS/$ARCH_AMD)…"
  download "$URL" "$TMP_DIR/$ASSET"
  verify_sha256 "$TMP_DIR/$ASSET" "$(osv_checksum)"
  install -m 0755 "$TMP_DIR/$ASSET" "$BIN_DIR/osv-scanner"
fi

# --- semgrep (pip, isolated venv under tools/) -------------------------------
if [ -x "$VENV_DIR/bin/semgrep" ] && [ "$("$VENV_DIR/bin/semgrep" --version 2>/dev/null || true)" = "$SEMGREP_VERSION" ]; then
  echo "semgrep $SEMGREP_VERSION already installed — skipping"
else
  echo "Installing semgrep $SEMGREP_VERSION into tools/venv (pip)…"
  if [ ! -x "$VENV_DIR/bin/python" ]; then
    python3 -m venv "$VENV_DIR"
  fi
  "$VENV_DIR/bin/pip" install --quiet --upgrade pip
  "$VENV_DIR/bin/pip" install --quiet "semgrep==$SEMGREP_VERSION"
fi

# --- verify ------------------------------------------------------------------
echo
echo "Stage-0 tools ready under $TOOLS_DIR:"
"$BIN_DIR/gitleaks" version | sed 's/^/  gitleaks:    /'
"$BIN_DIR/osv-scanner" --version 2>/dev/null | head -1 | sed 's/^/  osv-scanner: /'
"$VENV_DIR/bin/semgrep" --version | sed 's/^/  semgrep:     /'
echo
echo "Next: python3 -m unittest discover -s tests"
echo "      python3 scripts/run_benchmark.py"
echo "      python3 scripts/run_ablation.py"
