#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Brice Arnould
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# agy-env-init.sh: Idempotent setup for Antigravity Remote Agents (Ubuntu 24.04
# cloud VMs with preinstalled Go, Python, and sudo apt-get). Invoked from
# .agents/environment.json so new remote sessions can run `just check`,
# `go test -race ./...`, and `just build` immediately.

set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

mkdir -p "$HOME/.local/bin"
export PATH="$HOME/.local/bin:$PATH"

apt_pkgs=()
command -v just >/dev/null 2>&1 || apt_pkgs+=(just)
command -v pipx >/dev/null 2>&1 || apt_pkgs+=(pipx)
if [ "${#apt_pkgs[@]}" -gt 0 ]; then
  sudo apt-get update -qq
  sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${apt_pkgs[@]}"
fi

# Ubuntu 24.04's apt reuse (2.1.0) is too old for REUSE.toml and --lines.
if ! command -v reuse >/dev/null 2>&1 ||
  ! grep -q -- '--lines' <<<"$(reuse lint --help 2>/dev/null || true)"; then
  pipx install --force reuse
fi

if ! command -v dprint >/dev/null 2>&1; then
  curl -fsSL https://dprint.dev/install.sh | DPRINT_INSTALL="$HOME/.local" sh
fi

if ! command -v golangci-lint >/dev/null 2>&1; then
  curl -sSfL https://golangci-lint.run/install.sh | sh -s -- -b "$HOME/.local/bin"
fi

# Fetch the go.mod toolchain and module dependencies, then persist PATH so
# ~/.local/bin and the matching go/gofmt toolchain are available in future
# non-interactive bash shells (which source ~/.bashrc via BASH_ENV).
go mod download
goroot="$(go env GOROOT)"
sed -i '/case \$- in/,/esac/d' "$HOME/.bashrc" 2>/dev/null || true
sed -i '/# soft-kvm-env$/d' "$HOME/.bashrc" 2>/dev/null || true
echo "export PATH=\"\$HOME/.local/bin:$goroot/bin:\$PATH\" # soft-kvm-env" >>"$HOME/.bashrc"
export PATH="$HOME/.local/bin:$goroot/bin:$PATH"

# Pre-download and compile the WASM plugins pinned in dprint.json.
dprint output-resolved-config >/dev/null
