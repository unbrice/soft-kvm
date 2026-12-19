#!/bin/sh
# SPDX-FileCopyrightText: 2026 Brice Arnould
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# GoReleaser post-build hook that signs darwin binaries offline with rcodesign
# when SOFTKVM_RELEASE_MACOS_SIGN_P12 is set. Non-darwin targets and unsigned
# builds exit 0.

set -eu

if [ "$#" -ne 2 ]; then
  printf 'usage: %s <os> <path>\n' "$0" >&2
  exit 2
fi

os=$1
binary=$2

if [ "$os" != "darwin" ]; then
  exit 0
fi

if [ -z "${SOFTKVM_RELEASE_MACOS_SIGN_P12:-}" ]; then
  # Plain note (not GitHub Actions ::warning::): GoReleaser prefixes hook
  # output with `│`, which breaks annotation parsing; workflows warn directly.
  printf 'sign-darwin: SOFTKVM_RELEASE_MACOS_SIGN_P12 unset; leaving %s ad-hoc signed\n' "$binary"
  exit 0
fi

if [ -z "${SOFTKVM_RELEASE_MACOS_SIGN_PASSWORD:-}" ]; then
  printf 'sign-darwin: SOFTKVM_RELEASE_MACOS_SIGN_P12 is set, but SOFTKVM_RELEASE_MACOS_SIGN_PASSWORD is unset or empty\n' >&2
  exit 1
fi

umask 077
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
trap 'rm -rf "$tmpdir"; exit 130' INT
trap 'rm -rf "$tmpdir"; exit 143' TERM

p12="$tmpdir/cert.p12"
pwfile="$tmpdir/password"

printf '%s' "$SOFTKVM_RELEASE_MACOS_SIGN_P12" | tr -d ' \t\r\n' | base64 -d > "$p12"
printf '%s' "$SOFTKVM_RELEASE_MACOS_SIGN_PASSWORD" > "$pwfile"
chmod 600 "$p12" "$pwfile"

rcodesign sign \
  --p12-file "$p12" \
  --p12-password-file "$pwfile" \
  --timestamp-url none \
  --binary-identifier io.github.unbrice.soft-kvm \
  "$binary"
