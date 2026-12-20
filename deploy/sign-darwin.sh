#!/bin/sh
# SPDX-FileCopyrightText: 2026 Brice Arnould
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# GoReleaser post-build hook for darwin/arm64: assembles soft-kvm.app around
# the compiled binary, signs the bundle offline with rcodesign (or ad-hoc when
# SOFTKVM_RELEASE_MACOS_SIGN_P12 is unset), verifies the signature, and stages
# Info.plist and _CodeSignature/CodeResources for GoReleaser archiving.

set -eu

if [ "$#" -ne 2 ]; then
  printf 'usage: %s <binary-path> <version>\n' "$0" >&2
  exit 2
fi

binary=$1
short_ver=$2
bundle_ver=${short_ver%%-*}

if [ ! -f "$binary" ]; then
  printf 'sign-darwin: binary not found: %s\n' "$binary" >&2
  exit 1
fi

macos_dir=$(dirname "$binary")
contents=$(dirname "$macos_dir")
app=$(dirname "$contents")

if [ "$(basename "$binary")" != "soft-kvm" ] \
  || [ "$(basename "$macos_dir")" != "MacOS" ] \
  || [ "$(basename "$contents")" != "Contents" ] \
  || [ "$(basename "$app")" != "soft-kvm.app" ]; then
  printf 'sign-darwin: expected .../soft-kvm.app/Contents/MacOS/soft-kvm, got %s\n' "$binary" >&2
  exit 1
fi

for v in "$short_ver" "$bundle_ver"; do
  case "$v" in
    "" | *[!0-9A-Za-z.+-]*)
      printf 'sign-darwin: invalid version string: %s\n' "$v" >&2
      exit 1
      ;;
  esac
done

bundle_id=$(awk '
  /<key>CFBundleIdentifier<\/key>/ { found = 1; next }
  found && /<string>/ {
    sub(/^.*<string>/, "")
    sub(/<\/string>.*$/, "")
    print
    exit
  }
' deploy/Info.plist)
if [ -z "$bundle_id" ]; then
  printf 'sign-darwin: could not read CFBundleIdentifier from deploy/Info.plist\n' >&2
  exit 1
fi

chmod -- 755 "$binary"
sed \
  -e "s|__SHORT_VERSION__|$short_ver|g" \
  -e "s|__BUNDLE_VERSION__|$bundle_ver|g" \
  deploy/Info.plist > "$contents/Info.plist"
chmod -- 644 "$contents/Info.plist"
rm -rf -- "$contents/_CodeSignature"

# Enable Hardened Runtime (--code-signature-flags runtime) so dyld strips
# DYLD_* variables and enforces library validation, preventing same-user
# processes from inheriting soft-kvm.app's Input Monitoring / Local Network
# TCC grants. purego.NewCallback uses static assembly stubs, so no JIT
# entitlement is needed.
if [ -z "${SOFTKVM_RELEASE_MACOS_SIGN_P12:-}" ]; then
  # Plain note (not GitHub Actions ::warning::): GoReleaser prefixes hook
  # output with `│`, which breaks annotation parsing; workflows warn directly.
  printf 'sign-darwin: SOFTKVM_RELEASE_MACOS_SIGN_P12 unset; ad-hoc signing %s\n' "$app"
  rcodesign sign --code-signature-flags runtime "$app"
else
  if [ -z "${SOFTKVM_RELEASE_MACOS_SIGN_PASSWORD:-}" ]; then
    printf 'sign-darwin: SOFTKVM_RELEASE_MACOS_SIGN_P12 is set, but SOFTKVM_RELEASE_MACOS_SIGN_PASSWORD is unset or empty\n' >&2
    exit 1
  fi

  old_umask=$(umask)
  umask 077
  tmpdir=$(mktemp -d)
  trap 'rm -rf -- "$tmpdir"' EXIT
  trap 'rm -rf -- "$tmpdir"; exit 130' INT
  trap 'rm -rf -- "$tmpdir"; exit 143' TERM

  p12="$tmpdir/cert.p12"
  pwfile="$tmpdir/password"

  printf '%s' "$SOFTKVM_RELEASE_MACOS_SIGN_P12" | tr -d ' \t\r\n' | base64 -d > "$p12"
  printf '%s' "$SOFTKVM_RELEASE_MACOS_SIGN_PASSWORD" > "$pwfile"
  chmod -- 600 "$p12" "$pwfile"
  umask "$old_umask"

  rcodesign sign \
    --p12-file "$p12" \
    --p12-password-file "$pwfile" \
    --code-signature-flags runtime \
    --timestamp-url none \
    "$app"

  rm -rf -- "$tmpdir"
fi

if [ ! -s "$contents/_CodeSignature/CodeResources" ]; then
  printf 'sign-darwin: missing or empty %s/_CodeSignature/CodeResources after signing\n' "$contents" >&2
  exit 1
fi

sig_info=$(rcodesign print-signature-info "$app")
if ! printf '%s\n' "$sig_info" | awk -v id="$bundle_id" '
  $1 == "identifier:" && $2 == id { found = 1; exit }
  END { exit !found }
'; then
  printf 'sign-darwin: expected CodeDirectory identifier %s in signature info\n' "$bundle_id" >&2
  exit 1
fi
if ! printf '%s\n' "$sig_info" | grep -Eq '^[[:space:]]*flags:.*RUNTIME'; then
  printf 'sign-darwin: expected RUNTIME (Hardened Runtime) flag in signature info\n' >&2
  exit 1
fi
if [ -n "${SOFTKVM_RELEASE_MACOS_SIGN_P12:-}" ]; then
  if printf '%s\n' "$sig_info" | grep -Eq '^[[:space:]]*flags:.*ADHOC'; then
    printf 'sign-darwin: unexpected ADHOC flag when signing with SOFTKVM_RELEASE_MACOS_SIGN_P12\n' >&2
    exit 1
  fi
  if ! printf '%s\n' "$sig_info" | grep -Eq '^[[:space:]]*(-[[:space:]]+)?signature_verifies:[[:space:]]*true$'; then
    printf 'sign-darwin: expected verified CMS signature (signature_verifies: true) in signature info\n' >&2
    exit 1
  fi
fi

# Stage the generated bundle metadata at a stable path under dist/ so
# .goreleaser.yaml does not depend on GoReleaser's target-directory suffix.
stage="dist/darwin-bundle/Contents"
rm -rf dist/darwin-bundle
mkdir -p "$stage/_CodeSignature"
cp -- "$contents/Info.plist" "$stage/Info.plist"
cp -- "$contents/_CodeSignature/CodeResources" "$stage/_CodeSignature/CodeResources"
chmod -- 644 "$stage/Info.plist" "$stage/_CodeSignature/CodeResources"
