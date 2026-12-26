# soft-kvm

Display-Follows-Keyboard coordination daemon and client in Go: switches a shared
monitor's video input and Logitech HID++ peripherals to follow the keyboard
between hosts on a LAN.

One static binary (`soft-kvm`) provides six subcommands:

- `serve` — LAN coordinator daemon (mTLS and mDNS).
- `connect` — per-host agent that watches HID attach events and hands off
  monitors and peripherals.
- `activate` — manual ownership switch and re-take from any LAN host.
- `detect` — probes attached monitors and HID devices and prints the `connect`
  line for this host.
- `service` — installs, prints, or removes systemd units (Linux) or the
  LaunchAgent (macOS).
- `version` — prints build version, commit, and target platform.

Run `soft-kvm --help` for usage or `soft-kvm detect` to inspect a host's wiring.

## Install

### Linux (release tarball)

Download the latest release archive (`linux_amd64` or `linux_arm64`) and extract
only `soft-kvm` into `~/.local/bin/soft-kvm` (or `/usr/local/bin/soft-kvm`):

```sh
mkdir -p ~/.local/bin
tmp=$(mktemp ~/.local/bin/.soft-kvm.XXXXXX) &&
  curl -fsSL https://github.com/unbrice/soft-kvm/releases/latest/download/soft-kvm_linux_amd64.tar.gz \
    | tar -xzO soft-kvm > "$tmp" && chmod 755 "$tmp" && mv "$tmp" ~/.local/bin/soft-kvm
```

The release archive also bundles `README.md`, `CHANGELOG.md`, and `LICENSES/`,
so `tar -xzO soft-kvm` extracts only the binary. Creating the temp file in the
target directory rather than `/tmp` (often a `tmpfs` mount) keeps `mv` an atomic
same-filesystem rename instead of a cross-filesystem copy that fails with
`ETXTBSY` against a running binary.

To verify the archive against `checksums.txt` before extracting:

```sh
base=https://github.com/unbrice/soft-kvm/releases/latest/download
archive=soft-kvm_linux_amd64.tar.gz
curl -fsSL -O "$base/$archive" -O "$base/checksums.txt"
grep -F " $archive" checksums.txt | sha256sum -c -
mkdir -p ~/.local/bin
tmp=$(mktemp ~/.local/bin/.soft-kvm.XXXXXX) &&
  tar -xzOf "$archive" soft-kvm > "$tmp" && chmod 755 "$tmp" && mv "$tmp" ~/.local/bin/soft-kvm
```

Inspect this host's wiring, then follow the systemd setup walkthrough:

```sh
soft-kvm detect
soft-kvm service install
```

### NixOS

Add the root flake as an input and import `nixosModules.default` (Linux only:
`x86_64-linux`, `aarch64-linux`). `nixpkgs` can be whichever channel or revision
your system uses (as long as it provides Go ≥ 1.27); the module builds
`soft-kvm` with the system's `pkgs`, and `inputs.nixpkgs.follows = "nixpkgs"`
avoids evaluating a second copy of `nixpkgs`:

```nix
# flake.nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    soft-kvm = {
      url = "github:unbrice/soft-kvm";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, soft-kvm, ... }: {
    nixosConfigurations.desktop = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        soft-kvm.nixosModules.default
        ./configuration.nix
      ];
    };
  };
}
```

```nix
# configuration.nix
{ config, ... }:
{
  # Run the coordinator on one always-on host on your LAN.
  # Loaded via systemd LoadCredential (may be 0400 root:root).
  services.soft-kvm.serve = {
    enable = true;
    tokenFile = config.sops.secrets.soft-kvm-token.path;
    openFirewall = true;
  };

  # Run the per-host agent as a systemd user service.
  # Read directly by the user service, so the user must be able to read it
  # (e.g. sops.secrets.soft-kvm-token-user.owner = "alice").
  services.soft-kvm.connect = {
    enable = true;
    user = "alice";
    tokenFile = config.sops.secrets.soft-kvm-token-user.path;
    # Copy your host's exact --trigger, --declare-hid, and --declare-screen
    # flags from `soft-kvm detect`.
    extraArgs = [
      "--trigger" "keyboard"
      "--declare-hid" "keyboard 046d:c52b:2"
      "--declare-screen" ''"DELL U2723QE" dp1''
      "-A" "take-screen"
    ];
    openFirewall = true;
  };

  # Required for DDC/CI (/dev/i2c-*), especially under loginctl enable-linger.
  # HID++ udev uaccess rules (enableHIDUdev, on by default) activate on login.
  users.users.alice.extraGroups = [ "i2c" ];
}
```

### macOS (Apple Silicon release tarball)

Download the latest `darwin_arm64` archive, install `soft-kvm.app` into
`~/Applications`, and symlink `soft-kvm` onto your `PATH` (Intel Macs are not
supported: macOS DDC/CI and display guards use Apple Silicon's `IOAVService`):

```sh
mkdir -p ~/Applications ~/.local/bin
tmp=$(mktemp -d ~/Applications/.soft-kvm.XXXXXX) && (
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --proto '=https' --tlsv1.2 https://github.com/unbrice/soft-kvm/releases/latest/download/soft-kvm_darwin_arm64.tar.gz \
    | tar -xz -C "$tmp" soft-kvm.app &&
    { [ ! -e ~/Applications/soft-kvm.app ] && [ ! -L ~/Applications/soft-kvm.app ] || mv ~/Applications/soft-kvm.app "$tmp/old.app"; } &&
    mv "$tmp/soft-kvm.app" ~/Applications/soft-kvm.app &&
    ln -sf ~/Applications/soft-kvm.app/Contents/MacOS/soft-kvm ~/.local/bin/soft-kvm
)
```

Using `curl` avoids the browser `com.apple.quarantine` attribute (the bundle is
self-signed rather than notarized). To verify `checksums.txt` before extracting,
fetch both files, check with `grep -F " $archive" checksums.txt | shasum -a 256
-c -`, and pass `tar -xzf "$archive" -C "$tmp" soft-kvm.app`. If downloaded via
a browser, verify `checksums.txt` first, then clear quarantine with `xattr -dr
com.apple.quarantine ~/Applications/soft-kvm.app`.

Ensure `~/.local/bin` is on your `PATH`, inspect this host's wiring, then follow
the LaunchAgent setup walkthrough:

```sh
soft-kvm detect
soft-kvm service install
```

`service install` registers `soft-kvm.app` with LaunchServices (required for
macOS 15+ Local Network privacy), writes a `0600` token file, and installs and
loads the LaunchAgent in `~/Library/LaunchAgents`. Approve the **Local Network**
prompt when it appears; if you use HID++ (`take-hid` or `:SLOT` triggers), also
grant **Input Monitoring** to `~/Applications/soft-kvm.app` in *System Settings
→ Privacy & Security → Input Monitoring* and restart the agent.

### `go install`

With Go ≥ 1.27:

```sh
go install github.com/unbrice/soft-kvm@latest
```

On macOS, prefer the signed `soft-kvm.app` release tarball: `go install` builds
a bare, ad-hoc-signed binary whose CDHash changes on every build (resetting
Input Monitoring on each upgrade) and which cannot register with LaunchServices
(so macOS 15+ Local Network privacy blocks it under a user LaunchAgent).

## Upgrade

### Linux (release tarball)

Agent (`connect`) — replace `~/.local/bin/soft-kvm` (or the `ExecStart` path
shown by `systemctl --user cat soft-kvm`, e.g. `/usr/local/bin/soft-kvm` on
dual-role hosts) and restart:

```sh
tmp=$(mktemp ~/.local/bin/.soft-kvm.XXXXXX) &&
  curl -fsSL https://github.com/unbrice/soft-kvm/releases/latest/download/soft-kvm_linux_amd64.tar.gz \
    | tar -xzO soft-kvm > "$tmp" && chmod 755 "$tmp" && mv "$tmp" ~/.local/bin/soft-kvm &&
  systemctl --user restart soft-kvm
```

Coordinator (`serve`) — `service install serve` copies the binary to
`/usr/local/bin/soft-kvm` (its unit sets `ProtectHome=yes`), so replace it
directly and restart; this preserves hand edits in `/etc/soft-kvm/env` (such as
`SOFTKVM_LOG`):

```sh
tmp=$(sudo mktemp /usr/local/bin/.soft-kvm.XXXXXX) &&
  curl -fsSL https://github.com/unbrice/soft-kvm/releases/latest/download/soft-kvm_linux_amd64.tar.gz \
    | sudo sh -c 'tar -xzO soft-kvm > "$1" && chmod 755 "$1" && mv "$1" /usr/local/bin/soft-kvm' _ "$tmp" &&
  sudo systemctl restart soft-kvm-serve
```

### NixOS

```sh
nix flake update soft-kvm
```

Then rebuild and switch your NixOS configuration (`nixos-rebuild switch`).

### macOS (Apple Silicon release tarball)

```sh
tmp=$(mktemp -d ~/Applications/.soft-kvm.XXXXXX) && (
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --proto '=https' --tlsv1.2 https://github.com/unbrice/soft-kvm/releases/latest/download/soft-kvm_darwin_arm64.tar.gz \
    | tar -xz -C "$tmp" soft-kvm.app &&
    { [ ! -e ~/Applications/soft-kvm.app ] && [ ! -L ~/Applications/soft-kvm.app ] || mv ~/Applications/soft-kvm.app "$tmp/old.app"; } &&
    mv "$tmp/soft-kvm.app" ~/Applications/soft-kvm.app &&
    ln -sf ~/Applications/soft-kvm.app/Contents/MacOS/soft-kvm ~/.local/bin/soft-kvm &&
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister \
      -f ~/Applications/soft-kvm.app
) && launchctl kickstart -k "gui/$(id -u)/io.github.unbrice.soft-kvm"
```

Re-running `lsregister -f` lets macOS Local Network privacy refresh the updated
bundle's Mach-O UUID automatically without re-prompting.

## Development

```sh
direnv allow # or nix develop ./nix/dev
just
```
