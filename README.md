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
- `service` — installs, prints, or removes systemd units on Linux.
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

### macOS (release tarball)

Download the latest release archive (`darwin_arm64` on Apple Silicon,
`darwin_amd64` on Intel) and extract only `soft-kvm` into
`~/.local/bin/soft-kvm`:

```sh
mkdir -p ~/.local/bin
tmp=$(mktemp ~/.local/bin/.soft-kvm.XXXXXX) &&
  curl -fsSL https://github.com/unbrice/soft-kvm/releases/latest/download/soft-kvm_darwin_arm64.tar.gz \
    | tar -xzO soft-kvm > "$tmp" && chmod 755 "$tmp" && mv "$tmp" ~/.local/bin/soft-kvm
```

Using `curl` avoids the browser `com.apple.quarantine` attribute, and an atomic
`mv` from the same directory avoids overwriting a running Mach-O binary in
place. To verify `checksums.txt` before extracting, use the Linux verification
snippet above with `shasum -a 256 -c -`.

Ensure `~/.local/bin` is on your `PATH`, then run `soft-kvm detect` to inspect
this host's monitors and HID devices and generate your `connect` flags. To run
the agent in the background, create a LaunchAgent plist in
`~/Library/LaunchAgents` (for example
`~/Library/LaunchAgents/io.github.unbrice.soft-kvm.plist`) running
`~/.local/bin/soft-kvm connect ...` with `SOFTKVM_TOKEN_FILE` pointing to a
`0600` token file.

### `go install`

With Go ≥ 1.27:

```sh
go install github.com/unbrice/soft-kvm@latest
```

On macOS, `go install` produces an ad-hoc code signature whose CDHash changes on
every build, so macOS TCC permissions (Input Monitoring, Local Network) will
re-prompt on every upgrade. Prefer the signed release tarball on macOS.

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

### macOS (release tarball)

```sh
tmp=$(mktemp ~/.local/bin/.soft-kvm.XXXXXX) &&
  curl -fsSL https://github.com/unbrice/soft-kvm/releases/latest/download/soft-kvm_darwin_arm64.tar.gz \
    | tar -xzO soft-kvm > "$tmp" && chmod 755 "$tmp" && mv "$tmp" ~/.local/bin/soft-kvm &&
  launchctl kickstart -k "gui/$(id -u)/io.github.unbrice.soft-kvm"
```

Replace `io.github.unbrice.soft-kvm` with your LaunchAgent's `Label` if
different.

## Development

```sh
direnv allow # or nix develop ./nix/dev
just
```
