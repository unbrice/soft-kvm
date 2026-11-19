# soft-kvm

Display-Follows-Keyboard coordination daemon and client in Go: switches a shared
monitor's video input and Logitech HID++ peripherals to follow the keyboard
between hosts on a LAN.

One static binary (`soft-kvm`) provides five subcommands:

- `serve` — LAN coordinator daemon (mTLS and mDNS).
- `connect` — per-host agent that watches HID attach events and hands off
  monitors and peripherals.
- `activate` — manual ownership switch and re-take from any LAN host.
- `detect` — probes attached monitors and HID devices and prints the `connect`
  line for this host.
- `service` — installs, prints, or removes systemd units on Linux.

Run `soft-kvm --help` for usage or `soft-kvm detect` to inspect a host's wiring.

## Development

```sh
direnv allow # or nix develop ./nix/dev
just
```
