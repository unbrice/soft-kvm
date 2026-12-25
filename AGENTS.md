<!--
SPDX-FileCopyrightText: 2026 Brice Arnould

SPDX-License-Identifier: MIT OR Apache-2.0
-->

# soft-kvm

Display-Follows-Keyboard coordination daemon and client in Go: the shared
monitor's video input follows the keyboard between a NixOS desktop and a macOS
laptop.

The code and its doc comments are the source of truth; this file is how to work
in the tree (`CLAUDE.md` and `GEMINI.md` are symlinks to it). Before changing
coordination or lifecycle logic, read the invariants header at the top of
`agent/agent.go`, the pure decision state machine in `model/decider.go` (which
enforces what may authorise a switch), and the child-process conventions in
`platform/run.go`.

## How it works

One binary, `soft-kvm` (module `github.com/unbrice/soft-kvm`), same artifact on
every host, six subcommands:

- `serve [IP:]PORT` — the coordinator. Owns `owner/epoch` and one **assignment**
  per taken screen or device, serves `GET /state`, `POST /claim/{id}`,
  `POST /take/{id}`, `POST /arrived/{id}` and `GET /wait?epoch=N&id=ME`
  (long-poll) over mutual TLS: the server identity and the required client
  certificate are both derived from the shared secret. Port defaults to 14873;
  `--state` defaults to `$STATE_DIRECTORY/state.json` under systemd, else
  `StateDir/state.json`. It advertises itself over mDNS unless `--no-advertise`.
- `connect --trigger LIST [--declare-screen DECL]... [--declare-hid DECL]... [-A COMMAND]... [-D COMMAND]... [flags]`
  — the per-host agent.
  - `--declare-screen 'NAME INPUT [TABLE]'` maps a monitor's EDID name to this
    host's input; `--declare-hid 'NAME VID:PID[:SLOT] [host=N]'` maps a shared
    device and its Easy-Switch channel (without `host=N`, the host watches and
    gives it away without taking it). `--trigger NAME[,…]` names declared
    devices (bare `VID:PID` watches a HID node; `VID:PID:SLOT` watches a
    receiver pairing slot).
  - `-A/--on-activation` runs in parallel when this host becomes owner (and
    `-D/--on-deactivation` when it loses ownership); each `DECL` and `COMMAND`
    is one quoted string split without shell expansion. In-process `take-screen`
    and `take-hid` post declarations as **takes**, recorded as **assignments**,
    and other hosts give them away (DDC `VCP:SRC=VAL` or HID++ `changeHost`)
    when all four switch gates and per-name rate limits in `model/decider.go`
    pass.
  - On Linux, screen give-aways read back whether the monitor left its input and
    retry ignored writes; HID give-aways complete on assignee arrival. Any
    assignment that still fails after retries is notified by its previous
    assignee. macOS also gets `--no-guards` and `--display-match`.
- `activate ID` — makes an identity the owner by hand and has it take, for
  scripts and recovery: against the current owner it re-posts the takes, and
  every other host gives the assignments away again. Fails with a pointer to
  `--force` when the target has no live agent.
- `detect` — prints attached HID devices, suggested `--trigger` names (keyboards
  and HID++ mice), the `--declare-hid` flags for this host's peripherals and the
  `--declare-screen` flag for its monitor: it probes the backend, reports why it
  fails when it does, and names the mapping table when the monitor's brand needs
  one.
- `service <install|print|uninstall> ...` — validates with the `serve`/`connect`
  flag sets and installs, prints, or removes the host's service definition. On
  Linux (`[serve|connect] [args]`) it uses the canonical systemd units from
  `units/`, baking the raw argv into `ExecStart=`: the coordinator step copies
  the binary to `/usr/local/bin/soft-kvm` and writes `/etc/soft-kvm/env`, the
  agent step writes `~/.config/soft-kvm/env` (both `0600`, embedding the
  resolved token value from `SOFTKVM_TOKEN` or `SOFTKVM_TOKEN_FILE`). On macOS
  (client-only: `install [connect flags]`, `print <connect flags>`, `uninstall`;
  `serve` is refused), it registers the enclosing `soft-kvm.app` bundle with
  LaunchServices (`lsregister -f`), writes a `0600` token file under
  `~/Library/Application Support/soft-kvm/token`, installs the user LaunchAgent
  plist in `~/Library/LaunchAgents` with `AssociatedBundleIdentifiers` and
  `SOFTKVM_TOKEN_FILE`, and loads it with `launchctl bootstrap`. Packagers can
  build with `-X main.managedBy=<packager>` (e.g. `nix` in `flake.nix`) to hide
  `service` from `--help` and refuse `service install` — pointing Nix builds to
  `nixosModules.default` and other packagers to their package manager
  (`service
  print` and `service uninstall` remain available if invoked
  directly).
- `version` (also `--version`; no `-v`) — prints build version, commit, and
  target `GOOS/GOARCH` from `runtime/debug.ReadBuildInfo()`, with an optional
  `main.commit` override used only by Nix builds (`nix-<shortRev>`).

`SOFTKVM_TOKEN` or `SOFTKVM_TOKEN_FILE` (env, never a flag; setting both is
refused) is required by `serve`, `activate`, `connect`, and `service install`;
`detect` and `version` need no token. `SOFTKVM_TOKEN_FILE` performs a bounded
read (4 KiB cap), trims trailing `\r\n`, and warns if world-accessible
(`mode & 0o007 != 0`, checked via `f.Stat()` on the open handle so symlinks such
as `sops-nix`/`agenix` `/run/secrets/*` work and NixOS `LoadCredential` POSIX
ACL group bits do not false-positive). The TLS identity and the mDNS `kh=`
fingerprint are deterministic, salt-free functions of the token.
`SOFTKVM_SERVER` and `--server` override discovery.

Per-host state lives under `platform.StateDir()` — `$XDG_STATE_HOME/soft-kvm` on
Linux, `~/Library/Application Support/soft-kvm` on macOS: `agent.json` (what it
handled: the owner and activation whose commands last ran, the seq of each
assignment) and `server` (last address that answered, the discovery cache).

## Code layout

One module, one binary, eleven packages under the root `main`. Per-OS splits use
filename build tags (`*_linux.go`, `*_darwin.go`), never `//go:build` lines.
Layering is a DAG: the leaves (`state`, `identity`, `discover`, `platform`,
`hidpp`, `screen`) import nothing internal; `detect` imports `hidpp`, `platform`
and `screen`; `model` imports `state`; `client` imports `state` and `identity`;
`server` those two and `hidpp` (the channel bound it validates on a take);
`agent` imports `model`, `state`, `client`, `discover`, `hidpp` and `screen`.

| Package    | Files                                               | Concern                                                                                                                                                                                                                            |
| ---------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| (root)     | `main.go`, `log.go`, `service*.go`                  | CLI dispatch, one `flag.FlagSet` per subcommand, token checks, wiring; the terminal log format; the systemd (Linux) and launchd (macOS) service installer                                                                          |
| `state`    | `state.go`                                          | the `/state` wire types — assignments and takes among them — host ID validation (`ValidID`), and atomic JSON persistence                                                                                                           |
| `model`    | `decider.go`                                        | the pure decision state machine, `Decide(now, Observation) ([]Decision, wake)`: no I/O, no goroutines, no clock                                                                                                                    |
| `identity` | `tls.go`                                            | TLS server identity, derived client certificate and `kh=` fingerprint from the shared secret, via `crypto/hkdf`                                                                                                                    |
| `discover` | `discover.go`                                       | mDNS advertise/browse; `Resolver` resolves the server address and caches it (cache path injected)                                                                                                                                  |
| `platform` | `run.go`, `defaults*`, `guard_*`, `term.go`         | the argv runner and SIGTERM-first child-process cancellation; flag defaults; the per-OS `Guard`; whether a writer is someone's terminal                                                                                            |
| `detect`   | `detect.go`, `detect_hid*.go`                       | HID enumeration for the subcommand and its shell-transcript output; the two attach detectors both OSes share                                                                                                                       |
| `hidpp`    | `hidpp.go`                                          | Logitech HID++: device declarations, the `changeHost` send that gives a device away and the presence check `take-hid` and the arrival watcher run, the `detect` probe, and the receiver link notifications the slot detector reads |
| `screen`   | `screen.go`, `screen_*.go`                          | screen declarations, the standard and vendor (`lg`) mapping tables, the `VCP:SRC=VAL` wire form and the per-OS write backends — `ddcutil` on Linux, `IOAVService` on macOS                                                         |
| `client`   | `client.go`                                         | the coordinator's HTTP client                                                                                                                                                                                                      |
| `server`   | `server.go`                                         | the coordinator HTTP service                                                                                                                                                                                                       |
| `agent`    | `agent.go`, `watcher.go`, `worker.go`, `arrival.go` | supervisor, generations, decision loop, claims, the worker that runs commands and gives assignments away, and the arrival watcher; the `Detector` and `Guard` interfaces and the func seams; no policy                             |

The invariants header lives at the top of `agent/agent.go`.
`platform.NewGuard(match, disabled, displays)` returns a concrete per-OS
`Guard`: a no-op on Linux (the always-on desktop has no guards), AC-power and
display checks on macOS. `platform` imports nothing internal, so `main` injects
`screen.DisplayNames` as `displays`. The `Guard` satisfies `agent.Guard`
structurally. `platform.ProgName` (`"go run ."` in a checkout, `"soft-kvm"`
otherwise) is how user-facing messages and transcripts name the binary; only
commands that cross `sudo` or bake into a unit use an absolute path.

## Stack

Go ≥ 1.27 (`go.mod` is the language floor), `CGO_ENABLED=0`, stdlib +
`golang.org/x/sync` (errgroup supervision) + `github.com/grandcat/zeroconf`
(mDNS) + `github.com/telesma-app/hid` (purego FFI: HID attach events on both
OSes) + `github.com/ebitengine/purego` (macOS `IOAVService` DDC/CI). No CLI
framework: stdlib `flag`, one `FlagSet` per subcommand, because pflag's
interspersed parsing would read a `-vcp=…` inside a command as a flag (and
subcommands reject extra trailing arguments so a misplaced flag is never
silently ignored). Logging is `log/slog` to stderr; `SOFTKVM_LOG=debug` lowers
the level. The handler depends on who is reading: a clock, a level and dimmed
attributes when stderr is a terminal, the stdlib logfmt `TextHandler` everywhere
else, so journald and pipes keep the machine-readable form.

## Toolchain

Nothing is guaranteed on `PATH` outside the dev shell — not `go`, not `just`.
Enter it first:

```sh
direnv allow            # or: nix develop ./nix/dev
```

It carries go 1.27, gopls, golangci-lint, just, dprint, reuse, rcodesign, and —
on Linux — ddcutil. The `go 1.27` in `go.mod` is the language floor, not the
toolchain. Non-Nix systems need Go ≥ 1.27, just, dprint and reuse installed by
hand (see `CONTRIBUTING.md`). `nix/dev/flake.nix` provides only the dev/CI
shells and formatter (`unstable.yml` and `stable.yml` run in
`nix develop ./nix/dev#ci`: the same `nix/dev/flake.lock`, without gopls,
ddcutil or a C toolchain, with goreleaser and rcodesign).

The root `flake.nix` is the installable Linux-only flake (`x86_64-linux`,
`aarch64-linux`), exporting `packages`, `apps`, `nixosModules.default`, and
`checks`. It builds with `buildGoModule` (`env.CGO_ENABLED = 0`) and passes
`-X main.commit=${self.shortRev or "dirty"}` (because Nix strips `.git` from
source trees) and `-X main.managedBy=nix` (hiding `service` from `--help` and
refusing `service install` in favor of `nixosModules.default`) — GoReleaser
still uses zero `-X` ldflags, and no Markdown file is ever compiled into any
binary.

## Commands

`just` lists the recipes. The gate is `just check` (`lint` + `fmt-check` +
`test-unit`); `just ship` runs it before pushing.

| Recipe                        | Runs                                            |
| ----------------------------- | ----------------------------------------------- |
| `just test-unit`              | `go test -v ./...`                              |
| `just lint`                   | `golangci-lint run ./...`, `reuse lint --lines` |
| `just fmt`                    | `go fmt ./...`, `dprint fmt`                    |
| `just fmt-check`              | `gofmt -l`, `dprint check`                      |
| `just build` / `just release` | `CGO_ENABLED=0 go build -o soft-kvm .`          |

Three of those surprise people:

- **`reuse lint` fails on any file with no SPDX header.** Every new file opens
  with the three-line header `main.go` carries. `REUSE.toml` blankets the tree,
  but the closest annotation wins, so a file's own header is what shows up.
- **`dprint fmt` reflows Markdown to 80 columns** (`textWrap: always`). Touch
  any Markdown file, run only `go fmt`, and `just check` fails on formatting.
- **golangci-lint findings are advisory today** — the recipe ends it with
  `|| true`, so only `reuse lint` can fail `just lint`. Read the findings
  anyway; a change that adds any does not ship.

## Testing

- `just test-unit` (`go test -v ./...`); also run `go test -race ./...` — the
  long-poll broadcast channel is the main place a race is plausible.
- **`Decider.Decide` table tests are the bulk of the suite**
  (`model/decider_test.go`) — covering every switch-authorisation gate
  combination (owner/assignee match, unseen `seq`, assignee liveness, no pending
  local claim, rate limits) and edge case (restarts, bounce-backs, retries,
  arrival windows, sleep) with no clock, no processes, and no sockets.
- Server tests run the real handler under `httptest.NewServer` with the real
  client pointed at it: a mocked client would test the mock. State persistence
  is tested against the real implementation using `t.TempDir()`.
- **Interface rule:** an interface earns its place only when two real
  implementations exist. `agent.Detector` and `agent.Guard` have them; the
  command runner, screen writes, and HID++ operations have one real
  implementation each, so their seams are func types and test fakes are funcs.
- Not unit-tested: actual monitor DDC writes, HID++ device sends, and live OS
  HID event streams — those require physical hardware and are verified manually
  against the assembled setup.
- Test behavior and invariants, not wording or constants — better no test than a
  change detector.

## Version control

Colocated **jj (Jujutsu) + git** repo — `.jj/` is the source of truth. Never run
mutating git commands (`git commit/rebase/checkout/branch/reset/switch`); use
jj. Read-only git (`log`, `diff`, `status`, `show`) and `gh` are fine.

Workflow:

- `jj new 'trunk()'`, hack, `jj describe -m "<type>: <summary>"`.
- `just ship [rev]` — runs `check`, fetches and rebases onto `trunk()`, runs
  `nix flake check` and `nix build --no-link .#default` on Linux when `nix` is
  installed (catching a broken NixOS module or stale `vendorHash` before
  pushing), advances `master` to `rev` (default: `@` if non-empty, else `@-`),
  and pushes `master`.
- `just sync` — fetches `origin` and rebases `@`'s stack onto `trunk()`.

jj sharp edges:

- `just ship` pushes every commit in `trunk()..rev` — move unrelated work off
  the stack before shipping (`jj rebase -r <rev> -d 'trunk()'`).
- `just sync` only rebases the stack holding `@`; rebase other heads explicitly:
  `jj rebase -b <head> -d 'trunk()' --skip-emptied`.
- Any jj operation is undoable: `jj op log`, then `jj undo` or
  `jj op restore <id>`.
- The `.githooks/pre-commit` formatting check hangs off `git commit`, which this
  workflow never runs. `just check` is the only thing that actually guards a
  push.

Two workflows publish binaries:

- `unstable.yml` triggers on a commit to master that changes a non-Markdown
  file: it runs `just test-unit` on `macos-latest` (`darwin-test`, exercising
  `*_darwin_test.go` including `TestLoadIOKit`), then on `ubuntu-latest` runs
  `just check`, `nix flake check`, and `nix build --no-link .#default`, builds
  with goreleaser, and replaces the rolling `unstable` pre-release and tag with
  the result.
- `stable.yml` triggers on a commit to master that changes `CHANGELOG.md`: it
  reads the top `## vX.Y.Z` heading, tags that commit and builds the release
  from the tag, so Go stamps the version into the binary (GoReleaser uses zero
  `-X` ldflags; only root `flake.nix` passes `-X main.commit` because Nix strips
  `.git` and `-X main.managedBy=nix`, and no Markdown file is ever compiled into
  any binary). It fails without tagging unless the commit differs from the
  `unstable` tag only in Markdown files: the release binaries are rebuilt from
  the source of the `unstable` build you tested, with the same
  `nix/dev/flake.lock`. Both workflows spell out that Markdown set,
  `unstable.yml` as `paths-ignore` and `stable.yml` as its diff guard; change
  them together.
- Both `unstable.yml` and `stable.yml` run release builds in
  `environment: release` (so the signing secrets stay scoped to `master`), pin
  their GitHub Actions to commit SHAs (updated monthly via
  `.github/dependabot.yml`), and package `darwin/arm64` (Apple Silicon only:
  `IOAVService` does not exist on Intel) as a minimal `soft-kvm.app` bundle via
  GoReleaser's post-build hook `sh deploy/sign-darwin.sh` (using
  `deploy/Info.plist` and `rcodesign` from `nix/dev#ci` offline with
  `--timestamp-url none`, bundle identifier `io.github.unbrice.soft-kvm`). The
  `.app` bundle is required so LaunchServices indexes
  `io.github.unbrice.soft-kvm` for macOS 15+ Local Network privacy under a user
  LaunchAgent (installed via `soft-kvm service install`). On `unbrice/soft-kvm`,
  both `unstable.yml` and `stable.yml` require `SOFTKVM_RELEASE_MACOS_SIGN_P12`
  and `SOFTKVM_RELEASE_MACOS_SIGN_PASSWORD` and fail fast if either is missing;
  on forks, an unset `SOFTKVM_RELEASE_MACOS_SIGN_P12` emits a workflow warning
  and ad-hoc signs `soft-kvm.app`, while `SOFTKVM_RELEASE_MACOS_SIGN_P12`
  without `SOFTKVM_RELEASE_MACOS_SIGN_PASSWORD` fails fast.
- The release skill (`.agents/skills/release/SKILL.md`) writes the changelog
  section with you and ships it; nobody tags or edits a release by hand. Archive
  names carry no version, so
  `releases/latest/download/soft-kvm_<os>_<arch>.tar.gz` links survive each
  release.

## Permissions

**Allowed:** read files, `go test`, `just test-unit`, `just lint`, `just fmt`,
`just check`, `nix develop ./nix/dev`.

**Require approval:** anything that pushes or opens PRs (`jj git push`,
`just ship`, `git push`), adding or removing dependencies, `.github/` changes,
`flake.nix` and `flake.lock` changes, destructive ops.

## Conventions

- **Commits:** `<type>: <summary>` (imperative). Types:
  `feat fix refactor docs test chore style perf`. Body: explain *why*, in bullet
  points. Ends with the DCO sign-off
  `Signed-off-by: Brice Arnould <brice@vleu.net>` (see `CONTRIBUTING.md` —
  dual-licensed MIT OR Apache-2.0, DCO sign-off required, no GPG key needed).
- **AI attribution:** `AI_POLICY.md` binds whoever triggers the ship — read the
  full diff, be able to explain it, flag a substantially AI-generated change in
  the commit description with `AI-generated.` (adding `, reviewed by committer.`
  on review feedback) above `Signed-off-by:`. Do not name the model.
- **Code style:** idiomatic Go, zero CGO, `go fmt`. Terse, self-contained doc
  comments explaining invariants and why. Each file opens with a one-line
  `// file.go: <concern>` comment.
- **Naming:** a name says what the thing is. Define it in one sentence, and grep
  the codebase for it and for its competitors to avoid clashes. Prefer the
  hardware's or the standard's own term (Easy-Switch channel, Input Source,
  `changeHost`), then the plain word a user would say. One word, one meaning
  across code, docs and logs: the owner *takes*, every other host *gives away*,
  the server keeps *assignments*. Read a name where it is used: `Decision`
  fields are imperatives, `Observation` fields past tense. Plain words over
  jargon whose everyday reading misleads (`pausedUntil`, not `openUntil`).
  Structure over flags: no mutually exclusive bools, no kind inferred by
  elimination. A function name covers everything it does. `now time.Time` is a
  first parameter, after `ctx`.
- **Layering:** state lives with what it describes, and callers ask it rather
  than reach into it — `m.job.settled(...)`, not a loop over its tasks; no field
  set as a side effect of another function. The kind of a thing is its type: one
  struct per kind, held in typed fields (`job.commands`, `job.assignments`),
  never a mixed list read through its first element.
- **State:** store what happened, derive what to do. A deadline is a past event
  plus a configured duration, computed when read (`lastIssued` plus
  `RetrySpacing`); what is called for is recomputed from the facts each time
  (reconcile runs whenever the decider is idle), so nothing scheduled goes
  stale. A stored intention needs a reason, such as an edge with no level to
  derive it from (`pendingAttach`, cleared on claim or detach).
- **Cancellation:** `signal.NotifyContext` in `main`, one context down through
  everything; `context.Context` is a first parameter, never a struct field.
  Three blocking paths need explicit wiring:
  1. **HID watcher (`detect/detect_hid.go`):** the library's event loop runs on
     a locked OS thread (`CFRunLoop` on macOS, netlink poll on Linux) that
     context cancellation cannot reach; defer `Watcher.Close()` to unblock it.
  2. **Child processes (`platform/run.go`):** override `cmd.Cancel` to send
     `SIGTERM` and set `cmd.WaitDelay = 2 * time.Second` so `SIGKILL` is the
     fallback and cannot cut `ddcutil` mid-I²C transaction.
  3. **In-flight `/wait` long-polls (`server/server.go`):** set
     `http.Server.BaseContext` to the process context so shutdown cancels active
     50 s long-polls immediately instead of stalling `srv.Shutdown`.
- **Docs:** 80 columns, sentence case in headings, `dprint fmt` before
  committing. No sections that collect deferred or rejected content — "Open
  items", "Alternatives considered", "Ideas discarded". Put each fact where it
  is read: rationale and footguns belong in the doc comment beside the code they
  govern.

## Security

- The shared secret comes from `SOFTKVM_TOKEN` or `SOFTKVM_TOKEN_FILE` (setting
  both is refused) — never a CLI flag, so it stays out of process lists and
  shell history. `SOFTKVM_TOKEN_FILE` reads with a 4 KiB cap and warns if the
  opened file is world-accessible (`mode & 0o007 != 0`, checked via `f.Stat()`
  so symlinks resolve to the secret target and systemd `LoadCredential` POSIX
  ACL group bits do not trigger false warnings).
- Tokens under 16 chars are rejected, under 32 warn: the TLS identity and the
  mDNS `kh=` fingerprint are deterministic, salt-free HKDF derivations of the
  token (so both peers derive identical certs without a broadcast salt), meaning
  a weak token is one offline dictionary pass from compromise. Generate with
  `openssl rand -hex 32`.
- With `service install`, the resolved token value is written into two `0600`
  env files, one per role: `/etc/soft-kvm/env` (root-only, read by PID 1 for the
  coordinator unit) and `~/.config/soft-kvm/env` (per-user, read by the user
  manager for the agent unit); `service install` re-renders them from the
  embedded templates (rotating a source `SOFTKVM_TOKEN_FILE` later requires
  re-running install or editing the env file). Under `nixosModules.default`,
  `serve` passes `tokenFile` via systemd `LoadCredential` and `connect` reads a
  user-readable `tokenFile` directly via `SOFTKVM_TOKEN_FILE`.
- The `-A`/`-D` commands are argv slices — `connect` splits each flag's string
  with no expansion — never shell strings. `--notify-cmd` is the exception: its
  per-OS defaults carry shell quoting, so it runs as `sh -c <string>`.
- A take relays data, never a command: a host writes only the `VCP:SRC` pairs
  its built-in tables list (blocking dangerous VCP features such as factory
  reset `0x04` or power `0xD6`), and sends only a peripheral it declared, to
  channel 1-3.
- Pure Go dependencies only, `CGO_ENABLED=0`.
