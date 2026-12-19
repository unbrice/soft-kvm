// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// service_linux.go: the service subcommand — systemd install, print, and uninstall.

package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/unbrice/soft-kvm/detect"
	"github.com/unbrice/soft-kvm/platform"
)

// Canonical systemd unit and env-file templates, embedded so the installed
// binary renders the exact units and env files that distribution packaging uses.
//
//go:embed units/soft-kvm.service units/soft-kvm-serve.service deploy/env.serve.example deploy/env.connect.example
var serviceFiles embed.FS

// serveBinPath is where install serve copies the binary; the coordinator
// unit bakes it (its ProtectHome=yes rules out a binary under home).
const (
	serveBinPath    = "/usr/local/bin/soft-kvm"
	serveUnitPath   = "/etc/systemd/system/soft-kvm-serve.service"
	serveEnvDir     = "/etc/soft-kvm"
	connectUnitPath = ".config/systemd/user/soft-kvm.service"
	connectEnvDir   = ".config/soft-kvm"

	// unitSettle is how long install waits before asking whether the unit is
	// still up. `systemctl start` returns as soon as a Type=simple service has
	// forked, so a unit that exits immediately — a rejected token, a device
	// that is not there — reports success and only then starts crash-looping
	// against Restart=always.
	unitSettle = 2 * time.Second
)

// serviceEnv bundles the filesystem root and OS hooks for service install and
// uninstall so tests can run against an isolated t.TempDir() with stubbed
// systemctl instead of touching host paths or leaking state across tests.
type serviceEnv struct {
	root         string
	managedBy    string
	unitSettle   time.Duration
	getEuid      func() int
	runSystemctl func(ctx context.Context, args ...string) (string, error)
	journalTail  func(ctx context.Context, scope []string, unit string) string
}

func defaultServiceEnv() serviceEnv {
	return serviceEnv{
		managedBy:    managedBy,
		unitSettle:   unitSettle,
		getEuid:      os.Geteuid,
		runSystemctl: execSystemctl,
		journalTail:  execJournalTail,
	}
}

func (e serviceEnv) path(p string) string { return filepath.Join(e.root, p) }

// execSystemctl invokes systemctl and returns its combined output alongside
// any error, since install verification reads what `is-active` printed.
func execSystemctl(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// execJournalTail returns the unit's last log lines for an install that did
// not stay active. journalctl takes --user in the same spelling systemctl does.
func execJournalTail(ctx context.Context, scope []string, unit string) string {
	args := slices.Concat(scope, []string{"--no-pager", "-n", "20", "-u", unit})
	out, err := exec.CommandContext(ctx, "journalctl", args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return fmt.Sprintf("(journalctl -u %s failed: %v)", unit, err)
	}
	return strings.TrimRight(string(out), "\n")
}

func (e serviceEnv) systemctl(ctx context.Context, scope []string, args ...string) (string, error) {
	return e.runSystemctl(ctx, slices.Concat(scope, args)...)
}

// verifyUnit reports whether the unit is running, and prints the tail of
// its journal when it is not: the moment the person who typed install is
// still watching is the moment to tell them.
func (e serviceEnv) verifyUnit(ctx context.Context, scope []string, unit string) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-time.After(e.unitSettle):
	}
	out, _ := e.systemctl(ctx, scope, "is-active", unit)
	state := strings.TrimSpace(out)
	if state == "active" {
		slog.Info("service is running", "unit", unit)
		return nil
	}
	fmt.Fprintln(os.Stderr, e.journalTail(ctx, scope, unit))
	return fmt.Errorf("%s is %q, not active — the log above says why", unit, state)
}

func serviceCmd(ctx context.Context, args []string) error {
	if len(args) == 0 {
		serviceUsageTo(os.Stderr)
		return errUsage
	}
	env := defaultServiceEnv()
	op, rest := args[0], args[1:]
	switch op {
	case "help", "-h", "--help":
		serviceUsageTo(os.Stdout)
		return errHelp
	case "install":
		return env.install(ctx, rest)
	case "print":
		return env.print(os.Stdout, rest)
	case "uninstall":
		return env.uninstall(ctx, rest)
	default:
		serviceUsageTo(os.Stderr)
		return errUsage
	}
}

func serviceUsage() { serviceUsageTo(os.Stderr) }

func serviceUsageTo(w io.Writer) {
	_, _ = fmt.Fprintf(w, `Usage: %s service <command> [serve|connect] [args]

Manage systemd units for soft-kvm (Linux).

Commands:
  install [serve|connect] [args]  Install and enable unit (no role: setup guide)
  print [serve|connect] [args]    Render unit to stdout (no root/token checks)
  uninstall [serve|connect]       Disable and remove unit (keeps env & binary)
`, platform.ProgName)
}

// selfExecutable resolves the running binary's absolute path:
// os.Executable, with exec.LookPath(os.Args[0]) as the fallback.
func selfExecutable() (string, error) {
	if p, err := os.Executable(); err == nil {
		return p, nil
	}
	p, err := exec.LookPath(os.Args[0])
	if err != nil {
		return "", fmt.Errorf("cannot resolve the running binary's path: %w", err)
	}
	return p, nil
}

// checkInstallManaged refuses service install when the binary was built with
// -X main.managedBy=<packager> so Nix and distro packages manage services
// through their package manager instead of writing unmanaged units.
func checkInstallManaged(managed string) error {
	switch managed {
	case "":
		return nil
	case "nix":
		return errors.New("service install is disabled in this nix package; configure services.soft-kvm via nixosModules.default instead")
	default:
		return fmt.Errorf("service install is disabled in this %s package; manage the service through your package manager instead", managed)
	}
}

// quoteSystemdArg quotes one raw argument for a unit's ExecStart line:
// plain tokens pass through; empty tokens and tokens containing whitespace,
// quotes or a backslash are wrapped in "..." with \ and " escaped; % is
// always doubled (specifier expansion); $ is always doubled (${VAR} expands
// even inside quotes); a standalone ; becomes \; (command separator). A
// newline or carriage return has no unit-file representation and is refused.
// The escaping applies to baked arguments only — template specifiers such as
// %h pass through renderUnit untouched.
func quoteSystemdArg(arg string) (string, error) {
	if strings.ContainsAny(arg, "\n\r") {
		return "", fmt.Errorf("argument %q contains a newline, which cannot be represented in a systemd unit", arg)
	}
	arg = strings.ReplaceAll(arg, "%", "%%")
	arg = strings.ReplaceAll(arg, "$", "$$")
	if arg == ";" {
		return `\;`, nil
	}
	if arg == "" || strings.ContainsAny(arg, " \t\v\f\"'\\") {
		arg = strings.ReplaceAll(arg, `\`, `\\`)
		arg = strings.ReplaceAll(arg, `"`, `\"`)
		return `"` + arg + `"`, nil
	}
	return arg, nil
}

// renderUnit substitutes __SOFTKVM_BIN__ and __ARGS__ (the binary path and
// each raw argument through quoteSystemdArg, space-joined). Anything else in
// the template — including the %h specifier — passes through untouched.
func renderUnit(tpl, bin string, args []string) (string, error) {
	qbin, err := quoteSystemdArg(bin)
	if err != nil {
		return "", err
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		q, err := quoteSystemdArg(a)
		if err != nil {
			return "", err
		}
		quoted[i] = q
	}
	return strings.NewReplacer(
		"__SOFTKVM_BIN__", qbin,
		"__ARGS__", strings.Join(quoted, " "),
	).Replace(tpl), nil
}

// renderEnv substitutes __SOFTKVM_TOKEN__.
func renderEnv(tpl, token string) string {
	return strings.ReplaceAll(tpl, "__SOFTKVM_TOKEN__", token)
}

// checkSystemdArgs rejects any argument that cannot be represented safely in
// a systemd unit's ExecStart line.
func checkSystemdArgs(args []string) error {
	for _, a := range args {
		if _, err := quoteSystemdArg(a); err != nil {
			return err
		}
	}
	return nil
}

// validateServeArgs checks serve's raw arguments against systemd quoting rules
// and serve's own flag and address validation.
func validateServeArgs(args []string) error {
	if err := checkSystemdArgs(args); err != nil {
		return err
	}
	fs, _, err := newServeFlagSet()
	if err != nil {
		return err
	}
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if err := rejectExtraArgs("serve", fs.Args(), 1); err != nil {
		return err
	}
	_, _, err = serveListenAddr(fs.Arg(0))
	return err
}

// validateConnectArgs checks connect's raw arguments against systemd quoting
// rules and connect's own flag and wiring validation.
func validateConnectArgs(args []string) error {
	if err := checkSystemdArgs(args); err != nil {
		return err
	}
	fs, v := newConnectFlagSet()
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	_, err := validateConnect(fs, v)
	return err
}

// validateServeInstall checks prerequisites and resolves the token without
// reading process environment, so tests exercise it as any user. It checks
// packager management and euid before reading tokenFile so a packaged build or
// non-root caller never hits a misleading permission error on a root-owned
// secret. Returns the resolved token value.
func validateServeInstall(euid int, managed, token, tokenFile string, args []string) (string, error) {
	if err := checkInstallManaged(managed); err != nil {
		return "", err
	}
	if euid != 0 {
		return "", fmt.Errorf("service install serve must run as root: it writes %s, %s/env and %s", serveBinPath, serveEnvDir, serveUnitPath)
	}
	resolved, err := resolveToken(token, tokenFile)
	if err != nil {
		return "", err
	}
	if err := validateServeArgs(args); err != nil {
		return "", err
	}
	return resolved, nil
}

// validateConnectInstall checks prerequisites and resolves the token — see
// validateServeInstall.
func validateConnectInstall(euid int, managed, token, tokenFile string, args []string) (string, error) {
	if err := checkInstallManaged(managed); err != nil {
		return "", err
	}
	if euid == 0 {
		return "", errors.New("service install connect must run as your regular user, not root: it writes a user unit and ~/.config/soft-kvm/env")
	}
	resolved, err := resolveToken(token, tokenFile)
	if err != nil {
		return "", err
	}
	if err := validateConnectArgs(args); err != nil {
		return "", err
	}
	return resolved, nil
}

// install runs `soft-kvm service install [serve|connect|--] [args]`.
// Packager-managed builds (non-empty managedBy) are refused up front so users
// are pointed at nixosModules.default or their package manager instead of
// unmanaged unit installation. Without serve or connect, it renders the
// install walkthrough — with placeholders when given no arguments, or with the
// validated connect flags filled in after `--`. All validation happens before
// any write or systemctl call.
func (e serviceEnv) install(ctx context.Context, args []string) error {
	if err := checkInstallManaged(e.managedBy); err != nil {
		return err
	}
	if len(args) == 0 {
		return printInstallGuidance(nil)
	}
	kind, rawArgs := args[0], args[1:]
	switch kind {
	case "serve":
		return e.installServe(ctx, rawArgs)
	case "connect":
		return e.installConnect(ctx, rawArgs)
	case "--":
		return printInstallGuidance(rawArgs)
	default:
		serviceUsage()
		return errUsage
	}
}

// bareInstallGuidance and filledInstallGuidance are the two steps of the
// install walkthrough, shaped as shell transcripts: the prose is #-comments
// and the commands sit at column 0, so the output survives a pipe into a
// file and can be edited into a setup script. The trial commands use
// platform.ProgName ("go run ." in a checkout, "soft-kvm" otherwise); the
// install commands use the resolved running binary path so sudo finds it
// despite secure_path and agent-only hosts that skip `install serve` do not
// get a broken /usr/local/bin/soft-kvm path.
const bareInstallGuidance = `# soft-kvm runs as two services: one coordinator, one agent per host.
# Both read the shared secret from SOFTKVM_TOKEN.

# GENERATE A SHARED SECRET once, then copy this value to your other
# hosts — re-running this line there would generate a different one.
export SOFTKVM_TOKEN=$(openssl rand -hex 32)

# DETECT THIS HOST'S WIRING, choose a trigger and complete any ⚠️ notes.
%[1]s detect

# TRY YOUR SETTINGS before baking them into units: run the coordinator in
# one terminal and the agent in another.
%[1]s serve
%[1]s connect --trigger KEYBOARD_FROM_DETECT \
  --declare-hid 'KEYBOARD_FROM_DETECT VID:PID' \
  --declare-screen 'NAME INPUT' -A take-screen

# INSTALL COORDINATOR once per group of hosts, on an always-on host of
# your LAN, as root; hosts that only run an agent skip it. This command
# installs /usr/local/bin/soft-kvm, /etc/soft-kvm/env and the system unit.
sudo --preserve-env=SOFTKVM_TOKEN \
  %[2]s service install serve
sudo systemctl daemon-reload

# ONCE IT WORKS, re-run with the chosen connect flags to print the
# service installation commands.
%[1]s service install -- --trigger KEYBOARD_FROM_DETECT \
  --declare-hid 'KEYBOARD_FROM_DETECT VID:PID' \
  --declare-screen 'NAME INPUT' -A take-screen
`

const filledInstallGuidance = `# soft-kvm runs as two services: one coordinator, one agent per host.
# Both read the shared secret from SOFTKVM_TOKEN.

# GENERATE A SHARED SECRET once, then copy this value to your other
# hosts — re-running this line there would generate a different one.
export SOFTKVM_TOKEN=$(openssl rand -hex 32)

# INSTALL COORDINATOR once per group of hosts, on an always-on host of
# your LAN, as root; hosts that only run an agent skip it. This command
# installs /usr/local/bin/soft-kvm, /etc/soft-kvm/env and the system unit.
sudo --preserve-env=SOFTKVM_TOKEN \
  %[1]s service install serve
sudo systemctl daemon-reload

# INSTALL AGENT on every host, as your regular user. This command writes
# ~/.config/soft-kvm/env and a user unit that runs the binary you invoke
# it with (use /usr/local/bin/soft-kvm here if you installed the
# coordinator above and plan to remove the downloaded binary).
%[1]s service install connect \
  %[2]s
systemctl --user daemon-reload

# Optional, once the services are installed:

# START THE AGENT AT BOOT, before anyone logs in.
loginctl enable-linger

# CHECK THAT BOTH SERVICES CAME UP.
systemctl status soft-kvm-serve
systemctl --user status soft-kvm
`

var plainShellArg = regexp.MustCompile(`^[A-Za-z0-9_.,:/=-]+$`)

func quoteShellArg(arg string) string {
	if plainShellArg.MatchString(arg) {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

func renderInstallGuidance(bin string, connectArgs []string) (string, error) {
	if strings.ContainsAny(bin, "\n\r") {
		return "", fmt.Errorf("binary path %q contains a newline", bin)
	}
	qbin := quoteShellArg(bin)
	if connectArgs == nil {
		return fmt.Sprintf(bareInstallGuidance, platform.ProgName, qbin), nil
	}
	if err := validateConnectArgs(connectArgs); err != nil {
		return "", err
	}
	quoted := make([]string, len(connectArgs))
	for i, a := range connectArgs {
		quoted[i] = quoteShellArg(a)
	}
	return fmt.Sprintf(filledInstallGuidance, qbin, strings.Join(quoted, " ")), nil
}

func printInstallGuidance(connectArgs []string) error {
	self, err := selfExecutable()
	if err != nil {
		return err
	}
	body, err := renderInstallGuidance(self, connectArgs)
	if err != nil {
		return err
	}
	fmt.Print(detect.Dim(os.Stdout, body))
	return nil
}

// installServe installs the coordinator binary, 0600 env file, and system unit.
// When the token came from SOFTKVM_TOKEN_FILE, its resolved value is embedded
// into /etc/soft-kvm/env (preserving DynamicUser=yes and ProtectHome=yes), so
// rotating the source file later requires re-running install or editing the
// env file.
func (e serviceEnv) installServe(ctx context.Context, rawArgs []string) error {
	tokenFile := os.Getenv("SOFTKVM_TOKEN_FILE")
	token, err := validateServeInstall(e.getEuid(), e.managedBy, os.Getenv("SOFTKVM_TOKEN"), tokenFile, rawArgs)
	if err != nil {
		if !errors.Is(err, errTokenMissing) {
			return err
		}
		self, selfErr := selfExecutable()
		if selfErr != nil {
			return err
		}
		return fmt.Errorf("%w\nhint: run `sudo --preserve-env=SOFTKVM_TOKEN %s service install serve ...` (or `SOFTKVM_TOKEN_FILE`) so the token reaches the install", err, quoteShellArg(self))
	}

	self, err := selfExecutable()
	if err != nil {
		return err
	}

	unitTpl, err := serviceFiles.ReadFile("units/soft-kvm-serve.service")
	if err != nil {
		return err
	}
	binPath := e.path(serveBinPath)
	unit, err := renderUnit(string(unitTpl), binPath, rawArgs)
	if err != nil {
		return err
	}
	envTpl, err := serviceFiles.ReadFile("deploy/env.serve.example")
	if err != nil {
		return err
	}

	if filepath.Clean(self) != binPath {
		if err := copyExecutable(self, binPath); err != nil {
			return fmt.Errorf("copying the binary to %s: %w", binPath, err)
		}
		slog.Info("installed binary", "path", binPath)
	} else {
		slog.Info("binary already installed", "path", binPath)
	}

	envPath := e.path(filepath.Join(serveEnvDir, "env"))
	if err := writeAtomic(envPath, strings.NewReader(renderEnv(string(envTpl), token)), 0o600); err != nil {
		return err
	}
	slog.Info("wrote env file", "path", envPath, "mode", "0600", "note", "re-running install re-renders it from the template and discards hand edits (e.g. SOFTKVM_LOG)")
	if tokenFile != "" {
		slog.Info("copied token value from SOFTKVM_TOKEN_FILE into env file; rotating the source file later requires re-running install or editing the env file", "source", tokenFile, "path", envPath)
	}

	if err := writeAtomic(e.path(serveUnitPath), strings.NewReader(unit), 0o644); err != nil {
		return err
	}

	if _, err := e.systemctl(ctx, nil, "daemon-reload"); err != nil {
		return err
	}
	if _, err := e.systemctl(ctx, nil, "enable", "--now", "soft-kvm-serve"); err != nil {
		return err
	}
	return e.verifyUnit(ctx, nil, "soft-kvm-serve")
}

// installConnect installs the agent 0600 env file and user unit. When the
// token came from SOFTKVM_TOKEN_FILE, its resolved value is embedded into
// ~/.config/soft-kvm/env, so rotating the source file later requires
// re-running install or editing the env file.
func (e serviceEnv) installConnect(ctx context.Context, rawArgs []string) error {
	tokenFile := os.Getenv("SOFTKVM_TOKEN_FILE")
	token, err := validateConnectInstall(e.getEuid(), e.managedBy, os.Getenv("SOFTKVM_TOKEN"), tokenFile, rawArgs)
	if err != nil {
		return err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	self, err := selfExecutable()
	if err != nil {
		return err
	}
	unitTpl, err := serviceFiles.ReadFile("units/soft-kvm.service")
	if err != nil {
		return err
	}
	unit, err := renderUnit(string(unitTpl), self, rawArgs)
	if err != nil {
		return err
	}
	envTpl, err := serviceFiles.ReadFile("deploy/env.connect.example")
	if err != nil {
		return err
	}

	envPath := filepath.Join(home, connectEnvDir, "env")
	if err := writeAtomic(envPath, strings.NewReader(renderEnv(string(envTpl), token)), 0o600); err != nil {
		return err
	}
	slog.Info("wrote env file", "path", envPath, "mode", "0600")
	if tokenFile != "" {
		slog.Info("copied token value from SOFTKVM_TOKEN_FILE into env file; rotating the source file later requires re-running install or editing the env file", "source", tokenFile, "path", envPath)
	}

	unitPath := filepath.Join(home, connectUnitPath)
	if err := writeAtomic(unitPath, strings.NewReader(unit), 0o644); err != nil {
		return err
	}

	scope := []string{"--user"}
	if _, err := e.systemctl(ctx, scope, "daemon-reload"); err != nil {
		return err
	}
	if _, err := e.systemctl(ctx, scope, "enable", "--now", "soft-kvm"); err != nil {
		return err
	}
	if err := e.verifyUnit(ctx, scope, "soft-kvm"); err != nil {
		return err
	}
	fmt.Println("To start the agent at boot without logging in: loginctl enable-linger")
	return nil
}

// print renders the unit install would write — same argument validation and
// rendering — but performs no managedBy, euid, token, or on-disk checks and
// writes nothing: the unit goes to w for review or piping.
func (e serviceEnv) print(w io.Writer, args []string) error {
	if len(args) == 0 {
		serviceUsage()
		return errUsage
	}
	kind, rawArgs := args[0], args[1:]
	var (
		tplName string
		bin     string
	)
	switch kind {
	case "serve":
		if err := validateServeArgs(rawArgs); err != nil {
			return err
		}
		tplName = "units/soft-kvm-serve.service"
		bin = serveBinPath
	case "connect":
		if err := validateConnectArgs(rawArgs); err != nil {
			return err
		}
		tplName = "units/soft-kvm.service"
		self, err := selfExecutable()
		if err != nil {
			return err
		}
		bin = self
	default:
		serviceUsage()
		return errUsage
	}
	unitTpl, err := serviceFiles.ReadFile(tplName)
	if err != nil {
		return err
	}
	unit, err := renderUnit(string(unitTpl), bin, rawArgs)
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(w, unit)
	return err
}

// uninstall disables and removes the unit; the env files and
// /usr/local/bin/soft-kvm are left untouched.
func (e serviceEnv) uninstall(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "serve" && args[0] != "connect") {
		serviceUsage()
		return errUsage
	}
	if err := rejectExtraArgs("service uninstall", args, 1); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return errUsage
	}
	var (
		scope    []string
		unit     string
		unitPath string
	)
	if args[0] == "serve" {
		unitPath = e.path(serveUnitPath)
		if e.getEuid() != 0 {
			return fmt.Errorf("service uninstall serve must run as root: it disables soft-kvm-serve and removes %s", unitPath)
		}
		unit = "soft-kvm-serve"
	} else {
		if e.getEuid() == 0 {
			return errors.New("service uninstall connect must run as your regular user, not root: it removes a user unit under ~/.config/systemd/user")
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		scope, unit, unitPath = []string{"--user"}, "soft-kvm", filepath.Join(home, connectUnitPath)
	}
	return e.uninstallUnit(ctx, scope, unit, unitPath)
}

// uninstallUnit disables unit, removes unitPath, and reloads systemd. If
// disable fails (e.g. a broken or already-unloaded unit), it still removes
// the unit file and reloads systemd so stale files are not left behind.
func (e serviceEnv) uninstallUnit(ctx context.Context, scope []string, unit, unitPath string) error {
	var errs []error
	if _, err := e.systemctl(ctx, scope, "disable", "--now", unit); err != nil {
		slog.Warn("systemctl disable failed; continuing to remove unit file", "unit", unit, "error", err)
		errs = append(errs, err)
	}
	if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if _, err := e.systemctl(ctx, scope, "daemon-reload"); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// writeAtomic creates parent directories if needed and replaces path via a
// synced temp file in the same directory with explicit perm, so a crash never
// leaves a partial file and an existing looser file cannot keep wider mode.
func writeAtomic(path string, r io.Reader, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, r); err != nil {
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// copyExecutable copies src to dest atomically with mode 0755.
func copyExecutable(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	return writeAtomic(dest, in, 0o755)
}
