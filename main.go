// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// main.go: CLI dispatch, subcommand flag sets, and wiring.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/unbrice/soft-kvm/agent"
	"github.com/unbrice/soft-kvm/client"
	"github.com/unbrice/soft-kvm/detect"
	"github.com/unbrice/soft-kvm/discover"
	"github.com/unbrice/soft-kvm/hidpp"
	"github.com/unbrice/soft-kvm/identity"
	"github.com/unbrice/soft-kvm/model"
	"github.com/unbrice/soft-kvm/platform"
	"github.com/unbrice/soft-kvm/screen"
	"github.com/unbrice/soft-kvm/server"
	"github.com/unbrice/soft-kvm/state"
)

// commit is set via -X main.commit=<rev> on builds without .git (e.g. Nix).
var commit string

// managedBy is set via -X main.managedBy=<packager> to hide and disable service install.
var managedBy string

// errUsage marks flag-parse failures: the FlagSet has already printed the
// error and its defaults, so main only sets the exit code.
var errUsage = errors.New("usage")

// errToken marks shared-secret configuration errors (exit code 2).
var errToken = errors.New("invalid shared token")

// tokenError wraps err so errors.Is(err, errToken) matches without prepending errToken's text.
type tokenError struct {
	err error
}

func (e *tokenError) Error() string        { return e.err.Error() }
func (e *tokenError) Unwrap() error        { return e.err }
func (e *tokenError) Is(target error) bool { return target == errToken }

func tokenErrorf(format string, args ...any) error {
	return &tokenError{err: fmt.Errorf(format, args...)}
}

// errTokenMissing marks the case where neither token env var is set.
var errTokenMissing error = &tokenError{err: errors.New("SOFTKVM_TOKEN or SOFTKVM_TOKEN_FILE is required")}

// errHelp marks -h/--help. The FlagSet has printed the usage, and asking
// for help is not a failure: main exits 0.
var errHelp = errors.New("help requested")

// parseArgs parses with fs, separating a help request from a real usage
// error — flag.Parse reports both as an error, and only one of them is one.
func parseArgs(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, flag.ErrHelp):
		return errHelp
	default:
		return errUsage
	}
}

// newLogHandler picks the log format for w: the human-readable console format
// when w is a terminal, and logfmt otherwise so pipes, journald, and
// LaunchAgent log files keep machine-readable output.
func newLogHandler(w *os.File, level slog.Leveler) slog.Handler {
	if platform.IsTerminal(w) {
		return newConsoleHandler(w, level, platform.WantsColor(w))
	}
	return slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})
}

// printFlags renders a FlagSet's flags with the double-dash spelling every
// example uses; flag.PrintDefaults prints a single dash and disagrees with
// the documentation.
func printFlags(fs *flag.FlagSet, w io.Writer) {
	fs.VisitAll(func(f *flag.Flag) {
		name, usage := flag.UnquoteUsage(f)
		dash := "--"
		if len(f.Name) == 1 {
			dash = "-"
		}
		decl := "  " + dash + f.Name
		if name != "" {
			decl += " " + name
		}
		_, _ = fmt.Fprintln(w, decl)
		if f.DefValue != "" && f.DefValue != "false" {
			usage += fmt.Sprintf(" (default %s)", f.DefValue)
		}
		_, _ = fmt.Fprintln(w, "        "+usage)
	})
}

func main() {
	var level slog.LevelVar // Info by default
	if s := os.Getenv("SOFTKVM_LOG"); s != "" {
		if err := level.UnmarshalText([]byte(s)); err != nil {
			fmt.Fprintf(os.Stderr, "%s: unknown SOFTKVM_LOG level %q (debug, info, warn, error)\n", platform.ProgName, s)
		}
	}
	slog.SetDefault(slog.New(newLogHandler(os.Stderr, &level)))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "help", "--help", "-h":
		usageTo(os.Stdout, managedBy)
	case "version", "--version":
		err = versionCmd()
	case "serve":
		err = serveCmd(ctx)
	case "activate":
		err = activateCmd(ctx)
	case "connect":
		err = connectCmd(ctx)
	case "detect":
		err = detectCmd(ctx)
	case "service":
		err = serviceCmd(ctx, os.Args[2:])
	case "install":
		err = serviceCmd(ctx, append([]string{"install"}, os.Args[2:]...))
	default:
		usage()
		os.Exit(2)
	}

	if err != nil {
		if errors.Is(err, errHelp) {
			return
		}
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errToken) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

func usage() { usageTo(os.Stderr, managedBy) }

func usageTo(w io.Writer, managed string) {
	serviceLine := "\n  service    Install, print, or remove systemd units (Linux)"
	if managed != "" {
		serviceLine = ""
	}
	_, _ = fmt.Fprintf(w, `Usage: %s <command> [flags] [args]

Display-Follows-Keyboard coordinator and host agent.

Commands:
  detect     Probe monitors and HID devices; print a connect command
  serve      Run the coordinator daemon
  connect    Run the per-host agent
  activate   Switch ownership to a host by hand%s
  version    Print build version and exit

Environment:
  SOFTKVM_TOKEN       Shared secret (required for serve, activate, connect)
  SOFTKVM_TOKEN_FILE  Path to a file containing the shared secret
  SOFTKVM_SERVER      Coordinator HOST:PORT (overrides mDNS discovery)
  SOFTKVM_LOG         Log level (debug, info, warn, error)

Flags precede positional arguments.
Run "%s <command> --help" for command flags and details.
`, platform.ProgName, serviceLine, platform.ProgName)
}

const (
	tokenMinLen       = 16
	tokenGoodLen      = 32
	maxTokenFileBytes = 4096
)

// checkToken validates the shared secret's length and character set: refuses
// weak tokens (< tokenMinLen, since TLS/mDNS derivations in package identity
// are deterministic and salt-free), warns below tokenGoodLen, and rejects
// characters unsafe in systemd EnvironmentFile templates. Pure (no env reads)
// so service-install validators can share it.
func checkToken(token string) (string, error) {
	if token == "" {
		return "", errTokenMissing
	}
	if len(token) < tokenMinLen {
		return "", tokenErrorf("invalid token: %d chars is too short, need %d+ (generate one, e.g. `openssl rand -hex 32`)", len(token), tokenMinLen)
	}
	for i := range len(token) {
		c := token[i]
		if c <= ' ' || c > '~' || c == '"' || c == '\'' || c == '\\' {
			return "", tokenErrorf("invalid token: must be printable ASCII without whitespace, quotes or backslashes")
		}
	}
	if len(token) < tokenGoodLen {
		slog.Warn("shared token is short; prefer a generated token of 32+ chars (openssl rand -hex 32)", "length", len(token))
	}
	return token, nil
}

// readTokenFile reads a raw shared secret from path with a bounded read (so a
// non-regular path like /dev/zero cannot OOM or hang), trims trailing \r\n,
// validates with checkToken, and warns when the opened file is world-accessible
// (mode & 0o007 != 0; group bits are allowed because systemd's LoadCredential
// POSIX ACL sets group mask bits on NixOS, and f.Stat follows symlinks such as
// sops-nix/agenix /run/secrets/*).
func readTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", tokenErrorf("SOFTKVM_TOKEN_FILE %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", tokenErrorf("SOFTKVM_TOKEN_FILE %q: %w", path, err)
	}
	if info.IsDir() {
		return "", tokenErrorf("SOFTKVM_TOKEN_FILE %q is a directory", path)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return "", tokenErrorf("SOFTKVM_TOKEN_FILE %q: %w", path, err)
	}
	if len(raw) > maxTokenFileBytes {
		return "", tokenErrorf("SOFTKVM_TOKEN_FILE %q exceeds %d bytes", path, maxTokenFileBytes)
	}

	trimmed := strings.TrimRight(string(raw), "\r\n")
	if trimmed == "" {
		return "", tokenErrorf("SOFTKVM_TOKEN_FILE %q is empty", path)
	}
	tok, err := checkToken(trimmed)
	if err != nil {
		return "", fmt.Errorf("SOFTKVM_TOKEN_FILE %q: %w", path, err)
	}
	if mode := info.Mode().Perm(); mode&0o007 != 0 {
		slog.Warn("SOFTKVM_TOKEN_FILE is world-accessible; tighten permissions (e.g. chmod 600)",
			"path", path, "mode", fmt.Sprintf("%04o", mode))
	}
	return tok, nil
}

// resolveToken resolves and validates the shared secret from either an inline
// value (SOFTKVM_TOKEN) or a secret file path (SOFTKVM_TOKEN_FILE), refusing
// when both are set simultaneously. Reads no environment variables so
// service-install validators and unit tests can share it.
func resolveToken(token, tokenFile string) (string, error) {
	if token != "" && tokenFile != "" {
		return "", tokenErrorf("set only one of SOFTKVM_TOKEN or SOFTKVM_TOKEN_FILE, not both")
	}
	if tokenFile != "" {
		return readTokenFile(tokenFile)
	}
	return checkToken(token)
}

// requireToken reads the shared secret from SOFTKVM_TOKEN or SOFTKVM_TOKEN_FILE
// rather than a CLI flag so it never appears in process lists or shell history.
func requireToken() (string, error) {
	return resolveToken(os.Getenv("SOFTKVM_TOKEN"), os.Getenv("SOFTKVM_TOKEN_FILE"))
}

// rejectExtraArgs fails a subcommand that expects at most want positional
// arguments when Parse left more in args. Stdlib flag stops parsing at the
// first positional, so a flag placed after one would otherwise be silently
// ignored; a flag-looking extra gets a hint to place flags first.
func rejectExtraArgs(name string, args []string, want int) error {
	if len(args) <= want {
		return nil
	}
	extra := args[want]
	if strings.HasPrefix(extra, "-") {
		return fmt.Errorf("%s: %q follows a positional argument and would be ignored; flags must come first", name, extra)
	}
	return fmt.Errorf("%s: unexpected extra argument %q", name, extra)
}

// serveFlags holds the values bound by newServeFlagSet.
type serveFlags struct {
	statePath   string
	instance    string
	noAdvertise bool
}

// newServeFlagSet builds serve's FlagSet and its bound values. Shared by
// serveCmd and the service-install validator so install never accepts syntax
// the runtime would reject.
func newServeFlagSet() (*flag.FlagSet, *serveFlags, error) {
	defaultStatePath, err := platform.DefaultServeStatePath()
	if err != nil {
		return nil, nil, err
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	v := &serveFlags{}
	fs.StringVar(&v.statePath, "state", defaultStatePath, "persisted owner/epoch/since path")
	fs.StringVar(&v.instance, "instance", "", "mDNS instance name (default: hostname)")
	fs.BoolVar(&v.noAdvertise, "no-advertise", false, "skip mDNS advertisement")
	fs.Usage = func() {
		_, _ = fmt.Fprintf(fs.Output(), "Usage: %s serve [flags] [IP:]PORT\n\nRun the coordinator daemon (default port 14873).\n\nFlags:\n", platform.ProgName)
		printFlags(fs, fs.Output())
	}
	return fs, v, nil
}

// serveListenAddr normalises serve's positional address: empty means the
// default port, a bare port or an empty host binds all interfaces. serveCmd
// and the service-install validator share it.
func serveListenAddr(arg string) (addr string, port int, err error) {
	addr = arg
	if addr == "" {
		addr = "14873"
	}
	if _, err := strconv.Atoi(addr); err == nil {
		addr = ":" + addr
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid address %q: %w", addr, err)
	}
	port, err = strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	if host == "" {
		addr = ":" + portStr
	}
	return addr, port, nil
}

func serveCmd(ctx context.Context) error {
	fs, flags, err := newServeFlagSet()
	if err != nil {
		return err
	}
	if err := parseArgs(fs, os.Args[2:]); err != nil {
		return err
	}
	if err := rejectExtraArgs("serve", fs.Args(), 1); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return errUsage
	}
	token, err := requireToken()
	if err != nil {
		return err
	}

	addr, port, err := serveListenAddr(fs.Arg(0))
	if err != nil {
		return err
	}

	if flags.instance == "" {
		hn, err := os.Hostname()
		if err != nil {
			return fmt.Errorf("hostname: %w", err)
		}
		flags.instance = hn
	}

	srv := server.NewServer(flags.statePath, token)
	if !flags.noAdvertise {
		stopAdv, err := discover.Advertise(flags.instance, port, identity.KeyFingerprint(token))
		if err != nil {
			// Advertisement is best-effort: e.g. Avahi may own UDP 5353 despite
			// SO_REUSEPORT (in which case register statically and pass --no-advertise).
			slog.Warn("mDNS advertisement failed, continuing without it", "error", err)
		} else {
			defer stopAdv()
		}
	}
	slog.Info("serving", "addr", addr, "instance", flags.instance, "state", flags.statePath)
	return srv.Run(ctx, addr)
}

const (
	activateTimeout        = 15 * time.Second // overall discovery + claim bound for one-shot activate
	activateAttemptTimeout = 5 * time.Second  // per-candidate /claim RPC bound
)

// activate tries coordinator candidates within activateTimeout until one
// accepts a manual activation claim. Non-retryable 4xx responses abort
// immediately.
func activate(
	ctx context.Context,
	candidates func(context.Context) iter.Seq[string],
	claim func(ctx context.Context, base string) (bool, error),
) (base string, changed bool, err error) {
	rctx, cancel := context.WithTimeout(ctx, activateTimeout)
	defer cancel()

	var lastErr error
	for candidate := range candidates(rctx) {
		attemptCtx, cancel := context.WithTimeout(rctx, activateAttemptTimeout)
		ch, err := claim(attemptCtx, candidate)
		cancel()
		if err != nil {
			if client.IsClientError(err) || errors.Is(err, client.ErrNoLiveAgent) {
				return "", false, err
			}
			slog.Debug("activate: candidate failed", "base", candidate, "error", err)
			lastErr = err
			if rctx.Err() != nil {
				break
			}
			continue
		}
		return candidate, ch, nil
	}
	switch {
	case ctx.Err() != nil:
		return "", false, context.Cause(ctx)
	case lastErr != nil:
		return "", false, lastErr
	case rctx.Err() != nil:
		return "", false, fmt.Errorf("no coordinator found within %s (pass --server or set SOFTKVM_SERVER): %w", activateTimeout, context.Cause(rctx))
	default:
		return "", false, errors.New("no coordinator candidates available")
	}
}

// activateCmd claims ownership for an identity by hand (with retake=true so
// the current owner re-posts its takes and other hosts give them away again).
func activateCmd(ctx context.Context) error {
	fs := flag.NewFlagSet("activate", flag.ContinueOnError)
	serverFlag := fs.String("server", "", "server address HOST:PORT")
	force := fs.Bool("force", false, "claim even if the target has no live agent")
	fs.Usage = func() {
		_, _ = fmt.Fprintf(fs.Output(), "Usage: %s activate [flags] ID\n\nSwitch ownership to a host by hand and re-post its takes.\n\nFlags:\n", platform.ProgName)
		printFlags(fs, fs.Output())
	}
	if err := parseArgs(fs, os.Args[2:]); err != nil {
		return err
	}
	if err := rejectExtraArgs("activate", fs.Args(), 1); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return errUsage
	}
	id := fs.Arg(0)
	if id == "" {
		fs.Usage()
		return errUsage
	}
	if !state.ValidID(id) {
		fmt.Fprintf(os.Stderr, "activate: invalid id %q: must be 1-64 characters of [A-Za-z0-9._-] (not \".\" or \"..\")\n", id)
		return errUsage
	}
	token, err := requireToken()
	if err != nil {
		return err
	}

	c, err := client.NewClient(token)
	if err != nil {
		return err
	}

	stateDir, err := platform.StateDir()
	if err != nil {
		return err
	}
	resolver := discover.NewResolver(filepath.Join(stateDir, "server"))

	base, changed, err := activate(ctx,
		func(ctx context.Context) iter.Seq[string] {
			return resolver.Resolve(ctx, *serverFlag, identity.KeyFingerprint(token))
		},
		func(ctx context.Context, base string) (bool, error) {
			return c.Claim(ctx, base, id, *force, true)
		},
	)
	if err != nil {
		if errors.Is(err, client.ErrNoLiveAgent) && !*force {
			return fmt.Errorf("no live agent for %q; re-run with --force to claim anyway", id)
		}
		return err
	}
	resolver.Save(base)

	st, err := c.State(ctx, base)
	if err != nil {
		return err
	}
	fmt.Printf("owner=%s epoch=%d activation=%d changed=%v\n", st.Owner, st.Epoch, st.Activation, changed)
	return nil
}

// connectFlags holds the values bound by newConnectFlagSet.
type connectFlags struct {
	id             string
	server         string
	trigger        string
	settle         time.Duration
	switchRetries  int
	switchTimeout  time.Duration
	notifyCmd      string
	declareScreen  commandList
	declareHID     commandList
	onActivation   commandList
	onDeactivation commandList
	noGuards       bool
	displayMatch   string
}

// newConnectFlagSet builds connect's FlagSet and its bound values. Shared by
// connectCmd and the service-install validator so install never accepts syntax
// the runtime would reject.
func newConnectFlagSet() (*flag.FlagSet, *connectFlags) {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	v := &connectFlags{}
	fs.StringVar(&v.id, "id", platform.DefaultID, "claimed identity")
	fs.StringVar(&v.server, "server", "", "server address HOST:PORT")
	fs.StringVar(&v.trigger, "trigger", "", fmt.Sprintf("required: comma-separated `NAME`s of --declare-hid devices to watch — run %s detect to list them", platform.ProgName))
	fs.DurationVar(&v.settle, "settle", 2*time.Second, "attach must persist this long before claiming")
	fs.IntVar(&v.switchRetries, "switch-retries", 3, "re-runs of the commands, and new attempts at giving assignments away, that failed before giving up")
	fs.DurationVar(&v.switchTimeout, "switch-timeout", agent.DefaultSwitchTimeout, "bound on one --on-activation or --on-deactivation command, and on one write giving an assignment away, so a hung I²C write cannot freeze the agent")
	fs.StringVar(&v.notifyCmd, "notify-cmd", platform.DefaultNotifyCmd, "command run by the previous assignee when giving an assignment away still fails after the retries")
	fs.Var(&v.declareScreen, "declare-screen", "this host shows the monitor `'NAME INPUT [TABLE]'` on INPUT; repeat per monitor; required by take-screen")
	fs.Var(&v.declareHID, "declare-hid", "the device `'NAME VID:PID[:SLOT] [host=N]'` reaches this host, on Easy-Switch channel N; repeat per device; take-hid takes those with a host=N")
	fs.Var(&v.onActivation, "on-activation", "run `COMMAND` when this host becomes the owner; repeat for several, they run in parallel (for an order, one sh -c 'a; b'); take-screen and take-hid are commands of this list only")
	fs.Var(&v.onActivation, "A", "short for --on-activation `COMMAND`")
	fs.Var(&v.onDeactivation, "on-deactivation", "run `COMMAND` when this host stops being the owner; repeat for several, they run in parallel (for an order, one sh -c 'a; b')")
	fs.Var(&v.onDeactivation, "D", "short for --on-deactivation `COMMAND`")
	if runtime.GOOS == "darwin" {
		fs.BoolVar(&v.noGuards, "no-guards", false, "disable macOS AC-power and display guards")
		fs.StringVar(&v.displayMatch, "display-match", "", "display name substring for the macOS guard (default: any external)")
	}
	fs.Usage = func() {
		_, _ = fmt.Fprintf(fs.Output(), "Usage: %s connect [flags]\n\nRun the per-host agent.\n\nFlags:\n", platform.ProgName)
		printFlags(fs, fs.Output())
		_, _ = fmt.Fprint(fs.Output(), `
Built-in -A commands (run in-process, refused by -D):
  take-screen  Switch declared monitors to this host's input
  take-hid     Switch declared HID devices (with host=N) to this host

Each -A/-D command is one quoted string split without shell expansion;
multiple commands run in parallel.
`)
	}
	return fs, v
}

func connectCmd(ctx context.Context) error {
	fs, flags := newConnectFlagSet()
	if err := parseArgs(fs, os.Args[2:]); err != nil {
		return err
	}
	wiring, err := validateConnect(fs, flags)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return errUsage
	}
	token, err := requireToken()
	if err != nil {
		return err
	}

	// platform is a leaf package and cannot import screen, so DisplayNames is injected.
	guard := platform.NewGuard(flags.displayMatch, flags.noGuards, screen.DisplayNames)

	if !wiring.takes {
		slog.Warn("no take-screen or take-hid in -A: this host gives its screens and devices away and never gets them back")
	}

	c, err := client.NewClient(token)
	if err != nil {
		return err
	}

	deciderCfg := model.DeciderConfig{
		ID:             flags.id,
		OnActivation:   flags.onActivation.argv,
		OnDeactivation: flags.onDeactivation.argv,
		Settle:         flags.settle,
		SwitchRetries:  flags.switchRetries,
		RetrySpacing:   1 * time.Second,
		ArrivalWindow:  10 * time.Second,
		Cooldown:       5 * time.Second,
		BreakerWindow:  30 * time.Second,
		BreakerMax:     3,
		BreakerPause:   60 * time.Second,
	}

	stateDir, err := platform.StateDir()
	if err != nil {
		return err
	}
	resolver := discover.NewResolver(filepath.Join(stateDir, "server"))

	cfg := agent.Config{
		ID:             flags.id,
		ExplicitServer: flags.server,
		KeyFP:          identity.KeyFingerprint(token),
		Detector:       wiring.detector,
		Guard:          guard,
		Client:         c,
		Runner:         platform.Run,
		Decider:        &deciderCfg,
		AgentStatePath: filepath.Join(stateDir, "agent.json"),
		Screens:        wiring.screens,
		HIDs:           wiring.hids,
		WriteScreen: func(ctx context.Context, w screen.Write, name string) error {
			return w.Do(ctx, platform.Output, name)
		},
		SendHID: func(ctx context.Context, t hidpp.Target, channel uint8) (bool, error) {
			return t.Send(ctx, channel)
		},
		HIDPresent: func(ctx context.Context, t hidpp.Target) (bool, error) {
			return t.Present(ctx)
		},
		NotifyArgv:    platform.ShellArgv(flags.notifyCmd),
		SwitchTimeout: flags.switchTimeout,
		Resolver:      resolver,
	}

	return agent.Run(ctx, cfg)
}

// wiring is what connect's flags declare about this host once they parse.
type wiring struct {
	screens  []screen.Declaration
	hids     []hidpp.Declaration
	detector *detect.Detector
	// takes reports whether -A holds a take-screen or take-hid.
	takes bool
}

// validateConnect checks connect's parsed flags and builds its wiring. Shared
// by connectCmd and service install/print. Unlike --declare-screen,
// --declare-hid without take-hid is allowed because this host may still watch
// the device as a trigger or give it away.
func validateConnect(fs *flag.FlagSet, v *connectFlags) (wiring, error) {
	var w wiring
	if args := fs.Args(); len(args) > 0 {
		return w, fmt.Errorf("connect: unexpected argument %q: commands are given with -A/--on-activation and -D/--on-deactivation, one quoted string each (e.g. -A take-screen)", args[0])
	}
	if !state.ValidID(v.id) {
		return w, fmt.Errorf("connect: invalid --id %q: must be 1-64 characters of [A-Za-z0-9._-] (not \".\" or \"..\")", v.id)
	}
	if v.settle < 0 {
		return w, fmt.Errorf("connect: --settle must be >= 0, got %s", v.settle)
	}
	if v.switchRetries < 0 {
		return w, fmt.Errorf("connect: --switch-retries must be >= 0, got %d", v.switchRetries)
	}
	if v.switchTimeout <= 0 {
		return w, fmt.Errorf("connect: --switch-timeout must be > 0, got %s", v.switchTimeout)
	}
	if v.trigger == "" {
		return w, fmt.Errorf("connect: --trigger is required (run `%s detect` to list candidates)", platform.ProgName)
	}

	seenScreens := map[string]struct{}{}
	for _, argv := range v.declareScreen.argv {
		d, err := screen.ParseDeclaration(argv)
		if err != nil {
			return w, fmt.Errorf("connect: --declare-screen: %w", err)
		}
		key := strings.ToLower(d.Name)
		if _, dup := seenScreens[key]; dup {
			return w, fmt.Errorf("connect: --declare-screen: the monitor %q is declared twice", d.Name)
		}
		seenScreens[key] = struct{}{}
		w.screens = append(w.screens, d)
	}
	named := make(map[string]hidpp.Target, len(v.declareHID.argv))
	for _, argv := range v.declareHID.argv {
		d, err := hidpp.ParseDeclaration(argv)
		if err != nil {
			return w, fmt.Errorf("connect: --declare-hid: %w", err)
		}
		if _, dup := named[d.Name]; dup {
			return w, fmt.Errorf("connect: --declare-hid: the device %q is declared twice", d.Name)
		}
		named[d.Name] = d.Target
		w.hids = append(w.hids, d)
	}
	var err error
	if w.detector, err = detect.NewDetector(v.trigger, named); err != nil {
		return w, fmt.Errorf("connect: %w", err)
	}

	for _, argv := range v.onDeactivation.argv {
		if isTake(argv[0]) {
			return w, fmt.Errorf("connect: %s belongs in -A: the server accepts a take from the owner only", argv[0])
		}
	}
	var takeScreen, takeHID bool
	for _, argv := range v.onActivation.argv {
		if !isTake(argv[0]) {
			continue
		}
		if len(argv) > 1 {
			return w, fmt.Errorf("connect: %s takes no argument, got %q", argv[0], argv[1:])
		}
		takeScreen = takeScreen || argv[0] == model.TakeScreen
		takeHID = takeHID || argv[0] == model.TakeHID
	}
	switch {
	case takeScreen && len(w.screens) == 0:
		return w, fmt.Errorf("connect: take-screen needs at least one --declare-screen (run `%s detect` to print one)", platform.ProgName)
	case !takeScreen && len(w.screens) > 0:
		return w, errors.New("connect: --declare-screen does nothing without -A take-screen")
	case takeHID && !slices.ContainsFunc(w.hids, func(d hidpp.Declaration) bool { return d.Channel != 0 }):
		return w, fmt.Errorf("connect: take-hid needs at least one --declare-hid with its host=N (run `%s detect` to print one)", platform.ProgName)
	}
	w.takes = takeScreen || takeHID
	return w, nil
}

// isTake reports whether name is one of the built-in take commands.
func isTake(name string) bool { return name == model.TakeScreen || name == model.TakeHID }

// commandList is a repeatable flag: each use is one string — a command or a
// declaration — split into an argv by splitCommand.
type commandList struct{ argv [][]string }

func (c *commandList) String() string {
	if c == nil {
		return ""
	}
	parts := make([]string, len(c.argv))
	for i, argv := range c.argv {
		parts[i] = strings.Join(argv, " ")
	}
	return strings.Join(parts, "; ")
}

func (c *commandList) Set(v string) error {
	argv, err := splitCommand(v)
	if err != nil {
		return err
	}
	c.argv = append(c.argv, argv)
	return nil
}

// splitCommand splits one command string into its argv: whitespace separates
// words; single quotes keep everything literal, double quotes keep everything
// literal except \" and \\, and a backslash outside quotes escapes the next
// character. No shell expansion occurs (no variables, globs, command
// substitution, or operators), so the resulting slice is exec'd verbatim.
func splitCommand(s string) ([]string, error) {
	var argv []string
	var cur strings.Builder
	inWord := false
	var quote rune // 0, '\'' or '"'
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case quote == '"':
			switch {
			case r == '"':
				quote = 0
			case r == '\\' && i+1 < len(rs) && (rs[i+1] == '"' || rs[i+1] == '\\'):
				i++
				cur.WriteRune(rs[i])
			default:
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			inWord = true
		case r == '\\':
			if i+1 == len(rs) {
				return nil, errors.New("trailing backslash in command")
			}
			i++
			cur.WriteRune(rs[i])
			inWord = true
		case unicode.IsSpace(r):
			if inWord {
				argv = append(argv, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated %c quote in command", quote)
	}
	if inWord {
		argv = append(argv, cur.String())
	}
	if len(argv) == 0 || argv[0] == "" {
		return nil, errors.New("empty command")
	}
	return argv, nil
}

func detectCmd(ctx context.Context) error {
	fs := flag.NewFlagSet("detect", flag.ContinueOnError)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(fs.Output(), "Usage: %s detect\n\nProbe monitors and HID devices and print a ready connect command.\n", platform.ProgName)
	}
	if err := parseArgs(fs, os.Args[2:]); err != nil {
		return err
	}
	if err := rejectExtraArgs("detect", fs.Args(), 0); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return errUsage
	}
	return detect.Run(ctx, os.Stdout)
}

func versionCmd() error {
	return runVersion(os.Args[2:], os.Stdout, os.Stderr)
}

func runVersion(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(fs.Output(), "Usage: %s version\n\nPrint build version, commit, and target platform.\n", platform.ProgName)
	}
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if err := rejectExtraArgs("version", fs.Args(), 0); err != nil {
		_, _ = fmt.Fprintln(errOut, err)
		return errUsage
	}
	bi, _ := debug.ReadBuildInfo()
	_, err := fmt.Fprintln(out, formatVersion(bi, commit, runtime.GOOS, runtime.GOARCH))
	return err
}

// formatVersion renders the build version from runtime/debug.BuildInfo,
// falling back to commitOverride (set by Nix builds via -X main.commit=...)
// when Main.Version is absent or "(devel)".
func formatVersion(bi *debug.BuildInfo, commitOverride, goos, goarch string) string {
	var (
		ver      string
		rev      string
		modified bool
	)
	if bi != nil {
		ver = bi.Main.Version
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				modified = s.Value == "true"
			}
		}
	}

	if ver == "" || ver == "(devel)" {
		if commitOverride != "" {
			return fmt.Sprintf("soft-kvm nix-%s (%s/%s)", commitOverride, goos, goarch)
		}
		ver = "(devel)"
	}

	if len(rev) > 12 {
		rev = rev[:12]
	}
	dirty := ""
	if modified && !strings.HasSuffix(ver, "+dirty") {
		dirty = "+dirty"
	}
	if rev != "" && !strings.Contains(ver, rev) {
		return fmt.Sprintf("soft-kvm %s (%s%s, %s/%s)", ver, rev, dirty, goos, goarch)
	}
	return fmt.Sprintf("soft-kvm %s%s (%s/%s)", ver, dirty, goos, goarch)
}
