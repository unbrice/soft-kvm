// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// service_darwin.go: the service subcommand — macOS LaunchAgent install, print, and uninstall.

package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/unbrice/soft-kvm/detect"
	"github.com/unbrice/soft-kvm/platform"
)

// Canonical app-bundle Info.plist, embedded so the binary derives its bundle
// identifier and LaunchAgent labels from the same source of truth that
// deploy/sign-darwin.sh packages into soft-kvm.app.
//
//go:embed deploy/Info.plist
var darwinInfoPlist []byte

var darwinBundleID = mustPlistString(darwinInfoPlist, "CFBundleIdentifier")

const (
	darwinLaunchAgents   = "Library/LaunchAgents"
	darwinLogsDir        = "Library/Logs"
	darwinLaunchctlPath  = "/bin/launchctl"
	darwinLsregisterPath = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
	maxLogTailBytes      = 64 * 1024
)

var errDarwinServeUnsupported = errors.New("service serve is not supported on macOS; only the connect agent is supported")

// plistString extracts the <string> value immediately following <key>key</key>
// in the top-level <dict> of an XML property list.
func plistString(data []byte, key string) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth := 0
	wantNext := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return "", fmt.Errorf("plist missing key %q", key)
		}
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "dict" {
				depth++
				wantNext = false
				continue
			}
			if depth != 1 {
				continue
			}
			switch t.Name.Local {
			case "key":
				var k string
				if err := dec.DecodeElement(&k, &t); err != nil {
					return "", err
				}
				wantNext = k == key
			case "string":
				if wantNext {
					var v string
					if err := dec.DecodeElement(&v, &t); err != nil {
						return "", err
					}
					return v, nil
				}
			default:
				wantNext = false
			}
		case xml.EndElement:
			if t.Name.Local == "dict" {
				depth--
			}
		}
	}
}

func mustPlistString(data []byte, key string) string {
	v, err := plistString(data, key)
	if err != nil || v == "" {
		panic(fmt.Sprintf("embedded deploy/Info.plist: %s: %v", key, err))
	}
	return v
}

// serviceEnv bundles OS hooks for macOS LaunchAgent install, print, and
// uninstall so tests can run against an isolated t.TempDir() HOME with stubbed
// launchctl and lsregister instead of touching the host session.
type serviceEnv struct {
	managedBy     string
	verify        verifySchedule
	getEuid       func() int
	getUid        func() int
	selfExe       func() (string, error)
	runLaunchctl  func(ctx context.Context, args ...string) (string, error)
	runLsregister func(ctx context.Context, appPath string) error
	logTail       func(path string) string
}

func defaultServiceEnv() serviceEnv {
	return serviceEnv{
		managedBy:     managedBy,
		verify:        defaultVerifySchedule,
		getEuid:       os.Geteuid,
		getUid:        os.Getuid,
		selfExe:       selfExecutable,
		runLaunchctl:  execLaunchctl,
		runLsregister: execLsregister,
		logTail:       readLogTail,
	}
}

// lastLine returns the final non-empty line of b, trimming surrounding space,
// so verbose tool stderr does not flood single-line errors.
func lastLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return s
}

func execLaunchctl(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, darwinLaunchctlPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if tail := lastLine(out); tail != "" {
			return string(out), fmt.Errorf("launchctl %s: %w: %s", strings.Join(args, " "), err, tail)
		}
		return string(out), fmt.Errorf("launchctl %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

func execLsregister(ctx context.Context, appPath string) error {
	cmd := exec.CommandContext(ctx, darwinLsregisterPath, "-f", appPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if tail := lastLine(out); tail != "" {
			return fmt.Errorf("lsregister -f %s: %w: %s", appPath, err, tail)
		}
		return fmt.Errorf("lsregister -f %s: %w", appPath, err)
	}
	return nil
}

// readLogTail returns up to the last 20 lines of path for an install that did
// not stay running, reading at most maxLogTailBytes from the tail of a regular
// file so unrotated logs cannot OOM and FIFOs cannot hang install.
func readLogTail(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Sprintf("(cannot read %s: %v)", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return fmt.Sprintf("(cannot read %s: %v)", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Sprintf("(%s is not a regular file)", path)
	}
	if size := info.Size(); size > maxLogTailBytes {
		if _, err := f.Seek(size-maxLogTailBytes, io.SeekStart); err != nil {
			return fmt.Sprintf("(cannot read %s: %v)", path, err)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxLogTailBytes))
	if err != nil {
		return fmt.Sprintf("(cannot read %s: %v)", path, err)
	}
	trimmed := strings.TrimRight(string(data), "\n")
	if trimmed == "" {
		return fmt.Sprintf("(%s is empty)", path)
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) > 20 {
		lines = lines[len(lines)-20:]
	}
	return strings.Join(lines, "\n")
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
	_, _ = fmt.Fprintf(w, `Usage: %s service <command> [args]

Manage the macOS LaunchAgent for soft-kvm.

Commands:
  install [connect flags]  Install and load LaunchAgent (no args: setup guide)
  print <connect flags>    Print LaunchAgent plist without installing
  uninstall                Unload and remove LaunchAgent (keeps token and app)
`, platform.ProgName)
}

// appBundlePath returns the enclosing *.app directory when bin sits at
// <name>.app/Contents/MacOS/<exe>.
func appBundlePath(bin string) (path string, ok bool) {
	macos := filepath.Dir(bin)
	if filepath.Base(macos) != "MacOS" {
		return "", false
	}
	contents := filepath.Dir(macos)
	if filepath.Base(contents) != "Contents" {
		return "", false
	}
	app := filepath.Dir(contents)
	base := filepath.Base(app)
	if !strings.HasSuffix(base, ".app") || base == ".app" {
		return "", false
	}
	return app, true
}

// isValidXMLRune reports whether r is legal in XML 1.0 character data.
func isValidXMLRune(r rune) bool {
	return r == 0x09 || r == 0x0A || r == 0x0D ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

func checkXMLString(s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("string %q is not valid UTF-8 and cannot be represented in a launchd plist", s)
	}
	for _, r := range s {
		if !isValidXMLRune(r) {
			return fmt.Errorf("string %q contains control character U+%04X, which cannot be represented in an XML plist", s, r)
		}
	}
	return nil
}

func checkPlistArgs(args []string) error {
	for _, a := range args {
		if err := checkXMLString(a); err != nil {
			return err
		}
	}
	return nil
}

func xmlEscapeString(s string) (string, error) {
	if err := checkXMLString(s); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// renderLaunchdPlist renders the ~/Library/LaunchAgents XML plist for the
// connect agent. Every string is XML-escaped and validated against XML 1.0
// character rules. The shared secret is never placed in the plist; it is
// referenced via SOFTKVM_TOKEN_FILE pointing at a 0600 file.
func renderLaunchdPlist(bin string, args []string, tokenFile, logPath string) (string, error) {
	var b strings.Builder
	writeElem := func(indent, tag, val string) error {
		esc, err := xmlEscapeString(val)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s<%s>%s</%s>\n", indent, tag, esc, tag)
		return nil
	}

	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
`)
	if err := writeElem("  ", "string", darwinBundleID); err != nil {
		return "", err
	}

	b.WriteString("  <key>ProgramArguments</key>\n  <array>\n")
	for _, tok := range append([]string{bin, "connect"}, args...) {
		if err := writeElem("    ", "string", tok); err != nil {
			return "", err
		}
	}
	b.WriteString("  </array>\n")

	b.WriteString("  <key>AssociatedBundleIdentifiers</key>\n  <array>\n")
	if err := writeElem("    ", "string", darwinBundleID); err != nil {
		return "", err
	}
	b.WriteString("  </array>\n")

	b.WriteString("  <key>EnvironmentVariables</key>\n  <dict>\n    <key>SOFTKVM_TOKEN_FILE</key>\n")
	if err := writeElem("    ", "string", tokenFile); err != nil {
		return "", err
	}
	b.WriteString("  </dict>\n")

	b.WriteString("  <key>RunAtLoad</key>\n  <true/>\n  <key>KeepAlive</key>\n  <true/>\n")

	b.WriteString("  <key>StandardOutPath</key>\n")
	if err := writeElem("  ", "string", logPath); err != nil {
		return "", err
	}
	b.WriteString("  <key>StandardErrorPath</key>\n")
	if err := writeElem("  ", "string", logPath); err != nil {
		return "", err
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.String(), nil
}

func darwinAgentPaths(home, stateDir string) (plistPath, tokenPath, logPath string) {
	plistPath = filepath.Join(home, darwinLaunchAgents, darwinBundleID+".plist")
	tokenPath = filepath.Join(stateDir, "token")
	logPath = filepath.Join(home, darwinLogsDir, "soft-kvm.log")
	return plistPath, tokenPath, logPath
}

func validateConnectArgs(args []string) error {
	if err := checkPlistArgs(args); err != nil {
		return err
	}
	fs, v := newConnectFlagSet()
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	_, err := validateConnect(fs, v)
	return err
}

// validateDarwinInstall checks packager management, euid, token, and connect
// arguments without reading process environment, so tests exercise it cleanly.
func validateDarwinInstall(euid int, managed, token, tokenFile string, args []string) (string, error) {
	if err := checkInstallManaged(managed); err != nil {
		return "", err
	}
	if euid == 0 {
		return "", errors.New("service install must run as your regular user, not root: it installs a user LaunchAgent in ~/Library/LaunchAgents")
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

// install runs `soft-kvm service install [connect flags]`.
func (e serviceEnv) install(ctx context.Context, args []string) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		serviceUsageTo(os.Stdout)
		return errHelp
	}
	if err := checkInstallManaged(e.managedBy); err != nil {
		return err
	}
	if len(args) == 0 {
		fmt.Print(detect.Dim(os.Stdout, renderInstallGuidance()))
		return nil
	}
	if args[0] == "serve" {
		return errDarwinServeUnsupported
	}
	return e.installAgent(ctx, args)
}

// installGuidance mirrors the Linux shell-transcript walkthrough: prose is
// #-comments and commands sit at column 0.
const installGuidance = `# soft-kvm connects this Mac to the coordinator on your LAN.
# Read your coordinator's shared secret without saving it to shell history
# (paste token and press Enter; or export SOFTKVM_TOKEN_FILE=/path/to/file):
IFS= read -rs SOFTKVM_TOKEN && export SOFTKVM_TOKEN

# DETECT THIS MAC'S WIRING, choose a trigger and complete any ⚠️ notes.
%[1]s detect

# TRY YOUR SETTINGS before installing the LaunchAgent.
%[1]s connect --trigger KEYBOARD_FROM_DETECT \
  --declare-hid 'KEYBOARD_FROM_DETECT VID:PID' \
  --declare-screen 'NAME INPUT' -A take-screen

# ONCE IT WORKS, install the LaunchAgent (writes a 0600 token file,
# registers soft-kvm.app with LaunchServices, and loads the agent):
%[1]s service install --trigger KEYBOARD_FROM_DETECT \
  --declare-hid 'KEYBOARD_FROM_DETECT VID:PID' \
  --declare-screen 'NAME INPUT' -A take-screen

# CHECK STATUS AND LOGS:
launchctl print "gui/$(id -u)/%[2]s"
tail -f ~/Library/Logs/soft-kvm.log
`

func renderInstallGuidance() string {
	return fmt.Sprintf(installGuidance, platform.ProgName, darwinBundleID)
}

// parseLaunchctlState extracts the top-level job state from `launchctl print`
// output (indented with one tab; nested endpoint lines use two tabs).
func parseLaunchctlState(out string) string {
	for line := range strings.Lines(out) {
		if v, ok := strings.CutPrefix(line, "\tstate = "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// verifyAgent polls until the LaunchAgent stays running through the settle
// window; on failure it dumps the tail of the agent's log file to stderr.
func (e serviceEnv) verifyAgent(ctx context.Context, target, logPath string) error {
	state, ok, err := waitServiceRunning(ctx, e.verify, func(ctx context.Context) (string, bool) {
		out, err := e.runLaunchctl(ctx, "print", target)
		s := parseLaunchctlState(out)
		return s, err == nil && s == "running"
	})
	if err != nil {
		return err
	}
	if ok {
		slog.Info("service is running", "service", target)
		return nil
	}
	if state == "" {
		state = "unknown"
	}
	fmt.Fprintln(os.Stderr, e.logTail(logPath))
	return fmt.Errorf("%s is %q, not running — the log above (%s) says why", target, state, logPath)
}

func (e serviceEnv) installAgent(ctx context.Context, rawArgs []string) error {
	tokenFile := os.Getenv("SOFTKVM_TOKEN_FILE")
	token, err := validateDarwinInstall(e.getEuid(), e.managedBy, os.Getenv("SOFTKVM_TOKEN"), tokenFile, rawArgs)
	if err != nil {
		return err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	stateDir, err := platform.StateDir()
	if err != nil {
		return err
	}
	self, err := e.selfExe()
	if err != nil {
		return err
	}

	plistPath, tokenPath, logPath := darwinAgentPaths(home, stateDir)
	plist, err := renderLaunchdPlist(self, rawArgs, tokenPath, logPath)
	if err != nil {
		return err
	}

	// Register the enclosing .app bundle with LaunchServices before
	// bootstrapping: macOS 15+ Local Network privacy looks up background
	// LaunchAgents through LaunchServices and caches 0 UUIDs (blocking LAN
	// access even after clicking Allow) if the bundle is not indexed first.
	appPath, inBundle := appBundlePath(self)
	if inBundle {
		if err := e.runLsregister(ctx, appPath); err != nil {
			return fmt.Errorf("registering %s with LaunchServices: %w", appPath, err)
		}
		slog.Info("registered app bundle with LaunchServices", "app", appPath)
	} else {
		slog.Warn("binary is outside soft-kvm.app; macOS 15+ Local Network privacy blocks bare binaries under a LaunchAgent — install soft-kvm.app from a release tarball instead", "binary", self)
	}

	if err := writeAtomic(tokenPath, strings.NewReader(token+"\n"), 0o600); err != nil {
		return err
	}
	slog.Info("wrote token file", "path", tokenPath, "mode", "0600")
	if tokenFile != "" && filepath.Clean(tokenFile) != filepath.Clean(tokenPath) {
		slog.Info("copied token value from SOFTKVM_TOKEN_FILE into managed token file; rotating the source file later requires re-running install or updating the token file", "source", tokenFile, "path", tokenPath)
	}

	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return err
	}
	if err := writeAtomic(plistPath, strings.NewReader(plist), 0o644); err != nil {
		return err
	}
	slog.Info("wrote LaunchAgent plist", "path", plistPath)

	domain := fmt.Sprintf("gui/%d", e.getUid())
	target := domain + "/" + darwinBundleID

	// Unload any previous instance before bootstrapping so re-running install
	// cleanly picks up updated flags or paths. Ignore failure when not loaded.
	_, _ = e.runLaunchctl(ctx, "bootout", target)
	_, _ = e.runLaunchctl(ctx, "enable", target)
	if _, err := e.runLaunchctl(ctx, "bootstrap", domain, plistPath); err != nil {
		return err
	}
	if err := e.verifyAgent(ctx, target, logPath); err != nil {
		return err
	}

	fmt.Println("Approve the macOS Local Network prompt when it appears.")
	targetName := self
	if inBundle {
		targetName = appPath
	}
	fmt.Printf("If using HID++ (take-hid or :SLOT triggers), grant Input Monitoring to %s\n", targetName)
	fmt.Printf("in System Settings → Privacy & Security → Input Monitoring, then restart:\n")
	fmt.Printf("  launchctl kickstart -k %q\n", target)
	return nil
}

// print renders the LaunchAgent plist install would write — same argument
// validation and XML rendering — with no managedBy, euid, token, or on-disk
// checks.
func (e serviceEnv) print(w io.Writer, args []string) error {
	if len(args) == 0 {
		serviceUsage()
		return errUsage
	}
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		serviceUsageTo(os.Stdout)
		return errHelp
	}
	if args[0] == "serve" {
		return errDarwinServeUnsupported
	}
	if err := validateConnectArgs(args); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	stateDir, err := platform.StateDir()
	if err != nil {
		return err
	}
	self, err := e.selfExe()
	if err != nil {
		return err
	}
	_, tokenPath, logPath := darwinAgentPaths(home, stateDir)
	plist, err := renderLaunchdPlist(self, args, tokenPath, logPath)
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(w, plist)
	return err
}

// uninstall unloads and removes the LaunchAgent plist; the token file and
// soft-kvm.app are left untouched.
func (e serviceEnv) uninstall(ctx context.Context, args []string) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		serviceUsageTo(os.Stdout)
		return errHelp
	}
	if len(args) > 0 && args[0] == "serve" {
		return errDarwinServeUnsupported
	}
	if err := rejectExtraArgs("service uninstall", args, 0); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return errUsage
	}
	if e.getEuid() == 0 {
		return errors.New("service uninstall must run as your regular user, not root: it removes a LaunchAgent under ~/Library/LaunchAgents")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	stateDir, err := platform.StateDir()
	if err != nil {
		return err
	}
	plistPath, _, _ := darwinAgentPaths(home, stateDir)
	target := fmt.Sprintf("gui/%d/%s", e.getUid(), darwinBundleID)

	var errs []error
	if _, err := e.runLaunchctl(ctx, "bootout", target); err != nil {
		slog.Warn("launchctl bootout failed; continuing to remove plist", "service", target, "error", err)
		errs = append(errs, err)
	}
	if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
