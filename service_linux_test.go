// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// service_linux_test.go: tests for systemd unit rendering, validation, and install/uninstall.

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

const testToken = "0123456789abcdef0123456789abcdef"

func mustReadServiceFile(t *testing.T, name string) string {
	t.Helper()
	b, err := serviceFiles.ReadFile(name)
	if err != nil {
		t.Fatalf("reading embedded %s: %v", name, err)
	}
	return string(b)
}

func renderForTest(t *testing.T, tplName, bin string, args []string) string {
	t.Helper()
	unit, err := renderUnit(mustReadServiceFile(t, tplName), bin, args)
	if err != nil {
		t.Fatalf("renderUnit(%s, %q, %v): %v", tplName, bin, args, err)
	}
	return unit
}

// newTestServiceEnv builds an isolated serviceEnv rooted in t.TempDir() with
// zero settle delay and stubbed OS hooks.
func newTestServiceEnv(t *testing.T) serviceEnv {
	t.Helper()
	return serviceEnv{
		root:        t.TempDir(),
		journalTail: func(context.Context, []string, string) string { return "" },
	}
}

// TestUnitContent pins the canonical units' sandboxing and wiring: the
// coordinator runs unprivileged with strict filesystem isolation and a
// systemd-managed state directory, and the agent user unit attaches to
// default.target so it can run under linger without a graphical session.
func TestUnitContent(t *testing.T) {
	serveLines := strings.Split(mustReadServiceFile(t, "units/soft-kvm-serve.service"), "\n")
	for _, want := range []string{
		"DynamicUser=yes",
		"NoNewPrivileges=yes",
		"CapabilityBoundingSet=",
		"StateDirectory=soft-kvm",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"EnvironmentFile=/etc/soft-kvm/env",
	} {
		if !slices.Contains(serveLines, want) {
			t.Errorf("serve unit lacks %q", want)
		}
	}

	agent := mustReadServiceFile(t, "units/soft-kvm.service")
	if !strings.Contains(agent, "EnvironmentFile=%h/.config/soft-kvm/env") {
		t.Errorf("agent unit lacks EnvironmentFile=%%h/.config/soft-kvm/env")
	}
	if !strings.Contains(agent, "WantedBy=default.target") {
		t.Errorf("agent unit must install into default.target, not graphical-session.target")
	}
	if strings.Contains(agent, "graphical-session") {
		t.Errorf("agent unit must not reference graphical-session (it starts without a session)")
	}
}

// TestNoUnresolvedTokens renders every template with placeholder
// substitutions and pins that no placeholder survives.
func TestNoUnresolvedTokens(t *testing.T) {
	serveUnit := renderForTest(t, "units/soft-kvm-serve.service", serveBinPath, []string{"14873"})
	agentUnit := renderForTest(t, "units/soft-kvm.service", "/home/u/soft-kvm", []string{"--trigger", "kbd", "--declare-hid", "kbd 046d:c52b"})
	serveEnv := renderEnv(mustReadServiceFile(t, "deploy/env.serve.example"), testToken)
	connectEnv := renderEnv(mustReadServiceFile(t, "deploy/env.connect.example"), testToken)

	for name, rendered := range map[string]string{
		"serve unit":  serveUnit,
		"agent unit":  agentUnit,
		"serve env":   serveEnv,
		"connect env": connectEnv,
	} {
		for _, ph := range []string{"__SOFTKVM_BIN__", "__ARGS__", "__SOFTKVM_TOKEN__"} {
			if strings.Contains(rendered, ph) {
				t.Errorf("%s still contains unresolved placeholder %s", name, ph)
			}
		}
	}
}

// TestSystemdAnalyzeVerify runs systemd-analyze verify on the rendered units
// when available. System mode uses an isolated --root with stub targets and a
// copy of the test binary at serveBinPath; --user mode rejects --root and uses
// the test binary directly.
func TestSystemdAnalyzeVerify(t *testing.T) {
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("systemd-analyze not on PATH")
	}
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("serve", func(t *testing.T) {
		root := t.TempDir()
		unitDir := filepath.Join(root, "etc/systemd/system")
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{
			"sysinit.target", "multi-user.target", "basic.target",
			"sockets.target", "timers.target", "paths.target",
			"slices.target", "network-online.target", "default.target",
		} {
			stub := "[Unit]\nDescription=stub for systemd-analyze verify\n"
			if err := os.WriteFile(filepath.Join(unitDir, name), []byte(stub), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := copyExecutable(testBin, filepath.Join(root, "usr/local/bin/soft-kvm")); err != nil {
			t.Fatal(err)
		}
		unit := renderForTest(t, "units/soft-kvm-serve.service", serveBinPath, nil)
		if err := os.WriteFile(filepath.Join(unitDir, "soft-kvm-serve.service"), []byte(unit), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "systemd-analyze", "verify", "--root="+root,
			"/etc/systemd/system/soft-kvm-serve.service")
		out, err := cmd.CombinedOutput()
		if len(out) > 0 || err != nil {
			t.Errorf("systemd-analyze verify: exit=%v output=%s", err, out)
		}
	})

	t.Run("agent", func(t *testing.T) {
		unit := renderForTest(t, "units/soft-kvm.service", testBin, nil)
		path := filepath.Join(t.TempDir(), "soft-kvm.service")
		if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "systemd-analyze", "verify", "--user", path)
		if os.Getenv("XDG_RUNTIME_DIR") == "" {
			cmd.Env = append(os.Environ(), "XDG_RUNTIME_DIR="+t.TempDir())
		}
		out, err := cmd.CombinedOutput()
		if len(out) > 0 || err != nil {
			t.Errorf("systemd-analyze verify --user: exit=%v output=%s", err, out)
		}
	})
}

func TestValidateServeInstall(t *testing.T) {
	if err := validateServeInstall(1000, testToken, []string{"14873"}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("non-zero euid: got %v, want root refusal", err)
	}
	for _, token := range []string{"", "short"} {
		if err := validateServeInstall(0, token, []string{"14873"}); !errors.Is(err, errToken) {
			t.Fatalf("token %q: got %v, want errToken", token, err)
		}
	}
	if err := validateServeInstall(0, testToken, []string{"14873"}); err != nil {
		t.Fatalf("valid serve install: got %v, want nil", err)
	}
	for _, args := range [][]string{{"notaport"}, {"99999"}, {"--instance", "bad\nline"}} {
		if err := validateServeInstall(0, testToken, args); err == nil {
			t.Errorf("args %q: got nil, want error", args)
		}
	}
}

func TestValidateConnectInstall(t *testing.T) {
	base := []string{"--trigger", "kbd", "--declare-hid", "kbd 046d:c548:1"}
	withBase := func(extra ...string) []string { return append(slices.Clone(base), extra...) }
	const screenDecl = `"LG HDR WQHD" dp1 lg`

	if err := validateConnectInstall(0, testToken, base); err == nil || !strings.Contains(err.Error(), "regular user") {
		t.Fatalf("euid 0: got %v, want regular-user refusal", err)
	}
	if err := validateConnectInstall(1000, "", base); !errors.Is(err, errToken) {
		t.Fatalf("empty token: got %v, want errToken", err)
	}

	// Missing --trigger must fail even if "--trigger" appears inside a command string.
	for _, args := range [][]string{nil, {"-D", "somecmd --trigger foo"}} {
		if err := validateConnectInstall(1000, testToken, args); err == nil || !strings.Contains(err.Error(), "--trigger") {
			t.Errorf("args %q: got %v, want --trigger refusal", args, err)
		}
	}

	ok := [][]string{
		base,
		withBase("-D", "notify-send left"),
		withBase("--declare-screen", screenDecl, "-A", "take-screen"),
		withBase("--declare-screen", screenDecl, "--declare-hid", "mouse 046d:c548:2 host=1", "-A", "take-screen", "-A", "take-hid"),
	}
	for _, args := range ok {
		if err := validateConnectInstall(1000, testToken, args); err != nil {
			t.Errorf("valid args %q: got %v, want nil", args, err)
		}
	}

	bad := [][]string{
		withBase("-A", "take-screen"),
		withBase("--declare-screen", screenDecl),
		withBase("-A", "take-hid"),
		withBase("-D", "take-hid"),
		withBase("-D", "notify-send\nevil"),
	}
	for _, args := range bad {
		if err := validateConnectInstall(1000, testToken, args); err == nil {
			t.Errorf("invalid args %q: got nil, want error", args)
		}
	}
	if err := validateConnectInstall(1000, testToken, withBase("--", "take-screen")); err == nil || !strings.Contains(err.Error(), "-A/--on-activation") {
		t.Fatalf("trailing command: got %v, want refusal pointing to -A/--on-activation", err)
	}
}

func TestQuoteSystemdArg(t *testing.T) {
	cases := []struct {
		name    string
		arg     string
		want    string
		wantErr bool
	}{
		{name: "plain token unchanged", arg: "ddcutil", want: "ddcutil"},
		{name: "digits", arg: "14873", want: "14873"},
		{name: "spaces wrapped", arg: "hello world", want: `"hello world"`},
		{name: "double quote escaped", arg: `say "hi"`, want: `"say \"hi\""`},
		{name: "backslash escaped when wrapped", arg: `a\b c`, want: `"a\\b c"`},
		{name: "backslash without spaces wrapped", arg: `a\b`, want: `"a\\b"`},
		{name: "trailing backslash wrapped", arg: `a\`, want: `"a\\"`},
		{name: "empty token wrapped", arg: "", want: `""`},
		{name: "single quote wrapped", arg: "it's", want: `"it's"`},
		{name: "percent doubled", arg: "50%", want: "50%%"},
		{name: "dollar doubled inside word", arg: "x${FOO}y", want: "x$${FOO}y"},
		{name: "standalone semicolon escaped", arg: ";", want: `\;`},
		{name: "embedded semicolon untouched", arg: "a;b", want: "a;b"},
		{name: "newline refused", arg: "a\nb", wantErr: true},
		{name: "carriage return refused", arg: "a\rb", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := quoteSystemdArg(tc.arg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got %q, nil; want error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q, nil", got, err, tc.want)
			}
		})
	}
}

func TestRenderEnv(t *testing.T) {
	serve := renderEnv(mustReadServiceFile(t, "deploy/env.serve.example"), testToken)
	if !strings.Contains(serve, "SOFTKVM_TOKEN="+testToken) {
		t.Errorf("serve env lacks the substituted token line")
	}
	if !strings.Contains(serve, "SOFTKVM_LOG=") {
		t.Errorf("serve env lost the commented SOFTKVM_LOG knob")
	}
	if strings.Contains(serve, "SOFTKVM_SERVER") {
		t.Errorf("serve env must not carry SOFTKVM_SERVER; the coordinator never reads it")
	}

	connect := renderEnv(mustReadServiceFile(t, "deploy/env.connect.example"), testToken)
	if !strings.Contains(connect, "SOFTKVM_TOKEN="+testToken) {
		t.Errorf("connect env lacks the substituted token line")
	}
	if !strings.Contains(connect, "SOFTKVM_SERVER=") {
		t.Errorf("connect env lost the commented SOFTKVM_SERVER knob")
	}
}

// TestBakesRawArgs pins that install bakes the raw argument tokens, never a
// re-serialisation of parsed flags: the parsed --state default read from the
// installer's environment must not leak into the unit, and token order is
// preserved.
func TestBakesRawArgs(t *testing.T) {
	rawArgs := []string{"--no-advertise", "14873"}
	if err := validateServeArgs(rawArgs); err != nil {
		t.Fatalf("validateServeArgs(%v): %v", rawArgs, err)
	}
	unit := renderForTest(t, "units/soft-kvm-serve.service", serveBinPath, rawArgs)
	execLine := ""
	for line := range strings.Lines(unit) {
		if strings.HasPrefix(line, "ExecStart=") {
			execLine = strings.TrimSpace(line)
		}
	}
	if execLine == "" {
		t.Fatal("rendered serve unit has no ExecStart=")
	}
	if strings.Contains(execLine, "--state") {
		t.Errorf("ExecStart bakes a --state the user never passed: %s", execLine)
	}
	want := "ExecStart=" + serveBinPath + " serve --no-advertise 14873"
	if execLine != want {
		t.Errorf("got %s, want %s (raw token order preserved)", execLine, want)
	}
}

// TestInstallGuidanceIsShellShaped pins the transcript shape the styling
// rule depends on: every line is a #-comment, a command at column 0, a
// continuation of a \-terminated command, or blank — and none of them
// wraps in an 80-column terminal.
func TestInstallGuidanceIsShellShaped(t *testing.T) {
	for _, args := range [][]string{nil, {"--trigger", "kbd", "--declare-hid", "kbd 046d:c52b"}} {
		body, err := renderInstallGuidance("/usr/local/bin/soft-kvm", args)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(body, "%!") {
			t.Errorf("installGuidance has a stray format verb: %s", body)
		}
		prev := ""
		for line := range strings.Lines(body) {
			line = strings.TrimRight(line, "\n")
			if n := utf8.RuneCountInString(line); n > 76 {
				t.Errorf("line is %d columns, it wraps in an 80-column terminal: %q", n, line)
			}
			switch {
			case line == "", strings.HasPrefix(line, "#"):
			case !strings.HasPrefix(line, " "):
			case strings.HasSuffix(prev, `\`):
			default:
				t.Errorf("line is neither comment, command nor continuation: %q", line)
			}
			prev = line
		}
	}

	// A binary path with spaces or single quotes is shell-quoted in both bare
	// and filled guidance, and a newline in the binary path or connect
	// arguments is refused so nothing can inject a line into the transcript.
	connectArgs := []string{"--trigger", "kbd", "--declare-hid", "kbd 046d:c52b"}
	body, err := renderInstallGuidance("/tmp/it's here/soft-kvm", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `'/tmp/it'\''s here/soft-kvm' service install serve`) {
		t.Errorf("binary path not shell-quoted in bare guidance:\n%s", body)
	}
	filled, err := renderInstallGuidance("/tmp/it's here/soft-kvm", connectArgs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(filled, `'/tmp/it'\''s here/soft-kvm' service install connect`) {
		t.Errorf("binary path not shell-quoted in filled guidance:\n%s", filled)
	}
	if _, err := renderInstallGuidance("/tmp/bad\nbin/soft-kvm", nil); err == nil {
		t.Error("newline in binary path: got nil, want error")
	}
	if _, err := renderInstallGuidance("/usr/local/bin/soft-kvm", append(connectArgs, "-D", "notify-send\nevil")); err == nil {
		t.Error("newline in connect args: got nil, want error")
	}
}

// TestVerifyUnit pins the install's last step: an active unit is a success,
// anything else is an error naming what systemctl reported.
func TestVerifyUnit(t *testing.T) {
	env := newTestServiceEnv(t)
	env.journalTail = func(context.Context, []string, string) string { return "(journal)" }

	var got []string
	env.runSystemctl = func(_ context.Context, args ...string) (string, error) {
		got = args
		return "active\n", nil
	}
	if err := env.verifyUnit(t.Context(), []string{"--user"}, "soft-kvm"); err != nil {
		t.Errorf("an active unit reported %v", err)
	}
	want := []string{"--user", "is-active", "soft-kvm"}
	if !slices.Equal(got, want) {
		t.Errorf("systemctl called with %v, want %v", got, want)
	}

	env.runSystemctl = func(_ context.Context, _ ...string) (string, error) {
		return "failed\n", errors.New("exit status 3")
	}
	err := env.verifyUnit(t.Context(), nil, "soft-kvm-serve")
	if err == nil || !strings.Contains(err.Error(), `"failed"`) {
		t.Errorf("a dead unit reported %v, want an error naming the state", err)
	}
}

// TestServiceInstallAndUninstall exercises install and uninstall flows against
// t.TempDir() with stubbed euid and systemctl.
func TestServiceInstallAndUninstall(t *testing.T) {
	connectArgs := []string{"--trigger", "kbd", "--declare-hid", "kbd 046d:c52b"}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	assertMode := func(t *testing.T, path string, want os.FileMode) {
		t.Helper()
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: err=%v info=%v, want mode %#o", path, err, info, want)
		}
	}
	setup := func(t *testing.T, euid int) (serviceEnv, *[][]string, *error) {
		t.Helper()
		env := newTestServiceEnv(t)
		env.getEuid = func() int { return euid }
		var calls [][]string
		var disableErr error
		env.runSystemctl = func(_ context.Context, args ...string) (string, error) {
			calls = append(calls, slices.Clone(args))
			if disableErr != nil && slices.Contains(args, "disable") {
				return "", disableErr
			}
			return "active\n", nil
		}
		return env, &calls, &disableErr
	}

	t.Run("installServe creates dirs and tightens env mode to 0600", func(t *testing.T) {
		env, _, _ := setup(t, 0)
		t.Setenv("SOFTKVM_TOKEN", testToken)
		envDir := env.path(serveEnvDir)
		serveEnv := filepath.Join(envDir, "env")
		must(t, os.MkdirAll(envDir, 0o755))
		must(t, os.WriteFile(serveEnv, []byte("old"), 0o644))
		must(t, os.Chmod(serveEnv, 0o644))

		must(t, env.installServe(t.Context(), []string{"14873"}))
		assertMode(t, env.path(serveBinPath), 0o755)
		assertMode(t, serveEnv, 0o600)
		assertMode(t, env.path(serveUnitPath), 0o644)
		if entries, err := os.ReadDir(envDir); err != nil || len(entries) != 1 {
			t.Fatalf("leftover files in %s: %v, %v", envDir, entries, err)
		}
	})

	t.Run("installConnect checks euid before token and writes 0600 env", func(t *testing.T) {
		rootEnv, _, _ := setup(t, 0)
		t.Setenv("SOFTKVM_TOKEN", "")
		if err := rootEnv.installConnect(t.Context(), connectArgs); err == nil || errors.Is(err, errToken) {
			t.Fatalf("root installConnect = %v, want root refusal before token check", err)
		}

		userEnv, _, _ := setup(t, 1000)
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SOFTKVM_TOKEN", testToken)
		must(t, userEnv.installConnect(t.Context(), connectArgs))
		assertMode(t, filepath.Join(home, connectEnvDir, "env"), 0o600)
		assertMode(t, filepath.Join(home, connectUnitPath), 0o644)
	})

	t.Run("uninstall validates args and euid before systemctl or HOME", func(t *testing.T) {
		t.Setenv("HOME", "")
		userEnv, calls, _ := setup(t, 1000)
		for _, bad := range [][]string{nil, {"bogus"}, {"serve", "extra"}, {"connect", "extra"}} {
			if err := userEnv.uninstall(t.Context(), bad); !errors.Is(err, errUsage) {
				t.Errorf("uninstall(%q) = %v, want errUsage", bad, err)
			}
		}
		if userEnv.uninstall(t.Context(), []string{"serve"}) == nil {
			t.Fatal("non-root uninstall serve succeeded")
		}
		if len(*calls) != 0 {
			t.Fatalf("unexpected user systemctl calls: %v", *calls)
		}

		rootEnv, rootCalls, _ := setup(t, 0)
		if rootEnv.uninstall(t.Context(), []string{"connect"}) == nil {
			t.Fatal("root uninstall connect succeeded")
		}
		if len(*rootCalls) != 0 {
			t.Fatalf("unexpected root systemctl calls: %v", *rootCalls)
		}
	})

	t.Run("uninstall removes units, preserves env and binary, and survives disable error", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SOFTKVM_TOKEN", testToken)

		userEnv, _, _ := setup(t, 1000)
		must(t, userEnv.installConnect(t.Context(), connectArgs))
		must(t, userEnv.uninstall(t.Context(), []string{"connect"}))
		if _, err := os.Stat(filepath.Join(home, connectUnitPath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("connect unit survived uninstall: %v", err)
		}
		assertMode(t, filepath.Join(home, connectEnvDir, "env"), 0o600)

		rootEnv, calls, disableErr := setup(t, 0)
		must(t, rootEnv.installServe(t.Context(), []string{"14873"}))
		*calls, *disableErr = nil, errors.New("unit broken")
		t.Setenv("HOME", "")
		if err := rootEnv.uninstall(t.Context(), []string{"serve"}); !errors.Is(err, *disableErr) {
			t.Fatalf("uninstall serve = %v, want %v", err, *disableErr)
		}
		if _, err := os.Stat(rootEnv.path(serveUnitPath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("serve unit survived disable failure: %v", err)
		}
		assertMode(t, rootEnv.path(filepath.Join(serveEnvDir, "env")), 0o600)
		assertMode(t, rootEnv.path(serveBinPath), 0o755)
		if len(*calls) != 2 || !slices.Equal((*calls)[1], []string{"daemon-reload"}) {
			t.Fatalf("systemctl calls = %v, want disable then daemon-reload", *calls)
		}
	})
}
