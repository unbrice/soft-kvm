// SPDX-FileCopyrightText: 2026 The soft-kvm Authors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// service_darwin_test.go: tests for macOS LaunchAgent rendering, validation, and install/uninstall.

package main

import (
	"bytes"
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

func newTestServiceEnv(t *testing.T) serviceEnv {
	t.Helper()
	return serviceEnv{
		getEuid:       func() int { return 501 },
		getUid:        func() int { return 501 },
		selfExe:       func() (string, error) { return "/Users/alice/Applications/soft-kvm.app/Contents/MacOS/soft-kvm", nil },
		runLsregister: func(context.Context, string) error { return nil },
		logTail:       func(string) string { return "" },
	}
}

func TestPlistString(t *testing.T) {
	if got, err := plistString(darwinInfoPlist, "CFBundleIdentifier"); err != nil || got != darwinBundleID || got == "" {
		t.Fatalf("embedded CFBundleIdentifier = %q, %v; want %q", got, err, darwinBundleID)
	}
	if _, err := plistString(darwinInfoPlist, "NoSuchKey"); err == nil {
		t.Fatal("missing key: got nil, want error")
	}
	// A key whose value is a nested <dict> or <array> must not match a later <string>.
	nested := []byte(`<plist><dict><key>Nested</key><dict><key>Inner</key><string>nope</string></dict><key>Arr</key><array><string>elem</string></array><key>After</key><string>yes</string></dict></plist>`)
	if _, err := plistString(nested, "Nested"); err == nil {
		t.Error("nested dict key should not return a string")
	}
	if _, err := plistString(nested, "Arr"); err == nil {
		t.Error("array key should not return a string")
	}
	if got, err := plistString(nested, "After"); err != nil || got != "yes" {
		t.Errorf("After = %q, %v; want %q, nil", got, err, "yes")
	}
}

func TestLastLine(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", ""},
		{"   \n\t\n", ""},
		{"single error\n", "single error"},
		{"line 1\nline 2\n  final cause  \n\n", "final cause"},
	}
	for _, tc := range cases {
		if got := lastLine([]byte(tc.in)); got != tc.want {
			t.Errorf("lastLine(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestReadLogTail(t *testing.T) {
	dir := t.TempDir()

	if got := readLogTail(filepath.Join(dir, "missing.log")); !strings.Contains(got, "cannot read") {
		t.Errorf("missing file: got %q", got)
	}
	if got := readLogTail(dir); !strings.Contains(got, "not a regular file") {
		t.Errorf("directory: got %q, want non-regular refusal", got)
	}

	empty := filepath.Join(dir, "empty.log")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readLogTail(empty); !strings.Contains(got, "is empty") {
		t.Errorf("empty file: got %q", got)
	}

	// Build a file larger than maxLogTailBytes and verify we still return the
	// exact final 20 lines without reading the entire file.
	big := filepath.Join(dir, "big.log")
	var b strings.Builder
	b.WriteString(strings.Repeat("old-padding-line\n", (maxLogTailBytes/17)+100))
	var wantLines []string
	for i := range 25 {
		line := "tail-line-" + string(rune('a'+i))
		b.WriteString(line + "\n")
		if i >= 5 {
			wantLines = append(wantLines, line)
		}
	}
	if err := os.WriteFile(big, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, want := readLogTail(big), strings.Join(wantLines, "\n"); got != want {
		t.Errorf("big log tail mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestAppBundlePath(t *testing.T) {
	cases := []struct {
		bin  string
		want string
		ok   bool
	}{
		{"/Users/alice/Applications/soft-kvm.app/Contents/MacOS/soft-kvm", "/Users/alice/Applications/soft-kvm.app", true},
		{"/Applications/SoftKVM.app/Contents/MacOS/soft-kvm", "/Applications/SoftKVM.app", true},
		{"/Users/alice/.local/bin/soft-kvm", "", false},
		{"/Users/alice/.app/Contents/MacOS/soft-kvm", "", false},
		{"/Users/alice/soft-kvm.app/MacOS/soft-kvm", "", false},
		{"/Users/alice/soft-kvm.app/Contents/Resources/soft-kvm", "", false},
	}
	for _, tc := range cases {
		got, ok := appBundlePath(tc.bin)
		if got != tc.want || ok != tc.ok {
			t.Errorf("appBundlePath(%q) = (%q, %v), want (%q, %v)", tc.bin, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseLaunchctlState(t *testing.T) {
	running := `gui/501/io.github.unbrice.soft-kvm = {
	active count = 1
	type = LaunchAgent
	state = running
	endpoints = {
		state = active
	}
	pid = 1234
}
`
	if got := parseLaunchctlState(running); got != "running" {
		t.Errorf("running sample: got %q, want %q", got, "running")
	}

	stopped := `gui/501/io.github.unbrice.soft-kvm = {
	state = not running
	last exit code = 1
	endpoints = {
		state = active
	}
}
`
	if got := parseLaunchctlState(stopped); got != "not running" {
		t.Errorf("stopped sample: got %q, want %q", got, "not running")
	}
}

// TestPlutilLint validates rendered LaunchAgent plists with Apple's plutil
// including arguments containing quotes, spaces, and XML metacharacters.
func TestPlutilLint(t *testing.T) {
	if _, err := exec.LookPath("plutil"); err != nil {
		t.Skip("plutil not on PATH")
	}
	args := []string{
		"--trigger", "kbd",
		"--declare-hid", "kbd 046d:c548:1 host=2",
		"--declare-screen", `"LG <HDR> & WQHD" dp1 lg`,
		"-A", "take-screen",
		"-D", `osascript -e 'display notification "left & gone"'`,
	}
	plist, err := renderLaunchdPlist(
		"/Users/alice/Applications/soft-kvm.app/Contents/MacOS/soft-kvm",
		args,
		"/Users/alice/Library/Application Support/soft-kvm/token",
		"/Users/alice/Library/Logs/soft-kvm.log",
	)
	if err != nil {
		t.Fatalf("renderLaunchdPlist: %v", err)
	}
	p := filepath.Join(t.TempDir(), "connect.plist")
	if err := os.WriteFile(p, []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "plutil", "-lint", p).CombinedOutput()
	if err != nil {
		t.Fatalf("plutil -lint failed: %v\n%s\nplist:\n%s", err, out, plist)
	}
}

func TestCheckInstallManaged(t *testing.T) {
	if err := checkInstallManaged(""); err != nil {
		t.Fatalf("empty managedBy: got %v, want nil", err)
	}
	if err := checkInstallManaged("nix"); err == nil || !strings.Contains(err.Error(), "nixosModules.default") {
		t.Fatalf("nix: got %v, want nixosModules.default refusal", err)
	}
	if err := checkInstallManaged("brew"); err == nil || !strings.Contains(err.Error(), "brew") || !strings.Contains(err.Error(), "package manager") {
		t.Fatalf("brew: got %v, want package manager refusal mentioning brew", err)
	}
}

func TestValidateDarwinInstall(t *testing.T) {
	base := []string{"--trigger", "kbd", "--declare-hid", "kbd 046d:c548:1"}

	for _, tc := range []struct {
		managed string
		want    string
	}{
		{"nix", "nixosModules.default"},
		{"brew", "package manager"},
	} {
		for _, euid := range []int{0, 501} {
			if _, err := validateDarwinInstall(euid, tc.managed, "", "/nonexistent/token", base); err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, errToken) {
				t.Fatalf("managed=%q (euid=%d): got %v, want %q refusal before euid/token check", tc.managed, euid, err, tc.want)
			}
		}
	}

	// Root euid is checked before opening SOFTKVM_TOKEN_FILE.
	if _, err := validateDarwinInstall(0, "", "", "/nonexistent/token", base); err == nil || !strings.Contains(err.Error(), "regular user") || errors.Is(err, errToken) {
		t.Fatalf("root: got %v, want regular-user refusal before token check", err)
	}

	if _, err := validateDarwinInstall(501, "", "", "", base); !errors.Is(err, errToken) {
		t.Fatalf("missing token: got %v, want errToken", err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := validateDarwinInstall(501, "", "", tokenFile, base); err != nil || tok != testToken {
		t.Fatalf("valid connect with token file: got %q, %v; want %q, nil", tok, err, testToken)
	}

	for _, bad := range [][]string{
		nil,
		{"--trigger", "kbd", "--declare-hid", "kbd 046d:c548:1", "-A", "take-screen"},
		{"--trigger", "kbd", "--declare-hid", "kbd 046d:c548:1", "-D", "bad\x00arg"},
	} {
		if _, err := validateDarwinInstall(501, "", testToken, "", bad); err == nil {
			t.Errorf("connect args %q: got nil, want error", bad)
		}
	}
}

func TestBakesRawArgs(t *testing.T) {
	rawArgs := []string{"--trigger", "kbd", "--declare-hid", "kbd 046d:c548:1"}
	if err := validateConnectArgs(rawArgs); err != nil {
		t.Fatalf("validateConnectArgs(%v): %v", rawArgs, err)
	}
	plist, err := renderLaunchdPlist(
		"/Users/alice/Applications/soft-kvm.app/Contents/MacOS/soft-kvm",
		rawArgs,
		"/Users/alice/Library/Application Support/soft-kvm/token",
		"/Users/alice/Library/Logs/soft-kvm.log",
	)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plist, "--notify-cmd") {
		t.Errorf("plist bakes a --notify-cmd default the user never passed:\n%s", plist)
	}
	for _, want := range []string{
		"<string>/Users/alice/Applications/soft-kvm.app/Contents/MacOS/soft-kvm</string>",
		"<string>connect</string>",
		"<string>--trigger</string>",
		"<string>kbd</string>",
		"<string>--declare-hid</string>",
		"<string>kbd 046d:c548:1</string>",
		"<string>" + darwinBundleID + "</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("plist missing %q:\n%s", want, plist)
		}
	}
}

func TestInstallGuidanceIsShellShaped(t *testing.T) {
	body := renderInstallGuidance()
	if strings.Contains(body, "%!") {
		t.Errorf("installGuidance has a stray format verb: %s", body)
	}
	if !strings.Contains(body, "service install --trigger") {
		t.Errorf("installGuidance missing direct service install command:\n%s", body)
	}
	if !strings.Contains(body, darwinBundleID) {
		t.Errorf("installGuidance missing bundle ID %q:\n%s", darwinBundleID, body)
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

func TestVerifyAgent(t *testing.T) {
	env := newTestServiceEnv(t)
	env.logTail = func(string) string { return "(log)" }

	var got []string
	env.runLaunchctl = func(_ context.Context, args ...string) (string, error) {
		got = args
		return "gui/501/io.github.unbrice.soft-kvm = {\n\tstate = running\n\tpid = 42\n}\n", nil
	}
	if err := env.verifyAgent(t.Context(), "gui/501/io.github.unbrice.soft-kvm", "/tmp/soft-kvm.log"); err != nil {
		t.Errorf("running agent reported %v", err)
	}
	if want := []string{"print", "gui/501/io.github.unbrice.soft-kvm"}; !slices.Equal(got, want) {
		t.Errorf("launchctl called with %v, want %v", got, want)
	}

	env.runLaunchctl = func(_ context.Context, _ ...string) (string, error) {
		return "gui/501/io.github.unbrice.soft-kvm = {\n\tstate = spawn scheduled\n}\n", nil
	}
	if err := env.verifyAgent(t.Context(), "gui/501/io.github.unbrice.soft-kvm", "/tmp/soft-kvm.log"); err == nil || !strings.Contains(err.Error(), `"spawn scheduled"`) {
		t.Errorf("crashed agent reported %v, want error naming state", err)
	}
}

func TestDarwinServiceInstallAndUninstall(t *testing.T) {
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
	setup := func(t *testing.T) (serviceEnv, *[]string, *error) {
		t.Helper()
		env := newTestServiceEnv(t)
		var events []string
		var bootoutErr error
		env.runLsregister = func(_ context.Context, appPath string) error {
			events = append(events, "lsregister:"+appPath)
			return nil
		}
		env.runLaunchctl = func(_ context.Context, args ...string) (string, error) {
			events = append(events, "launchctl:"+strings.Join(args, " "))
			if bootoutErr != nil && len(args) > 0 && args[0] == "bootout" {
				return "", bootoutErr
			}
			if len(args) > 0 && args[0] == "print" {
				return "\tstate = running\n", nil
			}
			return "", nil
		}
		return env, &events, &bootoutErr
	}

	t.Run("install registers .app before bootstrap, writes 0600 token, and keeps secret out of plist", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SOFTKVM_TOKEN", testToken)
		t.Setenv("SOFTKVM_TOKEN_FILE", "")

		env, events, _ := setup(t)
		must(t, env.install(t.Context(), connectArgs))

		tokenPath := filepath.Join(home, "Library", "Application Support", "soft-kvm", "token")
		plistPath := filepath.Join(home, darwinLaunchAgents, darwinBundleID+".plist")
		assertMode(t, tokenPath, 0o600)
		assertMode(t, plistPath, 0o644)

		tokBytes, err := os.ReadFile(tokenPath)
		must(t, err)
		if strings.TrimSpace(string(tokBytes)) != testToken {
			t.Fatalf("token file = %q, want %q", tokBytes, testToken)
		}
		plistBytes, err := os.ReadFile(plistPath)
		must(t, err)
		if strings.Contains(string(plistBytes), testToken) {
			t.Fatalf("plist must not contain raw shared secret")
		}
		if !strings.Contains(string(plistBytes), tokenPath) {
			t.Fatalf("plist missing SOFTKVM_TOKEN_FILE %q:\n%s", tokenPath, plistBytes)
		}

		wantPrefix := []string{
			"lsregister:/Users/alice/Applications/soft-kvm.app",
			"launchctl:bootout gui/501/" + darwinBundleID,
			"launchctl:enable gui/501/" + darwinBundleID,
			"launchctl:bootstrap gui/501 " + plistPath,
			"launchctl:print gui/501/" + darwinBundleID,
		}
		if !slices.Equal(*events, wantPrefix) {
			t.Fatalf("events = %v\nwant   = %v", *events, wantPrefix)
		}
	})

	t.Run("serve is rejected across install, print, and uninstall", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SOFTKVM_TOKEN", testToken)
		t.Setenv("SOFTKVM_TOKEN_FILE", "")

		env, events, _ := setup(t)
		if err := env.install(t.Context(), []string{"serve"}); !errors.Is(err, errDarwinServeUnsupported) {
			t.Fatalf("install serve = %v, want errDarwinServeUnsupported", err)
		}
		var buf bytes.Buffer
		if err := env.print(&buf, []string{"serve"}); !errors.Is(err, errDarwinServeUnsupported) {
			t.Fatalf("print serve = %v, want errDarwinServeUnsupported", err)
		}
		if err := env.uninstall(t.Context(), []string{"serve"}); !errors.Is(err, errDarwinServeUnsupported) {
			t.Fatalf("uninstall serve = %v, want errDarwinServeUnsupported", err)
		}
		if len(*events) != 0 {
			t.Fatalf("unexpected calls when serve rejected: %v", *events)
		}
	})

	t.Run("bare binary skips lsregister", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SOFTKVM_TOKEN", testToken)
		t.Setenv("SOFTKVM_TOKEN_FILE", "")

		env, events, _ := setup(t)
		env.selfExe = func() (string, error) { return "/Users/alice/.local/bin/soft-kvm", nil }
		must(t, env.install(t.Context(), connectArgs))
		for _, ev := range *events {
			if strings.HasPrefix(ev, "lsregister:") {
				t.Fatalf("unexpected lsregister call for bare binary: %v", *events)
			}
		}
	})

	t.Run("managedBy refuses install across all forms while print and uninstall work", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SOFTKVM_TOKEN", testToken)
		t.Setenv("SOFTKVM_TOKEN_FILE", "")

		for _, args := range [][]string{
			nil,
			connectArgs,
			{"serve"},
		} {
			env, events, _ := setup(t)
			env.managedBy = "brew"
			if err := env.install(t.Context(), args); err == nil || !strings.Contains(err.Error(), "package manager") {
				t.Fatalf("install(%q) = %v, want package manager refusal", args, err)
			}
			if len(*events) != 0 {
				t.Fatalf("unexpected calls on refused install: %v", *events)
			}
		}

		var buf bytes.Buffer
		env, events, _ := setup(t)
		env.managedBy = "brew"
		must(t, env.print(&buf, connectArgs))
		if !strings.Contains(buf.String(), "<string>"+darwinBundleID+"</string>") {
			t.Fatalf("print output unexpected:\n%s", buf.String())
		}
		must(t, env.uninstall(t.Context(), nil))
		if len(*events) != 1 || (*events)[0] != "launchctl:bootout gui/501/"+darwinBundleID {
			t.Fatalf("uninstall events = %v, want bootout", *events)
		}
	})

	t.Run("uninstall rejects extra arguments", func(t *testing.T) {
		env, events, _ := setup(t)
		if err := env.uninstall(t.Context(), []string{"extra"}); !errors.Is(err, errUsage) {
			t.Fatalf("uninstall extra = %v, want errUsage", err)
		}
		if len(*events) != 0 {
			t.Fatalf("unexpected calls on bad uninstall: %v", *events)
		}
	})

	t.Run("uninstall removes plist, preserves token, and survives bootout error", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SOFTKVM_TOKEN", testToken)
		t.Setenv("SOFTKVM_TOKEN_FILE", "")

		env, events, bootoutErr := setup(t)
		must(t, env.install(t.Context(), connectArgs))
		*events, *bootoutErr = nil, errors.New("not loaded")

		err := env.uninstall(t.Context(), nil)
		if !errors.Is(err, *bootoutErr) {
			t.Fatalf("uninstall = %v, want %v", err, *bootoutErr)
		}
		plistPath := filepath.Join(home, darwinLaunchAgents, darwinBundleID+".plist")
		if _, err := os.Stat(plistPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("plist survived uninstall: %v", err)
		}
		tokenPath := filepath.Join(home, "Library", "Application Support", "soft-kvm", "token")
		assertMode(t, tokenPath, 0o600)
	})
}
