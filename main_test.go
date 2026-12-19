// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// main_test.go: tests for CLI flag parsing, connect validation, and console logging.

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/unbrice/soft-kvm/client"
)

func TestRequireToken(t *testing.T) {
	t.Setenv("SOFTKVM_TOKEN_FILE", "")
	okMin := strings.Repeat("a", tokenMinLen)
	okGood := strings.Repeat("a", tokenGoodLen)
	for _, want := range []string{okMin, okGood} {
		t.Setenv("SOFTKVM_TOKEN", want)
		if got, err := requireToken(); err != nil || got != want {
			t.Errorf("len=%d: got %q, %v; want %q, nil", len(want), got, err, want)
		}
	}

	t.Setenv("SOFTKVM_TOKEN", "")
	if _, err := requireToken(); !errors.Is(err, errToken) || !errors.Is(err, errTokenMissing) || err.Error() != "SOFTKVM_TOKEN or SOFTKVM_TOKEN_FILE is required" {
		t.Errorf("empty token: got %v, want errToken/errTokenMissing with missing-token message", err)
	}

	bad := []string{
		strings.Repeat("a", tokenMinLen-1),
		okGood + "\nLD_PRELOAD=/tmp/x",
		okGood + "\r",
		okGood + " b",
		okGood + "\tb",
		okGood + `"`,
		okGood + `'`,
		okGood + `\`,
		okGood + "\x1b",
		okGood + "\x7f",
		okGood + "é",
		okGood + "\xff",
	}
	for _, tok := range bad {
		t.Setenv("SOFTKVM_TOKEN", tok)
		_, err := requireToken()
		if !errors.Is(err, errToken) || errors.Is(err, errTokenMissing) {
			t.Errorf("token %q: got %v, want non-missing errToken", tok, err)
		}
		if err != nil && (strings.Contains(err.Error(), "is required") || !strings.HasPrefix(err.Error(), "invalid token: ")) {
			t.Errorf("token %q: misleading error %q", tok, err.Error())
		}
	}
}

func TestRequireTokenFile(t *testing.T) {
	okGood := strings.Repeat("a", tokenGoodLen)
	writeSecret := func(t *testing.T, name, content string, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	captureWarns := func(t *testing.T) *bytes.Buffer {
		t.Helper()
		var buf bytes.Buffer
		prev := slog.Default()
		t.Cleanup(func() { slog.SetDefault(prev) })
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		return &buf
	}

	t.Run("trailing newlines trimmed and tight modes do not warn", func(t *testing.T) {
		warns := captureWarns(t)
		t.Setenv("SOFTKVM_TOKEN", "")
		for _, tc := range []struct {
			name    string
			content string
			mode    os.FileMode
		}{
			{"plain 0600", okGood, 0o600},
			{"lf 0400", okGood + "\n", 0o400},
			{"crlf 0600", okGood + "\r\n", 0o600},
			{"multiple trailing newlines", okGood + "\r\n\n", 0o600},
			// Group bits are allowed so systemd LoadCredential POSIX ACL masks on NixOS do not false-positive.
			{"group-readable 0640", okGood + "\n", 0o640},
			{"group-readable 0440", okGood + "\n", 0o440},
		} {
			t.Run(tc.name, func(t *testing.T) {
				warns.Reset()
				p := writeSecret(t, "token", tc.content, tc.mode)
				t.Setenv("SOFTKVM_TOKEN_FILE", p)
				got, err := requireToken()
				if err != nil || got != okGood {
					t.Fatalf("got %q, %v; want %q, nil", got, err, okGood)
				}
				if warns.Len() != 0 {
					t.Errorf("unexpected warning for mode %04o: %s", tc.mode, warns.String())
				}
			})
		}
	})

	t.Run("world-accessible bits warn", func(t *testing.T) {
		warns := captureWarns(t)
		t.Setenv("SOFTKVM_TOKEN", "")
		for _, mode := range []os.FileMode{0o644, 0o604, 0o602, 0o601} {
			warns.Reset()
			p := writeSecret(t, "token", okGood+"\n", mode)
			t.Setenv("SOFTKVM_TOKEN_FILE", p)
			got, err := requireToken()
			if err != nil || got != okGood {
				t.Fatalf("mode %04o: got %q, %v; want %q, nil", mode, got, err, okGood)
			}
			if !strings.Contains(warns.String(), "world-accessible") {
				t.Errorf("mode %04o: expected world-accessible warning, got %q", mode, warns.String())
			}
		}
	})

	t.Run("symlinks inspect target permissions", func(t *testing.T) {
		warns := captureWarns(t)
		t.Setenv("SOFTKVM_TOKEN", "")

		// Symlink (0777) -> 0600 target (sops-nix / agenix shape): must not warn.
		tightTarget := writeSecret(t, "secret", okGood+"\n", 0o600)
		tightLink := filepath.Join(t.TempDir(), "link-tight")
		if err := os.Symlink(tightTarget, tightLink); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SOFTKVM_TOKEN_FILE", tightLink)
		got, err := requireToken()
		if err != nil || got != okGood {
			t.Fatalf("tight symlink: got %q, %v; want %q, nil", got, err, okGood)
		}
		if warns.Len() != 0 {
			t.Errorf("tight symlink should not warn: %s", warns.String())
		}

		// Symlink -> 0644 target: must warn.
		looseTarget := writeSecret(t, "secret", okGood+"\n", 0o644)
		looseLink := filepath.Join(t.TempDir(), "link-loose")
		if err := os.Symlink(looseTarget, looseLink); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SOFTKVM_TOKEN_FILE", looseLink)
		got, err = requireToken()
		if err != nil || got != okGood {
			t.Fatalf("loose symlink: got %q, %v; want %q, nil", got, err, okGood)
		}
		if !strings.Contains(warns.String(), "world-accessible") {
			t.Errorf("loose symlink: expected world-accessible warning, got %q", warns.String())
		}
	})

	t.Run("both SOFTKVM_TOKEN and SOFTKVM_TOKEN_FILE refused", func(t *testing.T) {
		p := writeSecret(t, "token", okGood, 0o600)
		t.Setenv("SOFTKVM_TOKEN", okGood)
		t.Setenv("SOFTKVM_TOKEN_FILE", p)
		_, err := requireToken()
		if !errors.Is(err, errToken) || errors.Is(err, errTokenMissing) {
			t.Fatalf("both set: got %v, want non-missing errToken", err)
		}
		if want := "set only one of SOFTKVM_TOKEN or SOFTKVM_TOKEN_FILE, not both"; err.Error() != want {
			t.Fatalf("both set: got %q, want %q", err.Error(), want)
		}
	})

	t.Run("missing, directory, empty, and malformed files fail", func(t *testing.T) {
		t.Setenv("SOFTKVM_TOKEN", "")
		assertFileErr := func(t *testing.T, label string, err error) {
			t.Helper()
			if !errors.Is(err, errToken) || errors.Is(err, errTokenMissing) {
				t.Errorf("%s: got %v, want non-missing errToken", label, err)
				return
			}
			if strings.Contains(err.Error(), "is required") || !strings.HasPrefix(err.Error(), "SOFTKVM_TOKEN_FILE ") {
				t.Errorf("%s: unexpected error wording %q", label, err.Error())
			}
		}

		missing := filepath.Join(t.TempDir(), "missing")
		t.Setenv("SOFTKVM_TOKEN_FILE", missing)
		_, err := requireToken()
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing file: got %v, want ErrNotExist", err)
		}
		assertFileErr(t, "missing file", err)

		t.Setenv("SOFTKVM_TOKEN_FILE", t.TempDir())
		_, err = requireToken()
		assertFileErr(t, "directory", err)

		for _, content := range []string{"", "\n", "\r\n", "short", okGood + "\nextra\n", " " + okGood} {
			p := writeSecret(t, "bad", content, 0o600)
			t.Setenv("SOFTKVM_TOKEN_FILE", p)
			_, err := requireToken()
			assertFileErr(t, "content "+content, err)
		}
	})

	t.Run("bounded read rejects oversized file and /dev/zero", func(t *testing.T) {
		warns := captureWarns(t)
		t.Setenv("SOFTKVM_TOKEN", "")

		big := writeSecret(t, "big", strings.Repeat("a", maxTokenFileBytes+1), 0o600)
		t.Setenv("SOFTKVM_TOKEN_FILE", big)
		if _, err := requireToken(); !errors.Is(err, errToken) || errors.Is(err, errTokenMissing) || strings.Contains(err.Error(), "is required") {
			t.Fatalf("oversized file: got %v, want clean non-missing errToken", err)
		}

		if _, err := os.Stat("/dev/zero"); err == nil {
			warns.Reset()
			t.Setenv("SOFTKVM_TOKEN_FILE", "/dev/zero")
			if _, err := requireToken(); !errors.Is(err, errToken) || errors.Is(err, errTokenMissing) || strings.Contains(err.Error(), "is required") {
				t.Fatalf("/dev/zero: got %v, want clean non-missing errToken", err)
			}
			if warns.Len() != 0 {
				t.Errorf("/dev/zero should fail before warning: %s", warns.String())
			}
		}
	})
}

func TestFormatVersion(t *testing.T) {
	fullRev := "0123456789abcdef0123456789abcdef01234567"
	bi := func(ver string, settings ...debug.BuildSetting) *debug.BuildInfo {
		return &debug.BuildInfo{
			Main:     debug.Module{Version: ver},
			Settings: settings,
		}
	}
	rev := func(v string) debug.BuildSetting { return debug.BuildSetting{Key: "vcs.revision", Value: v} }
	mod := func(v string) debug.BuildSetting { return debug.BuildSetting{Key: "vcs.modified", Value: v} }

	cases := []struct {
		name           string
		bi             *debug.BuildInfo
		commitOverride string
		goos, goarch   string
		want           string
	}{
		{
			name: "tagged go install without vcs",
			bi:   bi("v0.1.0"),
			goos: "linux", goarch: "amd64",
			want: "soft-kvm v0.1.0 (linux/amd64)",
		},
		{
			name: "tagged goreleaser build with vcs",
			bi:   bi("v0.1.0", rev(fullRev), mod("false")),
			goos: "darwin", goarch: "arm64",
			want: "soft-kvm v0.1.0 (0123456789ab, darwin/arm64)",
		},
		{
			name: "tagged dirty does not duplicate +dirty",
			bi:   bi("v0.1.0+dirty", rev(fullRev), mod("true")),
			goos: "linux", goarch: "amd64",
			want: "soft-kvm v0.1.0+dirty (0123456789ab, linux/amd64)",
		},
		{
			name: "pseudo-version does not repeat revision",
			bi:   bi("v0.1.1-0.20260401000000-0123456789ab", rev(fullRev), mod("false")),
			goos: "linux", goarch: "amd64",
			want: "soft-kvm v0.1.1-0.20260401000000-0123456789ab (linux/amd64)",
		},
		{
			name:           "nix build with (devel) uses main.commit",
			bi:             bi("(devel)"),
			commitOverride: "a1b2c3d",
			goos:           "linux", goarch: "amd64",
			want: "soft-kvm nix-a1b2c3d (linux/amd64)",
		},
		{
			name:           "nix dirty build with empty Main.Version",
			bi:             bi(""),
			commitOverride: "dirty",
			goos:           "linux", goarch: "arm64",
			want: "soft-kvm nix-dirty (linux/arm64)",
		},
		{
			name:           "nix build with nil BuildInfo",
			bi:             nil,
			commitOverride: "a1b2c3d",
			goos:           "linux", goarch: "amd64",
			want: "soft-kvm nix-a1b2c3d (linux/amd64)",
		},
		{
			name:           "tagged version takes precedence over commitOverride",
			bi:             bi("v0.1.0"),
			commitOverride: "a1b2c3d",
			goos:           "linux", goarch: "amd64",
			want: "soft-kvm v0.1.0 (linux/amd64)",
		},
		{
			name: "local devel build with clean vcs",
			bi:   bi("(devel)", rev(fullRev), mod("false")),
			goos: "linux", goarch: "amd64",
			want: "soft-kvm (devel) (0123456789ab, linux/amd64)",
		},
		{
			name: "local devel build with modified vcs",
			bi:   bi("(devel)", rev(fullRev), mod("true")),
			goos: "linux", goarch: "amd64",
			want: "soft-kvm (devel) (0123456789ab+dirty, linux/amd64)",
		},
		{
			name: "bare devel fallback",
			bi:   nil,
			goos: "linux", goarch: "amd64",
			want: "soft-kvm (devel) (linux/amd64)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatVersion(tc.bi, tc.commitOverride, tc.goos, tc.goarch); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRunVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runVersion(nil, &out, &errOut); err != nil {
		t.Fatalf("runVersion(nil): %v", err)
	}
	wantPlatform := runtime.GOOS + "/" + runtime.GOARCH
	if !strings.HasPrefix(out.String(), "soft-kvm ") || !strings.Contains(out.String(), wantPlatform) {
		t.Errorf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if err := runVersion([]string{"--help"}, &out, &errOut); !errors.Is(err, errHelp) {
		t.Errorf("--help: got %v, want errHelp", err)
	}

	for _, bad := range [][]string{{"extra"}, {"--unknown"}} {
		out.Reset()
		errOut.Reset()
		if err := runVersion(bad, &out, &errOut); !errors.Is(err, errUsage) {
			t.Errorf("runVersion(%q): got %v, want errUsage", bad, err)
		}
	}
}

func TestUsageTo(t *testing.T) {
	var buf bytes.Buffer
	usageTo(&buf, "")
	unmanaged := buf.String()
	for _, want := range []string{
		"  serve ",
		"  activate ",
		"  connect ",
		"  detect\n",
		"  service <install|print|uninstall> [serve|connect] [args]\n",
		"  version\n",
	} {
		if !strings.Contains(unmanaged, want) {
			t.Errorf("unmanaged usage omitted %q:\n%s", want, unmanaged)
		}
	}

	for _, managed := range []string{"nix", "apt"} {
		buf.Reset()
		usageTo(&buf, managed)
		out := buf.String()
		if strings.Contains(out, "service") {
			t.Errorf("managedBy=%q usage should omit service subcommand:\n%s", managed, out)
		}
		if !strings.Contains(out, "  detect\n  version\n") {
			t.Errorf("managedBy=%q usage left unexpected formatting between detect and version:\n%s", managed, out)
		}
		for _, want := range []string{"  serve ", "  activate ", "  connect "} {
			if !strings.Contains(out, want) {
				t.Errorf("managedBy=%q usage omitted %q:\n%s", managed, want, out)
			}
		}
	}
}

func TestServeListenAddr(t *testing.T) {
	ok := []struct {
		in   string
		addr string
		port int
	}{
		{"", ":14873", 14873},
		{"8080", ":8080", 8080},
		{":9000", ":9000", 9000},
		{"127.0.0.1:9000", "127.0.0.1:9000", 9000},
	}
	for _, tc := range ok {
		addr, port, err := serveListenAddr(tc.in)
		if err != nil || addr != tc.addr || port != tc.port {
			t.Errorf("serveListenAddr(%q) = %q, %d, %v; want %q, %d, nil", tc.in, addr, port, err, tc.addr, tc.port)
		}
	}
	for _, bad := range []string{"notaport", "0", "99999", "host:bad"} {
		if _, _, err := serveListenAddr(bad); err == nil {
			t.Errorf("serveListenAddr(%q): got nil, want error", bad)
		}
	}
}

func TestRejectExtraArgs(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		want    int
		wantErr string // substring; empty means success
	}{
		{name: "none expected, none given", args: nil, want: 0},
		{name: "within limit", args: nil, want: 1},
		{name: "at limit", args: []string{"linux"}, want: 1},
		{name: "extra positional", args: []string{"14873", "8800"}, want: 1, wantErr: `"8800"`},
		{name: "extra when none expected", args: []string{"14873"}, want: 0, wantErr: `"14873"`},
		{name: "flag after positional", args: []string{"14873", "--state", "/tmp/x"}, want: 1, wantErr: "flags must come first"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := rejectExtraArgs("cmd", tc.args, tc.want)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("got error %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestSplitCommand(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    []string
		wantErr bool
	}{
		{name: "one word", in: "take-screen", want: []string{"take-screen"}},
		{name: "words", in: "ddcutil setvcp 0xF4  0xD0", want: []string{"ddcutil", "setvcp", "0xF4", "0xD0"}},
		{name: "surrounding space", in: "  a b\t", want: []string{"a", "b"}},
		{name: "single quotes", in: `notify-send 'two words' x`, want: []string{"notify-send", "two words", "x"}},
		{name: "double quotes", in: `notify-send "two words"`, want: []string{"notify-send", "two words"}},
		{name: "quotes join a word", in: `a"b c"'d e'f`, want: []string{"ab cd ef"}},
		{name: "empty quoted argument", in: `a '' b`, want: []string{"a", "", "b"}},
		{name: "backslash space", in: `/opt/my\ dir/run x`, want: []string{"/opt/my dir/run", "x"}},
		{name: "escapes inside double quotes", in: `say "a \"b\" \\ \n"`, want: []string{"say", `a "b" \ \n`}},
		{name: "no expansion", in: `echo $HOME *.go $(id) a|b; c`, want: []string{"echo", "$HOME", "*.go", "$(id)", "a|b;", "c"}},
		{name: "single quotes are literal", in: `'a\b'`, want: []string{`a\b`}},
		{name: "empty", in: "", wantErr: true},
		{name: "empty quoted program", in: `''`, wantErr: true},
		{name: "empty quoted program with args", in: `"" arg`, wantErr: true},
		{name: "only space", in: "  \t", wantErr: true},
		{name: "unterminated single", in: `a 'b`, wantErr: true},
		{name: "unterminated double", in: `a "b`, wantErr: true},
		{name: "trailing backslash", in: `a\`, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := splitCommand(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got %q, nil; want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("got error %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// -A and -D are spellings of the long flags, repeat, and keep their order.
func TestConnectCommandFlags(t *testing.T) {
	fs, v := newConnectFlagSet()
	fs.SetOutput(io.Discard)
	args := []string{"-D", "notify-send 'left'", "--on-deactivation", "logger bye", "-A", "notify-send 'hi there'", "--trigger", "kbd", "--declare-hid", "kbd 046d:c52b"}
	if err := parseArgs(fs, args); err != nil {
		t.Fatal(err)
	}
	if _, err := validateConnect(fs, v); err != nil {
		t.Fatal(err)
	}
	wantD := [][]string{{"notify-send", "left"}, {"logger", "bye"}}
	if !slices.EqualFunc(v.onDeactivation.argv, wantD, slices.Equal) {
		t.Errorf("on-deactivation = %q, want %q", v.onDeactivation.argv, wantD)
	}
	wantA := [][]string{{"notify-send", "hi there"}}
	if !slices.EqualFunc(v.onActivation.argv, wantA, slices.Equal) {
		t.Errorf("on-activation = %q, want %q", v.onActivation.argv, wantA)
	}

	// A command that does not split is a parse error, not a runtime surprise.
	fs, _ = newConnectFlagSet()
	fs.SetOutput(io.Discard)
	if err := parseArgs(fs, []string{"-D", "unterminated 'quote"}); !errors.Is(err, errUsage) {
		t.Errorf("unterminated quote: got %v, want errUsage", err)
	}
}

func parseConnect(t *testing.T, args ...string) (wiring, error) {
	t.Helper()
	fs, v := newConnectFlagSet()
	fs.SetOutput(io.Discard)
	// A trigger every case needs, declared with no channel; a --trigger in
	// args comes later and wins.
	args = append([]string{"--trigger", "trig", "--declare-hid", "trig 046d:c52b"}, args...)
	if err := parseArgs(fs, args); err != nil {
		t.Fatalf("parse %q: %v", args, err)
	}
	return validateConnect(fs, v)
}

func TestValidateConnect(t *testing.T) {
	const lg = `"LG HDR WQHD" dp1 lg`
	cases := []struct {
		name    string
		args    []string
		wantErr string // substring pinning which rule fired; empty means success
	}{
		{name: "full wiring", args: []string{
			"--declare-screen", lg, "--declare-hid", "keyboard 046d:c548:1 host=1", "--declare-hid", "mouse 046d:c548:2 host=1",
			"-A", "take-screen", "-A", "take-hid", "-D", "notify-send left"}},
		{name: "no command at all", args: nil},
		{name: "only -D", args: []string{"-D", "notify-send left"}},
		{name: "device declared without take-hid still gives it away", args: []string{
			"--declare-hid", "mouse 046d:c548:2 host=1"}},
		{name: "take-screen alone", args: []string{"--declare-screen", lg, "-A", "take-screen"}},
		{name: "monitor and device may share a name", args: []string{
			"--declare-screen", "desk dp1", "--declare-hid", "desk 046d:c548:2 host=1", "-A", "take-screen", "-A", "take-hid"}},
		{name: "two triggers by declared names", args: []string{
			"--trigger", "keyboard,trig", "--declare-hid", "keyboard 046d:c548:1 host=1"}},
		{name: "valid custom id and zero bounds", args: []string{
			"--id", "work_box-1.lan", "--settle", "0s", "--switch-retries", "0", "--switch-timeout", "1s"}},

		{name: "take-screen without screen", args: []string{"-A", "take-screen"}, wantErr: "--declare-screen"},
		{name: "screen without take-screen", args: []string{"--declare-screen", lg}, wantErr: "take-screen"},
		{name: "screen with only take-hid", args: []string{"--declare-screen", lg, "--declare-hid", "m 046d:c548:2 host=1", "-A", "take-hid"}, wantErr: "take-screen"},
		{name: "take-hid without host=N", args: []string{"-A", "take-hid"}, wantErr: "host=N"},
		{name: "take-screen in -D", args: []string{"--declare-screen", lg, "-A", "take-screen", "-D", "take-screen"}, wantErr: "-A"},
		{name: "take-hid in -D", args: []string{"-D", "take-hid"}, wantErr: "-A"},
		{name: "take-screen with argument", args: []string{"--declare-screen", lg, "-A", "take-screen dp1"}, wantErr: "argument"},
		{name: "take-hid with argument", args: []string{"--declare-hid", "m 046d:c548:2 host=1", "-A", "take-hid mouse"}, wantErr: "argument"},

		{name: "invalid screen declaration", args: []string{"--declare-screen", "LG vga", "-A", "take-screen"}, wantErr: "--declare-screen"},
		{name: "invalid hid declaration", args: []string{"--declare-hid", "my-mouse! 046d:c548:2 host=1", "-A", "take-hid"}, wantErr: "--declare-hid"},
		{name: "duplicate monitor case-insensitively", args: []string{"--declare-screen", "LG dp1", "--declare-screen", "lg hdmi1", "-A", "take-screen"}, wantErr: "twice"},
		{name: "duplicate device", args: []string{"--declare-hid", "m 046d:c548:2 host=1", "--declare-hid", "m 046d:c548:3 host=2", "-A", "take-hid"}, wantErr: "twice"},
		{name: "stray positional", args: []string{"--", "take-screen"}, wantErr: "-A"},

		{name: "empty trigger", args: []string{"--trigger", ""}, wantErr: "--trigger"},
		{name: "trigger by address instead of name", args: []string{"--trigger", "046d:c52b"}, wantErr: "--declare-hid"},
		{name: "trigger naming undeclared device", args: []string{"--trigger", "mouse", "--declare-hid", "keyboard 046d:c548:1 host=1"}, wantErr: "mouse"},

		{name: "empty id", args: []string{"--id", ""}, wantErr: "--id"},
		{name: "bad id char", args: []string{"--id", "a/b"}, wantErr: "--id"},
		{name: "id over 64 chars", args: []string{"--id", strings.Repeat("a", 65)}, wantErr: "--id"},
		{name: "negative settle", args: []string{"--settle", "-1s"}, wantErr: "--settle"},
		{name: "negative switch-retries", args: []string{"--switch-retries", "-1"}, wantErr: "--switch-retries"},
		{name: "non-positive switch-timeout", args: []string{"--switch-timeout", "0s"}, wantErr: "--switch-timeout"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseConnect(t, c.args...)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("got %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("got %v, want an error containing %q", err, c.wantErr)
			}
		})
	}
}

func TestValidateConnectWiring(t *testing.T) {
	w, err := parseConnect(t,
		"--declare-screen", `"LG HDR WQHD" usbc1 lg`, "--declare-screen", `DELL\ U2720Q hdmi1`,
		"--declare-hid", "keyboard 046d:c548:1 host=1", "--declare-hid", "mouse 046d:b035 host=3",
		"-A", "take-screen", "-A", "take-hid")
	if err != nil {
		t.Fatal(err)
	}
	// The helper's own trigger declaration comes first.
	if !w.takes || len(w.screens) != 2 || len(w.hids) != 3 || w.detector == nil {
		t.Fatalf("wiring = %+v", w)
	}
	if got := w.screens[0]; got.Name != "LG HDR WQHD" || got.Write.String() != "F4:50=D1" {
		t.Errorf("screen 0 = %+v", got)
	}
	if got := w.screens[1]; got.Name != `DELL U2720Q` || got.Write.String() != "60:51=11" {
		t.Errorf("screen 1 = %+v", got)
	}
	if got := w.hids[2]; got.Name != "mouse" || got.Target.Slot != 0 || got.Channel != 3 {
		t.Errorf("hid 2 = %+v", got)
	}

	w, err = parseConnect(t, "--declare-hid", "mouse 046d:c548:2 host=1")
	if err != nil || w.takes {
		t.Fatalf("a device that is only given away: %+v, %v; want no takes", w, err)
	}
}

// TestParseArgs pins that -h/--help is a success and a bad flag is not:
// flag.Parse reports both as an error, and only one of them is one.
func TestParseArgs(t *testing.T) {
	newFS := func() *flag.FlagSet {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.String("id", "", "identity")
		return fs
	}
	if err := parseArgs(newFS(), []string{"--id", "linux"}); err != nil {
		t.Errorf("a valid parse returned %v", err)
	}
	if err := parseArgs(newFS(), []string{"--help"}); !errors.Is(err, errHelp) {
		t.Errorf("--help returned %v, want errHelp", err)
	}
	if err := parseArgs(newFS(), []string{"-h"}); !errors.Is(err, errHelp) {
		t.Errorf("-h returned %v, want errHelp", err)
	}
	if err := parseArgs(newFS(), []string{"--nope"}); !errors.Is(err, errUsage) {
		t.Errorf("an unknown flag returned %v, want errUsage", err)
	}
}

// TestPrintFlags verifies double-dash long flags, single-dash short flags,
// backquoted argument names, and omission of false boolean defaults.
func TestPrintFlags(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.String("A", "", "action `CMD`")
	fs.String("trigger", "", "required: comma-separated `VID:PID` filters")
	fs.Bool("no-advertise", false, "skip mDNS advertisement")
	fs.Duration("settle", 2*time.Second, "attach must persist this long")
	var buf bytes.Buffer
	printFlags(fs, &buf)
	out := buf.String()
	for _, want := range []string{"  -A CMD", "  --trigger VID:PID", "  --no-advertise", "(default 2s)"} {
		if !strings.Contains(out, want) {
			t.Errorf("printFlags omitted %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\n  -trigger") {
		t.Errorf("single-dash spelling leaked into the flag list:\n%s", out)
	}
	if strings.Contains(out, "default false") {
		t.Errorf("a false default is noise, not information:\n%s", out)
	}
}

// TestConsoleHandler pins the terminal log line: a clock, a fixed-width
// level, the message, then key=value attrs — and no escape codes when the
// writer is not a terminal.
func TestConsoleHandler(t *testing.T) {
	var buf bytes.Buffer
	var level slog.LevelVar
	log := slog.New(newConsoleHandler(&buf, &level, false))
	log.Info("serving", "addr", ":14873", "instance", "desk top")
	out := buf.String()
	if !strings.HasSuffix(out, `INFO  serving addr=:14873 instance="desk top"`+"\n") {
		t.Errorf("unexpected console line: %q", out)
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("escape codes written to a non-terminal: %q", out)
	}
	if !regexp.MustCompile(`^\d\d:\d\d:\d\d `).MatchString(out) {
		t.Errorf("line does not open with a clock: %q", out)
	}

	// Debug is dropped at the default level, and WithAttrs/WithGroup carry.
	buf.Reset()
	log.Debug("quiet")
	if buf.Len() != 0 {
		t.Errorf("debug logged at info level: %q", buf.String())
	}
	buf.Reset()
	log.With("id", "linux").WithGroup("hid").Info("attached", "vid", "046d")
	if got := buf.String(); !strings.Contains(got, "attached id=linux hid.vid=046d") {
		t.Errorf("WithAttrs/WithGroup lost: %q", got)
	}

	// Colour marks severity, and only when asked.
	buf.Reset()
	slog.New(newConsoleHandler(&buf, &level, true)).Error("boom")
	if got := buf.String(); !strings.Contains(got, ansiRed+"ERROR"+ansiReset) {
		t.Errorf("error level not coloured: %q", got)
	}

	// Empty-key groups inline their attributes without a stray dot.
	buf.Reset()
	log.With(slog.Group("", "a", "1")).WithGroup("g").Info("m", slog.Group("", "b", "2"), slog.Group("empty"))
	if got := buf.String(); !strings.HasSuffix(got, "INFO  m a=1 g.b=2\n") {
		t.Errorf("inline group = %q, want suffix %q", got, "INFO  m a=1 g.b=2\n")
	}

	// Control characters (including ANSI escapes) and invalid UTF-8 are quoted.
	buf.Reset()
	log.Warn("mdns", "instance", "\x1b[31mspoof", "bell", "a\x07b", "bad", "x\xffy")
	if got := buf.String(); strings.ContainsAny(got, "\x1b\x07") ||
		!strings.HasSuffix(got, `WARN  mdns instance="\x1b[31mspoof" bell="a\ab" bad="x\xffy"`+"\n") {
		t.Errorf("control-char quoting = %q", got)
	}
}

func TestActivate(t *testing.T) {
	seq := func(addrs ...string) func(context.Context) iter.Seq[string] {
		return func(context.Context) iter.Seq[string] { return slices.Values(addrs) }
	}
	statusErr := func(code int) error {
		return &client.StatusError{Method: http.MethodPost, Path: "/claim/x", Code: code}
	}

	// 4xx (including ErrNoLiveAgent) aborts immediately without trying more candidates.
	for _, wantErr := range []error{statusErr(http.StatusBadRequest), client.ErrNoLiveAgent} {
		calls := 0
		_, _, err := activate(t.Context(), seq("a", "b"), func(context.Context, string) (bool, error) {
			calls++
			return false, wantErr
		})
		if !errors.Is(err, wantErr) || calls != 1 {
			t.Fatalf("err=%v (want %v) calls=%d (want 1)", err, wantErr, calls)
		}
	}

	// 5xx retries the next candidate and returns the one that answers.
	calls := 0
	base, changed, err := activate(t.Context(), seq("stale", "good"), func(_ context.Context, base string) (bool, error) {
		calls++
		if base == "stale" {
			return false, statusErr(http.StatusServiceUnavailable)
		}
		return true, nil
	})
	if err != nil || calls != 2 || base != "good" || !changed {
		t.Fatalf("5xx retry: base=%q changed=%v err=%v calls=%d", base, changed, err, calls)
	}

	// Stalled discovery is bounded by activateTimeout, preserving any earlier candidate error.
	synctest.Test(t, func(t *testing.T) {
		hang := func(ctx context.Context) iter.Seq[string] { return func(func(string) bool) { <-ctx.Done() } }
		if _, _, err := activate(t.Context(), hang, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("empty hang: got %v, want DeadlineExceeded", err)
		}

		wantErr := errors.New("tls handshake failed")
		failThenHang := func(ctx context.Context) iter.Seq[string] {
			return func(yield func(string) bool) {
				if yield("bad") {
					<-ctx.Done()
				}
			}
		}
		if _, _, err := activate(t.Context(), failThenHang, func(context.Context, string) (bool, error) {
			return false, wantErr
		}); !errors.Is(err, wantErr) {
			t.Fatalf("failed then hung: got %v, want %v", err, wantErr)
		}
	})
}
