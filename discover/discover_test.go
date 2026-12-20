// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// discover_test.go: unit tests for mDNS discovery, ranking, and address caching.

package discover

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/grandcat/zeroconf"
	"github.com/unbrice/soft-kvm/identity"
)

func TestCacheRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server")
	// Pre-seed wider permissions; atomic Save must replace with mode 0600.
	if err := os.WriteFile(path, []byte("old:14873\n"), 0o644); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	r := NewResolver(path)
	const addr = "127.0.0.1:14873"
	r.Save(addr)
	if got := r.load(); got != addr {
		t.Fatalf("load returned %q, want %q", got, addr)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode = %v, err = %v; want 0600", info, err)
	}
}

func TestCacheMissing(t *testing.T) {
	r := NewResolver(filepath.Join(t.TempDir(), "server"))
	if got := r.load(); got != "" {
		t.Fatalf("missing cache returned %q, want empty", got)
	}
}

// The advertised TXT record is broadcast unencrypted to the whole LAN: it must
// carry the protocol version, instance ID, and key fingerprint, and never the
// raw token.
func TestTXTRecord(t *testing.T) {
	const token = "a-token-that-must-never-leak"
	got := txtRecord("some-instance", identity.KeyFingerprint(token))
	want := []string{"proto=1", "id=some-instance", "kh=" + identity.KeyFingerprint(token)}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, kv := range got {
		if strings.Contains(kv, token) {
			t.Errorf("TXT record leaks token: %q", kv)
		}
	}
}

func TestRankAddrs(t *testing.T) {
	ips := func(ss ...string) []net.IP {
		out := make([]net.IP, len(ss))
		for i, s := range ss {
			out[i] = net.ParseIP(s)
		}
		return out
	}
	tests := []struct {
		name  string
		entry zeroconf.ServiceEntry
		want  []string
	}{
		{name: "empty"},
		{
			name:  "prefers IPv4 over IPv6",
			entry: zeroconf.ServiceEntry{AddrIPv4: ips("192.168.1.2"), AddrIPv6: ips("fd00::2")},
			want:  []string{"192.168.1.2", "fd00::2"},
		},
		{
			name:  "prefers routable over link-local",
			entry: zeroconf.ServiceEntry{AddrIPv4: ips("169.254.3.4", "192.168.1.2")},
			want:  []string{"192.168.1.2", "169.254.3.4"},
		},
		{
			name:  "skips loopback",
			entry: zeroconf.ServiceEntry{AddrIPv4: ips("127.0.0.1", "10.0.0.2")},
			want:  []string{"10.0.0.2"},
		},
		{
			name:  "falls back to routable IPv6 and skips link-local IPv6",
			entry: zeroconf.ServiceEntry{AddrIPv6: ips("fe80::1", "fd00::2")},
			want:  []string{"fd00::2"},
		},
		{
			name:  "falls back to link-local IPv4 and skips unscoped link-local IPv6",
			entry: zeroconf.ServiceEntry{AddrIPv4: ips("169.254.3.4"), AddrIPv6: ips("fe80::1")},
			want:  []string{"169.254.3.4"},
		},
		{
			name:  "drops unscoped link-local IPv6 when alone",
			entry: zeroconf.ServiceEntry{AddrIPv6: ips("fe80::1")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, ip := range rankAddrs(&tc.entry) {
				got = append(got, ip.String())
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBrowseSkipsForeignToken(t *testing.T) {
	if runtime.GOOS == "darwin" {
		// grandcat/zeroconf@v1.0.0's Register(..., nil) probes every multicast
		// interface (including awdl0/llw0/utun*), where ipv4.WriteTo can block
		// in pollDesc.waitWrite holding FD.writeLock so Server.Shutdown hangs.
		t.Skip("grandcat/zeroconf Server.Shutdown deadlocks on macOS multicast interfaces")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	stop, err := Advertise("test-instance", port, identity.KeyFingerprint("token-a"))
	if err != nil {
		t.Skipf("mDNS advertise unavailable: %v", err)
	}
	defer stop()
	time.Sleep(100 * time.Millisecond)

	probe := func(tok string) bool {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		found := false
		_ = browseEntries(ctx, zeroconfBrowse, identity.KeyFingerprint(tok), nil, func(string) bool {
			found = true
			return false
		})
		return found
	}

	// Control: the matching fingerprint must find the server. If even it finds
	// nothing, multicast loopback is unavailable and the test proves nothing.
	if !probe("token-a") {
		t.Skip("mDNS browse returned no entries (multicast loopback unavailable)")
	}
	if probe("token-b") {
		t.Error("browseEntries yielded a candidate for a foreign fingerprint")
	}
}

func TestBrowseEntries(t *testing.T) {
	t.Run("closed channel returns cleanly", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			err := browseEntries(context.Background(), func(_ context.Context, entries chan *zeroconf.ServiceEntry) error {
				close(entries)
				return nil
			}, "", nil, func(string) bool {
				t.Fatal("unexpected yield")
				return true
			})
			if err != nil || time.Since(start) != 0 {
				t.Fatalf("err=%v elapsed=%v", err, time.Since(start))
			}
		})
	})

	t.Run("early stop drains sender", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			senderDone := make(chan struct{})
			startBrowse := func(ctx context.Context, entries chan *zeroconf.ServiceEntry) error {
				go func() {
					defer close(entries)
					defer close(senderDone)
					for i := 1; i <= 25; i++ {
						entries <- &zeroconf.ServiceEntry{Port: 14873, AddrIPv4: []net.IP{net.IPv4(192, 0, 2, byte(i))}}
					}
					<-ctx.Done()
				}()
				return nil
			}
			var got []string
			err := browseEntries(context.Background(), startBrowse, "", nil, func(addr string) bool {
				got = append(got, addr)
				return false
			})
			if err != nil || !slices.Equal(got, []string{"192.0.2.1:14873"}) {
				t.Fatalf("got=%v err=%v", got, err)
			}
			select {
			case <-senderDone:
			default:
				t.Fatal("returned before draining sender goroutine")
			}
		})
	})
}

func TestResolve(t *testing.T) {
	emptyBrowse := func(rounds *atomic.Int32) func(context.Context, chan *zeroconf.ServiceEntry) error {
		return func(ctx context.Context, entries chan *zeroconf.ServiceEntry) error {
			rounds.Add(1)
			go func() {
				defer close(entries)
				<-ctx.Done()
			}()
			return nil
		}
	}

	t.Run("explicit overrides env and cache", func(t *testing.T) {
		t.Setenv("SOFTKVM_SERVER", "env.example:5678")
		r := NewResolver(filepath.Join(t.TempDir(), "server"))
		r.Save("cached.example:9999")
		r.browse = func(context.Context, chan *zeroconf.ServiceEntry) error {
			t.Fatal("unexpected mDNS browse")
			return nil
		}
		got := slices.Collect(r.Resolve(t.Context(), "explicit.example:1234", ""))
		if !slices.Equal(got, []string{"explicit.example:1234"}) {
			t.Fatalf("got %v, want [explicit.example:1234]", got)
		}
	})

	t.Run("env overrides cache", func(t *testing.T) {
		t.Setenv("SOFTKVM_SERVER", "env.example:5678")
		r := NewResolver(filepath.Join(t.TempDir(), "server"))
		r.Save("cached.example:9999")
		r.browse = func(context.Context, chan *zeroconf.ServiceEntry) error {
			t.Fatal("unexpected mDNS browse")
			return nil
		}
		got := slices.Collect(r.Resolve(t.Context(), "", ""))
		if !slices.Equal(got, []string{"env.example:5678"}) {
			t.Fatalf("got %v, want [env.example:5678]", got)
		}
	})

	t.Run("cache falls through to mDNS", func(t *testing.T) {
		t.Setenv("SOFTKVM_SERVER", "")
		r := NewResolver(filepath.Join(t.TempDir(), "server"))
		const cached = "cached.example:9999"
		r.Save(cached)
		synctest.Test(t, func(t *testing.T) {
			var rounds atomic.Int32
			r.browse = emptyBrowse(&rounds)
			const timeout = browseRoundTimeout + browseInitialBackoff/2
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			start := time.Now()
			got := slices.Collect(r.Resolve(ctx, "", ""))
			if !slices.Equal(got, []string{cached}) || rounds.Load() != 1 || time.Since(start) != timeout {
				t.Fatalf("got=%v rounds=%d elapsed=%v, want [%s] in 1 round over %v", got, rounds.Load(), time.Since(start), cached, timeout)
			}
		})
	})

	t.Run("browse until cancelled", func(t *testing.T) {
		t.Setenv("SOFTKVM_SERVER", "")
		r := NewResolver(filepath.Join(t.TempDir(), "server"))
		synctest.Test(t, func(t *testing.T) {
			var rounds atomic.Int32
			r.browse = emptyBrowse(&rounds)
			const timeout = browseRoundTimeout + browseInitialBackoff + browseRoundTimeout/2
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			start := time.Now()
			got := slices.Collect(r.Resolve(ctx, "", ""))
			if len(got) != 0 || rounds.Load() != 2 || time.Since(start) != timeout {
				t.Fatalf("got=%v rounds=%d elapsed=%v, want [] in 2 rounds over %v", got, rounds.Load(), time.Since(start), timeout)
			}
		})
	})

	t.Run("slow yield keeps buffered round entries", func(t *testing.T) {
		t.Setenv("SOFTKVM_SERVER", "")
		cachePath := filepath.Join(t.TempDir(), "server")
		synctest.Test(t, func(t *testing.T) {
			var rounds atomic.Int32
			r := NewResolver(cachePath)
			r.browse = func(ctx context.Context, entries chan *zeroconf.ServiceEntry) error {
				rounds.Add(1)
				go func() {
					defer close(entries)
					entries <- &zeroconf.ServiceEntry{Port: 14873, AddrIPv4: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")}}
					entries <- &zeroconf.ServiceEntry{Port: 14873, AddrIPv4: []net.IP{net.ParseIP("192.0.2.3")}}
					<-ctx.Done()
				}()
				return nil
			}
			var got []string
			for addr := range r.Resolve(context.Background(), "", "") {
				if len(got) == 0 {
					// Simulate a slow dial that outlasts browseRoundTimeout (3 s).
					time.Sleep(browseRoundTimeout + 2*time.Second)
				}
				got = append(got, addr)
				if len(got) == 3 {
					break
				}
			}
			want := []string{"192.0.2.1:14873", "192.0.2.2:14873", "192.0.2.3:14873"}
			if !slices.Equal(got, want) || rounds.Load() != 1 {
				t.Fatalf("got=%v rounds=%d, want %v in 1 round", got, rounds.Load(), want)
			}
		})
	})

	t.Run("foreign token warned once across rounds", func(t *testing.T) {
		t.Setenv("SOFTKVM_SERVER", "")
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })
		cachePath := filepath.Join(t.TempDir(), "server")

		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var rounds atomic.Int32
			r := NewResolver(cachePath)
			r.browse = func(ctx context.Context, entries chan *zeroconf.ServiceEntry) error {
				n := rounds.Add(1)
				go func() {
					defer close(entries)
					if n >= 3 {
						cancel()
						return
					}
					entries <- &zeroconf.ServiceEntry{
						Port: 14873, Text: []string{"kh=deadbeef00000001"},
						AddrIPv4: []net.IP{net.ParseIP("192.0.2.10")},
					}
					<-ctx.Done()
				}()
				return nil
			}
			start := time.Now()
			if got := slices.Collect(r.Resolve(ctx, "", "0000000000000000")); len(got) != 0 {
				t.Fatalf("unexpected candidates: %v", got)
			}
			if n := strings.Count(buf.String(), "deadbeef00000001"); n != 1 {
				t.Fatalf("warned %d times across rounds, want 1", n)
			}
			// Two full 3 s browse rounds plus 1 s then 2 s exponential backoff.
			wantElapsed := 2*browseRoundTimeout + browseInitialBackoff + 2*browseInitialBackoff
			if elapsed := time.Since(start); elapsed != wantElapsed {
				t.Fatalf("elapsed = %v, want %v", elapsed, wantElapsed)
			}
		})
	})
}
