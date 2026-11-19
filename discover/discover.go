// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// discover.go: mDNS service advertisement, browsing, and server address resolution.

// Package discover advertises the coordinator over mDNS and resolves candidate
// server addresses through the fallback chain: explicit flag, SOFTKVM_SERVER
// env, cached address, and repeated mDNS browse rounds.
package discover

import (
	"context"
	"iter"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/grandcat/zeroconf"
)

const (
	// serviceType is the mDNS service type advertiser and browsers must agree on.
	serviceType = "_soft-kvm._tcp"

	// browseRoundTimeout bounds a single mDNS browse query. Short rounds cause
	// re-browsing to retransmit the multicast query, surviving dropped packets
	// on WiFi.
	browseRoundTimeout = 3 * time.Second

	browseInitialBackoff = time.Second
	browseMaxBackoff     = 60 * time.Second

	// maxRoundEntries caps how many entries one browse round buffers while the
	// caller is busy dialling earlier candidates. Any further entries in the
	// round are still drained so zeroconf's goroutine cannot block.
	maxRoundEntries = 256
)

// Advertise registers the server under _soft-kvm._tcp.local. with instance
// name instance on port and the TXT record from txtRecord. The returned func
// deregisters.
func Advertise(instance string, port int, fp string) (stop func(), err error) {
	srv, err := zeroconf.Register(instance, serviceType, "local.", port, txtRecord(instance, fp), nil)
	if err != nil {
		return nil, err
	}
	return func() { srv.Shutdown() }, nil
}

// txtRecord builds the advertised TXT record: protocol version, instance ID,
// and key fingerprint — never SOFTKVM_TOKEN itself, since mDNS broadcasts
// unencrypted to every device on the LAN.
func txtRecord(instance, fp string) []string {
	return []string{"proto=1", "id=" + instance, "kh=" + fp}
}

// zeroconfBrowse starts one mDNS browse round on a fresh resolver.
//
// grandcat/zeroconf is unmaintained (v1.0.0, 2021; last commit 2023) and two
// of its known bugs shape this function: reusing a resolver or entries
// channel across Browse calls races into close-of-closed-channel panics
// (#118, #113), so every round allocates both fresh; and the mainloop drops an
// entry whose first response carries no A/AAAA record (#124), which the retry
// loop in Resolver.Resolve absorbs.
func zeroconfBrowse(ctx context.Context, entries chan *zeroconf.ServiceEntry) error {
	resolver, err := zeroconf.NewResolver(nil)
	if err != nil {
		return err
	}
	if err := resolver.Browse(ctx, serviceType, "local.", entries); err != nil {
		// In grandcat/zeroconf@v1.0.0, Browse unconditionally spawns mainloop
		// before the initial query and cancels it on error; mainloop always
		// closes entries on cancellation (params.done). Drain entries until
		// closed so a raced send cannot strand mainloop.
		for range entries {
		}
		return err
	}
	return nil
}

// browseEntries runs one browse round bounded by browseRoundTimeout and yields
// every address of every matching entry as "host:port", ordered by rankAddrs.
// Entries whose kh= fingerprint differs from wantFP are warned about once per
// distinct fingerprint recorded in warned and skipped; an empty wantFP
// disables the check.
func browseEntries(
	ctx context.Context,
	startBrowse func(context.Context, chan *zeroconf.ServiceEntry) error,
	wantFP string,
	warned map[string]struct{},
	yield func(string) bool,
) error {
	if warned == nil {
		warned = make(map[string]struct{})
	}
	browseCtx, cancelBrowse := context.WithTimeout(ctx, browseRoundTimeout)
	entries := make(chan *zeroconf.ServiceEntry, 16)
	if err := startBrowse(browseCtx, entries); err != nil {
		cancelBrowse()
		return err
	}

	// Drain entries on a dedicated goroutine so a slow yield (e.g. a 5 s dial)
	// never expires browseCtx before remaining entries arrive, and an early stop
	// cannot strand zeroconf's mainloop (which sends without selecting on
	// ctx.Done).
	out := make(chan *zeroconf.ServiceEntry, maxRoundEntries)
	go func() {
		defer close(out)
		for entry := range entries {
			if entry == nil {
				continue
			}
			select {
			case out <- entry:
			default:
			}
		}
	}()
	defer func() {
		cancelBrowse()
		for range out {
		}
	}()

	for {
		var entry *zeroconf.ServiceEntry
		var ok bool
		select {
		case entry, ok = <-out:
			if !ok {
				return context.Cause(ctx)
			}
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		if wantFP != "" {
			if fp := entryFingerprint(entry); fp != wantFP {
				if _, seen := warned[fp]; !seen {
					warned[fp] = struct{}{}
					slog.Warn("ignoring soft-kvm server advertising a different token",
						"instance", entry.Instance, "fingerprint", fp)
				}
				continue
			}
		}
		for _, ip := range rankAddrs(entry) {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			if !yield(net.JoinHostPort(ip.String(), strconv.Itoa(entry.Port))) {
				return nil
			}
		}
	}
}

// entryFingerprint extracts the kh= value from an entry's TXT record, or "".
func entryFingerprint(entry *zeroconf.ServiceEntry) string {
	for _, kv := range entry.Text {
		if fp, ok := strings.CutPrefix(kv, "kh="); ok {
			return fp
		}
	}
	return ""
}

// rankAddrs returns the entry's addresses ordered for dialling: routable IPv4,
// routable IPv6, link-local IPv4; loopback and link-local IPv6 are excluded
// (fe80::/10 requires a "%zone" scope that zeroconf's bare net.IP lacks). A
// multi-homed server advertises every interface it has — Docker bridges, VPN
// tunnels, self-assigned 169.254/16 — and zeroconf does not filter them
// (grandcat/zeroconf#43, fixed only by the unmerged PR #125), so any single
// record may be unreachable. The ranking only orders the *attempts*; it
// cannot recognise an unroutable *private* address (a bridge IP looks like a
// LAN IP), so reachability is proven by the caller's real request.
func rankAddrs(entry *zeroconf.ServiceEntry) []net.IP {
	var ranked, linkLocalV4 []net.IP
	for _, ip := range entry.AddrIPv4 {
		if ip.To4() == nil || ip.IsLoopback() {
			continue
		}
		if ip.IsLinkLocalUnicast() {
			linkLocalV4 = append(linkLocalV4, ip)
			continue
		}
		ranked = append(ranked, ip)
	}
	for _, ip := range entry.AddrIPv6 {
		if len(ip) == 0 || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		ranked = append(ranked, ip)
	}
	return append(ranked, linkLocalV4...)
}

// Resolver resolves server addresses, caching the last working one.
type Resolver struct {
	cachePath string

	// Optional test hook; nil uses zeroconf.
	browse func(ctx context.Context, entries chan *zeroconf.ServiceEntry) error
}

// NewResolver returns a Resolver that reads and writes its cache at cachePath.
func NewResolver(cachePath string) *Resolver {
	return &Resolver{cachePath: cachePath}
}

// Resolve streams "host:port" server candidates in priority order:
//
//  1. explicit override (--server flag) — yields once and stops
//  2. SOFTKVM_SERVER environment variable — yields once and stops
//  3. cached address from the last working connection — yields first, then
//     falls through to mDNS so a stale cache entry is never terminal
//  4. mDNS browse — 3 s rounds with exponential backoff (1 s to 60 s) until ctx
//     is cancelled
//
// Streaming candidates rather than resolving to one address lets the caller
// prove reachability and TLS identity with a real request and keep iterating on
// failure (absorbing stale caches, unreachable bridge IPs, and rogue LAN
// advertisements). wantFP filters mDNS entries by their kh= fingerprint; empty
// disables the check.
func (r *Resolver) Resolve(ctx context.Context, explicit, wantFP string) iter.Seq[string] {
	return func(yield func(string) bool) {
		if explicit != "" {
			yield(explicit)
			return
		}
		if addr := os.Getenv("SOFTKVM_SERVER"); addr != "" {
			yield(addr)
			return
		}
		if addr := r.load(); addr != "" {
			if !yield(addr) {
				return
			}
			// Fall through to mDNS: the cached address may be stale.
		}

		startBrowse := r.browse
		if startBrowse == nil {
			startBrowse = zeroconfBrowse
		}

		// Persist warned foreign fingerprints across rounds so one rogue or
		// misconfigured server on the LAN does not spam logs every round.
		warned := make(map[string]struct{})
		backoff := browseInitialBackoff
		for ctx.Err() == nil {
			yielded, stopped := false, false
			err := browseEntries(ctx, startBrowse, wantFP, warned, func(addr string) bool {
				yielded = true
				if !yield(addr) {
					stopped = true
					return false
				}
				return true
			})
			if stopped || ctx.Err() != nil {
				return
			}
			if err != nil {
				slog.Debug("browse failed, retrying", "error", err, "backoff", backoff)
			} else if !yielded {
				slog.Debug("browse round found no server, retrying", "backoff", backoff)
			}
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
			backoff = min(backoff*2, browseMaxBackoff)
		}
	}
}

// Save writes "host:port\n" to the cache path atomically (mode 0600). It is
// best-effort: failures are logged but never fatal.
func (r *Resolver) Save(addr string) {
	if err := writeAtomic(r.cachePath, []byte(addr+"\n")); err != nil {
		slog.Error("failed to cache server address", "path", r.cachePath, "error", err)
	}
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".server-*.tmp")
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
	if _, err := tmp.Write(data); err != nil {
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

// load reads the last successfully used server address from the cache path.
// Any error (missing file, bad permissions, etc.) returns "" so Resolve falls
// through to mDNS.
func (r *Resolver) load() string {
	data, err := os.ReadFile(r.cachePath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
