// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// tls.go: deterministic mTLS identities and mDNS key fingerprint derived from
// the shared secret.

// Package identity derives the coordinator's and agents' mutual-TLS
// certificates and mDNS key fingerprint deterministically from SOFTKVM_TOKEN.
//
// Because every peer derives identical material from the shared secret alone
// with no salt, anyone who observes a TLS handshake or mDNS advertisement can
// test candidate tokens offline; token entropy (enforced at the CLI edge) is
// the sole defence. Rotating SOFTKVM_TOKEN rotates all certificates together.
package identity

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"time"
)

const (
	// tlsServerName is the SAN every derived server certificate carries.
	// Clients pin it as ServerName so verification succeeds regardless of the
	// dialled host or IP address.
	tlsServerName = "soft-kvm"

	// Distinct HKDF info strings isolate the broadcast mDNS fingerprint from
	// the Ed25519 key seed.
	hkdfInfoFingerprint = "soft-kvm key fingerprint v1"
	hkdfInfoTLS         = "soft-kvm tls v1"
)

var (
	// Fixed validity bounds keep the derived X.509 DER byte-identical across
	// every instance sharing the secret.
	certNotBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	certNotAfter  = time.Date(2126, 1, 1, 0, 0, 0, 0, time.UTC)
)

// KeyFingerprint derives the 16-character lowercase hex identifier broadcast in
// the mDNS TXT record as kh= so a client holding a different token can
// recognise the mismatch before dialling. It is an early filter, not
// authentication: a match proves nothing (a rogue host can copy a broadcast
// value), while a mismatch proves "not ours". Domain separation from the TLS
// seed, 8-byte truncation, and a high-entropy token make it safe to broadcast
// on the LAN.
func KeyFingerprint(secret string) string {
	// 8 bytes is far inside HKDF-SHA256's length limit, so this cannot fail.
	fp, err := hkdf.Key(sha256.New, []byte(secret), nil, hkdfInfoFingerprint, 8)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(fp)
}

// tlsIdentity derives an Ed25519 key pair via HKDF-SHA256, a self-signed CA
// certificate (serial 1, presented by the server), and a client certificate
// signed by that CA (serial 2). Both templates are fixed and Ed25519 signing is
// deterministic, so all instances sharing the secret generate byte-identical
// certificates: knowing the secret is what lets a server present the CA, lets a
// client trust only that CA, and lets a client present a valid client
// certificate — with no PKI or configuration beyond SOFTKVM_TOKEN.
func tlsIdentity(secret string) (ca tls.Certificate, client tls.Certificate, err error) {
	seed, err := hkdf.Key(sha256.New, []byte(secret), nil, hkdfInfoTLS, ed25519.SeedSize)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, err
	}
	priv := ed25519.NewKeyFromSeed(seed)

	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: tlsServerName},
		DNSNames:     []string{tlsServerName},
		NotBefore:    certNotBefore,
		NotAfter:     certNotAfter,
		IsCA:         true,
		// BasicConstraintsValid encodes the CA bit; clients load this
		// certificate as their sole root CA.
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		// The CA is presented as the server certificate and must also sign
		// client certificates, so both EKUs are required.
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	ca, err = signCert(caTmpl, caTmpl, priv)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, err
	}

	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "soft-kvm-client"},
		NotBefore:    certNotBefore,
		NotAfter:     certNotAfter,
		IsCA:         false,
		// BasicConstraintsValid with IsCA false lets verifiers reject this
		// leaf if presented as an intermediate CA.
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	client, err = signCert(clientTmpl, ca.Leaf, priv)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, err
	}
	return ca, client, nil
}

// signCert signs tmpl with parent and priv, returning a tls.Certificate with
// Leaf populated. Ed25519 ignores rand.Reader, so the resulting DER bytes are
// deterministic.
func signCert(tmpl, parent *x509.Certificate, priv ed25519.PrivateKey) (tls.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

// ServerTLSConfig serves the secret-derived identity and requires a
// secret-derived client certificate.
func ServerTLSConfig(secret string) (*tls.Config, error) {
	ca, _, err := tlsIdentity(secret)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Leaf)
	return &tls.Config{
		Certificates: []tls.Certificate{ca},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// ClientTLSConfig presents and trusts exactly the secret-derived identity:
// the derived CA is the only root, ServerName is pinned to its SAN, and the
// derived client certificate is presented to the server.
func ClientTLSConfig(secret string) (*tls.Config, error) {
	ca, client, err := tlsIdentity(secret)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Leaf)
	return &tls.Config{
		Certificates: []tls.Certificate{client},
		RootCAs:      pool,
		ServerName:   tlsServerName,
		MinVersion:   tls.VersionTLS13,
	}, nil
}
