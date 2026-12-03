// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"net"
	"path"
	"slices"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

func TestHTTPSCurvePreferences(t *testing.T) {
	if curves := httpsCurvePreferences(&types.HttpsConfig{}); curves != nil {
		t.Errorf("expected the Go defaults (nil) by default, got %v", curves)
	}

	curves := httpsCurvePreferences(&types.HttpsConfig{StrictKeyExchange: true})
	if len(curves) == 0 {
		t.Fatal("expected an explicit key exchange list with strict_key_exchange")
	}
	for _, weak := range []tls.CurveID{tls.X25519, tls.CurveP256} {
		if slices.Contains(curves, weak) {
			t.Errorf("strict key exchange list has %s", weak)
		}
	}
	if curves[0] != tls.X25519MLKEM768 {
		t.Errorf("expected X25519MLKEM768 first, got %s", curves[0])
	}
	for _, required := range []tls.CurveID{tls.CurveP384, tls.CurveP521} {
		if !slices.Contains(curves, required) {
			t.Errorf("strict key exchange list lacks %s", required)
		}
	}

	// The returned list is a copy, a caller cannot change the defaults
	curves[0] = tls.X25519
	if strongKeyExchanges[0] != tls.X25519MLKEM768 {
		t.Error("httpsCurvePreferences returned the shared list")
	}
}

// tlsHandshake runs one handshake against a listener using serverCurves and
// returns the negotiated key exchange group
func tlsHandshake(t *testing.T, serverCurves []tls.CurveID, client *tls.Config) (tls.CurveID, error) {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath := path.Join(dir, "default.crt"), path.Join(dir, "default.key")
	testutil.AssertNoError(t, GenerateSelfSignedCertificate(certPath, keyPath, time.Hour))
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	testutil.AssertNoError(t, err)

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: serverCurves,
	})
	testutil.AssertNoError(t, err)
	defer listener.Close() //nolint:errcheck
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()                                    //nolint:errcheck
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
				_ = conn.(*tls.Conn).Handshake()
			}()
		}
	}()

	client.InsecureSkipVerify = true // self signed test cert
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), client)
	if err != nil {
		return 0, err
	}
	defer conn.Close() //nolint:errcheck
	return conn.ConnectionState().CurveID, nil
}

func TestHTTPSKeyExchangeHandshake(t *testing.T) {
	strict := httpsCurvePreferences(&types.HttpsConfig{StrictKeyExchange: true})
	legacy := httpsCurvePreferences(&types.HttpsConfig{}) // the default

	// A client with the Go defaults gets the hybrid in both modes
	for name, serverCurves := range map[string][]tls.CurveID{"strict": strict, "default": legacy} {
		curve, err := tlsHandshake(t, serverCurves, &tls.Config{})
		testutil.AssertNoError(t, err)
		if curve != tls.X25519MLKEM768 {
			t.Errorf("%s server, default client: expected X25519MLKEM768, got %s", name, curve)
		}
	}

	tests := []struct {
		name         string
		serverCurves []tls.CurveID
		clientCurves []tls.CurveID
		maxVersion   uint16
		want         tls.CurveID // 0: the handshake has to fail
	}{
		{"x25519 only refused", strict, []tls.CurveID{tls.X25519}, 0, 0},
		{"p256 only refused", strict, []tls.CurveID{tls.CurveP256}, 0, 0},
		{"x25519 and p256 refused", strict, []tls.CurveID{tls.X25519, tls.CurveP256}, 0, 0},
		{"tls 1.2 x25519 refused", strict, []tls.CurveID{tls.X25519, tls.CurveP256}, tls.VersionTLS12, 0},
		{"p384 fallback", strict, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, 0, tls.CurveP384},
		{"tls 1.2 p384", strict, []tls.CurveID{tls.X25519, tls.CurveP384}, tls.VersionTLS12, tls.CurveP384},
		{"p521", strict, []tls.CurveID{tls.CurveP521}, 0, tls.CurveP521},
		{"default x25519 allowed", legacy, []tls.CurveID{tls.X25519}, 0, tls.X25519},
		{"default p256 allowed", legacy, []tls.CurveID{tls.CurveP256}, 0, tls.CurveP256},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			curve, err := tlsHandshake(t, tc.serverCurves, &tls.Config{CurvePreferences: tc.clientCurves, MaxVersion: tc.maxVersion})
			if tc.want == 0 {
				if err == nil {
					t.Fatalf("expected the handshake to fail, negotiated %s", curve)
				}
				return
			}
			testutil.AssertNoError(t, err)
			if curve != tc.want {
				t.Errorf("expected %s, got %s", tc.want, curve)
			}
		})
	}
}

func TestACMEKeyType(t *testing.T) {
	for input, want := range map[string]certmagic.KeyType{
		"":        certmagic.P384,
		"p384":    certmagic.P384,
		" P384 ":  certmagic.P384,
		"p256":    certmagic.P256,
		"rsa4096": certmagic.RSA4096,
		"rsa2048": certmagic.RSA2048,
	} {
		got, err := acmeKeyType(&types.HttpsConfig{ACMEKeyType: input})
		testutil.AssertNoError(t, err)
		testutil.AssertEqualsString(t, "key type for "+input, string(want), string(got))
	}
	for _, input := range []string{"ed25519", "rsa1024", "rsa8192", "bogus"} {
		if _, err := acmeKeyType(&types.HttpsConfig{ACMEKeyType: input}); err == nil {
			t.Errorf("expected an error for acme_key_type %q", input)
		}
	}

	// The default generates a P-384 key, not certmagic's P-256
	keyType, err := acmeKeyType(&types.HttpsConfig{})
	testutil.AssertNoError(t, err)
	key, err := certmagic.StandardKeyGenerator{KeyType: keyType}.GenerateKey()
	testutil.AssertNoError(t, err)
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P384() {
		t.Errorf("expected a P-384 key, got %T", key)
	}

	key, err = certmagic.StandardKeyGenerator{KeyType: certmagic.RSA2048}.GenerateKey()
	testutil.AssertNoError(t, err)
	if rsaKey, ok := key.(*rsa.PrivateKey); !ok || rsaKey.N.BitLen() != 2048 {
		t.Errorf("expected an RSA 2048 key, got %T", key)
	}
}
