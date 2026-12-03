// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/caddyserver/certmagic"
	"github.com/openrundev/openrun/internal/types"
)

// strongKeyExchanges are the TLS key exchange groups the HTTPS listener
// accepts when https.strict_key_exchange is set, in the order of preference:
// the ML-KEM hybrids and ML-KEM first, then the P-384 and P-521 curves for
// clients without post quantum support. The 256 bit curves (X25519 and P-256)
// are left out, on their own they are no longer considered an adequate
// security level. A TLS 1.2 handshake can only use the two classical curves
// of this list
var strongKeyExchanges = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
	tls.CurveP384,
	tls.CurveP521,
}

// httpsCurvePreferences returns the key exchange groups for the HTTPS
// listener. nil, the default, selects the Go defaults: the ML-KEM hybrids are
// preferred, and X25519 and P-256 are accepted from clients which support
// nothing else
func httpsCurvePreferences(cfg *types.HttpsConfig) []tls.CurveID {
	if !cfg.StrictKeyExchange {
		return nil
	}
	return append([]tls.CurveID(nil), strongKeyExchanges...)
}

// defaultACMEKeyType is the key type for certificates obtained through ACME
// when https.acme_key_type is not set. Certmagic's own default is P-256
const defaultACMEKeyType = certmagic.P384

// acmeKeyType returns the certmagic key type for the https.acme_key_type
// setting. p256 is accepted to go back to the key type used before the
// default moved to P-384; ed25519 is not offered
func acmeKeyType(cfg *types.HttpsConfig) (certmagic.KeyType, error) {
	switch keyType := certmagic.KeyType(strings.ToLower(strings.TrimSpace(cfg.ACMEKeyType))); keyType {
	case "":
		return defaultACMEKeyType, nil
	case certmagic.P384, certmagic.P256, certmagic.RSA2048, certmagic.RSA4096:
		return keyType, nil
	default:
		return "", fmt.Errorf("invalid https.acme_key_type %q, expected one of %s, %s, %s or %s",
			cfg.ACMEKeyType, certmagic.P384, certmagic.P256, certmagic.RSA4096, certmagic.RSA2048)
	}
}
