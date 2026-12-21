// Copyright (c) OpenRun Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openrundev/openrun/internal/types"
	"golang.org/x/oauth2"
)

// The client_auth values of an [auth.oidc_<name>] entry: how the provider
// authenticates to the IdP's token endpoint
const (
	oidcClientAuthSecret        = "client_secret"    // the entry's secret (default)
	oidcClientAuthPrivateKeyJWT = "private_key_jwt"  // an assertion signed with private_key_file (RFC 7523)
	oidcClientAuthAssertionFile = "client_assertion" // a federated token read from client_assertion_file
)

// clientAssertionTypeJWTBearer is the client_assertion_type of RFC 7523
const clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// clientAssertionLifetime is how long a signed assertion is valid. Each
// token request gets a new one, so it only has to cover the request
const clientAssertionLifetime = 5 * time.Minute

// maxClientAuthFile bounds the key, certificate and assertion files
const maxClientAuthFile = 64 << 10

// errAuthSecretRequired is the error for an auth entry with no client
// secret (and no client assertion in its place)
var errAuthSecretRequired = errors.New("provider, key, and secret must be set for each auth provider")

// isCompactJWT reports whether text is the compact serialization of a
// signed JWT: three base64url segments, of which the first two decode to
// JSON objects, the header naming an algorithm. The signature is not
// verified, that is the IdP's part. The contents of client_assertion_file
// are sent to the IdP only when they have this form, so a path to some
// other file (even dotted text like a host name) sends nothing
func isCompactJWT(text string) bool {
	// The base64 decoder skips \r and \n, so a line-wrapped token would
	// otherwise pass and be sent with the line breaks in it
	if strings.ContainsFunc(text, isSpaceOrControl) {
		return false
	}
	segments := strings.Split(text, ".")
	if len(segments) != 3 {
		return false
	}
	if signature, err := base64.RawURLEncoding.DecodeString(segments[2]); err != nil || len(signature) == 0 {
		return false
	}
	var header, claims map[string]any
	for i, target := range []*map[string]any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(segments[i])
		if err != nil || json.Unmarshal(raw, target) != nil || *target == nil {
			return false
		}
	}
	alg, _ := header["alg"].(string)
	return alg != "" && !strings.EqualFold(alg, "none")
}

// authStaticOnlyFields are the [auth.*] fields which name a file on the
// server's disk. They can be set in the static openrun.toml only: a
// config:update holder could otherwise point client_assertion_file at any
// file the server can read, and discovery_url at a token endpoint of their
// own, which would then receive it
var authStaticOnlyFields = []string{"private_key_file", "certificate_file", "client_assertion_file"}

// checkAuthEntryStaticOnly rejects a dynamic [auth.*] entry which sets one
// of the authStaticOnlyFields. The keys are compared without case, as the
// toml decoder matches them to the struct fields. A nil value (a JSON
// null) sets nothing: encodeEntriesTOML drops it
func checkAuthEntryStaticOnly(values map[string]any) error {
	for key, value := range values {
		if text, isString := value.(string); value == nil || (isString && text == "") {
			continue
		}
		for _, field := range authStaticOnlyFields {
			if strings.EqualFold(key, field) {
				return fmt.Errorf("auth %s can only be set in the static openrun.toml config, not through the dynamic config API", field)
			}
		}
	}
	return nil
}

// oidcClientAssertion supplies the client assertion an oidc provider
// authenticates to the token endpoint with, in place of a client secret
type oidcClientAssertion struct {
	clientID string
	audience string // the token endpoint, set once discovery has named it

	// private_key_jwt: the assertion is signed here, a new one per request
	method     jwt.SigningMethod
	key        crypto.PrivateKey
	keyID      string // the kid header, when set
	thumbprint string // the x5t#S256 header, when certificate_file is set

	// client_assertion: the assertion is issued by another party (a
	// workload identity token) and read from this file for each request,
	// since the issuer rotates it
	assertionFile string
}

// newOIDCClientAssertion validates the client authentication options of an
// auth entry. It returns nil for client_secret, the default. A missing
// secret is errAuthSecretRequired
func newOIDCClientAssertion(providerType string, auth types.AuthConfig) (*oidcClientAssertion, error) {
	keyOptions := auth.PrivateKeyFile != "" || auth.KeyId != "" || auth.CertificateFile != "" || auth.SigningAlg != ""
	if providerType != "oidc" && (auth.ClientAuth != "" || keyOptions || auth.ClientAssertionFile != "") {
		return nil, fmt.Errorf("client_auth and its options are supported for oidc providers only")
	}
	clientAuth := auth.ClientAuth
	if clientAuth == "" {
		clientAuth = oidcClientAuthSecret
	}

	switch clientAuth {
	case oidcClientAuthSecret:
		if keyOptions || auth.ClientAssertionFile != "" {
			return nil, fmt.Errorf("private_key_file, key_id, certificate_file, signing_alg and client_assertion_file need client_auth set to %q or %q",
				oidcClientAuthPrivateKeyJWT, oidcClientAuthAssertionFile)
		}
		if auth.Secret == "" {
			return nil, errAuthSecretRequired
		}
		return nil, nil
	case oidcClientAuthPrivateKeyJWT:
		if auth.Secret != "" {
			return nil, fmt.Errorf("secret cannot be set with client_auth %q", clientAuth)
		}
		if auth.ClientAssertionFile != "" {
			return nil, fmt.Errorf("client_assertion_file cannot be set with client_auth %q", clientAuth)
		}
		if auth.PrivateKeyFile == "" {
			return nil, fmt.Errorf("private_key_file is required for client_auth %q", clientAuth)
		}
		assertion := &oidcClientAssertion{clientID: auth.Key, keyID: auth.KeyId}
		raw, err := readClientAuthFile("private_key_file", auth.PrivateKeyFile)
		if err != nil {
			return nil, err
		}
		if assertion.key, assertion.method, err = parseAssertionKey(raw, auth.SigningAlg); err != nil {
			// The parse error is not included: it can quote the input
			return nil, fmt.Errorf("private_key_file %s: %w", auth.PrivateKeyFile, err)
		}
		if auth.CertificateFile != "" {
			if raw, err = readClientAuthFile("certificate_file", auth.CertificateFile); err != nil {
				return nil, err
			}
			block, _ := pem.Decode(raw)
			if block == nil || block.Type != "CERTIFICATE" {
				return nil, fmt.Errorf("certificate_file %s is not a PEM certificate", auth.CertificateFile)
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("certificate_file %s is not a valid certificate", auth.CertificateFile)
			}
			public, ok := assertion.key.(interface{ Public() crypto.PublicKey })
			if matches, isKey := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !isKey || !matches.Equal(public.Public()) {
				return nil, fmt.Errorf("certificate_file %s is not the certificate of the private_key_file key", auth.CertificateFile)
			}
			sum := sha256.Sum256(block.Bytes)
			assertion.thumbprint = base64.RawURLEncoding.EncodeToString(sum[:])
		}
		return assertion, nil
	case oidcClientAuthAssertionFile:
		if auth.Secret != "" {
			return nil, fmt.Errorf("secret cannot be set with client_auth %q", clientAuth)
		}
		if keyOptions {
			return nil, fmt.Errorf("private_key_file, key_id, certificate_file and signing_alg cannot be set with client_auth %q", clientAuth)
		}
		if auth.ClientAssertionFile == "" {
			return nil, fmt.Errorf("client_assertion_file is required for client_auth %q", clientAuth)
		}
		assertion := &oidcClientAssertion{clientID: auth.Key, assertionFile: auth.ClientAssertionFile}
		// Read once now, so a wrong path fails the config and not a login
		if _, err := assertion.token(); err != nil {
			return nil, err
		}
		return assertion, nil
	default:
		return nil, fmt.Errorf("invalid client_auth %q, expected %q, %q or %q", auth.ClientAuth,
			oidcClientAuthSecret, oidcClientAuthPrivateKeyJWT, oidcClientAuthAssertionFile)
	}
}

// readClientAuthFile reads a client authentication file named by an auth
// entry field. The path must be absolute, so it does not depend on the
// directory the server was started from
func readClientAuthFile(field, path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s %q must be an absolute path", field, path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	defer file.Close() //nolint:errcheck
	raw, err := io.ReadAll(io.LimitReader(file, maxClientAuthFile+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	if len(raw) > maxClientAuthFile {
		return nil, fmt.Errorf("%s %s is too large", field, path)
	}
	return raw, nil
}

// parseAssertionKey parses the PEM private key which signs the assertions
// and selects the signing method: signingAlg when set, else RS256 for an
// RSA key and the algorithm of its curve for an EC key
func parseAssertionKey(raw []byte, signingAlg string) (crypto.PrivateKey, jwt.SigningMethod, error) {
	var block *pem.Block
	for {
		if block, raw = pem.Decode(raw); block == nil {
			return nil, nil, fmt.Errorf("not a PEM private key")
		}
		// openssl ecparam -genkey writes the curve parameters as a block
		// of their own before the key
		if block.Type != "EC PARAMETERS" {
			break
		}
	}
	if strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") || block.Headers["DEK-Info"] != "" {
		// The legacy PEM encryption (openssl genrsa -aes256)
		return nil, nil, fmt.Errorf("an encrypted private key is not supported")
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "ENCRYPTED PRIVATE KEY":
		return nil, nil, fmt.Errorf("an encrypted private key is not supported")
	default:
		return nil, nil, fmt.Errorf("unsupported PEM block %q, expected a private key", block.Type)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("invalid private key")
	}

	switch typed := key.(type) {
	case *rsa.PrivateKey:
		if typed.N.BitLen() < 2048 {
			return nil, nil, fmt.Errorf("the RSA key must be at least 2048 bits")
		}
		switch signingAlg {
		case "", "RS256":
			return typed, jwt.SigningMethodRS256, nil
		case "PS256":
			return typed, jwt.SigningMethodPS256, nil
		}
		return nil, nil, fmt.Errorf("signing_alg %q is not supported for an RSA key, expected RS256 or PS256", signingAlg)
	case *ecdsa.PrivateKey:
		var method jwt.SigningMethod
		switch typed.Curve.Params().BitSize {
		case 256:
			method = jwt.SigningMethodES256
		case 384:
			method = jwt.SigningMethodES384
		case 521:
			method = jwt.SigningMethodES512
		default:
			return nil, nil, fmt.Errorf("unsupported EC curve")
		}
		if signingAlg != "" && signingAlg != method.Alg() {
			return nil, nil, fmt.Errorf("signing_alg %q does not match the EC key, which signs with %s", signingAlg, method.Alg())
		}
		return typed, method, nil
	}
	return nil, nil, fmt.Errorf("unsupported private key type, expected an RSA or EC key")
}

// token returns the assertion for one token request
func (a *oidcClientAssertion) token() (string, error) {
	if a.assertionFile != "" {
		raw, err := readClientAuthFile("client_assertion_file", a.assertionFile)
		if err != nil {
			return "", err
		}
		assertion := strings.TrimSpace(string(raw))
		if !isCompactJWT(assertion) {
			// The contents are not quoted: the file may be something else
			return "", fmt.Errorf("client_assertion_file %s does not hold a signed JWT", a.assertionFile)
		}
		return assertion, nil
	}

	// A random (version 4) UUID, RFC 9562: Microsoft Entra ID documents
	// the jti as a GUID
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	id[6] = id[6]&0x0f | 0x40 // version 4
	id[8] = id[8]&0x3f | 0x80 // variant 10
	now := time.Now()
	token := jwt.NewWithClaims(a.method, jwt.MapClaims{
		"iss": a.clientID,
		"sub": a.clientID,
		"aud": a.audience,
		"jti": fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]),
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(clientAssertionLifetime).Unix(),
	})
	if a.keyID != "" {
		token.Header["kid"] = a.keyID
	}
	if a.thumbprint != "" {
		token.Header["x5t#S256"] = a.thumbprint
	}
	return token.SignedString(a.key)
}

// exchangeOptions returns the token request parameters which carry a new
// assertion
func (a *oidcClientAssertion) exchangeOptions() ([]oauth2.AuthCodeOption, error) {
	assertion, err := a.token()
	if err != nil {
		return nil, fmt.Errorf("OIDC client assertion: %w", err)
	}
	return []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("client_assertion_type", clientAssertionTypeJWTBearer),
		oauth2.SetAuthURLParam("client_assertion", assertion),
	}, nil
}
