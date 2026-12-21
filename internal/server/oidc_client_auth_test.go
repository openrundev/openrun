// Copyright (c) OpenRun Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

var uuidV4Regex = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// tokenRequest is what the test IdP's token endpoint received
type tokenRequest struct {
	form          url.Values
	authorization string
}

// clientAuthIdP serves discovery and a token endpoint which records the
// requests it gets
func clientAuthIdP(t *testing.T) (*httptest.Server, *[]tokenRequest) {
	t.Helper()
	var requests []tokenRequest
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case oidcDiscoveryPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": ts.URL, "authorization_endpoint": ts.URL + "/authorize",
				"token_endpoint": ts.URL + "/token", "jwks_uri": ts.URL + "/keys"})
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			requests = append(requests, tokenRequest{form: r.PostForm, authorization: r.Header.Get("Authorization")})
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 120, "id_token": "id"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts, &requests
}

func writePEM(t *testing.T, name, blockType string, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// exchange runs a code exchange through the provider
func exchange(t *testing.T, provider *oidcProvider) {
	t.Helper()
	session, err := provider.BeginAuth("state")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Authorize(provider, url.Values{"code": {"code"}}); err != nil {
		t.Fatal(err)
	}
}

func TestOIDCPrivateKeyJWT(t *testing.T) {
	ts, requests := clientAuthIdP(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writePEM(t, "key.pem", "PRIVATE KEY", keyDER)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "openrun"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFile := writePEM(t, "cert.pem", "CERTIFICATE", certDER)
	thumbprint := sha256.Sum256(certDER)

	manager := &OAuthManager{Logger: testutil.TestLogger(), config: ssoPrivateHostsConfig()}
	for _, tc := range []struct {
		name, signingAlg, wantAlg string
	}{
		{name: "default algorithm", wantAlg: "RS256"},
		{name: "PS256", signingAlg: "PS256", wantAlg: "PS256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*requests = nil
			adapter, err := manager.buildProvider("oidc_entra", types.AuthConfig{
				Key: "client", DiscoveryUrl: ts.URL + oidcDiscoveryPath, ClientAuth: "private_key_jwt",
				PrivateKeyFile: keyFile, KeyId: "key-1", CertificateFile: certFile, SigningAlg: tc.signingAlg,
			}, "https://app.example")
			if err != nil {
				t.Fatal(err)
			}
			provider := adapter.(*oidcProvider)
			if provider.RefreshTokenAvailable() {
				t.Error("refresh reported available with a client assertion")
			}
			if _, err := provider.RefreshToken("refresh"); err == nil {
				t.Error("refresh without an assertion was attempted")
			}
			exchange(t, provider)
			exchange(t, provider)
			if len(*requests) != 2 {
				t.Fatalf("got %d token requests, want 2", len(*requests))
			}

			seen := map[string]bool{}
			for _, request := range *requests {
				if request.authorization != "" || request.form.Has("client_secret") {
					t.Errorf("client secret authentication sent: header %q, form %v", request.authorization, request.form)
				}
				if request.form.Get("client_id") != "client" || request.form.Get("code_verifier") == "" ||
					request.form.Get("client_assertion_type") != clientAssertionTypeJWTBearer {
					t.Errorf("unexpected token request %v", request.form)
				}
				claims := jwt.MapClaims{}
				token, err := jwt.ParseWithClaims(request.form.Get("client_assertion"), claims,
					func(*jwt.Token) (any, error) { return &key.PublicKey, nil }, jwt.WithValidMethods([]string{tc.wantAlg}),
					jwt.WithAudience(ts.URL+"/token"), jwt.WithIssuer("client"), jwt.WithSubject("client"),
					jwt.WithExpirationRequired(), jwt.WithIssuedAt())
				if err != nil {
					t.Fatalf("invalid assertion: %v", err)
				}
				if token.Header["kid"] != "key-1" || token.Header["x5t#S256"] != base64.RawURLEncoding.EncodeToString(thumbprint[:]) {
					t.Errorf("unexpected assertion header %v", token.Header)
				}
				expiry, _ := claims.GetExpirationTime()
				if lifetime := time.Until(expiry.Time); lifetime <= 0 || lifetime > clientAssertionLifetime {
					t.Errorf("assertion lifetime %s", lifetime)
				}
				id, _ := claims["jti"].(string)
				if !uuidV4Regex.MatchString(id) || seen[id] {
					t.Errorf("jti %q is not a version 4 UUID, or is reused", id)
				}
				seen[id] = true
			}
		})
	}

	// An EC key signs with the algorithm of its curve
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecFile := writePEM(t, "ec.pem", "EC PRIVATE KEY", ecDER)
	*requests = nil
	adapter, err := manager.buildProvider("oidc_okta", types.AuthConfig{Key: "client", DiscoveryUrl: ts.URL + oidcDiscoveryPath,
		ClientAuth: "private_key_jwt", PrivateKeyFile: ecFile}, "https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, adapter.(*oidcProvider))
	if _, err := jwt.Parse((*requests)[0].form.Get("client_assertion"),
		func(*jwt.Token) (any, error) { return &ecKey.PublicKey, nil }, jwt.WithValidMethods([]string{"ES256"})); err != nil {
		t.Errorf("invalid EC assertion: %v", err)
	}

	// The certificate has to be the one of the key
	if _, err := manager.buildProvider("oidc_okta", types.AuthConfig{Key: "client", DiscoveryUrl: ts.URL + oidcDiscoveryPath,
		ClientAuth: "private_key_jwt", PrivateKeyFile: ecFile, CertificateFile: certFile}, "https://app.example"); err == nil ||
		!strings.Contains(err.Error(), "not the certificate of") {
		t.Errorf("certificate of another key accepted: %v", err)
	}
}

func TestOIDCClientAssertionFile(t *testing.T) {
	ts, requests := clientAuthIdP(t)
	file := filepath.Join(t.TempDir(), "token")
	write := func(contents string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	first, second := federatedToken("first"), federatedToken("second")
	write(first + "\n")
	manager := &OAuthManager{Logger: testutil.TestLogger(), config: ssoPrivateHostsConfig()}
	adapter, err := manager.buildProvider("oidc_entra", types.AuthConfig{Key: "client", DiscoveryUrl: ts.URL + oidcDiscoveryPath,
		ClientAuth: "client_assertion", ClientAssertionFile: file}, "https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	provider := adapter.(*oidcProvider)
	exchange(t, provider)
	write(second) // rotated by its issuer
	exchange(t, provider)
	for i, want := range []string{first, second} {
		request := (*requests)[i]
		if request.form.Get("client_assertion") != want || request.form.Get("client_assertion_type") != clientAssertionTypeJWTBearer ||
			request.form.Get("client_id") != "client" || request.form.Has("client_secret") || request.authorization != "" {
			t.Errorf("request %d: unexpected token request %v (authorization %q)", i, request.form, request.authorization)
		}
	}

	// A file which is not a JWT is never sent, and is not quoted in the
	// error: other text, dotted text, and segments which are not a JSON
	// header and payload
	segment := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	for _, contents := range []string{
		"root:x:0:0:root:/root:/bin/sh\n",
		"app.prod.internal",
		"v1.2.3",
		"aGVhZGVy.Zmlyc3Q.c2ln",
		segment(`{"alg":"RS256"}`) + "." + segment("not json") + "." + segment("sig"),
		segment(`["RS256"]`) + "." + segment(`{"sub":"a"}`) + "." + segment("sig"),
		segment(`{"typ":"JWT"}`) + "." + segment(`{"sub":"a"}`) + "." + segment("sig"),
		segment(`{"alg":"none"}`) + "." + segment(`{"sub":"a"}`) + "." + segment("sig"),
		segment(`{"alg":"RS256"}`) + "." + segment(`{"sub":"a"}`) + ".",
		first + "." + segment("more"),
		first[:20] + "\n" + first[20:],
		first[:20] + "\r\n" + first[20:],
	} {
		write(contents)
		session, err := provider.BeginAuth("state")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := session.Authorize(provider, url.Values{"code": {"code"}}); err == nil ||
			!strings.Contains(err.Error(), "does not hold a signed JWT") || strings.Contains(err.Error(), strings.TrimSpace(contents)) {
			t.Errorf("non JWT assertion file %q: %v", contents, err)
		}
		if len(*requests) != 2 {
			t.Fatalf("token request sent for the non JWT assertion file %q", contents)
		}
	}
	if _, err := manager.buildProvider("oidc_entra", types.AuthConfig{Key: "client", DiscoveryUrl: ts.URL + oidcDiscoveryPath,
		ClientAuth: "client_assertion", ClientAssertionFile: file}, "https://app.example"); err == nil {
		t.Error("provider built with a non JWT assertion file")
	}
}

// federatedToken returns a token with the structure of a signed JWT, as
// another issuer would write to client_assertion_file
func federatedToken(subject string) string {
	segment := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	return segment(`{"alg":"RS256","kid":"k"}`) + "." + segment(`{"sub":"`+subject+`","aud":"api://AzureADTokenExchange"}`) + "." + segment("signature")
}

// The key files openssl writes: an EC key after its EC PARAMETERS block,
// and the legacy PEM encryption, which is refused by name
func TestParseAssertionKeyOpenSSLForms(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	// 06 08 2a 86 48 ce 3d 03 01 07: the prime256v1 object identifier
	withParameters := append(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})...)
	key, method, err := parseAssertionKey(withParameters, "")
	if err != nil {
		t.Fatalf("EC key after EC PARAMETERS rejected: %v", err)
	}
	if parsed, ok := key.(*ecdsa.PrivateKey); !ok || !parsed.Equal(ecKey) || method.Alg() != "ES256" {
		t.Errorf("unexpected key %T, method %s", key, method.Alg())
	}
	if _, _, err := parseAssertionKey(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x00}}), ""); err == nil ||
		!strings.Contains(err.Error(), "not a PEM private key") {
		t.Errorf("parameters without a key: %v", err)
	}

	for _, blockType := range []string{"RSA PRIVATE KEY", "EC PRIVATE KEY"} {
		encrypted := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: []byte("ciphertext"),
			Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"}})
		if _, _, err := parseAssertionKey(encrypted, ""); err == nil || !strings.Contains(err.Error(), "encrypted private key is not supported") {
			t.Errorf("legacy encrypted %s: %v", blockType, err)
		}
	}
	if _, _, err := parseAssertionKey(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("ciphertext")}), ""); err == nil ||
		!strings.Contains(err.Error(), "encrypted private key is not supported") {
		t.Errorf("PKCS #8 encrypted key: %v", err)
	}
}

// A client_secret entry authenticates as before, with no assertion
func TestOIDCClientSecretUnchanged(t *testing.T) {
	ts, requests := clientAuthIdP(t)
	manager := &OAuthManager{Logger: testutil.TestLogger(), config: ssoPrivateHostsConfig()}
	for _, clientAuth := range []string{"", "client_secret"} {
		*requests = nil
		adapter, err := manager.buildProvider("oidc_corp", types.AuthConfig{Key: "client", Secret: "secret",
			DiscoveryUrl: ts.URL + oidcDiscoveryPath, ClientAuth: clientAuth}, "https://app.example")
		if err != nil {
			t.Fatal(err)
		}
		provider := adapter.(*oidcProvider)
		if !provider.RefreshTokenAvailable() {
			t.Error("refresh not available with a client secret")
		}
		exchange(t, provider)
		request := (*requests)[0]
		if request.form.Has("client_assertion") || request.form.Has("client_assertion_type") {
			t.Errorf("assertion sent for a client secret entry: %v", request.form)
		}
		if user, password, ok := (&http.Request{Header: http.Header{"Authorization": {request.authorization}}}).BasicAuth(); (!ok || user != "client" || password != "secret") && request.form.Get("client_secret") != "secret" {
			t.Errorf("client secret not sent: %v (authorization %q)", request.form, request.authorization)
		}
	}
}

func TestOIDCClientAuthValidation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writePEM(t, "key.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakFile := writePEM(t, "weak.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(weak))
	notKey := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(notKey, []byte("not a key, do not echo"), 0600); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte(federatedToken("subject")), 0600); err != nil {
		t.Fatal(err)
	}

	manager := &OAuthManager{Logger: testutil.TestLogger(), config: ssoPrivateHostsConfig()}
	for _, tc := range []struct {
		name, provider string
		auth           types.AuthConfig
		want           string
	}{
		{name: "no secret", provider: "oidc_a", auth: types.AuthConfig{Key: "k"}, want: "secret must be set"},
		{name: "unknown client_auth", provider: "oidc_a", auth: types.AuthConfig{Key: "k", Secret: "s", ClientAuth: "mtls"}, want: "invalid client_auth"},
		{name: "key without client_auth", provider: "oidc_a", auth: types.AuthConfig{Key: "k", Secret: "s", PrivateKeyFile: keyFile}, want: "need client_auth"},
		{name: "assertion file without client_auth", provider: "oidc_a", auth: types.AuthConfig{Key: "k", Secret: "s", ClientAssertionFile: token}, want: "need client_auth"},
		{name: "secret with private_key_jwt", provider: "oidc_a", auth: types.AuthConfig{Key: "k", Secret: "s", ClientAuth: "private_key_jwt", PrivateKeyFile: keyFile}, want: "secret cannot be set"},
		{name: "secret with client_assertion", provider: "oidc_a", auth: types.AuthConfig{Key: "k", Secret: "s", ClientAuth: "client_assertion", ClientAssertionFile: token}, want: "secret cannot be set"},
		{name: "private_key_jwt without key", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "private_key_jwt"}, want: "private_key_file is required"},
		{name: "private_key_jwt with assertion file", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "private_key_jwt", PrivateKeyFile: keyFile, ClientAssertionFile: token}, want: "client_assertion_file cannot be set"},
		{name: "client_assertion without file", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "client_assertion"}, want: "client_assertion_file is required"},
		{name: "client_assertion with key", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "client_assertion", ClientAssertionFile: token, KeyId: "x"}, want: "cannot be set with client_auth"},
		{name: "relative key path", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "private_key_jwt", PrivateKeyFile: "key.pem"}, want: "absolute path"},
		{name: "missing key file", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "private_key_jwt", PrivateKeyFile: keyFile + ".missing"}, want: "private_key_file"},
		{name: "file is not a key", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "private_key_jwt", PrivateKeyFile: notKey}, want: "not a PEM private key"},
		{name: "weak key", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "private_key_jwt", PrivateKeyFile: weakFile}, want: "at least 2048 bits"},
		{name: "unsupported algorithm", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "private_key_jwt", PrivateKeyFile: keyFile, SigningAlg: "HS256"}, want: "not supported for an RSA key"},
		{name: "certificate is not one", provider: "oidc_a", auth: types.AuthConfig{Key: "k", ClientAuth: "private_key_jwt", PrivateKeyFile: keyFile, CertificateFile: keyFile}, want: "not a PEM certificate"},
		{name: "named provider", provider: "github", auth: types.AuthConfig{Key: "k", ClientAuth: "private_key_jwt", PrivateKeyFile: keyFile}, want: "oidc providers only"},
		{name: "named provider with assertion file", provider: "okta_a", auth: types.AuthConfig{Key: "k", Secret: "s", ClientAssertionFile: token}, want: "oidc providers only"},
		{name: "named provider without secret", provider: "github", auth: types.AuthConfig{Key: "k"}, want: "secret must be set"},
		{name: "named provider with client_secret", provider: "github", auth: types.AuthConfig{Key: "k", Secret: "s", ClientAuth: "client_secret"}, want: "auth provider github: client_auth and its options are supported for oidc providers only"},
		{name: "errors name the provider", provider: "oidc_b", auth: types.AuthConfig{Key: "k", Secret: "s", PrivateKeyFile: keyFile}, want: "auth provider oidc_b: "},
		{name: "no key with private_key_jwt", provider: "oidc_a", auth: types.AuthConfig{ClientAuth: "private_key_jwt", PrivateKeyFile: keyFile}, want: "auth provider oidc_a: key (the client id) must be set"},
		{name: "no key with a secret", provider: "oidc_a", auth: types.AuthConfig{Secret: "s"}, want: "key, and secret must be set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.auth.DiscoveryUrl = "http://127.0.0.1:1" + oidcDiscoveryPath // never reached
			_, err := manager.buildProvider(tc.provider, tc.auth, "https://app.example")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %v, want one with %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "do not echo") {
				t.Errorf("file contents in the error: %v", err)
			}
		})
	}
}

// The file path fields can be read by the server and sent to the IdP named
// by discovery_url, so a dynamic config entry cannot set them
func TestAuthFileFieldsAreStaticOnly(t *testing.T) {
	for _, field := range []string{"private_key_file", "certificate_file", "client_assertion_file", "Client_Assertion_File"} {
		err := validateConfigEntry("auth", "oidc_a", map[string]any{"key": "k", "client_auth": "client_assertion", field: "/etc/passwd"})
		if err == nil || !strings.Contains(err.Error(), "static openrun.toml") {
			t.Errorf("%s accepted in a dynamic entry: %v", field, err)
		}
	}
	// The options which name no file can be set dynamically. An empty or
	// null file option sets nothing
	if err := validateConfigEntry("auth", "oidc_a", map[string]any{"key": "k", "secret": "s", "client_auth": "client_secret",
		"key_id": "", "private_key_file": "", "certificate_file": nil, "client_assertion_file": nil}); err != nil {
		t.Errorf("valid dynamic auth entry rejected: %v", err)
	}

	// A persisted entry which sets one is ignored at merge: the static
	// entry of that name stays in effect
	logger := types.NewLogger(&types.LogConfig{Level: "ERROR"})
	static := &types.ServerConfig{Auth: map[string]types.AuthConfig{"oidc_a": {Key: "static", Secret: "s"}}}
	effective, err := mergeDynamicConfig(logger, static, &types.DynamicConfig{Entries: map[string]map[string]map[string]any{
		"auth": {
			"oidc_a": {"key": "dynamic", "client_auth": "client_assertion", "client_assertion_file": "/etc/passwd"},
			"oidc_b": {"key": "dynamic", "secret": "s"},
		},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if effective.Auth["oidc_a"].Key != "static" || effective.Auth["oidc_a"].ClientAssertionFile != "" {
		t.Errorf("dynamic entry with a file path applied: %+v", effective.Auth["oidc_a"])
	}
	if effective.Auth["oidc_b"].Key != "dynamic" {
		t.Errorf("valid dynamic entry not applied: %+v", effective.Auth["oidc_b"])
	}
}
