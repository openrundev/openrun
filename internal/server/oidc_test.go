// Copyright (c) OpenRun Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
	"golang.org/x/oauth2"
)

func TestOIDCLoginValidation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	foreignKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer, idToken string
	var profile map[string]any
	var exchanged url.Values
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case oidcDiscoveryPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "userinfo_endpoint": issuer + "/userinfo", "id_token_signing_alg_values_supported": []string{"RS256", "HS256", "none"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
				{Key: &key.PublicKey, KeyID: "test", Use: "sig", Algorithm: "RS256"},
				{Key: []byte("publicly-visible-secret"), KeyID: "hmac", Use: "sig", Algorithm: "HS256"},
			}})
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			exchanged = r.PostForm
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 120, "id_token": idToken})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(profile)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	issuer = ts.URL
	manager := &OAuthManager{Logger: testutil.TestLogger(), config: ssoPrivateHostsConfig()}
	build := func(name string, trust, ignore bool, emailClaim string) *oidcProvider {
		adapter, err := manager.buildProvider(name, types.AuthConfig{
			Key: "client", Secret: "secret", DiscoveryUrl: ts.URL + oidcDiscoveryPath, Scopes: []string{"email"},
			TrustUnverifiedEmail: trust, IgnoreEmailVerifiedFalse: ignore, EmailClaim: emailClaim,
		}, "https://app.example")
		if err != nil {
			t.Fatal(err)
		}
		return adapter.(*oidcProvider)
	}
	strict, trusting, ignoring := build("oidc_company", false, false, ""), build("oidc_trusting", true, false, ""), build("oidc_ignoring", false, true, "")
	claiming := build("oidc_claiming", false, false, "upn")

	noVerification := func(c jwt.MapClaims) { delete(c, "email_verified") }
	edov := func(c jwt.MapClaims) { delete(c, "email_verified"); c["xms_edov"] = true }
	unverified := func(c jwt.MapClaims) { c["email_verified"] = false }
	upn := func(value string) func(jwt.MapClaims) { return func(c jwt.MapClaims) { c["upn"] = value } }
	for _, tc := range []struct {
		name             string
		trust            bool // the oidc_trusting adapter (trust_unverified_email)
		ignore           bool // the oidc_ignoring adapter (ignore_email_verified_false)
		claim            bool // the oidc_claiming adapter (email_claim = "upn")
		wantEmail        string
		mutate           func(jwt.MapClaims)
		profile          map[string]any
		foreignSignature bool
		algorithm        string
		wantError        bool
		wantVerified     bool
		wantReason       string // the adapter's _openrun_email_dropped marker
	}{
		{name: "valid verified email", wantVerified: true},
		{name: "missing email verification", mutate: noVerification, wantReason: oidcEmailDroppedAbsent},
		{name: "false email verification", mutate: func(c jwt.MapClaims) { c["email_verified"] = false }, wantReason: oidcEmailDroppedFalse},
		{name: "string email verification", mutate: func(c jwt.MapClaims) { c["email_verified"] = "true" }, wantVerified: true},
		{name: "string email verification false", mutate: func(c jwt.MapClaims) { c["email_verified"] = "false" }, wantReason: oidcEmailDroppedFalse},
		{name: "malformed email verification", mutate: func(c jwt.MapClaims) { c["email_verified"] = "yes" }, wantReason: oidcEmailDroppedMalformed},
		{name: "different unverified userinfo email", profile: map[string]any{"sub": "subject", "email": "victim@example.com"}, wantReason: oidcEmailDroppedMismatch},
		{name: "userinfo explicitly unverified", profile: map[string]any{"sub": "subject", "email_verified": false}, wantReason: oidcEmailDroppedFalse},
		{name: "userinfo verified email", profile: map[string]any{"sub": "subject", "email": "new@example.com", "email_verified": true}, wantVerified: true},
		{name: "userinfo verified without userinfo email", mutate: noVerification, profile: map[string]any{"sub": "subject", "email_verified": true}, wantVerified: true},
		// A false from either source vetoes a true from the other
		{name: "ID token false, userinfo true, same address", mutate: func(c jwt.MapClaims) { c["email_verified"] = false }, profile: map[string]any{"sub": "subject", "email_verified": true}, wantReason: oidcEmailDroppedFalse},
		{name: "ID token false, userinfo true for another address", mutate: func(c jwt.MapClaims) { c["email_verified"] = false }, profile: map[string]any{"sub": "subject", "email": "new@example.com", "email_verified": true}, wantReason: oidcEmailDroppedFalse},
		// Microsoft Entra ID's xms_edov is accepted as verification
		{name: "xms_edov true", mutate: edov, wantVerified: true},
		{name: "xms_edov string true", mutate: func(c jwt.MapClaims) { delete(c, "email_verified"); c["xms_edov"] = "true" }, wantVerified: true},
		{name: "xms_edov false", mutate: func(c jwt.MapClaims) { delete(c, "email_verified"); c["xms_edov"] = false }, wantReason: oidcEmailDroppedFalse},
		{name: "xms_edov true, email_verified false", mutate: func(c jwt.MapClaims) { c["email_verified"] = false; c["xms_edov"] = true }, wantReason: oidcEmailDroppedFalse},
		{name: "xms_edov true, userinfo xms_edov false", mutate: edov, profile: map[string]any{"sub": "subject", "xms_edov": false}, wantReason: oidcEmailDroppedFalse},
		{name: "xms_edov true, userinfo swaps email", mutate: edov, profile: map[string]any{"sub": "subject", "email": "victim@example.com"}, wantReason: oidcEmailDroppedMismatch},
		// trust_unverified_email: the signed ID token's email, only when no
		// source sent any verification claim
		{name: "trusted, verified email", trust: true, wantVerified: true},
		{name: "trusted, no claim", trust: true, mutate: noVerification, wantVerified: true},
		{name: "trusted, explicit false", trust: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = false }, wantReason: oidcEmailDroppedFalse},
		{name: "trusted, userinfo false", trust: true, mutate: noVerification, profile: map[string]any{"sub": "subject", "email_verified": false}, wantReason: oidcEmailDroppedFalse},
		{name: "trusted, userinfo swaps email", trust: true, mutate: noVerification, profile: map[string]any{"sub": "subject", "email": "victim@example.com"}, wantReason: oidcEmailDroppedMismatch},
		{name: "trusted, userinfo-only email", trust: true, mutate: func(c jwt.MapClaims) { delete(c, "email_verified"); delete(c, "email") }, profile: map[string]any{"sub": "subject", "email": "victim@example.com"}, wantReason: oidcEmailDroppedMismatch},
		{name: "trusted, malformed string", trust: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = "yes" }, wantReason: oidcEmailDroppedMalformed},
		{name: "trusted, malformed null", trust: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = nil }, wantReason: oidcEmailDroppedMalformed},
		{name: "trusted, malformed number", trust: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = 1 }, wantReason: oidcEmailDroppedMalformed},
		{name: "trusted, malformed object", trust: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = map[string]any{} }, wantReason: oidcEmailDroppedMalformed},
		{name: "trusted, malformed with xms_edov true", trust: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = "yes"; c["xms_edov"] = true }, wantReason: oidcEmailDroppedMalformed},
		// ignore_email_verified_false: an email_verified false from either
		// source counts as no claim, and the signed ID token's email is then
		// trusted. Okta sends false in both for an Integration Network app
		{name: "ignoring, verified email", ignore: true, wantVerified: true},
		{name: "ignoring, no claim", ignore: true, mutate: noVerification, wantVerified: true},
		{name: "ignoring, explicit false", ignore: true, mutate: unverified, wantVerified: true},
		{name: "ignoring, string false", ignore: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = "false" }, wantVerified: true},
		{name: "ignoring, userinfo false", ignore: true, mutate: noVerification, profile: map[string]any{"sub": "subject", "email_verified": false}, wantVerified: true},
		{name: "ignoring, false in both, same address", ignore: true, mutate: unverified, profile: map[string]any{"sub": "subject", "email": "user@example.com", "email_verified": false}, wantVerified: true},
		{name: "ignoring, ID token false, userinfo true", ignore: true, mutate: unverified, profile: map[string]any{"sub": "subject", "email_verified": true}, wantVerified: true},
		// Only the signed ID token's address is covered
		{name: "ignoring, userinfo swaps email", ignore: true, mutate: unverified, profile: map[string]any{"sub": "subject", "email": "victim@example.com", "email_verified": false}, wantReason: oidcEmailDroppedMismatch},
		{name: "ignoring, userinfo swaps email without claim", ignore: true, mutate: unverified, profile: map[string]any{"sub": "subject", "email": "victim@example.com"}, wantReason: oidcEmailDroppedMismatch},
		{name: "ignoring, userinfo-only email", ignore: true, mutate: func(c jwt.MapClaims) { delete(c, "email"); c["email_verified"] = false }, profile: map[string]any{"sub": "subject", "email": "victim@example.com", "email_verified": false}, wantReason: oidcEmailDroppedMismatch},
		// Nothing but an email_verified false is ignored
		{name: "ignoring, malformed string", ignore: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = "yes" }, wantReason: oidcEmailDroppedMalformed},
		{name: "ignoring, malformed null", ignore: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = nil }, wantReason: oidcEmailDroppedMalformed},
		// go-oidc refuses a userinfo email_verified that is not a boolean, so the login fails
		{name: "ignoring, userinfo malformed", ignore: true, mutate: unverified, profile: map[string]any{"sub": "subject", "email_verified": 0}, wantError: true},
		{name: "ignoring, xms_edov false", ignore: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = false; c["xms_edov"] = false }, wantReason: oidcEmailDroppedFalse},
		{name: "ignoring, userinfo xms_edov false", ignore: true, mutate: unverified, profile: map[string]any{"sub": "subject", "xms_edov": false}, wantReason: oidcEmailDroppedFalse},
		// email_claim: the identity is always the configured claim of the
		// signed ID token, the email claim and email_verified take no part
		{name: "claim, upn replaces verified email", claim: true, mutate: upn("alice@corp.example"), wantVerified: true, wantEmail: "alice@corp.example"},
		{name: "claim, no email claim", claim: true, mutate: func(c jwt.MapClaims) {
			delete(c, "email")
			delete(c, "email_verified")
			c["upn"] = "alice@corp.example"
		}, wantVerified: true, wantEmail: "alice@corp.example"},
		{name: "claim, email_verified false is not consulted", claim: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = false; c["upn"] = "alice@corp.example" }, wantVerified: true, wantEmail: "alice@corp.example"},
		{name: "claim, malformed email_verified is not consulted", claim: true, mutate: func(c jwt.MapClaims) { c["email_verified"] = "yes"; c["upn"] = "alice@corp.example" }, wantVerified: true, wantEmail: "alice@corp.example"},
		{name: "claim, xms_edov true", claim: true, mutate: func(c jwt.MapClaims) { c["xms_edov"] = true; c["upn"] = "alice@corp.example" }, wantVerified: true, wantEmail: "alice@corp.example"},
		// The verified email claim is not a fallback
		{name: "claim, upn absent", claim: true, wantReason: oidcEmailDroppedClaimAbsent},
		{name: "claim, upn empty", claim: true, mutate: upn(""), wantReason: oidcEmailDroppedClaimAbsent},
		{name: "claim, guest principal name", claim: true, mutate: upn("bob_other.example#EXT#@corp.onmicrosoft.com"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, guest principal name lower case", claim: true, mutate: upn("bob_other.example#ext#@corp.onmicrosoft.com"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, not an address", claim: true, mutate: upn("alice"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, only an @", claim: true, mutate: upn("@"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, no domain", claim: true, mutate: upn("alice@"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, no local part", claim: true, mutate: upn("@corp.example"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, two @", claim: true, mutate: upn("alice@@corp.example"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, null", claim: true, mutate: func(c jwt.MapClaims) { c["upn"] = nil }, wantReason: oidcEmailDroppedClaimAbsent},
		{name: "claim, control character", claim: true, mutate: upn("alice\x00@corp.example"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, wrapped address", claim: true, mutate: upn("<alice@corp.example>"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, quoted local part", claim: true, mutate: upn(`"alice"@corp.example`), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, trailing comma", claim: true, mutate: upn("alice@corp.example,"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, apostrophe and plus", claim: true, mutate: upn("o'brien+x_y-z@corp.example"), wantVerified: true, wantEmail: "o'brien+x_y-z@corp.example"},
		{name: "claim, non-ASCII local part", claim: true, mutate: upn("josé@corp.example"), wantVerified: true, wantEmail: "josé@corp.example"},
		{name: "claim, white space", claim: true, mutate: upn("Alice @corp.example"), wantReason: oidcEmailDroppedClaimInvalid},
		{name: "claim, not a string", claim: true, mutate: func(c jwt.MapClaims) { c["upn"] = []string{"alice@corp.example"} }, wantReason: oidcEmailDroppedClaimInvalid},
		// xms_edov false (guest, unverified domain) vetoes from either source
		{name: "claim, xms_edov false", claim: true, mutate: func(c jwt.MapClaims) { c["xms_edov"] = false; c["upn"] = "alice@corp.example" }, wantReason: oidcEmailDroppedEdov},
		{name: "claim, userinfo xms_edov false", claim: true, mutate: upn("alice@corp.example"), profile: map[string]any{"sub": "subject", "xms_edov": false}, wantReason: oidcEmailDroppedEdov},
		{name: "claim, malformed xms_edov", claim: true, mutate: func(c jwt.MapClaims) { c["xms_edov"] = "yes"; c["upn"] = "alice@corp.example" }, wantReason: oidcEmailDroppedMalformed},
		// Only the signed ID token's claim is read
		{name: "claim, userinfo swaps upn", claim: true, mutate: upn("alice@corp.example"), profile: map[string]any{"sub": "subject", "upn": "victim@corp.example", "email": "victim@corp.example", "email_verified": true}, wantVerified: true, wantEmail: "alice@corp.example"},
		{name: "claim, userinfo-only upn", claim: true, profile: map[string]any{"sub": "subject", "upn": "victim@corp.example"}, wantReason: oidcEmailDroppedClaimAbsent},
		// Without email_claim the claim is not read
		{name: "upn ignored by default", mutate: func(c jwt.MapClaims) {
			delete(c, "email")
			delete(c, "email_verified")
			c["upn"] = "alice@corp.example"
		}},
		{name: "wrong signature", foreignSignature: true, wantError: true},
		{name: "unsigned token", algorithm: "none", wantError: true},
		{name: "HMAC key from public JWKS", algorithm: "HS256", wantError: true},
		{name: "wrong issuer", mutate: func(c jwt.MapClaims) { c["iss"] = "https://attacker.example" }, wantError: true},
		{name: "wrong audience", mutate: func(c jwt.MapClaims) { c["aud"] = "other-client" }, wantError: true},
		{name: "expired", mutate: func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, wantError: true},
		{name: "missing expiry", mutate: func(c jwt.MapClaims) { delete(c, "exp") }, wantError: true},
		{name: "malformed expiry", mutate: func(c jwt.MapClaims) { c["exp"] = map[string]any{"bad": true} }, wantError: true},
		{name: "missing subject", mutate: func(c jwt.MapClaims) { delete(c, "sub") }, wantError: true},
		{name: "missing nonce", mutate: func(c jwt.MapClaims) { delete(c, "nonce") }, wantError: true},
		{name: "injected authorization code", mutate: func(c jwt.MapClaims) { c["nonce"] = "another-login" }, wantError: true},
		{name: "wrong authorized party", mutate: func(c jwt.MapClaims) { c["azp"] = "other-client" }, wantError: true},
		{name: "multiple audiences without authorized party", mutate: func(c jwt.MapClaims) { c["aud"] = []string{"client", "other"} }, wantError: true},
		{name: "multiple audiences with authorized party", mutate: func(c jwt.MapClaims) { c["aud"] = []string{"client", "other"}; c["azp"] = "client" }, wantVerified: true},
		{name: "wrong access token hash", mutate: func(c jwt.MapClaims) { c["at_hash"] = "wrong" }, wantError: true},
		{name: "userinfo subject substitution", profile: map[string]any{"sub": "other-subject"}, wantError: true},
		{name: "userinfo missing subject", profile: map[string]any{}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, wantProvider := strict, "oidc_company"
			if tc.trust {
				p, wantProvider = trusting, "oidc_trusting"
			} else if tc.ignore {
				p, wantProvider = ignoring, "oidc_ignoring"
			} else if tc.claim {
				p, wantProvider = claiming, "oidc_claiming"
			}
			initial, err := p.BeginAuth("state")
			if err != nil {
				t.Fatal(err)
			}
			// The values must survive Goth's server-side session serialization.
			restored, err := p.UnmarshalSession(initial.Marshal())
			if err != nil {
				t.Fatal(err)
			}
			session := restored.(*oidcSession)
			authURL, err := url.Parse(session.AuthURL)
			if err != nil {
				t.Fatal(err)
			}
			query := authURL.Query()
			if query.Get("nonce") != session.Nonce || query.Get("nonce") == "" || query.Get("state") != "state" || query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(session.Verifier) {
				t.Fatalf("login not bound to nonce and PKCE: %s", session.AuthURL)
			}
			claims := jwt.MapClaims{"iss": issuer, "aud": "client", "sub": "subject", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": session.Nonce, "email": "user@example.com", "email_verified": true}
			if tc.mutate != nil {
				tc.mutate(claims)
			}
			var signingKey any = key
			if tc.foreignSignature {
				signingKey = foreignKey
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			token.Header["kid"] = "test"
			switch tc.algorithm {
			case "none":
				token = jwt.NewWithClaims(jwt.SigningMethodNone, claims)
				signingKey = jwt.UnsafeAllowNoneSignatureType
			case "HS256":
				token = jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
				token.Header["kid"] = "hmac"
				signingKey = []byte("publicly-visible-secret")
			}
			idToken, err = token.SignedString(signingKey)
			if err != nil {
				t.Fatal(err)
			}
			profile = tc.profile
			if profile == nil {
				profile = map[string]any{"sub": "subject"}
			}
			_, err = session.Authorize(p, url.Values{"code": {"code"}, "redirect_uri": {"https://attacker.example/callback"}, "code_verifier": {"attacker-verifier"}})
			if err != nil {
				t.Fatal(err)
			}
			if exchanged.Get("redirect_uri") != p.config.RedirectURL || exchanged.Get("code_verifier") != session.Verifier {
				t.Fatalf("callback overrode exchange parameters: %v", exchanged)
			}
			user, err := p.FetchUser(session)
			if (err != nil) != tc.wantError {
				t.Fatalf("FetchUser error = %v, want error %v", err, tc.wantError)
			}
			if err == nil {
				if user.UserID != "subject" || user.Provider != wantProvider {
					t.Fatalf("wrong identity: %+v", user)
				}
				// The adapter decides on the email itself: it is set only when
				// verified, and the raw claims are passed through as sent
				if got := user.Email != ""; got != tc.wantVerified {
					t.Fatalf("email %q verified = %v, want %v", user.Email, got, tc.wantVerified)
				}
				if reason, _ := user.RawData[oidcEmailDroppedKey].(string); reason != tc.wantReason {
					t.Fatalf("drop reason %q, want %q", reason, tc.wantReason)
				}
				if tc.wantEmail != "" {
					if user.Email != tc.wantEmail {
						t.Fatalf("email %q, want %q", user.Email, tc.wantEmail)
					}
				} else if tc.wantVerified && user.Email != "user@example.com" && user.Email != "new@example.com" {
					t.Fatalf("unexpected email %q", user.Email)
				}
				if _, present := user.RawData["email_verified"]; present && tc.name == "missing email verification" {
					t.Fatal("adapter forged an email_verified claim")
				}
				// The access token's expiry (120s from the token endpoint), not
				// the ID token's (1h)
				if remaining := time.Until(user.ExpiresAt); remaining <= 0 || remaining > 10*time.Minute {
					t.Fatalf("ExpiresAt %v is not the access token expiry", user.ExpiresAt)
				}
			}
		})
	}
}

// The discovery document must be the issuer's own: a document at another
// path, or one declaring another issuer, could name a foreign jwks_uri
func TestOIDCDiscoveryIssuerMustMatchURL(t *testing.T) {
	var issuer string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"})
	}))
	defer ts.Close()
	build := func(discoveryURL string) error {
		_, err := newOIDCProvider("client", "secret", "https://app.example/cb", discoveryURL, nil, true, false, false, "", nil)
		return err
	}
	issuer = ts.URL
	if err := build(ts.URL + oidcDiscoveryPath); err != nil {
		t.Fatalf("issuer document: %v", err)
	}
	if err := build(ts.URL + "/discovery"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("document at another path accepted: %v", err)
	}
	issuer = "https://other.example"
	if err := build(ts.URL + oidcDiscoveryPath); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("document declaring another issuer accepted: %v", err)
	}
}

func TestOIDCLoginSecretsArePerSession(t *testing.T) {
	p := &oidcProvider{config: oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: "https://idp.example/auth"}}}
	first, err := p.BeginAuth("same-state")
	if err != nil {
		t.Fatal(err)
	}
	second, err := p.BeginAuth("same-state")
	if err != nil {
		t.Fatal(err)
	}
	a, b := first.(*oidcSession), second.(*oidcSession)
	if a.Nonce == b.Nonce || a.Verifier == b.Verifier {
		t.Fatal("login secrets reused")
	}
	if _, err := (&oidcSession{}).Authorize(p, url.Values{"code": {"code"}}); err == nil {
		t.Fatal("legacy login without secrets accepted")
	}
}
