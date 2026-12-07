package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/golang-jwt/jwt/v4"
)

func TestIDTokenSigning(t *testing.T) {
	originalSetting := postQuantumEnabled
	t.Cleanup(func() { postQuantumEnabled = originalSetting })

	cases := []struct {
		name, responseType, nonce, expectedAlgorithm string
		postQuantumEnabled                           bool
	}{
		{"disabled with nonce", "code", "test-nonce", rsaAlgorithm, false},
		{"enabled with nonce", "code", "test-nonce", mlDSAAlgorithm, true},
		{"enabled without nonce", "code", "", rsaAlgorithm, true},
		{"enabled for hybrid flow", "code id_token", "test-nonce", rsaAlgorithm, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			postQuantumEnabled = tc.postQuantumEnabled
			if err := initKeys(); err != nil {
				t.Fatal(err)
			}
			expectedAlgorithms := []string{rsaAlgorithm}
			if tc.postQuantumEnabled {
				expectedAlgorithms = append(expectedAlgorithms, mlDSAAlgorithm)
			}
			discoveryResponse := httptest.NewRecorder()
			discoveryHandler(discoveryResponse, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
			var discovery struct {
				Algorithms []string `json:"id_token_signing_alg_values_supported"`
			}
			if err := json.Unmarshal(discoveryResponse.Body.Bytes(), &discovery); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(discovery.Algorithms, expectedAlgorithms) {
				t.Fatalf("discovery advertised %v, want %v", discovery.Algorithms, expectedAlgorithms)
			}

			keysResponse := httptest.NewRecorder()
			jwksHandler(keysResponse, httptest.NewRequest(http.MethodGet, "/jwks.json", nil))
			var jwks struct{ Keys []map[string]string }
			if err := json.Unmarshal(keysResponse.Body.Bytes(), &jwks); err != nil {
				t.Fatal(err)
			}
			var keyAlgorithms []string
			for _, key := range jwks.Keys {
				keyAlgorithms = append(keyAlgorithms, key["alg"])
			}
			if !slices.Equal(keyAlgorithms, expectedAlgorithms) {
				t.Fatalf("JWKS published %v, want %v", keyAlgorithms, expectedAlgorithms)
			}

			query := url.Values{
				"client_id": {"test-client"}, "redirect_uri": {"https://client.example/callback"},
				"response_type": {tc.responseType}, "scope": {"openid email"}, "state": {"test-state"},
			}
			if tc.nonce != "" {
				query.Set("nonce", tc.nonce)
			}
			authorizeResponse := httptest.NewRecorder()
			authorizeHandler(authorizeResponse, httptest.NewRequest(http.MethodGet, "/authorize?"+query.Encode(), nil))
			if authorizeResponse.Code != http.StatusFound {
				t.Fatalf("authorize returned %d: %s", authorizeResponse.Code, authorizeResponse.Body)
			}
			callback, err := url.Parse(authorizeResponse.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")}}
			request := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			tokenResponse := httptest.NewRecorder()
			tokenHandler(tokenResponse, request)
			if tokenResponse.Code != http.StatusOK {
				t.Fatalf("token returned %d: %s", tokenResponse.Code, tokenResponse.Body)
			}
			var response struct {
				IDToken     string `json:"id_token"`
				AccessToken string `json:"access_token"`
			}
			if err := json.Unmarshal(tokenResponse.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			verifyRSA := func(token string) {
				t.Helper()
				parser := jwt.NewParser(jwt.WithValidMethods([]string{rsaAlgorithm}))
				if _, err := parser.Parse(token, func(*jwt.Token) (interface{}, error) { return rsaPublicKey, nil }); err != nil {
					t.Fatal(err)
				}
			}
			verifyRSA(response.AccessToken)
			if tc.expectedAlgorithm == rsaAlgorithm {
				verifyRSA(response.IDToken)
				return
			}

			segments := strings.Split(response.IDToken, ".")
			if len(segments) != 3 {
				t.Fatal("expected a compact JWS")
			}
			decode := func(segment string) []byte {
				t.Helper()
				decoded, err := base64.RawURLEncoding.DecodeString(segment)
				if err != nil {
					t.Fatal(err)
				}
				return decoded
			}
			var header map[string]string
			if err := json.Unmarshal(decode(segments[0]), &header); err != nil {
				t.Fatal(err)
			}
			for _, key := range jwks.Keys {
				if key["kid"] != header["kid"] {
					continue
				}
				_, hasPrivateKey := key["priv"]
				if header["alg"] != mlDSAAlgorithm || key["alg"] != header["alg"] || key["kty"] != "AKP" || key["use"] != "sig" || hasPrivateKey {
					t.Fatal("unexpected ML-DSA header or JWK")
				}
				var publicKey mldsa44.PublicKey
				if err := publicKey.UnmarshalBinary(decode(key["pub"])); err != nil {
					t.Fatal(err)
				}
				if !mldsa44.Verify(&publicKey, []byte(segments[0]+"."+segments[1]), nil, decode(segments[2])) {
					t.Fatal("ID token signature failed verification with the published key")
				}
				var claims jwt.MapClaims
				if err := json.Unmarshal(decode(segments[1]), &claims); err != nil {
					t.Fatal(err)
				}
				if claims["aud"] != "test-client" || claims["nonce"] != tc.nonce || claims["email"] != userEmail {
					t.Fatal("ID token is missing the authorization request claims")
				}
				return
			}
			t.Fatal("no published key matches the ID token kid")
		})
	}
}
