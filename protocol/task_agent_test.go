package protocol

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAuthorizeClientAssertion checks the JWT client assertion Authorize sends, without a JWT
// library: header, claims and signature.
func TestAuthorizeClientAssertion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name  string
		props PropertiesCollection
		alg   string
	}{
		{"RS256", PropertiesCollection{}, "RS256"},
		{"PS256 for broker", PropertiesCollection{"ServerUrlV2": {Type: "System.String", Value: "https://broker.example.com/"}}, "PS256"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var assertion string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Error(err)
				}
				assertion = r.PostForm.Get("client_assertion")
				_, _ = w.Write([]byte(`{"access_token":"token","expires_in":3600,"token_type":"bearer"}`))
			}))
			defer srv.Close()
			agent := &TaskAgent{
				Authorization: TaskAgentAuthorization{ClientID: "client-id", AuthorizationURL: srv.URL + "/token"},
				Properties:    tt.props,
			}
			resp, err := agent.Authorize(srv.Client(), key)
			if err != nil {
				t.Fatal(err)
			}
			if resp.AccessToken != "token" {
				t.Errorf("access token %q", resp.AccessToken)
			}
			parts := strings.Split(assertion, ".")
			if len(parts) != 3 {
				t.Fatalf("assertion has %d parts", len(parts))
			}
			dec := func(s string) []byte {
				b, err := base64.RawURLEncoding.DecodeString(s)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			var header map[string]any
			if err := json.Unmarshal(dec(parts[0]), &header); err != nil {
				t.Fatal(err)
			}
			if header["alg"] != tt.alg || header["typ"] != "JWT" {
				t.Errorf("header %v", header)
			}
			var claims map[string]any
			if err := json.Unmarshal(dec(parts[1]), &claims); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"sub", "iss"} {
				if claims[k] != "client-id" {
					t.Errorf("%s = %v", k, claims[k])
				}
			}
			if claims["aud"] != srv.URL+"/token" {
				t.Errorf("aud = %#v, want the authorization URL as a single string", claims["aud"])
			}
			if jti, _ := claims["jti"].(string); len(jti) != 36 {
				t.Errorf("jti = %v", claims["jti"])
			}
			nbf, _ := claims["nbf"].(float64)
			iat, _ := claims["iat"].(float64)
			exp, _ := claims["exp"].(float64)
			if nbf == 0 || nbf != iat || exp-iat != jwtExpiration.Seconds() || nbf != float64(int64(nbf)) {
				t.Errorf("nbf %v iat %v exp %v", claims["nbf"], claims["iat"], claims["exp"])
			}
			if len(claims) != 7 {
				t.Errorf("claims %v", claims)
			}
			sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			if tt.alg == "PS256" {
				err = rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, sum[:], dec(parts[2]), nil)
			} else {
				err = rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], dec(parts[2]))
			}
			if err != nil {
				t.Errorf("signature: %v", err)
			}
		})
	}
}
