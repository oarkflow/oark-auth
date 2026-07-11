package authx

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

func TestVerifyOIDCIDTokenRS256(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	payload, _ := json.Marshal(map[string]any{"iss": "https://issuer.example", "sub": "subject-1", "aud": "client-1", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": "n1"})
	h := base64.RawURLEncoding.EncodeToString(header)
	p := base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(h + "." + p))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	token := h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
	e := big.NewInt(int64(key.PublicKey.E)).Bytes()
	set := &JWKSet{Keys: []JWK{{Kty: "RSA", Use: "sig", Kid: "k1", Alg: "RS256", N: base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()), E: base64.RawURLEncoding.EncodeToString(e)}}}
	claims, err := VerifyOIDCIDToken(token, set, OIDCVerifyOptions{Issuer: "https://issuer.example", ClientID: "client-1", Nonce: "n1", AllowedAlgorithms: []string{"RS256"}, Now: now, ClockSkew: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "subject-1" {
		t.Fatalf("sub=%v", claims["sub"])
	}
}
