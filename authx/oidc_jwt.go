package authx

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"time"
)

type JWKSet struct {
	Keys []JWK `json:"keys"`
}
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}
type OIDCVerifyOptions struct {
	Issuer, ClientID, Nonce, AccessToken string
	AllowedAlgorithms                    []string
	Now                                  time.Time
	ClockSkew                            time.Duration
}

type jwtHeader struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Typ  string   `json:"typ"`
	JKU  string   `json:"jku"`
	X5U  string   `json:"x5u"`
	Crit []string `json:"crit"`
}

func VerifyOIDCIDToken(token string, set *JWKSet, opts OIDCVerifyOptions) (map[string]any, error) {
	if len(token) == 0 || len(token) > 32768 || strings.Count(token, ".") != 2 || set == nil {
		return nil, ErrProviderMismatch
	}
	parts := strings.Split(token, ".")
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrProviderMismatch
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrProviderMismatch
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrProviderMismatch
	}
	var header jwtHeader
	if json.Unmarshal(headerBytes, &header) != nil || header.Alg == "" || header.Alg == "none" || header.JKU != "" || header.X5U != "" || len(header.Crit) > 0 || !ContainsString(opts.AllowedAlgorithms, header.Alg) {
		return nil, ErrProviderMismatch
	}
	var verifyErr error
	matched := 0
	for _, jwk := range set.Keys {
		if header.Kid != "" && jwk.Kid != header.Kid {
			continue
		}
		if jwk.Use != "" && jwk.Use != "sig" {
			continue
		}
		if jwk.Alg != "" && jwk.Alg != header.Alg {
			continue
		}
		matched++
		if err := verifyJWK(jwk, header.Alg, []byte(parts[0]+"."+parts[1]), signature); err == nil {
			verifyErr = nil
			break
		} else {
			verifyErr = err
		}
	}
	if matched == 0 || verifyErr != nil {
		return nil, ErrProviderMismatch
	}
	var claims map[string]any
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	if dec.Decode(&claims) != nil {
		return nil, ErrProviderMismatch
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	skew := opts.ClockSkew
	iss, _ := claims["iss"].(string)
	sub, _ := claims["sub"].(string)
	if iss != opts.Issuer || sub == "" {
		return nil, ErrProviderMismatch
	}
	if !audienceContains(claims["aud"], opts.ClientID) {
		return nil, ErrProviderMismatch
	}
	if audCount(claims["aud"]) > 1 {
		azp, _ := claims["azp"].(string)
		if azp != opts.ClientID {
			return nil, ErrProviderMismatch
		}
	}
	exp, ok := jsonTime(claims["exp"])
	if !ok || !now.Before(exp.Add(skew)) {
		return nil, ErrProviderMismatch
	}
	if nbf, ok := jsonTime(claims["nbf"]); ok && now.Add(skew).Before(nbf) {
		return nil, ErrProviderMismatch
	}
	if iat, ok := jsonTime(claims["iat"]); !ok || iat.After(now.Add(skew)) {
		return nil, ErrProviderMismatch
	}
	nonce, _ := claims["nonce"].(string)
	if opts.Nonce != "" && nonce != opts.Nonce {
		return nil, ErrProviderMismatch
	}
	if atHash, _ := claims["at_hash"].(string); atHash != "" {
		if opts.AccessToken == "" || !validAtHash(opts.AccessToken, atHash) {
			return nil, ErrProviderMismatch
		}
	}
	return claims, nil
}

func verifyJWK(jwk JWK, alg string, signing, sig []byte) error {
	digest := sha256.Sum256(signing)
	switch alg {
	case "RS256", "PS256":
		if jwk.Kty != "RSA" {
			return errors.New("key type")
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
		if err != nil {
			return err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
			return errors.New("exponent")
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 | int(b)
		}
		if e < 3 {
			return errors.New("exponent")
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}
		if key.N.BitLen() < 2048 {
			return errors.New("weak rsa")
		}
		if alg == "RS256" {
			return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig)
		}
		return rsa.VerifyPSS(key, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES256":
		if jwk.Kty != "EC" || jwk.Crv != "P-256" || len(sig) != 64 {
			return errors.New("ec key")
		}
		xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil {
			return err
		}
		yb, err := base64.RawURLEncoding.DecodeString(jwk.Y)
		if err != nil {
			return err
		}
		key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		if !key.Curve.IsOnCurve(key.X, key.Y) {
			return errors.New("ec point")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(key, digest[:], r, s) {
			return errors.New("signature")
		}
		return nil
	case "EdDSA":
		if jwk.Kty != "OKP" || jwk.Crv != "Ed25519" {
			return errors.New("okp key")
		}
		x, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return errors.New("okp")
		}
		if !ed25519.Verify(ed25519.PublicKey(x), signing, sig) {
			return errors.New("signature")
		}
		return nil
	default:
		return errors.New("algorithm")
	}
}
func audienceContains(v any, want string) bool {
	switch x := v.(type) {
	case string:
		return x == want
	case []any:
		for _, v := range x {
			if s, ok := v.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}
func audCount(v any) int {
	switch x := v.(type) {
	case string:
		if x != "" {
			return 1
		}
	case []any:
		return len(x)
	}
	return 0
}
func jsonTime(v any) (time.Time, bool) {
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		if err == nil {
			return time.Unix(n, 0), true
		}
	case float64:
		return time.Unix(int64(x), 0), true
	}
	return time.Time{}, false
}
func validAtHash(accessToken, want string) bool {
	sum := sha256.Sum256([]byte(accessToken))
	got := base64.RawURLEncoding.EncodeToString(sum[:16])
	return len(got) == len(want) && cryptoConstantTimeEqual(got, want)
}
func cryptoConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
