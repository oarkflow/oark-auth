package authx

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"unicode/utf8"
)

func RandomBytes(n int) ([]byte, error) {
	if n <= 0 || n > 4096 {
		return nil, ErrInvalidInput
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func RandomToken(n int) (string, error) {
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func KeyedHash(key []byte, domain string, values ...[]byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(domain))
	for _, v := range values {
		var l [8]byte
		n := uint64(len(v))
		for i := 7; i >= 0; i-- {
			l[i] = byte(n)
			n >>= 8
		}
		_, _ = mac.Write(l[:])
		_, _ = mac.Write(v)
	}
	return mac.Sum(nil)
}

func HashHex(value []byte) string {
	s := sha256.Sum256(value)
	return hex.EncodeToString(s[:])
}

func CanonicalEmail(v string) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) < 3 || len(v) > 320 || !utf8.ValidString(v) || strings.Count(v, "@") != 1 {
		return "", ErrInvalidInput
	}
	parts := strings.SplitN(v, "@", 2)
	if parts[0] == "" || parts[1] == "" || strings.ContainsAny(parts[0], "\r\n\x00") || strings.ContainsAny(parts[1], "\r\n\x00") {
		return "", ErrInvalidInput
	}
	return parts[0] + "@" + strings.ToLower(parts[1]), nil
}

func IPPrefix(ip string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		host, _, splitErr := net.SplitHostPort(ip)
		if splitErr != nil {
			return ""
		}
		a, err = netip.ParseAddr(host)
		if err != nil {
			return ""
		}
	}
	if a.Is4() {
		return netip.PrefixFrom(a, 24).Masked().String()
	}
	return netip.PrefixFrom(a, 56).Masked().String()
}

func ContainsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
