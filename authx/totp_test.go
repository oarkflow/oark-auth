package authx

import "testing"

func TestHOTPVector(t *testing.T) {
	secret := []byte("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		if got := hotp(secret, int64(i), 6, "SHA1"); got != w {
			t.Fatalf("counter %d got %s want %s", i, got, w)
		}
	}
}
