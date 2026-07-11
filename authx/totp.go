package authx

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type SecretBox struct {
	keys   map[string][]byte
	active string
}

func NewSecretBox(active string, keys map[string][]byte) (*SecretBox, error) {
	if active == "" || len(keys[active]) != 32 {
		return nil, ErrInvalidInput
	}
	copyKeys := make(map[string][]byte, len(keys))
	for id, k := range keys {
		if len(k) != 32 {
			return nil, ErrInvalidInput
		}
		copyKeys[id] = append([]byte(nil), k...)
	}
	return &SecretBox{keys: copyKeys, active: active}, nil
}
func (b *SecretBox) Seal(plaintext, aad []byte) ([]byte, string, error) {
	key := b.keys[b.active]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, "", err
	}
	out := append(nonce, gcm.Seal(nil, nonce, plaintext, aad)...)
	return out, b.active, nil
}
func (b *SecretBox) Open(ciphertext []byte, keyID string, aad []byte) ([]byte, error) {
	key := b.keys[keyID]
	if len(key) != 32 {
		return nil, ErrInvalidCredential
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize()+gcm.Overhead() {
		return nil, ErrInvalidCredential
	}
	return gcm.Open(nil, ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():], aad)
}

type TOTPManager struct {
	store          Store
	box            *SecretBox
	recoveryPepper []byte
	issuer         string
	now            func() time.Time
}

func NewTOTPManager(store Store, box *SecretBox, recoveryPepper []byte, issuer string) (*TOTPManager, error) {
	if store == nil || box == nil || len(recoveryPepper) < 32 || issuer == "" {
		return nil, ErrInvalidInput
	}
	return &TOTPManager{store: store, box: box, recoveryPepper: append([]byte(nil), recoveryPepper...), issuer: issuer, now: time.Now}, nil
}
func (m *TOTPManager) BeginEnrollment(ctx context.Context, user User) (TOTPFactor, string, error) {
	secret, err := RandomBytes(32)
	if err != nil {
		return TOTPFactor{}, "", err
	}
	id, err := RandomToken(18)
	if err != nil {
		return TOTPFactor{}, "", err
	}
	encrypted, keyID, err := m.box.Seal(secret, []byte("totp:"+user.ID+":"+id))
	if err != nil {
		return TOTPFactor{}, "", err
	}
	factor := TOTPFactor{ID: id, UserID: user.ID, EncryptedKey: encrypted, KeyVersion: keyID, Digits: 6, PeriodSeconds: 30, Algorithm: "SHA1", LastCounter: -1, CreatedAt: m.now().UTC()}
	label := url.PathEscape(m.issuer + ":" + user.Email)
	q := url.Values{"secret": {base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)}, "issuer": {m.issuer}, "algorithm": {factor.Algorithm}, "digits": {strconv.Itoa(factor.Digits)}, "period": {strconv.Itoa(factor.PeriodSeconds)}}
	return factor, "otpauth://totp/" + label + "?" + q.Encode(), nil
}
func (m *TOTPManager) ConfirmEnrollment(ctx context.Context, factor TOTPFactor, code string) ([]string, error) {
	secret, err := m.box.Open(factor.EncryptedKey, factor.KeyVersion, []byte("totp:"+factor.UserID+":"+factor.ID))
	if err != nil {
		return nil, err
	}
	counter, ok := verifyTOTP(secret, code, factor, m.now().UTC(), 1)
	if !ok {
		return nil, ErrInvalidCredential
	}
	factor.LastCounter = counter
	factor.VerifiedAt = m.now().UTC()
	if err := m.store.CreateTOTP(ctx, factor); err != nil {
		return nil, err
	}
	return m.rotateRecoveryCodes(ctx, factor.UserID, 10)
}
func (m *TOTPManager) Verify(ctx context.Context, userID, code string) error {
	factor, err := m.store.GetTOTP(ctx, userID)
	if err != nil || !factor.RevokedAt.IsZero() {
		return ErrInvalidCredential
	}
	secret, err := m.box.Open(factor.EncryptedKey, factor.KeyVersion, []byte("totp:"+factor.UserID+":"+factor.ID))
	if err != nil {
		return ErrInvalidCredential
	}
	now := m.now().UTC()
	counter, ok := verifyTOTP(secret, code, factor, now, 1)
	if !ok || counter <= factor.LastCounter {
		return ErrInvalidCredential
	}
	if err := m.store.UpdateTOTPCounter(ctx, userID, counter, now); err != nil {
		return ErrInvalidCredential
	}
	return nil
}
func (m *TOTPManager) VerifyRecovery(ctx context.Context, userID, code string) error {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	hash := KeyedHash(m.recoveryPepper, "authx.recovery.v1", []byte(userID), []byte(normalized))
	ok, err := m.store.ConsumeRecoveryCode(ctx, userID, hash, m.now().UTC())
	if err != nil || !ok {
		return ErrInvalidCredential
	}
	return nil
}
func (m *TOTPManager) rotateRecoveryCodes(ctx context.Context, userID string, count int) ([]string, error) {
	plain := make([]string, 0, count)
	records := make([]RecoveryCode, 0, count)
	now := m.now().UTC()
	for i := 0; i < count; i++ {
		raw, err := RandomBytes(10)
		if err != nil {
			return nil, err
		}
		code := strings.ToUpper(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
		formatted := code[:4] + "-" + code[4:8] + "-" + code[8:]
		id, err := RandomToken(12)
		if err != nil {
			return nil, err
		}
		records = append(records, RecoveryCode{ID: id, UserID: userID, Hash: KeyedHash(m.recoveryPepper, "authx.recovery.v1", []byte(userID), []byte(code)), CreatedAt: now})
		plain = append(plain, formatted)
	}
	if err := m.store.CreateRecoveryCodes(ctx, records); err != nil {
		return nil, err
	}
	return plain, nil
}
func (m *TOTPManager) Status(ctx context.Context, userID string) (TOTPFactor, bool, error) {
	factor, err := m.store.GetTOTP(ctx, userID)
	if err != nil {
		if err == ErrCredentialNotFound {
			return TOTPFactor{}, false, nil
		}
		return TOTPFactor{}, false, err
	}
	factor.EncryptedKey = nil
	return factor, factor.RevokedAt.IsZero(), nil
}

func (m *TOTPManager) Disable(ctx context.Context, userID string) error {
	return m.store.DeleteTOTP(ctx, userID)
}

func (m *TOTPManager) RegenerateRecoveryCodes(ctx context.Context, userID, verificationCode string) ([]string, error) {
	if err := m.Verify(ctx, userID, verificationCode); err != nil {
		return nil, err
	}
	return m.rotateRecoveryCodes(ctx, userID, 10)
}

func verifyTOTP(secret []byte, code string, f TOTPFactor, now time.Time, window int) (int64, bool) {
	period := f.PeriodSeconds
	if period <= 0 {
		period = 30
	}
	counter := now.Unix() / int64(period)
	for offset := -window; offset <= window; offset++ {
		c := counter + int64(offset)
		expected := hotp(secret, c, f.Digits, f.Algorithm)
		if hmac.Equal([]byte(expected), []byte(strings.TrimSpace(code))) {
			return c, true
		}
	}
	return 0, false
}
func hotp(secret []byte, counter int64, digits int, algorithm string) string {
	var hf func() hash.Hash
	switch strings.ToUpper(algorithm) {
	case "SHA256":
		hf = sha256.New
	case "SHA512":
		hf = sha512.New
	default:
		hf = sha1.New
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))
	mac := hmac.New(hf, secret)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 | uint32(sum[offset+1])<<16 | uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%mod)
}
