package authx

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackupState    = 0x10
	flagAttestedData   = 0x40
)

type PasskeyConfig struct {
	ID                      string
	Store                   Store
	RPID                    string
	RPName                  string
	Origins                 []string
	ChallengeTTL            time.Duration
	RequireUserVerification bool
	AttestationRoots        *x509.CertPool
	AllowedAlgorithms       []int
	Now                     func() time.Time
}
type PasskeyManager struct{ cfg PasskeyConfig }

type PasskeyRegistrationOptions struct {
	ChallengeID          string   `json:"challenge_id"`
	Challenge            string   `json:"challenge"`
	RPID                 string   `json:"rp_id"`
	RPName               string   `json:"rp_name"`
	UserID               string   `json:"user_id"`
	UserName             string   `json:"user_name"`
	DisplayName          string   `json:"display_name"`
	TimeoutMS            int64    `json:"timeout_ms"`
	Algorithms           []int    `json:"algorithms"`
	ExcludeCredentialIDs []string `json:"exclude_credential_ids"`
	UserVerification     string   `json:"user_verification"`
	Attestation          string   `json:"attestation"`
}
type PasskeyRegistrationResponse struct {
	ChallengeID       string   `json:"challenge_id"`
	ClientDataJSON    string   `json:"client_data_json"`
	AttestationObject string   `json:"attestation_object"`
	Transports        []string `json:"transports"`
	Name              string   `json:"name"`
}
type PasskeyAuthenticationOptions struct {
	ChallengeID        string   `json:"challenge_id"`
	Challenge          string   `json:"challenge"`
	RPID               string   `json:"rp_id"`
	TimeoutMS          int64    `json:"timeout_ms"`
	AllowCredentialIDs []string `json:"allow_credential_ids,omitempty"`
	UserVerification   string   `json:"user_verification"`
}
type PasskeyAuthenticationResponse struct {
	ChallengeID       string `json:"challenge_id"`
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle,omitempty"`
}
type webauthnClientData struct {
	Type         string         `json:"type"`
	Challenge    string         `json:"challenge"`
	Origin       string         `json:"origin"`
	CrossOrigin  bool           `json:"crossOrigin"`
	TokenBinding map[string]any `json:"tokenBinding,omitempty"`
}
type passkeyChallenge struct {
	Challenge string `json:"challenge"`
	UserID    string `json:"user_id"`
	Type      string `json:"type"`
}

func NewPasskeyManager(cfg PasskeyConfig) (*PasskeyManager, error) {
	if cfg.ID == "" {
		cfg.ID = "passkey"
	}
	if cfg.Store == nil || cfg.RPID == "" || cfg.RPName == "" || len(cfg.Origins) == 0 {
		return nil, ErrInvalidInput
	}
	for _, o := range cfg.Origins {
		u, err := url.Parse(o)
		if err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" && u.Path != "/" {
			return nil, ErrInvalidInput
		}
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = 5 * time.Minute
	}
	if len(cfg.AllowedAlgorithms) == 0 {
		cfg.AllowedAlgorithms = []int{-7, -8, -257}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &PasskeyManager{cfg: cfg}, nil
}
func (m *PasskeyManager) ID() string         { return m.cfg.ID }
func (m *PasskeyManager) Kind() ProviderKind { return ProviderPasskey }
func (m *PasskeyManager) Capabilities() Capability {
	return CanStartInteractive | CanCompleteInteractive | CanLinkIdentity
}

func (m *PasskeyManager) BeginRegistration(ctx context.Context, user User) (PasskeyRegistrationOptions, error) {
	if user.ID == "" {
		return PasskeyRegistrationOptions{}, ErrInvalidInput
	}
	challenge, id, expires, err := m.createChallenge(ctx, "webauthn.create", user.ID)
	if err != nil {
		return PasskeyRegistrationOptions{}, err
	}
	existing, err := m.cfg.Store.ListPasskeys(ctx, user.ID)
	if err != nil {
		return PasskeyRegistrationOptions{}, err
	}
	exclude := make([]string, 0, len(existing))
	for _, p := range existing {
		if p.RevokedAt.IsZero() {
			exclude = append(exclude, base64.RawURLEncoding.EncodeToString(p.ID))
		}
	}
	verification := "preferred"
	if m.cfg.RequireUserVerification {
		verification = "required"
	}
	return PasskeyRegistrationOptions{ChallengeID: id, Challenge: challenge, RPID: m.cfg.RPID, RPName: m.cfg.RPName, UserID: base64.RawURLEncoding.EncodeToString([]byte(user.ID)), UserName: user.Email, DisplayName: user.DisplayName, TimeoutMS: expires.Sub(m.cfg.Now()).Milliseconds(), Algorithms: append([]int(nil), m.cfg.AllowedAlgorithms...), ExcludeCredentialIDs: exclude, UserVerification: verification, Attestation: "none"}, nil
}

func (m *PasskeyManager) FinishRegistration(ctx context.Context, userID string, response PasskeyRegistrationResponse) (PasskeyCredential, error) {
	challenge, _, clientHash, err := m.verifyClientData(ctx, response.ChallengeID, response.ClientDataJSON, "webauthn.create", userID)
	if err != nil {
		return PasskeyCredential{}, err
	}
	_ = challenge
	attestationBytes, err := base64.RawURLEncoding.DecodeString(response.AttestationObject)
	if err != nil || len(attestationBytes) > 1<<20 {
		return PasskeyCredential{}, ErrInvalidCredential
	}
	decoded, err := decodeCBOR(attestationBytes)
	if err != nil {
		return PasskeyCredential{}, ErrInvalidCredential
	}
	root, ok := cborMap(decoded)
	if !ok {
		return PasskeyCredential{}, ErrInvalidCredential
	}
	fmtName, _ := root["fmt"].(string)
	authData, _ := root["authData"].([]byte)
	attStmt, _ := root["attStmt"].(map[any]any)
	parsed, err := parseRegistrationAuthData(authData, m.cfg.RPID, m.cfg.RequireUserVerification)
	if err != nil {
		return PasskeyCredential{}, err
	}
	if !ContainsString(intStrings(m.cfg.AllowedAlgorithms), strconvI(parsed.alg)) {
		return PasskeyCredential{}, ErrInvalidCredential
	}
	if err := m.verifyAttestation(fmtName, attStmt, authData, clientHash, parsed); err != nil {
		return PasskeyCredential{}, err
	}
	now := m.cfg.Now().UTC()
	cred := PasskeyCredential{ID: parsed.credentialID, UserID: userID, RelyingPartyID: m.cfg.RPID, PublicKeyCOSE: parsed.cose, Algorithm: parsed.alg, SignCount: parsed.signCount, Transports: append([]string(nil), response.Transports...), BackupEligible: parsed.flags&flagBackupEligible != 0, BackupState: parsed.flags&flagBackupState != 0, AttestationType: fmtName, AAGUID: parsed.aaguid, Name: response.Name, CreatedAt: now}
	if err := m.cfg.Store.CreatePasskey(ctx, cred); err != nil {
		return PasskeyCredential{}, err
	}
	return cred, nil
}

func (m *PasskeyManager) BeginAuthentication(ctx context.Context, userID string) (PasskeyAuthenticationOptions, error) {
	challenge, id, expires, err := m.createChallenge(ctx, "webauthn.get", userID)
	if err != nil {
		return PasskeyAuthenticationOptions{}, err
	}
	var allow []string
	if userID != "" {
		creds, err := m.cfg.Store.ListPasskeys(ctx, userID)
		if err != nil {
			return PasskeyAuthenticationOptions{}, err
		}
		for _, c := range creds {
			if c.RevokedAt.IsZero() {
				allow = append(allow, base64.RawURLEncoding.EncodeToString(c.ID))
			}
		}
	}
	verification := "preferred"
	if m.cfg.RequireUserVerification {
		verification = "required"
	}
	return PasskeyAuthenticationOptions{ChallengeID: id, Challenge: challenge, RPID: m.cfg.RPID, TimeoutMS: expires.Sub(m.cfg.Now()).Milliseconds(), AllowCredentialIDs: allow, UserVerification: verification}, nil
}

func (m *PasskeyManager) FinishAuthentication(ctx context.Context, response PasskeyAuthenticationResponse) (ExternalIdentity, error) {
	credentialID, err := base64.RawURLEncoding.DecodeString(response.CredentialID)
	if err != nil || len(credentialID) == 0 || len(credentialID) > 1024 {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	cred, err := m.cfg.Store.GetPasskey(ctx, credentialID)
	if err != nil || !cred.RevokedAt.IsZero() || cred.RelyingPartyID != m.cfg.RPID {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	challenge, _, clientHash, err := m.verifyClientData(ctx, response.ChallengeID, response.ClientDataJSON, "webauthn.get", cred.UserID)
	if err != nil {
		return ExternalIdentity{}, err
	}
	_ = challenge
	authData, err := base64.RawURLEncoding.DecodeString(response.AuthenticatorData)
	if err != nil {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	sig, err := base64.RawURLEncoding.DecodeString(response.Signature)
	if err != nil || len(sig) > 8192 {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	parsed, err := parseAssertionAuthData(authData, m.cfg.RPID, m.cfg.RequireUserVerification)
	if err != nil {
		return ExternalIdentity{}, err
	}
	signed := make([]byte, 0, len(authData)+len(clientHash))
	signed = append(signed, authData...)
	signed = append(signed, clientHash...)
	if err := verifyCOSESignature(cred.PublicKeyCOSE, cred.Algorithm, signed, sig); err != nil {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	if cred.SignCount > 0 && parsed.signCount > 0 && parsed.signCount <= cred.SignCount {
		return ExternalIdentity{}, ErrReplay
	}
	if err := m.cfg.Store.UpdatePasskeyCounter(ctx, cred.ID, parsed.signCount, m.cfg.Now().UTC()); err != nil {
		return ExternalIdentity{}, err
	}
	user, err := m.cfg.Store.GetUser(ctx, cred.UserID)
	if err != nil || user.Status != UserActive {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	return ExternalIdentity{ID: m.cfg.ID + ":" + user.ID, UserID: user.ID, ProviderID: m.cfg.ID, Issuer: "webauthn:" + m.cfg.RPID, ProviderSubject: user.ID, Email: user.Email, EmailVerified: user.EmailVerified, DisplayName: user.DisplayName, AuthenticatedAt: m.cfg.Now().UTC(), Methods: MethodPasskey, Assurance: AAL2, PhishingResistant: true}, nil
}

func (m *PasskeyManager) createChallenge(ctx context.Context, kind, userID string) (string, string, time.Time, error) {
	challenge, err := RandomToken(32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	id, err := RandomToken(24)
	if err != nil {
		return "", "", time.Time{}, err
	}
	now := m.cfg.Now().UTC()
	expires := now.Add(m.cfg.ChallengeTTL)
	payload, _ := json.Marshal(passkeyChallenge{Challenge: challenge, UserID: userID, Type: kind})
	if err := m.cfg.Store.CreateChallenge(ctx, Challenge{ID: id, Type: kind, ProviderID: m.cfg.ID, UserID: userID, Payload: payload, MaxAttempts: 3, CreatedAt: now, ExpiresAt: expires}); err != nil {
		return "", "", time.Time{}, err
	}
	return challenge, id, expires, nil
}
func (m *PasskeyManager) verifyClientData(ctx context.Context, challengeID, encoded, expectedType, userID string) (passkeyChallenge, webauthnClientData, []byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 || len(raw) > 65536 {
		return passkeyChallenge{}, webauthnClientData{}, nil, ErrInvalidCredential
	}
	var client webauthnClientData
	if json.Unmarshal(raw, &client) != nil || client.Type != expectedType || client.CrossOrigin || !m.validOrigin(client.Origin) {
		return passkeyChallenge{}, webauthnClientData{}, nil, ErrInvalidCredential
	}
	record, err := m.cfg.Store.GetChallenge(ctx, challengeID)
	if err != nil || record.ProviderID != m.cfg.ID || record.Type != expectedType {
		return passkeyChallenge{}, webauthnClientData{}, nil, ErrInvalidCredential
	}
	var challenge passkeyChallenge
	if json.Unmarshal(record.Payload, &challenge) != nil || challenge.Challenge != client.Challenge || challenge.Type != expectedType || (userID != "" && challenge.UserID != userID) {
		return passkeyChallenge{}, webauthnClientData{}, nil, ErrInvalidCredential
	}
	if _, err := m.cfg.Store.ConsumeChallenge(ctx, challengeID, nil, m.cfg.Now().UTC()); err != nil {
		return passkeyChallenge{}, webauthnClientData{}, nil, err
	}
	hash := sha256.Sum256(raw)
	return challenge, client, hash[:], nil
}
func (m *PasskeyManager) validOrigin(origin string) bool {
	for _, v := range m.cfg.Origins {
		if origin == v {
			return true
		}
	}
	return false
}

type registrationAuthData struct {
	flags                      byte
	signCount                  uint32
	aaguid, credentialID, cose []byte
	alg                        int
}

func parseRegistrationAuthData(b []byte, rpID string, requireUV bool) (registrationAuthData, error) {
	if len(b) < 55 {
		return registrationAuthData{}, ErrInvalidCredential
	}
	want := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(want[:], b[:32]) {
		return registrationAuthData{}, ErrInvalidCredential
	}
	flags := b[32]
	if flags&flagUserPresent == 0 || requireUV && flags&flagUserVerified == 0 || flags&flagAttestedData == 0 {
		return registrationAuthData{}, ErrInvalidCredential
	}
	count := binary.BigEndian.Uint32(b[33:37])
	aaguid := append([]byte(nil), b[37:53]...)
	idLen := int(binary.BigEndian.Uint16(b[53:55]))
	if idLen == 0 || 55+idLen >= len(b) {
		return registrationAuthData{}, ErrInvalidCredential
	}
	id := append([]byte(nil), b[55:55+idLen]...)
	cose := append([]byte(nil), b[55+idLen:]...)
	alg, err := coseAlgorithm(cose)
	if err != nil {
		return registrationAuthData{}, err
	}
	return registrationAuthData{flags: flags, signCount: count, aaguid: aaguid, credentialID: id, cose: cose, alg: alg}, nil
}

type assertionAuthData struct {
	flags     byte
	signCount uint32
}

func parseAssertionAuthData(b []byte, rpID string, requireUV bool) (assertionAuthData, error) {
	if len(b) < 37 {
		return assertionAuthData{}, ErrInvalidCredential
	}
	want := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(want[:], b[:32]) {
		return assertionAuthData{}, ErrInvalidCredential
	}
	flags := b[32]
	if flags&flagUserPresent == 0 || requireUV && flags&flagUserVerified == 0 {
		return assertionAuthData{}, ErrInvalidCredential
	}
	return assertionAuthData{flags: flags, signCount: binary.BigEndian.Uint32(b[33:37])}, nil
}

func (m *PasskeyManager) verifyAttestation(format string, stmt map[any]any, authData, clientHash []byte, parsed registrationAuthData) error {
	signed := append(append([]byte(nil), authData...), clientHash...)
	switch format {
	case "none":
		if len(stmt) != 0 {
			return ErrInvalidCredential
		}
		return nil
	case "packed":
		alg64, ok := cborNumber(stmt["alg"])
		if !ok || int(alg64) != parsed.alg {
			return ErrInvalidCredential
		}
		sig, ok := stmt["sig"].([]byte)
		if !ok {
			return ErrInvalidCredential
		}
		if chain, ok := stmt["x5c"].([]any); ok && len(chain) > 0 {
			if m.cfg.AttestationRoots == nil {
				return ErrInvalidCredential
			}
			leafDER, ok := chain[0].([]byte)
			if !ok {
				return ErrInvalidCredential
			}
			leaf, err := x509.ParseCertificate(leafDER)
			if err != nil || leaf.IsCA {
				return ErrInvalidCredential
			}
			pool := x509.NewCertPool()
			for _, v := range chain[1:] {
				der, ok := v.([]byte)
				if !ok {
					return ErrInvalidCredential
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return ErrInvalidCredential
				}
				pool.AddCert(cert)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: m.cfg.AttestationRoots, Intermediates: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
				return ErrInvalidCredential
			}
			return verifyRawPublicKey(leaf.PublicKey, int(alg64), signed, sig)
		}
		return verifyCOSESignature(parsed.cose, parsed.alg, signed, sig)
	default:
		return ErrNotSupported
	}
}

func cborNumber(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case uint64:
		if x <= uint64(^uint64(0)>>1) {
			return int64(x), true
		}
	}
	return 0, false
}

func coseAlgorithm(cose []byte) (int, error) {
	v, err := decodeCBOR(cose)
	if err != nil {
		return 0, err
	}
	m, ok := cborMap(v)
	if !ok {
		return 0, ErrInvalidCredential
	}
	alg, ok := cborInt(m, 3)
	if !ok {
		return 0, ErrInvalidCredential
	}
	return int(alg), nil
}
func verifyCOSESignature(cose []byte, alg int, message, sig []byte) error {
	v, err := decodeCBOR(cose)
	if err != nil {
		return err
	}
	m, ok := cborMap(v)
	if !ok {
		return ErrInvalidCredential
	}
	kty, _ := cborInt(m, 1)
	switch kty {
	case 2:
		x, ok1 := cborBytes(m, -2)
		y, ok2 := cborBytes(m, -3)
		crv, _ := cborInt(m, -1)
		if !ok1 || !ok2 || crv != 1 {
			return ErrInvalidCredential
		}
		key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		return verifyRawPublicKey(key, alg, message, sig)
	case 1:
		x, ok := cborBytes(m, -2)
		crv, _ := cborInt(m, -1)
		if !ok || crv != 6 {
			return ErrInvalidCredential
		}
		return verifyRawPublicKey(ed25519.PublicKey(x), alg, message, sig)
	case 3:
		n, ok1 := cborBytes(m, -1)
		eBytes, ok2 := cborBytes(m, -2)
		if !ok1 || !ok2 || len(eBytes) > 4 {
			return ErrInvalidCredential
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 | int(b)
		}
		return verifyRawPublicKey(&rsa.PublicKey{N: new(big.Int).SetBytes(n), E: e}, alg, message, sig)
	default:
		return ErrInvalidCredential
	}
}
func verifyRawPublicKey(key any, alg int, message, sig []byte) error {
	digest := sha256.Sum256(message)
	switch alg {
	case -7:
		k, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return ErrInvalidCredential
		}
		var esig struct{ R, S *big.Int }
		if _, err := asn1Unmarshal(sig, &esig); err != nil || esig.R == nil || esig.S == nil || !ecdsa.Verify(k, digest[:], esig.R, esig.S) {
			return ErrInvalidCredential
		}
		return nil
	case -8:
		k, ok := key.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(k, message, sig) {
			return ErrInvalidCredential
		}
		return nil
	case -257:
		k, ok := key.(*rsa.PublicKey)
		if !ok || k.N.BitLen() < 2048 {
			return ErrInvalidCredential
		}
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig)
	default:
		return ErrNotSupported
	}
}

// Kept behind a tiny wrapper so the strict DER parser is obvious at call sites.
func asn1Unmarshal(b []byte, v any) ([]byte, error) { return asn1.Unmarshal(b, v) }
func intStrings(values []int) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = strconvI(v)
	}
	return out
}
func strconvI(v int) string { return strconv.Itoa(v) }

var _ = errors.Is
var _ = strings.TrimSpace
