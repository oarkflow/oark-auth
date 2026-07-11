package authx

import (
	"context"
	"fmt"
	"strconv"
	"time"
)

type EmailMessage struct {
	To      string
	Subject string
	Text    string
	HTML    string
	Headers map[string]string
}

type EmailSender interface {
	Send(context.Context, EmailMessage) error
}

type EmailOTPConfig struct {
	ID          string
	Store       Store
	Sender      EmailSender
	HashPepper  []byte
	CodeDigits  int
	TTL         time.Duration
	MaxAttempts int
	Subject     string
	Message     func(code string, expires time.Time) (text, html string)
	Now         func() time.Time
}

type EmailOTPProvider struct{ cfg EmailOTPConfig }

func NewEmailOTPProvider(cfg EmailOTPConfig) (*EmailOTPProvider, error) {
	if cfg.ID == "" {
		cfg.ID = "email_otp"
	}
	if cfg.Store == nil || cfg.Sender == nil || len(cfg.HashPepper) < 32 {
		return nil, ErrInvalidInput
	}
	if cfg.CodeDigits == 0 {
		cfg.CodeDigits = 6
	}
	if cfg.CodeDigits < 6 || cfg.CodeDigits > 10 {
		return nil, ErrInvalidInput
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 10 * time.Minute
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	if cfg.Subject == "" {
		cfg.Subject = "Your sign-in code"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Message == nil {
		cfg.Message = func(code string, expires time.Time) (string, string) {
			return fmt.Sprintf("Your sign-in code is %s. It expires at %s.", code, expires.Format(time.RFC3339)), ""
		}
	}
	return &EmailOTPProvider{cfg: cfg}, nil
}
func (p *EmailOTPProvider) ID() string         { return p.cfg.ID }
func (p *EmailOTPProvider) Kind() ProviderKind { return ProviderEmailOTP }
func (p *EmailOTPProvider) Capabilities() Capability {
	return CanStartInteractive | CanVerifyCredential
}

func (p *EmailOTPProvider) Start(ctx context.Context, tenantID, email, ip, userAgent string) (string, time.Time, error) {
	canonical, err := CanonicalEmail(email)
	if err != nil {
		return "", time.Time{}, ErrInvalidInput
	}
	now := p.cfg.Now().UTC()
	expires := now.Add(p.cfg.TTL)
	challengeID, err := RandomToken(24)
	if err != nil {
		return "", time.Time{}, err
	}
	code, err := numericCode(p.cfg.CodeDigits)
	if err != nil {
		return "", time.Time{}, err
	}
	user, userErr := p.cfg.Store.GetUserByEmail(ctx, canonical)
	userID := ""
	active := false
	if userErr == nil && user.Status == UserActive {
		if m, e := p.cfg.Store.GetMembership(ctx, user.ID, tenantID); e == nil && m.Status == UserActive {
			userID = user.ID
			active = true
		}
	}
	hash := KeyedHash(p.cfg.HashPepper, "authx.email.otp.v1", []byte(challengeID), []byte(code))
	if err := p.cfg.Store.CreateChallenge(ctx, Challenge{ID: challengeID, Type: "email_otp", ProviderID: p.cfg.ID, UserID: userID, TenantID: tenantID, LookupHash: KeyedHash(p.cfg.HashPepper, "authx.email.lookup.v1", []byte(canonical)), SecretHash: hash, MaxAttempts: p.cfg.MaxAttempts, CreatedAt: now, ExpiresAt: expires}); err != nil {
		return "", time.Time{}, err
	}
	if active {
		text, html := p.cfg.Message(code, expires)
		if err := p.cfg.Sender.Send(ctx, EmailMessage{To: user.Email, Subject: p.cfg.Subject, Text: text, HTML: html}); err != nil {
			return "", time.Time{}, err
		}
	}
	return challengeID, expires, nil
}
func (p *EmailOTPProvider) VerifyCredential(ctx context.Context, req CredentialRequest) (ExternalIdentity, error) {
	if req.Identifier == "" || len(req.Secret) == 0 {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	now := req.Now
	if now.IsZero() {
		now = p.cfg.Now()
	}
	hash := KeyedHash(p.cfg.HashPepper, "authx.email.otp.v1", []byte(req.Identifier), req.Secret)
	challenge, err := p.cfg.Store.ConsumeChallenge(ctx, req.Identifier, hash, now.UTC())
	if err != nil {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	if challenge.Type != "email_otp" || challenge.ProviderID != p.cfg.ID || challenge.TenantID != req.TenantID || challenge.UserID == "" {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	user, err := p.cfg.Store.GetUser(ctx, challenge.UserID)
	if err != nil || user.Status != UserActive {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	if !user.EmailVerified {
		user.EmailVerified = true
		user.UpdatedAt = now.UTC()
		if err := p.cfg.Store.UpdateUser(ctx, user); err != nil {
			return ExternalIdentity{}, err
		}
	}
	return ExternalIdentity{ID: p.cfg.ID + ":" + user.ID, UserID: user.ID, ProviderID: p.cfg.ID, Issuer: "local", ProviderSubject: user.ID, Email: user.Email, EmailVerified: user.EmailVerified, DisplayName: user.DisplayName, AuthenticatedAt: now.UTC(), Methods: MethodEmailOTP, Assurance: AAL1}, nil
}

func numericCode(digits int) (string, error) {
	max := uint64(1)
	for i := 0; i < digits; i++ {
		max *= 10
	}
	maxUint := ^uint64(0)
	limit := maxUint - (maxUint % max)
	for {
		b, err := RandomBytes(8)
		if err != nil {
			return "", err
		}
		var n uint64
		for _, v := range b {
			n = n<<8 | uint64(v)
		}
		if n < limit {
			return fmt.Sprintf("%0"+strconv.Itoa(digits)+"d", n%max), nil
		}
	}
}

type MagicLinkConfig struct {
	ID         string
	Store      Store
	Sender     EmailSender
	HashPepper []byte
	BaseURL    string
	TTL        time.Duration
	Subject    string
	Now        func() time.Time
}
type MagicLinkProvider struct{ cfg MagicLinkConfig }

func NewMagicLinkProvider(cfg MagicLinkConfig) (*MagicLinkProvider, error) {
	if cfg.ID == "" {
		cfg.ID = "magic_link"
	}
	if cfg.Store == nil || cfg.Sender == nil || len(cfg.HashPepper) < 32 || cfg.BaseURL == "" {
		return nil, ErrInvalidInput
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 15 * time.Minute
	}
	if cfg.Subject == "" {
		cfg.Subject = "Your secure sign-in link"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &MagicLinkProvider{cfg: cfg}, nil
}
func (p *MagicLinkProvider) ID() string         { return p.cfg.ID }
func (p *MagicLinkProvider) Kind() ProviderKind { return ProviderMagic }
func (p *MagicLinkProvider) Capabilities() Capability {
	return CanStartInteractive | CanVerifyCredential
}
func (p *MagicLinkProvider) Start(ctx context.Context, tenantID, email, returnTo string) (string, time.Time, error) {
	canonical, err := CanonicalEmail(email)
	if err != nil {
		return "", time.Time{}, ErrInvalidInput
	}
	id, err := RandomToken(24)
	if err != nil {
		return "", time.Time{}, err
	}
	secret, err := RandomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	now := p.cfg.Now().UTC()
	expires := now.Add(p.cfg.TTL)
	user, userErr := p.cfg.Store.GetUserByEmail(ctx, canonical)
	uid := ""
	active := false
	if userErr == nil && user.Status == UserActive {
		if m, e := p.cfg.Store.GetMembership(ctx, user.ID, tenantID); e == nil && m.Status == UserActive {
			uid = user.ID
			active = true
		}
	}
	payload := []byte(returnTo)
	hash := KeyedHash(p.cfg.HashPepper, "authx.magic.v1", []byte(id), []byte(secret))
	if err := p.cfg.Store.CreateChallenge(ctx, Challenge{ID: id, Type: "magic_link", ProviderID: p.cfg.ID, UserID: uid, TenantID: tenantID, SecretHash: hash, Payload: payload, MaxAttempts: 1, CreatedAt: now, ExpiresAt: expires}); err != nil {
		return "", time.Time{}, err
	}
	if active {
		link := p.cfg.BaseURL + "?challenge=" + id + "&token=" + secret
		body := "Use this one-time sign-in link: " + link + "\nIt expires at " + expires.Format(time.RFC3339)
		if err := p.cfg.Sender.Send(ctx, EmailMessage{To: user.Email, Subject: p.cfg.Subject, Text: body}); err != nil {
			return "", time.Time{}, err
		}
	}
	return id, expires, nil
}
func (p *MagicLinkProvider) VerifyCredential(ctx context.Context, req CredentialRequest) (ExternalIdentity, error) {
	now := req.Now
	if now.IsZero() {
		now = p.cfg.Now()
	}
	hash := KeyedHash(p.cfg.HashPepper, "authx.magic.v1", []byte(req.Identifier), req.Secret)
	c, err := p.cfg.Store.ConsumeChallenge(ctx, req.Identifier, hash, now.UTC())
	if err != nil || c.Type != "magic_link" || c.ProviderID != p.cfg.ID || c.TenantID != req.TenantID || c.UserID == "" {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	u, err := p.cfg.Store.GetUser(ctx, c.UserID)
	if err != nil || u.Status != UserActive {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	if !u.EmailVerified {
		u.EmailVerified = true
		u.UpdatedAt = now.UTC()
		if err := p.cfg.Store.UpdateUser(ctx, u); err != nil {
			return ExternalIdentity{}, err
		}
	}
	return ExternalIdentity{ID: p.cfg.ID + ":" + u.ID, UserID: u.ID, ProviderID: p.cfg.ID, Issuer: "local", ProviderSubject: u.ID, Email: u.Email, EmailVerified: u.EmailVerified, DisplayName: u.DisplayName, AuthenticatedAt: now.UTC(), Methods: MethodMagicLink, Assurance: AAL1}, nil
}
