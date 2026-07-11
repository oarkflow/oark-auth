package authx

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

type CertificateIdentityMapper func(*x509.Certificate) (subject, email, displayName string, err error)
type CertificateRevocationChecker interface {
	Revoked(context.Context, *x509.Certificate) (bool, error)
}

type MTLSConfig struct {
	ID                        string
	Roots                     *x509.CertPool
	Intermediates             *x509.CertPool
	AllowedDNSNames           []string
	AllowedSPIFFETrustDomains []string
	Mapper                    CertificateIdentityMapper
	Revocation                CertificateRevocationChecker
	CacheTTL                  time.Duration
	Now                       func() time.Time
}
type MTLSProvider struct {
	cfg   MTLSConfig
	cache *ShardedCache[ExternalIdentity]
}

func NewMTLSProvider(cfg MTLSConfig) (*MTLSProvider, error) {
	if cfg.ID == "" {
		cfg.ID = "mtls"
	}
	if cfg.Roots == nil {
		return nil, ErrInvalidInput
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 30 * time.Second
	}
	if cfg.Mapper == nil {
		cfg.Mapper = defaultCertificateMapper
	}
	return &MTLSProvider{cfg: cfg, cache: NewShardedCache[ExternalIdentity](64, 16384)}, nil
}
func (p *MTLSProvider) ID() string               { return p.cfg.ID }
func (p *MTLSProvider) Kind() ProviderKind       { return ProviderMTLS }
func (p *MTLSProvider) Capabilities() Capability { return CanVerifyCredential | CanLinkIdentity }
func (p *MTLSProvider) VerifyCertificate(ctx context.Context, chain []*x509.Certificate) (ExternalIdentity, error) {
	if len(chain) == 0 || chain[0] == nil {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	leaf := chain[0]
	fingerprint := sha256.Sum256(leaf.Raw)
	key := hex.EncodeToString(fingerprint[:])
	now := p.cfg.Now().UTC()
	if cached, ok := p.cache.Get(key, now); ok {
		return cached, nil
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	if p.cfg.Intermediates != nil {
		intermediates = p.cfg.Intermediates
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: p.cfg.Roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil || len(chains) == 0 {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	if err := p.validateNames(leaf); err != nil {
		return ExternalIdentity{}, err
	}
	if p.cfg.Revocation != nil {
		revoked, err := p.cfg.Revocation.Revoked(ctx, leaf)
		if err != nil {
			return ExternalIdentity{}, err
		}
		if revoked {
			return ExternalIdentity{}, ErrInvalidCredential
		}
	}
	subject, email, name, err := p.cfg.Mapper(leaf)
	if err != nil || subject == "" {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	identity := ExternalIdentity{ProviderID: p.cfg.ID, Issuer: chains[0][len(chains[0])-1].Subject.String(), ProviderSubject: subject, Email: email, EmailVerified: email != "", DisplayName: name, AuthenticatedAt: now, Methods: MethodMTLS, Assurance: AAL3, PhishingResistant: true}
	p.cache.Set(key, identity, p.cfg.CacheTTL, now)
	return identity, nil
}
func (p *MTLSProvider) validateNames(cert *x509.Certificate) error {
	if len(p.cfg.AllowedDNSNames) == 0 && len(p.cfg.AllowedSPIFFETrustDomains) == 0 {
		return nil
	}
	for _, dns := range cert.DNSNames {
		for _, allowed := range p.cfg.AllowedDNSNames {
			if strings.EqualFold(dns, allowed) {
				return nil
			}
		}
	}
	for _, uri := range cert.URIs {
		if uri.Scheme != "spiffe" {
			continue
		}
		for _, domain := range p.cfg.AllowedSPIFFETrustDomains {
			if strings.EqualFold(uri.Host, domain) {
				return nil
			}
		}
	}
	return ErrAuthorization
}
func defaultCertificateMapper(cert *x509.Certificate) (string, string, string, error) {
	for _, uri := range cert.URIs {
		if uri.Scheme == "spiffe" && uri.Host != "" && uri.Path != "" {
			return uri.String(), first(cert.EmailAddresses), cert.Subject.CommonName, nil
		}
	}
	if len(cert.DNSNames) > 0 {
		return cert.DNSNames[0], first(cert.EmailAddresses), cert.Subject.CommonName, nil
	}
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName, first(cert.EmailAddresses), cert.Subject.CommonName, nil
	}
	return "", "", "", errors.New("certificate has no stable identity")
}
func first(v []string) string {
	if len(v) > 0 {
		return v[0]
	}
	return ""
}
