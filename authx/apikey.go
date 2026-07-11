package authx

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	secureapikey "github.com/oarkflow/securetoken/pkg/apikey"
)

type APIKeyConfig struct {
	Pepper        []byte
	PepperVersion string
	Prefix        string
	Environment   secureapikey.Environment
	CacheTTL      time.Duration
	CacheEntries  int
	UsageQueue    int
}

type apiKeyUse struct {
	ID string
	At time.Time
}

type APIKeyManager struct {
	store Store
	cfg   APIKeyConfig
	cache *ShardedCache[APIKey]
	uses  chan apiKeyUse
	stop  chan struct{}
	wg    sync.WaitGroup
	now   func() time.Time
}

func NewAPIKeyManager(store Store, cfg APIKeyConfig) (*APIKeyManager, error) {
	if store == nil || len(cfg.Pepper) < 32 {
		return nil, ErrInvalidInput
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "ak"
	}
	if cfg.Environment == "" {
		cfg.Environment = secureapikey.Live
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = time.Minute
	}
	if cfg.CacheEntries <= 0 {
		cfg.CacheEntries = 65536
	}
	if cfg.UsageQueue <= 0 {
		cfg.UsageQueue = 8192
	}
	m := &APIKeyManager{store: store, cfg: cfg, cache: NewShardedCache[APIKey](128, cfg.CacheEntries), uses: make(chan apiKeyUse, cfg.UsageQueue), stop: make(chan struct{}), now: time.Now}
	m.wg.Add(1)
	go m.usageWorker()
	return m, nil
}

func (m *APIKeyManager) Close() error {
	if m == nil {
		return nil
	}
	select {
	case <-m.stop:
		return nil
	default:
		close(m.stop)
	}
	m.wg.Wait()
	return nil
}

func (m *APIKeyManager) Create(ctx context.Context, record APIKey) (string, APIKey, error) {
	generated, err := secureapikey.Generate(secureapikey.Policy{Prefix: m.cfg.Prefix, Environment: m.cfg.Environment, EntropyBytes: 32, PublicBytes: 10}, m.cfg.Pepper)
	if err != nil {
		return "", APIKey{}, err
	}
	if record.ID == "" {
		record.ID, err = RandomToken(18)
		if err != nil {
			return "", APIKey{}, err
		}
	}
	record.LookupPrefix = generated.LookupPrefix
	record.Hash = generated.Hash
	record.PepperVersion = m.cfg.PepperVersion
	record.Environment = string(m.cfg.Environment)
	if record.CreatedAt.IsZero() {
		record.CreatedAt = m.now().UTC()
	}
	if err := m.store.CreateAPIKey(ctx, record); err != nil {
		return "", APIKey{}, err
	}
	m.cache.Set(record.LookupPrefix, record, m.cfg.CacheTTL, record.CreatedAt)
	return generated.Key, record, nil
}

func (m *APIKeyManager) Authenticate(ctx context.Context, raw, ip, origin string) (Principal, error) {
	if m == nil || len(raw) < 30 || len(raw) > 512 {
		return Principal{}, ErrInvalidCredential
	}
	lookup, secret, _, err := secureapikey.Parse(raw)
	if err != nil || secureapikey.VerifyFormat(raw, m.cfg.Pepper) != nil {
		return Principal{}, ErrInvalidCredential
	}
	now := m.now().UTC()
	record, ok := m.cache.Get(lookup, now)
	if !ok {
		record, err = m.store.GetAPIKeyByPrefix(ctx, lookup)
		if err != nil {
			return Principal{}, ErrInvalidCredential
		}
		m.cache.Set(lookup, record, m.cfg.CacheTTL, now)
	}
	if !record.Active(now) || secureapikey.VerifyHash(secret, record.Hash, m.cfg.Pepper) != nil {
		return Principal{}, ErrInvalidCredential
	}
	if !allowedIP(ip, record.AllowedCIDRs) || !allowedOrigin(origin, record.AllowedOrigins) {
		return Principal{}, ErrAuthorization
	}
	select {
	case m.uses <- apiKeyUse{ID: record.ID, At: now}:
	default:
	}
	return Principal{
		SubjectID:       record.OwnerID,
		TenantID:        record.TenantID,
		APIKeyID:        record.ID,
		ClientID:        record.ID,
		Scopes:          append([]string(nil), record.Scopes...),
		Permissions:     append([]string(nil), record.Permissions...),
		AuthMethod:      MethodAPIKey,
		Assurance:       AAL2,
		AuthenticatedAt: now,
	}, nil
}

func (m *APIKeyManager) Revoke(ctx context.Context, id, lookupPrefix string) error {
	now := m.now().UTC()
	if err := m.store.RevokeAPIKey(ctx, id, now); err != nil {
		return err
	}
	if lookupPrefix == "" {
		m.cache.Clear()
		_, _ = m.store.PublishInvalidation(ctx, Invalidation{Kind: "api_keys", Key: id, CreatedAt: now})
	} else {
		m.cache.Delete(lookupPrefix)
		_, _ = m.store.PublishInvalidation(ctx, Invalidation{Kind: "api_key", Key: lookupPrefix, CreatedAt: now})
	}
	return nil
}

// Invalidate evicts API-key cache entries after a cross-node invalidation.
func (m *APIKeyManager) Invalidate(event Invalidation) {
	if m == nil {
		return
	}
	switch event.Kind {
	case "api_key":
		m.cache.Delete(event.Key)
	case "api_keys":
		m.cache.Clear()
	}
}

func (m *APIKeyManager) usageWorker() {
	defer m.wg.Done()
	for {
		select {
		case u := <-m.uses:
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = m.store.MarkAPIKeyUsed(ctx, u.ID, u.At)
			cancel()
		case <-m.stop:
			return
		}
	}
}

func allowedIP(ip string, cidrs []string) bool {
	if len(cidrs) == 0 {
		return true
	}
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	for _, value := range cidrs {
		prefix, err := netip.ParsePrefix(value)
		if err == nil && prefix.Contains(a) {
			return true
		}
	}
	return false
}

func allowedOrigin(origin string, origins []string) bool {
	if len(origins) == 0 {
		return true
	}
	for _, v := range origins {
		if strings.EqualFold(strings.TrimSpace(origin), strings.TrimSpace(v)) {
			return true
		}
	}
	return false
}

var _ = errors.Is
