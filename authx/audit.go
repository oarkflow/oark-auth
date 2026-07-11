package authx

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"
)

type AuditConfig struct {
	QueueSize int
	Workers   int
	Timeout   time.Duration
	OnError   func(error)
}

type AuditLogger struct {
	store   Store
	cfg     AuditConfig
	queue   chan AuditEvent
	stop    chan struct{}
	wg      sync.WaitGroup
	dropped atomic.Uint64
}

func NewAuditLogger(store Store, cfg AuditConfig) (*AuditLogger, error) {
	if store == nil {
		return nil, ErrInvalidInput
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 16384
	}
	if cfg.Workers <= 0 {
		// One writer preserves a deterministic local ordering. SQLStore also
		// serializes the chain transactionally, so several application nodes remain safe.
		cfg.Workers = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	a := &AuditLogger{store: store, cfg: cfg, queue: make(chan AuditEvent, cfg.QueueSize), stop: make(chan struct{})}
	for i := 0; i < cfg.Workers; i++ {
		a.wg.Add(1)
		go a.worker()
	}
	return a, nil
}

func (a *AuditLogger) Emit(event AuditEvent) bool {
	if a == nil {
		return false
	}
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	if event.ID == "" {
		event.ID, _ = RandomToken(18)
	}
	select {
	case a.queue <- event:
		return true
	default:
		a.dropped.Add(1)
		return false
	}
}

func (a *AuditLogger) Append(ctx context.Context, event AuditEvent) (AuditEvent, error) {
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	if event.ID == "" {
		event.ID, _ = RandomToken(18)
	}
	return a.store.AppendAudit(ctx, event)
}

func (a *AuditLogger) Dropped() uint64 { return a.dropped.Load() }

func (a *AuditLogger) Close() error {
	if a == nil {
		return nil
	}
	select {
	case <-a.stop:
		return nil
	default:
		close(a.stop)
	}
	a.wg.Wait()
	return nil
}

func (a *AuditLogger) worker() {
	defer a.wg.Done()
	for {
		select {
		case event := <-a.queue:
			ctx, cancel := context.WithTimeout(context.Background(), a.cfg.Timeout)
			_, err := a.store.AppendAudit(ctx, event)
			cancel()
			if err != nil && a.cfg.OnError != nil {
				a.cfg.OnError(err)
			}
		case <-a.stop:
			for {
				select {
				case event := <-a.queue:
					ctx, cancel := context.WithTimeout(context.Background(), a.cfg.Timeout)
					_, err := a.store.AppendAudit(ctx, event)
					cancel()
					if err != nil && a.cfg.OnError != nil {
						a.cfg.OnError(err)
					}
				default:
					return
				}
			}
		}
	}
}

func ComputeAuditHash(previous []byte, event AuditEvent) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("authx.audit.v1\x00"))
	writeAuditField(h, previous)
	writeAuditField(h, []byte(event.ID))
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], event.Sequence)
	writeAuditField(h, seq[:])
	writeAuditField(h, []byte(event.At.UTC().Format(time.RFC3339Nano)))
	for _, v := range []string{event.TenantID, event.ActorID, event.SubjectID, event.SessionID, event.RequestID, event.Type, event.Action, event.Resource, event.Decision, event.Reason, event.IP, event.UserAgent, event.Policy} {
		writeAuditField(h, []byte(v))
	}
	if len(event.DetailsJSON) > 0 {
		var normalized any
		if json.Unmarshal(event.DetailsJSON, &normalized) == nil {
			if b, err := json.Marshal(normalized); err == nil {
				writeAuditField(h, b)
			} else {
				writeAuditField(h, event.DetailsJSON)
			}
		} else {
			writeAuditField(h, event.DetailsJSON)
		}
	} else {
		writeAuditField(h, nil)
	}
	return h.Sum(nil)
}

type hashWriter interface{ Write([]byte) (int, error) }

func writeAuditField(h hashWriter, b []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(b)))
	_, _ = h.Write(size[:])
	_, _ = h.Write(b)
}

// VerifyAuditChain validates sequence continuity, previous-hash linkage, and the
// deterministic event hash for a complete ordered audit stream.
func VerifyAuditChain(events []AuditEvent) error {
	var previous []byte
	var sequence uint64
	for i, event := range events {
		if i == 0 {
			sequence = event.Sequence
		} else {
			sequence++
			if event.Sequence != sequence {
				return ErrAuditChain
			}
		}
		if !bytes.Equal(event.PreviousHash, previous) {
			return ErrAuditChain
		}
		want := ComputeAuditHash(previous, event)
		if !hmac.Equal(want, event.EventHash) {
			return ErrAuditChain
		}
		previous = append(previous[:0], event.EventHash...)
	}
	return nil
}
