package mailer

import (
	"context"
	"sync"
	"time"

	"github.com/oarkflow/authx/authx"
)

// DevelopmentMailbox captures messages in memory for the local frontend. It is
// deliberately bounded and must never be enabled in production.
type DevelopmentMailbox struct {
	mu       sync.RWMutex
	messages []DevelopmentMessage
	limit    int
}

type DevelopmentMessage struct {
	ID        uint64            `json:"id"`
	To        string            `json:"to"`
	Subject   string            `json:"subject"`
	Text      string            `json:"text"`
	HTML      string            `json:"html,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

func NewDevelopmentMailbox(limit int) *DevelopmentMailbox {
	if limit <= 0 {
		limit = 100
	}
	return &DevelopmentMailbox{limit: limit}
}

func (m *DevelopmentMailbox) Send(_ context.Context, message authx.EmailMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := uint64(1)
	if n := len(m.messages); n > 0 {
		id = m.messages[n-1].ID + 1
	}
	headers := make(map[string]string, len(message.Headers))
	for key, value := range message.Headers {
		headers[key] = value
	}
	m.messages = append(m.messages, DevelopmentMessage{ID: id, To: message.To, Subject: message.Subject, Text: message.Text, HTML: message.HTML, Headers: headers, CreatedAt: time.Now().UTC()})
	if len(m.messages) > m.limit {
		copy(m.messages, m.messages[len(m.messages)-m.limit:])
		m.messages = m.messages[:m.limit]
	}
	return nil
}

func (m *DevelopmentMailbox) List(after uint64) []DevelopmentMessage {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]DevelopmentMessage, 0, len(m.messages))
	for _, message := range m.messages {
		if message.ID <= after {
			continue
		}
		copyMessage := message
		copyMessage.Headers = make(map[string]string, len(message.Headers))
		for key, value := range message.Headers {
			copyMessage.Headers[key] = value
		}
		out = append(out, copyMessage)
	}
	return out
}

func (m *DevelopmentMailbox) Clear() {
	m.mu.Lock()
	m.messages = nil
	m.mu.Unlock()
}
