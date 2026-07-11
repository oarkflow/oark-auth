package authx

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestAuditChain(t *testing.T) {
	s := NewMemoryStore()
	a, err := s.AppendAudit(context.Background(), AuditEvent{ID: "a", At: time.Unix(1, 0), Type: "login", Decision: "allow"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.AppendAudit(context.Background(), AuditEvent{ID: "b", At: time.Unix(2, 0), Type: "logout", Decision: "allow"})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.EventHash) != 32 || !bytes.Equal(b.PreviousHash, a.EventHash) {
		t.Fatal("audit chain not linked")
	}
	want := ComputeAuditHash(b.PreviousHash, b)
	if !bytes.Equal(want, b.EventHash) {
		t.Fatal("audit hash mismatch")
	}
	if err := VerifyAuditChain([]AuditEvent{a, b}); err != nil {
		t.Fatal(err)
	}
	tampered := []AuditEvent{a, b}
	tampered[1].Reason = "changed"
	if err := VerifyAuditChain(tampered); err == nil {
		t.Fatal("tampered audit stream was accepted")
	}
}
