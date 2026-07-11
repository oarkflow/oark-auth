package sqlstore

import (
	"context"
	"database/sql"
	"time"

	"github.com/oarkflow/authx/authx"
	"github.com/oarkflow/squealx"
)

func (s *SQLStore) AppendAudit(ctx context.Context, event authx.AuditEvent) (authx.AuditEvent, error) {
	tx, err := s.db.BeginTxx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return authx.AuditEvent{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var row struct {
		Sequence  uint64 `db:"sequence"`
		EventHash []byte `db:"event_hash"`
	}
	query := `SELECT sequence,event_hash FROM auth_audit_chain WHERE id=1`
	if s.driver == "postgres" || s.driver == "mysql" {
		query += ` FOR UPDATE`
	}
	if err := tx.GetContext(ctx, &row, query); err != nil {
		return authx.AuditEvent{}, err
	}
	event.Sequence = row.Sequence + 1
	event.PreviousHash = append([]byte(nil), row.EventHash...)
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	event.EventHash = authx.ComputeAuditHash(event.PreviousHash, event)
	insert := squealx.Rebind(squealx.BindType(s.db.DriverName()), `INSERT INTO auth_audit_events (sequence,id,at,tenant_id,actor_id,subject_id,session_id,request_id,type,action,resource,decision,reason,ip,user_agent,policy,details_json,previous_hash,event_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if _, err := tx.ExecContext(ctx, insert, event.Sequence, event.ID, event.At, event.TenantID, event.ActorID, event.SubjectID, event.SessionID, event.RequestID, event.Type, event.Action, event.Resource, event.Decision, event.Reason, event.IP, event.UserAgent, event.Policy, event.DetailsJSON, event.PreviousHash, event.EventHash); err != nil {
		return authx.AuditEvent{}, err
	}
	update := squealx.Rebind(squealx.BindType(s.db.DriverName()), `UPDATE auth_audit_chain SET sequence=?,event_hash=? WHERE id=1 AND sequence=?`)
	result, err := tx.ExecContext(ctx, update, event.Sequence, event.EventHash, row.Sequence)
	if err != nil {
		return authx.AuditEvent{}, err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return authx.AuditEvent{}, authx.ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return authx.AuditEvent{}, err
	}
	return event, nil
}

func (s *SQLStore) PublishInvalidation(ctx context.Context, v authx.Invalidation) (authx.Invalidation, error) {
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	query := `INSERT INTO auth_invalidations (kind,key,created_at) VALUES (?,?,?)`
	if s.driver == "mysql" {
		query = "INSERT INTO auth_invalidations (kind,`key`,created_at) VALUES (?,?,?)"
	}
	result, err := s.q.ExecContext(ctx, s.bind(query), v.Kind, v.Key, v.CreatedAt)
	if err != nil {
		return authx.Invalidation{}, err
	}
	id, err := result.LastInsertId()
	if err == nil {
		v.Sequence = uint64(id)
		return v, nil
	}
	if s.driver == "postgres" {
		if err := s.q.GetContext(ctx, &v.Sequence, s.bind(`SELECT sequence FROM auth_invalidations WHERE kind=? AND key=? AND created_at=? ORDER BY sequence DESC LIMIT 1`), v.Kind, v.Key, v.CreatedAt); err != nil {
			return authx.Invalidation{}, err
		}
	}
	return v, nil
}
func (s *SQLStore) ListInvalidations(ctx context.Context, after uint64, limit int) ([]authx.Invalidation, error) {
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	query := `SELECT sequence,kind,key,created_at FROM auth_invalidations WHERE sequence>? ORDER BY sequence LIMIT ?`
	if s.driver == "mysql" {
		query = "SELECT sequence,kind,`key`,created_at FROM auth_invalidations WHERE sequence>? ORDER BY sequence LIMIT ?"
	}
	var rows []struct {
		Sequence  uint64    `db:"sequence"`
		Kind      string    `db:"kind"`
		Key       string    `db:"key"`
		CreatedAt time.Time `db:"created_at"`
	}
	if err := s.q.SelectContext(ctx, &rows, s.bind(query), after, limit); err != nil {
		return nil, err
	}
	out := make([]authx.Invalidation, len(rows))
	for i, r := range rows {
		out[i] = authx.Invalidation{Sequence: r.Sequence, Kind: r.Kind, Key: r.Key, CreatedAt: r.CreatedAt}
	}
	return out, nil
}

// ListAudit returns the complete globally ordered audit stream after sequence.
func (s *SQLStore) ListAudit(ctx context.Context, after uint64, limit int) ([]authx.AuditEvent, error) {
	if limit <= 0 || limit > 1_000_000 {
		limit = 10_000
	}
	var rows []struct {
		Sequence     uint64    `db:"sequence"`
		ID           string    `db:"id"`
		At           time.Time `db:"at"`
		TenantID     string    `db:"tenant_id"`
		ActorID      string    `db:"actor_id"`
		SubjectID    string    `db:"subject_id"`
		SessionID    string    `db:"session_id"`
		RequestID    string    `db:"request_id"`
		Type         string    `db:"type"`
		Action       string    `db:"action"`
		Resource     string    `db:"resource"`
		Decision     string    `db:"decision"`
		Reason       string    `db:"reason"`
		IP           string    `db:"ip"`
		UserAgent    string    `db:"user_agent"`
		Policy       string    `db:"policy"`
		DetailsJSON  []byte    `db:"details_json"`
		PreviousHash []byte    `db:"previous_hash"`
		EventHash    []byte    `db:"event_hash"`
	}
	query := `SELECT sequence,id,at,COALESCE(tenant_id,'') AS tenant_id,COALESCE(actor_id,'') AS actor_id,COALESCE(subject_id,'') AS subject_id,COALESCE(session_id,'') AS session_id,COALESCE(request_id,'') AS request_id,type,COALESCE(action,'') AS action,COALESCE(resource,'') AS resource,COALESCE(decision,'') AS decision,COALESCE(reason,'') AS reason,COALESCE(ip,'') AS ip,COALESCE(user_agent,'') AS user_agent,COALESCE(policy,'') AS policy,details_json,previous_hash,event_hash FROM auth_audit_events WHERE sequence>? ORDER BY sequence LIMIT ?`
	if err := s.q.SelectContext(ctx, &rows, s.bind(query), after, limit); err != nil {
		return nil, err
	}
	out := make([]authx.AuditEvent, len(rows))
	for i, r := range rows {
		out[i] = authx.AuditEvent{ID: r.ID, Sequence: r.Sequence, At: r.At, TenantID: r.TenantID, ActorID: r.ActorID, SubjectID: r.SubjectID, SessionID: r.SessionID, RequestID: r.RequestID, Type: r.Type, Action: r.Action, Resource: r.Resource, Decision: r.Decision, Reason: r.Reason, IP: r.IP, UserAgent: r.UserAgent, Policy: r.Policy, DetailsJSON: append([]byte(nil), r.DetailsJSON...), PreviousHash: append([]byte(nil), r.PreviousHash...), EventHash: append([]byte(nil), r.EventHash...)}
	}
	return out, nil
}
