package sqlstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/oarkflow/authx/authx"
	"github.com/oarkflow/squealx"
	"github.com/oarkflow/squealx/drivers/mysql"
	"github.com/oarkflow/squealx/drivers/postgres"
	"github.com/oarkflow/squealx/drivers/sqlite"
)

type Config struct {
	Driver          string
	DSN             string
	ID              string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
	Migrate         bool
}

type queryer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	GetContext(context.Context, any, string, ...any) error
	SelectContext(context.Context, any, string, ...any) error
}

type SQLStore struct {
	db     *squealx.DB
	q      queryer
	driver string
}

func Open(ctx context.Context, cfg Config) (*SQLStore, error) {
	if cfg.Driver == "" || cfg.DSN == "" {
		return nil, authx.ErrInvalidInput
	}
	if cfg.ID == "" {
		cfg.ID = "auth-primary"
	}
	var db *squealx.DB
	var err error
	switch strings.ToLower(cfg.Driver) {
	case "sqlite", "sqlite3":
		db, err = sqlite.Open(cfg.DSN, cfg.ID)
	case "mysql":
		db, err = mysql.Open(cfg.DSN, cfg.ID)
	case "postgres", "postgresql", "pgx":
		db, err = postgres.Open(cfg.DSN, cfg.ID)
	default:
		return nil, fmt.Errorf("authx sqlstore: unsupported driver %q", cfg.Driver)
	}
	if err != nil {
		return nil, err
	}
	if cfg.MaxOpenConns > 0 {
		db.SetMaxOpenConns(cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns > 0 {
		db.SetMaxIdleConns(cfg.MaxIdleConns)
	}
	if cfg.ConnMaxLifetime > 0 {
		db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	}
	if cfg.ConnMaxIdleTime > 0 {
		db.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)
	}
	store := New(db)
	if cfg.Migrate {
		if err := store.Migrate(ctx); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return store, nil
}

func New(db *squealx.DB) *SQLStore {
	if db == nil {
		return nil
	}
	return &SQLStore{db: db, q: db, driver: normalizeDriver(db.DriverName())}
}

func (s *SQLStore) DB() *squealx.DB { return s.db }
func (s *SQLStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SQLStore) bind(query string) string {
	return squealx.Rebind(squealx.BindType(s.db.DriverName()), query)
}

func (s *SQLStore) WithinTx(ctx context.Context, fn func(authx.Store) error) error {
	if s == nil || s.db == nil || fn == nil {
		return authx.ErrInvalidInput
	}
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	child := &SQLStore{db: s.db, q: tx, driver: s.driver}
	if err := fn(child); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func normalizeDriver(v string) string {
	v = strings.ToLower(v)
	switch {
	case strings.Contains(v, "mysql"):
		return "mysql"
	case strings.Contains(v, "pgx"), strings.Contains(v, "postgres"):
		return "postgres"
	default:
		return "sqlite"
	}
}

func translateNotFound(err error, target error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return target
	}
	return err
}

//go:embed migrations/*/*.sql
var migrationFS embed.FS

func (s *SQLStore) Migrate(ctx context.Context) error {
	path := "migrations/" + s.driver + "/001_auth.sql"
	body, err := migrationFS.ReadFile(path)
	if err != nil {
		return err
	}
	return s.WithinTx(ctx, func(store authx.Store) error {
		child := store.(*SQLStore)
		for _, statement := range splitStatements(string(body)) {
			if _, err := child.q.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("authx migration %s: %w", path, err)
			}
		}
		return nil
	})
}

func splitStatements(script string) []string {
	parts := strings.Split(script, ";")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

var _ authx.Store = (*SQLStore)(nil)
var _ authx.TransactionalStore = (*SQLStore)(nil)
