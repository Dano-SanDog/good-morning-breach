package postgres

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// connectionStringKeys are the only parameters a connection string may carry.
// Passwords, password files, services, and TLS key material are excluded.
var connectionStringKeys = []string{
	"host", "port", "dbname", "user", "sslmode", "connect_timeout", "application_name",
}

var forbiddenPasswordEnv = []string{"PGPASSWORD", "PGSERVICE", "PGSERVICEFILE"}

// OpenLocalPool opens a pool to a local PostgreSQL server. The only password
// source it accepts is a protected PostgreSQL password file (.pgpass), which
// pgx reads when no other password is present.
func OpenLocalPool(ctx context.Context, connectionString string) (*pgxpool.Pool, error) {
	config, err := parseLocalConfig(connectionString)
	if err != nil {
		return nil, err
	}
	config.MaxConns = 5

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errors.New("could not configure the local PostgreSQL connection")
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

func parseLocalConfig(connectionString string) (*pgxpool.Config, error) {
	for _, name := range forbiddenPasswordEnv {
		if os.Getenv(name) != "" {
			return nil, errors.New("database passwords and service files must not be supplied through the environment; use a protected .pgpass file")
		}
	}
	// ParseConfigError text redacts passwords, but the cause is dropped anyway.
	connConfig, err := pgconn.ParseConfigWithOptions(connectionString, pgconn.ParseConfigOptions{
		ConnStringAllowedKeys: connectionStringKeys,
	})
	if err != nil {
		return nil, errors.New("invalid database configuration: only host, port, dbname, user, sslmode, connect_timeout, and application_name are allowed in the connection string")
	}
	if err := validateLocalHost(connConfig.Host); err != nil {
		return nil, err
	}
	for _, fallback := range connConfig.Fallbacks {
		if err := validateLocalHost(fallback.Host); err != nil {
			return nil, err
		}
	}
	if connConfig.Password != "" {
		if err := checkPassfileProtected(passfilePath()); err != nil {
			return nil, err
		}
	}
	config, err := pgxpool.ParseConfig(connectionString)
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	return config, nil
}

func passfilePath() string {
	if path := os.Getenv("PGPASSFILE"); path != "" {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".pgpass")
}

// checkPassfileProtected refuses a password file that others can read or write,
// as libpq does.
func checkPassfileProtected(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return errors.New("the PostgreSQL password file could not be checked")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("the PostgreSQL password file must be a regular file with mode 0600")
	}
	return nil
}

func validateLocalHost(host string) error {
	if host == "" || strings.HasPrefix(host, "/") || strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err == nil && ip.IsLoopback() {
		return nil
	}
	return errors.New("database host must be localhost, a loopback address, or a Unix socket")
}

func databaseContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, 15*time.Second)
}
