package postgres

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func OpenLocalPool(ctx context.Context, connectionString string) (*pgxpool.Pool, error) {
	config, err := parseLocalPoolConfig(connectionString)
	if err != nil {
		return nil, err
	}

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

func parseLocalPoolConfig(connectionString string) (*pgxpool.Config, error) {
	for _, key := range []string{"PGPASSWORD", "PGSSLPASSWORD", "PGSERVICE", "PGSERVICEFILE", "PGSSLKEYLOGFILE"} {
		if os.Getenv(key) != "" {
			return nil, errors.New("database passwords and service configuration must not be supplied through environment variables; use a protected password file")
		}
	}
	if err := validatePasswordFile(); err != nil {
		return nil, err
	}
	// Validate the original syntax before pgx merges password-file credentials.
	// Service files are excluded because they can introduce another password source.
	_, err := pgconn.ParseConfigWithOptions(connectionString, pgconn.ParseConfigOptions{
		ConnStringAllowedKeys: []string{
			"host", "port", "user", "dbname", "sslmode", "ssl", "sslrootcert", "sslcert", "sslkey",
			"sslcertmode", "sslsni", "sslnegotiation", "connect_timeout", "application_name",
			"target_session_attrs", "channel_binding", "require_auth", "options", "timezone",
			"min_protocol_version", "max_protocol_version",
			"statement_cache_capacity", "description_cache_capacity", "default_query_exec_mode",
			"pool_max_conns", "pool_min_conns", "pool_min_idle_conns", "pool_max_conn_lifetime",
			"pool_max_conn_idle_time", "pool_health_check_period", "pool_max_conn_lifetime_jitter", "pool_ping_timeout",
		},
	})
	if err != nil {
		return nil, errors.New("invalid database configuration; passwords and service files are not allowed in connection strings")
	}
	config, err := pgxpool.ParseConfig(connectionString)
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	if err := validateLocalHost(config.ConnConfig.Host); err != nil {
		return nil, err
	}
	for _, fallback := range config.ConnConfig.Fallbacks {
		if err := validateLocalHost(fallback.Host); err != nil {
			return nil, err
		}
	}
	config.MaxConns = 5
	return config, nil
}

func validatePasswordFile() error {
	path := os.Getenv("PGPASSFILE")
	explicit := path != ""
	if !explicit {
		home, err := os.UserHomeDir()
		if err != nil {
			return errors.New("could not locate the PostgreSQL password file; set HOME or PGPASSFILE")
		}
		path = filepath.Join(home, ".pgpass")
	}
	info, err := os.Lstat(path)
	if !explicit && errors.Is(err, os.ErrNotExist) {
		return nil // Passwordless local socket authentication does not need a file.
	}
	if err != nil {
		return errors.New("could not inspect the PostgreSQL password file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("PostgreSQL password file must be a regular 0600 file owned by the current user")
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
