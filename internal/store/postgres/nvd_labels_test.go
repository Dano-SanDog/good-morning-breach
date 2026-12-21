package postgres

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestNVDProductLabelMigrationWithPostgres(t *testing.T) {
	connection := os.Getenv("GB_TEST_DATABASE_URL")
	if connection == "" {
		t.Skip("set GB_TEST_DATABASE_URL to a scratch PostgreSQL database")
	}
	config, err := pgxpool.ParseConfig(connection)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateLocalHost(config.ConnConfig.Host); err != nil || config.ConnConfig.Password != "" {
		t.Fatal("test database must be local and must not contain a password")
	}
	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `CREATE TEMP TABLE data_sources (
		id text PRIMARY KEY, name text, address text, license_name text, license_url text,
		permitted_use text, attribution text, content_policy text, poll_interval_seconds bigint,
		enabled boolean, format text, rights_class text DEFAULT 'licensed',
		updated_at timestamptz DEFAULT clock_timestamp()
	) ON COMMIT DROP`)
	if err != nil {
		t.Fatal(err)
	}
	_, insert, found := strings.Cut(threatNewsSourcesMigration, "INSERT INTO data_sources")
	if !found {
		t.Fatal("NVD seed insert missing")
	}
	_, err = tx.Exec(ctx, "INSERT INTO data_sources"+insert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, nvdProductLabelsMigration); err != nil {
		t.Fatal(err)
	}
	var policy, attribution string
	if err := tx.QueryRow(ctx, `SELECT content_policy, attribution FROM data_sources WHERE id = $1`, "nvd-critical-cves").Scan(&policy, &attribution); err != nil {
		t.Fatal(err)
	}
	if policy != "system_summary" || !strings.Contains(attribution, "Original record: NVD.") {
		t.Fatalf("default source after migration: %q, %q", policy, attribution)
	}
	if _, err := tx.Exec(ctx, `UPDATE data_sources SET content_policy = 'headline_link', attribution = 'Custom attribution' WHERE id = $1`, "nvd-critical-cves"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, nvdProductLabelsMigration); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT content_policy, attribution FROM data_sources WHERE id = $1`, "nvd-critical-cves").Scan(&policy, &attribution); err != nil {
		t.Fatal(err)
	}
	if policy != "headline_link" || attribution != "Custom attribution" {
		t.Fatalf("customized source was changed: %q, %q", policy, attribution)
	}
}
