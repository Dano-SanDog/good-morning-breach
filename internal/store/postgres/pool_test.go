package postgres

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dano-SanDog/good-morning-breach/internal/identity"
	"github.com/jackc/pgx/v5/pgxpool"
)

func isolatedDatabaseEnvironment(t *testing.T) string {
	t.Helper()
	for _, key := range []string{
		"PGPASSWORD", "PGSSLPASSWORD", "PGSERVICE", "PGSERVICEFILE", "PGPASSFILE", "PGSSLKEYLOGFILE",
		"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGSSLMODE", "PGSSLKEY", "PGSSLCERT",
		"PGSSLROOTCERT", "PGSSLCERTMODE", "PGOPTIONS", "PGTARGETSESSIONATTRS",
	} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	return home
}

func TestLocalPoolPasswordFile(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(map[bool]string{false: "home", true: "PGPASSFILE"}[explicit], func(t *testing.T) {
			home := isolatedDatabaseEnvironment(t)
			path := filepath.Join(home, ".pgpass")
			if explicit {
				path = filepath.Join(home, "database-password")
				t.Setenv("PGPASSFILE", path)
			}
			if err := os.WriteFile(path, []byte("127.0.0.1:5432:example:gb_app:fixture-password\n"), 0600); err != nil {
				t.Fatal(err)
			}
			config, err := parseLocalPoolConfig("host=127.0.0.1 user=gb_app dbname=example sslmode=disable")
			if err != nil {
				t.Fatal(err)
			}
			if config.ConnConfig.Password != "fixture-password" {
				t.Fatal("password-file credentials were not loaded")
			}
			if config.MaxConns != 5 {
				t.Fatal("connection pool limit changed")
			}
		})
	}
}

func TestLocalPoolRejectsPasswordSources(t *testing.T) {
	isolatedDatabaseEnvironment(t)
	for _, connection := range []string{
		"postgres://gb_app:fixture-secret@127.0.0.1/example",
		"postgres://gb_app@127.0.0.1/example?password=fixture-secret",
		"postgres://gb_app@127.0.0.1/example?%70assword=fixture-secret",
		"host=127.0.0.1 password='fixture-secret'",
		"host=127.0.0.1 password=fixture-secret password=''",
		"host=127.0.0.1 sslpassword=fixture-secret",
		"host=127.0.0.1 service=fixture",
		"host=127.0.0.1 servicefile=/missing/service service=fixture",
		"host=127.0.0.1 passfile=/unvalidated/file",
	} {
		_, err := parseLocalPoolConfig(connection)
		if err == nil {
			t.Errorf("accepted a disallowed credential source")
		} else if strings.Contains(err.Error(), "fixture-secret") {
			t.Fatal("error disclosed a credential")
		}
	}
	for _, key := range []string{"PGPASSWORD", "PGSSLPASSWORD", "PGSERVICE", "PGSERVICEFILE", "PGSSLKEYLOGFILE"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "fixture-secret")
			_, err := parseLocalPoolConfig("host=127.0.0.1 user=gb_app")
			if err == nil || strings.Contains(err.Error(), "fixture-secret") {
				t.Fatal("disallowed environment source was accepted or disclosed")
			}
		})
	}
}

func TestLocalPoolRejectsUnprotectedPasswordFile(t *testing.T) {
	home := isolatedDatabaseEnvironment(t)
	path := filepath.Join(home, ".pgpass")
	if err := os.WriteFile(path, []byte("*:*:*:*:fixture-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := parseLocalPoolConfig("host=127.0.0.1"); err == nil {
		t.Fatal("accepted a group/world-readable password file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "missing"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := parseLocalPoolConfig("host=127.0.0.1"); err == nil {
		t.Fatal("accepted a symlink password file")
	}
}

func TestLocalPoolHostsAndPeerAuthentication(t *testing.T) {
	isolatedDatabaseEnvironment(t)
	for _, connection := range []string{
		"host=/var/run/postgresql user=gmb dbname=example",
		"host=localhost,127.0.0.1,::1 user=gb_app dbname=example sslmode=disable",
	} {
		config, err := parseLocalPoolConfig(connection)
		if err != nil {
			t.Fatal(err)
		}
		if config.ConnConfig.Password != "" {
			t.Fatal("passwordless connection acquired a password")
		}
	}
	for _, connection := range []string{
		"host=db.example.com user=gb_app",
		"host=127.0.0.1,192.168.1.1 user=gb_app sslmode=disable",
		"postgres://gb_app@127.0.0.1,db.example.com/example?sslmode=disable",
	} {
		if _, err := parseLocalPoolConfig(connection); err == nil {
			t.Fatal("accepted a non-local primary or fallback host")
		}
	}
}

func TestOpenLocalPoolWithPasswordFile(t *testing.T) {
	connection := os.Getenv("GB_TEST_DATABASE_URL")
	if connection == "" {
		t.Skip("set GB_TEST_DATABASE_URL to a scratch PostgreSQL database using a password file")
	}
	config, err := parseLocalPoolConfig(connection)
	if err != nil {
		t.Fatal(err)
	}
	if config.ConnConfig.Password == "" {
		t.Skip("scratch PostgreSQL connection does not use a password file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := OpenLocalPool(ctx, connection)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var user string
	if err := pool.QueryRow(ctx, "SELECT current_user").Scan(&user); err != nil {
		t.Fatal(err)
	}
	if user != config.ConnConfig.User {
		t.Fatal("connected as an unexpected database role")
	}
}

func TestValidateLocalHost(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "::1", "/tmp"} {
		if err := validateLocalHost(host); err != nil {
			t.Errorf("validateLocalHost(%q): %v", host, err)
		}
	}
	for _, host := range []string{"db.example.com", "192.168.1.10"} {
		if err := validateLocalHost(host); err == nil {
			t.Errorf("validateLocalHost(%q) unexpectedly succeeded", host)
		}
	}
}

func TestDashboardQueriesWithPostgres(t *testing.T) {
	connection := os.Getenv("GB_TEST_DATABASE_URL")
	if connection == "" {
		t.Skip("set GB_TEST_DATABASE_URL to run PostgreSQL integration test")
	}
	config, err := pgxpool.ParseConfig(connection)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateLocalHost(config.ConnConfig.Host); err != nil || config.ConnConfig.Password != "" {
		t.Fatal("test database must be local and must not contain a password")
	}
	config.MaxConns = 1
	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	setup := []string{
		`CREATE TEMP TABLE stories (id bigint PRIMARY KEY, title text, canonical_url text, published_at timestamptz, created_at timestamptz, risk text, sentiment text, excerpt text)`,
		`CREATE TEMP TABLE data_sources (id text PRIMARY KEY, name text, attribution text, enabled boolean, last_success_at timestamptz, last_failure_at timestamptz, last_failure_cause text, content_policy text DEFAULT 'headline_link', rights_class text DEFAULT 'licensed')`,
		`CREATE TEMP TABLE story_sources (story_id bigint, source_id text)`,
		`CREATE TEMP TABLE categories (id text PRIMARY KEY, name text)`,
		`CREATE TEMP TABLE story_categories (story_id bigint, category_id text)`,
		`CREATE TEMP TABLE attack_techniques (technique_id text, name text, tactics text[])`,
		`CREATE TEMP TABLE story_techniques (story_id bigint, technique_id text)`,
		`CREATE TEMP TABLE story_cves (story_id bigint, cve_id text)`,
		`INSERT INTO story_cves VALUES (1, 'CVE-2026-1111'), (2, 'CVE-2026-1111'), (3, 'CVE-2026-1111'), (1, 'CVE-2026-2222'), (2, 'CVE-2026-2222')`,
		`CREATE TEMP TABLE collection_runs (source_id text, outcome text, finished_at timestamptz)`,
		`INSERT INTO data_sources (id, name, attribution, enabled, last_success_at, last_failure_at, last_failure_cause) VALUES
				  ('a', 'Feed A', 'A notice', true, now() - interval '30 hours', now() - interval '1 hour', 'failed'),
				  ('b', 'Feed B', 'B notice', true, now() - interval '1 hour', now() - interval '25 hours', 'old failure')`,
		`INSERT INTO collection_runs VALUES
				  ('a', 'failure', now() - interval '40 hours'), ('a', 'success', now() - interval '30 hours'),
				  ('a', 'failure', now() - interval '26 hours'), ('a', 'failure', now() - interval '1 hour'),
				  ('b', 'failure', now() - interval '25 hours'), ('b', 'success', now() - interval '1 hour')`,
		`INSERT INTO stories SELECT n, CASE WHEN n = 1 THEN 'Critical alpha patch' ELSE 'Other news' END,
				  'https://example.test/' || n, now() - interval '1 hour', now(), 'High', 'Neutral' FROM generate_series(1,105) n`,
		`INSERT INTO story_sources SELECT n, 'a' FROM generate_series(1,105) n`,
		`INSERT INTO story_sources VALUES (1, 'b')`,
		`INSERT INTO data_sources (id, name, attribution, enabled, content_policy) VALUES ('c', 'Feed C', 'C notice', false, 'verbatim_excerpt')`,
		`DELETE FROM story_sources WHERE story_id = 3`,
		`INSERT INTO story_sources VALUES (3, 'c')`,
		`UPDATE stories SET excerpt = 'zebra crossing text' WHERE id IN (3, 4)`,
		`INSERT INTO categories VALUES ('one', 'Vulnerability'), ('two', 'Other')`,
		`INSERT INTO story_categories SELECT n, 'one' FROM generate_series(1,105) n`,
		`INSERT INTO story_categories VALUES (1, 'two')`,
		`INSERT INTO attack_techniques VALUES ('T1190', 'Exploit Public-Facing Application', ARRAY['Initial Access'])`,
		`INSERT INTO story_techniques VALUES (1, 'T1190')`,
	}
	for _, statement := range setup {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	store := NewIdentityStore(pool)
	if _, err := pool.Exec(ctx, `CREATE TEMP TABLE accounts (id bigint PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	migration := strings.Replace(alertSettingsMigration, "CREATE TABLE alert_settings", "CREATE TEMP TABLE alert_settings", 1)
	for _, statement := range strings.Split(migration, ";") {
		if strings.TrimSpace(statement) != "" {
			if _, err := pool.Exec(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO accounts VALUES (1), (2)`); err != nil {
		t.Fatal(err)
	}
	defaults, err := store.GetAlertSettings(ctx, 1)
	if err != nil || !defaults.Enabled || defaults.Time != "07:00" || defaults.TimeZone != "" ||
		len(defaults.Days) != 7 || defaults.MinimumRisk != "Medium" {
		t.Fatalf("default alert settings = %+v, error %v", defaults, err)
	}
	settings := identity.AlertSettings{Enabled: true, Time: "08:30", TimeZone: "America/Los_Angeles",
		Days: []int16{1, 3, 5}, MinimumRisk: "High"}
	if err := store.SaveAlertSettings(ctx, 1, settings); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAlertSettings(ctx, 2, identity.AlertSettings{Enabled: false, Time: "07:00",
		TimeZone: "UTC", Days: []int16{0}, MinimumRisk: "Low"}); err != nil {
		t.Fatal(err)
	}
	settings.Time = "09:15"
	if err := store.SaveAlertSettings(ctx, 1, settings); err != nil {
		t.Fatal(err)
	}
	stored, err := store.GetAlertSettings(ctx, 1)
	if err != nil || stored.Time != "09:15" || stored.TimeZone != settings.TimeZone || len(stored.Days) != 3 {
		t.Fatalf("saved alert settings = %+v, error %v", stored, err)
	}
	second, err := store.GetAlertSettings(ctx, 2)
	if err != nil || second.Enabled || second.TimeZone != "UTC" {
		t.Fatalf("second account settings = %+v, error %v", second, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM accounts WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM alert_settings WHERE account_id = 1`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("deleted account settings remaining = %d, error %v", remaining, err)
	}
	statuses, err := store.ListSourceStatuses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 3 || statuses[0].FailingSince == nil || statuses[1].FailingSince != nil {
		t.Fatalf("unexpected failure streaks: %+v", statuses)
	}
	if age := time.Since(*statuses[0].FailingSince); age < 25*time.Hour || age > 27*time.Hour {
		t.Fatalf("failure streak age = %v; want 26 hours", age)
	}
	filter := identity.StoryFilter{After: time.Now().Add(-24 * time.Hour)}
	stories, err := store.ListStories(ctx, filter)
	if err != nil || len(stories) != 101 {
		t.Fatalf("first page: got %d stories, error %v", len(stories), err)
	}
	alpha, err := store.ListStories(ctx, identity.StoryFilter{After: time.Now().Add(-24 * time.Hour), Search: "alpha"})
	if err != nil || len(alpha) != 1 {
		t.Fatalf("alpha search: %+v, error %v", alpha, err)
	}
	zebra, err := store.ListStories(ctx, identity.StoryFilter{After: time.Now().Add(-24 * time.Hour), Search: "zebra"})
	if err != nil || len(zebra) != 1 || zebra[0].ID != 3 || zebra[0].Excerpt != "zebra crossing text" {
		t.Fatalf("excerpt search must match only the story whose sources permit excerpts: %+v, error %v", zebra, err)
	}
	for _, story := range stories {
		if story.ID == 4 && story.Excerpt != "" {
			t.Fatal("headline-only story leaked its excerpt")
		}
	}
	withCVE := &alpha[0]
	if len(withCVE.CVEs) != 2 || withCVE.Related[0].ID == withCVE.Related[1].ID || len(withCVE.Related) != 2 || withCVE.Related[0].CVE != "CVE-2026-1111" {
		t.Fatalf("story 1 CVEs/related = %+v", withCVE)
	}
	filter.Offset = 100
	stories, err = store.ListStories(ctx, filter)
	if err != nil || len(stories) != 5 {
		t.Fatalf("second page: got %d stories, error %v", len(stories), err)
	}
	filter = identity.StoryFilter{After: time.Now().Add(-24 * time.Hour), Search: "alpha patch",
		Risk: "High", Category: "other", Source: "feed b", Attack: "initial access"}
	stories, err = store.ListStories(ctx, filter)
	if err != nil || len(stories) != 1 || stories[0].ID != 1 || len(stories[0].Sources) != 2 || len(stories[0].Categories) != 2 {
		t.Fatalf("combined filters: stories = %+v, error %v", stories, err)
	}
	filter.Search = "' OR 1=1 -- &|!:*"
	stories, err = store.ListStories(ctx, filter)
	if err != nil || len(stories) != 0 {
		t.Fatalf("special search: got %d stories, error %v", len(stories), err)
	}
}

func TestListEnabledSourcesScansFormatAndTitleRule(t *testing.T) {
	connection := os.Getenv("GB_TEST_DATABASE_URL")
	if connection == "" {
		t.Skip("set GB_TEST_DATABASE_URL to run PostgreSQL integration test")
	}
	config, err := pgxpool.ParseConfig(connection)
	if err != nil {
		t.Fatal(err)
	}
	config.MaxConns = 1
	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, statement := range []string{
		`CREATE TEMP TABLE data_sources (id text, name text, address text, license_name text, license_url text,
			permitted_use text, attribution text, content_policy text, poll_interval_seconds bigint,
			enabled boolean, last_success_at timestamptz, last_failure_at timestamptz, format text NOT NULL DEFAULT 'rss',
			require_complete_title boolean NOT NULL DEFAULT false,
			rights_class text NOT NULL DEFAULT 'licensed')`,
		`INSERT INTO data_sources (id, name, address, license_name, license_url, permitted_use, attribution,
			content_policy, poll_interval_seconds, enabled, format, require_complete_title) VALUES
			('a', 'A', 'https://a.test', 'l', 'https://l.test', 'p', 'n', 'headline_link', 3600, true, 'cisa_kev_json', true),
			('b', 'B', 'https://b.test', 'l', 'https://l.test', 'p', 'n', 'headline_link', 3600, true, 'rss', false)`,
	} {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	sources, err := (&Store{pool: pool}).ListEnabledSources(ctx)
	if err != nil || len(sources) != 2 ||
		sources[0].Format != "cisa_kev_json" || !sources[0].CompleteTitles ||
		sources[1].Format != "rss" || sources[1].CompleteTitles {
		t.Fatalf("sources = %+v, error %v", sources, err)
	}
}
