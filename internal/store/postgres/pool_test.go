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

func clearPGEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"PGPASSWORD", "PGSERVICE", "PGSERVICEFILE", "PGPASSFILE", "PGHOST", "PGUSER", "PGDATABASE", "PGPORT"} {
		t.Setenv(name, "")
	}
	t.Setenv("HOME", t.TempDir())
}

func writePassfile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".pgpass")
	line := "127.0.0.1:5432:good_morning_breach:gb_app:from-pgpass\nlocalhost:5432:good_morning_breach:gb_app:from-pgpass\n"
	if err := os.WriteFile(path, []byte(line), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGPASSFILE", path)
	return path
}

const localDSN = "host=127.0.0.1 dbname=good_morning_breach user=gb_app sslmode=disable"

func TestParseLocalConfigAllowsProtectedPgpass(t *testing.T) {
	clearPGEnv(t)
	writePassfile(t, 0o600)
	config, err := parseLocalConfig(localDSN)
	if err != nil {
		t.Fatal(err)
	}
	if config.ConnConfig.Password != "from-pgpass" {
		t.Fatal("password from .pgpass was not used")
	}
	for _, dsn := range []string{
		"postgres://gb_app@127.0.0.1/good_morning_breach?sslmode=disable",
		"host=/var/run/postgresql dbname=good_morning_breach user=gb_app",
	} {
		if _, err := parseLocalConfig(dsn); err != nil {
			t.Errorf("%q: %v", dsn, err)
		}
	}
}

func TestParseLocalConfigUnixSocketPeerAuth(t *testing.T) {
	clearPGEnv(t)
	config, err := parseLocalConfig("host=/var/run/postgresql dbname=good_morning_breach user=gmb")
	if err != nil {
		t.Fatal(err)
	}
	if config.ConnConfig.Password != "" {
		t.Fatal("peer authentication must not need a password")
	}
}

func TestParseLocalConfigRejectsUnprotectedPgpass(t *testing.T) {
	clearPGEnv(t)
	writePassfile(t, 0o644)
	if _, err := parseLocalConfig(localDSN); err == nil {
		t.Fatal("group/world-readable .pgpass was accepted")
	}
}

func TestParseLocalConfigRejectsPasswordSources(t *testing.T) {
	serviceFile := filepath.Join(t.TempDir(), "pg_service.conf")
	if err := os.WriteFile(serviceFile, []byte("[gmb]\nhost=127.0.0.1\ndbname=good_morning_breach\nuser=gb_app\npassword=svc-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		dsn string
		env map[string]string
	}{
		"url userinfo":     {dsn: "postgres://gb_app:url-secret@127.0.0.1/good_morning_breach"},
		"url query":        {dsn: "postgres://gb_app@127.0.0.1/good_morning_breach?password=url-secret"},
		"keyword":          {dsn: localDSN + " password=kw-secret"},
		"empty keyword":    {dsn: localDSN + " password="},
		"passfile keyword": {dsn: localDSN + " passfile=/tmp/other"},
		"service keyword":  {dsn: localDSN + " service=gmb servicefile=" + serviceFile},
		"PGPASSWORD":       {dsn: localDSN, env: map[string]string{"PGPASSWORD": "env-secret"}},
		"PGSERVICE":        {dsn: localDSN, env: map[string]string{"PGSERVICE": "gmb", "PGSERVICEFILE": serviceFile}},
		"PGSERVICEFILE":    {dsn: localDSN, env: map[string]string{"PGSERVICEFILE": serviceFile}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			clearPGEnv(t)
			writePassfile(t, 0o600)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			_, err := parseLocalConfig(tc.dsn)
			if err == nil {
				t.Fatal("password source was accepted")
			}
			for _, secret := range []string{"url-secret", "kw-secret", "env-secret", "svc-secret"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error leaks credential: %v", err)
				}
			}
		})
	}
}

func TestParseLocalConfigValidatesAllHosts(t *testing.T) {
	clearPGEnv(t)
	for _, dsn := range []string{
		"host=db.example.com dbname=x user=gb_app",
		"host=127.0.0.1,db.example.com dbname=x user=gb_app",
		"host=/var/run/postgresql,192.168.1.10 dbname=x user=gb_app",
		"postgres://gb_app@127.0.0.1,db.example.com/x",
	} {
		if _, err := parseLocalConfig(dsn); err == nil {
			t.Errorf("%q: non-local host accepted", dsn)
		}
	}
	if _, err := parseLocalConfig("host=127.0.0.1,localhost,::1 dbname=x user=gb_app sslmode=disable"); err != nil {
		t.Fatal(err)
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
