package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Dano-SanDog/good-morning-breach/internal/analyzer"
	"github.com/Dano-SanDog/good-morning-breach/internal/ingest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Requires a scratch database that already has every migration applied. The
// store runs as the restricted gb_app role, as in production.
func TestZeroDayHintAndLateDiscoveryWithMigratedPostgres(t *testing.T) {
	connection := os.Getenv("GB_TEST_MIGRATED_DATABASE_URL")
	if connection == "" {
		t.Skip("set GB_TEST_MIGRATED_DATABASE_URL to a scratch migrated database")
	}
	config, err := pgxpool.ParseConfig(connection)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateLocalHost(config.ConnConfig.Host); err != nil || config.ConnConfig.Password != "" {
		t.Fatal("test database must be local and must not contain a password")
	}
	ctx := context.Background()
	owner, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	appConfig := config.Copy()
	appConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET ROLE gb_app`)
		return err
	}
	app, err := pgxpool.NewWithConfig(ctx, appConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	t.Cleanup(func() {
		_, _ = owner.Exec(ctx, `DELETE FROM stories WHERE canonical_url LIKE 'https://zeroday-test.example/%'`)
		_, _ = owner.Exec(ctx, `DELETE FROM collection_runs WHERE source_id = 'zeroday-test-cues'`)
		_, _ = owner.Exec(ctx, `DELETE FROM data_sources WHERE id = 'zeroday-test-cues'`)
	})
	index, err := analyzer.NewAttackIndex()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(app, index)
	if err != nil {
		t.Fatal(err)
	}
	source := ingest.Source{ID: "zeroday-test-cues"}
	collect := func(url, title string, hint bool) {
		t.Helper()
		now := time.Now()
		if _, err := store.CompleteCollection(ctx, source, ingest.Run{StartedAt: now, FinishedAt: now, ItemsReceived: 1},
			[]ingest.Item{{Title: title, CanonicalURL: url, ZeroDayHint: hint}}); err != nil {
			t.Fatal(err)
		}
	}
	insertSource(ctx, t, owner)

	hinted := "https://zeroday-test.example/hinted"
	collect(hinted, "Stable Channel Update for Desktop", true)
	var risk string
	var zeroDay, exploited bool
	var flaggedAt *time.Time
	if err := owner.QueryRow(ctx, `SELECT risk, zero_day, zero_day_at,
		EXISTS (SELECT 1 FROM story_categories sc
			WHERE sc.story_id = stories.id AND sc.category_id = 'exploited-vulnerability')
		FROM stories WHERE canonical_url = $1`, hinted).Scan(&risk, &zeroDay, &flaggedAt, &exploited); err != nil {
		t.Fatal(err)
	}
	if risk != "High" && risk != "Critical" || !zeroDay || !exploited || flaggedAt == nil {
		t.Fatalf("risk=%s zero_day=%v exploited=%v zero_day_at=%v", risk, zeroDay, exploited, flaggedAt)
	}

	late := "https://zeroday-test.example/late"
	collect(late, "Ordinary update notes", false)
	if _, err := owner.Exec(ctx, `UPDATE stories SET created_at = now() - interval '5 days' WHERE canonical_url = $1`, late); err != nil {
		t.Fatal(err)
	}
	before := time.Now().Add(-time.Second)
	collect(late, "Ordinary update notes", true)
	alerts := NewAlertStore(app)
	contains := func(since, until time.Time, url string) bool {
		t.Helper()
		stories, err := alerts.StoriesForAlert(ctx, []string{"Critical"}, since, until, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, story := range stories {
			if story.URL == url {
				return true
			}
		}
		return false
	}
	flagged := time.Now().Add(time.Second)
	if !contains(before, flagged, late) {
		t.Fatal("late-flagged zero day missing from the window in which it was flagged")
	}
	if contains(flagged, flagged.Add(time.Hour), late) {
		t.Fatal("late-flagged zero day alerted again in a later window")
	}
	collect(late, "Ordinary update notes", true)
	if contains(flagged, flagged.Add(time.Hour), late) {
		t.Fatal("recollecting re-alerted an already flagged zero day")
	}
}

func insertSource(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO data_sources (id, name, address, license_name, license_url,
		permitted_use, attribution, content_policy, rights_class, poll_interval_seconds, enabled, format)
		VALUES ('zeroday-test-cues', 'Zero Day Test', 'https://zeroday-test.example/feed', 'l',
		'https://zeroday-test.example/l', 'p', 'n', 'headline_link', 'all_rights_reserved', 3600, false, 'rss_exploit_cues')`); err != nil {
		t.Fatal(err)
	}
}
