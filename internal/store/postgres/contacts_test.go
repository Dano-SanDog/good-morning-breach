package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Dano-SanDog/good-morning-breach/internal/alerting"
	"github.com/Dano-SanDog/good-morning-breach/internal/identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAdditionalAlertEmailsWithMigratedPostgres(t *testing.T) {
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
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var admin, user int64
	for _, entry := range []struct {
		email, role string
		id          *int64
	}{
		{"extra-admin@example.test", "admin", &admin},
		{"extra-user@example.test", "user", &user},
	} {
		if err := pool.QueryRow(ctx, `INSERT INTO accounts (email, password_hash, role)
			VALUES ($1, 'x', $2) RETURNING id`, entry.email, entry.role).Scan(entry.id); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM admin_audit_log WHERE actor_account_id = $1`, admin)
		_, _ = pool.Exec(ctx, `DELETE FROM accounts WHERE id = ANY($1)`, []int64{admin, user})
	})
	if _, err := pool.Exec(ctx, `INSERT INTO alert_settings (account_id, alert_time, time_zone, days, minimum_risk, enabled)
		VALUES ($1, '07:00', 'UTC', '{0,1,2,3,4,5,6}', 'Medium', true)`, admin); err != nil {
		t.Fatal(err)
	}
	appConfig := config.Copy()
	appConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET ROLE gb_app`)
		return err
	}
	appPool, err := pgxpool.NewWithConfig(ctx, appConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(appPool.Close)
	store := NewAlertStore(appPool)
	now := time.Now().UTC().Truncate(time.Second)
	if err := store.RecordSuccess(ctx, admin, "email", "", now, now, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAdditionalEmails(ctx, user, [3]string{"a@example.test"}); !errors.Is(err, identity.ErrAdminRequired) {
		t.Fatalf("non-admin save = %v", err)
	}
	if err := store.SaveAdditionalEmails(ctx, admin, [3]string{"extra-admin@example.test"}); !errors.Is(err, alerting.ErrInvalidInput) {
		t.Fatalf("primary address accepted: %v", err)
	}
	emails := [3]string{"a@example.test", "b@example.test", ""}
	if err := store.SaveAdditionalEmails(ctx, admin, emails); err != nil {
		t.Fatal(err)
	}
	if got, err := store.AdditionalEmails(ctx, admin); err != nil || got != emails {
		t.Fatalf("emails = %v, %v", got, err)
	}
	if current, err := store.AdditionalEmailCurrent(ctx, admin, 1, emails[0]); err != nil || !current {
		t.Fatalf("saved email is not current: %t %v", current, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE alert_settings SET enabled = false WHERE account_id = $1`, admin); err != nil {
		t.Fatal(err)
	}
	if current, err := store.AdditionalEmailCurrent(ctx, admin, 1, emails[0]); err != nil || current {
		t.Fatalf("disabled alert still sends: %t %v", current, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE alert_settings SET enabled = true WHERE account_id = $1`, admin); err != nil {
		t.Fatal(err)
	}
	recipients, err := store.ListRecipients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, recipient := range recipients {
		if recipient.AccountID == admin {
			found = true
			if recipient.Contacts.AdditionalEmails != emails || recipient.States["email_extra_1"].LastSentSlotAt == nil {
				t.Fatalf("recipient = %+v", recipient)
			}
		}
	}
	if !found {
		t.Fatal("admin missing from recipients")
	}
	if err := store.RecordFailure(ctx, admin, "email_extra_1", emails[0], now.Add(time.Hour), now.Add(time.Hour), "delivery failed"); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAdditionalEmails(ctx, admin, emails); err != nil {
		t.Fatal(err)
	}
	var attempts int
	if err := pool.QueryRow(ctx, `SELECT retry_attempts FROM alert_channel_state
		WHERE account_id = $1 AND channel = 'email_extra_1'`, admin).Scan(&attempts); err != nil || attempts != 1 {
		t.Fatalf("unchanged address lost retry state: %d %v", attempts, err)
	}
	emails[0] = "replacement@example.test"
	if err := store.SaveAdditionalEmails(ctx, admin, emails); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSuccess(ctx, admin, "email_extra_1", "a@example.test", now, now, now, 0); !errors.Is(err, alerting.ErrAdditionalEmailChanged) {
		t.Fatalf("stale email recorded as successful: %v", err)
	}
	if current, err := store.AdditionalEmailCurrent(ctx, admin, 1, "a@example.test"); err != nil || current {
		t.Fatalf("old email remains current: %t %v", current, err)
	}
	if err := pool.QueryRow(ctx, `SELECT retry_attempts FROM alert_channel_state
		WHERE account_id = $1 AND channel = 'email_extra_1'`, admin).Scan(&attempts); err != nil || attempts != 0 {
		t.Fatalf("replacement retained retry state: %d %v", attempts, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM admin_audit_log
		WHERE actor_account_id = $1 AND action = 'additional_alert_emails_updated'`, admin).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("audit count = %d, %v", auditCount, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE accounts SET role = 'user' WHERE id = $1`, admin); err != nil {
		t.Fatal(err)
	}
	recipients, err = store.ListRecipients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, recipient := range recipients {
		if recipient.AccountID == admin && recipient.Contacts.AdditionalEmails != [3]string{} {
			t.Fatal("demoted account still sends additional emails")
		}
	}
}

// Requires a scratch database that already has every migration applied.
func TestAlertChannelsWithMigratedPostgres(t *testing.T) {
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
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	var account int64
	if err := pool.QueryRow(ctx, `INSERT INTO accounts (email, password_hash, role)
		VALUES ('channels@example.test', 'x', 'user') RETURNING id`).Scan(&account); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM accounts WHERE id = $1`, account) })
	if _, err := pool.Exec(ctx, `INSERT INTO alert_settings (account_id, alert_time, time_zone, days, minimum_risk, enabled)
		VALUES ($1, '07:00', 'UTC', '{0,1,2,3,4,5,6}', 'Medium', true)`, account); err != nil {
		t.Fatal(err)
	}

	store := NewAlertStore(pool)
	now := time.Now()

	record, err := store.GetContacts(ctx, account)
	if err != nil || !record.EmailEnabled || record.SlackEnabled {
		t.Fatalf("defaults: %+v %v", record, err)
	}
	if err := store.SaveChannels(ctx, account, true, true); err == nil {
		t.Fatal("Slack enabled without a webhook was stored")
	}
	if err := store.SaveSlackWebhook(ctx, account, []byte("sealed")); err != nil {
		t.Fatal(err)
	}
	recipients, err := store.ListRecipients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got *alerting.Recipient
	for i := range recipients {
		if recipients[i].AccountID == account {
			got = &recipients[i]
		}
	}
	if got == nil ||
		string(got.Contacts.SlackWebhookSealed) != "sealed" {
		t.Fatalf("recipient: %+v", got)
	}

	slot := now.Truncate(time.Minute)
	if err := store.RecordFailure(ctx, account, "slack", "", slot, now, "Slack returned HTTP 500"); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSuccess(ctx, account, "email", "", slot, now, now, 2); err != nil {
		t.Fatal(err)
	}
	recipients, _ = store.ListRecipients(ctx)
	for _, r := range recipients {
		if r.AccountID == account && (r.States["slack"].RetryAttempts != 1 || r.States["email"].LastSentSlotAt == nil) {
			t.Fatalf("states: %+v", r.States)
		}
	}

	quota := alerting.Quota{Kind: "slack_test", PerAccount: 3, Window: time.Hour}
	for i := 0; i < 3; i++ {
		if ok, err := store.ReserveMessage(ctx, account, quota, now); !ok || err != nil {
			t.Fatalf("reservation %d: %v %v", i, ok, err)
		}
	}
	if ok, _ := store.ReserveMessage(ctx, account, quota, now); ok {
		t.Fatal("per-account limit not enforced")
	}
	if ok, _ := store.ReserveMessage(ctx, account, quota, now.Add(2*time.Hour)); !ok {
		t.Fatal("limit did not reset after the window")
	}
}
