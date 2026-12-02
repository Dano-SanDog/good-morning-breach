package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Dano-SanDog/good-morning-breach/internal/alerting"
	"github.com/jackc/pgx/v5"
)

func (s *AlertStore) AdditionalEmails(ctx context.Context, accountID int64) ([3]string, error) {
	queryCtx, cancel := databaseContext(ctx)
	defer cancel()
	rows, err := s.pool.Query(queryCtx, `SELECT slot, email FROM additional_alert_emails
		WHERE account_id = $1 ORDER BY slot`, accountID)
	if err != nil {
		return [3]string{}, fmt.Errorf("query additional alert emails: %w", err)
	}
	defer rows.Close()
	var emails [3]string
	for rows.Next() {
		var slot int
		var email string
		if err := rows.Scan(&slot, &email); err != nil {
			return [3]string{}, fmt.Errorf("scan additional alert email: %w", err)
		}
		emails[slot-1] = email
	}
	if err := rows.Err(); err != nil {
		return [3]string{}, fmt.Errorf("read additional alert emails: %w", err)
	}
	return emails, nil
}

func (s *AlertStore) SaveAdditionalEmails(ctx context.Context, accountID int64, emails [3]string) error {
	queryCtx, cancel := databaseContext(ctx)
	defer cancel()
	tx, err := s.pool.Begin(queryCtx)
	if err != nil {
		return fmt.Errorf("begin additional alert email update: %w", err)
	}
	defer rollback(tx)
	if err := requireActiveAdmin(queryCtx, tx, accountID); err != nil {
		return err
	}
	var primaryEmail string
	if err := tx.QueryRow(queryCtx, `SELECT email FROM accounts WHERE id = $1`, accountID).Scan(&primaryEmail); err != nil {
		return fmt.Errorf("read account for additional alert emails: %w", err)
	}
	for _, email := range emails {
		if email != "" && strings.EqualFold(email, primaryEmail) {
			return alerting.ErrInvalidInput
		}
	}
	rows, err := tx.Query(queryCtx, `SELECT slot, email FROM additional_alert_emails WHERE account_id = $1`, accountID)
	if err != nil {
		return fmt.Errorf("query additional alert emails: %w", err)
	}
	var previous [3]string
	for rows.Next() {
		var slot int
		var email string
		if err := rows.Scan(&slot, &email); err != nil {
			rows.Close()
			return fmt.Errorf("scan additional alert email: %w", err)
		}
		previous[slot-1] = email
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read additional alert emails: %w", err)
	}
	rows.Close()
	if previous == emails {
		return tx.Commit(queryCtx)
	}
	if _, err := tx.Exec(queryCtx, `DELETE FROM additional_alert_emails WHERE account_id = $1`, accountID); err != nil {
		return fmt.Errorf("replace additional alert emails: %w", err)
	}
	for i, email := range emails {
		if email != "" {
			if _, err := tx.Exec(queryCtx, `INSERT INTO additional_alert_emails (account_id, slot, email)
				VALUES ($1, $2, $3)`, accountID, i+1, email); err != nil {
				return errors.New("save additional alert email")
			}
		}
		if email == previous[i] {
			continue
		}
		channel := fmt.Sprintf("email_extra_%d", i+1)
		if _, err := tx.Exec(queryCtx, `INSERT INTO alert_channel_state
			(account_id, channel, last_sent_slot_at, last_alert_at, retry_slot_at, retry_attempts, last_attempt_at)
			VALUES ($1, $2,
				(SELECT last_sent_slot_at FROM alert_channel_state WHERE account_id = $1 AND channel = 'email'),
				(SELECT last_alert_at FROM alert_channel_state WHERE account_id = $1 AND channel = 'email'),
				NULL, 0, NULL)
			ON CONFLICT (account_id, channel) DO UPDATE SET
				last_sent_slot_at = EXCLUDED.last_sent_slot_at, last_alert_at = EXCLUDED.last_alert_at,
				retry_slot_at = NULL, retry_attempts = 0, last_attempt_at = NULL`, accountID, channel); err != nil {
			return fmt.Errorf("reset additional alert email state: %w", err)
		}
	}
	if err := insertAdminAudit(queryCtx, tx, accountID, accountID, "additional_alert_emails_updated", []byte(`{}`)); err != nil {
		return err
	}
	return tx.Commit(queryCtx)
}

// GetContacts returns the channel state of one account. An account without a
// row uses email only.
func (s *AlertStore) GetContacts(ctx context.Context, accountID int64) (alerting.ContactRecord, error) {
	queryCtx, cancel := databaseContext(ctx)
	defer cancel()
	record := alerting.ContactRecord{EmailEnabled: true}
	err := s.pool.QueryRow(queryCtx, `SELECT email_enabled, slack_enabled, slack_webhook_sealed
		FROM alert_channel_settings WHERE account_id = $1`, accountID).Scan(
		&record.EmailEnabled, &record.SlackEnabled, &record.SlackWebhookSealed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return record, fmt.Errorf("read alert channels: %w", err)
	}
	return record, nil
}

func (s *AlertStore) SaveChannels(ctx context.Context, accountID int64, email, slack bool) error {
	queryCtx, cancel := databaseContext(ctx)
	defer cancel()
	_, err := s.pool.Exec(queryCtx, `INSERT INTO alert_channel_settings (account_id, email_enabled, slack_enabled)
		VALUES ($1, $2, $3)
		ON CONFLICT (account_id) DO UPDATE SET email_enabled = EXCLUDED.email_enabled,
		slack_enabled = EXCLUDED.slack_enabled`, accountID, email, slack)
	if err != nil {
		return fmt.Errorf("save alert channels: %w", err)
	}
	return nil
}

// SaveSlackWebhook stores the sealed webhook and turns Slack on.
func (s *AlertStore) SaveSlackWebhook(ctx context.Context, accountID int64, sealed []byte) error {
	queryCtx, cancel := databaseContext(ctx)
	defer cancel()
	_, err := s.pool.Exec(queryCtx, `INSERT INTO alert_channel_settings (account_id, slack_enabled, slack_webhook_sealed)
		VALUES ($1, true, $2)
		ON CONFLICT (account_id) DO UPDATE SET slack_enabled = true, slack_webhook_sealed = EXCLUDED.slack_webhook_sealed`,
		accountID, sealed)
	if err != nil {
		return fmt.Errorf("save Slack webhook: %w", err)
	}
	return nil
}

// ReserveMessage records one outbound message if the per-account limit allows
// it. The slot is not returned when the send later fails, so a failing provider
// cannot be used to bypass a cap (SC-058).
func (s *AlertStore) ReserveMessage(ctx context.Context, accountID int64, q alerting.Quota, now time.Time) (bool, error) {
	queryCtx, cancel := databaseContext(ctx)
	defer cancel()
	tx, err := s.pool.Begin(queryCtx)
	if err != nil {
		return false, fmt.Errorf("begin message reservation: %w", err)
	}
	defer rollback(tx)
	if _, err := tx.Exec(queryCtx, `SELECT pg_advisory_xact_lock(hashtext('outbound_message_log'))`); err != nil {
		return false, fmt.Errorf("lock message quota: %w", err)
	}
	if q.PerAccount > 0 {
		var used int
		if err := tx.QueryRow(queryCtx, `SELECT count(*) FROM outbound_message_log
			WHERE account_id = $1 AND kind = $2 AND sent_at > $3`, accountID, q.Kind, now.Add(-q.Window)).Scan(&used); err != nil {
			return false, fmt.Errorf("count account messages: %w", err)
		}
		if used >= q.PerAccount {
			return false, nil
		}
	}
	if _, err := tx.Exec(queryCtx, `INSERT INTO outbound_message_log (account_id, kind, sent_at) VALUES ($1, $2, $3)`,
		accountID, q.Kind, now); err != nil {
		return false, fmt.Errorf("record outbound message: %w", err)
	}
	return true, tx.Commit(queryCtx)
}

var _ alerting.ContactStore = (*AlertStore)(nil)
