CREATE TABLE additional_alert_emails (
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    slot smallint NOT NULL CHECK (slot BETWEEN 1 AND 3),
    email text NOT NULL CHECK (length(email) BETWEEN 3 AND 254),
    PRIMARY KEY (account_id, slot)
);

CREATE UNIQUE INDEX additional_alert_emails_account_address_idx
    ON additional_alert_emails (account_id, lower(email));

ALTER TABLE alert_channel_state DROP CONSTRAINT alert_channel_state_channel_check;
ALTER TABLE alert_channel_state ADD CONSTRAINT alert_channel_state_channel_check
    CHECK (channel IN ('email', 'slack', 'email_extra_1', 'email_extra_2', 'email_extra_3'));

ALTER TABLE alert_deliveries DROP CONSTRAINT alert_deliveries_channel_check;
ALTER TABLE alert_deliveries ADD CONSTRAINT alert_deliveries_channel_check
    CHECK (channel IN ('email', 'slack', 'email_extra_1', 'email_extra_2', 'email_extra_3'));

ALTER TABLE admin_audit_log DROP CONSTRAINT admin_audit_log_action_check;
ALTER TABLE admin_audit_log ADD CONSTRAINT admin_audit_log_action_check CHECK (action IN (
    'account_created', 'account_updated', 'account_deleted',
    'category_created', 'category_updated', 'category_deleted',
    'source_created', 'source_updated', 'source_deleted', 'account_totp_reset',
    'story_excerpt_approved', 'story_excerpt_revoked', 'additional_alert_emails_updated'
));

GRANT SELECT, INSERT, UPDATE, DELETE ON additional_alert_emails TO gb_app;
