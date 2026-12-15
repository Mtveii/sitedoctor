CREATE TABLE IF NOT EXISTS config_field_history (
    id INTEGER PRIMARY KEY,
    telegram_id INTEGER NOT NULL,
    domain VARCHAR(255) NOT NULL,
    field_name VARCHAR(100) NOT NULL,
    value_hash VARCHAR(64) NOT NULL,
    value_preview VARCHAR(200),
    first_seen_at DATETIME,
    last_seen_at DATETIME,
    last_changed_at DATETIME,
    CONSTRAINT uq_config_field_identity UNIQUE (telegram_id, domain, field_name)
);

CREATE INDEX IF NOT EXISTS ix_config_field_history_telegram_id
    ON config_field_history (telegram_id);
CREATE INDEX IF NOT EXISTS ix_config_field_history_domain
    ON config_field_history (domain);
