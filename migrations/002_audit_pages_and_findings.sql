CREATE TABLE IF NOT EXISTS audit_findings (
    id INTEGER PRIMARY KEY,
    audit_id INTEGER NOT NULL,
    rule_id VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    evidence TEXT,
    affected_url VARCHAR(2048),
    recommendation TEXT,
    confidence VARCHAR(20),
    FOREIGN KEY(audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_pages (
    id INTEGER PRIMARY KEY,
    audit_id INTEGER NOT NULL,
    url VARCHAR(2048) NOT NULL,
    http_status INTEGER,
    depth INTEGER,
    page_metadata JSON,
    FOREIGN KEY(audit_id) REFERENCES audits(id) ON DELETE CASCADE
);
