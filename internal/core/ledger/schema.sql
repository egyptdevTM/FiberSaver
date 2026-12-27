-- FiberSaver SQLite WAL quota rollup schema.
-- Fixed 5-minute, hourly, and daily tables plus 90-day pruning keep storage bounded.

PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS usage_5m (
    bucket_unix INTEGER NOT NULL,
    pid         INTEGER NOT NULL,
    rx_bytes    INTEGER NOT NULL CHECK (rx_bytes >= 0),
    tx_bytes    INTEGER NOT NULL CHECK (tx_bytes >= 0),
    app_name    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (bucket_unix, pid)
);

CREATE TABLE IF NOT EXISTS usage_hourly (
    bucket_unix INTEGER NOT NULL,
    pid         INTEGER NOT NULL,
    rx_bytes    INTEGER NOT NULL CHECK (rx_bytes >= 0),
    tx_bytes    INTEGER NOT NULL CHECK (tx_bytes >= 0),
    PRIMARY KEY (bucket_unix, pid)
);

CREATE TABLE IF NOT EXISTS usage_daily (
    day_unix INTEGER NOT NULL,
    pid      INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL CHECK (rx_bytes >= 0),
    tx_bytes INTEGER NOT NULL CHECK (tx_bytes >= 0),
    PRIMARY KEY (day_unix, pid)
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_usage_5m_bucket ON usage_5m(bucket_unix);
CREATE INDEX IF NOT EXISTS idx_usage_hourly_bucket ON usage_hourly(bucket_unix);
CREATE INDEX IF NOT EXISTS idx_usage_daily_day ON usage_daily(day_unix);
