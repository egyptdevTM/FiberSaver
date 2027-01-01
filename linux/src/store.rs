use rusqlite::{params, Connection, OptionalExtension};
use std::fs;
use std::path::Path;
use std::time::Duration;

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("create db dir: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("open sqlite: {e}"))?;
        conn.busy_timeout(Duration::from_secs(5)).map_err(|e| format!("busy_timeout: {e}"))?;
        conn.pragma_update(None, "journal_mode", "WAL").map_err(|e| format!("wal: {e}"))?;
        conn.pragma_update(None, "synchronous", "NORMAL").map_err(|e| format!("sync: {e}"))?;
        conn.pragma_update(None, "cache_size", -1024i64).map_err(|e| format!("cache_size: {e}"))?;
        conn.pragma_update(None, "mmap_size", 0i64).map_err(|e| format!("mmap_size: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS usage_5m (
                bucket_unix INTEGER PRIMARY KEY,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );",
        )
        .map_err(|e| format!("init schema: {e}"))?;
        Ok(Self { conn })
    }

    pub fn add_5m(&self, now_unix: i64, rx: i64, tx: i64) -> Result<(), String> {
        let bucket = (now_unix / 300) * 300;
        self.conn
            .execute(
                "INSERT INTO usage_5m(bucket_unix, rx_bytes, tx_bytes) VALUES(?1, ?2, ?3)
                 ON CONFLICT(bucket_unix) DO UPDATE SET
                   rx_bytes = rx_bytes + excluded.rx_bytes,
                   tx_bytes = tx_bytes + excluded.tx_bytes",
                params![bucket, rx.max(0), tx.max(0)],
            )
            .map_err(|e| format!("add_5m: {e}"))?;
        Ok(())
    }

    pub fn total_between(&self, start_unix: i64, end_unix: i64) -> Result<i64, String> {
        self.conn
            .query_row(
                "SELECT COALESCE(SUM(rx_bytes + tx_bytes), 0) FROM usage_5m WHERE bucket_unix >= ?1 AND bucket_unix < ?2",
                params![start_unix, end_unix],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|e| format!("total_between: {e}"))
    }

    pub fn prune_older_than(&self, cutoff_unix: i64) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM usage_5m WHERE bucket_unix < ?1", params![cutoff_unix])
            .map_err(|e| format!("prune: {e}"))?;
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>, String> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |row| row.get(0))
            .optional()
            .map_err(|e| format!("get_meta: {e}"))
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO meta(key, value) VALUES(?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(|e| format!("set_meta: {e}"))?;
        Ok(())
    }
}
