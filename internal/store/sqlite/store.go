package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/egyptdevTM/FiberSaver/internal/core/ledger"
)

const (
	upsert5mSQL = `
INSERT INTO usage_5m (bucket_unix, pid, rx_bytes, tx_bytes, app_name)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(bucket_unix, pid) DO UPDATE SET
    rx_bytes = rx_bytes + excluded.rx_bytes,
    tx_bytes = tx_bytes + excluded.tx_bytes,
    app_name = CASE WHEN excluded.app_name != '' THEN excluded.app_name ELSE usage_5m.app_name END;`

	upsertHourlySQL = `
INSERT INTO usage_hourly (bucket_unix, pid, rx_bytes, tx_bytes)
VALUES (?, ?, ?, ?)
ON CONFLICT(bucket_unix, pid) DO UPDATE SET
    rx_bytes = rx_bytes + excluded.rx_bytes,
    tx_bytes = tx_bytes + excluded.tx_bytes;`

	upsertDailySQL = `
INSERT INTO usage_daily (day_unix, pid, rx_bytes, tx_bytes)
VALUES (?, ?, ?, ?)
ON CONFLICT(day_unix, pid) DO UPDATE SET
    rx_bytes = rx_bytes + excluded.rx_bytes,
    tx_bytes = tx_bytes + excluded.tx_bytes;`

	totalBetweenSQL = `
SELECT COALESCE(SUM(rx_bytes + tx_bytes), 0)
FROM usage_5m
WHERE bucket_unix >= ? AND bucket_unix < ?;`

	topProcessesSQL = `
SELECT pid, app_name, COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0)
FROM usage_5m
WHERE bucket_unix >= ? AND bucket_unix < ?
GROUP BY pid, app_name
ORDER BY SUM(rx_bytes + tx_bytes) DESC
LIMIT ?;`

	getMetaSQL = `SELECT value FROM meta WHERE key = ?;`
	setMetaSQL = `
INSERT INTO meta (key, value) VALUES (?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value;`
)

// ProcessUsage aggregates bytes per PID and persisted executable name (PID 0 = unattributed).
type ProcessUsage struct {
	PID     uint32
	Name    string
	RxBytes int64
	TxBytes int64
}

// Store implements ledger.Store on pure-Go SQLite in WAL mode.
type Store struct {
	db *sql.DB
}

var _ ledger.Store = (*Store)(nil)

// Open creates parent directories if needed, opens the SQLite database in WAL
// mode, and initializes the fixed rollup schema.
func Open(ctx context.Context, path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("sqlite path must not be empty")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create db directory: %w", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite db: %w", err)
	}
	// Single connection serializes WAL writes inside the process cleanly.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if _, err := db.ExecContext(ctx, `PRAGMA busy_timeout = 5000;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set busy_timeout: %w", err)
	}
	// Cap SQLite page cache at 1 MiB and disable mmap to reduce commit footprint
	// and avoid IN_PAGE_ERROR crashes on stressed paging stores.
	for _, p := range []string{`PRAGMA cache_size = -1024;`, `PRAGMA mmap_size = 0;`} {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("set %s: %w", p, err)
		}
	}
	s := &Store{db: db}
	if err := s.InitSchema(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) InitSchema(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, ledger.SchemaSQL); err != nil {
		return fmt.Errorf("init schema: %w", err)
	}
	// Check PRAGMA table_info instead of matching localized error text.
	hasAppName := false
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(usage_5m);`)
	if err != nil {
		return fmt.Errorf("inspect usage_5m schema: %w", err)
	}
	for rows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan usage_5m schema: %w", err)
		}
		if name == "app_name" {
			hasAppName = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate usage_5m schema: %w", err)
	}
	_ = rows.Close()
	if !hasAppName {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE usage_5m ADD COLUMN app_name TEXT NOT NULL DEFAULT '';`); err != nil {
			return fmt.Errorf("migrate usage_5m.app_name: %w", err)
		}
	}
	return nil
}

// Add5m records 5-minute buckets and updates hourly and daily rollups atomically.
func (s *Store) Add5m(ctx context.Context, rows []ledger.Row) error {
	if len(rows) == 0 {
		return nil
	}
	for i, r := range rows {
		if r.RxBytes < 0 || r.TxBytes < 0 {
			return fmt.Errorf("row %d has negative bytes (rx=%d tx=%d)", i, r.RxBytes, r.TxBytes)
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt5m, err := tx.PrepareContext(ctx, upsert5mSQL)
	if err != nil {
		return fmt.Errorf("prepare 5m upsert: %w", err)
	}
	defer func() { _ = stmt5m.Close() }()

	stmtHour, err := tx.PrepareContext(ctx, upsertHourlySQL)
	if err != nil {
		return fmt.Errorf("prepare hourly upsert: %w", err)
	}
	defer func() { _ = stmtHour.Close() }()

	stmtDay, err := tx.PrepareContext(ctx, upsertDailySQL)
	if err != nil {
		return fmt.Errorf("prepare daily upsert: %w", err)
	}
	defer func() { _ = stmtDay.Close() }()

	for _, r := range rows {
		if r.RxBytes == 0 && r.TxBytes == 0 {
			continue
		}
		t := time.Unix(r.BucketUnix, 0).UTC()
		b5m := t.Truncate(5 * time.Minute).Unix()
		bHour := t.Truncate(time.Hour).Unix()
		bDay := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Unix()

		if _, err := stmt5m.ExecContext(ctx, b5m, r.PID, r.RxBytes, r.TxBytes, strings.TrimSpace(r.Name)); err != nil {
			return fmt.Errorf("upsert 5m pid=%d: %w", r.PID, err)
		}
		if _, err := stmtHour.ExecContext(ctx, bHour, r.PID, r.RxBytes, r.TxBytes); err != nil {
			return fmt.Errorf("upsert hourly pid=%d: %w", r.PID, err)
		}
		if _, err := stmtDay.ExecContext(ctx, bDay, r.PID, r.RxBytes, r.TxBytes); err != nil {
			return fmt.Errorf("upsert daily pid=%d: %w", r.PID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit usage rollup: %w", err)
	}
	return nil
}

func (s *Store) TotalBetween(ctx context.Context, start, end time.Time) (int64, error) {
	if !end.After(start) {
		return 0, fmt.Errorf("end time must be after start time")
	}
	var total int64
	if err := s.db.QueryRowContext(ctx, totalBetweenSQL, start.UTC().Unix(), end.UTC().Unix()).Scan(&total); err != nil {
		return 0, fmt.Errorf("query total usage: %w", err)
	}
	return total, nil
}

func (s *Store) TopProcesses(ctx context.Context, start, end time.Time, limit int) ([]ProcessUsage, error) {
	if !end.After(start) {
		return nil, fmt.Errorf("end time must be after start time")
	}
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.db.QueryContext(ctx, topProcessesSQL, start.UTC().Unix(), end.UTC().Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("query top processes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []ProcessUsage
	for rows.Next() {
		var p ProcessUsage
		if err := rows.Scan(&p.PID, &p.Name, &p.RxBytes, &p.TxBytes); err != nil {
			return nil, fmt.Errorf("scan process usage: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) PruneOlderThan(ctx context.Context, cutoff time.Time) error {
	cut := cutoff.UTC().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin prune tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, q := range []string{ledger.Prune5mSQL, ledger.PruneHourSQL, ledger.PruneDailySQL} {
		if _, err := tx.ExecContext(ctx, q, cut); err != nil {
			return fmt.Errorf("prune rollup table: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit prune: %w", err)
	}
	return nil
}

// Checkpoint flushes WAL pages back into the main database file so the -wal
// sidecar stays small on space-constrained system drives.
func (s *Store) Checkpoint(ctx context.Context) error {
	var busy, logFrames, checkpointed int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(PASSIVE);`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("wal checkpoint: %w", err)
	}
	if busy != 0 {
		return fmt.Errorf("wal checkpoint busy (%d/%d frames)", checkpointed, logFrames)
	}
	return nil
}

// CheckpointTruncate flushes committed WAL frames into the main database and
// truncates the -wal file back to 0 bytes so idle storage stays compact.
func (s *Store) CheckpointTruncate(ctx context.Context) error {
	var busy, logFrames, checkpointed int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("wal checkpoint truncate: %w", err)
	}
	if busy != 0 {
		return fmt.Errorf("wal checkpoint truncate busy (%d/%d frames)", checkpointed, logFrames)
	}
	return nil
}

// ResetUsage clears all rollup tables and resets saved counter/savings baselines
// inside a single transaction (used only by explicit user `usage reset -yes`).
func (s *Store) ResetUsage(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reset tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		`DELETE FROM usage_5m;`,
		`DELETE FROM usage_hourly;`,
		`DELETE FROM usage_daily;`,
		`DELETE FROM meta WHERE key IN ('last_nic_counters', 'savings_cycle_v1');`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("reset usage table: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit reset: %w", err)
	}
	return s.CheckpointTruncate(ctx)
}

// GetMeta returns a key value from meta, with found=false when missing.
func (s *Store) GetMeta(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, getMetaSQL, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get meta %q: %w", key, err)
	}
	return val, true, nil
}

// SetMeta upserts a key value pair in meta.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	if _, err := s.db.ExecContext(ctx, setMetaSQL, key, value); err != nil {
		return fmt.Errorf("set meta %q: %w", key, err)
	}
	return nil
}
