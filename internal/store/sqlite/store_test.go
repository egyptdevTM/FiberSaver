package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/ledger"
)

func TestStoreRollupsTotalsAndPrune(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	oldTime := time.Date(2026, 8, 1, 12, 2, 0, 0, time.UTC)
	newTime := time.Date(2026, 12, 22, 12, 3, 0, 0, time.UTC)

	err = st.Add5m(ctx, []ledger.Row{
		{BucketUnix: oldTime.Unix(), PID: 0, RxBytes: 500, TxBytes: 100},
		{BucketUnix: newTime.Unix(), PID: 0, RxBytes: 1000, TxBytes: 250},
		{BucketUnix: newTime.Add(time.Minute).Unix(), PID: 0, RxBytes: 400, TxBytes: 50},
		{BucketUnix: newTime.Unix(), PID: 42, RxBytes: 300, TxBytes: 100},
	})
	if err != nil {
		t.Fatalf("Add5m: %v", err)
	}

	start := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	end := start.Add(24 * time.Hour)
	total, err := st.TotalBetween(ctx, start, end)
	if err != nil {
		t.Fatalf("TotalBetween: %v", err)
	}
	if total != 2100 {
		t.Fatalf("TotalBetween = %d, want 2100", total)
	}

	top, err := st.TopProcesses(ctx, start, end, 5)
	if err != nil {
		t.Fatalf("TopProcesses: %v", err)
	}
	if len(top) != 2 || top[0].PID != 0 || top[0].RxBytes != 1400 {
		t.Fatalf("unexpected TopProcesses: %+v", top)
	}

	if err := st.PruneOlderThan(ctx, ledger.PruneCutoff(newTime)); err != nil {
		t.Fatalf("PruneOlderThan: %v", err)
	}
	oldTotal, err := st.TotalBetween(ctx, oldTime.Add(-time.Hour), oldTime.Add(time.Hour))
	if err != nil {
		t.Fatalf("TotalBetween old: %v", err)
	}
	if oldTotal != 0 {
		t.Fatalf("expected old bucket pruned, got %d", oldTotal)
	}

	if err := st.SetMeta(ctx, "k1", "v1"); err != nil {
		t.Fatalf("SetMeta: %v", err)
	}
	got, ok, err := st.GetMeta(ctx, "k1")
	if err != nil || !ok || got != "v1" {
		t.Fatalf("GetMeta = (%q, %v, %v), want (\"v1\", true, nil)", got, ok, err)
	}
}

func TestStoreRejectsNegativeBytes(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "neg.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.Add5m(ctx, []ledger.Row{{BucketUnix: 1000, PID: 1, RxBytes: -1}}); err == nil {
		t.Fatal("expected error for negative RxBytes")
	}
}

func TestStoreResetUsage(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "reset.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ts := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	if err := st.Add5m(ctx, []ledger.Row{{BucketUnix: ts.Unix(), PID: 42, RxBytes: 5000, TxBytes: 1000}}); err != nil {
		t.Fatalf("Add5m: %v", err)
	}
	_ = st.SetMeta(ctx, "last_nic_counters", "[]")
	_ = st.SetMeta(ctx, "savings_cycle_v1", "{}")
	_ = st.SetMeta(ctx, "keep_me", "yes")

	if err := st.ResetUsage(ctx); err != nil {
		t.Fatalf("ResetUsage: %v", err)
	}
	tot, err := st.TotalBetween(ctx, ts.Add(-time.Hour), ts.Add(time.Hour))
	if err != nil || tot != 0 {
		t.Fatalf("expected 0 after reset, got %d (err=%v)", tot, err)
	}
	if _, ok, _ := st.GetMeta(ctx, "last_nic_counters"); ok {
		t.Fatal("expected last_nic_counters cleared")
	}
	if _, ok, _ := st.GetMeta(ctx, "savings_cycle_v1"); ok {
		t.Fatal("expected savings_cycle_v1 cleared")
	}
	if v, ok, _ := st.GetMeta(ctx, "keep_me"); !ok || v != "yes" {
		t.Fatalf("unrelated meta should stay intact, got (%q, %v)", v, ok)
	}
	if info, sErr := os.Stat(dbPath + "-wal"); sErr == nil && info.Size() != 0 {
		t.Fatalf("expected WAL truncated to 0 bytes after ResetUsage, got %d", info.Size())
	}
}

func TestStorePersistsAppNameAndHandlesPIDReuse(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "names.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	t1 := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	t2 := t1.Add(10 * time.Minute)
	if err := st.Add5m(ctx, []ledger.Row{
		{BucketUnix: t1.Unix(), PID: 5600, Name: "OneDrive.exe", RxBytes: 100, TxBytes: 5000},
		// Same PID reused later for a different app in a new 5m bucket.
		{BucketUnix: t2.Unix(), PID: 5600, Name: "steam.exe", RxBytes: 2000, TxBytes: 100},
		// Conflict without a resolved name must preserve existing app_name.
		{BucketUnix: t1.Unix(), PID: 5600, Name: "", RxBytes: 50, TxBytes: 50},
	}); err != nil {
		t.Fatalf("Add5m: %v", err)
	}

	top, err := st.TopProcesses(ctx, t1.Add(-time.Hour), t2.Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("TopProcesses: %v", err)
	}
	if len(top) != 2 {
		t.Fatalf("expected 2 distinct app entries on PID reuse, got %+v", top)
	}
	if top[0].Name != "OneDrive.exe" || top[0].TxBytes != 5050 {
		t.Fatalf("expected OneDrive.exe preserving name with tx=5050, got %+v", top[0])
	}
	if top[1].Name != "steam.exe" || top[1].RxBytes != 2000 {
		t.Fatalf("expected steam.exe with rx=2000, got %+v", top[1])
	}
}
