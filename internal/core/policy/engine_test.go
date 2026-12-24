package policy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeRegistry struct {
	vals        map[string]uint32
	failKey     string
	failReadKey string
}

func newFakeRegistry() *fakeRegistry {
	return &fakeRegistry{vals: make(map[string]uint32)}
}

func regKey(hive, key, name string) string {
	return hive + `\` + key + `\` + name
}

func (f *fakeRegistry) ReadDWORD(hive, key, name string) (DWORDValue, error) {
	k := regKey(hive, key, name)
	if f.failReadKey != "" && k == f.failReadKey {
		return DWORDValue{}, errors.New("read denied")
	}
	v, ok := f.vals[k]
	return DWORDValue{Exists: ok, Value: v}, nil
}

func (f *fakeRegistry) WriteDWORD(hive, key, name string, value uint32) error {
	k := regKey(hive, key, name)
	if f.failKey != "" && k == f.failKey {
		return errors.New("access denied")
	}
	f.vals[k] = value
	return nil
}

func (f *fakeRegistry) DeleteValue(hive, key, name string) error {
	delete(f.vals, regKey(hive, key, name))
	return nil
}

func TestSelectSpecsDefaultExcludesOptional(t *testing.T) {
	specs, err := SelectSpecs(nil, false)
	if err != nil {
		t.Fatalf("SelectSpecs: %v", err)
	}
	for _, s := range specs {
		if s.Optional {
			t.Fatalf("default selection must exclude optional policy %q", s.ID)
		}
	}
	withOpt, err := SelectSpecs(nil, true)
	if err != nil {
		t.Fatalf("SelectSpecs with optional: %v", err)
	}
	if len(withOpt) != len(Catalog()) {
		t.Fatalf("got %d specs, want %d", len(withOpt), len(Catalog()))
	}
	if _, err := SelectSpecs([]string{"bogus"}, false); err == nil {
		t.Fatal("expected error for unknown policy ID")
	}
}

func TestEngineApplyRejectsDeprecatedModeWithoutWrites(t *testing.T) {
	reg := newFakeRegistry()
	eng, err := NewEngine(reg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	specs, _ := SelectSpecs([]string{"do_download_mode"}, false)
	backupPath := filepath.Join(t.TempDir(), "backup.json")
	if _, _, err := eng.Apply(specs, map[string]uint32{"do_download_mode": 100}, backupPath, false); err == nil {
		t.Fatal("expected DODownloadMode=100 to be refused")
	}
	if _, err := os.Stat(backupPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup file should not exist when validation fails")
	}
	if len(reg.vals) != 0 {
		t.Fatalf("registry should remain untouched, got %v", reg.vals)
	}
}

func TestEngineApplyAndRevertRoundTrip(t *testing.T) {
	reg := newFakeRegistry()
	doSpec, _ := Find("do_download_mode")
	storeSpec, _ := Find("store_auto_download")
	reg.vals[regKey(doSpec.Hive, doSpec.Key, doSpec.ValueName)] = 1

	eng, _ := NewEngine(reg)
	eng.now = func() time.Time { return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC) }
	backupPath := filepath.Join(t.TempDir(), "backup.json")

	// Dry run must leave registry and disk untouched.
	if _, _, err := eng.Apply([]Spec{doSpec, storeSpec}, nil, backupPath, true); err != nil {
		t.Fatalf("dry run apply: %v", err)
	}
	if _, err := os.Stat(backupPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry run must not create backup file")
	}

	// Real apply writes backup first, then updates both values.
	_, changes, err := eng.Apply([]Spec{doSpec, storeSpec}, nil, backupPath, false)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(changes) != 2 || changes[0].Action != "set" || changes[1].Action != "set" {
		t.Fatalf("unexpected changes: %+v", changes)
	}
	if got := reg.vals[regKey(doSpec.Hive, doSpec.Key, doSpec.ValueName)]; got != 0 {
		t.Fatalf("DODownloadMode = %d, want 0", got)
	}
	if got := reg.vals[regKey(storeSpec.Hive, storeSpec.Key, storeSpec.ValueName)]; got != 2 {
		t.Fatalf("AutoDownload = %d, want 2", got)
	}

	// Revert restores DODownloadMode=1 and deletes newly added AutoDownload.
	reverted, err := eng.Revert(backupPath, false)
	if err != nil {
		t.Fatalf("revert: %v", err)
	}
	if reverted[0].Action != "set" || reverted[1].Action != "delete" {
		t.Fatalf("unexpected revert actions: %+v", reverted)
	}
	if got := reg.vals[regKey(doSpec.Hive, doSpec.Key, doSpec.ValueName)]; got != 1 {
		t.Fatalf("reverted DODownloadMode = %d, want 1", got)
	}
	if _, exists := reg.vals[regKey(storeSpec.Hive, storeSpec.Key, storeSpec.ValueName)]; exists {
		t.Fatal("AutoDownload should have been deleted on revert")
	}
}

func TestEngineApplyPreservesBackupOnPartialFailure(t *testing.T) {
	reg := newFakeRegistry()
	doSpec, _ := Find("do_download_mode")
	storeSpec, _ := Find("store_auto_download")
	reg.failKey = regKey(storeSpec.Hive, storeSpec.Key, storeSpec.ValueName)

	eng, _ := NewEngine(reg)
	backupPath := filepath.Join(t.TempDir(), "backup.json")
	if _, _, err := eng.Apply([]Spec{doSpec, storeSpec}, nil, backupPath, false); err == nil {
		t.Fatal("expected error on simulated access denied")
	}
	if _, err := LoadBackup(backupPath); err != nil {
		t.Fatalf("backup must remain readable after partial failure: %v", err)
	}
	loaded, _ := LoadBackup(backupPath)
	if len(loaded.Entries) != 1 || loaded.Entries[0].PolicyID != "do_download_mode" {
		t.Fatalf("failed entry must be pruned from backup, got %+v", loaded.Entries)
	}
}

func TestEngineRevertContinuesPastUnreadableEntry(t *testing.T) {
	reg := newFakeRegistry()
	doSpec, _ := Find("do_download_mode")
	storeSpec, _ := Find("store_auto_download")
	eng, _ := NewEngine(reg)
	backupPath := filepath.Join(t.TempDir(), "revert-partial.json")
	if _, _, err := eng.Apply([]Spec{doSpec, storeSpec}, nil, backupPath, false); err != nil {
		t.Fatalf("apply: %v", err)
	}
	reg.failReadKey = regKey(doSpec.Hive, doSpec.Key, doSpec.ValueName)
	if _, err := eng.Revert(backupPath, false); err == nil {
		t.Fatal("expected joined error for unreadable key")
	}
	if _, exists := reg.vals[regKey(storeSpec.Hive, storeSpec.Key, storeSpec.ValueName)]; exists {
		t.Fatal("store_auto_download should still have been reverted despite do_download_mode read error")
	}
}

func TestEngineApplyMergesBackupWithoutClobberingOriginal(t *testing.T) {
	reg := newFakeRegistry()
	doSpec, _ := Find("do_download_mode")
	bgSpec, _ := Find("do_max_bg_kbps")
	reg.vals[regKey(doSpec.Hive, doSpec.Key, doSpec.ValueName)] = 1

	eng, _ := NewEngine(reg)
	backupPath := filepath.Join(t.TempDir(), "merged-backup.json")

	// First apply sets DODownloadMode 1 -> 0.
	if _, _, err := eng.Apply([]Spec{doSpec}, nil, backupPath, false); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	// Second apply adds do_max_bg_kbps AND re-includes do_download_mode (now 0).
	// Backup must preserve original DODownloadMode=1!
	if _, _, err := eng.Apply([]Spec{doSpec, bgSpec}, nil, backupPath, false); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if _, err := eng.Revert(backupPath, false); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if got := reg.vals[regKey(doSpec.Hive, doSpec.Key, doSpec.ValueName)]; got != 1 {
		t.Fatalf("original DODownloadMode=1 was clobbered; got %d", got)
	}
	if _, exists := reg.vals[regKey(bgSpec.Hive, bgSpec.Key, bgSpec.ValueName)]; exists {
		t.Fatal("do_max_bg_kbps should have been deleted on revert")
	}
}
