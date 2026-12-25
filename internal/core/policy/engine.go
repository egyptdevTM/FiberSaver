package policy

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// DWORDValue mirrors a registry DWORD read result without importing winapi.
type DWORDValue struct {
	Exists bool
	Value  uint32
}

// RegistryStore abstracts registry reads and writes so policy logic stays testable.
type RegistryStore interface {
	ReadDWORD(hive, key, name string) (DWORDValue, error)
	WriteDWORD(hive, key, name string, value uint32) error
	DeleteValue(hive, key, name string) error
}

// Change describes one planned, applied, or reverted policy transition.
type Change struct {
	PolicyID  string `json:"policy_id"`
	Label     string `json:"label"`
	Hive      string `json:"hive"`
	Key       string `json:"key"`
	ValueName string `json:"value_name"`
	Existed   bool   `json:"existed"`
	Before    uint32 `json:"before"`
	After     uint32 `json:"after"`
	Action    string `json:"action"` // "set", "delete", or "noop"
}

// SelectSpecs resolves requested policy IDs, or returns all default non-optional
// specs when ids is empty (adding optional specs when includeOptional is true).
func SelectSpecs(ids []string, includeOptional bool) ([]Spec, error) {
	if len(ids) == 0 {
		out := make([]Spec, 0, len(Catalog()))
		for _, s := range Catalog() {
			if s.Optional && !includeOptional {
				continue
			}
			out = append(out, s)
		}
		return out, nil
	}

	seen := make(map[string]struct{}, len(ids))
	out := make([]Spec, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		spec, ok := Find(id)
		if !ok {
			return nil, fmt.Errorf("unknown policy %q", id)
		}
		seen[id] = struct{}{}
		out = append(out, spec)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid policy IDs selected")
	}
	return out, nil
}

// Engine plans, backs up, applies, and reverts Tier 1 registry policies.
type Engine struct {
	reg RegistryStore
	now func() time.Time
}

func NewEngine(reg RegistryStore) (*Engine, error) {
	if reg == nil {
		return nil, fmt.Errorf("registry store must not be nil")
	}
	return &Engine{
		reg: reg,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

// Plan inspects current registry state and computes validated changes without writing.
func (e *Engine) Plan(specs []Spec, overrides map[string]uint32) ([]Change, error) {
	if len(specs) == 0 {
		return nil, fmt.Errorf("no policies selected")
	}
	changes := make([]Change, 0, len(specs))
	seenTargets := make(map[string]struct{}, len(specs))
	for _, s := range specs {
		targetKey := backupTargetKey(s.Hive, s.Key, s.ValueName)
		if _, dup := seenTargets[targetKey]; dup {
			return nil, fmt.Errorf("duplicate policy target %s", targetKey)
		}
		seenTargets[targetKey] = struct{}{}
		target := s.SaveValue
		if v, ok := overrides[s.ID]; ok {
			target = v
		}
		if err := ValidateValue(s.ID, target); err != nil {
			return nil, err
		}
		cur, err := e.reg.ReadDWORD(s.Hive, s.Key, s.ValueName)
		if err != nil {
			return nil, fmt.Errorf("read %s (%s\\%s\\%s): %w", s.ID, s.Hive, s.Key, s.ValueName, err)
		}
		action := "set"
		if cur.Exists && cur.Value == target {
			action = "noop"
		}
		changes = append(changes, Change{
			PolicyID:  s.ID,
			Label:     s.Label,
			Hive:      s.Hive,
			Key:       s.Key,
			ValueName: s.ValueName,
			Existed:   cur.Exists,
			Before:    cur.Value,
			After:     target,
			Action:    action,
		})
	}
	return changes, nil
}

// Apply validates changes, writes an atomic backup snapshot BEFORE modifying any
// registry value, and applies only non-noop changes.
func (e *Engine) Apply(specs []Spec, overrides map[string]uint32, backupPath string, dryRun bool) (Backup, []Change, error) {
	changes, err := e.Plan(specs, overrides)
	if err != nil {
		return Backup{}, nil, err
	}
	backup := Backup{
		Version:   BackupSchemaVersion,
		CreatedAt: e.now(),
		Entries:   make([]BackupEntry, 0, len(changes)),
	}
	pending := 0
	for _, c := range changes {
		if c.Action != "set" {
			continue
		}
		backup.Entries = append(backup.Entries, BackupEntry{
			PolicyID:      c.PolicyID,
			Hive:          c.Hive,
			Key:           c.Key,
			ValueName:     c.ValueName,
			Existed:       c.Existed,
			PreviousValue: c.Before,
		})
		pending++
	}
	if dryRun || pending == 0 {
		return backup, changes, nil
	}
	// Preserve original pre-FiberSaver values when applying additional policies
	// (e.g., running apply again with -optional) instead of clobbering the backup.
	// Fail closed if an existing backup is corrupt or unreadable.
	prevKeys := make(map[string]struct{})
	hadPrev := false
	prev, pErr := LoadBackup(backupPath)
	if pErr == nil {
		hadPrev = true
		for _, e := range prev.Entries {
			prevKeys[backupTargetKey(e.Hive, e.Key, e.ValueName)] = struct{}{}
		}
	} else if !errors.Is(pErr, os.ErrNotExist) {
		return Backup{}, nil, fmt.Errorf("load existing backup %s: %w", backupPath, pErr)
	}
	merged := backup
	if hadPrev {
		merged = mergeBackupEntries(prev, backup)
	}
	if err := SaveBackup(backupPath, merged); err != nil {
		return Backup{}, nil, fmt.Errorf("save backup before apply: %w", err)
	}
	succeededKeys := make(map[string]struct{})
	for _, c := range changes {
		if c.Action != "set" {
			continue
		}
		if err := e.reg.WriteDWORD(c.Hive, c.Key, c.ValueName, c.After); err != nil {
			// Prune newly added entries that were never written (e.g. Access is denied on
			// protected OS keys) so Revert never trips on values FiberSaver did not touch.
			pruned := Backup{
				Version:   merged.Version,
				CreatedAt: merged.CreatedAt,
				Entries:   make([]BackupEntry, 0, len(merged.Entries)),
			}
			for _, ent := range merged.Entries {
				k := backupTargetKey(ent.Hive, ent.Key, ent.ValueName)
				if _, existed := prevKeys[k]; existed {
					pruned.Entries = append(pruned.Entries, ent)
					continue
				}
				if _, wrote := succeededKeys[k]; wrote {
					pruned.Entries = append(pruned.Entries, ent)
				}
			}
			if len(pruned.Entries) > 0 {
				if sErr := SaveBackup(backupPath, pruned); sErr != nil {
					return merged, changes, fmt.Errorf("apply %s failed (%w) and backup prune failed: %v", c.PolicyID, err, sErr)
				}
				merged = pruned
			} else if !hadPrev {
				_ = os.Remove(backupPath)
				merged = Backup{}
			}
			return merged, changes, fmt.Errorf("apply %s failed (backup preserved at %s): %w", c.PolicyID, backupPath, err)
		}
		succeededKeys[backupTargetKey(c.Hive, c.Key, c.ValueName)] = struct{}{}
	}
	return merged, changes, nil
}

func backupTargetKey(hive, key, valueName string) string {
	return strings.ToUpper(hive + `\` + key + `\` + valueName)
}

func mergeBackupEntries(prev, fresh Backup) Backup {
	seen := make(map[string]struct{}, len(prev.Entries))
	for _, e := range prev.Entries {
		seen[backupTargetKey(e.Hive, e.Key, e.ValueName)] = struct{}{}
	}
	for _, e := range fresh.Entries {
		k := backupTargetKey(e.Hive, e.Key, e.ValueName)
		if _, exists := seen[k]; !exists {
			prev.Entries = append(prev.Entries, e)
			seen[k] = struct{}{}
		}
	}
	return prev
}

// Revert loads a validated backup snapshot and restores each prior value
// (or deletes the value if it did not exist before Apply).
func (e *Engine) Revert(backupPath string, dryRun bool) ([]Change, error) {
	backup, err := LoadBackup(backupPath)
	if err != nil {
		return nil, err
	}
	var errs []error
	changes := make([]Change, 0, len(backup.Entries))
	for _, entry := range backup.Entries {
		cur, err := e.reg.ReadDWORD(entry.Hive, entry.Key, entry.ValueName)
		if err != nil {
			errs = append(errs, fmt.Errorf("read %s for revert: %w", entry.PolicyID, err))
			continue
		}
		ch := Change{
			PolicyID:  entry.PolicyID,
			Hive:      entry.Hive,
			Key:       entry.Key,
			ValueName: entry.ValueName,
			Existed:   cur.Exists,
			Before:    cur.Value,
			After:     entry.PreviousValue,
		}
		if !entry.Existed {
			if !cur.Exists {
				ch.Action = "noop"
			} else {
				ch.Action = "delete"
			}
		} else {
			if cur.Exists && cur.Value == entry.PreviousValue {
				ch.Action = "noop"
			} else {
				ch.Action = "set"
			}
		}
		changes = append(changes, ch)
	}
	if dryRun {
		return changes, errors.Join(errs...)
	}
	for _, ch := range changes {
		switch ch.Action {
		case "set":
			if err := e.reg.WriteDWORD(ch.Hive, ch.Key, ch.ValueName, ch.After); err != nil {
				errs = append(errs, fmt.Errorf("restore %s: %w", ch.PolicyID, err))
			}
		case "delete":
			if err := e.reg.DeleteValue(ch.Hive, ch.Key, ch.ValueName); err != nil {
				errs = append(errs, fmt.Errorf("delete %s: %w", ch.PolicyID, err))
			}
		}
	}
	return changes, errors.Join(errs...)
}
