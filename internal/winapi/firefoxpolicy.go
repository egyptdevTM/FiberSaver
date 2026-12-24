package winapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// FirefoxPolicyBackup records whether distribution/policies.json existed before
// FiberSaver added reversible bandwidth-saving enterprise policies.
type FirefoxPolicyBackup struct {
	Version      int    `json:"version"`
	TargetPath   string `json:"target_path"`
	Existed      bool   `json:"existed"`
	PreviousJSON string `json:"previous_json,omitempty"`
}

// DefaultFirefoxPoliciesPath locates Mozilla Firefox's enterprise policies.json
// when Firefox is installed in Program Files. Returns "" if Firefox is absent.
func DefaultFirefoxPoliciesPath() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	dir := filepath.Join(pf, "Mozilla Firefox")
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return ""
	}
	return filepath.Join(dir, "distribution", "policies.json")
}

// ApplyFirefoxPolicies merges FiberSaver's reversible bandwidth-saving defaults
// (DNSOverHTTPS.Enabled=false, DisableTelemetry=true, NetworkPrediction=false)
// into targetPath while backing up the exact prior file contents once.
func ApplyFirefoxPolicies(targetPath, backupPath string) (bool, error) {
	if strings.TrimSpace(targetPath) == "" || strings.TrimSpace(backupPath) == "" {
		return false, nil
	}
	if _, err := os.Stat(backupPath); err == nil {
		return false, nil // already applied; preserve original backup
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	b := FirefoxPolicyBackup{Version: 1, TargetPath: targetPath}
	root := map[string]any{}
	if prev, err := os.ReadFile(targetPath); err == nil {
		b.Existed = true
		b.PreviousJSON = string(prev)
		if uErr := json.Unmarshal(prev, &root); uErr != nil {
			return false, fmt.Errorf("parse existing Firefox policies.json: %w", uErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	policiesMap, _ := root["policies"].(map[string]any)
	if policiesMap == nil {
		policiesMap = map[string]any{}
	}
	dohMap, _ := policiesMap["DNSOverHTTPS"].(map[string]any)
	if dohMap == nil {
		dohMap = map[string]any{}
	}
	dohMap["Enabled"] = false
	policiesMap["DNSOverHTTPS"] = dohMap
	policiesMap["DisableTelemetry"] = true
	policiesMap["NetworkPrediction"] = false
	root["policies"] = policiesMap

	backupRaw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return false, err
	}
	backupRaw = append(backupRaw, '\n')
	if err := writeFileAtomic(backupPath, backupRaw, 0o600); err != nil {
		return false, fmt.Errorf("save Firefox backup: %w", err)
	}

	outRaw, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, err
	}
	outRaw = append(outRaw, '\n')
	if err := writeFileAtomic(targetPath, outRaw, 0o644); err != nil {
		_ = os.Remove(backupPath)
		return false, fmt.Errorf("write Firefox policies.json: %w", err)
	}
	return true, nil
}

// RevertFirefoxPolicies restores or deletes Firefox distribution/policies.json
// from backupPath and removes the backup on success.
func RevertFirefoxPolicies(backupPath string) (bool, error) {
	raw, err := os.ReadFile(backupPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var b FirefoxPolicyBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, fmt.Errorf("parse Firefox backup: %w", err)
	}
	if b.TargetPath == "" {
		return false, fmt.Errorf("Firefox backup missing target_path")
	}
	if b.Existed {
		if err := writeFileAtomic(b.TargetPath, []byte(b.PreviousJSON), 0o644); err != nil {
			return false, err
		}
	} else {
		if err := os.Remove(b.TargetPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	_ = os.Remove(backupPath)
	return true, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fibersaver-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return err
	}
	return nil
}
