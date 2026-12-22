package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kokonata7000/FiberSaver/internal/core/config"
	"github.com/kokonata7000/FiberSaver/internal/core/policy"
)

// runDefaultBootstrap executes idempotent first-run setup when FiberSaver.exe
// is launched normally:
//  1. Ensures %ProgramData%\FiberSaver\config.json exists.
//  2. Backs up and applies safe, reversible Tier 1 defaults once if enabled.
//  3. Installs and starts the FiberSaver SCM service (with crash-3 recovery).
func runDefaultBootstrap(dataDir string) (string, error) {
	cfgPath := filepath.Join(dataDir, "config.json")
	cfg, err := config.Load(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		cfg = config.Default(dataDir)
		if err := config.Save(cfgPath, cfg); err != nil {
			return "", fmt.Errorf("create default config: %w", err)
		}
	} else if err != nil {
		return "", fmt.Errorf("load config: %w", err)
	}

	policyNote := ""
	backupPath := cfg.BackupPath()
	if cfg.AutoApplyDefaults {
		if _, statErr := os.Stat(backupPath); errors.Is(statErr, os.ErrNotExist) {
			reg, _, _, pErr := openPlatform()
			if pErr == nil {
				eng, eErr := policy.NewEngine(reg)
				if eErr == nil {
					specs, sErr := policy.SelectSpecs(nil, cfg.IncludeOptionalPolicies)
					if sErr == nil {
						if _, _, aErr := eng.Apply(specs, nil, backupPath, false); aErr != nil {
							policyNote = fmt.Sprintf("policy setup warning: %v", aErr)
						} else {
							policyNote = "default policies applied"
						}
					}
				}
			}
		}
	}

	svcState, err := ensureServiceRunning(dataDir)
	if err != nil {
		return policyNote, err
	}
	if policyNote != "" {
		return fmt.Sprintf("service %s; %s", svcState, policyNote), nil
	}
	return fmt.Sprintf("service %s", svcState), nil
}
