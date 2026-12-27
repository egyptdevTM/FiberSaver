package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/policy"
	"github.com/egyptdevTM/FiberSaver/internal/winapi"
)

// DNSBackup records adapters modified by FiberSaver so recovery restores DHCP
// only on adapters we actually changed (never clobbering user static DNS).
type DNSBackup struct {
	Version  int      `json:"version"`
	Adapters []string `json:"adapters"`
}

func runRecover(dataDir string, dryRun, revertPolicies bool) int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fmt.Printf("FiberSaver recover: starting (dry-run=%t, data-dir=%s)\n", dryRun, dataDir)
	var failed bool

	if err := purgeNRPTRules(ctx, dryRun); err != nil {
		fmt.Fprintf(os.Stderr, "error: purge NRPT rules: %v\n", err)
		failed = true
	}

	dnsBackupPath := filepath.Join(dataDir, "backups", "dns-backup.json")
	if err := restoreSavedDNS(ctx, dnsBackupPath, dryRun); err != nil {
		fmt.Fprintf(os.Stderr, "error: restore DHCP DNS: %v\n", err)
		failed = true
	}

	if revertPolicies {
		policyBackupPath := filepath.Join(dataDir, "backups", "policy-backup.json")
		if err := revertSavedPolicies(policyBackupPath, dryRun); err != nil {
			fmt.Fprintf(os.Stderr, "error: revert policies: %v\n", err)
			failed = true
		}
		browserBackupPath := filepath.Join(dataDir, "backups", "browser-proxy-backup.json")
		if _, statErr := os.Stat(browserBackupPath); statErr == nil {
			if dryRun {
				fmt.Printf("browser proxy: would revert from %s\n", browserBackupPath)
			} else {
				reg := winapi.NewWindowsRegistry()
				if n, rErr := winapi.RevertBrowserPAC(reg, browserBackupPath); rErr != nil {
					fmt.Fprintf(os.Stderr, "error: revert browser proxy: %v\n", rErr)
					failed = true
				} else {
					fmt.Printf("browser proxy: reverted %d entries\n", n)
				}
			}
		}
		winINetBackupPath := filepath.Join(dataDir, "backups", "wininet-proxy-backup.json")
		if _, statErr := os.Stat(winINetBackupPath); statErr == nil {
			if dryRun {
				fmt.Printf("wininet proxy: would revert from %s\n", winINetBackupPath)
			} else {
				reg := winapi.NewWindowsRegistry()
				if n, rErr := winapi.RevertSystemWinINetPAC(reg, winINetBackupPath); rErr != nil {
					fmt.Fprintf(os.Stderr, "error: revert WinINet PAC: %v\n", rErr)
					failed = true
				} else {
					if nErr := winapi.NotifyWinINetChanged(); nErr != nil {
						fmt.Fprintf(os.Stderr, "warning: WinINet refresh: %v\n", nErr)
					}
					fmt.Printf("wininet proxy: reverted %d entry\n", n)
				}
			}
		}
		mtuBackupPath := filepath.Join(dataDir, "backups", "mtu-backup.json")
		if _, statErr := os.Stat(mtuBackupPath); statErr == nil {
			if dryRun {
				fmt.Printf("mtu: would restore from %s\n", mtuBackupPath)
			} else if n, mErr := winapi.RevertSavedMTU(ctx, mtuBackupPath); mErr != nil {
				fmt.Fprintf(os.Stderr, "error: revert MTU: %v\n", mErr)
				failed = true
			} else {
				fmt.Printf("mtu: restored %d adapter(s)\n", n)
			}
		}
		dohBackupPath := filepath.Join(dataDir, "backups", "browser-doh-backup.json")
		if _, statErr := os.Stat(dohBackupPath); statErr == nil {
			if dryRun {
				fmt.Printf("browser DoH: would revert from %s\n", dohBackupPath)
			} else {
				reg := winapi.NewWindowsRegistry()
				if n, dErr := winapi.RevertBrowserDoHOff(reg, dohBackupPath); dErr != nil {
					fmt.Fprintf(os.Stderr, "error: revert browser DoH: %v\n", dErr)
					failed = true
				} else {
					fmt.Printf("browser DoH: reverted %d entries\n", n)
				}
			}
		}
		ffBackupPath := filepath.Join(dataDir, "backups", "firefox-policies-backup.json")
		if _, statErr := os.Stat(ffBackupPath); statErr == nil {
			if dryRun {
				fmt.Printf("firefox policies: would revert from %s\n", ffBackupPath)
			} else if reverted, fErr := winapi.RevertFirefoxPolicies(ffBackupPath); fErr != nil {
				fmt.Fprintf(os.Stderr, "error: revert Firefox policies: %v\n", fErr)
				failed = true
			} else if reverted {
				fmt.Println("firefox policies: reverted distribution/policies.json")
			}
		}
	}

	if failed {
		return 1
	}
	fmt.Println("FiberSaver recover: complete")
	return 0
}

func restoreSavedDNS(ctx context.Context, path string, dryRun bool) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Printf("dns: no backup at %s (skipping DHCP reset)\n", path)
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	var b DNSBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	var errs []error
	for _, alias := range b.Adapters {
		if err := resetAdapterDHCP(ctx, alias, dryRun); err != nil {
			errs = append(errs, fmt.Errorf("reset %s: %w", alias, err))
		}
	}
	if !dryRun && len(errs) == 0 {
		_ = os.Remove(path)
	}
	return errors.Join(errs...)
}

func revertSavedPolicies(path string, dryRun bool) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		fmt.Printf("policy: no backup at %s (skipping)\n", path)
		return nil
	}
	reg, _, _, err := openPlatform()
	if err != nil {
		return err
	}
	eng, err := policy.NewEngine(reg)
	if err != nil {
		return err
	}
	changes, err := eng.Revert(path, dryRun)
	if err != nil {
		return err
	}
	fmt.Printf("policy: processed %d backup entries (dry-run=%t)\n", len(changes), dryRun)
	return nil
}
