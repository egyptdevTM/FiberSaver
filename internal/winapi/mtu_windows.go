//go:build windows

package winapi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// ListSubinterfaceMTUs queries current IPv4 MTU values via netsh.exe.
func ListSubinterfaceMTUs(ctx context.Context) ([]SubinterfaceMTU, error) {
	out, err := exec.CommandContext(ctx, system32Tool("netsh.exe"), "interface", "ipv4", "show", "subinterfaces").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("netsh show subinterfaces: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return ParseNetshSubinterfaces(string(out)), nil
}

// ProbePathMTU detects the largest non-fragmenting IPv4 path MTU to host using
// ping.exe -n 1 -f -l <payload>, sending up to 2 attempts per step so transient
// jitter on USB tethers or busy links never falsely reports a reduced MTU.
func ProbePathMTU(ctx context.Context, host string) (int, error) {
	target, err := ValidateProbeHost(host)
	if err != nil {
		return 0, err
	}
	probeOnce := func(payload int) bool {
		for attempt := 0; attempt < 2; attempt++ {
			if ctx.Err() != nil {
				return false
			}
			out, _ := exec.CommandContext(ctx, system32Tool("ping.exe"), "-n", "1", "-f", "-l", strconv.Itoa(payload), "-w", "1200", target).CombinedOutput()
			if IsPingReplyOK(string(out)) {
				return true
			}
		}
		return false
	}
	// Confirm ICMP replies work before stepping large DF payloads.
	if !probeOnce(64) {
		return 0, fmt.Errorf("ICMP echo blocked or unreachable to %s (common PPPoE fiber MTU default: 1492)", target)
	}
	for _, mtu := range CandidateMTUs {
		if probeOnce(mtu - ICMPHeaderBytes) {
			return mtu, nil
		}
	}
	return 0, fmt.Errorf("no DF-bit ICMP payload passed down to %d bytes", MinSafeMTU)
}

// SetInterfaceMTU sets a persistent IPv4 MTU for the named interface alias via netsh.exe.
func SetInterfaceMTU(ctx context.Context, alias string, mtu int) error {
	if err := ValidateMTU(mtu); err != nil {
		return err
	}
	name := strings.TrimSpace(alias)
	if name == "" {
		return fmt.Errorf("interface alias must not be empty")
	}
	out, err := exec.CommandContext(ctx, system32Tool("netsh.exe"), "interface", "ipv4", "set", "subinterface", name, "mtu="+strconv.Itoa(mtu), "store=persistent").CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh set mtu %s=%d: %w (%s)", name, mtu, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// BackupAndApplyMTU preserves the original MTU for alias (without overwriting an
// earlier backup entry for the same adapter) and applies newMTU persistently.
func BackupAndApplyMTU(ctx context.Context, alias string, newMTU int, backupPath string) (int, error) {
	if err := ValidateMTU(newMTU); err != nil {
		return 0, err
	}
	subs, err := ListSubinterfaceMTUs(ctx)
	if err != nil {
		return 0, err
	}
	curMTU := 0
	for _, s := range subs {
		if strings.EqualFold(s.Name, alias) {
			curMTU = s.MTU
			break
		}
	}
	if curMTU == 0 {
		return 0, fmt.Errorf("interface %q not found in netsh subinterfaces", alias)
	}
	if err := ValidateMTU(curMTU); err != nil {
		return 0, fmt.Errorf("refusing to modify adapter %q with non-standard MTU %d: %w", alias, curMTU, err)
	}
	if curMTU == newMTU {
		return curMTU, nil
	}

	b, err := LoadMTUBackup(backupPath)
	hadPrev := true
	if errors.Is(err, os.ErrNotExist) {
		hadPrev = false
		b = MTUBackup{Version: 1}
	} else if err != nil {
		return 0, err
	}
	alreadySaved := false
	for _, e := range b.Entries {
		if strings.EqualFold(e.Alias, alias) {
			alreadySaved = true
			break
		}
	}
	if !alreadySaved {
		b.Entries = append(b.Entries, MTUBackupEntry{Alias: alias, PreviousMTU: curMTU})
		if err := SaveMTUBackup(backupPath, b); err != nil {
			return 0, err
		}
	}
	if err := SetInterfaceMTU(ctx, alias, newMTU); err != nil {
		if !alreadySaved {
			b.Entries = b.Entries[:len(b.Entries)-1]
			if len(b.Entries) == 0 && !hadPrev {
				_ = os.Remove(backupPath)
			} else {
				_ = SaveMTUBackup(backupPath, b)
			}
		}
		return 0, err
	}
	return curMTU, nil
}

// RevertSavedMTU restores every backed-up adapter MTU and removes backupPath.
func RevertSavedMTU(ctx context.Context, backupPath string) (int, error) {
	b, err := LoadMTUBackup(backupPath)
	if err != nil {
		return 0, err
	}
	var errs []error
	restored := 0
	for _, e := range b.Entries {
		if err := SetInterfaceMTU(ctx, e.Alias, e.PreviousMTU); err != nil {
			errs = append(errs, fmt.Errorf("restore MTU %s: %w", e.Alias, err))
			continue
		}
		restored++
	}
	if len(errs) == 0 {
		_ = os.Remove(backupPath)
	}
	return restored, errors.Join(errs...)
}
