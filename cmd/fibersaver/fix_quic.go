package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/policy"
	"github.com/egyptdevTM/FiberSaver/internal/winapi"
)

var quicPolicyIDs = []string{"chrome_quic_allowed", "edge_quic_allowed", "brave_quic_allowed", "firefox_doh_disabled"}

func runFix(args []string) int {
	if len(args) == 0 || args[0] != "quic" {
		fmt.Fprintln(os.Stderr, "usage: FiberSaver.exe fix quic <status|probe|apply|revert> [flags]")
		return 2
	}
	sub := "status"
	rest := args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		sub = strings.ToLower(rest[0])
		rest = rest[1:]
	}

	switch sub {
	case "status":
		return runFixQUICStatus(rest)
	case "probe":
		return runFixQUICProbe(rest)
	case "apply":
		return runFixQUICApply(rest)
	case "revert":
		return runFixQUICRevert(rest)
	default:
		fmt.Fprintf(os.Stderr, "unknown fix quic subcommand %q (use status, probe, apply, or revert)\n", sub)
		return 2
	}
}

func runFixQUICStatus(args []string) int {
	fs := flag.NewFlagSet("fix quic status", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	reg, _, _, err := openPlatform()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Println("ERR_QUIC_PROTOCOL_ERROR diagnostics (PPPoE MTU mismatch / strict UDP CGNAT):")
	for _, id := range quicPolicyIDs {
		spec, _ := policy.Find(id)
		val, rErr := reg.ReadDWORD(spec.Hive, spec.Key, spec.ValueName)
		if rErr != nil {
			fmt.Printf("  %-20s read error: %v\n", id, rErr)
			continue
		}
		state := "default (QUIC enabled)"
		if val.Exists {
			if val.Value == 0 {
				state = "disabled (QuicAllowed=0, TCP/HTTP2 safe)"
			} else {
				state = fmt.Sprintf("enabled (QuicAllowed=%d)", val.Value)
			}
		}
		fmt.Printf("  %-20s %s\n", id, state)
	}
	fmt.Println("  firefox_http3        manual hint: about:config -> network.http.http3.enable = false")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if subs, mErr := winapi.ListSubinterfaceMTUs(ctx); mErr == nil {
		fmt.Println("Active IPv4 MTUs:")
		for _, s := range subs {
			if s.Connected && !strings.Contains(strings.ToLower(s.Name), "loopback") {
				fmt.Printf("  %-24s MTU=%d\n", s.Name, s.MTU)
			}
		}
	}
	mtuBackup := filepath.Join(*dataDir, "backups", "mtu-backup.json")
	if b, bErr := winapi.LoadMTUBackup(mtuBackup); bErr == nil && len(b.Entries) > 0 {
		fmt.Printf("MTU backup present: %d adapter(s) at %s\n", len(b.Entries), mtuBackup)
	}
	return 0
}

func runFixQUICProbe(args []string) int {
	fs := flag.NewFlagSet("fix quic probe", flag.ContinueOnError)
	host := fs.String("host", "1.1.1.1", "IPv4 target for DF-bit path MTU probe")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	detected, err := winapi.ProbePathMTU(ctx, *host)
	if err != nil {
		fmt.Fprintf(os.Stderr, "probe: %v\n", err)
		return 1
	}
	fmt.Printf("Detected non-fragmenting path MTU to %s: %d\n", *host, detected)
	switch {
	case detected >= 1500:
		fmt.Println("Assessment: full 1500 MTU passed; if ERR_QUIC_PROTOCOL_ERROR persists, UDP/443 CGNAT filtering is likely (run: FiberSaver.exe fix quic apply).")
	case detected == 1492:
		fmt.Println("Assessment: PPPoE fiber MTU (1492) detected; mismatches above 1492 drop QUIC packets (run: FiberSaver.exe fix quic apply -apply-mtu).")
	default:
		fmt.Printf("Assessment: reduced path MTU (%d) detected (VLAN/tunnel/CGNAT overhead). Apply with: FiberSaver.exe fix quic apply -apply-mtu -mtu %d\n", detected, detected)
	}
	return 0
}

func runFixQUICApply(args []string) int {
	fs := flag.NewFlagSet("fix quic apply", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
	applyMTU := fs.Bool("apply-mtu", false, "also back up and lower active adapter IPv4 MTU (persistent)")
	mtuVal := fs.String("mtu", "auto", "MTU to apply when -apply-mtu is set: auto or 1280..1500")
	adapter := fs.String("adapter", "", "target interface alias for -apply-mtu (default: auto-select active hardware adapter)")
	host := fs.String("host", "1.1.1.1", "IPv4 target when -mtu=auto")
	dryRun := fs.Bool("dry-run", false, "preview changes without modifying policies or MTU")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*dryRun && !winapi.IsElevated() {
		fmt.Fprintln(os.Stderr, "error: administrator privileges required for fix quic apply (or pass -dry-run)")
		return 1
	}

	// Validate -mtu, -adapter, and auto-probe target BEFORE mutating registry policies
	// so any bad flag, unreachable host, or adapter error leaves zero partial state.
	var targetMTU int
	alias := strings.TrimSpace(*adapter)
	reg, _, counters, err := openPlatform()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *applyMTU {
		if strings.EqualFold(strings.TrimSpace(*mtuVal), "auto") {
			probeCtx, probeCancel := context.WithTimeout(context.Background(), 25*time.Second)
			detected, pErr := winapi.ProbePathMTU(probeCtx, *host)
			probeCancel()
			if pErr != nil {
				fmt.Fprintf(os.Stderr, "mtu: probe failed: %v (specify explicit -mtu 1492 if on PPPoE fiber)\n", pErr)
				return 1
			}
			targetMTU = detected
			fmt.Printf("mtu: probed path MTU = %d\n", targetMTU)
		} else {
			parsed, pErr := strconv.Atoi(strings.TrimSpace(*mtuVal))
			if pErr != nil {
				fmt.Fprintf(os.Stderr, "error: invalid -mtu %q (use auto or 1280..1500)\n", *mtuVal)
				return 2
			}
			if vErr := winapi.ValidateMTU(parsed); vErr != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", vErr)
				return 2
			}
			targetMTU = parsed
		}

		checkCtx, checkCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if alias != "" {
			subs, sErr := winapi.ListSubinterfaceMTUs(checkCtx)
			checkCancel()
			if sErr != nil {
				fmt.Fprintf(os.Stderr, "error: list adapters for %q validation: %v\n", alias, sErr)
				return 1
			}
			found := false
			for _, s := range subs {
				if strings.EqualFold(s.Name, alias) {
					found = true
					break
				}
			}
			if !found {
				fmt.Fprintf(os.Stderr, "error: adapter %q not found\n", alias)
				return 2
			}
		} else {
			infos, iErr := counters.ListAdapterInfo(checkCtx)
			checkCancel()
			if iErr != nil {
				fmt.Fprintf(os.Stderr, "error listing adapters: %v\n", iErr)
				return 1
			}
			for _, a := range infos {
				if a.Hardware && a.Up && a.MediaKind != "loopback" && a.MediaKind != "tunnel" {
					alias = a.Alias
					break
				}
			}
			if alias == "" {
				fmt.Fprintln(os.Stderr, "error: no active hardware adapter found (pass -adapter \"<alias>\")")
				return 1
			}
		}
	}

	eng, err := policy.NewEngine(reg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	specs, err := policy.SelectSpecs(quicPolicyIDs, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	backupPath := filepath.Join(*dataDir, "backups", "policy-backup.json")
	_, changes, err := eng.Apply(specs, nil, backupPath, *dryRun)
	printChanges(changes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error applying QuicAllowed policies: %v\n", err)
		return 1
	}
	if !*dryRun {
		fmt.Printf("ok: disabled QUIC/HTTP3 (Chrome/Edge/Brave) and Firefox DoH override (backup preserved at %s)\n", backupPath)
	}

	if !*applyMTU {
		fmt.Println("hint: pass -apply-mtu to also probe and fix PPPoE/fiber MTU mismatch (e.g. 1492).")
		return 0
	}

	mtuBackup := filepath.Join(*dataDir, "backups", "mtu-backup.json")
	if *dryRun {
		fmt.Printf("dry-run: would set %q IPv4 MTU to %d (backup at %s)\n", alias, targetMTU, mtuBackup)
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	prevMTU, mErr := winapi.BackupAndApplyMTU(ctx, alias, targetMTU, mtuBackup)
	if mErr != nil {
		fmt.Fprintf(os.Stderr, "error applying MTU: %v\n", mErr)
		return 1
	}
	if prevMTU == targetMTU {
		fmt.Printf("mtu: %q already at %d (no change needed)\n", alias, targetMTU)
	} else {
		fmt.Printf("ok: set %q IPv4 MTU %d -> %d (backup saved at %s)\n", alias, prevMTU, targetMTU, mtuBackup)
	}
	return 0
}

func runFixQUICRevert(args []string) int {
	fs := flag.NewFlagSet("fix quic revert", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
	dryRun := fs.Bool("dry-run", false, "preview revert actions without modifying system state")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*dryRun && !winapi.IsElevated() {
		fmt.Fprintln(os.Stderr, "error: administrator privileges required for fix quic revert (or pass -dry-run)")
		return 1
	}

	var failed bool
	policyBackup := filepath.Join(*dataDir, "backups", "policy-backup.json")
	if err := revertQUICPoliciesOnly(policyBackup, *dryRun); err != nil {
		fmt.Fprintf(os.Stderr, "error reverting QuicAllowed policies: %v\n", err)
		failed = true
	}

	mtuBackup := filepath.Join(*dataDir, "backups", "mtu-backup.json")
	if _, sErr := os.Stat(mtuBackup); sErr == nil {
		if *dryRun {
			fmt.Printf("dry-run: would restore saved MTU(s) from %s\n", mtuBackup)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			n, mErr := winapi.RevertSavedMTU(ctx, mtuBackup)
			cancel()
			if mErr != nil {
				fmt.Fprintf(os.Stderr, "error reverting MTU: %v\n", mErr)
				failed = true
			} else {
				fmt.Printf("ok: restored MTU on %d adapter(s)\n", n)
			}
		}
	} else if !errors.Is(sErr, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "error checking MTU backup: %v\n", sErr)
		failed = true
	}

	if failed {
		return 1
	}
	return 0
}

// revertQUICPoliciesOnly restores only QUIC and Firefox DoH policies
// from policy-backup.json without disturbing the user's other bandwidth policies.
func revertQUICPoliciesOnly(backupPath string, dryRun bool) error {
	b, err := policy.LoadBackup(backupPath)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Println("quic policies: no backup present (skipping)")
		return nil
	}
	if err != nil {
		return err
	}
	target := map[string]bool{
		"chrome_quic_allowed":  true,
		"edge_quic_allowed":    true,
		"brave_quic_allowed":   true,
		"firefox_doh_disabled": true,
	}
	var keep, revert []policy.BackupEntry
	for _, e := range b.Entries {
		if target[e.PolicyID] {
			revert = append(revert, e)
		} else {
			keep = append(keep, e)
		}
	}
	if len(revert) == 0 {
		fmt.Println("quic policies: none saved in backup (skipping)")
		return nil
	}
	if dryRun {
		fmt.Printf("dry-run: would revert %d QuicAllowed policy entry(s)\n", len(revert))
		return nil
	}
	reg, _, _, err := openPlatform()
	if err != nil {
		return err
	}
	var errs []error
	reverted := 0
	for _, e := range revert {
		if e.Existed {
			if err := reg.WriteDWORD(e.Hive, e.Key, e.ValueName, e.PreviousValue); err != nil {
				errs = append(errs, fmt.Errorf("restore %s: %w", e.PolicyID, err))
				continue
			}
		} else {
			if err := reg.DeleteValue(e.Hive, e.Key, e.ValueName); err != nil {
				errs = append(errs, fmt.Errorf("delete %s: %w", e.PolicyID, err))
				continue
			}
		}
		reverted++
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if len(keep) == 0 {
		_ = os.Remove(backupPath)
	} else {
		b.Entries = keep
		if err := policy.SaveBackup(backupPath, b); err != nil {
			return err
		}
	}
	fmt.Printf("ok: reverted %d QuicAllowed policy entry(s) (other policies preserved)\n", reverted)
	return nil
}
