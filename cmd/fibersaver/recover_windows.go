//go:build windows

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/kokonata7000/FiberSaver/internal/winapi"
)

const nrptPolicyRoot = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`

// purgeNRPTRules removes FiberSaver-* NRPT subkeys directly via advapi32 so
// crash-3 recovery completes in milliseconds without spawning PowerShell.
func purgeNRPTRules(_ context.Context, dryRun bool) error {
	reg := winapi.NewWindowsRegistry()
	names, err := reg.ListSubkeys("HKLM", nrptPolicyRoot)
	if err != nil {
		return fmt.Errorf("list NRPT rules: %w", err)
	}
	var matched []string
	for _, n := range names {
		if strings.HasPrefix(n, "FiberSaver-") {
			matched = append(matched, n)
		}
	}
	if len(matched) == 0 {
		if dryRun {
			fmt.Println("nrpt: no FiberSaver rules found (dry-run)")
		} else {
			fmt.Println("nrpt: cleared FiberSaver rules")
		}
		return nil
	}
	if dryRun {
		fmt.Printf("nrpt: would remove:\n%s\n", strings.Join(matched, "\n"))
		return nil
	}
	for _, n := range matched {
		if err := reg.DeleteKey("HKLM", nrptPolicyRoot+`\`+n); err != nil {
			return fmt.Errorf("delete NRPT key %s: %w", n, err)
		}
	}
	fmt.Printf("nrpt: cleared %d FiberSaver rule(s)\n", len(matched))
	return nil
}

func resetAdapterDHCP(ctx context.Context, alias string, dryRun bool) error {
	if strings.TrimSpace(alias) == "" {
		return fmt.Errorf("adapter alias in dns-backup.json must not be empty")
	}
	if strings.ContainsAny(alias, "\r\n\x00") {
		return fmt.Errorf("invalid control character in adapter alias %q", alias)
	}
	if dryRun {
		fmt.Printf("dns: would reset IPv4/IPv6 DNS to DHCP on %q\n", alias)
		return nil
	}
	netsh := system32Exe("netsh.exe")
	out4, err4 := exec.CommandContext(ctx, netsh, "interface", "ipv4", "set", "dnsservers", "name="+alias, "source=dhcp").CombinedOutput()
	if err4 != nil {
		return fmt.Errorf("reset IPv4 DNS on %q: %s (%w)", alias, strings.TrimSpace(string(out4)), err4)
	}
	out6, err6 := exec.CommandContext(ctx, netsh, "interface", "ipv6", "set", "dnsservers", "name="+alias, "source=dhcp").CombinedOutput()
	if err6 != nil {
		return fmt.Errorf("reset IPv6 DNS on %q: %s (%w)", alias, strings.TrimSpace(string(out6)), err6)
	}
	fmt.Printf("dns: restored DHCP on %q\n", alias)
	return nil
}
