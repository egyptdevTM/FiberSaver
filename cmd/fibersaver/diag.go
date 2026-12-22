package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kokonata7000/FiberSaver/internal/core/policy"
	"github.com/kokonata7000/FiberSaver/internal/ipc"
	"github.com/kokonata7000/FiberSaver/internal/winapi"
)

// DiagnosticBundle captures sanitized troubleshooting state with zero PII
// (omits usernames, SSIDs, local paths inside user profiles, and IP addresses).
type DiagnosticBundle struct {
	GeneratedAt   time.Time           `json:"generated_at"`
	Version       string              `json:"version"`
	GoVersion     string              `json:"go_version"`
	OS            string              `json:"os"`
	Arch          string              `json:"arch"`
	Elevated      bool                `json:"elevated"`
	HVCIEnabled   *bool               `json:"hvci_enabled,omitempty"`
	HVCIError     string              `json:"hvci_error,omitempty"`
	DataFreeMB    uint64              `json:"data_free_mb,omitempty"`
	RAMLoadPct    uint32              `json:"ram_load_pct,omitempty"`
	AvailPhysMB   uint64              `json:"avail_phys_mb,omitempty"`
	WFPDynamicOK  bool                `json:"wfp_dynamic_ok"`
	WFPError      string              `json:"wfp_error,omitempty"`
	Adapters      []DiagAdapter       `json:"adapters,omitempty"`
	Policies      []DiagPolicyState   `json:"policies,omitempty"`
	ServiceStatus *ipc.StatusPayload  `json:"service_status,omitempty"`
	ServiceError  string              `json:"service_error,omitempty"`
}

type DiagAdapter struct {
	MediaKind string `json:"media_kind"`
	Hardware  bool   `json:"hardware"`
	Up        bool   `json:"up"`
	Metered   bool   `json:"metered"`
}

type DiagPolicyState struct {
	PolicyID string `json:"policy_id"`
	Action   string `json:"action"`
}

func buildDiagnosticBundle(pipeName string) DiagnosticBundle {
	b := DiagnosticBundle{
		GeneratedAt: time.Now().UTC(),
		Version:     version,
		GoVersion:   runtime.Version(),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Elevated:    winapi.IsElevated(),
	}

	if err := probeWFPDynamicSession(); err == nil {
		b.WFPDynamicOK = true
	} else {
		b.WFPError = err.Error()
	}
	if free, fErr := winapi.FreeDiskBytes(defaultDataDir()); fErr == nil {
		b.DataFreeMB = free / (1024 * 1024)
	}
	if mem, mErr := winapi.ReadSystemMemory(); mErr == nil {
		b.RAMLoadPct = mem.LoadPct
		b.AvailPhysMB = mem.AvailPhysMB
	}

	reg, meter, counters, err := openPlatform()
	if err == nil {
		if wr, ok := reg.(winapi.Registry); ok {
			if enabled, hErr := winapi.HVCIEnabled(wr); hErr == nil {
				b.HVCIEnabled = &enabled
			} else {
				b.HVCIError = hErr.Error()
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		meteredByGUID := make(map[string]bool)
		if mList, mErr := meter.ListAdapters(ctx); mErr == nil {
			for _, m := range mList {
				if m.Kind == "ethernet" {
					meteredByGUID[strings.ToUpper(m.ID)] = m.Metered
				}
			}
		}
		if infos, cErr := counters.ListAdapterInfo(ctx); cErr == nil {
			for _, inf := range infos {
				if !inf.Hardware && !inf.Up {
					continue
				}
				b.Adapters = append(b.Adapters, DiagAdapter{
					MediaKind: inf.MediaKind,
					Hardware:  inf.Hardware,
					Up:        inf.Up,
					Metered:   meteredByGUID[strings.ToUpper(inf.GUID)],
				})
			}
		}
		cancel()

		if eng, eErr := policy.NewEngine(reg); eErr == nil {
			if specs, sErr := policy.SelectSpecs(nil, true); sErr == nil {
				if changes, pErr := eng.Plan(specs, nil); pErr == nil {
					for _, ch := range changes {
						b.Policies = append(b.Policies, DiagPolicyState{
							PolicyID: ch.PolicyID,
							Action:   ch.Action,
						})
					}
				}
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	resp, sErr := ipc.Call(ctx, pipeName, ipc.Request{Cmd: "status"})
	cancel()
	if sErr != nil {
		b.ServiceError = sErr.Error()
	} else if !resp.OK {
		b.ServiceError = resp.Error
	} else {
		b.ServiceStatus = resp.Status
	}
	return b
}

func writeDiagnosticFile(path, pipeName string) error {
	b := buildDiagnosticBundle(pipeName)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func runDiag(args []string) int {
	fs := flag.NewFlagSet("diag", flag.ContinueOnError)
	outPath := fs.String("out", "", "optional JSON output file path (prints to stdout when omitted)")
	pipeName := fs.String("pipe", ipc.DefaultPipeName, "Named Pipe IPC path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b := buildDiagnosticBundle(*pipeName)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if err := os.WriteFile(*outPath, append(data, '\n'), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("ok: wrote sanitized diagnostics to %s\n", *outPath)
		return 0
	}
	fmt.Println(string(data))
	return 0
}
