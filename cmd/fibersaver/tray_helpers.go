package main

import (
	"sort"
	"strings"

	"github.com/kokonata7000/FiberSaver/internal/ipc"
)

// aggregateTopApps merges duplicate process names (e.g. multiple Discord.exe PIDs)
// so UI Top Apps slots display distinct apps ranked by combined bytes.
func aggregateTopApps(rows []ipc.TopProcessEntry) []ipc.TopProcessEntry {
	if len(rows) == 0 {
		return nil
	}
	byKey := make(map[string]int, len(rows))
	out := make([]ipc.TopProcessEntry, 0, len(rows))
	for _, r := range rows {
		key := strings.ToLower(strings.TrimSpace(r.Name))
		if key == "" {
			key = "pid:" + string(rune(0)) + intStr(r.PID)
		}
		if idx, ok := byKey[key]; ok {
			out[idx].RxBytes += r.RxBytes
			out[idx].TxBytes += r.TxBytes
			continue
		}
		byKey[key] = len(out)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].RxBytes + out[i].TxBytes) > (out[j].RxBytes + out[j].TxBytes)
	})
	return out
}

func intStr(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
