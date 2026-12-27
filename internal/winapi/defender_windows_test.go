//go:build windows

package winapi

import (
	"errors"
	"strings"
	"testing"
)

type stubDefenderReg struct {
	vals map[string]RegistryValue
	errs map[string]error
}

func (s stubDefenderReg) ReadDWORD(_, key, name string) (RegistryValue, error) {
	k := key + `\` + name
	if err, ok := s.errs[k]; ok {
		return RegistryValue{}, err
	}
	return s.vals[k], nil
}

func (s stubDefenderReg) WriteDWORD(_, _, _ string, _ uint32) error { return nil }
func (s stubDefenderReg) DeleteValue(_, _, _ string) error          { return nil }

func TestReadDefenderStatusDoesNotFailOpenOnReadError(t *testing.T) {
	rtpKey := defenderRTPKey + `\DisableRealtimeMonitoring`
	featKey := defenderFeatKey + `\TamperProtection`

	stErr := ReadDefenderStatus(stubDefenderReg{
		errs: map[string]error{rtpKey: errors.New("access denied")},
	})
	if stErr.RealTimeEnabled || !strings.Contains(strings.ToLower(stErr.Warning), "unavailable") {
		t.Fatalf("read error must not fail open to RealTimeEnabled=true, got %+v", stErr)
	}

	stMissing := ReadDefenderStatus(stubDefenderReg{})
	if !stMissing.RealTimeEnabled || stMissing.Warning != "" {
		t.Fatalf("missing DisableRealtimeMonitoring (default ON) should report enabled, got %+v", stMissing)
	}

	stOff := ReadDefenderStatus(stubDefenderReg{
		vals: map[string]RegistryValue{rtpKey: {Exists: true, Value: 1}},
	})
	if stOff.RealTimeEnabled || stOff.Warning == "" {
		t.Fatalf("DisableRealtimeMonitoring=1 must report disabled with warning, got %+v", stOff)
	}

	stOn := ReadDefenderStatus(stubDefenderReg{
		vals: map[string]RegistryValue{
			rtpKey:  {Exists: true, Value: 0},
			featKey: {Exists: true, Value: 5},
		},
	})
	if !stOn.RealTimeEnabled || !stOn.TamperProtection || stOn.Warning != "" {
		t.Fatalf("explicit enabled + tamper=5 unexpected result: %+v", stOn)
	}
}
