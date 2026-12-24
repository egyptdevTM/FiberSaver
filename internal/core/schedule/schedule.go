package schedule

import (
	"fmt"
	"math"
	"time"
)

// Rule defines an automatic daily local-time saving window [StartHour, EndHour).
// When StartHour > EndHour, the window wraps cleanly across midnight (e.g. 22 -> 08).
type Rule struct {
	Enabled   bool
	StartHour int // 0..23
	EndHour   int // 0..23
	CapMbps   float64
}

func (r Rule) Validate() error {
	if !r.Enabled {
		return nil
	}
	if r.StartHour < 0 || r.StartHour > 23 {
		return fmt.Errorf("start hour must be 0..23, got %d", r.StartHour)
	}
	if r.EndHour < 0 || r.EndHour > 23 {
		return fmt.Errorf("end hour must be 0..23, got %d", r.EndHour)
	}
	if r.StartHour == r.EndHour {
		return fmt.Errorf("start hour and end hour must differ")
	}
	if math.IsNaN(r.CapMbps) || math.IsInf(r.CapMbps, 0) || r.CapMbps <= 0 {
		return fmt.Errorf("schedule cap Mbps must be finite and positive, got %v", r.CapMbps)
	}
	return nil
}

// Active reports whether local time t falls inside [StartHour, EndHour).
func (r Rule) Active(t time.Time) bool {
	if !r.Enabled || r.StartHour < 0 || r.StartHour > 23 || r.EndHour < 0 || r.EndHour > 23 || r.StartHour == r.EndHour {
		return false
	}
	h := t.Local().Hour()
	if r.StartHour < r.EndHour {
		return h >= r.StartHour && h < r.EndHour
	}
	// Wrap across midnight (e.g., 22:00 to 08:00).
	return h >= r.StartHour || h < r.EndHour
}
