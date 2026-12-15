package containment

import (
	"fmt"
	"strconv"
	"time"
)

// FromEnv rejects accidental zeroes or unbounded settings at startup.
func FromEnv(get func(string) string) (Limits, error) {
	values := []struct {
		name          string
		def, min, max int
	}{
		{"WINDOW_MIN", 10, 1, 60}, {"DENIALS", 20, 1, 1000}, {"COOLDOWN_MIN", 5, 1, 60},
		{"REPEAT_WINDOW_MIN", 60, 1, 1440}, {"REPEATS", 3, 1, 50}, {"DURING", 60, 1, 5000},
	}
	n := make([]int, len(values))
	for i, v := range values {
		n[i] = v.def
		name := "LIMINWALL_CONTAINMENT_" + v.name
		if val := get(name); val != "" {
			k, err := strconv.Atoi(val)
			if err != nil || k < v.min || k > v.max {
				return Limits{}, fmt.Errorf("%s must be between %d and %d", name, v.min, v.max)
			}
			n[i] = k
		}
	}
	return Limits{time.Duration(n[0]) * time.Minute, n[1], time.Duration(n[2]) * time.Minute, time.Duration(n[3]) * time.Minute, n[4], n[5]}, nil
}
