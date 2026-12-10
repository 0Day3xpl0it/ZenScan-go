// Package parity compares zenscan-go with the Python ZenScan, which is the reference.
package parity

import (
	"encoding/json"
	"fmt"
)

// volatile lists report fields that differ from run to run.
var volatile = map[string]bool{"args": true, "elapsed_seconds": true, "latency_ms": true, "rtt_ms": true}

// Normalize drops run-dependent fields from a JSON report and formats it with sorted keys.
func Normalize(report []byte) (string, error) {
	var value any
	if err := json.Unmarshal(report, &value); err != nil {
		return "", fmt.Errorf("not a JSON report: %w", err)
	}
	strip(value)
	out, err := json.MarshalIndent(value, "", "  ")
	return string(out), err
}

func strip(value any) {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if volatile[key] {
				delete(v, key)
				continue
			}
			strip(child)
		}
	case []any:
		for _, child := range v {
			strip(child)
		}
	}
}
