package db

import (
	"fmt"
	"strings"
)

// normalizeSeverity canonicalizes a finding severity value: trims whitespace / NUL
// bytes and lowercases it, accepting only critical/high/medium/low.
func normalizeSeverity(s string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(strings.Trim(s, "\x00")))
	switch v {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return v, nil
	}
	return "", fmt.Errorf("invalid finding severity %q", s)
}
