package db

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
)

var secretPathSegment = regexp.MustCompile(`(?i)^(?:[a-f0-9]{24,}|[a-z0-9_-]{32,})$`)

func EgressTargetFingerprint(rawTarget string) string {
	parsed, err := url.Parse(rawTarget)
	if err != nil || parsed == nil || parsed.Opaque != "" {
		return ""
	}
	if parsed.IsAbs() {
		if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return ""
		}
	} else if parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") {
		return ""
	}
	requestTarget := parsed.EscapedPath()
	if requestTarget == "" {
		requestTarget = "/"
	}
	if parsed.ForceQuery || parsed.RawQuery != "" {
		requestTarget += "?" + parsed.RawQuery
	}
	digest := sha256.Sum256([]byte(requestTarget))
	return hex.EncodeToString(digest[:])
}

func IsValidEgressTargetFingerprint(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

// TaskEgressActivityMatches correlates a captured destination with nearby
// Worker tool calls without returning command text or tool output.
func SanitizeEgressTargetPath(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") {
		return ""
	}
	segments := strings.Split(parsed.EscapedPath(), "/")
	redactNext := false
	for i := range segments {
		decoded, err := url.PathUnescape(segments[i])
		if err != nil {
			return ""
		}
		lower := strings.ToLower(strings.TrimSpace(decoded))
		if redactNext || secretPathSegment.MatchString(decoded) {
			segments[i] = "%5Bredacted%5D"
			redactNext = false
			continue
		}
		segments[i] = url.PathEscape(decoded)
		switch lower {
		case "token", "access_token", "api_key", "apikey", "secret", "password", "authorization", "credential":
			redactNext = true
		}
	}
	path := strings.Join(segments, "/")
	if len(path) > 384 {
		path = path[:384]
		if cut := strings.LastIndex(path, "/"); cut > 0 {
			path = path[:cut] + "/%5Btruncated%5D"
		}
	}
	return path
}

// EgressTargetFingerprint identifies the exact request target without retaining
// path tokens or query values in the policy request or security event.
