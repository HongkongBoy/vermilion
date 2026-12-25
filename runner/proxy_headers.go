package runner

import (
	"net/http"
	"strings"
)

// StripSandboxProxyHeaders removes credentials and control fields reserved for
// internal hops. A cloned header or trailer map may contain noncanonical keys.
func StripSandboxProxyHeaders(fields http.Header) {
	for key := range fields {
		name := strings.TrimPrefix(strings.ToLower(key), "trailer:")
		if strings.HasPrefix(name, "x-artex-") || strings.HasPrefix(name, "proxy-") {
			delete(fields, key)
		}
	}
}
