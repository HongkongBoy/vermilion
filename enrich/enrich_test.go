package enrich

import (
	"strings"
	"testing"
)

func TestEnrichmentUserAgentDoesNotExposeProductIdentity(t *testing.T) {
	req, err := enrichmentRequest("https://example.test/")
	if err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("User-Agent"); got != enrichmentUserAgent {
		t.Fatalf("User-Agent=%q, want %q", got, enrichmentUserAgent)
	}
	if strings.Contains(strings.ToLower(enrichmentUserAgent), "artex") {
		t.Fatalf("enrichment User-Agent leaks product identity: %q", enrichmentUserAgent)
	}
	if enrichmentUserAgent != "assessment-probe/1.0" {
		t.Fatalf("enrichment User-Agent=%q", enrichmentUserAgent)
	}
}
