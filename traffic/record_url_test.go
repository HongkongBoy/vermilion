package traffic

import (
	"net/url"
	"testing"
)

func TestDisplayRequestURLUsesHTTPHostForPinnedIP(t *testing.T) {
	requestURL := &url.URL{Scheme: "http", Host: "192.0.2.20:8080", Path: "/probe", RawQuery: "id=1"}
	got := displayRequestURL(requestURL, "example.test:8080")
	if got.String() != "http://example.test:8080/probe?id=1" {
		t.Fatalf("recorded URL = %q", got.String())
	}
	if requestURL.Host != "192.0.2.20:8080" {
		t.Fatalf("input URL was modified: %#v", requestURL)
	}
}

func TestDisplayRequestURLPreservesDNSURL(t *testing.T) {
	requestURL := &url.URL{Scheme: "https", Host: "example.test", Path: "/probe"}
	got := displayRequestURL(requestURL, "virtual.example.test")
	if got.String() != "https://example.test/probe" {
		t.Fatalf("recorded URL = %q", got.String())
	}
}

func TestDisplayRequestURLRejectsInvalidHostOverride(t *testing.T) {
	requestURL := &url.URL{Scheme: "http", Host: "192.0.2.20", Path: "/probe"}
	got := displayRequestURL(requestURL, "example.test/path")
	if got.String() != "http://192.0.2.20/probe" {
		t.Fatalf("recorded URL = %q", got.String())
	}
}
