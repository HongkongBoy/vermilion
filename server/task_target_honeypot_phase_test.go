package server

import "testing"

func TestTargetHoneypotTCPResponsePhaseConsistentAcceptsLegacyBannerWithoutRequestFlag(t *testing.T) {
	sent, notSent := true, false
	cases := []struct {
		name        string
		phase       string
		requestSent *bool
		want        bool
	}{
		{name: "empty phase", phase: "", requestSent: nil, want: true},
		{name: "legacy banner nil", phase: "banner", requestSent: nil, want: true},
		{name: "application protocol nil", phase: "application_protocol", requestSent: nil, want: false},
		{name: "banner without request", phase: "banner", requestSent: &notSent, want: true},
		{name: "banner after request", phase: "banner", requestSent: &sent, want: false},
		{name: "application protocol after request", phase: "application_protocol", requestSent: &sent, want: true},
		{name: "application protocol without request", phase: "application_protocol", requestSent: &notSent, want: false},
		{name: "unknown phase", phase: "connect", requestSent: nil, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := targetHoneypotTCPResponsePhaseConsistent(tc.phase, tc.requestSent); got != tc.want {
				t.Fatalf("targetHoneypotTCPResponsePhaseConsistent(%q, %v) = %v, want %v", tc.phase, tc.requestSent, got, tc.want)
			}
		})
	}
}
