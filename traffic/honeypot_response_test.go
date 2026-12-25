package traffic

import (
	"testing"

	"github.com/wpsec/ARTEX-local/runner"
)

func TestShouldContainHoneypotResponse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		signals []runner.HoneypotSignal
		want    bool
	}{
		{
			name:    "high confidence",
			signals: []runner.HoneypotSignal{{Signal: "malicious_file_delivery", Confidence: "high"}},
			want:    true,
		},
		{
			name: "two medium labels from one response do not corroborate",
			signals: []runner.HoneypotSignal{
				{Signal: "deception_fingerprint", Confidence: "medium"},
				{Signal: "inconsistent_service", Confidence: "medium"},
			},
		},
		{
			name: "unpaired medium signals",
			signals: []runner.HoneypotSignal{
				{Signal: "interaction_trap", Confidence: "medium"},
				{Signal: "inconsistent_service", Confidence: "medium"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldContainHoneypotResponse(tt.signals); got != tt.want {
				t.Fatalf("shouldContainHoneypotResponse(%+v)=%v, want %v", tt.signals, got, tt.want)
			}
		})
	}
}
