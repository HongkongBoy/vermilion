package db

import (
	"encoding/json"
	"testing"
)

func TestMissingPortScopeFailsClosed(t *testing.T) {
	for name, raw := range map[string][]byte{
		"missing": nil,
		"pending": []byte(`{"state":"pending"}`),
	} {
		t.Run(name, func(t *testing.T) {
			policy, err := effectivePortPolicy(raw, nil)
			if err != nil || !policy.Pending() || !policy.Explicit() {
				t.Fatalf("pending policy=%+v err=%v", policy, err)
			}
			for _, port := range []int{1, 80, 443, 65535} {
				if policy.Allows(port) {
					t.Errorf("port %d was allowed before scope extraction", port)
				}
			}
		})
	}
}

func TestStructuredPortScopeRestrictsTargets(t *testing.T) {
	scope, err := DecodePortScope(`{"state":"restricted","allow":["80","443","9200-9202"],"deny":["443"]}`)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := effectivePortPolicy(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{80, 9200, 9201, 9202} {
		if !policy.Allows(port) {
			t.Errorf("authorized port %d was denied", port)
		}
	}
	for _, port := range []int{22, 443, 8080, 9203} {
		if policy.Allows(port) {
			t.Errorf("out-of-scope port %d was allowed", port)
		}
	}
}
