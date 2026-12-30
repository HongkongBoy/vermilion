package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func schemaRequired(t *testing.T, schema map[string]any) []string {
	t.Helper()
	raw, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	out := []string{}
	if items, ok := decoded["required"].([]any); ok {
		for _, item := range items {
			if value, ok := item.(string); ok {
				out = append(out, value)
			}
		}
	}
	return out
}

func TestFindingEvidenceSchemaRequirements(t *testing.T) {
	base := obj(map[string]any{
		"vulnclass": str("class"), "severity": str("severity"), "summary": str("summary"),
	}, "vulnclass", "severity", "summary")
	next := WithFindingEvidenceRequired(base)
	required := strings.Join(schemaRequired(t, next), ",")
	for _, key := range []string{"vulnclass", "severity", "summary", "poc", "cvss"} {
		if !strings.Contains(required, key) {
			t.Errorf("required schema missing %q: %s", key, required)
		}
	}
	if strings.Contains(strings.Join(schemaRequired(t, base), ","), "poc") {
		t.Fatal("base schema was mutated by WithFindingEvidenceRequired")
	}
	props, _ := next["properties"].(map[string]any)
	poc, _ := props["poc"].(map[string]any)
	pocRequired := schemaRequired(t, poc)
	for _, key := range []string{"script", "command", "success_criteria", "actual_output"} {
		if !strings.Contains(strings.Join(pocRequired, ","), key) {
			t.Errorf("poc schema missing required %q: %v", key, pocRequired)
		}
	}
	cvss, _ := props["cvss"].(map[string]any)
	cvssRequired := strings.Join(schemaRequired(t, cvss), ",")
	if !strings.Contains(cvssRequired, "score") || !strings.Contains(cvssRequired, "vector") {
		t.Errorf("cvss schema required=%s", cvssRequired)
	}
	if !strings.Contains(FindingEvidenceGuidance, "poc") || !strings.Contains(FindingEvidenceGuidance, "cvss") {
		t.Fatal("evidence guidance does not mention poc/cvss")
	}
}
