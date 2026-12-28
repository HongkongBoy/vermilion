package agent

import (
	"strings"
	"testing"
)

func TestRenderCTFMap(t *testing.T) {
	data := map[string]any{
		"goals":               []map[string]any{{"state": "open", "text": "拿到 flag"}},
		"open_intents":        []map[string]any{{"summary": "测试 LFI 参数"}},
		"recent_done_intents": []map[string]any{{"summary": "尝试 /flag.php", "state": "exhausted"}},
		"recent_facts":        []map[string]any{{"summary": "phpinfo 显示 disable_functions 为空"}},
		"finding_list":        []map[string]any{{"summary": "已确认 LFI"}},
	}
	s := renderCTFMap(data)
	for _, want := range []string{"CTF 短地图", "拿到 flag", "ANGLES", "TRIED-MISS", "测试 LFI 参数", "exhausted", "CONFIRMED", "已确认 LFI"} {
		if !strings.Contains(s, want) {
			t.Fatalf("renderCTFMap missing %q: %s", want, s)
		}
	}
	if IsCTFTask(123456789) {
		t.Fatal("unmarked task should not be CTF")
	}
	MarkCTFTask(123456789)
	if !IsCTFTask(123456789) {
		t.Fatal("marked task should be CTF")
	}
}
