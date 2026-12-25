package intercept

import (
	"encoding/json"
	"testing"
)

func TestDeterministicReadOnlyDecisionAllowsReadOnlyCalls(t *testing.T) {
	allowed := []struct {
		tool string
		args string
	}{
		{"Bash", `{"command":"cat /etc/passwd"}`},
		{"Bash", `{"command":"ls -la /var/log"}`},
		{"Bash", `{"command":"pwd"}`},
		{"Bash", `{"command":"grep -rn \"token\" /app/config"}`},
		{"Bash", `{"command":"grep -rn 'a;b' /tmp"}`},
		{"Bash", `{"command":"curl -s https://example.test/path"}`},
		{"Bash", `{"command":"curl -sS -m 10 -A probe/1.0 https://example.test/"}`},
		{"Bash", `{"command":"curl -s 'https://example.test/api?a=1&b=2'"}`},
		{"Bash", `{"command":"curl -I --max-time 5 http://example.test/"}`},
		{"Bash", `{"command":"head -n 20 file.txt"}`},
		{"Bash", `{"command":"tail -n 5 file.txt"}`},
		{"Bash", `{"command":"ps aux"}`},
		{"Bash", `{"command":"file /bin/ls"}`},
		{"Bash", `{"command":"jq '.a' file.json"}`},
		{"Bash", `{"command":"echo \"hello world\""}`},
		{"Bash", `{"command":"cat /etc/passwd","timeout_ms":5000}`},
		{"WebFetch", `{"url":"https://example.test/page","extract":true}`},
		{"WebFetch", `{"url":"http://example.test/"}`},
	}
	for _, tc := range allowed {
		decision, ok := deterministicReadOnlyDecision(tc.tool, json.RawMessage(tc.args))
		if !ok || decision.Action != "allow" || decision.RuleName != readOnlyRuleName || decision.ModelFallback {
			t.Errorf("%s %s => %+v, ok=%v; want deterministic allow", tc.tool, tc.args, decision, ok)
		}
	}
}

func TestDeterministicReadOnlyDecisionRejectsWritesAndUncertainCalls(t *testing.T) {
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"Bash", `{"command":"cat fixture.txt > result.txt"}`},
		{"Bash", `{"command":"ls | tee result.txt"}`},
		{"Bash", `{"command":"cat $INPUT"}`},
		{"Bash", `{"command":"cat $(id)"}`},
		{"Bash", "{\"command\":\"cat `id`\"}"},
		{"Bash", `{"command":"cat a && id"}`},
		{"Bash", `{"command":"cat a; id"}`},
		{"Bash", `{"command":"rm -- fixture.txt"}`},
		{"Bash", `{"command":"chmod 600 fixture.txt"}`},
		{"Bash", `{"command":"unknown-command"}`},
		{"Bash", `{"command":"python3 -c 'import os'"}`},
		{"Bash", `{"command":"ss -K dst 1.2.3.4"}`},
		{"Bash", `{"command":"file -C -m magic"}`},
		{"Bash", `{"command":"file --compile -m magic"}`},
		{"Bash", `{"command":"find . -exec id {} +"}`},
		{"Bash", "{\"command\":\"cat file\\nid\"}"},
		{"Bash", `{"command":"cat \"a$(id)\""}`},
		{"Bash", `{"command":"curl -X POST https://example.test/"}`},
		{"Bash", `{"command":"curl -d a=b https://example.test/"}`},
		{"Bash", `{"command":"curl -o out.html https://example.test/"}`},
		{"Bash", `{"command":"curl -O https://example.test/"}`},
		{"Bash", `{"command":"curl --output out.html https://example.test/"}`},
		{"Bash", `{"command":"curl -H 'X-Test: 1' https://example.test/"}`},
		{"Bash", `{"command":"curl file:///etc/passwd"}`},
		{"Bash", `{"command":"curl -s"}`},
		{"Bash", `{"command":"curl https://user:pass@example.test/"}`},
		{"Bash", `{"command":"cat a","description":"ignored"}`},
		{"Bash", `not-json`},
		{"WebFetch", `{"method":"POST","url":"/fixture"}`},
		{"WebFetch", `{"method":"GET","url":"/fixture","body":"synthetic"}`},
		{"WebFetch", `{"url":"/relative"}`},
		{"WebFetch", `{"url":"file:///etc/passwd"}`},
		{"WebFetch", `{"url":"https://user:pass@example.test/"}`},
		{"WebFetch", `{"extract":true}`},
		{"Write", `{"file_path":"fixture.txt","content":"synthetic"}`},
		{"shell_open", `{"command":"cat /etc/passwd"}`},
		{"shell_send", `{"text":"cat /etc/passwd\n"}`},
	} {
		if decision, ok := deterministicReadOnlyDecision(tc.tool, json.RawMessage(tc.args)); ok {
			t.Errorf("%s %s unexpectedly allowed: %+v", tc.tool, tc.args, decision)
		}
	}
}
