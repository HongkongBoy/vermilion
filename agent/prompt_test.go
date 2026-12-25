package agent

import (
	"context"
	"strings"
	"testing"
)

func TestRenderSystemOverrideAndFallback(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil })

	// no override → built-in default
	PromptOverride = nil
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "g"}); got != "DEFAULT" {
		t.Fatalf("no override should give default, got %q", got)
	}

	// override → rendered with vars
	PromptOverride = func(k string) (string, bool) {
		if k == "planner" {
			return "目标:{{.Goal}} 范围:{{.Scope}}", true
		}
		return "", false
	}
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "拿下X", Scope: "*.x.com"}); got != "目标:拿下X 范围:*.x.com" {
		t.Fatalf("override render: %q", got)
	}

	// override referencing a non-catalog var → execution error → fallback to default
	PromptOverride = func(k string) (string, bool) { return "{{.NotInCatalog}}", true }
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "x"}); got != "DEFAULT" {
		t.Fatalf("bad var should fall back to default, got %q", got)
	}

	// full plannerSystem path: DB body [A] is honored, then the code-owned tail
	// [C] (中间产物输出规约) is ALWAYS appended — editing the body can't drop it.
	PromptOverride = func(k string) (string, bool) { return "PLANNER {{.Goal}}", true }
<<<<<<< ours
	got := plannerSystem("拿下X", "/data", "/data", "") // 【二开·P-TPL·A4】四参
=======
	got := plannerSystem("拿下X", "/data", "/data", false)
>>>>>>> theirs
	if !strings.HasPrefix(got, "PLANNER 拿下X") {
		t.Fatalf("plannerSystem body not honored: %q", got)
	}
	if !strings.Contains(got, "中间产物输出规约") || !strings.Contains(got, "/data") {
		t.Fatalf("plannerSystem missing code-owned artifact tail: %q", got)
	}
	if !strings.Contains(got, "外部交互标识最小化") {
		t.Fatalf("plannerSystem missing code-owned identity guidance: %q", got)
	}
	for name, system := range map[string]string{
		"planner":    plannerSystem("拿下X", "/control-plane/data", "/control-plane/tasks/1", true),
		"main agent": mainAgentSystem(context.Background(), "拿下X", "/control-plane/data", "/control-plane/tasks/1", true),
	} {
		if strings.Contains(system, "/control-plane/") {
			t.Fatalf("isolated %s received a control-plane path: %q", name, system)
		}
		if !strings.Contains(system, "任务根 scratch") {
			t.Fatalf("isolated %s missing task-root scratch guidance: %q", name, system)
		}
	}

	// worker dual-text via {{if .ProxyAddr}} in a user template, plus the code tail:
	// [B] trafficTool present only when RECORDING (caCert set — the MITM is on, so
	// the traffic_* tools exist), [C] artifact spec always present. The trafficTool
	// block is gated on the CA (arg 2), NOT on ProxyAddr — a global egress proxy
	// with capture off routes traffic but records nothing.
	PromptOverride = func(k string) (string, bool) {
		return "{{if .ProxyAddr}}走代理 {{.ProxyAddr}}{{else}}手动{{end}}", true
	}
<<<<<<< ours
	recording := workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/data", "worker-1", "")
=======
	recording := workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/data", false)
>>>>>>> theirs
	if !strings.HasPrefix(recording, "走代理 127.0.0.1:8080") {
		t.Fatalf("worker proxy branch body: %q", recording)
	}
	if !strings.Contains(recording, "traffic_search") {
		t.Fatalf("worker while recording should inject trafficTool: %q", recording)
	}
	if strings.Contains(recording, "traffic_refs") {
		t.Fatalf("worker bypassed shared optional evidence policy: %q", recording)
	}
	if !strings.Contains(recording, "中间产物输出规约") {
		t.Fatalf("worker missing artifact tail: %q", recording)
	}
	if !strings.Contains(recording, "外部交互标识最小化") {
		t.Fatalf("worker missing code-owned identity guidance: %q", recording)
	}
	// Egress proxy set but capture OFF (no CA): the ProxyAddr template branch still
	// renders, but the trafficTool block must NOT — those tools are not registered.
<<<<<<< ours
	egressOnly := workerSystem("127.0.0.1:8080", "", "/data", "/data", "worker-1", "")
=======
	egressOnly := workerSystem("127.0.0.1:8080", "", "/data", "/data", false)
>>>>>>> theirs
	if !strings.HasPrefix(egressOnly, "走代理 127.0.0.1:8080") {
		t.Fatalf("worker egress-only branch body: %q", egressOnly)
	}
	if strings.Contains(egressOnly, "traffic_search") {
		t.Fatalf("worker without recording must NOT inject trafficTool: %q", egressOnly)
	}
<<<<<<< ours
	noProxy := workerSystem("", "", "/data", "/data", "worker-1", "")
=======
	noProxy := workerSystem("", "", "/data", "/data", false)
>>>>>>> theirs
	if !strings.HasPrefix(noProxy, "手动") {
		t.Fatalf("worker no-proxy branch body: %q", noProxy)
	}
	if strings.Contains(noProxy, "traffic_search") {
		t.Fatalf("worker without proxy must NOT inject trafficTool: %q", noProxy)
	}
	isolation := workerSystem("", "", "/control-plane/data", "/control-plane/tasks/1/i2", true)
	if strings.Contains(isolation, "/control-plane/tasks/1/i2") {
		t.Fatalf("isolated worker must not receive control-plane work path: %q", isolation)
	}
	if !strings.Contains(isolation, "隔离 Runner 专属 scratch") {
		t.Fatalf("isolated worker missing runner artifact guidance: %q", isolation)
	}

	PromptOverride = func(string) (string, bool) { return "数据目录={{.DataDir}}", true }
	for name, system := range map[string]string{
		"worker":     workerSystem("", "", "/control-plane/data", "/control-plane/tasks/1/i2", true),
		"planner":    plannerSystem("拿下X", "/control-plane/data", "/control-plane/tasks/1", true),
		"main agent": mainAgentSystem(context.Background(), "拿下X", "/control-plane/data", "/control-plane/tasks/1", true),
	} {
		if strings.Contains(system, "/control-plane/") {
			t.Fatalf("isolated %s leaked DataDir through a prompt override: %q", name, system)
		}
	}
}

func TestPlannerPromptSchedulesUnassessedHoneypotCandidates(t *testing.T) {
	previous := PromptOverride
	PromptOverride = nil
	t.Cleanup(func() { PromptOverride = previous })

	prompt := plannerSystem("目标", "", "", false)
	if !strings.Contains(prompt, "needs_direct_probe=true") || !strings.Contains(prompt, "不是蜜罐结论") {
		t.Fatalf("planner prompt does not distinguish unassessed candidates from a verdict: %q", prompt)
	}
}

func TestTargetVisibleIdentityGuidanceForbidsWritingPlatformNameToTarget(t *testing.T) {
	previous := PromptOverride
	PromptOverride = nil
	t.Cleanup(func() { PromptOverride = previous })

	const want = "不得把 ARTEX、artex 等平台名称或近似字样输入、提交、写入、存储或保存到目标"
	guidance := targetVisibleIdentityGuidance()
	if !strings.Contains(guidance, want) || !strings.Contains(guidance, "test、pentest 等通用中性值或随机值") {
		t.Fatalf("identity guidance missing write prohibition: %q", guidance)
	}
	for name, system := range map[string]string{
		"worker":     workerSystem("", "", "/data", "/data", false),
		"planner":    plannerSystem("目标", "/data", "/data", false),
		"main agent": mainAgentSystem(context.Background(), "目标", "/data", "/data", false),
		"chat":       chatSystem("assistant", "/data", "/data"),
	} {
		if !strings.Contains(system, want) {
			t.Fatalf("%s system prompt missing write-prohibition identity guidance", name)
		}
	}
}

func TestHoneypotWorkerPromptUsesGenericHTTPControlPaths(t *testing.T) {
	for _, value := range []string{"/robots.txt", "/favicon.ico", "/login", "/.well-known/security.txt", "随机且唯一的不存在路径", "不是蜜罐特征"} {
		if !strings.Contains(targetHoneypotWorkerGuidance, value) {
			t.Fatalf("蜜罐 Worker 指引缺少通用 HTTP 观察要求 %q", value)
		}
	}
}
