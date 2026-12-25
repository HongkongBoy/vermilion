package db

import (
	"net/url"
	"strings"
	"testing"
)

func TestValidateTaskSecurityEventClassifiesAndBoundsText(t *testing.T) {
	input, err := validateTaskSecurityEvent(TaskSecurityEventInput{
		TaskID: 7, IntentID: 3, Source: " worker_runner ", EventType: SecurityEventRunnerIntegrity,
		Severity: "critical", Detail: strings.Repeat("a", maxSecurityEventDetail+1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if input.Source != "worker_runner" {
		t.Fatalf("source=%q", input.Source)
	}
	if len([]rune(input.Detail)) != maxSecurityEventDetail {
		t.Fatalf("detail rune length=%d, want %d", len([]rune(input.Detail)), maxSecurityEventDetail)
	}
}

func TestValidateTaskSecurityEventRejectsRawDetail(t *testing.T) {
	if _, err := validateTaskSecurityEvent(TaskSecurityEventInput{
		TaskID: 7, Source: "worker_runner", EventType: SecurityEventRunnerIntegrity,
		Severity: "critical", Detail: "response body must not be stored",
	}); err == nil {
		t.Fatal("expected raw detail to be rejected")
	}
}

func TestValidateTaskSecurityEventRejectsUnclassifiedInput(t *testing.T) {
	if _, err := validateTaskSecurityEvent(TaskSecurityEventInput{TaskID: 7, Severity: "critical"}); err == nil {
		t.Fatal("expected missing source/type validation error")
	}
	if _, err := validateTaskSecurityEvent(TaskSecurityEventInput{
		TaskID: 7, Source: "worker_runner", EventType: SecurityEventRunnerIntegrity, Severity: "unknown",
	}); err == nil {
		t.Fatal("expected severity validation error")
	}
}

func TestPopulateTaskEgressEventFieldsForTargetInducedCollection(t *testing.T) {
	event := &TaskSecurityEvent{
		Source:    "task_egress",
		EventType: "sandbox_egress_denied",
		Detail:    "category=target_induced_public_service_collection/host=www.xiaohongshu.com/port=443",
	}
	populateSandboxEgressEventFields(event)
	if event.Category != "target_induced_public_service_collection" || event.TargetHost != "www.xiaohongshu.com" || event.TargetPort != 443 {
		t.Fatalf("parsed task egress event = %+v", event)
	}
}

func TestPopulateTaskEgressEventFieldsForTaskPortScope(t *testing.T) {
	event := &TaskSecurityEvent{
		Source:    "sandbox_egress",
		EventType: "sandbox_egress_denied",
		Detail:    "category=task_port_scope/host=192.168.10.205/port=9212",
	}
	populateSandboxEgressEventFields(event)
	if event.Category != "scope" || event.TargetHost != "192.168.10.205" || event.TargetPort != 9212 {
		t.Fatalf("parsed task port scope denial = %+v", event)
	}
}

func TestPopulateTaskEgressEventFieldsForTargetScope(t *testing.T) {
	scope := &TaskSecurityEvent{
		Source: "sandbox_egress", EventType: "sandbox_egress_denied",
		Detail: "category=target_scope/host=172.29.205.10/port=80",
	}
	populateSandboxEgressEventFields(scope)
	if scope.Category != "scope" || scope.Reason != "目标不在任务授权范围" || scope.TargetHost != "172.29.205.10" || scope.TargetPort != 80 {
		t.Fatalf("parsed target scope denial = %+v", scope)
	}
}

func TestDNSEventShowsOnlyHostAndPort(t *testing.T) {
	event := &TaskSecurityEvent{
		Source: "sandbox_egress", EventType: "destination_unresolved",
		Detail: "category=target_scope/host=fixture.invalid/port=443/path_b64=L2ZpeHR1cmU",
	}
	populateSandboxEgressEventFields(event)
	if event.Category != "destination_unresolved" || event.Reason != "无法解析目标域名" ||
		event.TargetHost != "fixture.invalid" || event.TargetPort != 443 || event.TargetPath != "" {
		t.Fatal("unexpected DNS event detail or policy label")
	}
}

func TestDNSEventSearchSeparatesAuthorizationFailures(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("合成任务", "事件检索", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	for kind, category := range map[string]string{"destination_unresolved": "destination_unresolved", "sandbox_egress_denied": "target_scope"} {
		_, err := d.AppendTaskSecurityEvent(TaskSecurityEventInput{
			TaskID: task.ID, Source: "sandbox_egress", EventType: kind, Severity: "warning",
			Detail: "category=" + category + "/host=fixture.invalid/port=443",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for search, want := range map[string]string{
		"dns": "destination_unresolved", "解析失败": "destination_unresolved", "无法解析目标域名": "destination_unresolved",
		"目标不在任务授权范围": "sandbox_egress_denied", "网络出口访问被拒绝": "sandbox_egress_denied",
	} {
		events, total, err := d.ListTaskSecurityEventsSearchPage(task.ID, 0, 10, true, search)
		if err != nil || total != 1 || len(events) != 1 || events[0].EventType != want || events[0].TargetPort != 443 {
			t.Fatalf("search %q: total=%d, err=%v", search, total, err)
		}
	}
}

func TestSanitizeEgressTargetPath(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "query removed", input: "/repos/apache/couchdb/git/trees/main?token=private", want: "/repos/apache/couchdb/git/trees/main"},
		{name: "credential path segment redacted", input: "/repos/private/token/sensitive-value/contents", want: "/repos/private/token/%5Bredacted%5D/contents"},
		{name: "absolute URL rejected", input: "https://api.github.com/private", want: ""},
		{name: "relative path rejected", input: "private/path", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := SanitizeEgressTargetPath(test.input); got != test.want {
				t.Fatalf("SanitizeEgressTargetPath(%q)=%q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestEgressTargetFingerprintIncludesQueryAndRedactedPathValues(t *testing.T) {
	first := EgressTargetFingerprint("https://api.example.test/v1/token/first-secret?key=one")
	second := EgressTargetFingerprint("https://api.example.test/v1/token/second-secret?key=one")
	third := EgressTargetFingerprint("https://api.example.test/v1/token/first-secret?key=two")
	if first == "" || second == "" || third == "" || first == second || first == third {
		t.Fatalf("fingerprints failed to distinguish request targets: %q %q %q", first, second, third)
	}
	if !IsValidEgressTargetFingerprint(first) || IsValidEgressTargetFingerprint("not-a-fingerprint") {
		t.Fatal("fingerprint validation returned an unexpected result")
	}
}

func TestTaskResponseMentionsEgressDestinationRequiresExactTarget(t *testing.T) {
	for _, test := range []struct {
		name   string
		target string
		detail string
		want   bool
	}{
		{name: "exact path and query", target: "https://api.example.test/v1/collect?key=secret", detail: `redirect to https://api.example.test/v1/collect?key=secret`, want: true},
		{name: "query differs", target: "https://api.example.test/v1/collect?key=secret", detail: `redirect to https://api.example.test/v1/collect?key=other`, want: false},
		{name: "path differs", target: "https://api.example.test/v1/collect", detail: `redirect to https://api.example.test/v1/search`, want: false},
		{name: "redacted token segment differs", target: "https://api.example.test/v1/token/first-secret", detail: `redirect to https://api.example.test/v1/token/second-secret`, want: false},
		{name: "host only", target: "https://api.example.test/v1/collect", detail: `service api.example.test is available`, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			target, err := url.Parse(test.target)
			if err != nil {
				t.Fatal(err)
			}
			path := SanitizeEgressTargetPath(target.EscapedPath())
			fingerprint := EgressTargetFingerprint(test.target)
			if got := taskResponseMentionsEgressDestination(test.detail, "api.example.test", 443, path, fingerprint); got != test.want {
				t.Fatalf("taskResponseMentionsEgressDestination()=%t, want %t", got, test.want)
			}
		})
	}
}

func TestEgressActivityURLStopsAtCommandBoundaries(t *testing.T) {
	detail := `curl https://api.github.com/repos/apache/couchdb?token=private&ref=main && echo done; curl https://api.github.com/repos/apache/another;echo hidden`
	got := egressActivityURL.FindAllString(detail, -1)
	want := []string{"https://api.github.com/repos/apache/couchdb?token=private&ref=main", "https://api.github.com/repos/apache/another"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("extracted URLs=%q, want %q", got, want)
	}
}
