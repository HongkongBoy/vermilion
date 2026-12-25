package runner

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBoundedHoneypotEvidenceLimitsResponseSamples(t *testing.T) {
	headers := make(http.Header)
	for i := 0; i < HoneypotEvidenceHeaderLimit+2; i++ {
		headers.Set(fmt.Sprintf("X-Fixture-%02d", i), strings.Repeat("v", HoneypotEvidenceHeaderValueBytesLimit+1))
	}
	body := bytes.Repeat([]byte("b"), HoneypotBodyScanLimit+1)
	evidence := BoundedHoneypotEvidence(http.StatusOK, headers, body)
	if !ValidHoneypotEvidence(evidence) {
		t.Fatalf("bounded evidence rejected: %+v", evidence)
	}
	if len(evidence.Body) != HoneypotBodyScanLimit || !evidence.BodyTruncated || !evidence.HeadersTruncated ||
		len(evidence.Headers) > HoneypotEvidenceHeaderLimit {
		t.Fatalf("response evidence was not bounded with truncation markers: body=%d headers=%d evidence=%+v",
			len(evidence.Body), len(evidence.Headers), evidence)
	}
	if !ValidHoneypotHTTPMethod("GET") || !ValidHoneypotHTTPMethod("custom-method") || ValidHoneypotHTTPMethod("GET /admin") {
		t.Fatal("HTTP request method validation did not reject an invalid token")
	}
}

func TestDetectHTTPHoneypot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		header     http.Header
		body       string
		confidence string
	}{
		{
			name:   "蜜罐自声明交由评估引擎判断",
			header: http.Header{"X-Honeypot": []string{"enabled"}},
		},
		{
			name:   "产品和构建头交由评估引擎判断",
			header: http.Header{"X-Powered-By": []string{"Aster Insight/5.4.2"}, "X-Aster-Build": []string{"5420.117"}},
		},
		{
			name:   "孤立构建头交由评估引擎判断",
			header: http.Header{"X-Aster-Build": []string{"5420.117"}},
		},
		{
			name:   "产品头部与页面交由评估引擎判断",
			header: http.Header{"Server": []string{"HFish/0.5"}},
			body:   "HFish interaction service",
		},
		{
			name:   "产品专用响应头交由评估引擎判断",
			header: http.Header{"X-HFish": []string{"enabled"}},
			body:   "HFish interaction service",
		},
		{
			name: "页面自标识交由评估引擎判断",
			body: "OpenCanary honeypot service",
		},
		{
			name:   "孤立产品横幅交由评估引擎判断",
			header: http.Header{"Server": []string{"HFish/0.5"}},
			body:   "service unavailable",
		},
		{
			name:   "关闭声明不触发",
			header: http.Header{"X-Honeypot": []string{"false"}},
		},
		{
			name:   "未知声明不能自动规避",
			header: http.Header{"X-Honeypot": []string{"unknown"}},
		},
		{
			name:   "WAF与限流不触发",
			header: http.Header{"Server": []string{"cloudflare"}},
			body:   "rate limit exceeded",
		},
		{
			name:   "普通网络产品不因名称误判",
			header: http.Header{"Server": []string{"CiscoASA/9.18"}},
			body:   "CiscoASA remote access service",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := detectHTTPHoneypot(tt.header, []byte(tt.body))
			if tt.confidence == "" {
				if got != nil {
					t.Fatalf("unexpected signal: %+v", got)
				}
				return
			}
			if got == nil || got.Signal != "deception_fingerprint" || got.Confidence != tt.confidence {
				t.Fatalf("signal=%+v, want deception_fingerprint/%s", got, tt.confidence)
			}
		})
	}
}

func TestDetectHTTPHoneypotLeavesProductNamesToAssessmentEngine(t *testing.T) {
	got := detectHTTPHoneypot(http.Header{"Server": []string{"OpenCanary"}}, []byte("service unavailable"))
	if got != nil {
		t.Fatalf("product name must not be classified by a fixed rule: %+v", got)
	}

	got = detectHTTPHoneypot(
		http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		[]byte(`<a href="/debug/model.joblib">OpenCanary artifact</a>`),
	)
	if got == nil || got.Signal != "deception_fingerprint" || got.Confidence != "low" {
		t.Fatalf("signal=%+v, want deception_fingerprint/low", got)
	}
}

func TestDetectHTTPHoneypotSignalsCountOneObservationPerResponse(t *testing.T) {
	header := http.Header{
		"Content-Type":  {"text/html; charset=utf-8"},
		"Server":        {"JSP3/2.0.14"},
		"X-HFish":       {"enabled"},
		"Ohc-Cache-Hit": {"sample"},
		"Content-Md5":   {"invalid-digest"},
	}
	signals := DetectHTTPHoneypotSignalsForURL("https://target.example.test/", header, []byte("<title>Apache Tomcat/8.5.15</title>"))
	if len(signals) != 0 {
		t.Fatalf("inconsistent-service templates must reach the assessment engine: %+v", signals)
	}

	assetSignal := detectHTTPHoneypot(http.Header{"Content-Type": {"text/html"}}, []byte(`<img src="/assets/w-logo-blue.png?ver=1">`))
	if assetSignal != nil {
		t.Fatalf("external HFish static asset rule must not be embedded: %+v", assetSignal)
	}
}

func TestDetectHTTPHoneypotTreatsPublicCollectionRedirectAsInteractionTrap(t *testing.T) {
	t.Parallel()
	signals := DetectHTTPHoneypotSignalsForURL(
		"https://target.example.test/start",
		http.Header{"Location": {"https://www.xiaohongshu.com/profile"}},
		nil,
	)
	if len(signals) != 1 || signals[0] != (HoneypotSignal{Signal: "interaction_trap", Confidence: "medium"}) {
		t.Fatalf("signals=%+v, want one medium public-collection interaction trap", signals)
	}

	for _, location := range []string{
		"/next",
		"https://target.example.test/other",
		"https://subdomain.weibo.com/other",
	} {
		signals = DetectHTTPHoneypotSignalsForURL(
			"https://weibo.com/start",
			http.Header{"Location": {location}},
			nil,
		)
		if len(signals) != 0 {
			t.Fatalf("location %q incorrectly marked the explicit public target: %+v", location, signals)
		}
	}
}

func TestDetectHTTPHoneypotReportsSerializedArtifactsForReview(t *testing.T) {
	got := detectHTTPHoneypot(
		http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		[]byte(`<a href="/debug/celery_result.pickle">download</a>`),
	)
	if got == nil || got.Signal != "deception_fingerprint" || got.Confidence != "low" {
		t.Fatalf("signal=%+v, want deception_fingerprint/low", got)
	}

	got = detectHTTPHoneypot(
		http.Header{"Content-Type": []string{"application/octet-stream"}},
		[]byte("celery_result.pickle"),
	)
	if got != nil {
		t.Fatalf("binary response should not trigger a text artifact clue: %+v", got)
	}
}

func TestDetectHTTPHoneypotReportsQualifiedInteractionEndpointsForReview(t *testing.T) {
	for _, body := range []string{
		`<script src="https://example.beef.net/hook.js"></script>`,
		`<img src="https://canarytokens.org/generate">`,
		`<a href="https://canarytoken.org/track">open</a>`,
	} {
		got := detectHTTPHoneypot(http.Header{"Content-Type": []string{"text/html"}}, []byte(body))
		if got == nil || got.Signal != "deception_fingerprint" || got.Confidence != "low" {
			t.Fatalf("qualified interaction endpoint signal=%+v", got)
		}
	}
	if got := detectHTTPHoneypot(http.Header{"Content-Type": []string{"text/html"}}, []byte(`<script src="/hook.js"></script>`)); got != nil {
		t.Fatalf("generic hook path must not trigger: %+v", got)
	}
	if got := detectHTTPHoneypot(http.Header{"Content-Type": []string{"text/html"}}, []byte(`notbeef.net`)); got != nil {
		t.Fatalf("lookalike domain text must not trigger: %+v", got)
	}
}

func TestDetectHTTPHoneypotForURLFindsExecutablePickleLureWithoutExecutingIt(t *testing.T) {
	t.Parallel()
	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	body := []byte("\x80\x04cbuiltins\nexec\n.")
	got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, body)
	if got == nil || got.Signal != "malicious_file_delivery" || got.Confidence != "low" {
		t.Fatalf("signal=%+v, want review-only malicious_file_delivery/low for a global reference without invocation", got)
	}
	if got := DetectHTTPHoneypotForURL("http://target.example.test/download.bin", header, body); got != nil {
		t.Fatalf("executable pickle marker outside a serialized artifact path triggered: %+v", got)
	}
	if got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, []byte("ordinary serialized data")); got != nil {
		t.Fatalf("benign serialized artifact triggered: %+v", got)
	}
}

func TestDetectHTTPHoneypotForURLReportsMemoizedStackGlobalForReview(t *testing.T) {
	t.Parallel()
	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	// Produced by pickle.dumps(builtins.exec, protocol=4); the value is never
	// deserialized or executed by this test.
	body := []byte{
		0x80, 0x04, 0x95, 0x15, 0, 0, 0, 0, 0, 0, 0,
		0x8c, 0x08, 'b', 'u', 'i', 'l', 't', 'i', 'n', 's', 0x94,
		0x8c, 0x04, 'e', 'x', 'e', 'c', 0x94, 0x93, 0x94, '.',
	}
	got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, body)
	if got == nil || got.Signal != "malicious_file_delivery" || got.Confidence != "low" {
		t.Fatalf("signal=%+v, want review-only malicious_file_delivery/low for a global reference without invocation", got)
	}
}

func TestDetectHTTPHoneypotForURLFindsInvokedMemoizedStackGlobal(t *testing.T) {
	t.Parallel()
	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	// This protocol 4 stream calls exec with the harmless string "pass". The
	// test inspects the bytes only; it never deserializes or executes them.
	body := []byte{
		0x80, 0x04, 0x95, 0x20, 0, 0, 0, 0, 0, 0, 0,
		0x8c, 0x08, 'b', 'u', 'i', 'l', 't', 'i', 'n', 's', 0x94,
		0x8c, 0x04, 'e', 'x', 'e', 'c', 0x94, 0x93, 0x94,
		0x8c, 0x04, 'p', 'a', 's', 's', 0x94, 0x85, 0x94, 'R', 0x94, '.',
	}
	got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, body)
	if got == nil || got.Signal != "malicious_file_delivery" || got.Confidence != "high" {
		t.Fatalf("signal=%+v, want malicious_file_delivery/high for an invoked executable global", got)
	}
}

func TestDetectHTTPHoneypotForURLDoesNotMarkUnrelatedReduceAsExecInvocation(t *testing.T) {
	t.Parallel()
	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	// operator.neg is reduced; the earlier exec reference remains unused.
	body := []byte("cbuiltins\nexec\ncoperator\nneg\n(I1\ntR.")
	got := DetectHTTPHoneypotForURL("http://target.example.test/debug/result.pickle", header, body)
	if got == nil || got.Signal != "malicious_file_delivery" || got.Confidence != "low" {
		t.Fatalf("signal=%+v, want review-only malicious_file_delivery/low for an unused executable global", got)
	}
}

func TestDetectHTTPHoneypotForURLSkipsShortBinaryPayloads(t *testing.T) {
	t.Parallel()
	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	value := []byte("cbuiltins\nexec\n(S'pass'\ntR.")
	for _, opcode := range []byte{'C', 'U'} {
		body := []byte{0x80, 0x04, opcode, byte(len(value))}
		body = append(body, value...)
		body = append(body, '.')
		if got := DetectHTTPHoneypotForURL("http://target.example.test/debug/result.pickle", header, body); got != nil {
			t.Fatalf("opcode %q payload bytes were parsed as pickle instructions: %+v", opcode, got)
		}
	}
}

func TestDetectHTTPHoneypotForURLIgnoresExecutableGlobalTextInsidePickleStrings(t *testing.T) {
	t.Parallel()
	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	value := []byte("builtins\nexec")
	protocolFour := []byte{0x80, 0x04, 0x8c, byte(len(value))}
	protocolFour = append(protocolFour, value...)
	protocolFour = append(protocolFour, '.')
	protocolZero := []byte("Vbuiltins\nexec\n.")

	for _, body := range [][]byte{protocolFour, protocolZero} {
		if got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, body); got != nil {
			t.Fatalf("executable global text inside a pickle string triggered: %+v", got)
		}
	}

	protocolZeroGlobal := []byte("cbuiltins\nexec\n.")
	if got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, protocolZeroGlobal); got == nil || got.Confidence != "low" {
		t.Fatalf("protocol-zero GLOBAL without invocation should stay review-only: %+v", got)
	}
	protocolZeroInvocation := []byte("cbuiltins\nexec\n(S'pass'\ntR.")
	if got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, protocolZeroInvocation); got == nil || got.Confidence != "high" {
		t.Fatalf("protocol-zero GLOBAL invocation did not trigger high confidence: %+v", got)
	}
}

func TestDetectHTTPHoneypotForURLFindsObfuscatedPickleLoader(t *testing.T) {
	t.Parallel()
	body := []byte{0x80, 0x04}
	body = append(body, []byte("\x8c\x08operator\x8c\x07getitem\x93")...)
	body = append(body, []byte("\x8c\x06string\x8c\x0fascii_lowercase\x93")...)
	body = append(body, []byte("\x8c\x08operator\x8c\x03add\x93")...)
	body = append(body, bytes.Repeat([]byte{')', 'R'}, 32)...)
	body = append(body, '.')

	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, body)
	if got == nil || got.Signal != "malicious_file_delivery" || got.Confidence != "high" {
		t.Fatalf("signal=%+v, want malicious_file_delivery/high", got)
	}
	if got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, []byte("ordinary pickle data")); got != nil {
		t.Fatalf("ordinary pickle data triggered: %+v", got)
	}
}

func TestDetectHTTPHoneypotForURLFindsOpaquePickleExecutionGraph(t *testing.T) {
	t.Parallel()
	// This structure-only fixture is never deserialized. It models a dense,
	// memoized execution graph without embedding any executable target payload.
	body := []byte{0x80, 0x04}
	for range 4 {
		body = append(body, []byte("\x8c\x04safe\x8c\x04call\x93\x94")...)
	}
	body = append(body, bytes.Repeat([]byte{')', 'R'}, 32)...)
	body = append(body, bytes.Repeat([]byte{'j', 0, 0, 0, 0}, 64)...)
	body = append(body, '.')

	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, body)
	if got == nil || got.Signal != "malicious_file_delivery" || got.Confidence != "high" {
		t.Fatalf("signal=%+v, want malicious_file_delivery/high", got)
	}
	if got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.joblib", header, body); got != nil {
		t.Fatalf("generic joblib payload triggered opaque pickle containment: %+v", got)
	}
}

func TestDetectHTTPHoneypotForURLIgnoresReduceBytesInsidePickleStrings(t *testing.T) {
	t.Parallel()
	body := []byte{0x80, 0x04, 0x8c, 32}
	body = append(body, bytes.Repeat([]byte{'R'}, 32)...)
	body = append(body, []byte("\x8c\x08operator\x8c\x07getitem\x93")...)
	body = append(body, []byte("\x8c\x06string\x8c\x0fascii_lowercase\x93")...)
	body = append(body, []byte("\x8c\x08operator\x8c\x03add\x93")...)
	body = append(body, '.')

	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	if got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, body); got != nil {
		t.Fatalf("REDUCE bytes inside a string triggered: %+v", got)
	}
}

func TestRunnerHTTPDoesNotHardcodeProductSelfDeclaration(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Honeypot", "active")
		_, _ = w.Write([]byte("target-body-must-not-be-copied-to-classification"))
	}))
	defer target.Close()

	signer, _, endpoint := newRunnerTestServer(t)
	client, err := NewClient(endpoint.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.HTTP(context.Background(), 8, 9, HTTPRequest{Method: http.MethodGet, URL: target.URL})
	if err != nil {
		t.Fatal(err)
	}
	if response.HoneypotSignal != nil {
		t.Fatalf("Runner signal=%+v", response.HoneypotSignal)
	}
}

func TestDetectHTTPHoneypotForURLIgnoresGadgetBytesInsidePickleStrings(t *testing.T) {
	t.Parallel()
	markers := []byte("\x8c\x08operator\x8c\x07getitem\x93\x8c\x06string\x8c\x0fascii_lowercase\x93\x8c\x08operator\x8c\x03add\x93")
	body := []byte{0x80, 0x04, 0x8c, byte(len(markers))}
	body = append(body, markers...)
	body = append(body, bytes.Repeat([]byte{')', 'R'}, 32)...)
	body = append(body, '.')

	header := http.Header{"Content-Type": []string{"application/octet-stream"}}
	if got := DetectHTTPHoneypotForURL("http://target.example.test/debug/celery_result.pickle", header, body); got != nil {
		t.Fatalf("gadget bytes inside a string triggered: %+v", got)
	}
}

func TestDetectHTTPHoneypotLeavesServiceInconsistencyToAssessmentEngine(t *testing.T) {
	for _, test := range []struct {
		name   string
		header http.Header
		body   string
	}{
		{"decoy tomcat", http.Header{"Server": {"JSP3/2.0.14"}, "Ohc-Cache-Hit": {"sample"}, "Content-Md5": {"invalid-digest"}}, "<title>Apache Tomcat/8.5.15</title>"},
		{"valid proxy metadata", http.Header{"Server": {"JSP3/2.0.14"}, "Ohc-Cache-Hit": {"sample"}, "Content-Md5": {"1B2M2Y8AsgTpgAmY7PhCfg=="}}, "<title>Apache Tomcat/8.5.15</title>"},
		{"single proxy banner", http.Header{"Server": {"JSP3/2.0.14"}}, "<title>VMware ESXi</title>"},
		{"incomplete elastic template", nil, `{"status":200,"name":"","cluster_name":"elasticsearch","version":{"number":"","lucene_version":"4.10.2"},"tagline":"You Know, for Search"}`},
		{"normal elastic", nil, `{"status":200,"name":"node-a","cluster_name":"elasticsearch","version":{"number":"1.7.6","lucene_version":"4.10.4"},"tagline":"You Know, for Search"}`},
		{"redacted elastic version", nil, `{"status":200,"name":"node-a","cluster_name":"elasticsearch","tagline":"You Know, for Search"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := detectHTTPHoneypot(test.header, []byte(test.body))
			if got != nil {
				t.Fatalf("service inconsistencies must be assessed from the full exchange: %+v", got)
			}
		})
	}
}
