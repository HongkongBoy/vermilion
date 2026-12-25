package server

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

func TestTargetHoneypotFeatureSnapshotKeepsReusableFeaturesWithoutRawEvidence(t *testing.T) {
	t.Parallel()
	signal := agent.TargetHoneypotSignal{
		TaskID: 41, IntentID: 72, AssetID: 9, Port: 8443, Scheme: "HTTPS",
		Signal: "inconsistent_service", Confidence: "medium",
	}
	evidence := &targetHoneypotAssessmentEvidence{
		TargetURL:     "https://url-user:url-password@secret-host.invalid/api/orders/42/550e8400-e29b-41d4-a716-446655440000/abcdef012345?token=query-secret&key=query-value",
		RequestMethod: "post",
		RequestHeaders: map[string]string{
			"Authorization": "Bearer request-secret", "Cookie": "session=cookie-secret", "Content-Type": "application/json",
		},
		RequestBody:    "request-body-secret",
		ResponseStatus: 200,
		ResponseHeaders: map[string][]string{
			"Server": {"Cowrie 1.0"}, "X-Powered-By": {"PHP/8.3"}, "Content-Type": {"text/html; charset=utf-8"},
			"Set-Cookie": {"session=response-cookie-secret"}, "Location": {"/redirect?token=location-secret"},
			"WWW-Authenticate": {"Basic realm=\"realm-secret\""},
		},
		ResponseBody:          []byte("response-body-secret-unique-content"),
		ResponseBodyTruncated: false,
		HTTPProbeAttempted:    true,
		TCPProbeAvailable:     true,
		TCPProbeKind:          "redis_ping",
		TCPProbeResponse:      []byte("+PONG\r\n"),
		TCPProbeError:         "error-details-secret",
		TCPProbeTLS: &targetHoneypotTLSObservation{
			Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", ALPN: "http/1.1",
			Subject: "CN=subject-secret", Issuer: "issuer-secret", DNSNames: []string{"private.internal.invalid"},
			SHA256Fingerprint: strings.Repeat("a", 64),
		},
		Asset: &targetHoneypotAssetContext{
			AssetType: "service", AssetURL: "https://secret-host.invalid/", AssetIPs: []string{"192.0.2.44"},
			ServiceType: "web", ServiceName: "service-name-secret", PageTitle: "page-title-secret",
			HTTPStatusCode: 200, HTTPContentLength: 2048, FaviconMMH3: "1234567890",
			Technologies: []string{"technology-secret"},
			OpenServices: []targetHoneypotObservedService{{Port: 8443, Service: "https"}},
		},
		RelatedServices: []targetHoneypotLLMRelatedService{{}},
		RelatedFacts:    []targetHoneypotLLMRelatedFact{{}},
		RelatedActivity: []targetHoneypotLLMRelatedActivity{{}},
	}

	first, err := targetHoneypotFeatureSnapshot("WORKER", signal, evidence)
	if err != nil {
		t.Fatalf("create feature snapshot: %v", err)
	}
	second, err := targetHoneypotFeatureSnapshot("worker", signal, evidence)
	if err != nil {
		t.Fatalf("repeat feature snapshot: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("feature snapshot is not deterministic:\nfirst:  %s\nsecond: %s", first, second)
	}
	var snapshot targetHoneypotFeatureVector
	if err := json.Unmarshal(first, &snapshot); err != nil {
		t.Fatalf("decode feature snapshot: %v", err)
	}
	if snapshot.SchemaVersion != targetHoneypotFeatureSchemaVersion || snapshot.Source != "worker" || snapshot.Signal != "inconsistent_service" || snapshot.Confidence != "medium" {
		t.Fatalf("unexpected fixed labels: %+v", snapshot)
	}
	if snapshot.Endpoint.Port != 8443 || snapshot.Endpoint.Scheme != "https" || snapshot.Endpoint.ApplicationProtocol != "" {
		t.Fatalf("unexpected endpoint fields: %+v", snapshot.Endpoint)
	}
	if snapshot.HTTP == nil || snapshot.HTTP.Method != "POST" || snapshot.HTTP.ResponseStatus != 200 || !snapshot.HTTP.QueryPresent || snapshot.HTTP.QueryKeyCount != 2 {
		t.Fatalf("HTTP behavior features missing: %+v", snapshot.HTTP)
	}
	wantShapes := []string{"literal", "literal", "numeric", "uuid", "hex"}
	if snapshot.HTTP.PathSegmentCount != len(wantShapes) || strings.Join(snapshot.HTTP.PathSegmentShapes, ",") != strings.Join(wantShapes, ",") {
		t.Fatalf("unexpected path shape: %+v", snapshot.HTTP)
	}
	if snapshot.HTTP.ResponseContentType != "text/html" || snapshot.HTTP.ServerHeaderSHA256 == "" || snapshot.HTTP.ResponseBodySHA256 == "" || !snapshot.HTTP.ResponseBodyHashIsComplete {
		t.Fatalf("HTTP fingerprints missing or not normalized: %+v", snapshot.HTTP)
	}
	if snapshot.TCP == nil || snapshot.TCP.ResponseSHA256 == "" || !snapshot.TCP.Failed || snapshot.TCP.TLSVersion != "TLS_1.3" || snapshot.TCP.TLSALPN != "http/1.1" {
		t.Fatalf("TCP/TLS behavior features missing: %+v", snapshot.TCP)
	}
	if snapshot.Asset == nil || snapshot.Asset.PageTitleSHA256 == "" || len(snapshot.Asset.TechnologiesSHA256) != 1 || snapshot.Asset.RelatedServiceCount != 1 {
		t.Fatalf("asset fingerprints missing: %+v", snapshot.Asset)
	}

	encoded := string(first)
	for _, raw := range []string{
		"secret-host.invalid", "url-user", "url-password", "api/orders/42", "query-secret", "query-value", "request-secret",
		"cookie-secret", "request-body-secret", "response-body-secret", "response-cookie-secret", "location-secret",
		"realm-secret", "subject-secret", "issuer-secret", "private.internal.invalid", "service-name-secret", "page-title-secret",
		"technology-secret", "192.0.2.44", "error-details-secret", "Cowrie 1.0", "PHP/8.3",
	} {
		if strings.Contains(encoded, raw) {
			t.Errorf("feature snapshot contains raw evidence value %q", raw)
		}
	}
	if strings.Contains(encoded, `"decision"`) || strings.Contains(encoded, `"classification"`) {
		t.Fatalf("feature snapshot must not contain an online verdict: %s", encoded)
	}
}

func TestTargetHoneypotEvidenceWithAssetAddsReusableScopedFeatures(t *testing.T) {
	t.Parallel()
	statusCode := 200
	contentLength := int64(1536)
	asset := &db.Asset{
		ID: 9, Type: "service", URL: "https://user:password@private.example/",
		IP: "192.0.2.44", ServiceType: "web", ServiceName: "private-service",
		PageTitle: "private title", FaviconMMH3: "1234567890",
		Technologies: []string{"private technology"},
		OpenPorts:    []map[string]any{{"port": 8443, "service": "https"}},
		StatusCode:   &statusCode, ContentLength: &contentLength,
	}
	original := &targetHoneypotAssessmentEvidence{HTTPProbeAttempted: true}
	enriched := targetHoneypotEvidenceWithAsset(original, asset)
	if enriched == original || original.Asset != nil || !enriched.HTTPProbeAttempted {
		t.Fatalf("asset enrichment must copy the evidence without mutating its caller: original=%+v enriched=%+v", original, enriched)
	}

	signal := agent.TargetHoneypotSignal{
		TaskID: 41, IntentID: 72, AssetID: asset.ID, Port: 8443, Scheme: "https",
		Signal: "service_observation", Confidence: "low",
	}
	encoded, err := targetHoneypotFeatureSnapshot("worker", signal, enriched)
	if err != nil {
		t.Fatalf("create enriched feature snapshot: %v", err)
	}
	var snapshot targetHoneypotFeatureVector
	if err := json.Unmarshal(encoded, &snapshot); err != nil {
		t.Fatalf("decode enriched feature snapshot: %v", err)
	}
	if snapshot.Asset == nil || snapshot.Asset.AssetTypeSHA256 != targetHoneypotFeatureStringHash("service") ||
		snapshot.Asset.ServiceTypeSHA256 != targetHoneypotFeatureStringHash("web") ||
		snapshot.Asset.ServiceNameSHA256 != targetHoneypotFeatureStringHash("private-service") ||
		snapshot.Asset.PageTitleSHA256 != targetHoneypotFeatureStringHash("private title") ||
		snapshot.Asset.FaviconMMH3 != "1234567890" || len(snapshot.Asset.TechnologiesSHA256) != 1 ||
		snapshot.Asset.OpenServiceCount != 1 || snapshot.Asset.ObservedHTTPStatus != statusCode ||
		snapshot.Asset.ObservedHTTPContentLen != contentLength {
		t.Fatalf("reusable asset features missing: %+v", snapshot.Asset)
	}
	for _, raw := range []string{"private.example", "user", "password", "192.0.2.44", "private-service", "private title", "private technology"} {
		if strings.Contains(string(encoded), raw) {
			t.Errorf("feature snapshot contains raw asset value %q", raw)
		}
	}
}

func TestTargetHoneypotFeatureSnapshotAcceptsBoundedUnlistedProtocol(t *testing.T) {
	t.Parallel()
	signal := agent.TargetHoneypotSignal{
		TaskID: 41, IntentID: 72, AssetID: 9, Port: 5683, Scheme: "tcp",
		ApplicationProtocol: " CoAP v2/custom ", Signal: "service_observation", Confidence: "low",
	}
	encoded, err := targetHoneypotFeatureSnapshot("worker", signal, nil)
	if err != nil {
		t.Fatalf("create feature snapshot for an unlisted protocol: %v", err)
	}
	var snapshot targetHoneypotFeatureVector
	if err := json.Unmarshal(encoded, &snapshot); err != nil {
		t.Fatalf("decode feature snapshot: %v", err)
	}
	if snapshot.Endpoint.ApplicationProtocol != "coap_v2/custom" {
		t.Fatalf("application protocol=%q, want normalized generic token", snapshot.Endpoint.ApplicationProtocol)
	}

	signal.ApplicationProtocol = "redis://user:secret@host"
	encoded, err = targetHoneypotFeatureSnapshot("worker", signal, nil)
	if err != nil {
		t.Fatalf("unsafe optional protocol metadata should not reject the snapshot: %v", err)
	}
	if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "host") {
		t.Fatalf("unsafe protocol metadata was persisted: %s", encoded)
	}
	snapshot = targetHoneypotFeatureVector{}
	if err := json.Unmarshal(encoded, &snapshot); err != nil {
		t.Fatalf("decode sanitized feature snapshot: %v", err)
	}
	if snapshot.Endpoint.ApplicationProtocol != "" {
		t.Fatalf("unsafe protocol metadata should be omitted, got %q", snapshot.Endpoint.ApplicationProtocol)
	}
}

func TestTargetHoneypotReviewedSummaryUsesFeaturesWithoutAssessmentInput(t *testing.T) {
	t.Parallel()
	snapshots := []byte(`[{"schema_version":4,"source":"worker","signal":"deception_fingerprint","confidence":"high","endpoint":{"port":9200,"scheme":"tcp","application_protocol":"redis"},"tcp":{"response_sha256":"fixture-fingerprint"}}]`)
	got, ok := targetHoneypotReviewedSummaryFromFeatures(snapshots)
	if !ok || got.TransportProtocol != "tcp" || got.ApplicationProtocol != "redis" {
		t.Fatalf("feature-only reviewed summary=%+v available=%t", got, ok)
	}
	if got.Port != 0 || got.Confidence != "" || len(got.SignalIDs) != 0 || got.TCPResponse != "" {
		t.Fatalf("feature-only example exposed endpoint or classifier labels: %+v", got)
	}
}

func TestTargetHoneypotFeatureHeaderNamesAreSortedAndBounded(t *testing.T) {
	t.Parallel()
	got := targetHoneypotFeatureHeaderNames(map[string]string{
		"X-Test": "value", "authorization": "secret", "Cookie": "secret", "Bad Header": "ignored",
	})
	if strings.Join(got, ",") != "authorization,cookie,x-test" {
		t.Fatalf("unexpected request header features: %#v", got)
	}
	if got := targetHoneypotFeatureProtocolToken("TLS 1.3", 32); got != "TLS_1.3" {
		t.Fatalf("TLS version token=%q", got)
	}
}

func TestTargetHoneypotFeatureBodyStructureMatchesDynamicJSONAndHTML(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		contentType string
		first       string
		second      string
	}{
		{
			name:        "json values",
			contentType: "application/json",
			first:       `{"session":"abc123","user":{"id":101,"name":"alice"},"state":"running"}`,
			second:      `{"session":"xyz789","user":{"id":902,"name":"bob"},"state":"done"}`,
		},
		{
			name:        "html text and attributes",
			contentType: "text/html",
			first:       `<html><head><title>alpha</title></head><body><form action="/a"><input name="user" value="alice"><button>enter</button></form></body></html>`,
			second:      `<html><head><title>beta</title></head><body><form action="/b"><input name="user" value="bob"><button>continue</button></form></body></html>`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			first := targetHoneypotFeatureHTTPBodyForTest(t, test.contentType, test.first)
			second := targetHoneypotFeatureHTTPBodyForTest(t, test.contentType, test.second)
			firstHash := first.HTTP.ResponseBodyStructureSHA256
			secondHash := second.HTTP.ResponseBodyStructureSHA256
			if firstHash == "" || firstHash != secondHash {
				t.Fatalf("dynamic values changed structural signature: first=%q second=%q", firstHash, secondHash)
			}
			if first.HTTP.ResponseBodySHA256 == second.HTTP.ResponseBodySHA256 {
				t.Fatal("exact body fingerprints unexpectedly matched for different bodies")
			}
			kinds, score := targetHoneypotFeatureSnapshotSimilarity(*first, *second)
			if score < 3 || !containsTestString(kinds, "http.response_body_structure_match") {
				t.Fatalf("dynamic body structure was not reusable: kinds=%v score=%d", kinds, score)
			}
			encoded, err := json.Marshal(first)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), test.first) || strings.Contains(string(encoded), "alice") || strings.Contains(string(encoded), "abc123") {
				t.Fatalf("feature snapshot retained raw response values: %s", encoded)
			}
		})
	}
}

func TestTargetHoneypotFeatureBodyStructureSeparatesJSONShapes(t *testing.T) {
	t.Parallel()
	first := targetHoneypotFeatureHTTPBodyForTest(t, "application/json", `{"session":"abc123","user":{"id":101,"name":"alice"}}`)
	second := targetHoneypotFeatureHTTPBodyForTest(t, "application/json", `{"session":"xyz789","users":[{"id":902,"name":"bob"}]}`)
	if first.HTTP.ResponseBodyStructureSHA256 == "" || second.HTTP.ResponseBodyStructureSHA256 == "" {
		t.Fatal("JSON structure signature was not generated")
	}
	if first.HTTP.ResponseBodyStructureSHA256 == second.HTTP.ResponseBodyStructureSHA256 {
		t.Fatal("different JSON key and nesting shapes received the same signature")
	}
}

func TestTargetHoneypotTextResponseShapeIsWeakAndPrivacyPreserving(t *testing.T) {
	t.Parallel()
	first := targetHoneypotFeatureHTTPBodyForTest(t, "text/plain; charset=utf-8", "Service error for session 1234")
	second := targetHoneypotFeatureHTTPBodyForTest(t, "text/plain; charset=utf-8", "Service error for session 9876")
	if first.HTTP.ResponseTextShapeSHA256 == "" || first.HTTP.ResponseTextShapeSHA256 != second.HTTP.ResponseTextShapeSHA256 {
		t.Fatalf("dynamic text values did not preserve their shape: first=%+v second=%+v", first.HTTP, second.HTTP)
	}
	if first.HTTP.ResponseBodySHA256 == second.HTTP.ResponseBodySHA256 {
		t.Fatal("different text bodies unexpectedly shared an exact fingerprint")
	}
	if got := targetHoneypotFeatureHTTPBodyForTest(t, "application/octet-stream", "Service error for session 1234"); got.HTTP.ResponseTextShapeSHA256 != "" {
		t.Fatalf("binary media type received a plain-text shape: %+v", got.HTTP)
	}
	if got := targetHoneypotHTTPFeatures(&targetHoneypotAssessmentEvidence{
		HTTPProbeAttempted: true, ResponseHeaders: map[string][]string{"Content-Type": {"text/plain"}},
		ResponseBody: []byte("Service error for session 1234"), ResponseBodyTruncated: true,
	}); got.ResponseTextShapeSHA256 != "" {
		t.Fatalf("truncated text response received a reusable shape: %+v", got)
	}

	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal text features: %v", err)
	}
	if strings.Contains(string(encoded), "Service error for session 1234") || strings.Contains(string(encoded), "1234") {
		t.Fatalf("raw text response was persisted in the feature snapshot: %s", encoded)
	}
	onlyTextShape := func(source targetHoneypotFeatureVector) targetHoneypotFeatureVector {
		return targetHoneypotFeatureVector{HTTP: &targetHoneypotHTTPFeatureSnapshot{
			ResponseTextShapeSHA256: source.HTTP.ResponseTextShapeSHA256,
		}}
	}
	kinds, score := targetHoneypotFeatureSnapshotSimilarity(onlyTextShape(*first), onlyTextShape(*second))
	if score != 1 || !containsTestString(kinds, "http.response_text_shape_match") ||
		targetHoneypotReviewedFeatureHasAnchor(kinds) || !validTargetHoneypotFeatureMatchKind("http.response_text_shape_match") {
		t.Fatalf("plain-text shape must remain weak and non-anchor: kinds=%v score=%d", kinds, score)
	}
}

func TestTargetHoneypotHTMLStructureSimilarityIsWeakAndPrivacyPreserving(t *testing.T) {
	t.Parallel()
	first := targetHoneypotFeatureHTTPBodyForTest(t, "text/html", `<html><head><title>alpha</title></head><body><main class="wrap"><form action="/first"><input type="text" name="user"><button>enter</button></form></main></body></html>`)
	second := targetHoneypotFeatureHTTPBodyForTest(t, "text/html", `<html><head><title>beta</title></head><body><main id="wrap"><form action="/second"><input type="password" name="user"><button>open</button></form><footer data-status="ready">status</footer></main></body></html>`)
	if first.HTTP.ResponseBodyStructureSHA256 == "" || first.HTTP.ResponseBodyStructureSHA256 == second.HTTP.ResponseBodyStructureSHA256 {
		t.Fatal("slightly different HTML structures should not share the exact structure fingerprint")
	}
	if len(first.HTTP.ResponseBodyStructureTokensSHA256) < 5 || len(second.HTTP.ResponseBodyStructureTokensSHA256) < 5 {
		t.Fatal("bounded HTML structure tokens were not extracted")
	}
	for _, token := range append(first.HTTP.ResponseBodyStructureTokensSHA256, second.HTTP.ResponseBodyStructureTokensSHA256...) {
		if !validTargetHoneypotSHA256(token) {
			t.Fatalf("HTML structure token is not a SHA-256 fingerprint: %q", token)
		}
	}
	kinds, score := targetHoneypotFeatureSnapshotSimilarity(*first, *second)
	if !containsTestString(kinds, "http.response_body_structure_similar") || containsTestString(kinds, "http.response_body_structure_match") || score < 4 {
		t.Fatalf("near-match did not produce only a weak structure clue plus same exchange context: kinds=%v score=%d", kinds, score)
	}
	if !targetHoneypotReviewedFeatureHasAnchor(kinds) {
		t.Fatalf("HTML near-match plus matching status and MIME type should be usable for reviewed-case retrieval: %v", kinds)
	}

	unrelated := targetHoneypotFeatureHTTPBodyForTest(t, "text/html", `<html><body><article><table><tr><td><pre>other</pre></td></tr></table></article></body></html>`)
	if targetHoneypotFeatureHashListsSimilar(first.HTTP.ResponseBodyStructureTokensSHA256, unrelated.HTTP.ResponseBodyStructureTokensSHA256) {
		t.Fatal("different HTML structures were treated as a near-match")
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"alpha", "/first", "/second", "enter", "open"} {
		if strings.Contains(string(encoded), value) {
			t.Fatalf("raw HTML content leaked into structure features: %s", encoded)
		}
	}
}

func TestTargetHoneypotReviewedFeatureRequiresReusableAnchor(t *testing.T) {
	t.Parallel()
	if targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_header_shape_similar", "http.content_type_match"}) {
		t.Fatal("generic header and content-type overlap alone qualified a reviewed sample")
	}
	if !targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_match"}) {
		t.Fatal("dynamic body structure did not qualify as a reusable feature anchor")
	}
	if targetHoneypotReviewedFeatureHasAnchor([]string{"tcp.response_short_text_shape_match"}) {
		t.Fatal("short TCP text shape alone qualified as a reusable feature anchor")
	}
	if targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_similar"}) {
		t.Fatal("HTML near-match alone qualified as a reviewed sample anchor")
	}
	if targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_similar", "http.response_status_match"}) ||
		targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_similar", "http.content_type_match"}) {
		t.Fatal("HTML near-match qualified without both matching status and MIME type")
	}
	if !targetHoneypotReviewedFeatureHasAnchor([]string{"http.response_body_structure_similar", "http.response_status_match", "http.content_type_match"}) {
		t.Fatal("HTML near-match with matching status and MIME type was not recognized as a composite anchor")
	}
}

func targetHoneypotFeatureHTTPBodyForTest(t *testing.T, contentType, body string) *targetHoneypotFeatureVector {
	t.Helper()
	port := 8080
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, Port: &port, Scheme: "http",
		Signal: "service_observation", Confidence: "low",
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TargetURL: "http://target.example.test/", RequestMethod: "GET", ResponseStatus: 200,
		ResponseHeaders: map[string][]string{"Content-Type": {contentType}}, ResponseBody: []byte(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := targetHoneypotFeatureSnapshotFromSummary(summary)
	if snapshot == nil || snapshot.HTTP == nil {
		t.Fatal("response did not produce HTTP feature snapshot")
	}
	return snapshot
}

func TestTargetHoneypotRedirectEvidenceReachesAssessmentAndReusableFeatures(t *testing.T) {
	port := 8080
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, Port: &port, Scheme: "http",
		Signal: "service_observation", Confidence: "low",
	}
	destinations := []string{"collector.example.test:443", "forms.example.test:8443"}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		ObservedRedirectDestinations: destinations,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(summary.ObservedRedirectDestinations, destinations) {
		t.Fatalf("LLM redirect destinations=%v, want %v", summary.ObservedRedirectDestinations, destinations)
	}
	evidence, available, err := targetHoneypotAssessmentEvidenceFromSummary(summary)
	if err != nil || !available || !reflect.DeepEqual(evidence.ObservedRedirectDestinations, destinations) {
		t.Fatalf("reconstructed redirect evidence=%+v, available=%v, err=%v", evidence, available, err)
	}
	snapshot := targetHoneypotFeatureSnapshotFromSummary(summary)
	if snapshot == nil || !reflect.DeepEqual(snapshot.RedirectDestinationsSHA256, targetHoneypotFeatureStringHashes(destinations)) {
		t.Fatalf("redirect feature snapshot=%+v", snapshot)
	}
	previous := *snapshot
	kinds, score := targetHoneypotFeatureSnapshotSimilarity(*snapshot, previous)
	if score < 2 || !containsTestString(kinds, "http.redirect_destination_match") {
		t.Fatalf("matching redirect destinations were not reusable features: kinds=%v score=%d", kinds, score)
	}
	if targetHoneypotReviewedFeatureHasAnchor([]string{"http.redirect_destination_match"}) {
		t.Fatal("redirect destination similarity alone qualified as a reviewed-case anchor")
	}

	invalid := summary
	invalid.ObservedRedirectDestinations = []string{"collector.example.test/not-a-port"}
	if err := validateTargetHoneypotLLMSummary(invalid); err == nil {
		t.Fatal("invalid redirect endpoint was accepted in LLM assessment input")
	}
}

func TestTargetHoneypotResponseHeaderTruncationReachesLLMAssessment(t *testing.T) {
	port := 8080
	risk := &db.TaskTargetHoneypot{ID: 1, TaskID: 2, Port: &port, Scheme: "http", Signal: "service_observation", Confidence: "low"}
	evidence := &targetHoneypotAssessmentEvidence{
		TargetURL: "http://target.example.test:8080/login", RequestMethod: "GET", ResponseStatus: 200,
		ResponseHeaders: map[string][]string{"Content-Type": {"text/html"}}, ResponseHeadersTruncated: true,
		ResponseBody: []byte("<form>"), HTTPProbeAttempted: true,
	}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, evidence)
	if err != nil || !summary.ResponseHeadersTruncated {
		t.Fatalf("LLM summary lost response header truncation: summary=%+v err=%v", summary, err)
	}
	reconstructed, available, err := targetHoneypotAssessmentEvidenceFromSummary(summary)
	if err != nil || !available || reconstructed == nil || !reconstructed.ResponseHeadersTruncated {
		t.Fatalf("reconstructed evidence lost response header truncation: evidence=%+v available=%v err=%v", reconstructed, available, err)
	}
}

func TestTargetHoneypotReviewedFeatureMatchesAcrossPorts(t *testing.T) {
	t.Parallel()
	port := 10000
	risk := &db.TaskTargetHoneypot{
		ID: 1, TaskID: 2, Port: &port, Scheme: "http",
		Signal: "service_observation", Confidence: "low",
	}
	evidence := &targetHoneypotAssessmentEvidence{
		TargetURL: "http://target.example.test/", RequestMethod: "GET",
		ResponseStatus: 200, ResponseHeaders: map[string][]string{
			"Content-Type": {"text/html; charset=utf-8"}, "Server": {"generic-server"},
		},
		ResponseBody: []byte("same normalized behavior"),
	}
	current, err := targetHoneypotLLMSummaryForRisk(risk, evidence)
	if err != nil {
		t.Fatal(err)
	}
	baseSnapshot := targetHoneypotFeatureSnapshotFromSummary(current)
	if baseSnapshot == nil {
		t.Fatal("current summary did not produce a reusable feature snapshot")
	}
	baseSnapshot.Endpoint.Port = 9200
	baseSnapshot.Source = "planner"
	baseSnapshot.Signal = "inconsistent_service"
	baseSnapshot.Confidence = "high"
	firstPortSnapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	kinds, score := targetHoneypotReviewedFeatureMatches(current, firstPortSnapshot)
	if score < 5 || !containsTestString(kinds, "http.response_body_fingerprint_match") {
		t.Fatalf("matching behavior was not found across ports: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.Endpoint.Port = port
	secondPortSnapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	kindsSamePort, scoreSamePort := targetHoneypotReviewedFeatureMatches(current, secondPortSnapshot)
	if scoreSamePort != score || !reflect.DeepEqual(kindsSamePort, kinds) {
		t.Fatalf("port changed feature similarity: different-port=%v/%d same-port=%v/%d", kinds, score, kindsSamePort, scoreSamePort)
	}

	baseSnapshot.SchemaVersion = 1
	legacySnapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, legacySnapshot); score != scoreSamePort || !reflect.DeepEqual(kinds, kindsSamePort) {
		t.Fatalf("legacy v1 snapshot was not reused: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 2
	legacyV2Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, legacyV2Snapshot); score != scoreSamePort || !reflect.DeepEqual(kinds, kindsSamePort) {
		t.Fatalf("legacy v2 snapshot was not reused: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 3
	legacyV3Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, legacyV3Snapshot); score != scoreSamePort || !reflect.DeepEqual(kinds, kindsSamePort) {
		t.Fatalf("legacy v3 snapshot was not reused: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 4
	legacyV4Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, legacyV4Snapshot); score != scoreSamePort || !reflect.DeepEqual(kinds, kindsSamePort) {
		t.Fatalf("legacy v4 snapshot was not reused: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 5
	legacyV5Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, legacyV5Snapshot); score != scoreSamePort || !reflect.DeepEqual(kinds, kindsSamePort) {
		t.Fatalf("legacy v5 snapshot was not reused: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 6
	legacyV6Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, legacyV6Snapshot); score == 0 || len(kinds) == 0 {
		t.Fatalf("v6 feature snapshot was not accepted: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 7
	currentV7Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, currentV7Snapshot); score == 0 || len(kinds) == 0 {
		t.Fatalf("v7 feature snapshot was not accepted: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 8
	currentV8Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, currentV8Snapshot); score == 0 || len(kinds) == 0 {
		t.Fatalf("v8 feature snapshot was not accepted: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 9
	currentV9Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, currentV9Snapshot); score == 0 || len(kinds) == 0 {
		t.Fatalf("v9 feature snapshot was not accepted: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 10
	currentV10Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, currentV10Snapshot); score == 0 || len(kinds) == 0 {
		t.Fatalf("v10 feature snapshot was not accepted: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = 11
	currentV11Snapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, currentV11Snapshot); score == 0 || len(kinds) == 0 {
		t.Fatalf("v11 feature snapshot was not accepted: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = targetHoneypotFeatureSchemaVersion
	currentVersionSnapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, currentVersionSnapshot); score == 0 || len(kinds) == 0 {
		t.Fatalf("current feature version was not accepted: kinds=%v score=%d", kinds, score)
	}

	baseSnapshot.SchemaVersion = targetHoneypotFeatureSchemaVersion + 1
	unsupportedSnapshot, err := json.Marshal([]targetHoneypotFeatureVector{*baseSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(current, unsupportedSnapshot); score != 0 || len(kinds) != 0 {
		t.Fatalf("unsupported feature version was used: kinds=%v score=%d", kinds, score)
	}

	risk.ApplicationProtocol = "redis"
	protocolSummary, err := targetHoneypotLLMSummaryForRisk(risk)
	if err != nil {
		t.Fatal(err)
	}
	protocolOnly := targetHoneypotFeatureVector{
		SchemaVersion: targetHoneypotFeatureSchemaVersion,
		Endpoint:      targetHoneypotFeatureEndpoint{Scheme: "http", ApplicationProtocol: "redis"},
	}
	protocolOnlyJSON, err := json.Marshal([]targetHoneypotFeatureVector{protocolOnly})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(protocolSummary, protocolOnlyJSON); score != 3 ||
		!containsTestString(kinds, "endpoint.transport_match") ||
		!containsTestString(kinds, "endpoint.application_protocol_match") ||
		targetHoneypotReviewedFeatureHasAnchor(kinds) {
		t.Fatalf("protocol context should rank a matching example without acting as a feature anchor: kinds=%v score=%d", kinds, score)
	}

	protocolOnly.Endpoint.ApplicationProtocol = "mysql"
	protocolOnlyJSON, err = json.Marshal([]targetHoneypotFeatureVector{protocolOnly})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, score := targetHoneypotReviewedFeatureMatches(protocolSummary, protocolOnlyJSON); score != 1 ||
		containsTestString(kinds, "endpoint.application_protocol_match") ||
		targetHoneypotReviewedFeatureHasAnchor(kinds) {
		t.Fatalf("different application protocols must not share the protocol match: kinds=%v score=%d", kinds, score)
	}
}

func TestTargetHoneypotSetCookieShapesOmitCookieValues(t *testing.T) {
	t.Parallel()
	firstValue := "abcdef0123456789abcdef0123456789"
	secondValue := "0123456789abcdef0123456789abcdef"
	first := targetHoneypotSetCookieShapes(map[string][]string{
		"Set-Cookie": {"session=" + firstValue + "; Path=/private; HttpOnly; Secure; SameSite=Lax"},
	})
	second := targetHoneypotSetCookieShapes(map[string][]string{
		"set-cookie": {"session=" + secondValue + "; Path=/different; Secure; SameSite=Strict; HttpOnly"},
	})
	if !reflect.DeepEqual(first, second) || len(first) != 1 {
		t.Fatalf("randomized cookie values or attribute values changed the structural feature: first=%v second=%v", first, second)
	}
	if first[0] != "value=hex:32-63;attrs=httponly,path,samesite,secure;other_attributes=0" {
		t.Fatalf("unexpected cookie shape: %q", first[0])
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal cookie shape: %v", err)
	}
	if strings.Contains(string(encoded), firstValue) || strings.Contains(string(encoded), secondValue) ||
		strings.Contains(string(encoded), "/private") || strings.Contains(string(encoded), "/different") {
		t.Fatalf("cookie values or attribute values leaked into the feature: %s", encoded)
	}
	if !validTargetHoneypotSetCookieShape(first[0]) ||
		validTargetHoneypotSetCookieShape("value=hex:32-63;attrs=instruction;other_attributes=0") {
		t.Fatal("cookie shape validation accepted an unsafe or malformed value")
	}
}

func TestTargetHoneypotCookieShapeIsWeakAndNotAnAnchor(t *testing.T) {
	t.Parallel()
	makeSnapshot := func(cookie string) *targetHoneypotFeatureVector {
		port := 18001
		risk := &db.TaskTargetHoneypot{
			ID: 1, TaskID: 2, Port: &port, Scheme: "http",
			Signal: "service_observation", Confidence: "low",
		}
		summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
			TargetURL: "http://target.example.test/", RequestMethod: "GET", ResponseStatus: 200,
			ResponseHeaders: map[string][]string{
				"Set-Cookie":   {cookie},
				"Content-Type": {"text/plain"},
			},
			ResponseBody: []byte("same body"),
		})
		if err != nil {
			t.Fatalf("create cookie assessment summary: %v", err)
		}
		return targetHoneypotFeatureSnapshotFromSummary(summary)
	}

	first := makeSnapshot("sid=abcdef0123456789abcdef0123456789; HttpOnly; Secure")
	second := makeSnapshot("sid=0123456789abcdef0123456789abcdef; Secure; HttpOnly")
	if first == nil || second == nil || first.HTTP == nil || second.HTTP == nil ||
		!reflect.DeepEqual(first.HTTP.SetCookieShapeSHA256, second.HTTP.SetCookieShapeSHA256) {
		t.Fatal("randomized cookie values did not produce a reusable hashed shape")
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal reusable features: %v", err)
	}
	if strings.Contains(string(encoded), "abcdef0123456789abcdef0123456789") {
		t.Fatalf("raw cookie value was persisted: %s", encoded)
	}

	onlyCookie := func(source targetHoneypotFeatureVector) targetHoneypotFeatureVector {
		return targetHoneypotFeatureVector{HTTP: &targetHoneypotHTTPFeatureSnapshot{
			SetCookieShapeSHA256: source.HTTP.SetCookieShapeSHA256,
		}}
	}
	kinds, score := targetHoneypotFeatureSnapshotSimilarity(onlyCookie(*first), onlyCookie(*second))
	if score != 1 || !containsTestString(kinds, "http.set_cookie_shape_match") ||
		targetHoneypotReviewedFeatureHasAnchor(kinds) {
		t.Fatalf("cookie shape must remain weak and non-anchor: kinds=%v score=%d", kinds, score)
	}
}

func TestTargetHoneypotResponseHeaderValueShapesAreReusableAndWeak(t *testing.T) {
	t.Parallel()
	makeSnapshot := func(values []string) *targetHoneypotFeatureVector {
		port := 8080
		risk := &db.TaskTargetHoneypot{
			ID: 1, TaskID: 2, Port: &port, Scheme: "http",
			Signal: "service_observation", Confidence: "low",
		}
		summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
			TargetURL: "http://target.example.test/", RequestMethod: "GET", ResponseStatus: 200,
			ResponseHeaders: map[string][]string{
				"X-Canary-State": {values[0]},
				"X-Trace-Key":    {values[1]},
			},
		})
		if err != nil {
			t.Fatalf("create header-shape summary: %v", err)
		}
		return targetHoneypotFeatureSnapshotFromSummary(summary)
	}

	first := makeSnapshot([]string{"honey service 123", "trace-1234"})
	second := makeSnapshot([]string{"honey service 456", "trace-9876"})
	if first == nil || second == nil || first.HTTP == nil || second.HTTP == nil ||
		!reflect.DeepEqual(first.HTTP.ResponseHeaderValueShapesSHA256, second.HTTP.ResponseHeaderValueShapesSHA256) {
		t.Fatal("dynamic response header values did not produce reusable shapes")
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal response-header features: %v", err)
	}
	for _, rawValue := range []string{"honey service 123", "trace-1234"} {
		if strings.Contains(string(encoded), rawValue) {
			t.Fatalf("raw response-header value was persisted: %s", encoded)
		}
	}

	onlyHeaderShapes := func(source targetHoneypotFeatureVector) targetHoneypotFeatureVector {
		return targetHoneypotFeatureVector{HTTP: &targetHoneypotHTTPFeatureSnapshot{
			ResponseHeaderValueShapesSHA256: source.HTTP.ResponseHeaderValueShapesSHA256,
		}}
	}
	kinds, score := targetHoneypotFeatureSnapshotSimilarity(onlyHeaderShapes(*first), onlyHeaderShapes(*second))
	if score != 1 || !containsTestString(kinds, "http.response_header_value_shape_match") ||
		targetHoneypotReviewedFeatureHasAnchor(kinds) || !validTargetHoneypotFeatureMatchKind("http.response_header_value_shape_match") {
		t.Fatalf("response-header value shape must be weak and non-anchor: kinds=%v score=%d", kinds, score)
	}
}

func TestTargetHoneypotTCPResponseMatchRequiresSameRequestContext(t *testing.T) {
	t.Parallel()
	requestSent := true
	unsolicited := false
	var unknown *bool
	makeVector := func(sent *bool, phase, protocol string) targetHoneypotFeatureVector {
		return targetHoneypotFeatureVector{TCP: &targetHoneypotTCPFeatureSnapshot{
			Available: true, ProbeKind: "application", ProbeApplicationProtocol: protocol, ApplicationRequestSent: sent, ResponsePhase: phase, ResponseBytes: 6,
			ResponseSHA256: targetHoneypotFeatureStringHash("PONG\r\n"), ResponseHashFull: true,
		}}
	}
	if kinds, score := targetHoneypotFeatureSnapshotSimilarity(makeVector(&unsolicited, "banner", "redis"), makeVector(&requestSent, "banner", "redis")); containsTestString(kinds, "tcp.response_fingerprint_match") || score >= 5 {
		t.Fatalf("response contexts with different request state matched: kinds=%v score=%d", kinds, score)
	}
	if kinds, score := targetHoneypotFeatureSnapshotSimilarity(makeVector(&unsolicited, "banner", "redis"), makeVector(&unsolicited, "banner", "redis")); !containsTestString(kinds, "tcp.response_fingerprint_match") || score < 5 {
		t.Fatalf("same unsolicited response context did not match: kinds=%v score=%d", kinds, score)
	}
	if kinds, score := targetHoneypotFeatureSnapshotSimilarity(makeVector(&unsolicited, "", "redis"), makeVector(&unsolicited, "", "redis")); containsTestString(kinds, "tcp.response_fingerprint_match") || score >= 5 {
		t.Fatalf("unknown response phases matched each other: kinds=%v score=%d", kinds, score)
	}
	if kinds, score := targetHoneypotFeatureSnapshotSimilarity(makeVector(unknown, "banner", "redis"), makeVector(unknown, "banner", "redis")); containsTestString(kinds, "tcp.response_fingerprint_match") || score >= 5 {
		t.Fatalf("known response phase without request state matched: kinds=%v score=%d", kinds, score)
	}
	if kinds, score := targetHoneypotFeatureSnapshotSimilarity(makeVector(unknown, "banner", "redis"), makeVector(&unsolicited, "banner", "redis")); containsTestString(kinds, "tcp.response_fingerprint_match") || score >= 5 {
		t.Fatalf("legacy unknown request context matched a known context: kinds=%v score=%d", kinds, score)
	}
	if kinds, score := targetHoneypotFeatureSnapshotSimilarity(makeVector(&unsolicited, "banner", "redis"), makeVector(&unsolicited, "application_protocol", "redis")); containsTestString(kinds, "tcp.response_fingerprint_match") || score >= 5 {
		t.Fatalf("same bytes from different response phases matched: kinds=%v score=%d", kinds, score)
	}
	if kinds, score := targetHoneypotFeatureSnapshotSimilarity(makeVector(&requestSent, "application_protocol", "redis"), makeVector(&requestSent, "application_protocol", "mqtt")); containsTestString(kinds, "tcp.response_fingerprint_match") || score >= 5 {
		t.Fatalf("same response from different protocol templates matched: kinds=%v score=%d", kinds, score)
	}
}

func TestTargetHoneypotTCPResponseShapeMatchesAcrossDynamicValues(t *testing.T) {
	t.Parallel()
	applicationRequestSent := false
	makeVector := func(response, probeKind string, sent *bool, truncated bool) targetHoneypotFeatureVector {
		return targetHoneypotFeatureVector{TCP: targetHoneypotTCPFeatures(&targetHoneypotAssessmentEvidence{
			TCPProbeAvailable: true, TCPProbeKind: probeKind, TCPApplicationRequestSent: sent, TCPResponsePhase: "banner",
			TCPProbeResponse: []byte(response), TCPProbeTruncated: truncated,
		})}
	}
	left := makeVector("service session 123\r\n", "banner", &applicationRequestSent, false)
	right := makeVector("service session 7890\r\n", "banner", &applicationRequestSent, false)
	if left.TCP.ResponseShapeSHA256 == "" || left.TCP.ResponseShapeSHA256 != right.TCP.ResponseShapeSHA256 {
		t.Fatalf("dynamic numeric fields prevented a structural match: left=%+v right=%+v", left.TCP, right.TCP)
	}
	if left.TCP.ResponseContentClass != "text" || left.TCP.ResponseLengthBucket != right.TCP.ResponseLengthBucket {
		t.Fatalf("TCP shape classes were not stable: left=%+v right=%+v", left.TCP, right.TCP)
	}
	encoded, err := json.Marshal(left.TCP)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "service session") || strings.Contains(string(encoded), `"123"`) {
		t.Fatalf("TCP shape snapshot retained raw response content: %s", encoded)
	}

	kinds, score := targetHoneypotFeatureSnapshotSimilarity(left, right)
	if !containsTestString(kinds, "tcp.response_shape_match") || score < 2 || !targetHoneypotReviewedFeatureHasAnchor(kinds) {
		t.Fatalf("context-matched TCP response shape was not reusable: kinds=%v score=%d", kinds, score)
	}
	unknownPhaseLeft, unknownPhaseRight := left, right
	unknownPhaseLeftTCP, unknownPhaseRightTCP := *left.TCP, *right.TCP
	unknownPhaseLeftTCP.ResponsePhase = ""
	unknownPhaseRightTCP.ResponsePhase = ""
	unknownPhaseLeft.TCP, unknownPhaseRight.TCP = &unknownPhaseLeftTCP, &unknownPhaseRightTCP
	if kinds, _ := targetHoneypotFeatureSnapshotSimilarity(unknownPhaseLeft, unknownPhaseRight); containsTestString(kinds, "tcp.response_shape_match") {
		t.Fatalf("TCP response shapes with unknown phases matched: %v", kinds)
	}
	if !validTargetHoneypotFeatureMatchKind("tcp.response_shape_match") {
		t.Fatal("TCP response shape match is not accepted by the assessment contract")
	}
	port := 9200
	risk := &db.TaskTargetHoneypot{ID: 1, TaskID: 2, Port: &port, Scheme: "tcp", Signal: "service_observation", Confidence: "low"}
	previousSummary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TCPProbeAvailable: true, TCPProbeKind: "banner", TCPApplicationRequestSent: &applicationRequestSent,
		TCPResponsePhase: "banner", TCPResponseTermination: "peer_closed", TCPProbeResponse: []byte("service session 123\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	previousSnapshot := targetHoneypotFeatureSnapshotFromSummary(previousSummary)
	previousJSON, err := json.Marshal([]targetHoneypotFeatureVector{*previousSnapshot})
	if err != nil {
		t.Fatal(err)
	}
	currentSummary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TCPProbeAvailable: true, TCPProbeKind: "banner", TCPApplicationRequestSent: &applicationRequestSent,
		TCPResponsePhase: "banner", TCPResponseTermination: "peer_closed", TCPProbeResponse: []byte("service session 7890\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	learnedKinds, learnedScore := targetHoneypotReviewedFeatureMatches(currentSummary, previousJSON)
	if !containsTestString(learnedKinds, "tcp.response_shape_match") || learnedScore < 2 {
		t.Fatalf("cross-port reviewed TCP shape was not retrieved: kinds=%v score=%d", learnedKinds, learnedScore)
	}
	requested := true
	wrongRequestContext := makeVector("service session 7890\r\n", "banner", &requested, false)
	if kinds, _ := targetHoneypotFeatureSnapshotSimilarity(left, wrongRequestContext); containsTestString(kinds, "tcp.response_shape_match") {
		t.Fatalf("different application request contexts matched: kinds=%v", kinds)
	}
	wrongProbe := makeVector("service session 7890\r\n", "tls", &applicationRequestSent, false)
	if kinds, _ := targetHoneypotFeatureSnapshotSimilarity(left, wrongProbe); containsTestString(kinds, "tcp.response_shape_match") {
		t.Fatalf("different TCP probes matched: kinds=%v", kinds)
	}
	truncated := makeVector("service session 7890\r\n", "banner", &applicationRequestSent, true)
	if truncated.TCP.ResponseShapeSHA256 != "" {
		t.Fatalf("truncated TCP response was fingerprinted: %+v", truncated.TCP)
	}
	short := makeVector("PONG\r\n", "banner", &applicationRequestSent, false)
	if short.TCP.ResponseShapeSHA256 == "" || short.TCP.ResponseContentClass != "text" {
		t.Fatalf("short TCP text response did not receive a bounded shape: %+v", short.TCP)
	}

	shortLeft := makeVector("E-1\r\n", "banner", &applicationRequestSent, false)
	shortRight := makeVector("E-9\r\n", "banner", &applicationRequestSent, false)
	if shortLeft.TCP.ResponseShapeSHA256 != shortRight.TCP.ResponseShapeSHA256 {
		t.Fatal("dynamic short text responses did not normalize to the same shape")
	}
	shortKinds, shortScore := targetHoneypotFeatureSnapshotSimilarity(shortLeft, shortRight)
	if !containsTestString(shortKinds, "tcp.response_short_text_shape_match") ||
		containsTestString(shortKinds, "tcp.response_shape_match") || shortScore != 2 ||
		targetHoneypotReviewedFeatureHasAnchor(shortKinds) ||
		!validTargetHoneypotFeatureMatchKind("tcp.response_short_text_shape_match") {
		t.Fatalf("short TCP text shape must stay a weak, non-anchor match: kinds=%v score=%d", shortKinds, shortScore)
	}
	wrongShortRequest := makeVector("E-9\r\n", "banner", &requested, false)
	if kinds, _ := targetHoneypotFeatureSnapshotSimilarity(shortLeft, wrongShortRequest); containsTestString(kinds, "tcp.response_short_text_shape_match") {
		t.Fatalf("short TCP text shapes with different request contexts matched: %v", kinds)
	}
	wrongShortProbe := makeVector("E-9\r\n", "tls", &applicationRequestSent, false)
	if kinds, _ := targetHoneypotFeatureSnapshotSimilarity(shortLeft, wrongShortProbe); containsTestString(kinds, "tcp.response_short_text_shape_match") {
		t.Fatalf("short TCP text shapes with different probes matched: %v", kinds)
	}
	binaryShort := makeVector(string([]byte{1, 2, 3, 4, 5}), "banner", &applicationRequestSent, false)
	if binaryShort.TCP.ResponseShapeSHA256 != "" {
		t.Fatalf("short binary response received a text shape: %+v", binaryShort.TCP)
	}
	if kinds, _ := targetHoneypotFeatureSnapshotSimilarity(shortLeft, binaryShort); containsTestString(kinds, "tcp.response_short_text_shape_match") {
		t.Fatalf("short binary response matched a short text shape: %v", kinds)
	}
	truncatedShort := makeVector("E-9\r\n", "banner", &applicationRequestSent, true)
	if truncatedShort.TCP.ResponseShapeSHA256 != "" {
		t.Fatalf("truncated short TCP response was fingerprinted: %+v", truncatedShort.TCP)
	}
}

func TestTargetHoneypotProbeTimingPersistsWithoutAffectingSimilarity(t *testing.T) {
	t.Parallel()
	port := 9200
	responseSent := true
	responseAfterTunnel := int64(7)
	responseAfterWrite := int64(3)
	timing := &runner.ProbeTiming{
		EgressTunnelMS: 11, FirstDataReadAfterTunnelMS: &responseAfterTunnel,
		FirstDataReadAfterFirstWriteMS: &responseAfterWrite, ProbeTotalMS: 21,
	}
	risk := &db.TaskTargetHoneypot{ID: 1, TaskID: 2, Port: &port, Scheme: "tcp", Signal: "service_observation", Confidence: "low"}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TCPProbeAvailable: true, TCPProbeKind: "application", TCPProbeApplicationProtocol: "redis",
		TCPApplicationRequestSent: &responseSent, TCPResponsePhase: "application_protocol",
		TCPResponseTermination: "frame_complete", TCPProbeResponse: []byte("+PONG\r\n"), TCPProbeTiming: timing,
	})
	if err != nil {
		t.Fatalf("create timed TCP assessment summary: %v", err)
	}
	if summary.TCPProbeTiming == nil || summary.TCPProbeTiming.FirstDataReadAfterTunnelMS == nil ||
		summary.TCPProbeTiming.FirstDataReadAfterFirstWriteMS == nil || summary.TCPProbeTiming.EgressTunnelMS != timing.EgressTunnelMS ||
		*summary.TCPProbeTiming.FirstDataReadAfterTunnelMS != responseAfterTunnel ||
		*summary.TCPProbeTiming.FirstDataReadAfterFirstWriteMS != responseAfterWrite ||
		summary.TCPProbeTiming.ProbeTotalMS != timing.ProbeTotalMS {
		t.Fatalf("TCP timing was not copied into the LLM assessment: %+v", summary.TCPProbeTiming)
	}
	_, payload, err := targetHoneypotLLMSummaryHash(summary)
	if err != nil {
		t.Fatalf("hash timed TCP assessment summary: %v", err)
	}
	restored, _, _, err := targetHoneypotLLMSummaryFromPayload(payload)
	if err != nil || restored.TCPProbeTiming == nil || restored.TCPProbeTiming.ProbeTotalMS != timing.ProbeTotalMS {
		t.Fatalf("timing did not survive saved assessment replay: summary=%+v err=%v", restored.TCPProbeTiming, err)
	}
	features := targetHoneypotFeatureSnapshotFromSummary(summary)
	if features == nil || features.TCP == nil || features.TCP.Timing == nil || features.TCP.Timing.ProbeTotalMS != timing.ProbeTotalMS {
		t.Fatalf("timing was not retained in the reusable review snapshot: %+v", features)
	}
	prior, _, err := targetHoneypotPriorObservationFromAssessment(3, time.Now(), summary)
	if err != nil || prior.TCPProbeTiming == nil || prior.TCPProbeTiming.ProbeTotalMS != timing.ProbeTotalMS {
		t.Fatalf("timing did not reach cross-endpoint history: observation=%+v err=%v", prior.TCPProbeTiming, err)
	}
	changed := *features
	changedTCP := *features.TCP
	changedTiming := *features.TCP.Timing
	changedTiming.EgressTunnelMS = 31
	changedTiming.ProbeTotalMS = 41
	changedTCP.Timing = &changedTiming
	changed.TCP = &changedTCP
	baseKinds, baseScore := targetHoneypotFeatureSnapshotSimilarity(*features, *features)
	changedKinds, changedScore := targetHoneypotFeatureSnapshotSimilarity(*features, changed)
	if !reflect.DeepEqual(baseKinds, changedKinds) || baseScore != changedScore {
		t.Fatalf("timing unexpectedly changed feature similarity: base=%v/%d changed=%v/%d", baseKinds, baseScore, changedKinds, changedScore)
	}
	invalid := *summary.TCPProbeTiming
	invalid.ProbeTotalMS = 60_001
	summary.TCPProbeTiming = &invalid
	if err := validateTargetHoneypotLLMSummary(summary); err == nil {
		t.Fatal("out-of-range TCP probe timing was accepted")
	}
}

func TestTargetHoneypotTCPResponseTerminationIsWeakAndContextBound(t *testing.T) {
	t.Parallel()
	requestSent := true
	makeVector := func(probeKind string, sent *bool, phase, termination string) targetHoneypotFeatureVector {
		return targetHoneypotFeatureVector{TCP: targetHoneypotTCPFeatures(&targetHoneypotAssessmentEvidence{
			TCPProbeAvailable: true, TCPProbeKind: probeKind,
			TCPApplicationRequestSent: sent, TCPResponsePhase: phase, TCPResponseTermination: termination,
		})}
	}
	left := makeVector("auto", &requestSent, "application_protocol", "timeout")
	right := makeVector("auto", &requestSent, "application_protocol", "timeout")
	kinds, score := targetHoneypotFeatureSnapshotSimilarity(left, right)
	if !containsTestString(kinds, "tcp.response_termination_match") || score == 0 {
		t.Fatalf("matching TCP read outcomes were not retained: kinds=%v score=%d", kinds, score)
	}
	if targetHoneypotReviewedFeatureHasAnchor(kinds) {
		t.Fatalf("TCP read termination alone became an anchor: %v", kinds)
	}
	if !validTargetHoneypotFeatureMatchKind("tcp.response_termination_match") {
		t.Fatal("TCP response termination match is not accepted by the assessment contract")
	}

	requestReceived := false
	wrongRequest := makeVector("auto", &requestReceived, "application_protocol", "timeout")
	if kinds, _ := targetHoneypotFeatureSnapshotSimilarity(left, wrongRequest); containsTestString(kinds, "tcp.response_termination_match") {
		t.Fatalf("different application request states matched: %v", kinds)
	}
	wrongProbe := makeVector("banner", &requestSent, "application_protocol", "timeout")
	if kinds, _ := targetHoneypotFeatureSnapshotSimilarity(left, wrongProbe); containsTestString(kinds, "tcp.response_termination_match") {
		t.Fatalf("different probe kinds matched: %v", kinds)
	}
	wrongPhase := makeVector("auto", &requestReceived, "banner", "timeout")
	if kinds, _ := targetHoneypotFeatureSnapshotSimilarity(left, wrongPhase); containsTestString(kinds, "tcp.response_termination_match") {
		t.Fatalf("different response phases matched: %v", kinds)
	}

	applicationRequestSent := true
	port := 6379
	risk := &db.TaskTargetHoneypot{ID: 1, TaskID: 2, Port: &port, Scheme: "tcp", Signal: "service_observation", Confidence: "low"}
	summary, err := targetHoneypotLLMSummaryForRisk(risk, &targetHoneypotAssessmentEvidence{
		TCPProbeAvailable: true, TCPProbeKind: "auto", TCPApplicationRequestSent: &applicationRequestSent,
		TCPResponsePhase: "application_protocol", TCPResponseTermination: "timeout",
	})
	if err != nil {
		t.Fatalf("build silent TCP observation summary: %v", err)
	}
	if summary.TCPResponsePhase != "application_protocol" || summary.TCPResponseTermination != "timeout" {
		t.Fatalf("TCP read phase/outcome was dropped from LLM summary: %+v", summary)
	}
	prior, _, err := targetHoneypotPriorObservationFromAssessment(2, time.Now(), summary)
	if err != nil || prior.TCPResponsePhase != "application_protocol" || prior.TCPResponseTermination != "timeout" {
		t.Fatalf("TCP read phase/outcome was dropped from historical observation: observation=%+v err=%v", prior, err)
	}
	if _, available, err := targetHoneypotAssessmentEvidenceFromSummary(summary); err != nil || available {
		t.Fatalf("a timeout without response bytes became direct-response evidence: available=%t err=%v", available, err)
	}
	snapshot := targetHoneypotFeatureSnapshotFromSummary(summary)
	if snapshot == nil || snapshot.TCP == nil || snapshot.TCP.ResponsePhase != "application_protocol" || snapshot.TCP.ResponseTermination != "timeout" {
		t.Fatalf("silent TCP outcome was not available to reviewed-case matching: %+v", snapshot)
	}

	invalid := summary
	invalid.TCPResponseTermination = "suspicious-product"
	if err := validateTargetHoneypotLLMSummary(invalid); err == nil {
		t.Fatal("unknown TCP response termination label was accepted")
	}
	invalid = summary
	invalid.TCPResponsePhase = "tls_handshake"
	if err := validateTargetHoneypotLLMSummary(invalid); err == nil {
		t.Fatal("unknown TCP response phase label was accepted")
	}
	invalid = summary
	invalid.TCPResponsePhase = "banner"
	if err := validateTargetHoneypotLLMSummary(invalid); err == nil {
		t.Fatal("response phase inconsistent with application request state was accepted")
	}
	invalid = summary
	invalid.TCPProbeKind = "unexpected-kind"
	if snapshot := targetHoneypotFeatureSnapshotFromSummary(invalid); snapshot != nil && snapshot.TCP != nil {
		t.Fatalf("invalid TCP summary was used for reviewed-case matching: %+v", snapshot.TCP)
	}
}

func TestTargetHoneypotPromptDocumentsTCPFeatureLimits(t *testing.T) {
	t.Parallel()
	prompt := targetHoneypotLLMSystem + "\n" + targetHoneypotLLMRelatedEndpointBehaviorSystem + "\n" + targetHoneypotLLMTCPReadOutcomeSystem + "\n" + targetHoneypotLLMFeatureV12System + "\n" + targetHoneypotLLMFeatureV13System
	for _, expected := range []string{"v1 至 v13", "v12 起，跨任务 TCP 响应指纹和形态比较还要求双方 tcp_probe_application_protocol 相同", "observed_redirect_destinations 是从 HTTP Location 头提取", "本次检测不会因该字段跟随或访问", "v13 起记录这些目的地的哈希", "http.redirect_destination_match", "http.response_header_value_shape_match", "http.response_text_shape_match", "tcp.response_shape_match", "tcp.response_short_text_shape_match", "tcp.response_termination_match", "tcp_probe_timing", "first_data_read_after_tunnel_ms", "不能视作目标 RTT", "不能作为历史特征相似度加分", "tcp_response_phase", "双方阶段均已知且相同", "权重为 1", "弱相似度", "仅用于挑选参考样例"} {
		if !strings.Contains(prompt, expected) {
			t.Errorf("honeypot assessment prompt does not describe %q", expected)
		}
	}
}

func TestTargetHoneypotFeatureListOverlapUsesUniqueValues(t *testing.T) {
	if targetHoneypotFeatureStringListsOverlap([]string{"server", "server", "server"}, []string{"server", "server"}) {
		t.Fatal("duplicate values must not satisfy the minimum distinct overlap")
	}
	if !targetHoneypotFeatureStringListsOverlap([]string{"server", "content-type"}, []string{"server", "content-type"}) {
		t.Fatal("matching distinct values should overlap")
	}
}

func containsTestString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
