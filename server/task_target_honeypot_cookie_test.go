package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestTargetHoneypotPriorObservationStoresOnlySetCookieShape(t *testing.T) {
	t.Parallel()
	secret := "abcdef0123456789abcdef0123456789"
	observation, _, err := targetHoneypotPriorObservationFromAssessment(1, time.Now(), targetHoneypotLLMSummary{
		TransportProtocol: "http", HTTPExchangeAvailable: true,
		TargetURL: "http://target.invalid/", RequestMethod: "GET", ResponseStatus: 200,
		ResponseHeaders: map[string][]string{
			"Set-Cookie": {"session=" + secret + "; Path=/private; HttpOnly; Secure"},
		},
	})
	if err != nil {
		t.Fatalf("create prior observation: %v", err)
	}
	if len(observation.SetCookieShapes) != 1 || !validTargetHoneypotSetCookieShape(observation.SetCookieShapes[0]) {
		t.Fatalf("missing normalized Set-Cookie shape: %#v", observation.SetCookieShapes)
	}
	encoded, err := json.Marshal(observation)
	if err != nil {
		t.Fatalf("marshal prior observation: %v", err)
	}
	if strings.Contains(string(encoded), secret) || strings.Contains(string(encoded), "/private") || strings.Contains(string(encoded), "session=") {
		t.Fatalf("raw Set-Cookie data leaked into the prior observation: %s", encoded)
	}
	if err := validateTargetHoneypotPriorObservation(observation); err != nil {
		t.Fatalf("validate normalized prior observation: %v", err)
	}
}

func TestValidateTargetHoneypotPriorObservationChecksCookieShapesWithoutHeaders(t *testing.T) {
	t.Parallel()
	validShape := "value=hex:32-63;attrs=httponly,path,secure;other_attributes=0"
	base := targetHoneypotPriorObservation{
		AssessmentID: 1, ObservedAt: time.Now(), TransportProtocol: "http",
	}

	nonHTTP := base
	nonHTTP.TransportProtocol = "tcp"
	nonHTTP.SetCookieShapes = []string{validShape}
	if err := validateTargetHoneypotPriorObservation(nonHTTP); err == nil {
		t.Fatal("accepted cookie shapes on a non-HTTP observation without response header names")
	}

	malformed := base
	malformed.SetCookieShapes = []string{"value=hex:32-63;attrs=unknown;other_attributes=0"}
	if err := validateTargetHoneypotPriorObservation(malformed); err == nil {
		t.Fatal("accepted malformed cookie shapes without response header names")
	}
}
