package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRetryTaskTargetHoneypotLLMAssessmentRouteIsRegistered(t *testing.T) {
	key := []byte("test-signing-key")
	handler := (&Server{m: &Manager{}, jwtKey: key}).Handler()
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/tasks/20/target-honeypots/1/retry-assessment", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("retry route status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}
