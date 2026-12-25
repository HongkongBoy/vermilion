package runner

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestClientSandboxProfileIsBoundIntoCapabilities(t *testing.T) {
	base := t.TempDir()
	signer, err := LoadOrCreateSigner(base+"/control/private.key", base+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient("http://127.0.0.1:8791", signer)
	if err != nil {
		t.Fatal(err)
	}
	profile := DefaultSandboxProfile()
	profile.Revision = 3
	profile.CPUCores = 2
	profile.MemoryGiB = 4
	profile.PIDs = 512
	profile.ArtifactTotalGiB = 3
	profile.ArtifactMaxFiles = 128
	profiled, err := client.WithSandboxProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := profiled.signer.IssueCommand(42, 7, CommandRequest{Command: "true"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := LoadVerifier(base + "/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	claim, err := verifier.Verify(capability)
	if err != nil {
		t.Fatal(err)
	}
	if claim.Sandbox == nil || *claim.Sandbox != profile {
		t.Fatalf("signed sandbox profile=%+v, want %+v", claim.Sandbox, profile)
	}
}

func TestClientAppliesSignedSandboxProfile(t *testing.T) {
	base := t.TempDir()
	signer, err := LoadOrCreateSigner(base+"/control/private.key", base+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := LoadVerifier(base + "/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	profile := DefaultSandboxProfile()
	profile.Revision = 8
	profile.CPUCores = 3
	client, err := NewClient("https://runner.invalid", signer)
	if err != nil {
		t.Fatal(err)
	}
	client.http = &http.Client{Transport: sandboxProfileRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/tasks/profile" {
			t.Errorf("profile update path = %q", r.URL.Path)
		}
		var request struct {
			Capability string `json:"capability"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode signed request: %v", err)
			return nil, err
		}
		claim, err := verifier.Verify(request.Capability)
		if err != nil {
			t.Errorf("verify signed request: %v", err)
			return nil, err
		}
		if claim.Operation != OperationUpdateSandboxProfile || claim.TaskID != 42 || claim.Sandbox == nil || *claim.Sandbox != profile {
			t.Errorf("unexpected signed profile claim: %+v", claim)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"applied":true}`)), Header: make(http.Header), Request: r}, nil
	})}
	applied, err := client.ApplySandboxProfile(context.Background(), 42, profile)
	if err != nil {
		t.Fatal(err)
	}
	if !applied {
		t.Fatal("active Runner profile was not reported as applied")
	}
}

type sandboxProfileRoundTripper func(*http.Request) (*http.Response, error)

func (fn sandboxProfileRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestSandboxProfileCapabilityRequiresProfile(t *testing.T) {
	base := t.TempDir()
	signer, err := LoadOrCreateSigner(base+"/control/private.key", base+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	capability, err := signer.issue(Capability{TaskID: 42, Operation: OperationUpdateSandboxProfile}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := LoadVerifier(base + "/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(capability); err == nil {
		t.Fatal("profile update capability without a profile was accepted")
	}
}

func TestSandboxProfileRejectsUnsafeOrInvalidLimits(t *testing.T) {
	base := DefaultSandboxProfile()
	tests := []struct {
		name   string
		change func(*SandboxProfile)
	}{
		{name: "zero cpu", change: func(p *SandboxProfile) { p.CPUCores = 0 }},
		{name: "negative revision", change: func(p *SandboxProfile) { p.Revision = -1 }},
		{name: "excessive memory", change: func(p *SandboxProfile) { p.MemoryGiB = 17 }},
		{name: "too few pids", change: func(p *SandboxProfile) { p.PIDs = 127 }},
		{name: "unbounded artifacts", change: func(p *SandboxProfile) { p.ArtifactTotalGiB = 17 }},
		{name: "zero artifact files", change: func(p *SandboxProfile) { p.ArtifactMaxFiles = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := base
			tt.change(&profile)
			if err := profile.Validate(); err == nil {
				t.Fatal("invalid sandbox profile was accepted")
			}
		})
	}
}
