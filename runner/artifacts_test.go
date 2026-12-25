package runner

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type handlerRoundTripper struct{ handler http.Handler }

func (rt handlerRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	response := httptest.NewRecorder()
	rt.handler.ServeHTTP(response, request)
	return response.Result(), nil
}

func newInProcessRunnerClient(t *testing.T) (*Signer, *Server, *Client) {
	t.Helper()
	base := t.TempDir()
	signer, err := LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewServer(ServerConfig{PublicKeyPath: filepath.Join(base, "public", "runner.pub"), Workspace: filepath.Join(base, "workspace")})
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		endpoint: "http://runner.invalid",
		signer:   signer,
		http:     &http.Client{Transport: handlerRoundTripper{handler: handler}, Timeout: time.Minute},
	}
	return signer, handler, client
}

func TestRunnerClientStreamsSignedArtifact(t *testing.T) {
	_, handler, client := newInProcessRunnerClient(t)
	scratch, err := handler.prepareIntentScratch(12, 34)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0xff, 0x01, 'A', '\n'}
	if err := os.WriteFile(filepath.Join(scratch, "backup.snapshot"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	stream, err := client.OpenArtifact(context.Background(), 12, 34, "backup.snapshot")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if stream.Size != int64(len(want)) {
		t.Fatalf("stream size=%d, want %d", stream.Size, len(want))
	}
	got, err := io.ReadAll(stream.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("stream bytes=%v, want %v", got, want)
	}
}

func TestRunnerArtifactRejectsSymlink(t *testing.T) {
	_, handler, client := newInProcessRunnerClient(t)
	scratch, err := handler.prepareIntentScratch(12, 34)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.bin")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(scratch, "linked.bin")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.OpenArtifact(context.Background(), 12, 34, "linked.bin"); err == nil {
		t.Fatal("expected symlink artifact request to fail")
	}
}
