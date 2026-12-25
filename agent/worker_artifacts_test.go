package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/wpsec/ARTEX-local/runner"
)

func TestStoreArtifactPreservesOpaqueBytes(t *testing.T) {
	dir := t.TempDir()
	want := []byte{0x00, 0xff, 0x10, 'x', '\n'}
	saved, err := storeArtifact(dir, "backup.snapshot", int64(len(want)), bytes.NewReader(want))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, saved.Name))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("saved bytes=%v, want %v", got, want)
	}
	hash := sha256.Sum256(want)
	if saved.SHA256 != hex.EncodeToString(hash[:]) {
		t.Fatalf("SHA-256=%s, want %x", saved.SHA256, hash)
	}
}

func TestStoreArtifactRejectsOversizeAndIncompleteStream(t *testing.T) {
	if _, err := storeArtifact(t.TempDir(), "large.image", runner.MaxArtifactBytes+1, bytes.NewReader(nil)); err == nil {
		t.Fatal("expected oversized artifact to be rejected")
	}
	dir := t.TempDir()
	if _, err := storeArtifact(dir, "partial.db", 5, bytes.NewReader([]byte("abc"))); err == nil {
		t.Fatal("expected truncated artifact to be rejected")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("incomplete transfer left visible files: %v", entries)
	}
}

func TestStoreArtifactEnforcesTaskQuotaAndUniqueNames(t *testing.T) {
	dir := t.TempDir()
	first, err := storeArtifact(dir, "evidence.db", 1, bytes.NewReader([]byte("1")))
	if err != nil {
		t.Fatal(err)
	}
	second, err := storeArtifact(dir, "evidence.db", 1, bytes.NewReader([]byte("2")))
	if err != nil {
		t.Fatal(err)
	}
	if first.Name == second.Name {
		t.Fatalf("duplicate name was reused: %q", first.Name)
	}
	for i := 0; i < maxTaskArtifactFiles-2; i++ {
		name := fmt.Sprintf("quota-%03d.bin", i)
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := storeArtifact(dir, "overflow.bin", 0, bytes.NewReader(nil)); err == nil {
		t.Fatal("expected task file-count quota to be enforced")
	}
}

func TestStoreArtifactEnforcesTaskTotalByteQuota(t *testing.T) {
	dir := t.TempDir()
	const maxTotalBytes = 3
	first, err := storeArtifactWithLimits(dir, "first.bin", 2, maxTotalBytes, 2, bytes.NewReader([]byte("ab")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storeArtifactWithLimits(dir, "second.bin", 2, maxTotalBytes, 2, bytes.NewReader([]byte("cd"))); err == nil {
		t.Fatal("expected total-byte quota to reject the second artifact")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != first.Name {
		t.Fatalf("quota rejection changed saved artifacts: %v", entries)
	}
	got, err := os.ReadFile(filepath.Join(dir, first.Name))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "ab" {
		t.Fatalf("existing artifact changed to %q", got)
	}
}

type artifactProfileChangingReader struct {
	reader io.Reader
	after  func()
}

func (r *artifactProfileChangingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 && r.after != nil {
		r.after()
		r.after = nil
	}
	return n, err
}

func TestStoreArtifactStopsWhenQuotaShrinksDuringCopy(t *testing.T) {
	dir := t.TempDir()
	limit := int64(4)
	source := &artifactProfileChangingReader{
		reader: bytes.NewReader([]byte("data")),
		after:  func() { limit = 3 },
	}
	_, err := storeArtifactWithDynamicLimits(dir, "capture.bin", 4, source, func() (int64, int, error) {
		return limit, 1, nil
	}, nil)
	if err == nil {
		t.Fatal("artifact copy continued after the task quota was reduced below its size")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("quota rejection left partial artifacts: %v", entries)
	}
}

func TestTaskArtifactsDirRequiresTaskWorkspace(t *testing.T) {
	if got := taskArtifactsDir("", 12); got != "" {
		t.Fatalf("empty workspace produced artifact directory %q", got)
	}
	if got := taskArtifactsDir("/tmp/work/tasks/12", 12); got != filepath.Join("/tmp/work/tasks/12", "artifacts") {
		t.Fatalf("artifact directory=%q", got)
	}
}

func TestRemoteRunnerReadsLatestSandboxProfileForEachRun(t *testing.T) {
	base := t.TempDir()
	signer, err := runner.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := runner.NewClient("http://127.0.0.1:8791", signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	profile := runner.DefaultSandboxProfile()
	profile.Revision = 1
	profileCalls := 0
	remote.SetSandboxProfileProvider(func() runner.SandboxProfile {
		profileCalls++
		return profile
	})
	_, first, err := remote.clientForRun(12)
	if err != nil {
		t.Fatal(err)
	}
	profile.MemoryGiB = 4
	profile.Revision = 2
	_, sameTask, err := remote.clientForRun(12)
	if err != nil {
		t.Fatal(err)
	}
	_, nextTask, err := remote.clientForRun(13)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != 1 || first.MemoryGiB != 1 || sameTask.Revision != 2 || sameTask.MemoryGiB != 4 || nextTask.Revision != 2 || nextTask.MemoryGiB != 4 || profileCalls != 3 {
		t.Fatalf("sandbox profile snapshots first=%+v same-task=%+v next-task=%+v provider-calls=%d", first, sameTask, nextTask, profileCalls)
	}
}
