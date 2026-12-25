package traffic

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRestoresMissingPublicCACertificate(t *testing.T) {
	dir := t.TempDir()
	first, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(dir, "_ca", "mitmproxy-ca.pem")
	before, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(first.CACertPath()); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	data, err := os.ReadFile(reopened.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("public CA export must contain exactly one certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !certificate.IsCA {
		t.Fatal("exported certificate is not a CA")
	}
	if want := reopened.proxy.GetCertificate(); !bytes.Equal(certificate.Raw, want.Raw) {
		t.Fatal("restored public certificate does not match the active CA")
	}
	after, err := os.ReadFile(privatePath)
	if err != nil || sha256.Sum256(before) != sha256.Sum256(after) {
		t.Fatal("CA recovery replaced the original signing identity")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"", "-----BEGIN CERTIFICATE-----\n"} {
		if err := os.WriteFile(first.CACertPath(), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		recovered, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		got, readErr := os.ReadFile(recovered.CACertPath())
		closeErr := recovered.Close()
		if readErr != nil || closeErr != nil || !bytes.Equal(got, data) {
			t.Fatalf("partial public certificate recovery failed: read=%v close=%v", readErr, closeErr)
		}
	}
}
