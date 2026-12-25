package transporttls

import "testing"

func TestTLSFilesRejectIncompleteOrRelativePaths(t *testing.T) {
	t.Parallel()
	if _, err := (ClientFiles{CertFile: "/run/secrets/client.crt"}).Config(); err == nil {
		t.Fatal("incomplete client certificate was accepted")
	}
	if _, err := (ServerFiles{CertFile: "server.crt", KeyFile: "/run/secrets/server.key"}).Config(); err == nil {
		t.Fatal("relative server certificate path was accepted")
	}
	if _, err := (ServerFiles{ClientCAFile: "/run/secrets/ca.crt"}).Config(); err == nil {
		t.Fatal("client CA without server certificate was accepted")
	}
}

func TestEmptyServerTLSConfigPreservesLoopbackCompatibility(t *testing.T) {
	t.Parallel()
	config, err := (ServerFiles{}).Config()
	if err != nil || config != nil {
		t.Fatalf("config=%v err=%v", config, err)
	}
}
