package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/internal/testpg"
	"github.com/wpsec/ARTEX-local/sandbox"
)

func openSandboxIntegrationDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := os.Getenv("ARTEX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL test DSN is not configured")
	}
	if !validSandboxTestDSN(dsn) {
		t.Fatal("沙箱集成测试只允许本机回环或临时 Unix 套接字上的独立测试库")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

func validSandboxTestDSN(dsn string) bool {
	_, err := testpg.Parse(dsn)
	return err == nil
}

func TestSandboxTestDSNRequiresLocalTestDatabase(t *testing.T) {
	socket := filepath.Join(os.TempDir(), "artex-pg-test-fixture", "socket")
	base := "postgres:///artex_test_control?host=" + url.QueryEscape(socket)
	for _, tc := range []struct {
		name, dsn string
		allowed   bool
	}{
		{"loopback", "postgres://localhost/artex_test?sslmode=disable", true},
		{"private socket", base, true},
		{"missing socket", "postgres:///artex_test_control", false},
		{"malformed", "postgres://%/artex_test", false},
		{"remote", "postgres://remote/artex_test", false},
		{"not a test database", "postgres://localhost/artex", false},
		{"misleading suffix", "postgres://localhost/latest", false},
		{"truncated identifier", "postgres://localhost/" + strings.Repeat("a", 63) + "_test", false},
		{"path separator", "postgres://localhost/artex_test%2Fother", false},
		{"host override", "postgres://localhost/artex_test?host=remote", false},
		{"port override", base + "&port=1234", false},
		{"multiple hosts", base + "&host=remote", false},
		{"mixed socket and host", base + ",remote", false},
		{"database override", base + "&dbname=artex", false},
		{"service override", base + "&service=other", false},
		{"unrelated socket", "postgres:///artex_test_control?host=" + url.QueryEscape(os.TempDir()), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if validSandboxTestDSN(tc.dsn) != tc.allowed {
				t.Error("测试库连接范围判定不符")
			}
		})
	}
}

func TestSandboxNetworkPoolPolicyPostgresIntegration(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	allowed, err := pg.CreateTask("fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	conflicting, err := pg.CreateTask("fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assets := pg.Assets()
	if _, err := assets.AddAgentScope(conflicting.ID, "cidr", "10.128.0.0/24", "fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg, assets: assets}, sandboxEgressPolicyToken: "fixture-policy"}
	s.m.tasks = make(map[string]*Task)
	for _, row := range []*db.Task{allowed, conflicting} {
		task := taskFromPG(row, pg.Exploration(row.ExplorationID), nil)
		s.m.tasks[task.ID] = task
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /network-pool", s.authorizeSandboxNetworkPool)
	policyServer := httptest.NewServer(mux)
	defer policyServer.Close()
	proxy, err := sandbox.NewEgressProxy(sandbox.EgressProxyConfig{
		ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795",
		AdminToken: "fixture-admin", PolicyEndpoint: policyServer.URL, PolicyToken: "fixture-policy",
		TrafficProxyURL: "http://127.0.0.1:1", ProtectedCIDRs: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	adminServer := httptest.NewServer(proxy.AdminHandler())
	defer adminServer.Close()
	client, err := sandbox.NewEgressAdminClient(adminServer.URL, "fixture-admin", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := client.AuthorizeNetworkPool(context.Background(), allowed.ID, "10.128.0.0/16"); err != nil {
		t.Fatalf("non-overlapping task: %v", err)
	}
	if err := client.AuthorizeNetworkPool(context.Background(), conflicting.ID, "10.128.0.0/16"); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("overlapping task was not rejected: %v", err)
	}
}
