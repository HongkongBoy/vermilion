package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wpsec/ARTEX-local/internal/testpg"
)

func TestWithDatabaseNamePreservesTestURLSettings(t *testing.T) {
	got, err := withDatabaseName("postgres://postgres@localhost:5432/artex_test?sslmode=disable", "artex_test_ci_1")
	if err != nil {
		t.Fatal(err)
	}
	if want := "postgres://postgres@localhost:5432/artex_test_ci_1?sslmode=disable"; got != want {
		t.Fatalf("withDatabaseName()=%q, want %q", got, want)
	}
}

func TestIsolatedTestURLsKeepPrivateSocket(t *testing.T) {
	socket := filepath.Join(os.TempDir(), "artex-pg-test-fixture", "socket")
	base := "postgres:///artex_test_control?sslmode=disable&host=" + url.QueryEscape(socket)
	dsn, err := withDatabaseName(base, "artex_test_isolated")
	if err != nil {
		t.Fatal(err)
	}
	u, err := testpg.Parse(dsn)
	if err != nil || u.Path != "/artex_test_isolated" || u.Host != "" || u.Query().Get("host") != socket {
		t.Fatal("derived package DSN lost the private socket")
	}
	admin, err := maintenanceDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u, err = url.Parse(admin)
	if err != nil || u.Path != "/postgres" || u.Host != "" || u.Query().Get("host") != socket {
		t.Fatal("maintenance DSN lost the private socket")
	}
}

func TestIsolatedTestURLsRejectAmbiguousDestinations(t *testing.T) {
	for _, dsn := range []string{
		"postgres://localhost/latest",
		"postgres://localhost/artex_test?host=localhost",
		"postgres://localhost/artex_test?dbname=other",
		"postgres://localhost/artex_test?service=local",
		"postgres://localhost/artex_test?sslmode=disable&sslmode=require",
		"postgres://localhost/artex_test%2Fother",
	} {
		if _, err := withDatabaseName(dsn, "artex_test_isolated"); err == nil {
			t.Error("package DSN accepted ambiguous destination")
		}
		if _, err := maintenanceDSN(dsn); err == nil {
			t.Error("maintenance DSN accepted ambiguous destination")
		}
	}
}

func TestTestDatabaseURLRejectsNonLoopbackAndNonTestDatabases(t *testing.T) {
	for _, dsn := range []string{
		"postgres://postgres@db.example:5432/artex_test?sslmode=disable",
		"postgres://postgres@localhost:5432/artex?sslmode=disable",
		"http://postgres@localhost:5432/artex_test",
		"host=localhost dbname=artex_test",
	} {
		t.Run(dsn, func(t *testing.T) {
			if _, err := testpg.Parse(dsn); err == nil {
				t.Fatal("unsafe or invalid test DSN was accepted")
			}
		})
	}
}

func TestWithDatabaseEnvironmentReplacesExistingDSNs(t *testing.T) {
	input := []string{"PATH=/bin", "ARTEX_PG_DSN=old", "ARTEX_TEST_PG_DSN=old-test", "HOME=/tmp"}
	want := []string{"PATH=/bin", "HOME=/tmp", "ARTEX_PG_DSN=new", "ARTEX_TEST_PG_DSN=new-integration"}
	if got := withDatabaseEnvironment(input, "new", "new-integration"); !reflect.DeepEqual(got, want) {
		t.Fatalf("withDatabaseEnvironment()=%v, want %v", got, want)
	}
}

func TestSelectTestPackagesValidatesAndPreservesModuleOrder(t *testing.T) {
	packages := []string{"example/module/db", "example/module/server", "example/module/ui"}
	selected, err := selectTestPackages(packages, []string{"example/module/ui", "example/module/db", "example/module/db"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example/module/db", "example/module/ui"}; !reflect.DeepEqual(selected, want) {
		t.Fatalf("selectTestPackages()=%v, want %v", selected, want)
	}
	if _, err := selectTestPackages(packages, []string{"example/module/missing"}); err == nil {
		t.Fatal("unknown Go package was accepted")
	}
}

func TestTestDatabaseIdentifierRejectsNonTemporaryNames(t *testing.T) {
	for _, name := range []string{"artex_prod", "artex_test_bad-name", "artex_test_" + strings.Repeat("a", 64)} {
		if _, err := testDatabaseIdentifier(name); err == nil {
			t.Errorf("testDatabaseIdentifier(%q) accepted an unsafe name", name)
		}
	}
	if got, err := testDatabaseIdentifier("artex_test_ci_1"); err != nil || got.Sanitize() != `"artex_test_ci_1"` {
		t.Fatalf("valid test database identifier = %v, err=%v", got, err)
	}
}

func TestPostgresTemporaryDatabaseLifecycle(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL test DSN is not configured")
	}
	if _, err := testpg.Parse(dsn); err != nil {
		t.Fatal(err)
	}

	var randomID [6]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("artex_test_lifecycle_%d_%s", os.Getpid(), hex.EncodeToString(randomID[:]))
	isolatedDSN, err := withDatabaseName(dsn, name)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := createTestDatabase(ctx, isolatedDSN, name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if err := dropTestDatabase(cleanupCtx, isolatedDSN, name); err != nil {
			t.Errorf("drop temporary database: %v", err)
		}
	})

	conn, err := pgx.Connect(ctx, isolatedDSN)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Ping(ctx); err != nil {
		if closeErr := conn.Close(context.Background()); closeErr != nil {
			t.Errorf("close temporary database connection: %v", closeErr)
		}
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
