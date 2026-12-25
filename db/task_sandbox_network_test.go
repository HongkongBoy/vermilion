package db

import (
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestTaskSandboxNetworkOverlapsPostgres(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL test DSN is not configured")
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	sqlDB.SetMaxOpenConns(1)
	if err := sqlDB.PingContext(t.Context()); err != nil {
		t.Fatalf("isolated PostgreSQL unavailable: %v", err)
	}
	tx, err := sqlDB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	schema := fmt.Sprintf("artex_network_pool_test_%d", time.Now().UnixNano())
	statements := []string{
		`CREATE SCHEMA ` + schema,
		`SET LOCAL search_path TO ` + schema + `, pg_temp, public`,
		`CREATE TEMP TABLE tasks (id BIGINT PRIMARY KEY, deleted_at TIMESTAMPTZ, archived_at TIMESTAMPTZ)`,
		`CREATE TEMP TABLE task_scope (task_id BIGINT, kind TEXT, net CIDR)`,
		`CREATE TEMP TABLE task_redteam_authorization_scopes (task_id BIGINT, kind TEXT, net CIDR)`,
		`CREATE TEMP TABLE assets (task_ids BIGINT[], ip TEXT)`,
		`CREATE FUNCTION ` + schema + `.try_inet(text) RETURNS inet LANGUAGE plpgsql AS $$ BEGIN RETURN $1::inet; EXCEPTION WHEN OTHERS THEN RETURN NULL; END $$`,
		`INSERT INTO tasks (id) SELECT generate_series(1, 8)`,
		`INSERT INTO tasks (id, archived_at) VALUES (9, now())`,
		`INSERT INTO tasks (id) VALUES (10)`,
		`INSERT INTO task_scope VALUES (1,'ip','10.128.1.2/32'), (2,'cidr','10.64.0.0/16'), (3,'cidr','10.0.0.0/8'), (8,'cidr','2001:db8::/32')`,
		`INSERT INTO task_redteam_authorization_scopes VALUES (4,'cidr','10.128.0.0/20')`,
		`INSERT INTO assets VALUES (ARRAY[5]::bigint[],'10.128.2.2'), (ARRAY[6]::bigint[],'10.64.0.2'), (ARRAY[7]::bigint[],'invalid'), (ARRAY[10]::bigint[],'10.0.0.0/8')`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	store := &AssetStore{db: &DB{sqlDB}, tx: tx}
	for _, tc := range []struct {
		taskID  int64
		overlap bool
		wantErr bool
	}{
		{1, true, false}, {2, false, false}, {3, true, false}, {4, true, false},
		{5, true, false}, {6, false, false}, {7, false, false}, {8, false, false},
		{9, false, true}, {10, true, false}, {99, false, true},
	} {
		overlap, err := store.TaskSandboxNetworkOverlaps(t.Context(), tc.taskID, "10.128.0.0/16")
		if (err != nil) != tc.wantErr || (!tc.wantErr && overlap != tc.overlap) {
			t.Fatalf("task %d overlap=%v err=%v", tc.taskID, overlap, err)
		}
	}
	if _, err := store.TaskSandboxNetworkOverlaps(t.Context(), 1, "10.128.1.2/16"); err == nil {
		t.Fatal("non-canonical network pool was accepted")
	}
}
