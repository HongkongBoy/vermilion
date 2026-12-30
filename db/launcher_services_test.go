package db

import "testing"

func TestIsLocalMobsfURL(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"", true},
		{"http://127.0.0.1:8100", true},
		{"http://localhost:8000", true},
		{"http://[::1]:8100", true},
		{"https://mobsf.example.com", false},
		{"http://192.168.1.20:8000", false},
		{"://bad-url", true},
	}
	for _, tc := range cases {
		if got := isLocalMobsfURL(tc.raw); got != tc.want {
			t.Errorf("isLocalMobsfURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestSeedReplaydMCPRegistersWorkerOnlyAndRefreshesURL(t *testing.T) {
	d := evidenceTestDB(t)
	t.Setenv(replaydURLEnv, "http://127.0.0.1:18001/")
	t.Setenv(replaydMCPTokenEnv, "test-replayd-token")

	// Start from a clean row; DeleteMCP also clears visibility and tool cache.
	if servers, err := d.ListMCP(); err == nil {
		for _, m := range servers {
			if m != nil && m.Name == "replayd" {
				if err := d.DeleteMCP(m.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := d.seedReplaydMCP(); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := d.QueryRow(`SELECT id FROM mcp_servers WHERE name='replayd'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteMCP(id) }()
	var url, env string
	var enabled bool
	if err := d.QueryRow(`SELECT url,env::text,enabled FROM mcp_servers WHERE id=$1`, id).Scan(&url, &env, &enabled); err != nil {
		t.Fatal(err)
	}
	if url != "http://127.0.0.1:18001/mcp" || !enabled {
		t.Fatalf("seeded replayd mcp url=%q enabled=%v", url, enabled)
	}
	if env != `{"Authorization": "Bearer ${VERMILION_MCP_SECRET_REPLAYD_TOKEN}"}` && env != `{"Authorization":"Bearer ${VERMILION_MCP_SECRET_REPLAYD_TOKEN}"}` {
		t.Fatalf("seeded replayd env=%s", env)
	}
	rows, err := d.Query(`SELECT a.key FROM agent_visibility v JOIN agents a ON a.id=v.agent_id
		WHERE v.resource_kind='mcp' AND v.resource_id=$1 AND v.enabled`, id)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != "worker" {
		t.Fatalf("replayd mcp visibility=%v, want only worker", keys)
	}

	// A new random sidecar port must refresh the MCP URL, but an operator's
	// explicit disable must not be turned back on.
	if _, err := d.Exec(`UPDATE mcp_servers SET enabled=false WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	t.Setenv(replaydURLEnv, "http://127.0.0.1:18002")
	if err := d.seedReplaydMCP(); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT url,enabled FROM mcp_servers WHERE id=$1`, id).Scan(&url, &enabled); err != nil {
		t.Fatal(err)
	}
	if url != "http://127.0.0.1:18002/mcp" || enabled {
		t.Fatalf("refreshed replayd mcp url=%q enabled=%v", url, enabled)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM mcp_servers WHERE name='replayd'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("replayd mcp rows=%d", count)
	}
}
