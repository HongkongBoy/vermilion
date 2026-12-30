package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestManagedMCPUpsertVisibilityAndCleanup(t *testing.T) {
	d := evidenceTestDB(t)
	name := fmt.Sprintf("managed-mcp-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.DeleteMCPByName(context.Background(), name) })

	id, created, err := d.UpsertManagedMCP(context.Background(), ManagedMCP{
		Name: name, URL: "http://127.0.0.1:18001/mcp", AgentKeys: []string{"worker"}, Enabled: true,
	})
	if err != nil || !created || id <= 0 {
		t.Fatalf("create managed mcp id=%d created=%v err=%v", id, created, err)
	}
	var url string
	var enabled bool
	if err := d.QueryRow(`SELECT url,enabled FROM mcp_servers WHERE id=$1`, id).Scan(&url, &enabled); err != nil {
		t.Fatal(err)
	}
	if url != "http://127.0.0.1:18001/mcp" || !enabled {
		t.Fatalf("mcp url=%q enabled=%v", url, enabled)
	}
	var visible int
	if err := d.QueryRow(`SELECT count(*) FROM agent_visibility v JOIN agents a ON a.id=v.agent_id
		WHERE v.resource_kind='mcp' AND v.resource_id=$1 AND v.enabled AND a.key='worker'`, id).Scan(&visible); err != nil {
		t.Fatal(err)
	}
	if visible != 1 {
		t.Fatalf("worker visibility=%d", visible)
	}
	if err := d.SaveMCPTools(id, []MCPTool{{Name: "old_tool", Description: "stale"}}); err != nil {
		t.Fatal(err)
	}

	id2, created2, err := d.UpsertManagedMCP(context.Background(), ManagedMCP{
		Name: name, URL: "http://127.0.0.1:18002/mcp", AgentKeys: []string{"worker", "planner"}, Enabled: false,
	})
	if err != nil || created2 || id2 != id {
		t.Fatalf("update managed mcp id=%d created=%v err=%v", id2, created2, err)
	}
	if err := d.QueryRow(`SELECT url,enabled FROM mcp_servers WHERE id=$1`, id).Scan(&url, &enabled); err != nil {
		t.Fatal(err)
	}
	if url != "http://127.0.0.1:18002/mcp" || enabled {
		t.Fatalf("updated mcp url=%q enabled=%v", url, enabled)
	}
	if tools, err := d.MCPToolNames(id); err != nil || len(tools) != 0 {
		t.Fatalf("tool cache after URL change=%v err=%v", tools, err)
	}
	var plannerVisible int
	if err := d.QueryRow(`SELECT count(*) FROM agent_visibility v JOIN agents a ON a.id=v.agent_id
		WHERE v.resource_kind='mcp' AND v.resource_id=$1 AND a.key='planner'`, id).Scan(&plannerVisible); err != nil {
		t.Fatal(err)
	}
	if plannerVisible != 0 {
		t.Fatalf("planner visibility was added on update: %d", plannerVisible)
	}
	if n, err := d.SetMCPEnabledByName(context.Background(), name, true); err != nil || n != 1 {
		t.Fatalf("enable n=%d err=%v", n, err)
	}
	if err := d.QueryRow(`SELECT enabled FROM mcp_servers WHERE id=$1`, id).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("enable failed enabled=%v err=%v", enabled, err)
	}
	if n, err := d.DeleteMCPByName(context.Background(), name); err != nil || n != 1 {
		t.Fatalf("delete n=%d err=%v", n, err)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM mcp_servers WHERE name=$1`, name).Scan(&count); err != nil || count != 0 {
		t.Fatalf("managed mcp remains count=%d err=%v", count, err)
	}
}
