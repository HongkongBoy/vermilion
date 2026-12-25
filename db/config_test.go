<<<<<<< ours
package db

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// TestPoolProfilesOrder pins the failover chain query: keyless profiles can't
// serve a request and excluded ones aren't fallback targets, so neither belongs
// in the chain; the rest come back by priority, highest first.
// Deliberately does NOT touch is_default — flipping the active profile would be a
// side effect on the shared dev database.
func TestPoolProfilesOrder(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	mk := func(name string, priority int, exclude bool, key string) int64 {
		id, err := d.SaveProfile(&LLMProfile{
			Name: name, Format: "openai", Model: "m", APIKey: key,
			Priority: priority, PoolExclude: exclude,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
		return id
	}
	lo := mk("t-pool-lo", 1, false, "k1")
	hi := mk("t-pool-hi", 9, false, "k2")
	mk("t-pool-excluded", 99, true, "k3") // excluded despite the top priority
	mk("t-pool-nokey", 50, false, "")     // no key → cannot serve anything

	chain, err := d.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, p := range chain {
		switch p.Name {
		case "t-pool-lo", "t-pool-hi":
			got = append(got, p.ID)
		case "t-pool-excluded":
			t.Fatal("pool_exclude profile entered the failover chain")
		case "t-pool-nokey":
			t.Fatal("keyless profile entered the failover chain")
		}
	}
	if len(got) != 2 || got[0] != hi || got[1] != lo {
		t.Fatalf("chain order = %v, want [hi=%d lo=%d]", got, hi, lo)
	}
}

func TestDeleteProfileContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var d DB
	if err := d.DeleteProfileContext(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeleteProfileContext error=%v, want context cancellation", err)
	}
}

func TestConfigStores(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	// LLM profile: save, active, key never serialized
	pid, err := d.SaveProfile(&LLMProfile{Name: "t-default", Format: "openai", Model: "gpt-x", APIKey: "secret123"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid)
	if err := d.SetActiveProfile(pid); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteProfile(pid); !errors.Is(err, ErrActiveLLMProfileDelete) {
		t.Fatalf("deleting active profile error=%v, want %v", err, ErrActiveLLMProfileDelete)
	}
	act, err := d.ActiveProfile()
	if err != nil || act == nil || act.APIKey != "secret123" {
		t.Fatalf("active profile/key: %+v err=%v", act, err)
	}
	// list must hide the key, expose hint
	list, _ := d.ListProfiles()
	for _, p := range list {
		if p.ID == pid {
			b, _ := json.Marshal(p)
			if string(b) == "" || contains(string(b), "secret123") {
				t.Fatalf("api key leaked in list json: %s", b)
			}
			if p.APIKeyHint != "…t123" {
				t.Fatalf("hint want …t123, got %q", p.APIKeyHint)
			}
		}
	}

	// agents seeded; prompt versioning
	ag, err := d.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent: %v", err)
	}
	v1, err := d.SavePrompt(ag.ID, "你是规划者 {{.Goal}}", "init", "test")
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := d.SavePrompt(ag.ID, "你是规划者 v2 {{.Goal}} {{.Scope}}", "edit", "test")
	if v2 != v1+1 {
		t.Fatalf("version should increment: %d -> %d", v1, v2)
	}
	cur, _ := d.CurrentPrompt(ag.ID)
	if cur != "你是规划者 v2 {{.Goal}} {{.Scope}}" {
		t.Fatalf("current prompt wrong: %q", cur)
	}
	vers, _ := d.ListPromptVersions(ag.ID)
	if len(vers) < 2 {
		t.Fatalf("want >=2 versions, got %d", len(vers))
	}
	pv, _ := d.PromptVars(ag.ID)
	// planner must have at least the seeded catalog vars (Goal, AssetSummary)
	if len(pv) < 2 {
		t.Fatalf("planner catalog want >=2 vars, got %d", len(pv))
	}
	d.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
	d.Exec(`UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)

	// mcp + skill + visibility (bidirectional via one join)
	// Clean up any leftover MCP from prior runs to keep this test idempotent.
	d.Exec(`DELETE FROM mcp_servers WHERE name = 't-gh'`)
	mid, err := d.SaveMCP(&MCPServer{Name: "t-gh", Transport: "stdio", Command: "npx", Args: json.RawMessage(`["server-github"]`), Env: json.RawMessage(`{"GITHUB_TOKEN":"x"}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// agent-side write. MCP is id-keyed (generic visibility join); skills are now
	// filesystem-based, so their visibility is keyed by skill (directory) name in a
	// dedicated table. Clear any pre-existing MCP visibility rows so the assertions
	// below isolate on exactly what this test sets.
	d.Exec(`DELETE FROM agent_visibility WHERE agent_id = $1 AND resource_kind = 'mcp'`, ag.ID)
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleSkillVisibility(ag.ID, "t-skill", true); err != nil {
		t.Fatal(err)
	}
	// agent-side read
	vm, _ := d.AgentVisible(ag.ID, "mcp")
	if len(vm) != 1 || vm[0] != mid {
		t.Fatalf("agent visible mcp: %+v", vm)
	}
	// resource-side read (same join row) → bidirectional
	ra, _ := d.ResourceAgents("mcp", mid)
	if len(ra) != 1 || ra[0] != ag.ID {
		t.Fatalf("resource agents: %+v", ra)
	}
	// toggle off
	d.ToggleVisibility(ag.ID, "mcp", mid, false)
	vm2, _ := d.AgentVisible(ag.ID, "mcp")
	if len(vm2) != 0 {
		t.Fatalf("after toggle off: %+v", vm2)
	}
	// skill visibility is name-keyed: verify the read, then deleting the skill's
	// visibility rows (called when a skill is removed) clears it.
	names, _ := d.AgentSkillNames(ag.ID)
	if len(names) != 1 || names[0] != "t-skill" {
		t.Fatalf("agent visible skills: %+v", names)
	}
	if err := d.DeleteSkillVisibility("t-skill"); err != nil {
		t.Fatal(err)
	}
	names2, _ := d.AgentSkillNames(ag.ID)
	if len(names2) != 0 {
		t.Fatalf("skill visibility should be cleared on delete: %+v", names2)
	}
	d.DeleteMCP(mid)
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// TestAgentPlannerControlled pins the first-custom-seed gating switch chain:
// schema default true, set false → read back false (all agent read paths),
// built-in agents rejected, and a legacy export doc missing the field imports
// as true. Synthetic keys only; no historical tasks touched.
func TestAgentPlannerControlled(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	// default on create
	a, err := d.CreateAgent("t_planner_ctl", "t planner ctl", "")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM agents WHERE key='t_planner_ctl'`)
	if a.PlannerControlled != true {
		t.Fatalf("new custom agent PlannerControlled=%v, want default true", a.PlannerControlled)
	}
	byKey, err := d.GetAgentByKey("t_planner_ctl")
	if err != nil || byKey == nil {
		t.Fatalf("GetAgentByKey: %v", err)
	}
	if byKey.PlannerControlled != true {
		t.Fatalf("GetAgentByKey PlannerControlled=%v, want true", byKey.PlannerControlled)
	}

	// set false → every read path sees false
	if err := d.SetAgentPlannerControlled("t_planner_ctl", false); err != nil {
		t.Fatal(err)
	}
	byKey, _ = d.GetAgentByKey("t_planner_ctl")
	if byKey.PlannerControlled != false {
		t.Fatalf("after set false: PlannerControlled=%v, want false", byKey.PlannerControlled)
	}
	found := false
	list, err := d.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	for _, la := range list {
		if la.Key == "t_planner_ctl" {
			found = true
			if la.PlannerControlled != false {
				t.Fatalf("ListAgents PlannerControlled=%v, want false", la.PlannerControlled)
			}
		}
	}
	if !found {
		t.Fatal("ListAgents missing t_planner_ctl")
	}

	// back to true
	if err := d.SetAgentPlannerControlled("t_planner_ctl", true); err != nil {
		t.Fatal(err)
	}
	byKey, _ = d.GetAgentByKey("t_planner_ctl")
	if byKey.PlannerControlled != true {
		t.Fatalf("after set true: PlannerControlled=%v, want true", byKey.PlannerControlled)
	}

	// built-in agents rejected
	if err := d.SetAgentPlannerControlled("planner", false); err == nil {
		t.Fatal("SetAgentPlannerControlled on built-in planner should fail")
	}

	// legacy export doc (no planner_controlled field) must import as true —
	// same COALESCE semantics as scripts/vermilion-config.sh agents_custom import.
	d.Exec(`DELETE FROM agents WHERE key='t_planner_ctl_legacy'`)
	_, err = d.Exec(`
INSERT INTO agents (key, name, description, role, enabled, builtin, planner_controlled)
SELECT doc->>'key', doc->>'name', doc->>'description', doc->>'role',
       COALESCE((doc->>'enabled')::bool, true), false,
       COALESCE((doc->>'planner_controlled')::bool, true)
FROM (SELECT '{"key":"t_planner_ctl_legacy","name":"legacy","role":"assistant"}'::jsonb AS doc) _st
WHERE NOT EXISTS (SELECT 1 FROM agents a WHERE a.key = _st.doc->>'key')`)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM agents WHERE key='t_planner_ctl_legacy'`)
	legacy, err := d.GetAgentByKey("t_planner_ctl_legacy")
	if err != nil || legacy == nil {
		t.Fatalf("legacy import readback: %v", err)
	}
	if legacy.PlannerControlled != true {
		t.Fatalf("legacy import (field missing) PlannerControlled=%v, want default true", legacy.PlannerControlled)
	}
}
=======
package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Autumn-27/norma/skill"
)

func TestBundledWebSkillsReferenceSeededZAPMCP(t *testing.T) {
	reg, err := skill.LoadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatalf("load bundled skills: %v", err)
	}

	for _, name := range []string{"web-app-penetration-testing", "api-security-testing"} {
		s, ok := reg.Get(name)
		if !ok {
			t.Fatalf("bundled Skill %q was not loaded", name)
		}
		found := false
		for _, mcp := range s.MCPs {
			if mcp == builtinOWASPZAPMCPName {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Skill %q does not declare the seeded ZAP MCP name %q; mcps=%v", name, builtinOWASPZAPMCPName, s.MCPs)
		}
	}
}

// TestPoolProfilesOrder pins the failover chain query: keyless profiles can't
// serve a request and excluded ones aren't fallback targets, so neither belongs
// in the chain; the rest come back by priority, highest first.
// Deliberately does NOT touch is_default — flipping the active profile would be a
// side effect on the shared dev database.
func TestPoolProfilesOrder(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	mk := func(name string, priority int, exclude bool, key string) int64 {
		id, err := d.SaveProfile(&LLMProfile{
			Name: name, Format: "openai", Model: "m", APIKey: key,
			Priority: priority, PoolExclude: exclude,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
		return id
	}
	lo := mk("t-pool-lo", 1, false, "k1")
	hi := mk("t-pool-hi", 9, false, "k2")
	mk("t-pool-excluded", 99, true, "k3") // excluded despite the top priority
	mk("t-pool-nokey", 50, false, "")     // no key → cannot serve anything

	chain, err := d.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, p := range chain {
		switch p.Name {
		case "t-pool-lo", "t-pool-hi":
			got = append(got, p.ID)
		case "t-pool-excluded":
			t.Fatal("pool_exclude profile entered the failover chain")
		case "t-pool-nokey":
			t.Fatal("keyless profile entered the failover chain")
		}
	}
	if len(got) != 2 || got[0] != hi || got[1] != lo {
		t.Fatalf("chain order = %v, want [hi=%d lo=%d]", got, hi, lo)
	}
}

func TestUpgradePromptIfCurrentPreservesCustomAndHistory(t *testing.T) {
	dsn := isolatedTestDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	a, err := d.CreateAgent("test_prompt_upgrade", "test prompt upgrade", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SavePrompt(a.ID, "old default", "built-in", "system"); err != nil {
		t.Fatal(err)
	}
	changed, err := d.UpgradePromptIfCurrent(a.ID, "old default", "new default")
	if err != nil || !changed {
		t.Fatalf("upgrade old default: changed=%v err=%v", changed, err)
	}
	versions, err := d.ListPromptVersions(a.ID)
	if err != nil || len(versions) != 2 || versions[0].Template != "new default" || versions[1].Template != "old default" {
		t.Fatalf("prompt history: %+v err=%v", versions, err)
	}
	changed, err = d.UpgradePromptIfCurrent(a.ID, "old default", "new default")
	if err != nil || changed {
		t.Fatalf("repeat upgrade: changed=%v err=%v", changed, err)
	}
	if _, err := d.SavePrompt(a.ID, "customized", "user", "user"); err != nil {
		t.Fatal(err)
	}
	changed, err = d.UpgradePromptIfCurrent(a.ID, "old default", "new default")
	current, currentErr := d.CurrentPrompt(a.ID)
	versions, historyErr := d.ListPromptVersions(a.ID)
	if err != nil || changed || currentErr != nil || current != "customized" || historyErr != nil || len(versions) != 3 {
		t.Fatalf("custom prompt changed: changed=%v current=%q versions=%d errors=%v/%v/%v", changed, current, len(versions), err, currentErr, historyErr)
	}
	for i := 0; i < 10; i++ {
		if _, err := d.SavePrompt(a.ID, "old default", "fixture", "system"); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		errs := make(chan error, 2)
		go func() {
			<-start
			_, err := d.UpgradePromptIfCurrent(a.ID, "old default", "new default")
			errs <- err
		}()
		go func() {
			<-start
			_, err := d.SavePrompt(a.ID, "concurrent user edit", "user", "user")
			errs <- err
		}()
		close(start)
		for j := 0; j < 2; j++ {
			if err := <-errs; err != nil {
				t.Fatalf("concurrent prompt write: %v", err)
			}
		}
		current, err := d.CurrentPrompt(a.ID)
		if err != nil || current != "concurrent user edit" {
			t.Fatalf("concurrent user edit lost: current=%q err=%v", current, err)
		}
	}
	for i := 0; i < 10; i++ {
		fresh, err := d.CreateAgent(fmt.Sprintf("test_prompt_seed_%d", i), "seed race", "")
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		errs := make(chan error, 2)
		go func() {
			<-start
			errs <- d.SeedPromptIfEmpty(fresh.ID, "seed default")
		}()
		go func() {
			<-start
			_, err := d.SavePrompt(fresh.ID, "concurrent user edit", "user", "user")
			errs <- err
		}()
		close(start)
		for j := 0; j < 2; j++ {
			if err := <-errs; err != nil {
				t.Fatalf("concurrent seed and edit: %v", err)
			}
		}
		current, err := d.CurrentPrompt(fresh.ID)
		if err != nil || current != "concurrent user edit" {
			t.Fatalf("seed overwrote concurrent user edit: current=%q err=%v", current, err)
		}
	}
}

func TestDeleteProfileContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var d DB
	if err := d.DeleteProfileContext(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeleteProfileContext error=%v, want context cancellation", err)
	}
}

func TestBuiltinSkillVisibilitySeedsAndPreservesOptOut(t *testing.T) {
	dsn := isolatedTestDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open isolated PostgreSQL database: %v", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	reopen := func() {
		next, err := Open(dsn)
		if err != nil {
			t.Fatalf("reopen database: %v", err)
		}
		if err := d.Close(); err != nil {
			if closeErr := next.Close(); closeErr != nil {
				t.Errorf("close replacement database after reopen failure: %v", closeErr)
			}
			t.Fatalf("close database before reopen: %v", err)
		}
		d = next
	}

	ag, err := d.GetAgentByKey("worker")
	if err != nil || ag == nil {
		t.Fatalf("worker agent: %v", err)
	}
	const observationSkill = "interpret-cyberspace-observations"
	auto, err := d.GetAgentByKey("auto")
	if err != nil || auto == nil {
		t.Fatalf("auto agent: %v", err)
	}
	assertObservationVisibility := func(agentID int64, want bool) {
		t.Helper()
		names, err := d.AgentSkillNames(agentID)
		if err != nil || hasSkillName(names, observationSkill) != want {
			t.Fatalf("agent %d observation skill visibility want=%t got=%v err=%v", agentID, want, names, err)
		}
	}
	assertObservationVisibility(auto.ID, true)
	assertObservationVisibility(ag.ID, true)
	if err := d.ToggleSkillVisibility(auto.ID, observationSkill, false); err != nil {
		t.Fatal(err)
	}

	skillNames := []string{
		"application-security-testing",
		"web-app-penetration-testing",
		"api-security-testing",
		"owasp-top-10-testing",
		"find-security-vulnerabilities-in-code",
		"playwright-cli",
	}
	for _, name := range skillNames {
		if _, err := d.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, ag.ID, name); err != nil {
			t.Fatal(err)
		}
	}
	reopen()
	assertObservationVisibility(auto.ID, false)
	visible, err := d.AgentSkillNames(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range skillNames {
		if !hasSkillName(visible, name) {
			t.Errorf("default skill %s not visible to worker: %v", name, visible)
		}
	}

	if err := d.SetAgentSkillVisibility(ag.ID, []string{"api-recon"}); err != nil {
		t.Fatal(err)
	}
	reopen()
	visible, err = d.AgentSkillNames(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range skillNames {
		if hasSkillName(visible, name) {
			t.Errorf("builtin seed restored manually disabled skill %s: %v", name, visible)
		}
	}

	if err := d.ToggleSkillVisibility(ag.ID, skillNames[0], true); err != nil {
		t.Fatal(err)
	}
	reopen()
	visible, err = d.AgentSkillNames(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !hasSkillName(visible, skillNames[0]) {
		t.Fatalf("explicitly enabled skill %s became hidden: %v", skillNames[0], visible)
	}
	if err := d.ToggleSkillVisibility(ag.ID, skillNames[0], false); err != nil {
		t.Fatal(err)
	}
	reopen()
	visible, err = d.AgentSkillNames(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	if hasSkillName(visible, skillNames[0]) {
		t.Fatalf("builtin seed restored manually toggled-off skill %s: %v", skillNames[0], visible)
	}
}

func TestDefaultMCPAccessPreservesExistingChoicesAndSeedsNewAgents(t *testing.T) {
	dsn := isolatedTestDSN(t)
	d, fresh, err := OpenWithInitStatus(dsn)
	if err != nil {
		t.Fatalf("open isolated PostgreSQL database: %v", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	reopen := func() {
		t.Helper()
		next, initialized, err := OpenWithInitStatus(dsn)
		if err != nil {
			t.Fatal(err)
		}
		old := d
		d = next
		if initialized {
			t.Error("existing deployment classified as new")
		}
		if err := old.Close(); err != nil {
			t.Fatal(err)
		}
	}

	if !fresh {
		t.Fatal("empty test database classified as existing")
	}
	agents, err := d.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	worker, err := d.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker agent: %v", err)
	}
	var browserID int64
	var enabled bool
	if err := d.QueryRow(`SELECT id, enabled FROM mcp_servers WHERE name='browser'`).Scan(&browserID, &enabled); err != nil || !enabled {
		t.Fatalf("new database browser default: enabled=%v err=%v", enabled, err)
	}
	if ids, err := d.ResourceAgents("mcp", browserID); err != nil || len(ids) != len(agents) {
		t.Fatalf("new database browser visibility: agents=%v err=%v", ids, err)
	}
	if err := d.ToggleVisibility(worker.ID, "mcp", browserID, false); err != nil {
		t.Fatal(err)
	}
	newMCP := &MCPServer{
		Name: "test-configured-mcp", Transport: "http", URL: "http://127.0.0.1:12345",
	}
	mcpID, err := d.SaveMCP(newMCP)
	if err != nil {
		t.Fatalf("save MCP: %v", err)
	}
	if !newMCP.Enabled {
		t.Fatal("SaveMCP should expose the effective default-enabled state to callers")
	}
	createdMCPs, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range createdMCPs {
		if server.ID == mcpID && !server.Enabled {
			t.Fatal("configured MCP should default to enabled when created")
		}
	}
	visibleAgents, err := d.ResourceAgents("mcp", mcpID)
	if err != nil || len(visibleAgents) != len(agents) {
		t.Fatalf("new MCP visibility=%v err=%v, want all %d agents", visibleAgents, err, len(agents))
	}
	if _, err := d.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, mcpID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
VALUES ($1, 'mcp', $2, '', false)`, worker.ID, mcpID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE mcp_servers SET enabled=false WHERE id=$1`, mcpID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE mcp_servers SET enabled=false WHERE name='browser'`); err != nil {
		t.Fatal(err)
	}
	placeholder := &MCPServer{
		Name: "ScopeSentry", Transport: "http", Env: json.RawMessage(`{"X-API-Key":""}`),
	}
	for _, server := range createdMCPs {
		if server.Name == placeholder.Name {
			placeholder.ID = server.ID
			break
		}
	}
	if placeholder.ID == 0 {
		t.Fatal("seeded ScopeSentry placeholder is missing")
	}
	placeholderID, err := d.SaveMCP(placeholder)
	if err != nil {
		t.Fatalf("save ScopeSentry placeholder: %v", err)
	}
	if placeholder.Enabled {
		t.Fatal("SaveMCP should keep an unconfigured ScopeSentry placeholder disabled")
	}
	createdMCPs, err = d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range createdMCPs {
		if server.ID == placeholderID && server.Enabled {
			t.Fatal("unconfigured ScopeSentry placeholder should remain disabled")
		}
	}
	if err := d.SeedDefaultSkillVisibility("test-installed-skill"); err != nil {
		t.Fatal(err)
	}
	reopen()
	servers, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	disabled := 0
	for _, server := range servers {
		if server.ID == browserID || server.ID == mcpID || server.ID == placeholderID {
			if server.Enabled {
				t.Fatalf("reopening enabled disabled MCP %d", server.ID)
			}
			disabled++
		}
	}
	if disabled != 3 {
		t.Fatalf("expected three preserved disabled records, got %d", disabled)
	}
	if ids, err := d.ResourceAgents("mcp", browserID); err != nil || len(ids) != len(agents)-1 {
		t.Fatalf("reopening changed browser grants: agents=%v err=%v", ids, err)
	}
	repaired, err := d.CreateAgentWithoutMCPAccess("upgrade_agent", "Upgrade Agent", "")
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := d.AgentVisible(repaired.ID, "mcp"); err != nil || len(ids) != 0 {
		t.Fatalf("automatic repair granted MCP access: %v, err=%v", ids, err)
	}
	var rows, optedOut int
	if err := d.QueryRow(`SELECT count(*), count(*) FILTER (WHERE agent_id=$2 AND NOT enabled)
FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, mcpID, worker.ID).Scan(&rows, &optedOut); err != nil || rows != 1 || optedOut != 1 {
		t.Fatalf("reopening changed MCP visibility: rows=%d optedOut=%d err=%v", rows, optedOut, err)
	}
	for _, agent := range agents {
		names, err := d.AgentSkillNames(agent.ID)
		if err != nil || !hasSkillName(names, "test-installed-skill") {
			t.Fatalf("skill not visible to agent %s: names=%v err=%v", agent.Key, names, err)
		}
	}

	if err := d.ToggleSkillVisibility(worker.ID, "test-installed-skill", false); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedDefaultSkillVisibility("test-installed-skill"); err != nil {
		t.Fatal(err)
	}
	workerSkills, err := d.AgentSkillNames(worker.ID)
	if err != nil || hasSkillName(workerSkills, "test-installed-skill") {
		t.Fatalf("skill default seeding restored explicit opt-out: skills=%v err=%v", workerSkills, err)
	}

	newAgent, err := d.CreateAgent("resource_test_agent", "Resource Test Agent", "")
	if err != nil {
		t.Fatalf("create agent: %v", err)
	}
	newAgentResources, err := d.AgentVisible(newAgent.ID, "mcp")
	if err != nil {
		t.Fatal(err)
	}
	foundMCP := false
	for _, id := range newAgentResources {
		if id == mcpID {
			foundMCP = true
		}
	}
	if !foundMCP {
		t.Fatalf("new Agent did not inherit MCP %d visibility: %v", mcpID, newAgentResources)
	}
	newAgentSkills, err := d.AgentSkillNames(newAgent.ID)
	if err != nil || !hasSkillName(newAgentSkills, "test-installed-skill") {
		t.Fatalf("new Agent did not inherit Skill: skills=%v err=%v", newAgentSkills, err)
	}

	if _, err := d.Exec(`UPDATE mcp_servers SET enabled=false WHERE id=$1`, mcpID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp' AND resource_id=$2`, worker.ID, mcpID); err != nil {
		t.Fatal(err)
	}
	reopen()
	servers, err = d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range servers {
		if server.ID == mcpID && server.Enabled {
			t.Fatal("repeated migration re-enabled an explicitly disabled MCP")
		}
	}
	visibleAgents, err = d.ResourceAgents("mcp", mcpID)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range visibleAgents {
		if id == worker.ID {
			t.Fatal("repeated migration restored an explicitly revoked MCP grant")
		}
	}
}

func isolatedTestDSN(t *testing.T) string {
	t.Helper()
	baseDSN := testDSN(t)
	baseURL, err := url.Parse(baseDSN)
	if err != nil || (baseURL.Scheme != "postgres" && baseURL.Scheme != "postgresql") {
		t.Skipf("configured PostgreSQL DSN is not a URL")
	}

	databaseName := fmt.Sprintf("artex_test_%d_%d", os.Getpid(), time.Now().UnixNano())
	testURL := *baseURL
	testURL.Path = "/" + databaseName
	testURL.RawPath = ""
	adminURL := *baseURL
	adminURL.Path = "/postgres"
	adminURL.RawPath = ""
	admin, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		t.Skipf("connect to PostgreSQL for isolated test database: %v", err)
	}
	if err := admin.Ping(); err != nil {
		if closeErr := admin.Close(); closeErr != nil {
			t.Errorf("close PostgreSQL setup connection: %v", closeErr)
		}
		t.Skipf("PostgreSQL unavailable for isolated test database: %v", err)
	}
	if _, err := admin.Exec(`CREATE DATABASE "` + databaseName + `"`); err != nil {
		if closeErr := admin.Close(); closeErr != nil {
			t.Errorf("close PostgreSQL setup connection: %v", closeErr)
		}
		t.Skipf("cannot create isolated test database: %v", err)
	}
	t.Cleanup(func() {
		admin, err := sql.Open("pgx", adminURL.String())
		if err != nil {
			t.Errorf("connect to PostgreSQL for test database cleanup: %v", err)
			return
		}
		if _, err := admin.Exec(`DROP DATABASE IF EXISTS "` + databaseName + `"`); err != nil {
			t.Errorf("drop isolated test database: %v", err)
		}
		if err := admin.Close(); err != nil {
			t.Errorf("close PostgreSQL cleanup connection: %v", err)
		}
	})
	if err := admin.Close(); err != nil {
		t.Fatalf("close PostgreSQL setup connection: %v", err)
	}
	return testURL.String()
}

func hasSkillName(names []string, target string) bool {
	for _, name := range names {
		if name == target {
			return true
		}
	}
	return false
}

func TestConfigStores(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	// LLM profile: save, active, key never serialized
	pid, err := d.SaveProfile(&LLMProfile{Name: "t-default", Format: "openai", Model: "gpt-x", APIKey: "secret123"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid)
	if err := d.SetActiveProfile(pid); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteProfile(pid); !errors.Is(err, ErrActiveLLMProfileDelete) {
		t.Fatalf("deleting active profile error=%v, want %v", err, ErrActiveLLMProfileDelete)
	}
	act, err := d.ActiveProfile()
	if err != nil || act == nil || act.APIKey != "secret123" {
		t.Fatalf("active profile/key: %+v err=%v", act, err)
	}
	// list must hide the key, expose hint
	list, _ := d.ListProfiles()
	for _, p := range list {
		if p.ID == pid {
			b, _ := json.Marshal(p)
			if string(b) == "" || contains(string(b), "secret123") {
				t.Fatalf("api key leaked in list json: %s", b)
			}
			if p.APIKeyHint != "…t123" {
				t.Fatalf("hint want …t123, got %q", p.APIKeyHint)
			}
		}
	}

	// agents seeded; prompt versioning
	ag, err := d.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent: %v", err)
	}
	v1, err := d.SavePrompt(ag.ID, "你是规划者 {{.Goal}}", "init", "test")
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := d.SavePrompt(ag.ID, "你是规划者 v2 {{.Goal}} {{.Scope}}", "edit", "test")
	if v2 != v1+1 {
		t.Fatalf("version should increment: %d -> %d", v1, v2)
	}
	cur, _ := d.CurrentPrompt(ag.ID)
	if cur != "你是规划者 v2 {{.Goal}} {{.Scope}}" {
		t.Fatalf("current prompt wrong: %q", cur)
	}
	vers, _ := d.ListPromptVersions(ag.ID)
	if len(vers) < 2 {
		t.Fatalf("want >=2 versions, got %d", len(vers))
	}
	pv, _ := d.PromptVars(ag.ID)
	// planner must have at least the seeded catalog vars (Goal, AssetSummary)
	if len(pv) < 2 {
		t.Fatalf("planner catalog want >=2 vars, got %d", len(pv))
	}
	d.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
	d.Exec(`UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)

	// mcp + skill + visibility (bidirectional via one join)
	// Clean up any leftover MCP from prior runs to keep this test idempotent.
	d.Exec(`DELETE FROM mcp_servers WHERE name = 't-gh'`)
	mid, err := d.SaveMCP(&MCPServer{Name: "t-gh", Transport: "stdio", Command: "npx", Args: json.RawMessage(`["server-github"]`), Env: json.RawMessage(`{"GITHUB_TOKEN":"x"}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// Toggling this resource must leave the agent's built-in grants intact.
	if _, err := d.Exec(`DELETE FROM agent_visibility WHERE resource_kind = 'mcp' AND resource_id = $1`, mid); err != nil {
		t.Fatal(err)
	}
	before, err := d.AgentVisible(ag.ID, "mcp")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(before)
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleSkillVisibility(ag.ID, "t-skill", true); err != nil {
		t.Fatal(err)
	}
	// agent-side read
	vm, err := d.AgentVisible(ag.ID, "mcp")
	want := append(slices.Clone(before), mid)
	slices.Sort(want)
	slices.Sort(vm)
	if err != nil || !slices.Equal(vm, want) {
		t.Fatalf("agent visible mcp: %v, want %v, err=%v", vm, want, err)
	}
	// resource-side read (same join row) → bidirectional
	ra, _ := d.ResourceAgents("mcp", mid)
	if len(ra) != 1 || ra[0] != ag.ID {
		t.Fatalf("resource agents: %+v", ra)
	}
	// toggle off
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, false); err != nil {
		t.Fatal(err)
	}
	vm2, err := d.AgentVisible(ag.ID, "mcp")
	slices.Sort(vm2)
	if err != nil || !slices.Equal(vm2, before) {
		t.Fatalf("after toggle off: %v, want %v, err=%v", vm2, before, err)
	}
	// skill visibility is name-keyed: verify the read, then deleting the skill's
	// visibility rows (called when a skill is removed) clears it.
	names, _ := d.AgentSkillNames(ag.ID)
	if len(names) != 1 || names[0] != "t-skill" {
		t.Fatalf("agent visible skills: %+v", names)
	}
	if err := d.DeleteSkillVisibility("t-skill"); err != nil {
		t.Fatal(err)
	}
	names2, _ := d.AgentSkillNames(ag.ID)
	if len(names2) != 0 {
		t.Fatalf("skill visibility should be cleared on delete: %+v", names2)
	}
	d.DeleteMCP(mid)
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
>>>>>>> theirs
