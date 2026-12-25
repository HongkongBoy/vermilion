package db

import (
	"fmt"
	"strings"
	"testing"
)

func TestExplorationFlow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "拿下测试目标")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) // cascades nodes/edges/activity
	es := d.Exploration(expID)

	// goal node + two intents
	goal, err := es.AddGoal(map[string]any{"text": "getadmin", "vulnclass": "authz"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.AddIntent(map[string]any{"summary": "enumerate endpoints"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	i2, err := es.AddIntent(map[string]any{"summary": "test idor"}, 8, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// frontier ordered by priority desc → i2(8) before i1(5)
	fr, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) != 2 || fr[0].ID != i2 {
		t.Fatalf("frontier order wrong: %+v", fr)
	}

	// atomic claim: first wins, second on same id fails
	ok, err := es.ClaimIntent(i2, "worker-1")
	if err != nil || !ok {
		t.Fatalf("claim i2: ok=%v err=%v", ok, err)
	}
	ok2, _ := es.ClaimIntent(i2, "worker-2")
	if ok2 {
		t.Fatalf("double-claim should fail")
	}

	// finding yields from intent, proves goal
	find, err := es.AddNode("finding", map[string]any{"vulnclass": "idor", "severity": "high"}, 9, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Link(i2, "yields", find); err != nil {
		t.Fatal(err)
	}
	if err := es.Link(find, "proves", goal); err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}

	// lineage: ancestors of the finding traced backward — here {i2, find} joined by
	// the yields edge. The proves→goal edge is DOWNSTREAM (goal must be excluded),
	// and the unrelated intent i1 is not on any path to the finding (excluded too).
	lnNodes, lnEdges, err := es.FindingLineage(find)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]bool{}
	for _, n := range lnNodes {
		got[n.ID] = true
	}
	if len(lnNodes) != 2 || !got[find] || !got[i2] {
		t.Fatalf("lineage nodes: want {i2,find}, got %+v", lnNodes)
	}
	if got[goal] {
		t.Fatalf("lineage must exclude the proved goal (it is downstream of the finding)")
	}
	if len(lnEdges) != 1 || lnEdges[0].From != i2 || lnEdges[0].To != find || lnEdges[0].Rel != "yields" {
		t.Fatalf("lineage edges: want i2-yields->find, got %+v", lnEdges)
	}

	// activity poll by id cursor
	id1, err := es.AppendActivity(Activity{Worker: "worker-1", Kind: "tool_use", Tool: "Bash", Summary: "ran curl", Detail: "full output"})
	if err != nil {
		t.Fatal(err)
	}
	items, cursor, err := es.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || cursor != id1 {
		t.Fatalf("activity list: items=%d cursor=%d", len(items), cursor)
	}
	det, _ := es.ActivityDetail(id1)
	if det != "full output" {
		t.Fatalf("detail want 'full output', got %q", det)
	}
	// incremental: nothing new after cursor
	items2, _, _ := es.ActivityList(nil, cursor, 100)
	if len(items2) != 0 {
		t.Fatalf("incremental poll should be empty, got %d", len(items2))
	}

	// stats
	st, _ := es.Stats()
	if st["intent"] != 2 || st["goal"] != 1 || st["finding"] != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestAssetFactsFromAssetsPrefersEachAssetAndRequiresTerminalWorkerOutput(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("honeypot fact context", "same-host evidence")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)

	primaryID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("honeypot-fact-primary-%d.invalid", expID)})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, primaryID)
	secondaryID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("honeypot-fact-secondary-%d.invalid", expID)})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, secondaryID)

	addTerminalFact := func(assetID int64, summary string, terminal bool) int64 {
		t.Helper()
		intentID, addErr := store.AddIntent(map[string]any{"summary": summary}, 1, nil, "worker")
		if addErr != nil {
			t.Fatal(addErr)
		}
		factID, addErr := store.AddNode(KindFact, map[string]any{"summary": summary}, 0, "confirmed", "worker", []int64{assetID})
		if addErr != nil {
			t.Fatal(addErr)
		}
		if addErr = store.Link(intentID, RelYields, factID); addErr != nil {
			t.Fatal(addErr)
		}
		if terminal {
			if addErr = store.SetIntentState(intentID, "done"); addErr != nil {
				t.Fatal(addErr)
			}
		}
		return factID
	}
	primaryOldestID := addTerminalFact(primaryID, "primary oldest", true)
	primaryOlderID := addTerminalFact(primaryID, "primary older", true)
	primaryNewestID := addTerminalFact(primaryID, "primary newest", true)
	duplicateIntentID, err := store.AddIntent(map[string]any{"summary": "duplicate producer"}, 1, nil, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(duplicateIntentID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := store.Link(duplicateIntentID, RelYields, primaryNewestID); err != nil {
		t.Fatal(err)
	}
	secondaryNewestID := addTerminalFact(secondaryID, "secondary newest", true)
	addTerminalFact(primaryID, "unfinished worker output", false)

	facts, err := store.AssetFactsFromAssets([]int64{primaryID, primaryID, secondaryID}, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 4 {
		t.Fatalf("terminal facts=%d, want 4; all completed path facts should fit the limit and unfinished output must be excluded", len(facts))
	}
	if facts[0].AssetID != primaryID || facts[0].FactID != primaryNewestID ||
		facts[1].AssetID != secondaryID || facts[1].FactID != secondaryNewestID ||
		facts[2].AssetID != primaryID || facts[2].FactID != primaryOlderID ||
		facts[3].AssetID != primaryID || facts[3].FactID != primaryOldestID {
		t.Fatalf("fact priority must favor each asset's newest fact before older facts: %+v", facts)
	}

	currentIntentID, err := store.AddIntent(map[string]any{"summary": "current route audit"}, 1, nil, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, claimErr := store.ClaimIntent(currentIntentID, "honeypot-current-worker"); claimErr != nil || !claimed {
		t.Fatalf("claim current route audit: claimed=%v err=%v", claimed, claimErr)
	}
	currentFactID, err := store.AddNode(KindFact, map[string]any{"summary": "current route returned a Go-style 404"}, 0, "confirmed", "worker", []int64{primaryID})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(currentIntentID, RelYields, currentFactID); err != nil {
		t.Fatal(err)
	}

	terminalFacts, err := store.AssetFactsFromAssets([]int64{primaryID}, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(terminalFacts) != 3 {
		t.Fatalf("terminal-only lookup included a running fact: %+v", terminalFacts)
	}
	unrelatedIntentID, err := store.AddIntent(map[string]any{"summary": "unrelated route audit"}, 1, nil, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, claimErr := store.ClaimIntent(unrelatedIntentID, "honeypot-unrelated-worker"); claimErr != nil || !claimed {
		t.Fatalf("claim unrelated route audit: claimed=%v err=%v", claimed, claimErr)
	}
	unrelatedFactID, err := store.AddNode(KindFact, map[string]any{"summary": "unrelated running worker fact"}, 0, "confirmed", "worker", []int64{primaryID})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(unrelatedIntentID, RelYields, unrelatedFactID); err != nil {
		t.Fatal(err)
	}
	currentFacts, err := store.AssetFactsFromAssetsForIntent([]int64{primaryID}, 64, currentIntentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(currentFacts) != 4 || currentFacts[0].FactID != currentFactID || currentFacts[0].IntentID != currentIntentID || currentFacts[0].IntentState != "running" {
		t.Fatalf("current intent facts must lead the endpoint evidence: %+v", currentFacts)
	}
	for _, fact := range currentFacts {
		if fact.FactID == secondaryNewestID || fact.FactID == unrelatedFactID {
			t.Fatalf("asset or current-intent filter leaked unrelated fact: %+v", fact)
		}
		if fact.FactID == currentFactID {
			continue
		}
		if fact.IntentState == "open" {
			t.Fatalf("unrelated in-progress output must remain excluded: %+v", fact)
		}
	}
}

func TestAssetActivitiesForEndpointRequiresTerminalAnchoredMatchingCall(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("endpoint activity evidence", "preserve completed route behavior")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)

	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("activity-evidence-%d.invalid", expID)})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, assetID)
	unrelatedAssetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("activity-unrelated-%d.invalid", expID)})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, unrelatedAssetID)

	completedID, err := store.AddIntent(map[string]any{"summary": "completed endpoint comparison"}, 1, []int64{assetID}, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(completedID, "done"); err != nil {
		t.Fatal(err)
	}
	completedNodeID := completedID
	for _, activity := range []Activity{
		{NodeID: &completedNodeID, Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: "call-8080", Summary: "request captured", Detail: "GET http://192.0.2.55:8080/device/config"},
		{NodeID: &completedNodeID, Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: "call-8080", Summary: "response captured", Detail: "HTTP/1.1 404 Not Found; Go http.NotFound"},
		{NodeID: &completedNodeID, Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: "call-8081", Summary: "other port request", Detail: "GET http://192.0.2.55:8081/health"},
		{NodeID: &completedNodeID, Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: "call-8081", Summary: "other port response", Detail: "HTTP/1.1 200 OK"},
	} {
		if _, err := store.AppendActivity(activity); err != nil {
			t.Fatal(err)
		}
	}

	runningID, err := store.AddIntent(map[string]any{"summary": "unfinished endpoint comparison"}, 1, []int64{assetID}, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := store.ClaimIntent(runningID, "endpoint-activity-test"); err != nil || !claimed {
		t.Fatalf("claim running intent: claimed=%v err=%v", claimed, err)
	}
	runningNodeID := runningID
	if _, err := store.AppendActivity(Activity{
		NodeID: &runningNodeID, Worker: "worker", Kind: "tool_use", Tool: "Bash",
		ToolUseID: "call-running", Summary: "unfinished request", Detail: "GET http://192.0.2.55:8080/private",
	}); err != nil {
		t.Fatal(err)
	}

	unrelatedID, err := store.AddIntent(map[string]any{"summary": "different asset comparison"}, 1, []int64{unrelatedAssetID}, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(unrelatedID, "done"); err != nil {
		t.Fatal(err)
	}
	unrelatedNodeID := unrelatedID
	if _, err := store.AppendActivity(Activity{
		NodeID: &unrelatedNodeID, Worker: "worker", Kind: "tool_use", Tool: "Bash",
		ToolUseID: "call-unrelated", Summary: "unrelated request", Detail: "GET http://192.0.2.55:8080/admin",
	}); err != nil {
		t.Fatal(err)
	}

	items, err := store.AssetActivitiesForEndpoint([]int64{assetID}, []string{"%192.0.2.55:8080%"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("endpoint activities=%d, want only matched call and paired result: %+v", len(items), items)
	}
	if items[0].Kind != "tool_use" || items[0].IntentID != completedID || items[0].IntentState != "done" || items[0].ToolUseID != "call-8080" || !strings.Contains(items[0].Detail, "/device/config") {
		t.Fatalf("matched request provenance lost: %+v", items[0])
	}
	if items[1].Kind != "tool_result" || items[1].ToolUseID != items[0].ToolUseID || !strings.Contains(items[1].Detail, "404 Not Found") {
		t.Fatalf("paired response missing: %+v", items[1])
	}
}

func TestIntentPauseResumeAndCancelCleanup(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "worker control cleanup")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("cancel-intent-%d.invalid", expID),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, assetID)

	otherIntent, err := es.AddIntent(map[string]any{"summary": "keep intent"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := es.AddIntent(map[string]any{"summary": "cancel intent"}, 10, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := es.ClaimIntent(intentID, "worker-control-test"); err != nil || !claimed {
		t.Fatalf("initial claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}

	frontier, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range frontier {
		if node.ID == intentID {
			t.Fatalf("paused intent %d must not enter frontier", intentID)
		}
	}
	if claimed, err := es.ClaimIntent(intentID, "worker-while-paused"); err != nil || claimed {
		t.Fatalf("paused intent claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "open"); err != nil {
		t.Fatal(err)
	}
	if claimed, err := es.ClaimIntent(intentID, "worker-after-resume"); err != nil || !claimed {
		t.Fatalf("resumed intent claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}

	directFact, err := es.AddNode("fact", map[string]any{"summary": "remove fact"}, 0, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	directFinding, err := es.AddNode("finding", map[string]any{"summary": "remove finding"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	keptFact, err := es.AddNode("fact", map[string]any{"summary": "keep fact"}, 0, "confirmed", "other-worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Link(intentID, RelYields, directFact); err != nil {
		t.Fatal(err)
	}
	if err := es.Link(intentID, RelYields, directFinding); err != nil {
		t.Fatal(err)
	}
	findingRowID, err := es.AddStandaloneFinding(0, directFinding, "test", "cancelled finding", SeverityHigh, "summary", "evidence", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := es.AppendActivity(Activity{NodeID: &intentID, Worker: "worker", Kind: "result", Summary: "remove activity"})
	if err != nil {
		t.Fatal(err)
	}
	keptActivityID, err := es.AppendActivity(Activity{NodeID: &otherIntent, Worker: "other-worker", Kind: "result", Summary: "keep activity"})
	if err != nil {
		t.Fatal(err)
	}

	cleanup, err := es.CancelIntent(intentID, "paused")
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Intents != 1 || cleanup.Facts != 1 || cleanup.Findings != 1 || cleanup.Activities != 1 {
		t.Fatalf("unexpected cleanup counts: %+v", cleanup)
	}
	for _, nodeID := range []int64{intentID, directFact, directFinding} {
		node, err := es.GetNode(nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if node != nil {
			t.Fatalf("node %d survived intent cancellation", nodeID)
		}
	}
	for _, nodeID := range []int64{otherIntent, keptFact} {
		node, err := es.GetNode(nodeID)
		if err != nil || node == nil {
			t.Fatalf("unrelated node %d removed: node=%v err=%v", nodeID, node, err)
		}
	}

	assertCount := func(query string, want int, args ...any) {
		t.Helper()
		var got int
		if err := d.QueryRow(query, args...).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("query count=%d, want %d: %s", got, want, query)
		}
	}
	assertCount(`SELECT COUNT(*) FROM findings WHERE id=$1`, 0, findingRowID)
	assertCount(`SELECT COUNT(*) FROM activity WHERE id=$1`, 0, activityID)
	assertCount(`SELECT COUNT(*) FROM activity WHERE id=$1`, 1, keptActivityID)
	assertCount(`SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND (src_id=$2 OR dst_id=$2)`, 0, expID, intentID)
	assertCount(`SELECT COUNT(*) FROM exploration_anchors WHERE node_id=$1`, 0, directFact)
	assertCount(`SELECT COUNT(*) FROM assets WHERE id=$1`, 1, assetID)
}

// TestNodesPageQueryMatchesID verifies the 播报板 search filters on node id (both
// the bare number and the「#id」form the UI shows) in addition to payload/origin.
func TestNodesPageQueryMatchesID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "id 搜索")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	target, err := es.AddNode("fact", map[string]any{"summary": "needle-alpha"}, 0, "confirmed", "worker-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := es.AddNode("fact", map[string]any{"summary": "unrelated-beta"}, 0, "confirmed", "worker-b", nil)
	if err != nil {
		t.Fatal(err)
	}

	onlyTarget := func(label, q string) {
		t.Helper()
		nodes, total, err := es.NodesPage(NodeFilter{Query: q}, 1, 50)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if total != 1 || len(nodes) != 1 || nodes[0].ID != target {
			t.Fatalf("%s: q=%q total=%d nodes=%+v, want single node %d", label, q, total, nodes, target)
		}
	}

	onlyTarget("bare id", fmt.Sprint(target))
	onlyTarget("hash id", "#"+fmt.Sprint(target))
	onlyTarget("payload still works", "needle-alpha")

	// A non-matching numeric id returns nothing (and does not accidentally match other).
	if nodes, total, err := es.NodesPage(NodeFilter{Query: fmt.Sprint(target + other + 1000)}, 1, 50); err != nil {
		t.Fatal(err)
	} else if total != 0 || len(nodes) != 0 {
		t.Fatalf("non-existent id: total=%d nodes=%+v, want empty", total, nodes)
	}
}
