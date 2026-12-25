package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRecordFindingMergesDuplicateEndpointAndFamily(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("发现去重", "验证同端点同根因合并", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	host := fmt.Sprintf("finding-dedupe-%x.invalid", time.Now().UnixNano())
	assetID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://" + host + ":8080", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := assets.DeleteByIDs([]int64{assetID}); err != nil {
			t.Errorf("delete test asset: %v", err)
		}
	})
	exploration := d.Exploration(task.ExplorationID)
	endpoint := &FindingTargetEndpoint{AssetID: assetID, Port: 8080, Scheme: "http"}
	base := RecordFindingInput{
		TaskID: task.ID, VulnClass: "未授权访问", Name: "未授权读取", Severity: "high", Summary: "first",
		Evidence: "evidence-1", Worker: "worker-1", AssetIDs: []int64{assetID}, TargetEndpoint: endpoint,
		EvidenceCheckStatus: EvidenceCheckMatched,
	}
	first, err := exploration.RecordFinding(context.Background(), base)
	if err != nil || first == nil || first.Merged || first.FindingID <= 0 || first.NodeID <= 0 {
		t.Fatalf("first finding=%+v err=%v", first, err)
	}
	replay, err := exploration.RecordFinding(t.Context(), base)
	if err != nil || replay == nil || !replay.Merged || replay.FindingID != first.FindingID || replay.Traffic.Version != first.Traffic.Version {
		t.Fatal("retrying the initial submission changed the evidence version")
	}
	secondInput := base
	secondInput.Name = "缺少身份认证"
	secondInput.Summary = "second"
	secondInput.Evidence = "evidence-2"
	secondInput.Counterevidence = "counter-2"
	secondInput.Worker = "worker-2"
	secondInput.RootCauseKey = "same-root"
	second, err := exploration.RecordFinding(context.Background(), secondInput)
	if err != nil || second == nil || !second.Merged || second.FindingID != first.FindingID || second.NodeID != first.NodeID {
		t.Fatalf("duplicate finding=%+v err=%v; want merge into %d/%d", second, err, first.FindingID, first.NodeID)
	}
	var retries sync.WaitGroup
	for range 4 {
		retries.Go(func() {
			rec, err := exploration.RecordFinding(t.Context(), secondInput)
			if err != nil || rec == nil || !rec.Merged || rec.FindingID != first.FindingID || rec.Traffic.Version != first.Traffic.Version+1 {
				t.Error("retry changed evidence or created another finding")
			}
		})
	}
	retries.Wait()
	var status, nodeStatus string
	if err := d.QueryRow(`SELECT f.evidence_check_status, n.payload->>'evidence_check_status'
		FROM findings f JOIN exploration_nodes n ON n.id=f.node_id WHERE f.id=$1`, first.FindingID).Scan(&status, &nodeStatus); err != nil {
		t.Fatal(err)
	}
	if status != EvidenceCheckNotAssessed || nodeStatus != status {
		t.Fatal("old verification remained in effect after merging evidence")
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("findings count=%d err=%v; want 1", count, err)
	}
	var evidence, counterevidence string
	if err := d.QueryRow(`SELECT evidence, COALESCE(counterevidence,'') FROM findings WHERE id=$1`, first.FindingID).Scan(&evidence, &counterevidence); err != nil {
		t.Fatal(err)
	}
	if strings.Count(evidence, "evidence-1") != 1 || strings.Count(evidence, "evidence-2") != 1 || strings.Count(counterevidence, "counter-2") != 1 {
		t.Fatal("merged evidence was lost or duplicated")
	}
	node, err := exploration.GetNode(first.NodeID)
	if err != nil || node == nil {
		t.Fatalf("load finding node: node=%+v err=%v", node, err)
	}
	rawPayload := node.Payload
	var payload struct {
		FindingIdentity findingIdentity  `json:"finding_identity"`
		MergedEvidence  []map[string]any `json:"merged_evidence"`
	}
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.FindingIdentity.Key == "" || payload.FindingIdentity.RootCauseKey != "same_root" || len(payload.MergedEvidence) != 1 {
		t.Fatal("unexpected identity or merged evidence count")
	}
	t.Run("retries after the preview is full", func(t *testing.T) {
		for i := 1; i < 64; i++ {
			item := secondInput
			item.Evidence = fmt.Sprintf("fixture-row-%d", i)
			item.Counterevidence = ""
			if rec, err := exploration.RecordFinding(t.Context(), item); err != nil || rec == nil || !rec.Merged {
				t.Fatalf("failed to save fixture row %d", i)
			}
		}
		overflow := secondInput
		overflow.Evidence, overflow.Counterevidence = "last-observation", "last-counter"
		overflow.EvidenceQuotes = []FindingEvidenceQuote{{Side: "response", Quote: "last-quote"}}
		for range 2 {
			rec, err := exploration.RecordFinding(t.Context(), overflow)
			if err != nil || rec == nil || !rec.Merged || rec.Traffic.Version != first.Traffic.Version+65 {
				t.Fatal("late retry duplicated the evidence or invalidated its version")
			}
		}
		var previews, receiptCount int
		var quote string
		err := d.QueryRow(`SELECT jsonb_array_length(n.payload->'merged_evidence'), count(*) OVER (),
			r.value->'evidence_quotes'->0->>'quote', f.evidence, f.counterevidence
			FROM findings f JOIN exploration_nodes n ON n.id=f.node_id
			CROSS JOIN LATERAL jsonb_each(n.payload->'merged_evidence_receipts') r
			WHERE f.id=$1`, first.FindingID).Scan(&previews, &receiptCount, &quote, &evidence, &counterevidence)
		if err != nil || previews != 64 || receiptCount != 1 || quote != "last-quote" ||
			strings.Count(evidence, "last-observation") != 1 || strings.Count(counterevidence, "last-counter") != 1 {
			t.Fatal("late evidence, quote or provenance lost or duplicated")
		}
	})
	thirdInput := secondInput
	thirdInput.RootCauseKey = "other-root"
	thirdInput.Evidence = "evidence-3"
	third, err := exploration.RecordFinding(context.Background(), thirdInput)
	if err != nil || third == nil || third.Merged || third.FindingID == first.FindingID {
		t.Fatalf("different root cause should create separate finding: %+v err=%v", third, err)
	}
	fourthInput := base
	fourthInput.VulnClass = "远程代码执行"
	fourthInput.Name = "RCE"
	fourthInput.Evidence = "evidence-rce"
	fourth, err := exploration.RecordFinding(context.Background(), fourthInput)
	if err != nil || fourth == nil || fourth.Merged || fourth.FindingID == first.FindingID || fourth.FindingID == third.FindingID {
		t.Fatalf("different family should create separate finding: %+v err=%v", fourth, err)
	}
}
