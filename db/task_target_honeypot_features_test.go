package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeTaskTargetHoneypotFeatureSnapshotInput(t *testing.T) {
	t.Parallel()
	base := TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: " v1 ",
		Features: []byte(`{"z":{"y":2,"x":1},"a":1}`),
	}
	first, firstHash, err := normalizeTaskTargetHoneypotFeatureSnapshotInput(base)
	if err != nil {
		t.Fatalf("normalize valid snapshot: %v", err)
	}
	base.Features = []byte(`{"a":1,"z":{"x":1,"y":2}}`)
	second, secondHash, err := normalizeTaskTargetHoneypotFeatureSnapshotInput(base)
	if err != nil {
		t.Fatalf("normalize reordered snapshot: %v", err)
	}
	if firstHash != secondHash || string(first.Features) != string(second.Features) || first.FeatureVersion != "v1" {
		t.Fatalf("snapshot canonicalization differs: first=%s/%s second=%s/%s", first.Features, firstHash, second.Features, secondHash)
	}
	var decoded map[string]any
	if err := json.Unmarshal(first.Features, &decoded); err != nil || decoded["z"] == nil {
		t.Fatalf("canonical snapshot is not a JSON object: %s, err=%v", first.Features, err)
	}

	invalid := []TaskTargetHoneypotFeatureSnapshotInput{
		{TaskID: 0, RiskID: 2, IntentID: 3, FeatureVersion: "v1", Features: []byte(`{}`)},
		{TaskID: 1, RiskID: 0, IntentID: 3, FeatureVersion: "v1", Features: []byte(`{}`)},
		{TaskID: 1, RiskID: 2, IntentID: 0, FeatureVersion: "v1", Features: []byte(`{}`)},
		{TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: "V1", Features: []byte(`{}`)},
		{TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: "v1", Features: []byte(`[]`)},
		{TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: "v1", Features: []byte(`{"x":1} {"y":2}`)},
		{TaskID: 1, RiskID: 2, IntentID: 3, FeatureVersion: "v1", Features: []byte(strings.Repeat("x", maxTaskTargetHoneypotFeatureSnapshotBytes+1))},
	}
	for _, input := range invalid {
		if _, _, err := normalizeTaskTargetHoneypotFeatureSnapshotInput(input); !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
			t.Fatalf("invalid feature snapshot accepted or misclassified: %+v, err=%v", input, err)
		}
	}
}

func TestCreateTaskTargetHoneypotFeatureSnapshotIsScopedIdempotentAndBounded(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("蜜罐特征快照测试", "检查快照边界", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("honeypot-features-%d.example.test", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"description": "检查目标服务"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	secondIntentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"description": "复查同一目标服务"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	otherAssetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("honeypot-features-other-%d.example.test", time.Now().UnixNano()), TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	otherIntentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"description": "检查另一个目标服务"}, 1, []int64{otherAssetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	ip := fmt.Sprintf("192.0.2.%d", time.Now().UnixNano()%254+1)
	ipAssetID, err := assets.UpsertIP(UpsertIPReq{IP: ip, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	serviceAssetID, err := assets.UpsertOtherService(UpsertOtherServiceReq{
		IP: ip, Port: 9443, ServiceName: "https", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	ipIntentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"description": "通过 IP 锚点检查服务"}, 1, []int64{ipAssetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE id IN ($1,$2,$3,$4)`, assetID, otherAssetID, ipAssetID, serviceAssetID); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})
	risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: 8443, Scheme: "https",
		Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	sameHostRisk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: serviceAssetID, IntentID: ipIntentID, Port: 9443, Scheme: "https",
		Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err != nil {
		t.Fatalf("record service risk under same-host IP intent: %v", err)
	}
	if created, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: task.ID, RiskID: sameHostRisk.ID, IntentID: ipIntentID, FeatureVersion: "v1", Features: []byte(`{"status":204}`),
	}); err != nil || !created {
		t.Fatalf("create same-host IP-anchored feature snapshot created=%t err=%v", created, err)
	}
	input := TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: task.ID, RiskID: risk.ID, IntentID: intentID, FeatureVersion: "v1", Features: []byte(`{"status":200}`),
	}
	created, err := d.CreateTaskTargetHoneypotFeatureSnapshot(input)
	if err != nil || !created {
		t.Fatalf("create snapshot created=%t, err=%v", created, err)
	}
	created, err = d.CreateTaskTargetHoneypotFeatureSnapshot(input)
	if err != nil || created {
		t.Fatalf("duplicate snapshot created=%t, err=%v", created, err)
	}
	updatedRisk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, IntentID: secondIntentID, Port: 8443, Scheme: "https",
		Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err != nil || updatedRisk.ID != risk.ID {
		t.Fatalf("refresh endpoint risk=%+v err=%v", updatedRisk, err)
	}
	delayedObservation := input
	delayedObservation.Features = []byte(`{"status":201}`)
	if created, err := d.CreateTaskTargetHoneypotFeatureSnapshot(delayedObservation); err != nil || !created {
		t.Fatalf("snapshot for earlier same-asset intent created=%t, err=%v", created, err)
	}
	wrongIntent := input
	wrongIntent.IntentID = otherIntentID
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(wrongIntent); !errors.Is(err, ErrTaskTargetHoneypotNotFound) {
		t.Fatalf("intent anchored to another asset was not rejected: %v", err)
	}
	wrongTask := input
	wrongTask.TaskID++
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(wrongTask); !errors.Is(err, ErrTaskTargetHoneypotNotFound) {
		t.Fatalf("mismatched task was not rejected: %v", err)
	}

	for index := 0; index < maxTaskTargetHoneypotFeatureSnapshotsRisk; index++ {
		features := []byte(fmt.Sprintf(`{"observation":%d}`, index))
		if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
			TaskID: task.ID, RiskID: risk.ID, IntentID: intentID, FeatureVersion: "v1", Features: features,
		}); err != nil {
			t.Fatalf("add bounded snapshot %d: %v", index, err)
		}
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM task_target_honeypot_feature_snapshots WHERE risk_id=$1`, risk.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != maxTaskTargetHoneypotFeatureSnapshotsRisk {
		t.Fatalf("snapshot count=%d, want cap %d", count, maxTaskTargetHoneypotFeatureSnapshotsRisk)
	}
}

func TestReviewedTaskTargetHoneypotCasesReturnsOnlyHumanReviewedFeatureSnapshots(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	trainingTask, err := d.CreateTaskWithOptions("蜜罐复核特征查询测试", "验证跨任务复核样例", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	targetTask, err := d.CreateTaskWithOptions("蜜罐复核特征查询目标", "排除当前任务", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("reviewed-honeypot-features-%d.example.test", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: trainingTask.ID})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(trainingTask.ExplorationID).AddIntent(map[string]any{"description": "核验目标服务"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id IN ($1,$2)`, trainingTask.ID, targetTask.ID); err != nil {
			t.Errorf("delete fixture tasks: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})

	reviewedRisk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: trainingTask.ID, AssetID: assetID, IntentID: intentID, Port: 9200, Scheme: "http",
		Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: trainingTask.ID, RiskID: reviewedRisk.ID, IntentID: intentID,
		FeatureVersion: "v1", Features: []byte(`{"schema_version":1,"endpoint":{"port":9200,"scheme":"http","application_protocol":"earlier-variant"},"http":{"response_status":200,"response_body_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","response_body_structure_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","response_body_hash_is_complete":true}}`),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: trainingTask.ID, RiskID: reviewedRisk.ID, IntentID: intentID,
		FeatureVersion: "v2", Features: []byte(`{"schema_version":2,"endpoint":{"port":9200,"scheme":"http","application_protocol":"current-variant"}}`),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: trainingTask.ID, RiskID: reviewedRisk.ID, IntentID: intentID,
		FeatureVersion: "v5", Features: []byte(`{"schema_version":5,"endpoint":{"port":9200,"scheme":"http","application_protocol":"current-variant"},"tcp":{"application_request_sent":false}}`),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: trainingTask.ID, RiskID: reviewedRisk.ID, IntentID: intentID,
		FeatureVersion: "v6", Features: []byte(`{"schema_version":6,"endpoint":{"port":9200,"scheme":"http","application_protocol":"current-variant"},"tcp":{"application_request_sent":false,"response_shape_sha256":"fingerprint"}}`),
	}); err != nil {
		t.Fatal(err)
	}
	for version := 7; version <= 12; version++ {
		featureVersion := fmt.Sprintf("v%d", version)
		features := []byte(fmt.Sprintf(`{"schema_version":%d,"endpoint":{"port":9200,"scheme":"http","application_protocol":"current-variant"},"http":{"response_text_shape_sha256":"fingerprint-%d"}}`, version, version))
		if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
			TaskID: trainingTask.ID, RiskID: reviewedRisk.ID, IntentID: intentID,
			FeatureVersion: featureVersion, Features: features,
		}); err != nil {
			t.Fatalf("create %s feature snapshot: %v", featureVersion, err)
		}
	}
	assessment, created, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
		RiskID: reviewedRisk.ID, TaskID: trainingTask.ID, SummaryHash: strings.Repeat("a", 64),
		RuleVersion: "fixture-rules-v1", PromptVersion: "fixture-prompt-v1", AssessmentInput: []byte(`{"fixture":true}`),
	})
	if err != nil || !created || assessment == nil {
		t.Fatalf("create reviewed assessment created=%t assessment=%+v err=%v", created, assessment, err)
	}
	if err := d.SetTaskTargetHoneypotLLMAssessmentFeedback(trainingTask.ID, reviewedRisk.ID, TaskTargetHoneypotLLMAssessmentAccepted); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_target_honeypots SET status='isolated' WHERE id=$1 AND task_id=$2`, reviewedRisk.ID, trainingTask.ID); err != nil {
		t.Fatal(err)
	}

	items, err := d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 24)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].RiskID != reviewedRisk.ID || items[0].State != TaskTargetHoneypotLLMAssessmentAccepted {
		t.Fatalf("unexpected reviewed examples: %+v", items)
	}
	var selected []struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal(items[0].FeatureSnapshots, &selected); err != nil {
		t.Fatalf("decode reviewed feature snapshots: %v", err)
	}
	if len(selected) != 8 || selected[0].SchemaVersion != 1 {
		t.Fatalf("selection should stay bounded and retain the earlier distinct protocol variant: %+v", selected)
	}
	versions := make(map[int]bool, len(selected))
	for _, snapshot := range selected {
		versions[snapshot.SchemaVersion] = true
	}
	if !versions[5] || !versions[6] || versions[7] || !versions[8] || !versions[9] || !versions[10] || !versions[11] || !versions[12] || versions[2] {
		t.Fatalf("unexpected representative snapshot versions: %+v", selected)
	}
	if _, err := d.RecordTaskTargetHoneypotOperatorReview(trainingTask.ID, reviewedRisk.ID, TaskTargetHoneypotOperatorReviewFalsePositive); err != nil {
		t.Fatal(err)
	}
	items, err = d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 24)
	if err != nil || len(items) != 1 || items[0].State != TaskTargetHoneypotLLMAssessmentRejected {
		t.Fatalf("manual endpoint label did not override legacy isolate feedback: cases=%+v err=%v", items, err)
	}
	if _, err := d.RecordTaskTargetHoneypotOperatorReview(trainingTask.ID, reviewedRisk.ID, TaskTargetHoneypotOperatorReviewInconclusive); err != nil {
		t.Fatal(err)
	}
	items, err = d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 24)
	if err != nil || len(items) != 0 {
		t.Fatalf("latest inconclusive label did not suppress older legacy feedback: cases=%+v err=%v", items, err)
	}
}

func TestReviewedTaskTargetHoneypotCasesInterleavesReviewedLabels(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	trainingTask, err := d.CreateTaskWithOptions("复核标签交错测试", "确保不同判定都进入案例候选池", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	targetTask, err := d.CreateTaskWithOptions("复核标签交错目标", "排除当前任务", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("reviewed-honeypot-labels-%d.example.test", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: trainingTask.ID})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(trainingTask.ExplorationID).AddIntent(map[string]any{"description": "复核服务"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id IN ($1,$2)`, trainingTask.ID, targetTask.ID); err != nil {
			t.Errorf("delete fixture tasks: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})

	for index := 0; index < 6; index++ {
		risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
			TaskID: trainingTask.ID, AssetID: assetID, IntentID: intentID, Port: 8000 + index, Scheme: "http",
			Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
		})
		if err != nil {
			t.Fatalf("create reviewed endpoint %d: %v", index, err)
		}
		verdict := TaskTargetHoneypotOperatorReviewConfirmed
		if index%2 == 1 {
			verdict = TaskTargetHoneypotOperatorReviewFalsePositive
		}
		if _, err := d.RecordTaskTargetHoneypotOperatorReview(trainingTask.ID, risk.ID, verdict); err != nil {
			t.Fatalf("review endpoint %d: %v", index, err)
		}
	}

	items, err := d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 6)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 6 {
		t.Fatalf("returned %d reviewed cases, want 6", len(items))
	}
	for index := 1; index < len(items); index++ {
		if items[index].State == items[index-1].State {
			t.Fatalf("review labels were not interleaved at positions %d and %d: %+v", index-1, index, items)
		}
	}
	for _, item := range items {
		if item.SourceTaskID != trainingTask.ID {
			t.Fatalf("reviewed case source task=%d, want=%d", item.SourceTaskID, trainingTask.ID)
		}
	}
}

func TestReviewedTaskTargetHoneypotCasesCapsSamplesPerTask(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	targetTask, err := d.CreateTaskWithOptions("跨任务取样目标", "确保单个任务不会占满学习样本", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(targetTask.ID); err != nil {
			t.Errorf("delete target task: %v", err)
		}
	})

	const taskCount = 3
	const endpointsPerTask = 10
	taskForRisk := make(map[int64]int64, taskCount*endpointsPerTask)
	assetIDs := make([]int64, 0, taskCount)
	for taskIndex := 0; taskIndex < taskCount; taskIndex++ {
		trainingTask, err := d.CreateTaskWithOptions(
			fmt.Sprintf("学习样本来源 %d", taskIndex), "每个来源都包含多个已确认端点", TaskCreateOptions{},
		)
		if err != nil {
			t.Fatal(err)
		}
		trainingTaskID := trainingTask.ID
		t.Cleanup(func() {
			if err := d.DeleteTask(trainingTaskID); err != nil {
				t.Errorf("delete training task %d: %v", trainingTaskID, err)
			}
		})

		assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{
			Domain: fmt.Sprintf("reviewed-diversity-%d-%d.example.test", time.Now().UnixNano(), taskIndex),
			TaskID: trainingTask.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		assetIDs = append(assetIDs, assetID)
		intentID, err := d.Exploration(trainingTask.ExplorationID).AddIntent(
			map[string]any{"description": "复核多个服务端点"}, 1, []int64{assetID}, "test",
		)
		if err != nil {
			t.Fatal(err)
		}
		for endpointIndex := 0; endpointIndex < endpointsPerTask; endpointIndex++ {
			risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
				TaskID: trainingTask.ID, AssetID: assetID, IntentID: intentID,
				Port: 8400 + endpointIndex, Scheme: "http", Source: "worker",
				Signal: "inconsistent_service", Confidence: "medium",
			})
			if err != nil {
				t.Fatalf("create task %d endpoint %d: %v", taskIndex, endpointIndex, err)
			}
			if _, err := d.RecordTaskTargetHoneypotOperatorReview(
				trainingTask.ID, risk.ID, TaskTargetHoneypotOperatorReviewConfirmed,
			); err != nil {
				t.Fatalf("review task %d endpoint %d: %v", taskIndex, endpointIndex, err)
			}
			taskForRisk[risk.ID] = trainingTask.ID
		}
	}
	t.Cleanup(func() {
		for _, assetID := range assetIDs {
			if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
				t.Errorf("delete training asset %d: %v", assetID, err)
			}
		}
	})

	items, err := d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 24)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != taskCount*maxTaskTargetHoneypotReviewedCasesPerTask {
		t.Fatalf("returned %d cases, want %d task-diverse cases", len(items), taskCount*maxTaskTargetHoneypotReviewedCasesPerTask)
	}
	counts := make(map[int64]int, taskCount)
	for _, item := range items {
		trainingTaskID, ok := taskForRisk[item.RiskID]
		if !ok {
			t.Fatalf("returned unrelated risk %d", item.RiskID)
		}
		counts[trainingTaskID]++
	}
	if len(counts) != taskCount {
		t.Fatalf("returned cases from %d tasks, want %d: %+v", len(counts), taskCount, counts)
	}
	for taskID, count := range counts {
		if count != maxTaskTargetHoneypotReviewedCasesPerTask {
			t.Fatalf("task %d contributed %d cases, want cap %d: %+v", taskID, count, maxTaskTargetHoneypotReviewedCasesPerTask, counts)
		}
	}
}

func TestTaskTargetHoneypotOperatorReviewIsEndpointScopedAndTrainsWithoutAssessmentInput(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	trainingTask, err := d.CreateTaskWithOptions("人工蜜罐判定反馈测试", "验证独立学习标签", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	targetTask, err := d.CreateTaskWithOptions("跨任务蜜罐判定测试", "验证排除当前任务", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("operator-review-honeypot-%d.example.test", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: trainingTask.ID})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(trainingTask.ExplorationID).AddIntent(map[string]any{"description": "观察目标服务"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id IN ($1,$2)`, trainingTask.ID, targetTask.ID); err != nil {
			t.Errorf("delete fixture tasks: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})

	risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: trainingTask.ID, AssetID: assetID, IntentID: intentID, Port: 9200, Scheme: "http",
		Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: trainingTask.ID, RiskID: risk.ID, IntentID: intentID, FeatureVersion: "v1",
		Features: []byte(`{"schema_version":1,"endpoint":{"scheme":"http"},"http":{"response_status":200}}`),
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := d.RecordTaskTargetHoneypotOperatorReview(trainingTask.ID, risk.ID, TaskTargetHoneypotOperatorReviewConfirmed); err != nil {
		t.Fatal(err)
	}
	updatedRisk, err := d.TaskTargetHoneypotByID(trainingTask.ID, risk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updatedRisk.Status != TaskTargetHoneypotStatusSuspected || updatedRisk.BlockRuleID != nil {
		t.Fatalf("manual learning label changed live risk or access rule: status=%q rule=%v", updatedRisk.Status, updatedRisk.BlockRuleID)
	}
	if _, err := d.RecordTaskTargetHoneypotOperatorReview(targetTask.ID, risk.ID, TaskTargetHoneypotOperatorReviewConfirmed); !errors.Is(err, ErrTaskTargetHoneypotNotFound) {
		t.Fatalf("cross-task risk review was not rejected: %v", err)
	}
	if _, err := d.RecordTaskTargetHoneypotOperatorReview(trainingTask.ID, risk.ID, "maybe"); !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
		t.Fatalf("unknown verdict was not rejected: %v", err)
	}

	latest, err := d.LatestTaskTargetHoneypotOperatorReviews(trainingTask.ID, []int64{risk.ID})
	if err != nil || latest[risk.ID].Verdict != TaskTargetHoneypotOperatorReviewConfirmed {
		t.Fatalf("latest endpoint review=%+v err=%v", latest, err)
	}
	items, err := d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 24)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].RiskID != risk.ID || items[0].State != TaskTargetHoneypotLLMAssessmentAccepted {
		t.Fatalf("manual label without a successful model assessment was not returned: %+v", items)
	}
	if len(items[0].AssessmentInput) != 0 || !strings.Contains(string(items[0].FeatureSnapshots), `"response_status": 200`) {
		t.Fatalf("manual training example did not use normalized endpoint features: %+v", items[0])
	}
	if currentTaskItems, err := d.ReviewedTaskTargetHoneypotCases(trainingTask.ID, 24); err != nil || len(currentTaskItems) != 0 {
		t.Fatalf("same-task training case was not excluded: cases=%+v err=%v", currentTaskItems, err)
	}

	if _, err := d.RecordTaskTargetHoneypotOperatorReview(trainingTask.ID, risk.ID, TaskTargetHoneypotOperatorReviewFalsePositive); err != nil {
		t.Fatal(err)
	}
	items, err = d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 24)
	if err != nil || len(items) != 1 || items[0].State != TaskTargetHoneypotLLMAssessmentRejected {
		t.Fatalf("latest false-positive label did not replace earlier endpoint label: cases=%+v err=%v", items, err)
	}
	if _, err := d.RecordTaskTargetHoneypotOperatorReview(trainingTask.ID, risk.ID, TaskTargetHoneypotOperatorReviewInconclusive); err != nil {
		t.Fatal(err)
	}
	items, err = d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 24)
	if err != nil || len(items) != 0 {
		t.Fatalf("latest inconclusive label should suppress older training labels: cases=%+v err=%v", items, err)
	}
}

func TestReviewedTaskTargetHoneypotCasesExcludesCurrentHostAliases(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	host := "same-host-" + suffix + ".example.test"
	targetTask, err := d.CreateTaskWithOptions("当前评估任务", "排除相同主机的历史标签", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskIDs := []int64{targetTask.ID}
	assetIDs := make([]int64, 0, 3)
	t.Cleanup(func() {
		for _, taskID := range taskIDs {
			if err := d.DeleteTask(taskID); err != nil {
				t.Errorf("delete fixture task %d: %v", taskID, err)
			}
		}
		for _, assetID := range assetIDs {
			if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
				t.Errorf("delete fixture asset %d: %v", assetID, err)
			}
		}
	})
	sameHostTask, err := d.CreateTaskWithOptions("同主机历史任务", "通过 IP 资产绑定域名", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskIDs = append(taskIDs, sameHostTask.ID)
	independentTask, err := d.CreateTaskWithOptions("独立主机历史任务", "保留独立来源案例", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskIDs = append(taskIDs, independentTask.ID)

	ip := fmt.Sprintf("2001:db8::%04x", time.Now().UnixNano()&0xffff)
	sameHostAssetID, err := assets.UpsertIP(UpsertIPReq{
		IP: ip, BoundDomains: []string{host}, TaskID: sameHostTask.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	assetIDs = append(assetIDs, sameHostAssetID)
	sameHostDomainAssetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{
		Domain: host, TaskID: sameHostTask.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	assetIDs = append(assetIDs, sameHostDomainAssetID)
	independentHost := "independent-" + suffix + ".example.test"
	independentAssetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{
		Domain: independentHost, TaskID: independentTask.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	assetIDs = append(assetIDs, independentAssetID)

	createReviewedCase := func(task *Task, assetID int64, port int) int64 {
		t.Helper()
		intentID, err := d.Exploration(task.ExplorationID).AddIntent(
			map[string]any{"description": "记录蜜罐评估样例"}, 1, []int64{assetID}, "test",
		)
		if err != nil {
			t.Fatal(err)
		}
		risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
			TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: port, Scheme: "http",
			Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.CreateTaskTargetHoneypotFeatureSnapshot(TaskTargetHoneypotFeatureSnapshotInput{
			TaskID: task.ID, RiskID: risk.ID, IntentID: intentID, FeatureVersion: "v1",
			Features: []byte(`{"schema_version":1,"endpoint":{"scheme":"http","application_protocol":"http"}}`),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.RecordTaskTargetHoneypotOperatorReview(
			task.ID, risk.ID, TaskTargetHoneypotOperatorReviewConfirmed,
		); err != nil {
			t.Fatal(err)
		}
		return risk.ID
	}
	createReviewedCase(sameHostTask, sameHostAssetID, 8401)
	createReviewedCase(sameHostTask, sameHostDomainAssetID, 8403)
	independentRiskID := createReviewedCase(independentTask, independentAssetID, 8402)

	items, err := d.ReviewedTaskTargetHoneypotCases(targetTask.ID, 24, strings.ToUpper(host+"."), ip)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].State != TaskTargetHoneypotLLMAssessmentAccepted {
		t.Fatalf("same-host alias was not excluded while independent case remained: %+v", items)
	}
	if items[0].RiskID != independentRiskID {
		t.Fatalf("same-host sample was returned instead of the independent case: got=%+v want risk=%d", items[0], independentRiskID)
	}
}
