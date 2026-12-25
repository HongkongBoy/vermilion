<<<<<<< ours
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"vermilion/db"
	"vermilion/evidence"
)

type failingFindingRecorder struct{}

func (failingFindingRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("fixture persistence failed")
}

func TestReportFindingOptionalTrafficWithoutCapture(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("TCP evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	for _, refs := range []string{"", `,"traffic_refs":[]`, `,"traffic_refs":null`} {
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"TCP","severity":"low","summary":"verified TCP fixture","evidence":"command output proves the finding"`+refs+`}`), nil)
		if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
			t.Fatalf("optional traffic rejected: %v %s", err, res.Flatten())
		}
		var out db.RecordedFinding
		if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
			t.Fatal(err)
		}
		f, err := d.GetFinding(out.FindingID)
		if err != nil || f == nil || len(out.Traffic.Bindings) != 0 || f.Evidence != "command output proves the finding" {
			t.Fatalf("lost non-HTTP evidence: %+v %v", f, err)
		}
	}
	if notices != 3 {
		t.Fatalf("successful reports notified %d times", notices)
	}
}

func TestReportFindingAtomicContract(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("report contract", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	call := func(body string) string {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	ts.SetFindingRecorder(failingFindingRecorder{})
	if got := call(`{"vulnclass":"TEST","summary":"fail","severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "persistence failed") {
		t.Fatal(got)
	}
	if notices != 0 || ts.writes.Findings != 0 {
		t.Fatal("notified before commit")
	}
	ts.SetFindingRecorder(nil)
	got := call(`{"vulnclass":"TEST","summary":"legacy report","severity":"low"}`)
	lines := strings.SplitN(got, "\n", 2)
	if len(lines) != 2 {
		t.Fatal(got)
	}
	var out db.RecordedFinding
	if err = json.Unmarshal([]byte(lines[1]), &out); err != nil {
		t.Fatal(err)
	}
	if lines[0] != fmt.Sprintf("finding recorded: %d", out.NodeID) || out.FindingID <= 0 || notices != 1 {
		t.Fatal(got)
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || f == nil || f.NodeID == nil || *f.NodeID != out.NodeID {
		t.Fatalf("wrong finding/node mapping: %+v %v", f, err)
	}
	if got = call(`{"vulnclass":"TEST","summary":"no storage","severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "未登记") {
		t.Fatal(got)
	}
	if notices != 1 {
		t.Fatal("failed tool triggered reporter")
	}
}
=======
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/evidence"
)

type failingFindingRecorder struct{}

func (failingFindingRecorder) SubmitCandidate(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.FindingCandidate, error) {
	return nil, errors.New("fixture persistence failed")
}

func TestReportFindingOptionalTrafficWithoutCapture(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("TCP evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	for _, refs := range []string{"", `,"traffic_refs":[]`, `,"traffic_refs":null`} {
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"TCP","severity":"low","summary":"verified TCP fixture","evidence":"command output proves the finding"`+refs+`}`), nil)
		var c db.FindingCandidate
		if err != nil || json.Unmarshal([]byte(res.Flatten()), &c) != nil || c.ID <= 0 || c.Status != "pending" || c.TrafficCount != 0 || c.FindingID != 0 {
			t.Fatalf("optional traffic rejected: %v %s", err, res.Flatten())
		}
	}
	queue, err := ts.ts.FindingCandidates(t.Context(), "", 0, 0)
	if err != nil || len(queue) != 1 || notices != 1 || ts.Writes().Candidates != 1 {
		t.Fatalf("queue=%d notices=%d error=%v", len(queue), notices, err)
	}
	rows, err := ts.ts.FindingCandidates(t.Context(), "", queue[0].ID, 0)
	if err != nil || len(rows) != 1 || rows[0].Detail.Evidence != "command output proves the finding" {
		t.Fatal("lost non-HTTP evidence", err)
	}

}

func TestReportFindingAtomicContract(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("report contract", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	call := func(body string) string {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	ts.SetFindingRecorder(failingFindingRecorder{})
	if got := call(`{"vulnclass":"TEST","summary":"fail","severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "persistence failed") {
		t.Fatal(got)
	}
	if notices != 0 || ts.writes.Findings != 0 {
		t.Fatal("notified before commit")
	}
	ts.SetFindingRecorder(nil)
	got := call(`{"vulnclass":"TEST","summary":"legacy report","severity":"low"}`)
	var out db.FindingCandidate
	if err = json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatal(err)
	}
	if out.ID <= 0 || out.Status != "pending" || out.NodeID != 0 || out.FindingID != 0 || notices != 1 {
		t.Fatal(got)
	}
	var count int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM findings WHERE task_id=$1)+(SELECT count(*) FROM exploration_nodes WHERE exploration_id=$2 AND kind='finding')`, task.ID, task.ExplorationID).Scan(&count); err != nil || count != 0 {
		t.Fatal("Worker published a finding", err)
	}
	if got = call(`{"vulnclass":"TEST","summary":"no storage","severity":"low","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "未登记") {
		t.Fatal(got)
	}
	if notices != 1 {
		t.Fatal("failed tool triggered reporter")
	}
}

func TestDuplicateFindingNotifiesPlannerForSteering(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTask("duplicate finding", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://127.0.0.1:9443", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Assets().DeleteByIDs([]int64{assetID}); err != nil {
			t.Errorf("cleanup asset: %v", err)
		}
	})
	ts := NewToolSet(d.Exploration(task.ExplorationID), "")
	ts.taskID = task.ID
	ts.worker = "work#1"
	var notices []string
	ts.SetNotifyFinding(func(_ int64, summary string) { notices = append(notices, summary) })
	body := fmt.Sprintf(`{"vulnclass":"未授权访问","severity":"high","summary":"duplicate fixture","vuln_family":"missing_authentication","asset_ids":[%d],"target_endpoint":{"asset_id":%d,"port":9443,"scheme":"https"}}`, assetID, assetID)
	first, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
	var one, two db.FindingCandidate
	if err != nil || json.Unmarshal([]byte(first.Flatten()), &one) != nil || !one.Changed {
		t.Fatal("first submission", err)
	}
	second, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
	if err != nil || json.Unmarshal([]byte(second.Flatten()), &two) != nil || two.Changed || two.ID != one.ID || len(notices) != 1 {
		t.Fatal("retry created work", err)
	}
	ts.worker = "work#2"
	supplement, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
	if err != nil || !strings.Contains(supplement.Flatten(), "已有同键候选") || !strings.Contains(supplement.Flatten(), "请勿重复上报") || len(notices) != 2 || !strings.HasPrefix(notices[1], CandidateNoticePrefix) {
		t.Fatal("missing duplicate hint", err)
	}
}
>>>>>>> theirs
