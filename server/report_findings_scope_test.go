package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/traffic"
)

func TestTaskReportScopesAssetCounts(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil || !validSandboxTestDSN(dsn) {
		t.Skip("需要独立的本地 PostgreSQL 测试库")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	create := func(sources ...int64) *Task {
		t.Helper()
		task, err := m.CreateTaskWithOptions("统计归属", "合成记录", db.TaskCreateOptions{SourceTaskIDs: sources})
		if err != nil {
			t.Fatal(err)
		}
		id := mustTaskID(t, task.ID)
		t.Cleanup(func() {
			if _, err := m.pg.DeleteTaskCascade(id, true, true); err != nil {
				t.Error(err)
			}
		})
		return task
	}
	source := create()
	current := create(mustTaskID(t, source.ID))
	add := func(task *Task, label string) {
		t.Helper()
		_, err := m.Assets().UpsertApp(db.UpsertAppReq{
			TaskID: mustTaskID(t, task.ID), Name: label, BundleID: t.Name() + "-" + source.ID + "-" + label,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(task *Task, want string) {
		t.Helper()
		res := httptest.NewRecorder()
		s := &Server{m: m}
		s.getReport(res, httptest.NewRequest(http.MethodGet, "/report?task="+task.ID, nil))
		body := res.Body.String()
		if want == "暂无关联记录" && strings.Contains(body, "app ") {
			t.Error("尚未关联任何资产的任务报告包含其他任务的应用统计")
		}
		if res.Code != http.StatusOK || !strings.Contains(body, "\n- **本任务关联资产** "+want+"\n") {
			t.Errorf("任务 %s 的关联资产统计不符，期望 %s，HTTP %d", task.ID, want, res.Code)
		}
		if !strings.Contains(body, "任务编号 #"+task.ID+"\n") || !strings.Contains(body, "缺少首次运行记录") ||
			strings.Contains(body, "本次未确认漏洞") || strings.Contains(body, "纳入报告的发现：**0**") {
			t.Error("无首次运行记录的任务不能作为已完成的测试")
		}
	}
	add(source, "private")
	check(current, "暂无关联记录")
	add(source, "shared")
	add(current, "shared")
	check(source, "app 2")
	check(current, "app 1")

	// 只让资产查询失败，其他报告数据仍可用。
	closed, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	m.assets = (&db.DB{DB: closed}).Assets()
	check(current, "统计不可用")
}

func TestTaskReportPreservesEvidenceAcrossIsolationModes(t *testing.T) {
	if dsn, _, err := db.DSN(); err != nil || !validSandboxTestDSN(dsn) {
		t.Skip("需要独立的本地 PostgreSQL 测试库")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	// 系统允许该选项后，才能对照同一环境中两种任务配置的报告结果。
	previous, exists, err := m.pg.GetSetting(settingAntiHoneypotEnabled)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingAntiHoneypotEnabled, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if exists {
			if err := m.pg.SetSetting(settingAntiHoneypotEnabled, previous); err != nil {
				t.Error(err)
			}
		} else if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", settingAntiHoneypotEnabled); err != nil {
			t.Error(err)
		}
	})
	const raw = "  合成记录中的原始响应\r\n```\n## 正文中的标题\n\t "
	const matched = "合成记录中的原始响应"
	const missing = "未出现在响应中的引用"
	for _, tc := range []struct {
		name    string
		enabled bool
		quote   string
		status  string
	}{
		{"off_matched", false, matched, db.EvidenceCheckMatched},
		{"on_matched", true, matched, db.EvidenceCheckMatched},
		{"off_unmatched", false, missing, db.EvidenceCheckUnmatched},
		{"on_unmatched", true, missing, db.EvidenceCheckUnmatched},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := m.CreateTaskWithOptions("证据对照", "合成记录", db.TaskCreateOptions{AntiHoneypotEnabledOverride: &tc.enabled})
			if err != nil {
				t.Fatal(err)
			}
			id := mustTaskID(t, task.ID)
			t.Cleanup(func() {
				if _, err := m.pg.DeleteTaskCascade(id, false, true); err != nil {
					t.Error(err)
				}
			})
			stored, err := m.pg.GetTask(id)
			if err != nil || stored == nil || stored.AntiHoneypotEnabled != tc.enabled || task.AntiHoneypotEnabled != tc.enabled {
				t.Fatalf("任务配置未按预期保存，err=%v", err)
			}
			seedServerEvidenceFlow(t, s, task.ID, []byte(raw))
			rec, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{
				TaskID: id, ExplorationID: task.ExpID, Worker: "fixture", VulnClass: "TEST",
				Name: "证据对照", Summary: "合成记录", Severity: "low", Evidence: raw,
				EvidenceQuotes: []db.FindingEvidenceQuote{{TrafficID: task.ID, Side: "response", Quote: tc.quote}},
			}, []db.TrafficRef{{TrafficID: task.ID, Role: "proof"}})
			if err != nil {
				t.Fatal(err)
			}
			f, err := m.pg.GetFinding(rec.FindingID)
			if err != nil || f == nil || f.Evidence != raw ||
				len(f.EvidenceQuotes) != 1 || f.EvidenceQuotes[0].Quote != tc.quote || f.EvidenceQuotes[0].SnapshotID == "" {
				t.Fatalf("入库的证据或引用快照不符，err=%v", err)
			}
			if f.EvidenceCheckStatus != tc.status {
				t.Fatalf("初次保存引用状态为 %s，预期 %s", f.EvidenceCheckStatus, tc.status)
			}
			rows, err := s.taskReportableFindingDTOs(task, 2)
			if err != nil || len(rows) != 1 || rows[0].EvidenceCheckStatus != tc.status ||
				len(rows[0].EvidenceQuotes) != 1 || rows[0].EvidenceQuotes[0] != f.EvidenceQuotes[0] {
				t.Fatalf("报告列表没有保留引用核验结果，err=%v", err)
			}
			res := httptest.NewRecorder()
			s.getReport(res, httptest.NewRequest(http.MethodGet, "/report?task="+task.ID, nil))
			body := res.Body.String()
			mode := "关闭"
			if tc.enabled {
				mode = "开启"
			}
			if !strings.Contains(body, "任务隔离配置为"+mode) {
				t.Error("报告没有保留任务创建时的隔离开关")
			}
			if res.Code != http.StatusOK || !strings.Contains(body, "纳入报告的发现：**1** 个") ||
				strings.Count(body, "\n\n````\n"+raw+"\n````\n\n") != 1 {
				t.Fatalf("Markdown 证据边界或原文不符，HTTP %d", res.Code)
			}
		})
	}
}

func TestTaskReportDisclosesOnlyActualFindingOverflow(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skip("requires a PostgreSQL fixture")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("报告范围", "合成记录", db.TaskCreateOptions{AntiHoneypotEnabledOverride: new(bool)})
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	defer func() {
		if err := m.pg.DeleteTask(id); err != nil {
			t.Error(err)
		}
	}()
	s := &Server{m: m}
	for _, added := range []int{1000, 1} {
		if _, err := m.pg.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
			SELECT $1, $2, '{"summary":"合成记录"}', 0, 'confirmed', 'fixture' FROM generate_series(1, $3::int)`,
			task.ExpID, db.KindFinding, added); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/report?task="+task.ID, nil)
		res := httptest.NewRecorder()
		s.getReport(res, req)
		got := res.Body.String()
		if res.Code != http.StatusOK || strings.Contains(got, "范围受限") != (added == 1) ||
			!strings.Contains(got, "纳入报告的发现：**1000** 个") {
			t.Fatalf("报告未正确区分恰好达到上限和超出上限，新增记录=%d HTTP %d", added, res.Code)
		}
	}
}

func TestTaskReportFindingsExcludeRelatedTaskContext(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})

	source, err := m.CreateTask("关联任务", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sourceID, err := parseTaskID(source.ID)
	if err != nil {
		t.Fatal(err)
	}
	current, err := m.CreateTaskWithOptions("报告任务", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{sourceID}})
	if err != nil {
		t.Fatal(err)
	}
	currentID, err := parseTaskID(current.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, taskID := range []int64{currentID, sourceID} {
			if err := m.pg.DeleteTask(taskID); err != nil {
				t.Errorf("cleanup task %d: %v", taskID, err)
			}
		}
	})

	const sourceSummary = "source finding must stay investigation context"
	if _, err := source.Store.AddNode(db.KindFinding, map[string]any{"summary": sourceSummary}, 0, "confirmed", "fixture", nil); err != nil {
		t.Fatal(err)
	}
	const currentSummary = "current finding is report evidence"
	if _, err := current.Store.AddNode(db.KindFinding, map[string]any{"summary": currentSummary}, 0, "confirmed", "fixture", nil); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	reportReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+current.ID+"/report-findings", nil)
	reportReq.SetPathValue("id", current.ID)
	reportRes := httptest.NewRecorder()
	s.taskReportFindings(reportRes, reportReq)
	if reportRes.Code != http.StatusOK {
		t.Fatalf("report findings status=%d body=%s", reportRes.Code, reportRes.Body.String())
	}
	var reported []FindingDTO
	if err := json.NewDecoder(reportRes.Body).Decode(&reported); err != nil {
		t.Fatal(err)
	}
	if len(reported) != 1 || reported[0].Summary != currentSummary || reported[0].Inherited {
		t.Fatalf("report findings=%+v, want only current task finding", reported)
	}

	contextReq := httptest.NewRequest(http.MethodGet, "/api/exploration/findings?task="+current.ID, nil)
	contextRes := httptest.NewRecorder()
	s.findings(contextRes, contextReq)
	if contextRes.Code != http.StatusOK {
		t.Fatalf("context findings status=%d body=%s", contextRes.Code, contextRes.Body.String())
	}
	var contextFindings []FindingDTO
	if err := json.NewDecoder(contextRes.Body).Decode(&contextFindings); err != nil {
		t.Fatal(err)
	}
	if len(contextFindings) != 2 {
		t.Fatalf("context findings=%+v, want current and related findings", contextFindings)
	}
	for _, finding := range contextFindings {
		switch finding.Summary {
		case currentSummary:
			if finding.Inherited {
				t.Fatalf("current finding marked inherited: %+v", finding)
			}
		case sourceSummary:
			if !finding.Inherited || finding.SourceTaskID != source.ID {
				t.Fatalf("related finding provenance=%+v", finding)
			}
		default:
			t.Fatalf("unexpected finding in context view: %+v", finding)
		}
	}
}
