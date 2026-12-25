package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
)

func TestFindingEvidenceLockNamespace(t *testing.T) {
	for _, reserved := range []int64{7337741001, 7337741002, 7337741003} {
		if findingEvidenceLockKey == reserved {
			t.Fatal("evidence lock collides with migration/test/company lock")
		}
	}
}

func TestFindingTrafficLegacyArchiveDefaults(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		version, empty := 1+i%5, i >= 5
		t.Run(fmt.Sprintf("format%d/empty=%t", version, empty), func(t *testing.T) {
			task, err := d.CreateTask("legacy archive evidence defaults", "fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID); d.DeleteTask(task.ID) }()
			var f *RecordedFinding
			if !empty {
				f, err = d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "legacy", Severity: "low"})
				if err != nil {
					t.Fatal(err)
				}
				if version >= 3 {
					s := TrafficEvidenceSnapshot{SourceTrafficID: fmt.Sprint(f.FindingID), Method: "GET", Status: 200}
					s.ID = TrafficSnapshotID(s)
					if err = d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
						return AddFindingTrafficTx(tx, f.FindingID, []PreparedTrafficEvidence{{Snapshot: s, Ref: TrafficRef{Role: "supporting"}}})
					}); err != nil {
						t.Fatal(err)
					}
				}
				var versionAtWrite int64
				if version >= 3 {
					versionAtWrite = 1
				}
				if _, err = d.SetFindingReportVersionByNodeID(t.Context(), f.NodeID, "historical report", &versionAtWrite); err != nil {
					t.Fatal(err)
				}
			}
			if err = d.SetPaused(task.ID, true); err != nil {
				t.Fatal(err)
			}
			archive, err := d.QueueTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			snapshot, err := d.SnapshotTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err = d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/legacy-test.tar.zst", "fixture", 1, 1); err != nil {
				t.Fatal(err)
			}
			snapshot.FormatVersion = version
			for _, q := range archiveDependentQueries(task.ID) {
				delete(snapshot.Tables, q.name)
				delete(snapshot.DataCounts, q.name)
			}
			if version < 3 {
				delete(snapshot.Tables, "finding_traffic_bindings")
				delete(snapshot.Tables, "traffic_evidence_snapshots")
				nodes, err := decodeArchiveRows(snapshot.Tables["exploration_nodes"])
				if err != nil {
					t.Fatal(err)
				}
				for _, node := range nodes {
					delete(node, "content_version")
				}
				snapshot.Tables["exploration_nodes"], err = json.Marshal(nodes)
				if err != nil {
					t.Fatal(err)
				}
			}
			var rows []map[string]any
			if err = json.Unmarshal(snapshot.Tables["findings"], &rows); err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if version < 3 {
					delete(row, "evidence_version")
					delete(row, "report_evidence_version")
				}
				if version <= 3 {
					for _, k := range []string{"evidence_check_status", "evidence_check_note", "evidence_quotes", "counterevidence"} {
						delete(row, k)
					}
				}
			}
			snapshot.Tables["findings"], err = json.Marshal(rows)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = d.QueueTaskArchiveRestore(archive.ID); err != nil {
				t.Fatal(err)
			}
			if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err = d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
				t.Fatal(err)
			}
			if empty {
				var n int
				if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&n); err != nil || n != 0 {
					t.Fatal(n, err)
				}
				return
			}
			got, err := d.GetFindingTraffic(t.Context(), f.FindingID)
			if err != nil {
				t.Fatal(err)
			}
			var ok bool
			if err = d.QueryRow(`SELECT report='historical report' AND evidence_check_status='not_assessed' AND evidence_quotes='[]' AND counterevidence='' FROM findings WHERE id=$1`, f.FindingID).Scan(&ok); err != nil || !ok {
				t.Fatalf("legacy report/evidence: %v", err)
			}
			var want int64
			if version >= 3 {
				want = 1
			}
			if got.Version != want || got.ReportVersion != want || len(got.Bindings) != int(want) {
				t.Fatal(got)
			}
		})
	}
}
