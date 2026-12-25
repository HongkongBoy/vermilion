package evidence

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

func TestFindingCandidatePinnedTrafficAndMerge(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := t.Context()
	id, err := s.DB.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: fmt.Sprintf("https://proof-%x.invalid:9443", time.Now().UnixNano()), TaskID: in.TaskID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := s.DB.Assets().DeleteByIDs([]int64{id}); err != nil {
			t.Error(err)
		}
	})
	in.AssetIDs = []int64{id}
	in.TargetEndpoint = &db.FindingTargetEndpoint{AssetID: id, Port: 9443, Scheme: "https"}
	store := s.DB.Exploration(in.ExplorationID)
	if _, err := s.SubmitCandidate(ctx, in, []db.TrafficRef{{TrafficID: "missing"}}); err == nil {
		t.Fatal("accepted missing traffic")
	}
	if n, err := store.PendingFindingCandidates(ctx); err != nil || n != 0 {
		t.Fatal("partial candidate", err)
	}
	submit := func(name string) *db.FindingCandidate {
		t.Helper()
		in.Evidence = "source evidence " + name
		in.Counterevidence = "counter " + name
		in.EvidenceQuotes = []db.FindingEvidenceQuote{{TrafficID: name, Side: "response", Quote: "quoted content " + name}}
		seedExchange(t, s, name, []byte(in.EvidenceQuotes[0].Quote), true)
		c, err := s.SubmitCandidate(ctx, in, []db.TrafficRef{{TrafficID: name, Role: "proof", Note: name}})
		if err != nil || c.CheckStatus != db.EvidenceCheckMatched || c.TrafficCount != 1 {
			t.Fatal("capture failed", err)
		}
		return c
	}
	first := submit("one")
	second := submit("two")
	if second.ID == first.ID || second.SimilarID != first.ID {
		t.Fatal("new evidence not separately retained")
	}
	if _, err = s.Traffic.DeleteHost("fixture.local"); err != nil {
		t.Fatal(err)
	}
	for _, elapsed := range []time.Duration{time.Hour, 72 * time.Hour} {
		if err = s.Collect(ctx, time.Now().Add(elapsed)); err != nil {
			t.Fatal(err)
		}
	}
	retry, err := s.SubmitCandidate(ctx, in, []db.TrafficRef{{TrafficID: "two", Role: "proof", Note: "two"}})
	if err != nil || retry.ID != second.ID || retry.Changed {
		t.Fatal("retry after capture expiry", err)
	}
	main, err := store.ReviewFindingCandidate(ctx, db.CandidateReview{ID: first.ID, Action: "accept"})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		c, err := store.ReviewFindingCandidate(ctx, db.CandidateReview{ID: second.ID, Action: "merge", NodeID: main.NodeID})
		if err != nil || c.Status != "merged" || c.FindingID != main.FindingID {
			t.Fatal("merge", err)
		}
	}
	f, err := s.DB.GetFinding(main.FindingID)
	if err != nil || len(f.EvidenceQuotes) != 2 || f.EvidenceCheckStatus != db.EvidenceCheckNotAssessed || strings.Count(f.Evidence, in.Evidence) != 1 || strings.Count(f.Counterevidence, in.Counterevidence) != 1 {
		t.Fatal("merged evidence changed", err)
	}
	traffic, err := s.DB.GetFindingTraffic(ctx, main.FindingID)
	if err != nil || traffic.Version != 2 || len(traffic.Bindings) != 2 {
		t.Fatal("invalid merged version or bindings", err)
	}
	for i, b := range traffic.Bindings {
		if b.SnapshotID != f.EvidenceQuotes[i].SnapshotID || b.Role != "proof" || b.Note != b.Snapshot.SourceTrafficID {
			t.Fatal("lost snapshot provenance")
		}
	}
	node, err := store.GetNode(main.NodeID)
	if err != nil || !strings.Contains(string(node.Payload), "related_endpoints") || !strings.Contains(string(node.Payload), "quoted content two") {
		t.Fatal("missing merged node provenance", err)
	}
	if err := s.RecheckFindingEvidence(ctx, main.FindingID); err != nil {
		t.Fatal(err)
	}
	f, err = s.DB.GetFinding(main.FindingID)
	if err != nil || f.EvidenceCheckStatus != db.EvidenceCheckMatched || len(f.EvidenceQuotes) != 2 {
		t.Fatal("pinned quotes cannot be verified", err)
	}
}
