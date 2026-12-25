package report

import (
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

func TestFindingExportsMarkSuspectedHoneypotTitles(t *testing.T) {
	finding := &db.DBFinding{
		ID:                17,
		Name:              "匿名 Redis 访问",
		Severity:          "high",
		HoneypotSuspected: true,
	}

	for name, sample := range map[string]struct {
		got       string
		wantTitle string
	}{
		"summary markdown":  {FindingsMarkdown([]*db.DBFinding{finding}, time.Time{}), "匿名 Redis 访问"},
		"single markdown":   {SingleFindingMarkdown(finding, time.Time{}), "匿名 Redis 访问"},
		"CSV":               {string(FindingsCSV([]*db.DBFinding{finding})), "匿名 Redis 访问"},
		"ZIP filename":      {FindingFilename(finding), "匿名_Redis_访问"},
		"JSON title helper": {FindingReportTitle(finding), "匿名 Redis 访问"},
	} {
		if !strings.Contains(sample.got, "疑似蜜罐") || !strings.Contains(sample.got, sample.wantTitle) {
			t.Errorf("%s omitted the suspected honeypot title: %s", name, sample.got)
		}
	}
}

func TestFindingExportsLeaveNormalTitlesUnchanged(t *testing.T) {
	finding := &db.DBFinding{ID: 18, Name: "普通服务漏洞", Severity: "medium"}
	for name, sample := range map[string]struct {
		got       string
		wantTitle string
	}{
		"summary markdown":  {FindingsMarkdown([]*db.DBFinding{finding}, time.Time{}), "普通服务漏洞"},
		"single markdown":   {SingleFindingMarkdown(finding, time.Time{}), "普通服务漏洞"},
		"CSV":               {string(FindingsCSV([]*db.DBFinding{finding})), "普通服务漏洞"},
		"ZIP filename":      {FindingFilename(finding), "普通服务漏洞"},
		"JSON title helper": {FindingReportTitle(finding), "普通服务漏洞"},
	} {
		if strings.Contains(sample.got, "疑似蜜罐") {
			t.Errorf("%s marked a normal finding as a suspected honeypot: %s", name, sample.got)
		}
		if !strings.Contains(sample.got, sample.wantTitle) {
			t.Errorf("%s omitted the normal finding title: %s", name, sample.got)
		}
	}
}
