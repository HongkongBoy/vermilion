package db

import "testing"

func TestHoneypotTargetMatchScore(t *testing.T) {
	t.Parallel()
	target, err := parseHoneypotTargetURL("HTTPS://Target.Example.Test:443/api/v1?x=1#fragment")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name                 string
		assetURL, domain, ip string
		want                 int
	}{
		{name: "完整URL", assetURL: "https://target.example.test/api/v1?x=1", want: 3},
		{name: "同源服务", assetURL: "https://target.example.test/other", want: 2},
		{name: "域名资产", domain: "target.example.test.", want: 1},
		{name: "IP资产", ip: "192.0.2.8", want: 0},
		{name: "不相关资产", domain: "other.example.test", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := honeypotTargetMatchScore(target, tt.assetURL, tt.domain, tt.ip); got != tt.want {
				t.Fatalf("score=%d, want %d", got, tt.want)
			}
		})
	}
}

func TestParseHoneypotTargetURLNormalizesIPv6(t *testing.T) {
	t.Parallel()
	target, err := parseHoneypotTargetURL("https://[2001:db8::8]:443/path")
	if err != nil {
		t.Fatal(err)
	}
	if target.full != "https://[2001:db8::8]/path" || target.origin != "https://[2001:db8::8]" || target.host != "2001:db8::8" {
		t.Fatalf("target=%+v", target)
	}
}

func TestParseHoneypotTargetURLRejectsUnscopedTarget(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"", "/internal", "ftp://target.example.test"} {
		if _, err := parseHoneypotTargetURL(raw); err == nil {
			t.Fatalf("%q was accepted", raw)
		}
	}
}

func TestHoneypotTargetAssetScoreOrdersSpecificity(t *testing.T) {
	t.Parallel()
	target, err := parseHoneypotTargetURL("http://192.0.2.8:18006/login")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name                 string
		assetType            string
		assetURL, domain, ip string
		want                 int
	}{
		{name: "exact endpoint", assetType: "endpoint", assetURL: "http://192.0.2.8:18006/login", domain: "192.0.2.8", want: 6},
		{name: "service origin", assetType: "service", assetURL: "http://192.0.2.8:18006", domain: "192.0.2.8", ip: "192.0.2.8", want: 5},
		{name: "other endpoint same origin", assetType: "endpoint", assetURL: "http://192.0.2.8:18006/logout", domain: "192.0.2.8", want: 2},
		{name: "ip anchor", assetType: "ip", ip: "192.0.2.8", want: 3},
		{name: "subdomain anchor", assetType: "subdomain", domain: "192.0.2.8", want: 4},
		{name: "root domain lower priority", assetType: "root_domain", domain: "192.0.2.8", want: 2},
		{name: "endpoint host match", assetType: "endpoint", assetURL: "http://192.0.2.8:18009/x", domain: "192.0.2.8", want: 1},
		{name: "unrelated", assetType: "ip", ip: "192.0.2.9", want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := honeypotTargetAssetScore(target, tc.assetType, tc.assetURL, tc.domain, tc.ip); got != tc.want {
				t.Fatalf("score=%d, want %d", got, tc.want)
			}
		})
	}
}

func TestMatchTaskTargetAuthorityPrefersHostAnchorOverEndpointTies(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("目标资产匹配排序", "验证多资产时不因同源端点并列而丢失归属", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	const host = "198.51.100.77"
	ipID, err := assets.UpsertIP(UpsertIPReq{IP: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	serviceID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://" + host + ":8500", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	loginID, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "http://" + host + ":18006/login", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "http://" + host + ":18006/logout", Method: "GET", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := assets.DeleteByIDs([]int64{ipID, serviceID, loginID}); err != nil {
			t.Errorf("delete test assets: %v", err)
		}
	})
	for rawURL, want := range map[string]int64{
		"http://" + host + ":8500/":       serviceID,
		"http://" + host + ":18006/":      ipID,
		"http://" + host + ":18006/login": loginID,
	} {
		got, matched, err := assets.MatchTaskTargetAuthority(task.ID, rawURL)
		if err != nil || !matched || got != want {
			t.Fatalf("MatchTaskTargetAuthority(%q) = (%d, %v, %v), want (%d, true, nil)", rawURL, got, matched, err, want)
		}
	}
}
