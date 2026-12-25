package db

import "testing"

func TestPublicServiceCollectionDestination(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		host string
		want bool
	}{
		{host: "weibo.com", want: true},
		{host: "cdn.i.qr.weibo.cn", want: true},
		{host: "www.baidu.com", want: true},
		{host: "www.xiaohongshu.com", want: true},
		{host: "web.yy.com", want: true},
		{host: "api.fpjs.io", want: true},
		{host: "open.e.189.cn", want: true},
		{host: "weibo.com.evil.example", want: false},
		{host: "httpbin.org", want: false},
		{host: "mirror.example.test", want: false},
		{host: "198.51.100.12", want: false},
	} {
		if got := PublicServiceCollectionDestination(test.host); got != test.want {
			t.Errorf("PublicServiceCollectionDestination(%q) = %t, want %t", test.host, got, test.want)
		}
	}
}
