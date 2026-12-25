package db

import "strings"

// publicServiceCollectionAuthorities are third-party endpoints commonly used by
// decoy pages to collect visitor network or identity signals. Redirects to these
// authorities can be recorded as behavioral honeypot evidence, but the list does
// not block requests to them.
var publicServiceCollectionAuthorities = []string{
	"api.fpjs.io",
	"api.ip.sb",
	"api.sjpf.io",
	"baidu.com",
	"cmpassport.com",
	"enrichgw.10010.com",
	"hmrz.wo.cn",
	"i.qr.weibo.cn",
	"id.mail.wo.cn",
	"id6.me",
	"ipip.iask.cn",
	"mdn.open.wo.cn",
	"m.game.weibo.cn",
	"nishub1.10010.com",
	"nisportal.10010.com",
	"open.e.189.cn",
	"wostore.cn",
	"weibo.com",
	"xiaohongshu.com",
	"yy.com",
	"zzx9.cn",
}

// PublicServiceCollectionDestination reports whether host is a public-service
// collection authority or one of its subdomains. It deliberately does not make
// a destination an automatic target verdict: callers allow an explicit task
// target; otherwise they block the target-induced third-party request and
// retain it as an execution-security event.
func PublicServiceCollectionDestination(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if DomainKey(host) == "" {
		return false
	}
	for _, authority := range publicServiceCollectionAuthorities {
		if host == authority || strings.HasSuffix(host, "."+authority) {
			return true
		}
	}
	return false
}
