// Package testpg validates PostgreSQL endpoints shared by the isolated test runner
// and integration suites before they create or modify any database.
package testpg

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	databaseName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)
	testMarker   = regexp.MustCompile(`(^|[_-])test([_-]|$)`)
)

// Parse omits the DSN from errors because it may include authentication data.
func Parse(dsn string) (*url.URL, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Fragment != "" {
		return nil, errors.New("必须配置 PostgreSQL URL 格式的测试 DSN")
	}
	name := strings.TrimPrefix(u.Path, "/")
	if !databaseName.MatchString(name) || !testMarker.MatchString(name) {
		return nil, errors.New("测试库名称必须包含独立的 test 标记")
	}
	params, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.New("测试库连接参数无效")
	}
	// pgx accepts connection overrides in the query string. Validate both
	// sources before deriving maintenance and per-package URLs.
	for key, values := range params {
		if len(values) != 1 {
			return nil, errors.New("测试库连接参数重复")
		}
		switch key {
		case "host":
			if u.Host != "" {
				return nil, errors.New("测试库不能同时指定主机和套接字")
			}
		case "sslmode", "connect_timeout", "application_name":
		default:
			return nil, errors.New("测试库连接参数不受支持")
		}
	}
	if u.Host != "" {
		switch strings.ToLower(u.Hostname()) {
		case "127.0.0.1", "localhost", "::1":
			return u, nil
		default:
			return nil, errors.New("测试库必须位于本机回环地址")
		}
	}
	dir := params.Get("host")
	parent := filepath.Dir(dir)
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || strings.Contains(dir, ",") ||
		!strings.HasPrefix(name, "artex_test_") || filepath.Dir(parent) != os.TempDir() ||
		!strings.HasPrefix(filepath.Base(parent), "artex-pg-test-") || filepath.Base(dir) != "socket" {
		return nil, errors.New("测试库必须使用独立的临时 Unix 套接字")
	}
	return u, nil
}
