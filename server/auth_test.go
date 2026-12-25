package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// GetSetting 对"键不存在"和"读取出错"的返回值只差一个 error：两种情况 value 都是
// 空串。密码相关的 handler 一旦把 error 当成"还没设置密码"，就会在数据库抖动期间
// 敞开初始化入口——authInit 会放行一个未认证请求去覆盖已有的管理员密码，
// authStatus 则会把前端直接送到 /setup 去照着做这件事。
//
// 这两个测试把 handler 的连接池关掉来制造读取失败，断言两处都 fail closed。
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// 关掉池子，让后续 GetSetting 返回 error 而不是 sql.ErrNoRows。
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败被当成未初始化会把用户送去 /setup 覆盖密码); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("读失败时不应回答 initialized，得到 %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败时放行会让未认证请求覆盖已有密码); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("读失败时不应签发 token: %s", w.Body.String())
	}
}

// 首次初始化只需提交密码；密码设置成功后 init 入口关闭。
// 用与既有测试同款方式起 Manager（postgres 不可用时 skip）。
func TestAuthInitOnlyOnce(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	pg := m.pg
	_, _ = pg.Exec(`DELETE FROM settings WHERE key = $1`, authPassKey)
	defer func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key = $1`, authPassKey) }()

	s := &Server{m: m}
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"首次设置密码", `{"password":"correct horse battery"}`, 200},
		{"已初始化后再试", `{"password":"another pass"}`, 403},
	} {
		w := httptest.NewRecorder()
		s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(tc.body)))
		if w.Code != tc.want {
			t.Fatalf("%s: status=%d want %d; body=%s", tc.name, w.Code, tc.want, w.Body.String())
		}
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"空", "", true},
		{"七位", "1234567", true},
		{"八位", "12345678", false},
		{"八个汉字按字符数而非字节数计", "密码密码密码密码", false},
		{"三个汉字够 9 字节但只有 3 个字符", "密码强", true},
		{"72 字节", strings.Repeat("a", 72), false},
		{"73 字节超出 bcrypt 上限", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

func TestExtractTokenRejectsAmbientCredentialsOnUnsafeMethods(t *testing.T) {
	tests := []struct {
		name          string
		method        string
		path          string
		host          string
		cookieName    string
		cookie        string
		authorization string
		want          string
	}{
		{name: "GET cookie", method: http.MethodGet, path: "/api/tasks", cookie: "cookie-token", want: "cookie-token"},
		{name: "HEAD cookie", method: http.MethodHead, path: "/api/tasks", cookie: "cookie-token", want: "cookie-token"},
		{name: "POST cookie", method: http.MethodPost, path: "/api/tasks", cookie: "cookie-token"},
		{name: "GET query outside SSE", method: http.MethodGet, path: "/api/tasks?token=query-token"},
		{name: "GET SSE query", method: http.MethodGet, path: "/api/logs/stream?token=query-token", want: "query-token"},
		{name: "SSE query overrides cookie from another instance", method: http.MethodGet, path: "/api/logs/stream?token=current-token", host: "127.0.0.1:8787", cookieName: "artex_token_p8787", cookie: "stale-token", want: "current-token"},
		{name: "port-scoped cookie", method: http.MethodGet, path: "/api/tasks", host: "127.0.0.1:8787", cookieName: "artex_token_p8787", cookie: "current-token", want: "current-token"},
		{name: "legacy shared cookie is ignored on non-default port", method: http.MethodGet, path: "/api/tasks", host: "127.0.0.1:8787", cookieName: "artex_token", cookie: "stale-token"},
		{name: "cookie from another port is ignored", method: http.MethodGet, path: "/api/tasks", host: "127.0.0.1:8787", cookieName: "artex_token_p18787", cookie: "other-instance-token"},
		{name: "POST SSE query", method: http.MethodPost, path: "/api/logs/stream?token=query-token"},
		{name: "POST bearer", method: http.MethodPost, path: "/api/tasks", authorization: "Bearer header-token", want: "header-token"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.host != "" {
				r.Host = tc.host
			}
			if tc.cookie != "" {
				cookieName := tc.cookieName
				if cookieName == "" {
					cookieName = "artex_token"
				}
				r.AddCookie(&http.Cookie{Name: cookieName, Value: tc.cookie})
			}
			if tc.authorization != "" {
				r.Header.Set("Authorization", tc.authorization)
			}
			if got := extractToken(r); got != tc.want {
				t.Fatalf("extractToken()=%q, want %q", got, tc.want)
			}
		})
	}
}

func TestAuthCookieNameUsesNonDefaultPort(t *testing.T) {
	tests := []struct {
		host string
		want string
	}{
		{host: "127.0.0.1:8787", want: "artex_token_p8787"},
		{host: "127.0.0.1:18787", want: "artex_token_p18787"},
		{host: "[::1]:8787", want: "artex_token_p8787"},
		{host: "example.com", want: "artex_token"},
		{host: "example.com:80", want: "artex_token"},
		{host: "example.com:443", want: "artex_token"},
		{host: "example.com:invalid", want: "artex_token"},
	}
	for _, tc := range tests {
		t.Run(tc.host, func(t *testing.T) {
			if got := authCookieName(tc.host); got != tc.want {
				t.Fatalf("authCookieName(%q)=%q, want %q", tc.host, got, tc.want)
			}
		})
	}
}

func TestRotateJWTKeyInvalidatesPreviouslySignedTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), jwtKeyFilename)
	oldKey := []byte(strings.Repeat("old-key-", 4))
	if err := os.WriteFile(path, oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	oldToken, err := signJWT(oldKey)
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{jwtKeyPath: path, jwtKey: oldKey}
	if err := s.rotateJWTKey(); err != nil {
		t.Fatal(err)
	}
	newKey := s.jwtKeySnapshot()
	if string(newKey) == string(oldKey) {
		t.Fatal("JWT key did not change")
	}
	if verifyJWT(oldToken, newKey) {
		t.Fatal("token signed by the previous key remained valid")
	}

	persisted, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(persisted) != string(newKey) {
		t.Fatal("rotated JWT key was not persisted")
	}
	newToken, err := signJWT(newKey)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyJWT(newToken, persisted) {
		t.Fatal("token signed by the rotated key is invalid")
	}
}
