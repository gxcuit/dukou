package testutil

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// MockTargetSite simulates a real "Target Website A" with:
// - Cookie-authenticated HTML dashboard containing absolute links & API calls
// - Bearer-authenticated JSON API
// - Rotating Set-Cookie endpoint
// - Sensitive /api/logout endpoint (for testing Dukou blocker)
// - Auto-login /api/login endpoint (for testing HTTPAuthProvider & 401 auto-refresh)
// - SSE streaming endpoint (/api/stream)
type MockTargetSite struct {
	mu           sync.RWMutex
	ValidCookie  string
	ValidBearer  string
	Username     string
	Password     string
	LogoutCalled int
	LoginCalled  int
}

func NewMockTargetSite() *MockTargetSite {
	return &MockTargetSite{
		ValidCookie: "target_secret_session_v1",
		ValidBearer: "target_secret_bearer_v1",
		Username:    "demo_owner",
		Password:    "super_secret_pw",
	}
}

func (m *MockTargetSite) RotateCredentials(newCookie, newBearer string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if newCookie != "" {
		m.ValidCookie = newCookie
	}
	if newBearer != "" {
		m.ValidBearer = newBearer
	}
}

func (m *MockTargetSite) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		ok := req.Username == m.Username && req.Password == m.Password
		if ok {
			m.LoginCalled++
			m.ValidCookie = fmt.Sprintf("refreshed_cookie_%d", m.LoginCalled)
			m.ValidBearer = fmt.Sprintf("refreshed_bearer_%d", m.LoginCalled)
		}
		cookieVal := m.ValidCookie
		bearerVal := m.ValidBearer
		m.mu.Unlock()

		if !ok {
			http.Error(w, `{"error":"invalid credentials"}`, http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "target_sid",
			Value:    cookieVal,
			Path:     "/",
			HttpOnly: true,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]string{
				"access_token": bearerVal,
			},
		})
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !m.checkCookie(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		// Simulate rolling session cookie from target site A
		http.SetCookie(w, &http.Cookie{
			Name:     "target_sid",
			Value:    m.getValidCookie(),
			Path:     "/",
			HttpOnly: true,
		})
		http.SetCookie(w, &http.Cookie{
			Name:  "target_csrf",
			Value: "csrf_token_999",
			Path:  "/",
		})

		origin := "http://" + r.Host
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self' "+origin)
		_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>目标网站 A · 内部控制台</title>
<style>
  body { font-family: system-ui, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 32px; }
  .box { max-width: 720px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 24px; box-shadow: 0 4px 20px rgba(15,23,42,0.06); }
  .pill { display: inline-block; background: #dcfce7; color: #166534; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  a, button { margin-right: 10px; }
</style>
</head>
<body>
  <div class="box">
    <span class="pill">已登录目标网站 A (demo_owner)</span>
    <h1>欢迎来到目标网站 A 机密数据面板</h1>
    <p>本页面仅限持有有效 Cookie 的登录用户访问。</p>
    <p>绝对链接测试：<a id="abs-link" href="%s/profile">查看个人资料</a></p>
    <p>敏感操作测试：<a id="logout-link" href="/api/logout">退出登录 (应被渡口拦截)</a></p>
    <div id="api-result"></div>
    <script>
      fetch("%s/api/secret").then(r => r.json()).then(d => {
        document.getElementById("api-result").innerText = "Bearer API 响应: " + JSON.stringify(d);
      }).catch(e => {
        document.getElementById("api-result").innerText = "API 请求失败: " + e;
      });
    </script>
  </div>
</body>
</html>`, origin, origin)
	})

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body><h1>Target Site A Login Page</h1></body></html>`))
	})

	mux.HandleFunc("/redirect-home", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/dashboard", http.StatusFound)
	})

	mux.HandleFunc("/api/secret", func(w http.ResponseWriter, r *http.Request) {
		if !m.checkBearer(r) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"missing or invalid bearer token"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"secret":      "top-secret-data-from-site-A",
			"leaked_sid":  strings.Contains(r.Header.Get("Cookie"), "__dukou_sid"),
			"cookie_seen": r.Header.Get("Cookie") != "",
		})
	})

	mux.HandleFunc("/api/logout", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.LogoutCalled++
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"logged_out"}`))
	})

	mux.HandleFunc("/api/stream", func(w http.ResponseWriter, r *http.Request) {
		if !m.checkCookie(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		for i := 1; i <= 3; i++ {
			_, _ = fmt.Fprintf(w, "data: chunk-%d\n\n", i)
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(15 * time.Millisecond)
		}
	})

	return mux
}

func (m *MockTargetSite) checkCookie(r *http.Request) bool {
	c, err := r.Cookie("target_sid")
	if err != nil {
		return false
	}
	return c.Value == m.getValidCookie()
}

func (m *MockTargetSite) getValidCookie() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ValidCookie
}

func (m *MockTargetSite) checkBearer(r *http.Request) bool {
	m.mu.RLock()
	expected := "Bearer " + m.ValidBearer
	m.mu.RUnlock()
	return r.Header.Get("Authorization") == expected
}
