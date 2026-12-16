package proxy_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dukou/internal/admin"
	"dukou/internal/auth"
	"dukou/internal/config"
	"dukou/internal/credential"
	"dukou/internal/crypto"
	"dukou/internal/model"
	"dukou/internal/proxy"
	"dukou/internal/store"
	"dukou/internal/testutil"
)

func setupTestEnv(t *testing.T) (*httptest.Server, *testutil.MockTargetSite, *store.Store, *credential.Manager, *model.Site) {
	t.Helper()

	mockTarget := testutil.NewMockTargetSite()
	targetSrv := httptest.NewServer(mockTarget.Handler())
	t.Cleanup(targetSrv.Close)

	tmpDir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	cfg := &config.Config{
		Addr:       ":0",
		BaseDomain: "localhost",
		Scheme:     "http",
		DataDir:    tmpDir,
		MasterKey:  key,
		SessionTTL: time.Hour,
	}

	st, err := store.Open(filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	hash, _ := crypto.HashPassword("admin123")
	adminUser := &model.User{
		Username:     "admin",
		PasswordHash: hash,
		Role:         model.RoleAdmin,
		Enabled:      true,
	}
	if err := st.CreateUser(adminUser); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	authMgr := auth.NewManager(st, cfg.SessionTTL, false)
	credMgr := credential.NewManager(st, cipher)

	site := &model.Site{
		Name:               "Mock Target A",
		Slug:               "sitea",
		TargetURL:          targetSrv.URL,
		AuthMode:           model.AuthModeBoth,
		RewriteBody:        true,
		InjectCSS:          ".secret-hide{display:none}",
		LoginDetectPattern: "/login",
		HeartbeatPath:      "/api/secret",
		Enabled:            true,
	}
	if err := st.CreateSite(site); err != nil {
		t.Fatalf("create site: %v", err)
	}

	if err := credMgr.SaveCredential(site.ID, model.ProviderManual, &model.CredentialPayload{
		Cookies:     map[string]string{"target_sid": mockTarget.ValidCookie},
		BearerToken: mockTarget.ValidBearer,
	}); err != nil {
		t.Fatalf("save cred: %v", err)
	}

	for _, rule := range proxy.DefaultBlockRules(site.ID) {
		if err := st.CreateBlockRule(rule); err != nil {
			t.Fatalf("create rule: %v", err)
		}
	}

	adminSrv := admin.NewServer(cfg, st, authMgr, credMgr)
	gw := proxy.NewGateway(st, credMgr)
	router := proxy.NewRouter(cfg, st, authMgr, gw, adminSrv)
	dukouSrv := httptest.NewServer(router)
	t.Cleanup(dukouSrv.Close)

	return dukouSrv, mockTarget, st, credMgr, site
}

func doHostReq(t *testing.T, srvURL, host, method, path string, body io.Reader, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, srvURL+path, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = host
	for _, c := range cookies {
		req.AddCookie(c)
	}
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	return resp
}

func TestEndToEndProxyFlow(t *testing.T) {
	dukouSrv, mockTarget, st, credMgr, site := setupTestEnv(t)
	port := strings.Split(dukouSrv.Listener.Addr().String(), ":")[1]
	adminHost := "localhost:" + port
	siteHost := "sitea.localhost:" + port

	// 1. Unauthenticated access to proxy subdomain redirects to Admin SSO
	resp := doHostReq(t, dukouSrv.URL, siteHost, http.MethodGet, "/dashboard", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect for unauthenticated user, got %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "/__dukou/sso?site=sitea") {
		t.Fatalf("unexpected SSO redirect location: %s", loc)
	}

	// 2. Login on Admin domain
	loginBody := bytes.NewBufferString(`{"username":"admin","password":"admin123"}`)
	loginResp := doHostReq(t, dukouSrv.URL, adminHost, http.MethodPost, "/__dukou/api/auth/login", loginBody)
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("admin login failed: %d", loginResp.StatusCode)
	}
	var adminCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == auth.SessionCookieName {
			adminCookie = c
		}
	}
	if adminCookie == nil {
		t.Fatalf("expected %s cookie after login", auth.SessionCookieName)
	}

	// 3. Complete Cross-Subdomain SSO Ticket exchange
	ssoResp := doHostReq(t, dukouSrv.URL, adminHost, http.MethodGet, "/__dukou/sso?site=sitea&next=/", nil, adminCookie)
	ssoResp.Body.Close()
	if ssoResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from SSO endpoint, got %d", ssoResp.StatusCode)
	}
	cbLoc := ssoResp.Header.Get("Location")
	if !strings.Contains(cbLoc, "sitea.localhost:"+port+"/__dukou/callback?ticket=") {
		t.Fatalf("unexpected SSO callback url: %s", cbLoc)
	}
	cbPath := cbLoc[strings.Index(cbLoc, "/__dukou/callback"):]
	cbResp := doHostReq(t, dukouSrv.URL, siteHost, http.MethodGet, cbPath, nil)
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound || cbResp.Header.Get("Location") != "/" {
		t.Fatalf("expected 302 to / after callback, got %d loc=%s", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	var subCookie *http.Cookie
	for _, c := range cbResp.Cookies() {
		if c.Name == auth.SessionCookieName {
			subCookie = c
		}
	}
	if subCookie == nil {
		t.Fatalf("expected subdomain session cookie")
	}

	// 4. Access Target Site A HTML page: verify cookie injection, Set-Cookie isolation, URL rewrite, CSS injection
	pageResp := doHostReq(t, dukouSrv.URL, siteHost, http.MethodGet, "/", nil, subCookie)
	pageBytes, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	pageHTML := string(pageBytes)

	if pageResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on proxied homepage, got %d", pageResp.StatusCode)
	}
	if len(pageResp.Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("security violation: target site Set-Cookie leaked to client: %v", pageResp.Header.Values("Set-Cookie"))
	}
	if !strings.Contains(pageHTML, "欢迎来到目标网站 A 机密数据面板") {
		t.Fatalf("expected target site A authenticated content, got: %s", pageHTML)
	}
	if !strings.Contains(pageHTML, "http://"+siteHost+"/profile") {
		t.Fatalf("expected absolute target URL to be rewritten to proxy host %s, got: %s", siteHost, pageHTML)
	}
	if !strings.Contains(pageHTML, `<style data-dukou="1">.secret-hide{display:none}</style>`) {
		t.Fatalf("expected InjectCSS to be injected into HTML")
	}
	if csp := pageResp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, siteHost) {
		t.Fatalf("expected CSP header to be rewritten to proxy host, got: %s", csp)
	}

	// Verify rolling Set-Cookie (target_csrf) was captured into server-side credential jar
	payload, _, _, err := credMgr.GetPayload(site.ID)
	if err != nil {
		t.Fatalf("get payload: %v", err)
	}
	if payload.Cookies["target_csrf"] != "csrf_token_999" {
		t.Fatalf("expected target_csrf to be captured server-side, got: %v", payload.Cookies)
	}

	// 5. Verify 302 Location header rewrite
	redirResp := doHostReq(t, dukouSrv.URL, siteHost, http.MethodGet, "/redirect-home", nil, subCookie)
	redirResp.Body.Close()
	if redirResp.Header.Get("Location") != "http://"+siteHost+"/dashboard" {
		t.Fatalf("expected rewritten Location header, got: %s", redirResp.Header.Get("Location"))
	}

	// 6. Verify Bearer Token injection & zero __dukou_sid leakage
	apiResp := doHostReq(t, dukouSrv.URL, siteHost, http.MethodGet, "/api/secret", nil, subCookie)
	var apiData struct {
		Secret     string `json:"secret"`
		LeakedSID  bool   `json:"leaked_sid"`
		CookieSeen bool   `json:"cookie_seen"`
	}
	_ = json.NewDecoder(apiResp.Body).Decode(&apiData)
	apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusOK || apiData.Secret != "top-secret-data-from-site-A" {
		t.Fatalf("expected bearer API 200 with secret, got status=%d data=%+v", apiResp.StatusCode, apiData)
	}
	if apiData.LeakedSID {
		t.Fatalf("security violation: __dukou_sid leaked to target site A")
	}

	// 7. Verify sensitive path blocking (/api/logout)
	blockResp := doHostReq(t, dukouSrv.URL, siteHost, http.MethodPost, "/api/logout", nil, subCookie)
	blockResp.Body.Close()
	if blockResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked path /api/logout, got %d", blockResp.StatusCode)
	}
	if mockTarget.LogoutCalled != 0 {
		t.Fatalf("target site /api/logout should NOT have been called, count=%d", mockTarget.LogoutCalled)
	}
	logs, _ := st.ListAuditLogs(site.ID, "blocked", 10)
	if len(logs) == 0 {
		t.Fatalf("expected audit log for blocked request")
	}

	// 8. Verify SSE streaming passes through cleanly
	sseResp := doHostReq(t, dukouSrv.URL, siteHost, http.MethodGet, "/api/stream", nil, subCookie)
	sseBytes, _ := io.ReadAll(sseResp.Body)
	sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBytes), "data: chunk-3") {
		t.Fatalf("expected SSE chunks, got status=%d body=%s", sseResp.StatusCode, string(sseBytes))
	}

	// 9. Verify 401 transparent auto-refresh with HTTPAuthProvider
	err = credMgr.SaveCredential(site.ID, model.ProviderHTTPAuth, &model.CredentialPayload{
		Cookies:     map[string]string{"target_sid": "expired_cookie"},
		BearerToken: "expired_bearer",
		HTTPAuth: &model.HTTPAuthConfig{
			LoginURL:       site.TargetURL + "/api/login",
			Method:         "POST",
			Username:       mockTarget.Username,
			Password:       mockTarget.Password,
			BodyTemplate:   `{"username":"{{username}}","password":"{{password}}"}`,
			TokenJSONPath:  "data.access_token",
			CaptureCookies: true,
		},
	})
	if err != nil {
		t.Fatalf("save http_auth cred: %v", err)
	}

	refreshResp := doHostReq(t, dukouSrv.URL, siteHost, http.MethodGet, "/api/secret", nil, subCookie)
	refreshBody, _ := io.ReadAll(refreshResp.Body)
	refreshResp.Body.Close()
	if refreshResp.StatusCode != http.StatusOK || !strings.Contains(string(refreshBody), "top-secret-data-from-site-A") {
		t.Fatalf("expected transparent 401 auto-refresh to succeed, got status=%d body=%s", refreshResp.StatusCode, string(refreshBody))
	}
	if mockTarget.LoginCalled != 1 {
		t.Fatalf("expected mock target /api/login to be called once, got %d", mockTarget.LoginCalled)
	}
}

func TestRewriteHTMLPreservesNextJSRSCFlight(t *testing.T) {
	targetURL, _ := http.NewRequest("GET", "https://example.com/", nil)
	html := `<html><head><link rel="canonical" href="https://example.com/"/></head><body>` +
		`<a href="https://example.com/about">About</a>` +
		`<script>self.__next_f.push([1,"47:T1e,{\"url\":\"https://example.com\"}\n"])</script>` +
		`<script>const api = "https://example.com/api";</script>` +
		`</body></html>`

	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		Body:       io.NopCloser(strings.NewReader(html)),
	}
	site := &model.Site{ID: 1, RewriteBody: true, InjectJS: `window.__dukou_init=1;`}

	if err := proxy.RewriteResponse(resp, site, targetURL.URL, "http", "aaa.localhost:8080", nil); err != nil {
		t.Fatalf("rewrite response: %v", err)
	}
	outBytes, _ := io.ReadAll(resp.Body)
	out := string(outBytes)

	if !strings.Contains(out, `<head><script data-dukou="1">window.__dukou_init=1;</script>`) {
		t.Fatalf("expected InjectJS right after <head>, got: %s", out)
	}

	if !strings.Contains(out, `<a href="http://aaa.localhost:8080/about">`) {
		t.Fatalf("expected normal HTML link to be rewritten, got: %s", out)
	}
	if !strings.Contains(out, `const api = "http://aaa.localhost:8080/api";`) {
		t.Fatalf("expected normal inline script to be rewritten, got: %s", out)
	}
	if !strings.Contains(out, `self.__next_f.push([1,"47:T1e,{\"url\":\"https://example.com\"}\n"])`) {
		t.Fatalf("expected Next.js RSC __next_f payload to be preserved untouched, got: %s", out)
	}
}
