package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"dukou/internal/auth"
	"dukou/internal/config"
	"dukou/internal/credential"
	"dukou/internal/crypto"
	"dukou/internal/model"
	"dukou/internal/proxy"
	"dukou/internal/store"
)

var slugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]?$`)

type Server struct {
	cfg     *config.Config
	store   *store.Store
	authMgr *auth.Manager
	credMgr *credential.Manager
	mux     *http.ServeMux
}

func NewServer(cfg *config.Config, st *store.Store, authMgr *auth.Manager, credMgr *credential.Manager) *Server {
	s := &Server{
		cfg:     cfg,
		store:   st,
		authMgr: authMgr,
		credMgr: credMgr,
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	// Auth
	s.mux.HandleFunc("POST /__dukou/api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /__dukou/api/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /__dukou/api/auth/me", s.authMgr.RequireAuth(s.handleMe))

	// Sites
	s.mux.HandleFunc("GET /__dukou/api/sites", s.authMgr.RequireAuth(s.handleListSites))
	s.mux.HandleFunc("POST /__dukou/api/sites", s.authMgr.RequireAdmin(s.handleCreateSite))
	s.mux.HandleFunc("PUT /__dukou/api/sites/{id}", s.authMgr.RequireAdmin(s.handleUpdateSite))
	s.mux.HandleFunc("DELETE /__dukou/api/sites/{id}", s.authMgr.RequireAdmin(s.handleDeleteSite))
	s.mux.HandleFunc("POST /__dukou/api/sites/{id}/test", s.authMgr.RequireAdmin(s.handleTestSite))

	// Credentials
	s.mux.HandleFunc("GET /__dukou/api/sites/{id}/credential", s.authMgr.RequireAdmin(s.handleGetCredential))
	s.mux.HandleFunc("PUT /__dukou/api/sites/{id}/credential", s.authMgr.RequireAdmin(s.handleSaveCredential))
	s.mux.HandleFunc("POST /__dukou/api/sites/{id}/credential/refresh", s.authMgr.RequireAdmin(s.handleRefreshCredential))

	// Block Rules
	s.mux.HandleFunc("GET /__dukou/api/sites/{id}/rules", s.authMgr.RequireAdmin(s.handleListRules))
	s.mux.HandleFunc("POST /__dukou/api/sites/{id}/rules", s.authMgr.RequireAdmin(s.handleCreateRule))
	s.mux.HandleFunc("POST /__dukou/api/sites/{id}/rules/defaults", s.authMgr.RequireAdmin(s.handleApplyDefaultRules))
	s.mux.HandleFunc("DELETE /__dukou/api/sites/{id}/rules/{ruleId}", s.authMgr.RequireAdmin(s.handleDeleteRule))

	// Users
	s.mux.HandleFunc("GET /__dukou/api/users", s.authMgr.RequireAdmin(s.handleListUsers))
	s.mux.HandleFunc("POST /__dukou/api/users", s.authMgr.RequireAdmin(s.handleCreateUser))
	s.mux.HandleFunc("PUT /__dukou/api/users/{id}", s.authMgr.RequireAdmin(s.handleUpdateUser))
	s.mux.HandleFunc("PUT /__dukou/api/users/{id}/sites", s.authMgr.RequireAdmin(s.handleSetUserSites))
	s.mux.HandleFunc("DELETE /__dukou/api/users/{id}", s.authMgr.RequireAdmin(s.handleDeleteUser))

	// Audit Logs
	s.mux.HandleFunc("GET /__dukou/api/audit-logs", s.authMgr.RequireAdmin(s.handleListAuditLogs))

	// Embedded Web UI
	s.mux.Handle("/", spaHandler())
}

// --- Auth Handlers ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	user, err := s.store.GetUserByUsername(strings.TrimSpace(req.Username))
	if err != nil || !user.Enabled || !crypto.CheckPassword(user.PasswordHash, req.Password) {
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	token, err := s.authMgr.CreateSession(user.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.authMgr.SetSessionCookie(w, r, token)

	_ = s.store.AddAuditLog(&model.AuditLog{
		UserID:     user.ID,
		Username:   user.Username,
		Action:     "login",
		Method:     r.Method,
		Path:       r.URL.Path,
		StatusCode: http.StatusOK,
		Detail:     "user logged in",
	})

	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if _, token := s.authMgr.AuthenticateRequest(r); token != "" {
		s.authMgr.DeleteSession(token)
	}
	s.authMgr.ClearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"user":        user,
		"base_domain": s.cfg.BaseDomain,
	})
}

// --- Site Handlers ---

func (s *Server) handleListSites(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	sites, err := s.store.ListSitesForUser(user)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, site := range sites {
		site.ProxyURL = s.buildProxyURL(r, site.Slug)
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
}

func (s *Server) handleCreateSite(w http.ResponseWriter, r *http.Request) {
	var site model.Site
	if err := json.NewDecoder(r.Body).Decode(&site); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validateSite(&site); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.CreateSite(&site); err != nil {
		writeErr(w, http.StatusBadRequest, "创建站点失败 (可能是子域名 Slug 已存在): "+err.Error())
		return
	}
	site.ProxyURL = s.buildProxyURL(r, site.Slug)
	site.CredentialStatus = model.CredStatusUnset
	writeJSON(w, http.StatusCreated, map[string]any{"site": site})
}

func (s *Server) handleUpdateSite(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	var site model.Site
	if err := json.NewDecoder(r.Body).Decode(&site); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	site.ID = id
	if err := validateSite(&site); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpdateSite(&site); err != nil {
		writeErr(w, http.StatusBadRequest, "更新站点失败: "+err.Error())
		return
	}
	site.ProxyURL = s.buildProxyURL(r, site.Slug)
	writeJSON(w, http.StatusOK, map[string]any{"site": site})
}

func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	s.credMgr.InvalidateCache(id)
	if err := s.store.DeleteSite(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTestSite(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	site, err := s.store.GetSiteByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	code, ok, detail := s.credMgr.TestSiteCredential(r.Context(), site)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          ok,
		"status_code": code,
		"detail":      detail,
	})
}

// --- Credential Handlers ---

func (s *Server) handleGetCredential(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	payload, providerType, status, err := s.credMgr.GetPayload(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusOK, map[string]any{
				"configured":    false,
				"provider_type": model.ProviderManual,
				"status":        model.CredStatusUnset,
			})
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	cookieKeys := make([]string, 0, len(payload.Cookies))
	for k := range payload.Cookies {
		cookieKeys = append(cookieKeys, k)
	}

	var httpAuthSafe *model.HTTPAuthConfig
	if payload.HTTPAuth != nil {
		cp := *payload.HTTPAuth
		if cp.Password != "" {
			cp.Password = "********"
		}
		httpAuthSafe = &cp
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"configured":    true,
		"provider_type": providerType,
		"status":        status,
		"cookie_count":  len(payload.Cookies),
		"cookie_keys":   cookieKeys,
		"has_bearer":    payload.BearerToken != "",
		"bearer_header": payload.BearerHeader,
		"bearer_prefix": payload.BearerPrefix,
		"http_auth":     httpAuthSafe,
	})
}

func (s *Server) handleSaveCredential(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	site, err := s.store.GetSiteByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}

	var req struct {
		ProviderType string                `json:"provider_type"`
		CookieInput  string                `json:"cookie_input"`
		BearerToken  string                `json:"bearer_token"`
		BearerHeader string                `json:"bearer_header"`
		BearerPrefix string                `json:"bearer_prefix"`
		HTTPAuth     *model.HTTPAuthConfig `json:"http_auth"`
		LoginNow     bool                  `json:"login_now"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Preserve existing payload fields when updating partially
	existing, _, _, _ := s.credMgr.GetPayload(id)
	payload := &model.CredentialPayload{
		Cookies:      map[string]string{},
		BearerHeader: req.BearerHeader,
		BearerPrefix: req.BearerPrefix,
	}
	if existing != nil {
		payload.Cookies = existing.Cookies
		payload.BearerToken = existing.BearerToken
		if payload.BearerHeader == "" {
			payload.BearerHeader = existing.BearerHeader
		}
		if payload.BearerPrefix == "" {
			payload.BearerPrefix = existing.BearerPrefix
		}
	}

	if strings.TrimSpace(req.CookieInput) != "" {
		parsed, err := credential.ParseCookieInput(req.CookieInput)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Cookie 解析失败: "+err.Error())
			return
		}
		payload.Cookies = parsed
	}
	if strings.TrimSpace(req.BearerToken) != "" {
		payload.BearerToken = credential.NormalizeBearer(req.BearerToken)
	}

	if req.ProviderType == model.ProviderHTTPAuth && req.HTTPAuth != nil {
		if req.HTTPAuth.Password == "********" && existing != nil && existing.HTTPAuth != nil {
			req.HTTPAuth.Password = existing.HTTPAuth.Password
		}
		payload.HTTPAuth = req.HTTPAuth
	}

	if err := s.credMgr.SaveCredential(id, req.ProviderType, payload); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存凭证失败: "+err.Error())
		return
	}

	user := auth.UserFromContext(r.Context())
	_ = s.store.AddAuditLog(&model.AuditLog{
		UserID:   user.ID,
		Username: user.Username,
		SiteID:   site.ID,
		SiteSlug: site.Slug,
		Action:   "cred_update",
		Detail:   "updated credentials (" + req.ProviderType + ")",
	})

	if req.LoginNow && req.ProviderType == model.ProviderHTTPAuth {
		if _, err := s.credMgr.Refresh(r.Context(), site); err != nil {
			writeErr(w, http.StatusBadGateway, "配置已保存，但自动登录执行失败: "+err.Error())
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRefreshCredential(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	site, err := s.store.GetSiteByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	if _, err := s.credMgr.Refresh(r.Context(), site); err != nil {
		writeErr(w, http.StatusBadGateway, "刷新失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Block Rule Handlers ---

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	rules, err := s.store.ListBlockRules(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	var rule model.BlockRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(rule.Pattern) == "" {
		writeErr(w, http.StatusBadRequest, "pattern is required")
		return
	}
	if rule.MatchType == "regex" {
		if _, err := regexp.Compile(rule.Pattern); err != nil {
			writeErr(w, http.StatusBadRequest, "无效正则表达式: "+err.Error())
			return
		}
	}
	rule.SiteID = id
	if err := s.store.CreateBlockRule(&rule); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"rule": rule})
}

func (s *Server) handleApplyDefaultRules(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	for _, rule := range proxy.DefaultBlockRules(id) {
		_ = s.store.CreateBlockRule(rule)
	}
	rules, err := s.store.ListBlockRules(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	siteID, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	ruleID, err := parseID(r.PathValue("ruleId"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if err := s.store.DeleteBlockRule(siteID, ruleID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- User Handlers ---

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string  `json:"username"`
		Password string  `json:"password"`
		Role     string  `json:"role"`
		Enabled  bool    `json:"enabled"`
		SiteIDs  []int64 `json:"site_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Password) < 6 {
		writeErr(w, http.StatusBadRequest, "用户名不能为空，密码至少 6 位")
		return
	}
	if req.Role != model.RoleAdmin {
		req.Role = model.RoleUser
	}
	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	user := &model.User{
		Username:     req.Username,
		PasswordHash: hash,
		Role:         req.Role,
		Enabled:      req.Enabled,
	}
	if err := s.store.CreateUser(user); err != nil {
		writeErr(w, http.StatusBadRequest, "创建用户失败 (用户名可能已存在)")
		return
	}
	if len(req.SiteIDs) > 0 {
		_ = s.store.SetUserSites(user.ID, req.SiteIDs)
		user.SiteIDs = req.SiteIDs
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": user})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid user id")
		return
	}
	var req struct {
		Role     string `json:"role"`
		Enabled  bool   `json:"enabled"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	u := &model.User{
		ID:      id,
		Role:    req.Role,
		Enabled: req.Enabled,
	}
	if u.Role != model.RoleAdmin {
		u.Role = model.RoleUser
	}
	updatePass := false
	if req.Password != "" {
		if len(req.Password) < 6 {
			writeErr(w, http.StatusBadRequest, "密码至少 6 位")
			return
		}
		hash, err := crypto.HashPassword(req.Password)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		u.PasswordHash = hash
		updatePass = true
	}
	if err := s.store.UpdateUser(u, updatePass); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !u.Enabled {
		s.authMgr.DeleteUserSessions(id)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSetUserSites(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid user id")
		return
	}
	var req struct {
		SiteIDs []int64 `json:"site_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.store.SetUserSites(id, req.SiteIDs); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid user id")
		return
	}
	cur := auth.UserFromContext(r.Context())
	if cur != nil && cur.ID == id {
		writeErr(w, http.StatusBadRequest, "不能删除当前登录的管理员账号")
		return
	}
	s.authMgr.DeleteUserSessions(id)
	if err := s.store.DeleteUser(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Audit Logs ---

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	siteID, _ := strconv.ParseInt(r.URL.Query().Get("site_id"), 10, 64)
	action := r.URL.Query().Get("action")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := s.store.ListAuditLogs(siteID, action, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

// --- Helpers ---

func validateSite(site *model.Site) error {
	site.Name = strings.TrimSpace(site.Name)
	site.Slug = strings.ToLower(strings.TrimSpace(site.Slug))
	site.TargetURL = strings.TrimSpace(site.TargetURL)

	if site.Name == "" {
		return errors.New("站点名称不能为空")
	}
	if !slugRegex.MatchString(site.Slug) || site.Slug == "admin" {
		return errors.New("Slug 仅支持小写字母、数字和短横线，且不能为 admin")
	}
	u, err := url.Parse(site.TargetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("目标地址必须是合法的 http:// 或 https:// URL")
	}
	if site.AuthMode != model.AuthModeCookie && site.AuthMode != model.AuthModeBearer && site.AuthMode != model.AuthModeBoth {
		site.AuthMode = model.AuthModeCookie
	}
	return nil
}

func (s *Server) buildProxyURL(r *http.Request, slug string) string {
	scheme := s.cfg.Scheme
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		scheme = strings.ToLower(p)
	} else if r.TLS != nil {
		scheme = "https"
	}
	port := ""
	if idx := strings.LastIndex(r.Host, ":"); idx >= 0 {
		port = r.Host[idx:]
	}
	return scheme + "://" + slug + "." + s.cfg.BaseDomain + port + "/"
}

func parseID(raw string) (int64, error) {
	return strconv.ParseInt(raw, 10, 64)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
