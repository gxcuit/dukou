package proxy

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"dukou/internal/auth"
	"dukou/internal/config"
	"dukou/internal/model"
	"dukou/internal/store"
)

type Router struct {
	cfg          *config.Config
	store        *store.Store
	authMgr      *auth.Manager
	gateway      *Gateway
	adminHandler http.Handler
}

func NewRouter(cfg *config.Config, st *store.Store, authMgr *auth.Manager, gw *Gateway, adminHandler http.Handler) *Router {
	return &Router{
		cfg:          cfg,
		store:        st,
		authMgr:      authMgr,
		gateway:      gw,
		adminHandler: adminHandler,
	}
}

func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hostOnly, port := splitHostPort(r.Host)
	base := rt.cfg.BaseDomain

	// 1. Admin / Portal domain (e.g. localhost:8080, 127.0.0.1:8080, admin.dukou.com)
	if hostOnly == base || hostOnly == "admin."+base || hostOnly == "127.0.0.1" || hostOnly == "::1" {
		if r.URL.Path == "/__dukou/sso" {
			rt.handleAdminSSO(w, r, port)
			return
		}
		rt.adminHandler.ServeHTTP(w, r)
		return
	}

	// 2. Proxy subdomain: <slug>.<baseDomain>
	suffix := "." + base
	if !strings.HasSuffix(hostOnly, suffix) {
		http.Error(w, "unknown host: "+r.Host, http.StatusNotFound)
		return
	}
	slug := strings.TrimSuffix(hostOnly, suffix)
	if slug == "" || strings.Contains(slug, ".") {
		http.Error(w, "invalid site subdomain: "+r.Host, http.StatusNotFound)
		return
	}

	// 2a. Subdomain SSO callback
	if r.URL.Path == "/__dukou/callback" {
		rt.handleSubdomainCallback(w, r, slug)
		return
	}

	// 2b. Look up site
	site, err := rt.store.GetSiteBySlug(slug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "site not found: "+slug, http.StatusNotFound)
			return
		}
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !site.Enabled {
		http.Error(w, "site is currently disabled", http.StatusServiceUnavailable)
		return
	}

	// 2c. Authenticate Dukou user on this subdomain
	user, _ := rt.authMgr.AuthenticateRequest(r)
	if user == nil {
		// Avoid cross-origin SSO redirect on credential-less browser subresource fetches (e.g. manifest.json)
		if isNonNavigateSubresource(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		rt.redirectToAdminSSO(w, r, slug, port)
		return
	}

	// 2d. Authorize user -> site access
	allowed, err := rt.store.UserCanAccessSite(user, site.ID)
	if err != nil || !allowed {
		http.Error(w, "forbidden: you do not have access to this site", http.StatusForbidden)
		return
	}

	// 2e. Sensitive path blocker
	rules, err := rt.store.ListBlockRules(site.ID)
	if err == nil {
		if matched := MatchBlockRules(rules, r.Method, r.URL.Path); matched != nil {
			_ = rt.store.AddAuditLog(&model.AuditLog{
				UserID:     user.ID,
				Username:   user.Username,
				SiteID:     site.ID,
				SiteSlug:   site.Slug,
				Action:     "blocked",
				Method:     r.Method,
				Path:       r.URL.Path,
				StatusCode: http.StatusForbidden,
				Detail:     matched.Description,
			})
			WriteBlockedResponse(w, r, matched)
			return
		}
	}

	// 2f. Forward through core reverse proxy
	scheme := rt.detectScheme(r)
	rWithUser := r.WithContext(auth.WithUser(r.Context(), user))
	rt.gateway.ServeSite(w, rWithUser, site, scheme, r.Host)
}

func (rt *Router) handleAdminSSO(w http.ResponseWriter, r *http.Request, port string) {
	siteSlug := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("site")))
	nextPath := sanitizeNextPath(r.URL.Query().Get("next"))
	if siteSlug == "" {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}

	user, _ := rt.authMgr.AuthenticateRequest(r)
	if user == nil {
		loginURL := "/login?sso_site=" + url.QueryEscape(siteSlug) + "&next=" + url.QueryEscape(nextPath)
		http.Redirect(w, r, loginURL, http.StatusFound)
		return
	}

	site, err := rt.store.GetSiteBySlug(siteSlug)
	if err != nil || !site.Enabled {
		http.Error(w, "site not found or disabled", http.StatusNotFound)
		return
	}

	allowed, err := rt.store.UserCanAccessSite(user, site.ID)
	if err != nil || !allowed {
		http.Error(w, "forbidden: you do not have access to "+site.Name, http.StatusForbidden)
		return
	}

	ticket, err := rt.authMgr.IssueSSOTicket(user.ID, site.Slug)
	if err != nil {
		http.Error(w, "failed to issue sso ticket", http.StatusInternalServerError)
		return
	}

	scheme := rt.detectScheme(r)
	targetHost := site.Slug + "." + rt.cfg.BaseDomain
	if port != "" {
		targetHost += ":" + port
	}
	callbackURL := scheme + "://" + targetHost + "/__dukou/callback?ticket=" + url.QueryEscape(ticket) + "&next=" + url.QueryEscape(nextPath)
	http.Redirect(w, r, callbackURL, http.StatusFound)
}

func (rt *Router) handleSubdomainCallback(w http.ResponseWriter, r *http.Request, slug string) {
	ticket := r.URL.Query().Get("ticket")
	nextPath := sanitizeNextPath(r.URL.Query().Get("next"))
	userID, ok := rt.authMgr.ConsumeSSOTicket(ticket, slug)
	if !ok {
		_, port := splitHostPort(r.Host)
		rt.redirectToAdminSSO(w, r, slug, port)
		return
	}

	token, err := rt.authMgr.CreateSession(userID)
	if err != nil {
		http.Error(w, "failed to establish session", http.StatusInternalServerError)
		return
	}
	rt.authMgr.SetSessionCookie(w, r, token)
	http.Redirect(w, r, nextPath, http.StatusFound)
}

func (rt *Router) redirectToAdminSSO(w http.ResponseWriter, r *http.Request, slug, port string) {
	scheme := rt.detectScheme(r)
	adminHost := rt.cfg.BaseDomain
	if port != "" {
		adminHost += ":" + port
	}
	nextPath := r.URL.RequestURI()
	ssoURL := scheme + "://" + adminHost + "/__dukou/sso?site=" + url.QueryEscape(slug) + "&next=" + url.QueryEscape(nextPath)
	http.Redirect(w, r, ssoURL, http.StatusFound)
}

func (rt *Router) detectScheme(r *http.Request) string {
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		return strings.ToLower(p)
	}
	if r.TLS != nil {
		return "https"
	}
	if rt.cfg.Scheme != "" {
		return rt.cfg.Scheme
	}
	return "http"
}

func splitHostPort(hostport string) (string, string) {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return strings.ToLower(hostport), ""
	}
	return strings.ToLower(h), p
}

func sanitizeNextPath(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}

func isNonNavigateSubresource(r *http.Request) bool {
	dest := strings.ToLower(r.Header.Get("Sec-Fetch-Dest"))
	if dest == "manifest" || dest == "font" || dest == "image" || dest == "style" || dest == "script" {
		return true
	}
	mode := strings.ToLower(r.Header.Get("Sec-Fetch-Mode"))
	if mode == "cors" && dest != "document" {
		return true
	}
	return false
}
