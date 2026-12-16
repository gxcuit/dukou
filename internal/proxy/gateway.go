package proxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"dukou/internal/auth"
	"dukou/internal/credential"
	"dukou/internal/model"
	"dukou/internal/store"
)

type Gateway struct {
	store   *store.Store
	credMgr *credential.Manager
	baseRT  http.RoundTripper
}

func NewGateway(st *store.Store, credMgr *credential.Manager) *Gateway {
	baseRT := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false, // Keep HTTP/1.1 friendly for WebSocket upgrades
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &Gateway{
		store:   st,
		credMgr: credMgr,
		baseRT:  baseRT,
	}
}

func (g *Gateway) ServeSite(w http.ResponseWriter, r *http.Request, site *model.Site, proxyScheme, proxyHost string) {
	targetURL, err := url.Parse(site.TargetURL)
	if err != nil || targetURL.Scheme == "" || targetURL.Host == "" {
		http.Error(w, "invalid target_url configured for site", http.StatusBadGateway)
		return
	}

	payload, providerType, _, err := g.credMgr.GetPayload(site.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("[proxy] failed loading credentials for site=%s: %v", site.Slug, err)
	}

	user := auth.UserFromContext(r.Context())

	rp := &httputil.ReverseProxy{
		FlushInterval: -1, // Immediate flush for SSE & streaming responses
		Transport: &autoRefreshTransport{
			base:         g.baseRT,
			credMgr:      g.credMgr,
			store:        g.store,
			site:         site,
			providerType: providerType,
			user:         user,
		},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.Out.Host = targetURL.Host

			// Strip Dukou session cookie so it never leaks to the target website
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Del("Authorization")

			// Inject target site credentials
			credential.ApplyCredentialsToRequest(pr.Out, site, payload)

			// Rewrite Origin & Referer to match target site A
			targetOrigin := targetURL.Scheme + "://" + targetURL.Host
			if pr.In.Header.Get("Origin") != "" {
				pr.Out.Header.Set("Origin", targetOrigin)
			}
			if ref := pr.In.Header.Get("Referer"); ref != "" {
				pr.Out.Header.Set("Referer", rewriteReferer(ref, targetURL))
			}

			// Limit Accept-Encoding to gzip/identity when body rewriting is enabled
			if site.RewriteBody && !isWebSocketRequest(pr.In) {
				pr.Out.Header.Set("Accept-Encoding", "gzip, identity")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			return RewriteResponse(resp, site, targetURL, proxyScheme, proxyHost, g.credMgr)
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, proxyErr error) {
			if errors.Is(proxyErr, context.Canceled) {
				return
			}
			log.Printf("[proxy] upstream error site=%s path=%s: %v", site.Slug, req.URL.Path, proxyErr)
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			rw.WriteHeader(http.StatusBadGateway)
			_, _ = rw.Write([]byte(fmt.Sprintf(`<!doctype html><html><body style="font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:40px"><h2>渡口代理连接失败 (502)</h2><p>无法连接到目标站点 <code>%s</code>：%s</p></body></html>`, escapeHTML(site.Name), escapeHTML(proxyErr.Error()))))
		},
	}

	rp.ServeHTTP(w, r)
}

type autoRefreshTransport struct {
	base         http.RoundTripper
	credMgr      *credential.Manager
	store        *store.Store
	site         *model.Site
	providerType string
	user         *model.User
}

func (t *autoRefreshTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	if !isUpstreamAuthExpired(resp, t.site) {
		return resp, nil
	}

	// Attempt one transparent refresh + retry for idempotent requests if http_auth is configured
	if t.providerType == model.ProviderHTTPAuth && isSafeRetryMethod(req.Method) {
		newPayload, refreshErr := t.credMgr.Refresh(req.Context(), t.site)
		if refreshErr == nil && newPayload != nil {
			_ = resp.Body.Close()
			retryReq := req.Clone(req.Context())
			retryReq.Header = req.Header.Clone()
			retryReq.Header.Del("Cookie")
			retryReq.Header.Del("Authorization")
			credential.ApplyCredentialsToRequest(retryReq, t.site, newPayload)
			return t.base.RoundTrip(retryReq)
		}
	}

	reason := fmt.Sprintf("upstream returned HTTP %d on %s", resp.StatusCode, req.URL.Path)
	t.credMgr.MarkExpired(t.site.ID, reason)
	var uid int64
	var uname string
	if t.user != nil {
		uid = t.user.ID
		uname = t.user.Username
	}
	_ = t.store.AddAuditLog(&model.AuditLog{
		UserID:     uid,
		Username:   uname,
		SiteID:     t.site.ID,
		SiteSlug:   t.site.Slug,
		Action:     "cred_expired",
		Method:     req.Method,
		Path:       req.URL.Path,
		StatusCode: resp.StatusCode,
		Detail:     reason,
	})
	return resp, nil
}

func isUpstreamAuthExpired(resp *http.Response, site *model.Site) bool {
	if resp.StatusCode == http.StatusUnauthorized {
		return true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && site.LoginDetectPattern != "" {
		loc := resp.Header.Get("Location")
		if strings.Contains(strings.ToLower(loc), strings.ToLower(site.LoginDetectPattern)) {
			return true
		}
	}
	return false
}

func isSafeRetryMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func isWebSocketRequest(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func rewriteReferer(ref string, targetURL *url.URL) string {
	u, err := url.Parse(ref)
	if err != nil {
		return targetURL.Scheme + "://" + targetURL.Host + "/"
	}
	u.Scheme = targetURL.Scheme
	u.Host = targetURL.Host
	return u.String()
}
