package credential

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"dukou/internal/crypto"
	"dukou/internal/model"
	"dukou/internal/store"

	"golang.org/x/sync/singleflight"
)

type cachedEntry struct {
	providerType    string
	status          string
	payload         *model.CredentialPayload
	lastRefreshedAt time.Time
}

type Manager struct {
	store      *store.Store
	cipher     *crypto.Cipher
	httpClient *http.Client

	mu    sync.RWMutex
	cache map[int64]*cachedEntry
	sf    singleflight.Group
}

func NewManager(st *store.Store, cipher *crypto.Cipher) *Manager {
	return &Manager{
		store:  st,
		cipher: cipher,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
		cache: make(map[int64]*cachedEntry),
	}
}

func (m *Manager) GetPayload(siteID int64) (*model.CredentialPayload, string, string, error) {
	m.mu.RLock()
	entry, ok := m.cache[siteID]
	if ok {
		p := clonePayload(entry.payload)
		pt := entry.providerType
		st := entry.status
		m.mu.RUnlock()
		return p, pt, st, nil
	}
	m.mu.RUnlock()

	cred, err := m.store.GetCredentialBySiteID(siteID)
	if err != nil {
		return nil, "", model.CredStatusUnset, err
	}

	raw, err := m.cipher.Decrypt(cred.EncryptedPayload)
	if err != nil {
		return nil, cred.ProviderType, model.CredStatusError, fmt.Errorf("decrypt credential: %w", err)
	}
	var payload model.CredentialPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, cred.ProviderType, model.CredStatusError, fmt.Errorf("unmarshal credential: %w", err)
	}
	if payload.Cookies == nil {
		payload.Cookies = map[string]string{}
	}

	var refreshed time.Time
	if cred.LastRefreshedAt != nil {
		refreshed = *cred.LastRefreshedAt
	}

	m.mu.Lock()
	m.cache[siteID] = &cachedEntry{
		providerType:    cred.ProviderType,
		status:          cred.Status,
		payload:         clonePayload(&payload),
		lastRefreshedAt: refreshed,
	}
	m.mu.Unlock()

	return &payload, cred.ProviderType, cred.Status, nil
}

func (m *Manager) SaveCredential(siteID int64, providerType string, payload *model.CredentialPayload) error {
	if providerType == "" {
		providerType = model.ProviderManual
	}
	if payload.Cookies == nil {
		payload.Cookies = map[string]string{}
	}
	payload.BearerToken = NormalizeBearer(payload.BearerToken)
	if payload.BearerHeader == "" {
		payload.BearerHeader = "Authorization"
	}
	if payload.BearerPrefix == "" && strings.EqualFold(payload.BearerHeader, "Authorization") {
		payload.BearerPrefix = "Bearer "
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	encrypted, err := m.cipher.Encrypt(raw)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	cred := &model.Credential{
		SiteID:           siteID,
		ProviderType:     providerType,
		EncryptedPayload: encrypted,
		Status:           model.CredStatusActive,
		LastCheckedAt:    &now,
		LastRefreshedAt:  &now,
		LastError:        "",
	}
	if err := m.store.UpsertCredential(cred); err != nil {
		return err
	}

	m.mu.Lock()
	m.cache[siteID] = &cachedEntry{
		providerType:    providerType,
		status:          model.CredStatusActive,
		payload:         clonePayload(payload),
		lastRefreshedAt: now,
	}
	m.mu.Unlock()
	return nil
}

// MergeUpstreamCookies updates the server-side cookie jar when the target site rotates cookies via Set-Cookie.
func (m *Manager) MergeUpstreamCookies(siteID int64, cookies []*http.Cookie) error {
	if len(cookies) == 0 {
		return nil
	}

	payload, providerType, _, err := m.GetPayload(siteID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}

	changed := false
	for _, c := range cookies {
		if c.Name == "" || c.Value == "" || c.MaxAge < 0 {
			continue
		}
		if payload.Cookies[c.Name] != c.Value {
			payload.Cookies[c.Name] = c.Value
			changed = true
		}
	}
	if !changed {
		return nil
	}

	return m.SaveCredential(siteID, providerType, payload)
}

func (m *Manager) MarkExpired(siteID int64, reason string) {
	m.mu.Lock()
	if entry, ok := m.cache[siteID]; ok {
		entry.status = model.CredStatusExpired
	}
	m.mu.Unlock()
	_ = m.store.UpdateCredentialStatus(siteID, model.CredStatusExpired, reason)
}

func (m *Manager) InvalidateCache(siteID int64) {
	m.mu.Lock()
	delete(m.cache, siteID)
	m.mu.Unlock()
}

// Refresh executes the configured HTTP auto-login provider using singleflight to prevent thundering herds.
func (m *Manager) Refresh(ctx context.Context, site *model.Site) (*model.CredentialPayload, error) {
	key := strconv.FormatInt(site.ID, 10)
	v, err, _ := m.sf.Do(key, func() (any, error) {
		payload, providerType, _, err := m.GetPayload(site.ID)
		if err != nil {
			return nil, err
		}
		if providerType != model.ProviderHTTPAuth || payload.HTTPAuth == nil {
			return nil, fmt.Errorf("site %q does not have http_auth auto-refresh configured", site.Slug)
		}

		cookies, token, err := ExecuteHTTPAuth(ctx, payload.HTTPAuth, m.httpClient)
		if err != nil {
			m.MarkExpired(site.ID, err.Error())
			_ = m.store.AddAuditLog(&model.AuditLog{
				SiteID:   site.ID,
				SiteSlug: site.Slug,
				Action:   "cred_refresh",
				Detail:   "auto-refresh failed: " + err.Error(),
			})
			return nil, err
		}

		if payload.Cookies == nil {
			payload.Cookies = map[string]string{}
		}
		for k, v := range cookies {
			payload.Cookies[k] = v
		}
		if token != "" {
			payload.BearerToken = token
		}

		if err := m.SaveCredential(site.ID, providerType, payload); err != nil {
			return nil, err
		}

		_ = m.store.AddAuditLog(&model.AuditLog{
			SiteID:   site.ID,
			SiteSlug: site.Slug,
			Action:   "cred_refresh",
			Detail:   "auto-refresh succeeded",
		})
		return clonePayload(payload), nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*model.CredentialPayload), nil
}

// TestSiteCredential probes the target site with the stored credentials and reports health status.
func (m *Manager) TestSiteCredential(ctx context.Context, site *model.Site) (int, bool, string) {
	payload, _, _, err := m.GetPayload(site.ID)
	if err != nil {
		return 0, false, "未配置凭证: " + err.Error()
	}

	probeURL := strings.TrimRight(site.TargetURL, "/")
	if site.HeartbeatPath != "" {
		if strings.HasPrefix(site.HeartbeatPath, "/") {
			probeURL += site.HeartbeatPath
		} else {
			probeURL += "/" + site.HeartbeatPath
		}
	} else {
		probeURL += "/"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return 0, false, "无效目标地址: " + err.Error()
	}

	ApplyCredentialsToRequest(req, site, payload)

	noRedirect := *m.httpClient
	noRedirect.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		_ = m.store.UpdateCredentialStatus(site.ID, model.CredStatusError, err.Error())
		return 0, false, "连接目标站失败: " + err.Error()
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		msg := fmt.Sprintf("目标站返回 HTTP %d，凭证可能已失效", resp.StatusCode)
		m.MarkExpired(site.ID, msg)
		return resp.StatusCode, false, msg
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && site.LoginDetectPattern != "" {
		loc := resp.Header.Get("Location")
		if strings.Contains(strings.ToLower(loc), strings.ToLower(site.LoginDetectPattern)) {
			msg := fmt.Sprintf("目标站重定向至登录页 (%s)，凭证已失效", loc)
			m.MarkExpired(site.ID, msg)
			return resp.StatusCode, false, msg
		}
	}

	m.mu.Lock()
	if entry, ok := m.cache[site.ID]; ok {
		entry.status = model.CredStatusActive
	}
	m.mu.Unlock()
	_ = m.store.UpdateCredentialStatus(site.ID, model.CredStatusActive, "")
	return resp.StatusCode, true, fmt.Sprintf("连通正常 (HTTP %d)", resp.StatusCode)
}

// ApplyCredentialsToRequest injects stored cookies, bearer tokens, and custom headers onto an outgoing request.
func ApplyCredentialsToRequest(req *http.Request, site *model.Site, payload *model.CredentialPayload) {
	if targetURL, err := url.Parse(site.TargetURL); err == nil && targetURL.Host != "" {
		req.Host = targetURL.Host
	}
	if payload == nil {
		return
	}

	if (site.AuthMode == model.AuthModeCookie || site.AuthMode == model.AuthModeBoth) && len(payload.Cookies) > 0 {
		req.Header.Set("Cookie", FormatCookieHeader(payload.Cookies))
	}

	if (site.AuthMode == model.AuthModeBearer || site.AuthMode == model.AuthModeBoth) && payload.BearerToken != "" {
		headerName := payload.BearerHeader
		if headerName == "" {
			headerName = "Authorization"
		}
		prefix := payload.BearerPrefix
		req.Header.Set(headerName, prefix+payload.BearerToken)
	}

	for k, v := range site.CustomHeaders {
		if k != "" {
			req.Header.Set(k, v)
		}
	}
}

// StartBackgroundMonitor periodically checks heartbeats and proactive HTTP auto-refresh schedules.
func (m *Manager) StartBackgroundMonitor(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		lastBeat := make(map[int64]time.Time)

		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				sites, err := m.store.ListSites()
				if err != nil {
					continue
				}
				for _, site := range sites {
					if !site.Enabled {
						continue
					}
					payload, providerType, _, err := m.GetPayload(site.ID)
					if err != nil {
						continue
					}

					// Proactive HTTP auth refresh
					if providerType == model.ProviderHTTPAuth && payload.HTTPAuth != nil && payload.HTTPAuth.RefreshSeconds > 0 {
						m.mu.RLock()
						entry := m.cache[site.ID]
						var lastRef time.Time
						if entry != nil {
							lastRef = entry.lastRefreshedAt
						}
						m.mu.RUnlock()
						if now.Sub(lastRef) >= time.Duration(payload.HTTPAuth.RefreshSeconds)*time.Second {
							if _, err := m.Refresh(ctx, site); err != nil {
								log.Printf("[credential] proactive refresh failed for site=%s: %v", site.Slug, err)
							}
						}
					}

					// Heartbeat check
					if site.HeartbeatInterval > 0 {
						if now.Sub(lastBeat[site.ID]) >= time.Duration(site.HeartbeatInterval)*time.Second {
							lastBeat[site.ID] = now
							_, ok, detail := m.TestSiteCredential(ctx, site)
							if !ok && providerType == model.ProviderHTTPAuth {
								log.Printf("[credential] heartbeat failed for site=%s (%s), triggering refresh", site.Slug, detail)
								_, _ = m.Refresh(ctx, site)
							}
						}
					}
				}
			}
		}
	}()
}

func clonePayload(p *model.CredentialPayload) *model.CredentialPayload {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Cookies = make(map[string]string, len(p.Cookies))
	for k, v := range p.Cookies {
		cp.Cookies[k] = v
	}
	if p.HTTPAuth != nil {
		ha := *p.HTTPAuth
		if p.HTTPAuth.Headers != nil {
			ha.Headers = make(map[string]string, len(p.HTTPAuth.Headers))
			for k, v := range p.HTTPAuth.Headers {
				ha.Headers[k] = v
			}
		}
		cp.HTTPAuth = &ha
	}
	return &cp
}
