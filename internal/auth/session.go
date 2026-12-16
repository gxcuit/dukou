package auth

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"dukou/internal/crypto"
	"dukou/internal/model"
	"dukou/internal/store"
)

const SessionCookieName = "__dukou_sid"

type Session struct {
	Token     string
	UserID    int64
	ExpiresAt time.Time
}

type SSOTicket struct {
	UserID    int64
	SiteSlug  string
	ExpiresAt time.Time
}

type Manager struct {
	store      *store.Store
	sessionTTL time.Duration
	secure     bool

	mu       sync.RWMutex
	sessions map[string]*Session
	tickets  map[string]*SSOTicket
}

func NewManager(st *store.Store, ttl time.Duration, secure bool) *Manager {
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	m := &Manager{
		store:      st,
		sessionTTL: ttl,
		secure:     secure,
		sessions:   make(map[string]*Session),
		tickets:    make(map[string]*SSOTicket),
	}
	go m.cleanupLoop()
	return m
}

func (m *Manager) CreateSession(userID int64) (string, error) {
	token, err := crypto.RandomHex(32)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	m.sessions[token] = &Session{
		Token:     token,
		UserID:    userID,
		ExpiresAt: time.Now().Add(m.sessionTTL),
	}
	m.mu.Unlock()
	return token, nil
}

func (m *Manager) DeleteSession(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

func (m *Manager) DeleteUserSessions(userID int64) {
	m.mu.Lock()
	for k, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, k)
		}
	}
	m.mu.Unlock()
}

func (m *Manager) IssueSSOTicket(userID int64, siteSlug string) (string, error) {
	ticket, err := crypto.RandomHex(24)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	m.tickets[ticket] = &SSOTicket{
		UserID:    userID,
		SiteSlug:  strings.ToLower(siteSlug),
		ExpiresAt: time.Now().Add(30 * time.Second),
	}
	m.mu.Unlock()
	return ticket, nil
}

func (m *Manager) ConsumeSSOTicket(ticket, expectedSlug string) (int64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tickets[ticket]
	if !ok {
		return 0, false
	}
	delete(m.tickets, ticket)
	if time.Now().After(t.ExpiresAt) {
		return 0, false
	}
	if !strings.EqualFold(t.SiteSlug, expectedSlug) {
		return 0, false
	}
	return t.UserID, true
}

func (m *Manager) SetSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	isHTTPS := m.secure || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(m.sessionTTL.Seconds()),
	})
}

func (m *Manager) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	isHTTPS := m.secure || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (m *Manager) AuthenticateRequest(r *http.Request) (*model.User, string) {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil, ""
	}
	now := time.Now()
	m.mu.RLock()
	sess, ok := m.sessions[cookie.Value]
	m.mu.RUnlock()
	if !ok || now.After(sess.ExpiresAt) {
		if ok {
			m.DeleteSession(cookie.Value)
		}
		return nil, ""
	}

	user, err := m.store.GetUserByID(sess.UserID)
	if err != nil || !user.Enabled {
		return nil, ""
	}

	// Sliding expiration if past halfway
	if time.Until(sess.ExpiresAt) < m.sessionTTL/2 {
		m.mu.Lock()
		if s, exists := m.sessions[cookie.Value]; exists {
			s.ExpiresAt = now.Add(m.sessionTTL)
		}
		m.mu.Unlock()
	}

	return user, cookie.Value
}

func (m *Manager) cleanupLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for now := range ticker.C {
		m.mu.Lock()
		for k, s := range m.sessions {
			if now.After(s.ExpiresAt) {
				delete(m.sessions, k)
			}
		}
		for k, t := range m.tickets {
			if now.After(t.ExpiresAt) {
				delete(m.tickets, k)
			}
		}
		m.mu.Unlock()
	}
}
