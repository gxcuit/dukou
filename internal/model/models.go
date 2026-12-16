package model

import "time"

const (
	RoleAdmin = "admin"
	RoleUser  = "user"

	AuthModeCookie = "cookie"
	AuthModeBearer = "bearer"
	AuthModeBoth   = "both"

	ProviderManual   = "manual"
	ProviderHTTPAuth = "http_auth"

	CredStatusActive     = "active"
	CredStatusExpired    = "expired"
	CredStatusRefreshing = "refreshing"
	CredStatusError      = "error"
	CredStatusUnset      = "unset"
)

type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	Enabled      bool      `json:"enabled"`
	CreatedAt    time.Time `json:"created_at"`
	SiteIDs      []int64   `json:"site_ids,omitempty"`
}

type Site struct {
	ID                 int64             `json:"id"`
	Name               string            `json:"name"`
	Slug               string            `json:"slug"`
	Description        string            `json:"description"`
	TargetURL          string            `json:"target_url"`
	AuthMode           string            `json:"auth_mode"`
	RewriteBody        bool              `json:"rewrite_body"`
	CustomHeaders      map[string]string `json:"custom_headers"`
	InjectCSS          string            `json:"inject_css"`
	InjectJS           string            `json:"inject_js"`
	LoginDetectPattern string            `json:"login_detect_pattern"`
	HeartbeatPath      string            `json:"heartbeat_path"`
	HeartbeatInterval  int               `json:"heartbeat_interval"` // seconds, 0 = disabled
	ListenPort         int               `json:"listen_port"`        // optional dedicated port, 0 = subdomain only
	Enabled            bool              `json:"enabled"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`

	// Joined/runtime fields for API responses
	CredentialStatus string     `json:"credential_status,omitempty"`
	ProviderType     string     `json:"provider_type,omitempty"`
	LastCheckedAt    *time.Time `json:"last_checked_at,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
	ProxyURL         string     `json:"proxy_url,omitempty"`
}

type Credential struct {
	ID               int64      `json:"id"`
	SiteID           int64      `json:"site_id"`
	ProviderType     string     `json:"provider_type"`
	EncryptedPayload string     `json:"-"`
	Status           string     `json:"status"`
	LastCheckedAt    *time.Time `json:"last_checked_at,omitempty"`
	LastRefreshedAt  *time.Time `json:"last_refreshed_at,omitempty"`
	LastError        string     `json:"last_error"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// CredentialPayload is serialized to JSON and encrypted with AES-256-GCM before storage.
type CredentialPayload struct {
	Cookies      map[string]string `json:"cookies,omitempty"`
	BearerToken  string            `json:"bearer_token,omitempty"`
	BearerHeader string            `json:"bearer_header,omitempty"` // default: Authorization
	BearerPrefix string            `json:"bearer_prefix,omitempty"` // default: "Bearer "
	HTTPAuth     *HTTPAuthConfig   `json:"http_auth,omitempty"`
}

// HTTPAuthConfig configures automatic login / token refresh via an HTTP endpoint.
type HTTPAuthConfig struct {
	LoginURL       string            `json:"login_url"`
	Method         string            `json:"method"` // POST by default
	Headers        map[string]string `json:"headers,omitempty"`
	BodyTemplate   string            `json:"body_template,omitempty"` // e.g. {"username":"{{username}}","password":"{{password}}"}
	Username       string            `json:"username,omitempty"`
	Password       string            `json:"password,omitempty"`
	TokenJSONPath  string            `json:"token_json_path,omitempty"`  // gjson path, e.g. data.access_token
	TokenHeader    string            `json:"token_header,omitempty"`     // optional response header containing token
	CaptureCookies bool              `json:"capture_cookies"`            // capture Set-Cookie from login response
	RefreshSeconds int               `json:"refresh_seconds,omitempty"`  // proactive refresh interval
}

type BlockRule struct {
	ID          int64     `json:"id"`
	SiteID      int64     `json:"site_id"`
	Method      string    `json:"method"`     // "*", "GET", "POST", "PUT", "DELETE", "PATCH"
	MatchType   string    `json:"match_type"` // "prefix" or "regex"
	Pattern     string    `json:"pattern"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

type AuditLog struct {
	ID         int64     `json:"id"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username"`
	SiteID     int64     `json:"site_id"`
	SiteSlug   string    `json:"site_slug"`
	Action     string    `json:"action"` // login, access, blocked, cred_refresh, cred_update, cred_expired
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	StatusCode int       `json:"status_code"`
	Detail     string    `json:"detail"`
	CreatedAt  time.Time `json:"created_at"`
}
