package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"dukou/internal/model"
)

func (s *Store) CreateSite(site *model.Site) error {
	now := time.Now().UTC()
	headersJSON := "{}"
	if len(site.CustomHeaders) > 0 {
		if b, err := json.Marshal(site.CustomHeaders); err == nil {
			headersJSON = string(b)
		}
	}
	site.Slug = strings.ToLower(strings.TrimSpace(site.Slug))
	res, err := s.db.Exec(`
		INSERT INTO sites (
			name, slug, description, target_url, auth_mode, rewrite_body,
			custom_headers_json, inject_css, inject_js, login_detect_pattern,
			heartbeat_path, heartbeat_interval, listen_port, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		site.Name, site.Slug, site.Description, site.TargetURL, site.AuthMode, boolToInt(site.RewriteBody),
		headersJSON, site.InjectCSS, site.InjectJS, site.LoginDetectPattern,
		site.HeartbeatPath, site.HeartbeatInterval, site.ListenPort, boolToInt(site.Enabled), now, now,
	)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	site.ID = id
	site.CreatedAt = now
	site.UpdatedAt = now
	return nil
}

func (s *Store) UpdateSite(site *model.Site) error {
	now := time.Now().UTC()
	headersJSON := "{}"
	if len(site.CustomHeaders) > 0 {
		if b, err := json.Marshal(site.CustomHeaders); err == nil {
			headersJSON = string(b)
		}
	}
	site.Slug = strings.ToLower(strings.TrimSpace(site.Slug))
	_, err := s.db.Exec(`
		UPDATE sites SET
			name = ?, slug = ?, description = ?, target_url = ?, auth_mode = ?, rewrite_body = ?,
			custom_headers_json = ?, inject_css = ?, inject_js = ?, login_detect_pattern = ?,
			heartbeat_path = ?, heartbeat_interval = ?, listen_port = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		site.Name, site.Slug, site.Description, site.TargetURL, site.AuthMode, boolToInt(site.RewriteBody),
		headersJSON, site.InjectCSS, site.InjectJS, site.LoginDetectPattern,
		site.HeartbeatPath, site.HeartbeatInterval, site.ListenPort, boolToInt(site.Enabled), now, site.ID,
	)
	if err == nil {
		site.UpdatedAt = now
	}
	return err
}

func (s *Store) DeleteSite(id int64) error {
	_, err := s.db.Exec(`DELETE FROM sites WHERE id = ?`, id)
	return err
}

const siteSelectCols = `
	s.id, s.name, s.slug, s.description, s.target_url, s.auth_mode, s.rewrite_body,
	s.custom_headers_json, s.inject_css, s.inject_js, s.login_detect_pattern,
	s.heartbeat_path, s.heartbeat_interval, s.listen_port, s.enabled, s.created_at, s.updated_at,
	COALESCE(c.status, 'unset'), COALESCE(c.provider_type, ''), c.last_checked_at, COALESCE(c.last_error, '')
`

func (s *Store) GetSiteByID(id int64) (*model.Site, error) {
	row := s.db.QueryRow(`SELECT `+siteSelectCols+` FROM sites s LEFT JOIN credentials c ON c.site_id = s.id WHERE s.id = ?`, id)
	return scanSite(row)
}

func (s *Store) GetSiteBySlug(slug string) (*model.Site, error) {
	row := s.db.QueryRow(`SELECT `+siteSelectCols+` FROM sites s LEFT JOIN credentials c ON c.site_id = s.id WHERE s.slug = ?`, strings.ToLower(slug))
	return scanSite(row)
}

func (s *Store) ListSites() ([]*model.Site, error) {
	rows, err := s.db.Query(`SELECT ` + siteSelectCols + ` FROM sites s LEFT JOIN credentials c ON c.site_id = s.id ORDER BY s.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sites := make([]*model.Site, 0)
	for rows.Next() {
		site, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

func (s *Store) ListSitesForUser(user *model.User) ([]*model.Site, error) {
	if user.Role == model.RoleAdmin {
		return s.ListSites()
	}
	rows, err := s.db.Query(`
		SELECT `+siteSelectCols+`
		FROM sites s
		INNER JOIN user_site_permissions p ON p.site_id = s.id
		LEFT JOIN credentials c ON c.site_id = s.id
		WHERE p.user_id = ? AND s.enabled = 1
		ORDER BY s.id ASC`, user.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sites := make([]*model.Site, 0)
	for rows.Next() {
		site, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

func scanSite(sc scanner) (*model.Site, error) {
	var site model.Site
	var rewriteBody, enabled int
	var headersJSON string
	var lastChecked sql.NullTime
	if err := sc.Scan(
		&site.ID, &site.Name, &site.Slug, &site.Description, &site.TargetURL, &site.AuthMode, &rewriteBody,
		&headersJSON, &site.InjectCSS, &site.InjectJS, &site.LoginDetectPattern,
		&site.HeartbeatPath, &site.HeartbeatInterval, &site.ListenPort, &enabled, &site.CreatedAt, &site.UpdatedAt,
		&site.CredentialStatus, &site.ProviderType, &lastChecked, &site.LastError,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	site.RewriteBody = rewriteBody != 0
	site.Enabled = enabled != 0
	if lastChecked.Valid {
		t := lastChecked.Time
		site.LastCheckedAt = &t
	}
	site.CustomHeaders = map[string]string{}
	if headersJSON != "" {
		_ = json.Unmarshal([]byte(headersJSON), &site.CustomHeaders)
	}
	return &site, nil
}

// --- Credentials ---

func (s *Store) UpsertCredential(c *model.Credential) error {
	now := time.Now().UTC()
	_, err := s.db.Exec(`
		INSERT INTO credentials (site_id, provider_type, encrypted_payload, status, last_checked_at, last_refreshed_at, last_error, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(site_id) DO UPDATE SET
			provider_type = excluded.provider_type,
			encrypted_payload = excluded.encrypted_payload,
			status = excluded.status,
			last_checked_at = excluded.last_checked_at,
			last_refreshed_at = excluded.last_refreshed_at,
			last_error = excluded.last_error,
			updated_at = excluded.updated_at`,
		c.SiteID, c.ProviderType, c.EncryptedPayload, c.Status, c.LastCheckedAt, c.LastRefreshedAt, c.LastError, now,
	)
	if err == nil {
		c.UpdatedAt = now
	}
	return err
}

func (s *Store) GetCredentialBySiteID(siteID int64) (*model.Credential, error) {
	var c model.Credential
	var lastChecked, lastRefreshed sql.NullTime
	err := s.db.QueryRow(`
		SELECT id, site_id, provider_type, encrypted_payload, status, last_checked_at, last_refreshed_at, last_error, updated_at
		FROM credentials WHERE site_id = ?`, siteID,
	).Scan(&c.ID, &c.SiteID, &c.ProviderType, &c.EncryptedPayload, &c.Status, &lastChecked, &lastRefreshed, &c.LastError, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if lastChecked.Valid {
		t := lastChecked.Time
		c.LastCheckedAt = &t
	}
	if lastRefreshed.Valid {
		t := lastRefreshed.Time
		c.LastRefreshedAt = &t
	}
	return &c, nil
}

func (s *Store) UpdateCredentialStatus(siteID int64, status, lastError string) error {
	now := time.Now().UTC()
	_, err := s.db.Exec(
		`UPDATE credentials SET status = ?, last_error = ?, last_checked_at = ?, updated_at = ? WHERE site_id = ?`,
		status, lastError, now, now, siteID,
	)
	return err
}

// --- Block Rules ---

func (s *Store) CreateBlockRule(r *model.BlockRule) error {
	now := time.Now().UTC()
	if r.Method == "" {
		r.Method = "*"
	}
	if r.MatchType == "" {
		r.MatchType = "prefix"
	}
	res, err := s.db.Exec(
		`INSERT INTO block_rules (site_id, method, match_type, pattern, description, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.SiteID, strings.ToUpper(r.Method), r.MatchType, r.Pattern, r.Description, boolToInt(r.Enabled), now,
	)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	r.ID = id
	r.CreatedAt = now
	return nil
}

func (s *Store) ListBlockRules(siteID int64) ([]*model.BlockRule, error) {
	rows, err := s.db.Query(
		`SELECT id, site_id, method, match_type, pattern, description, enabled, created_at FROM block_rules WHERE site_id = ? ORDER BY id ASC`,
		siteID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	rules := make([]*model.BlockRule, 0)
	for rows.Next() {
		var r model.BlockRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.SiteID, &r.Method, &r.MatchType, &r.Pattern, &r.Description, &enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		rules = append(rules, &r)
	}
	return rules, rows.Err()
}

func (s *Store) DeleteBlockRule(siteID, ruleID int64) error {
	_, err := s.db.Exec(`DELETE FROM block_rules WHERE id = ? AND site_id = ?`, ruleID, siteID)
	return err
}
