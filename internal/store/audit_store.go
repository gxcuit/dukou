package store

import (
	"time"

	"dukou/internal/model"
)

func (s *Store) AddAuditLog(entry *model.AuditLog) error {
	now := time.Now().UTC()
	_, err := s.db.Exec(`
		INSERT INTO audit_logs (user_id, username, site_id, site_slug, action, method, path, status_code, detail, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.UserID, entry.Username, entry.SiteID, entry.SiteSlug, entry.Action,
		entry.Method, entry.Path, entry.StatusCode, entry.Detail, now,
	)
	return err
}

func (s *Store) ListAuditLogs(siteID int64, action string, limit int) ([]*model.AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT id, user_id, username, site_id, site_slug, action, method, path, status_code, detail, created_at FROM audit_logs WHERE 1=1`
	args := make([]any, 0, 3)
	if siteID > 0 {
		query += ` AND site_id = ?`
		args = append(args, siteID)
	}
	if action != "" {
		query += ` AND action = ?`
		args = append(args, action)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	logs := make([]*model.AuditLog, 0)
	for rows.Next() {
		var l model.AuditLog
		if err := rows.Scan(
			&l.ID, &l.UserID, &l.Username, &l.SiteID, &l.SiteSlug, &l.Action,
			&l.Method, &l.Path, &l.StatusCode, &l.Detail, &l.CreatedAt,
		); err != nil {
			return nil, err
		}
		logs = append(logs, &l)
	}
	return logs, rows.Err()
}
