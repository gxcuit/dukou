package store

import (
	"database/sql"
	"errors"
	"time"

	"dukou/internal/model"
)

var ErrNotFound = errors.New("record not found")

func (s *Store) CreateUser(u *model.User) error {
	now := time.Now().UTC()
	res, err := s.db.Exec(
		`INSERT INTO users (username, password_hash, role, enabled, created_at) VALUES (?, ?, ?, ?, ?)`,
		u.Username, u.PasswordHash, u.Role, boolToInt(u.Enabled), now,
	)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	u.ID = id
	u.CreatedAt = now
	return nil
}

func (s *Store) GetUserByUsername(username string) (*model.User, error) {
	row := s.db.QueryRow(
		`SELECT id, username, password_hash, role, enabled, created_at FROM users WHERE username = ?`,
		username,
	)
	return scanUser(row)
}

func (s *Store) GetUserByID(id int64) (*model.User, error) {
	row := s.db.QueryRow(
		`SELECT id, username, password_hash, role, enabled, created_at FROM users WHERE id = ?`,
		id,
	)
	u, err := scanUser(row)
	if err != nil {
		return nil, err
	}
	siteIDs, err := s.GetUserSiteIDs(u.ID)
	if err != nil {
		return nil, err
	}
	u.SiteIDs = siteIDs
	return u, nil
}

func (s *Store) ListUsers() ([]*model.User, error) {
	rows, err := s.db.Query(`SELECT id, username, password_hash, role, enabled, created_at FROM users ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*model.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, u := range users {
		ids, err := s.GetUserSiteIDs(u.ID)
		if err != nil {
			return nil, err
		}
		u.SiteIDs = ids
	}
	return users, nil
}

func (s *Store) UpdateUser(u *model.User, updatePassword bool) error {
	if updatePassword {
		_, err := s.db.Exec(
			`UPDATE users SET role = ?, enabled = ?, password_hash = ? WHERE id = ?`,
			u.Role, boolToInt(u.Enabled), u.PasswordHash, u.ID,
		)
		return err
	}
	_, err := s.db.Exec(
		`UPDATE users SET role = ?, enabled = ? WHERE id = ?`,
		u.Role, boolToInt(u.Enabled), u.ID,
	)
	return err
}

func (s *Store) DeleteUser(id int64) error {
	_, err := s.db.Exec(`DELETE FROM users WHERE id = ?`, id)
	return err
}

func (s *Store) CountUsers() (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count)
	return count, err
}

func (s *Store) SetUserSites(userID int64, siteIDs []int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM user_site_permissions WHERE user_id = ?`, userID); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO user_site_permissions (user_id, site_id) VALUES (?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, sid := range siteIDs {
		if _, err := stmt.Exec(userID, sid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) GetUserSiteIDs(userID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT site_id FROM user_site_permissions WHERE user_id = ? ORDER BY site_id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) UserCanAccessSite(user *model.User, siteID int64) (bool, error) {
	if user == nil || !user.Enabled {
		return false, nil
	}
	if user.Role == model.RoleAdmin {
		return true, nil
	}
	var exists int
	err := s.db.QueryRow(
		`SELECT 1 FROM user_site_permissions WHERE user_id = ? AND site_id = ?`,
		user.ID, siteID,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanUser(sc scanner) (*model.User, error) {
	var u model.User
	var enabled int
	if err := sc.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &enabled, &u.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.Enabled = enabled != 0
	return &u, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
