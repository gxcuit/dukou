package auth

import (
	"context"
	"encoding/json"
	"net/http"

	"dukou/internal/model"
)

type ctxKey string

const userCtxKey ctxKey = "dukou_user"

func WithUser(ctx context.Context, user *model.User) context.Context {
	return context.WithValue(ctx, userCtxKey, user)
}

func UserFromContext(ctx context.Context) *model.User {
	if u, ok := ctx.Value(userCtxKey).(*model.User); ok {
		return u
	}
	return nil
}

func (m *Manager) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, _ := m.AuthenticateRequest(r)
		if user == nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r.WithContext(WithUser(r.Context(), user)))
	}
}

func (m *Manager) RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return m.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		user := UserFromContext(r.Context())
		if user == nil || user.Role != model.RoleAdmin {
			writeJSONError(w, http.StatusForbidden, "admin permission required")
			return
		}
		next(w, r)
	})
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
