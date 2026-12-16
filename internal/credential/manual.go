package credential

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ParseCookieInput parses cookies from either:
// 1. A standard HTTP Cookie header string: "sid=abc; csrf=123" (with optional "Cookie:" prefix)
// 2. A browser-extension JSON array: [{"name":"sid","value":"abc"}, ...]
// 3. A flat JSON object: {"sid":"abc","csrf":"123"}
func ParseCookieInput(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]string{}, nil
	}

	// JSON array (Cookie-Editor / EditThisCookie format)
	if strings.HasPrefix(trimmed, "[") {
		var items []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
			return nil, fmt.Errorf("invalid JSON cookie array: %w", err)
		}
		result := make(map[string]string, len(items))
		for _, item := range items {
			name := strings.TrimSpace(item.Name)
			if name != "" {
				result[name] = item.Value
			}
		}
		return result, nil
	}

	// Flat JSON object
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]string
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
			return nil, fmt.Errorf("invalid JSON cookie object: %w", err)
		}
		return obj, nil
	}

	// Strip optional leading "Cookie:" header label
	if strings.HasPrefix(strings.ToLower(trimmed), "cookie:") {
		trimmed = strings.TrimSpace(trimmed[len("cookie:"):])
	}

	result := make(map[string]string)
	for _, part := range strings.Split(trimmed, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k != "" {
			result[k] = strings.TrimSpace(v)
		}
	}
	return result, nil
}

// FormatCookieHeader deterministically serializes a cookie map into an HTTP Cookie header value.
func FormatCookieHeader(cookies map[string]string) string {
	if len(cookies) == 0 {
		return ""
	}
	keys := make([]string, 0, len(cookies))
	for k := range cookies {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+cookies[k])
	}
	return strings.Join(parts, "; ")
}

// NormalizeBearer strips any leading "Bearer " prefix and surrounding whitespace.
func NormalizeBearer(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	return s
}
