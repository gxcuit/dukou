package credential

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"dukou/internal/model"

	"github.com/tidwall/gjson"
)

// ExecuteHTTPAuth performs an automated login/refresh request against the target site's
// authentication endpoint and extracts Set-Cookie values and/or Bearer tokens.
func ExecuteHTTPAuth(ctx context.Context, cfg *model.HTTPAuthConfig, client *http.Client) (map[string]string, string, error) {
	if cfg == nil || strings.TrimSpace(cfg.LoginURL) == "" {
		return nil, "", fmt.Errorf("http_auth login_url is required")
	}

	method := strings.ToUpper(strings.TrimSpace(cfg.Method))
	if method == "" {
		method = http.MethodPost
	}

	contentType := ""
	for k, v := range cfg.Headers {
		if strings.EqualFold(k, "Content-Type") {
			contentType = v
			break
		}
	}

	bodyStr := renderAuthTemplate(cfg.BodyTemplate, cfg.Username, cfg.Password, strings.Contains(strings.ToLower(contentType), "json") || strings.HasPrefix(strings.TrimSpace(cfg.BodyTemplate), "{"))

	var bodyReader io.Reader
	if bodyStr != "" {
		bodyReader = bytes.NewBufferString(bodyStr)
	}

	req, err := http.NewRequestWithContext(ctx, method, cfg.LoginURL, bodyReader)
	if err != nil {
		return nil, "", fmt.Errorf("build auth request: %w", err)
	}

	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("Content-Type") == "" && strings.HasPrefix(strings.TrimSpace(bodyStr), "{") {
		req.Header.Set("Content-Type", "application/json")
	}

	// Do not automatically follow redirects so we don't lose Set-Cookie on 302 login responses.
	noRedirectClient := *client
	noRedirectClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("execute auth request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, "", fmt.Errorf("read auth response: %w", err)
	}

	if resp.StatusCode >= 400 {
		snippet := string(respBody)
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		return nil, "", fmt.Errorf("auth endpoint returned %d: %s", resp.StatusCode, snippet)
	}

	cookies := make(map[string]string)
	if cfg.CaptureCookies || (cfg.TokenJSONPath == "" && cfg.TokenHeader == "") {
		for _, c := range resp.Cookies() {
			if c.Name != "" && c.Value != "" {
				cookies[c.Name] = c.Value
			}
		}
	}

	var token string
	if cfg.TokenHeader != "" {
		token = NormalizeBearer(resp.Header.Get(cfg.TokenHeader))
	}
	if token == "" && cfg.TokenJSONPath != "" {
		res := gjson.GetBytes(respBody, cfg.TokenJSONPath)
		if res.Exists() {
			token = NormalizeBearer(res.String())
		}
	}

	if len(cookies) == 0 && token == "" {
		return nil, "", fmt.Errorf("auth succeeded (HTTP %d) but extracted neither cookies nor bearer token", resp.StatusCode)
	}

	return cookies, token, nil
}

func renderAuthTemplate(tmpl, username, password string, isJSON bool) string {
	if tmpl == "" {
		return ""
	}
	u := username
	p := password
	if isJSON {
		u = jsonEscapeInner(username)
		p = jsonEscapeInner(password)
	}
	out := strings.ReplaceAll(tmpl, "{{username}}", u)
	out = strings.ReplaceAll(out, "{{password}}", p)
	return out
}

func jsonEscapeInner(s string) string {
	b, err := json.Marshal(s)
	if err != nil || len(b) < 2 {
		return s
	}
	return string(b[1 : len(b)-1])
}
