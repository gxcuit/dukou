package proxy

import (
	"net/http"
	"regexp"
	"strings"

	"dukou/internal/model"
)

// MatchBlockRules returns the first matching enabled BlockRule for the given request method and path.
func MatchBlockRules(rules []*model.BlockRule, method, path string) *model.BlockRule {
	method = strings.ToUpper(method)
	for _, r := range rules {
		if !r.Enabled || r.Pattern == "" {
			continue
		}
		if r.Method != "*" && !strings.EqualFold(r.Method, method) {
			continue
		}
		switch strings.ToLower(r.MatchType) {
		case "regex":
			re, err := regexp.Compile(r.Pattern)
			if err == nil && re.MatchString(path) {
				return r
			}
		default: // "prefix"
			if strings.HasPrefix(strings.ToLower(path), strings.ToLower(r.Pattern)) {
				return r
			}
		}
	}
	return nil
}

// DefaultBlockRules returns recommended protective rules to prevent shared account logout or hijacking.
func DefaultBlockRules(siteID int64) []*model.BlockRule {
	return []*model.BlockRule{
		{SiteID: siteID, Method: "*", MatchType: "regex", Pattern: `(?i)/(logout|signout|sign[-_]?out|log[-_]?out)(/|$|\?)`, Description: "禁止退出共享账号登录态", Enabled: true},
		{SiteID: siteID, Method: "*", MatchType: "regex", Pattern: `(?i)/(password|change[-_]?password|reset[-_]?password|security/mfa)(/|$)`, Description: "禁止修改共享账号密码或安全设置", Enabled: true},
		{SiteID: siteID, Method: "*", MatchType: "regex", Pattern: `(?i)/(billing|subscription|delete[-_]?account)(/|$)`, Description: "禁止访问账单或注销账号", Enabled: true},
	}
}

func WriteBlockedResponse(w http.ResponseWriter, r *http.Request, rule *model.BlockRule) {
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "application/json") || strings.EqualFold(r.Header.Get("X-Requested-With"), "XMLHttpRequest") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"blocked by dukou security policy","rule":"` + escapeJSONStr(rule.Description) + `"}`))
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	desc := rule.Description
	if desc == "" {
		desc = rule.Pattern
	}
	html := `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>渡口安全拦截 (403)</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 32px 36px; max-width: 480px; box-shadow: 0 20px 50px rgba(0,0,0,0.4); }
  .badge { display: inline-block; background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid rgba(239,68,68,0.35); border-radius: 999px; padding: 4px 12px; font-size: 12px; font-weight: 600; margin-bottom: 14px; }
  h1 { margin: 0 0 10px; font-size: 20px; color: #f8fafc; }
  p { margin: 0 0 18px; color: #94a3b8; line-height: 1.6; font-size: 14px; }
  code { background: #0f172a; color: #38bdf8; padding: 2px 6px; border-radius: 6px; font-size: 13px; }
  a { display: inline-block; background: #3b82f6; color: #fff; text-decoration: none; padding: 8px 16px; border-radius: 8px; font-size: 14px; }
  a:hover { background: #2563eb; }
</style>
</head>
<body>
  <div class="card">
    <div class="badge">渡口 · 敏感操作已拦截</div>
    <h1>当前路径受安全策略保护</h1>
    <p>为防止共享账号被登出或修改关键配置，渡口网关已拦截本次请求：</p>
    <p>原因：<code>` + escapeHTML(desc) + `</code></p>
    <a href="javascript:history.back()">返回上一页</a>
  </div>
</body>
</html>`
	_, _ = w.Write([]byte(html))
}

func escapeJSONStr(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func escapeHTML(s string) string {
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&#39;",
	)
	return replacer.Replace(s)
}
