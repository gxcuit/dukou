package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"dukou/internal/credential"
	"dukou/internal/model"
)

const maxRewriteBodyBytes = 10 << 20 // 10 MB cap to avoid OOM on large downloads

// RewriteResponse processes upstream responses:
// 1. Captures upstream Set-Cookie into the server-side credential jar and strips Set-Cookie from client response.
// 2. Rewrites 3xx Location headers and CSP/CORS headers to the Dukou proxy domain.
// 3. Rewrites absolute target URLs in HTML/JS/CSS/JSON bodies and injects optional CSS/JS into HTML.
func RewriteResponse(resp *http.Response, site *model.Site, targetURL *url.URL, proxyScheme, proxyHost string, credMgr *credential.Manager) error {
	// 1. Capture & strip Set-Cookie (critical credential isolation)
	upstreamCookies := resp.Cookies()
	if len(upstreamCookies) > 0 && resp.StatusCode < 400 {
		_ = credMgr.MergeUpstreamCookies(site.ID, upstreamCookies)
	}
	resp.Header.Del("Set-Cookie")

	// 2. Rewrite 3xx Location header
	if loc := resp.Header.Get("Location"); loc != "" {
		resp.Header.Set("Location", rewriteLocation(loc, targetURL, proxyScheme, proxyHost))
	}

	// 3. Relax security headers that break reverse-proxied origins
	resp.Header.Del("Strict-Transport-Security")
	resp.Header.Del("X-Frame-Options")
	resp.Header.Del("Content-Security-Policy-Report-Only")
	resp.Header.Del("Cross-Origin-Opener-Policy")
	resp.Header.Del("Cross-Origin-Embedder-Policy")

	proxyOrigin := proxyScheme + "://" + proxyHost
	targetOrigin := targetURL.Scheme + "://" + targetURL.Host

	if csp := resp.Header.Get("Content-Security-Policy"); csp != "" {
		csp = strings.ReplaceAll(csp, targetOrigin, proxyOrigin)
		csp = strings.ReplaceAll(csp, targetURL.Host, proxyHost)
		resp.Header.Set("Content-Security-Policy", csp)
	}

	if acao := resp.Header.Get("Access-Control-Allow-Origin"); acao != "" && strings.EqualFold(acao, targetOrigin) {
		resp.Header.Set("Access-Control-Allow-Origin", proxyOrigin)
	}

	// 4. Rewrite text response bodies (skip SSE, binary, and oversized responses)
	if !site.RewriteBody && site.InjectCSS == "" && site.InjectJS == "" {
		return nil
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") || !isRewritableContentType(ct) {
		return nil
	}
	if resp.ContentLength > maxRewriteBodyBytes {
		return nil
	}

	encoding := strings.ToLower(resp.Header.Get("Content-Encoding"))
	if encoding != "" && encoding != "gzip" && encoding != "identity" {
		// Unknown compression (e.g. br/zstd); leave body untouched rather than corrupting it.
		return nil
	}

	rawBody, err := readLimitedBody(resp.Body, maxRewriteBodyBytes)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()

	if encoding == "gzip" && len(rawBody) > 0 {
		gr, err := gzip.NewReader(bytes.NewReader(rawBody))
		if err != nil {
			// Restore original body if gzip header is malformed
			resp.Body = io.NopCloser(bytes.NewReader(rawBody))
			return nil
		}
		decompressed, err := io.ReadAll(io.LimitReader(gr, maxRewriteBodyBytes))
		_ = gr.Close()
		if err != nil {
			resp.Body = io.NopCloser(bytes.NewReader(rawBody))
			return nil
		}
		rawBody = decompressed
		resp.Header.Del("Content-Encoding")
	}

	bodyStr := string(rawBody)

	if site.RewriteBody {
		proxyWS := "ws"
		if proxyScheme == "https" {
			proxyWS = "wss"
		}
		replacer := strings.NewReplacer(
			"https://"+targetURL.Host, proxyOrigin,
			"http://"+targetURL.Host, proxyOrigin,
			"wss://"+targetURL.Host, proxyWS+"://"+proxyHost,
			"ws://"+targetURL.Host, proxyWS+"://"+proxyHost,
			"//"+targetURL.Host, "//"+proxyHost,
		)
		if strings.Contains(ct, "text/html") {
			bodyStr = rewriteHTMLPreservingRSC(bodyStr, replacer)
		} else {
			bodyStr = replacer.Replace(bodyStr)
		}
	}

	if strings.Contains(ct, "text/html") {
		if site.InjectJS != "" {
			// Inject JS right after <head> so localStorage placeholders / hooks run before SPA bundles.
			tag := "<script data-dukou=\"1\">" + site.InjectJS + "</script>"
			bodyStr = injectAfterHeadOpen(bodyStr, tag)
		}
		if site.InjectCSS != "" {
			tag := "<style data-dukou=\"1\">" + site.InjectCSS + "</style>"
			bodyStr = injectBeforeTag(bodyStr, "</head>", tag)
		}
	}

	modified := []byte(bodyStr)
	resp.Body = io.NopCloser(bytes.NewReader(modified))
	resp.ContentLength = int64(len(modified))
	resp.Header.Set("Content-Length", strconv.Itoa(len(modified)))
	return nil
}

func rewriteLocation(loc string, targetURL *url.URL, proxyScheme, proxyHost string) string {
	u, err := url.Parse(loc)
	if err != nil || u.Host == "" {
		return loc
	}
	if strings.EqualFold(u.Host, targetURL.Host) {
		u.Scheme = proxyScheme
		u.Host = proxyHost
		return u.String()
	}
	return loc
}

func isRewritableContentType(ct string) bool {
	return strings.Contains(ct, "text/html") ||
		strings.Contains(ct, "application/javascript") ||
		strings.Contains(ct, "text/javascript") ||
		strings.Contains(ct, "text/css") ||
		strings.Contains(ct, "application/json")
}

func readLimitedBody(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, limit))
}

func injectBeforeTag(html, closingTag, snippet string) string {
	lower := strings.ToLower(html)
	idx := strings.LastIndex(lower, strings.ToLower(closingTag))
	if idx == -1 {
		return html + snippet
	}
	return html[:idx] + snippet + html[idx:]
}

func injectAfterHeadOpen(html, snippet string) string {
	lower := strings.ToLower(html)
	idx := strings.Index(lower, "<head")
	if idx == -1 {
		return snippet + html
	}
	closeIdx := strings.IndexByte(lower[idx:], '>')
	if closeIdx == -1 {
		return snippet + html
	}
	insertAt := idx + closeIdx + 1
	return html[:insertAt] + snippet + html[insertAt:]
}

// rewriteHTMLPreservingRSC rewrites URLs in HTML while skipping <script> blocks that contain
// Next.js React Server Component Flight payloads (__next_f.push). Flight streams use strict
// hex byte-length framing (e.g. "47:T6e2,..."), so changing URL lengths inside them corrupts
// hydration and causes "Uncaught Error: Connection closed.".
func rewriteHTMLPreservingRSC(html string, replacer *strings.Replacer) string {
	if !strings.Contains(html, "__next_f") {
		return replacer.Replace(html)
	}

	var b strings.Builder
	b.Grow(len(html) + 256)
	lower := strings.ToLower(html)
	pos := 0

	for pos < len(html) {
		scriptStart := strings.Index(lower[pos:], "<script")
		if scriptStart == -1 {
			b.WriteString(replacer.Replace(html[pos:]))
			break
		}
		scriptStart += pos

		// Rewrite everything before <script
		b.WriteString(replacer.Replace(html[pos:scriptStart]))

		scriptEnd := strings.Index(lower[scriptStart:], "</script>")
		if scriptEnd == -1 {
			// Unclosed script tag; leave untouched if it contains __next_f
			tail := html[scriptStart:]
			if strings.Contains(tail, "__next_f") {
				b.WriteString(tail)
			} else {
				b.WriteString(replacer.Replace(tail))
			}
			break
		}
		scriptEnd += scriptStart + len("</script>")

		segment := html[scriptStart:scriptEnd]
		if strings.Contains(segment, "__next_f") {
			b.WriteString(segment)
		} else {
			b.WriteString(replacer.Replace(segment))
		}
		pos = scriptEnd
	}

	return b.String()
}
