package main

// HTTP hardening checks for web servers. These are ordinary GET requests for
// the response headers; the body is never downloaded. No payloads, logins or
// exploits are used.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const userAgent = "pqscan/1.0 (post-quantum readiness check)"

// WebInfo is the result of one HTTP header check.
type WebInfo struct {
	URL      string `json:"url"`
	FinalURL string `json:"final_url,omitempty"`
	Status   int    `json:"status,omitempty"`

	HSTS                  bool `json:"hsts"`
	HSTSMaxAge            int  `json:"hsts_max_age,omitempty"`
	HSTSIncludeSubdomains bool `json:"hsts_include_subdomains,omitempty"`
	HSTSPreload           bool `json:"hsts_preload,omitempty"`

	CSP                 bool `json:"csp"`
	XContentTypeOptions bool `json:"x_content_type_options"`
	XFrameOptions       bool `json:"x_frame_options"`
	ReferrerPolicy      bool `json:"referrer_policy"`
	PermissionsPolicy   bool `json:"permissions_policy"`

	HTTPSRedirect        bool   `json:"https_redirect"`
	HTTPSRedirectChecked bool   `json:"https_redirect_checked"`
	HTTPSRedirectError   string `json:"https_redirect_error,omitempty"`

	Server          string   `json:"server,omitempty"`
	PoweredBy       string   `json:"powered_by,omitempty"`
	Missing         []string `json:"missing_headers,omitempty"`
	InsecureCookies []string `json:"insecure_cookies,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// httpClient builds a client with pqscan's address policy. insecure is used
// for the scanned web server, whose certificate is judged separately; policy
// fetches such as MTA-STS keep full verification.
func (s *Scanner) httpClient(serverName string, insecure, follow bool) *http.Client {
	t := s.timeout()
	d := s.dialer()
	d.Timeout = t
	tr := &http.Transport{
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   t,
		ResponseHeaderTimeout: t,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
	}
	if insecure {
		tr.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10,
			CipherSuites:       allCipherSuites(),
		}
		if _, err := netip.ParseAddr(serverName); err != nil {
			tr.TLSClientConfig.ServerName = serverName
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   t + 2*time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !follow || len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func webURL(host string, port int, scheme string) string {
	if scheme == "https" && port == 443 || scheme == "http" && port == 80 {
		return scheme + "://" + host + "/"
	}
	return fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(host, fmt.Sprint(port)))
}

// checkWeb fetches a page's response headers and evaluates the usual browser
// hardening headers, HTTPS redirection and cookie flags.
func (s *Scanner) checkWeb(ctx context.Context, host string, port int) *WebInfo {
	info := &WebInfo{URL: webURL(host, port, "https")}
	client := s.httpClient(host, true, true)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.URL, nil)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	// Headers are all that is needed; do not download the body.
	resp.Body.Close()
	info.Status = resp.StatusCode
	info.FinalURL = resp.Request.URL.String()
	h := resp.Header

	if v := h.Get("Strict-Transport-Security"); v != "" {
		info.HSTS = true
		info.HSTSMaxAge = parseHSTSMaxAge(v)
		lower := strings.ToLower(v)
		info.HSTSIncludeSubdomains = strings.Contains(lower, "includesubdomains")
		info.HSTSPreload = strings.Contains(lower, "preload")
	}
	info.CSP = h.Get("Content-Security-Policy") != ""
	info.XContentTypeOptions = strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff")
	info.XFrameOptions = h.Get("X-Frame-Options") != ""
	info.ReferrerPolicy = h.Get("Referrer-Policy") != ""
	info.PermissionsPolicy = h.Get("Permissions-Policy") != "" || h.Get("Feature-Policy") != ""
	info.Server = h.Get("Server")
	info.PoweredBy = h.Get("X-Powered-By")

	if !info.CSP {
		info.Missing = append(info.Missing, "Content-Security-Policy")
	}
	if !info.XContentTypeOptions {
		info.Missing = append(info.Missing, "X-Content-Type-Options")
	}
	if !info.XFrameOptions && !(info.CSP && strings.Contains(strings.ToLower(h.Get("Content-Security-Policy")), "frame-ancestors")) {
		info.Missing = append(info.Missing, "X-Frame-Options")
	}
	if !info.ReferrerPolicy {
		info.Missing = append(info.Missing, "Referrer-Policy")
	}
	if !info.PermissionsPolicy {
		info.Missing = append(info.Missing, "Permissions-Policy")
	}

	// Only cookies set by the page itself are inspected. This is a sample,
	// not a crawl of the whole site.
	for _, c := range resp.Cookies() {
		if !c.Secure {
			info.InsecureCookies = append(info.InsecureCookies, c.Name)
		}
	}

	if port == 443 {
		info.HTTPSRedirectChecked = true
		redirect, err := s.checkHTTPSRedirect(ctx, host)
		if err != nil {
			info.HTTPSRedirectError = err.Error()
		} else {
			info.HTTPSRedirect = redirect
		}
	}
	return info
}

func parseHSTSMaxAge(v string) int {
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "max-age") {
			var n int
			fmt.Sscanf(strings.TrimSpace(val), "%d", &n)
			return n
		}
	}
	return 0
}

// checkHTTPSRedirect asks plain HTTP on port 80 whether it redirects to HTTPS.
func (s *Scanner) checkHTTPSRedirect(ctx context.Context, host string) (bool, error) {
	client := s.httpClient(host, true, false)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return false, nil
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(resp.Header.Get("Location"))), "https://"), nil
}

func webFindings(w *WebInfo) []Finding {
	if w == nil {
		return nil
	}
	var out []Finding
	add := func(level, format string, args ...any) {
		out = append(out, Finding{level, fmt.Sprintf(format, args...)})
	}
	if w.Error != "" {
		add(LevelInfo, "The web page could not be fetched, so browser hardening headers were not checked: %s.", w.Error)
		return out
	}

	switch {
	case !w.HSTS:
		add(LevelWarn, "No Strict-Transport-Security header. Browsers will accept a downgrade to plain HTTP on later visits.")
	case w.HSTSMaxAge < 15552000:
		add(LevelWarn, "HSTS max-age is %d seconds, below the recommended six months.", w.HSTSMaxAge)
	default:
		add(LevelGood, "HSTS asks browsers to use HTTPS for %d seconds.", w.HSTSMaxAge)
	}
	if w.HTTPSRedirectChecked {
		switch {
		case w.HTTPSRedirectError != "":
			add(LevelInfo, "Plain HTTP on port 80 could not be checked: %s.", w.HTTPSRedirectError)
		case w.HTTPSRedirect:
			add(LevelGood, "Plain HTTP on port 80 redirects to HTTPS.")
		default:
			add(LevelWarn, "Plain HTTP on port 80 does not redirect to HTTPS.")
		}
	}
	if len(w.InsecureCookies) > 0 {
		add(LevelWarn, "Cookies set without the Secure flag: %s.", strings.Join(w.InsecureCookies, ", "))
	}
	if len(w.Missing) > 0 {
		add(LevelInfo, "Missing browser hardening headers: %s.", strings.Join(w.Missing, ", "))
	}
	if w.Server != "" && strings.ContainsAny(w.Server, "0123456789") {
		add(LevelInfo, "Server header exposes a version: %s.", w.Server)
	}
	if w.PoweredBy != "" {
		add(LevelInfo, "X-Powered-By exposes the platform: %s.", w.PoweredBy)
	}
	return out
}
