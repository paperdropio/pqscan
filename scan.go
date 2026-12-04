package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Verdicts, also used as CSS class names by the web UI.
const (
	VerdictReady       = "ready"       // accepts post-quantum key exchange
	VerdictUpgradeable = "upgradeable" // TLS 1.3, but classical key exchange only
	VerdictLegacy      = "legacy"      // TLS 1.2 or older, or no TLS at all
	VerdictUnreachable = "unreachable" // could not connect or complete a handshake
)

// Finding levels, also used as CSS class names by the web UI.
const (
	LevelGood = "good"
	LevelInfo = "info"
	LevelWarn = "warn"
	LevelBad  = "bad"
)

const (
	maxMXHosts     = 3
	maxCertNames   = 10
	expirySoonDays = 21
	followUpLimit  = 3 // concurrent follow-up connections per server
	ehloName       = "pqscan.invalid"
)

var (
	// Post-quantum groups, each tested on its own.
	pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

	classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

	// What the first connection offers: the post-quantum group browsers
	// send first, then the classical ones, as a current browser would.
	browserGroups = append([]tls.CurveID{tls.X25519MLKEM768}, classicalGroups...)
)

// Report is the result of scanning one domain.
type Report struct {
	Domain  string   `json:"domain"`
	Summary string   `json:"summary"`
	Results []Result `json:"results"`
	Caveats []string `json:"caveats"`

	// RSA summarises where RSA is used and how exposed it is.
	RSA *RSAExposure `json:"rsa,omitempty"`

	// Email and DNS are domain-wide checks that are not tied to one server.
	Email *EmailInfo `json:"email,omitempty"`
	DNS   *DNSInfo   `json:"dns,omitempty"`

	// Findings are domain-level observations, separate from per-server ones.
	Findings []Finding `json:"findings,omitempty"`

	// Risk is critical, high, medium, low or none, derived from the
	// recommendations. Recommendations are ordered most urgent first.
	Risk            string           `json:"risk"`
	Recommendations []Recommendation `json:"recommendations,omitempty"`

	// ClosedPorts lists requested extra ports that did not accept a connection.
	ClosedPorts []int `json:"closed_ports,omitempty"`

	ScannedAt  time.Time `json:"scanned_at"`
	DurationMS int64     `json:"duration_ms"`
}

// Result describes one host:port that was probed.
type Result struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Service     string `json:"service"`
	IP          string `json:"ip,omitempty"`
	Verdict     string `json:"verdict"`
	Reachable   bool   `json:"reachable"`
	Error       string `json:"error,omitempty"`
	TLSVersion  string `json:"tls_version,omitempty"` // best version negotiated
	CipherSuite string `json:"cipher_suite,omitempty"`
	ALPN        string `json:"alpn,omitempty"`
	HandshakeMS int64  `json:"handshake_ms,omitempty"`

	// TLSVersions lists every protocol version the server accepted, newest first.
	TLSVersions []string `json:"tls_versions,omitempty"`

	// NegotiatedGroup is the key exchange the server chose when offered
	// post-quantum and classical groups together.
	NegotiatedGroup string `json:"negotiated_group,omitempty"`

	PQKex       bool     `json:"pq_key_exchange"`     // accepts at least one post-quantum group
	PQPreferred bool     `json:"pq_preferred"`        // and chose one when offered both kinds
	PQGroup     string   `json:"pq_group,omitempty"`  // the one it chose, or the first it accepts
	PQGroups    []string `json:"pq_groups,omitempty"` // every post-quantum group it accepted

	// Every handshake made to reach the verdict: one per key exchange group
	// and one per TLS version, each offering only that one thing.
	GroupTests   []Attempt `json:"group_tests,omitempty"`
	VersionTests []Attempt `json:"version_tests,omitempty"`

	Cert     *CertInfo `json:"certificate,omitempty"`
	SSH      *SSHInfo  `json:"ssh,omitempty"` // set for SSH servers, which have no TLS details
	Web      *WebInfo  `json:"web,omitempty"` // HTTP hardening headers for web servers
	Findings []Finding `json:"findings,omitempty"`
	Advice   string    `json:"advice"`
}

// Finding is one observation about a server.
type Finding struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// Attempt records one test handshake: what was offered and what happened.
type Attempt struct {
	Offered  string `json:"offered"` // a key exchange group or TLS version
	Accepted bool   `json:"accepted"`
	Detail   string `json:"detail,omitempty"` // what was negotiated, or why it failed
}

// ChainCert describes one certificate in the chain the server sent.
type ChainCert struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	KeyAlgorithm string    `json:"key_algorithm"`
	SigAlgorithm string    `json:"signature_algorithm"`
	NotAfter     time.Time `json:"not_after"`
}

// CertInfo summarises the leaf certificate a server presented.
type CertInfo struct {
	Subject      string      `json:"subject"`
	Names        []string    `json:"names,omitempty"` // DNS names, at most maxCertNames
	NameCount    int         `json:"name_count"`
	KeyAlgorithm string      `json:"key_algorithm"`
	SigAlgorithm string      `json:"signature_algorithm"`
	Issuer       string      `json:"issuer"`
	NotBefore    time.Time   `json:"not_before"`
	NotAfter     time.Time   `json:"not_after"`
	DaysLeft     int         `json:"days_left"`
	ChainLength  int         `json:"chain_length"`
	Trusted      bool        `json:"trusted"` // valid for the host and chains to a system root
	TrustError   string      `json:"trust_error,omitempty"`
	Serial       string      `json:"serial,omitempty"`
	SHA256       string      `json:"sha256_fingerprint,omitempty"`
	Chain        []ChainCert `json:"chain,omitempty"` // as sent by the server, leaf first

	rsaBits int
}

// Scanner probes a domain's public web and mail servers.
type Scanner struct {
	Timeout      time.Duration // per connection
	AllowPrivate bool          // permit private, loopback and other non-public addresses
	Ports        []int         // extra ports to check on the domain itself
	DNSAddr      string        // optional resolver host:port for CAA/TLSA/DS queries
	Log          func(string)  // optional progress log (-v); see NewProgressLog
	Progress     *Progress     // optional status line: what is running and what is left
}

func NewScanner() *Scanner {
	return &Scanner{Timeout: 8 * time.Second}
}

func (s *Scanner) timeout() time.Duration {
	if s.Timeout <= 0 {
		return 8 * time.Second
	}
	return s.Timeout
}

type target struct {
	Host     string
	Port     int
	Service  string
	startTLS bool   // ask the server to switch to TLS before the handshake
	proto    string // STARTTLS dialect (smtp, imap, pop3, ftp), or "ssh"
	alpn     bool   // a web port: offer h2 and http/1.1
}

// NormalizeDomain turns user input such as "https://Example.com/path" into a
// bare lower-case host name. It rejects IP addresses, single labels and
// anything that is not a plain ASCII DNS name.
func NormalizeDomain(in string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(in))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if strings.Contains(d, "@") {
		return "", errors.New("invalid domain name")
	}
	if h, _, err := net.SplitHostPort(d); err == nil {
		d = h
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 {
		return "", errors.New("invalid domain name")
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", errors.New("enter a domain name, not an IP address")
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", errors.New("invalid domain name")
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", errors.New("invalid domain name")
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("invalid domain name")
			}
		}
	}
	return d, nil
}

// Scan checks the domain's web hosts on port 443 and its mail exchangers on
// port 25.
func (s *Scanner) Scan(ctx context.Context, input string) (*Report, error) {
	domain, err := NormalizeDomain(input)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	s.logf("%s: looking up web hosts (A/AAAA) and mail servers (MX)", domain)
	s.Progress.Stage("Looking up "+domain, 0, "")
	targets := s.targets(ctx, domain)
	for _, t := range targets {
		s.logf("%s: will check %s port %d (%s)", domain, t.Host, t.Port, t.Service)
	}
	var closed []int
	if len(s.Ports) > 0 {
		var open []target
		open, closed = s.portTargets(ctx, domain, targets)
		targets = append(targets, open...)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%s has no address or mail records", domain)
	}
	results := make([]Result, len(targets))
	var wg sync.WaitGroup
	s.Progress.Stage(domain+": testing servers", len(targets), "servers")
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
			s.Progress.Begin(name)
			defer s.Progress.End(name)
			results[i] = s.probe(ctx, t)
		}()
	}
	wg.Wait()

	// Web hardening and domain-wide checks run alongside each other. Neither
	// changes a server's post-quantum verdict, but both feed the client report.
	// Email policy belongs to the organization, so www.example.com is checked
	// as example.com.
	emailDomain := organizationalDomain(domain)
	var (
		email *EmailInfo
		dnsI  *DNSInfo
	)
	s.logf("%s: checking SPF, DMARC, DKIM, MTA-STS, DANE, DNSSEC and CAA", emailDomain)
	webChecks := 0
	for i := range targets {
		if targets[i].alpn && results[i].Reachable {
			webChecks++
		}
	}
	s.Progress.Stage(domain+": email, DNS and web headers", 1+webChecks, "checks")
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.Progress.Begin("DNS records")
		defer s.Progress.End("DNS records")
		email, dnsI = s.checkDomain(ctx, emailDomain)
	}()
	for i := range targets {
		if !targets[i].alpn || !results[i].Reachable {
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s.logf("%s:%d: fetching the home page to check security headers, HTTPS redirect and cookies", targets[i].Host, targets[i].Port)
			s.Progress.Begin("web headers of " + targets[i].Host)
			results[i].Web = s.checkWeb(ctx, targets[i].Host, targets[i].Port)
			s.Progress.End("web headers of " + targets[i].Host)
			results[i].Findings = append(results[i].Findings, webFindings(results[i].Web)...)
		}(i)
	}
	wg.Wait()

	rep := &Report{
		Domain:      domain,
		Summary:     summarize(results),
		Results:     results,
		Caveats:     caveats(),
		Email:       email,
		DNS:         dnsI,
		ClosedPorts: closed,
		ScannedAt:   start.UTC().Truncate(time.Second),
		DurationMS:  time.Since(start).Milliseconds(),
	}
	if email != nil {
		rep.Findings = append(rep.Findings, email.Findings...)
	}
	if dnsI != nil {
		rep.Findings = append(rep.Findings, dnsI.Findings...)
	}
	rep.RSA = rsaExposure(results)
	rep.Recommendations = domainRecommendations(rep)
	rep.Risk = riskLevel(rep.Recommendations)
	return rep, nil
}

// organizationalDomain strips a leading www. when that still leaves at least
// two labels. It is a heuristic: pqscan does not bundle a public suffix list,
// so unusual suffixes may be treated as part of the organization.
func organizationalDomain(domain string) string {
	if strings.HasPrefix(domain, "www.") && strings.Count(domain, ".") >= 2 {
		return domain[4:]
	}
	return domain
}

// targets works out what to probe: the domain and its www host if they
// resolve, plus the most preferred mail exchangers.
func (s *Scanner) targets(ctx context.Context, domain string) []target {
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	resolves := func(host string) bool {
		addrs, err := net.DefaultResolver.LookupHost(ctx, host)
		return err == nil && len(addrs) > 0
	}

	var out []target
	if resolves(domain) {
		out = append(out, target{Host: domain, Port: 443, Service: "web (HTTPS)", alpn: true})
	}
	if base := organizationalDomain(domain); base != domain && resolves(base) {
		out = append(out, target{Host: base, Port: 443, Service: "web (HTTPS)", alpn: true})
	}
	if !strings.HasPrefix(domain, "www.") && resolves("www."+domain) {
		out = append(out, target{Host: "www." + domain, Port: 443, Service: "web (HTTPS)", alpn: true})
	}

	// LookupMX can return usable records together with an error.
	mxs, _ := net.DefaultResolver.LookupMX(ctx, organizationalDomain(domain))
	seen := map[string]bool{}
	for _, mx := range mxs {
		host := strings.ToLower(strings.TrimSuffix(mx.Host, "."))
		if host == "" || seen[host] { // "" is a null MX: the domain accepts no mail
			continue
		}
		seen[host] = true
		out = append(out, target{Host: host, Port: 25, Service: "mail (SMTP STARTTLS)", startTLS: true, proto: "smtp"})
		if len(seen) == maxMXHosts {
			break
		}
	}
	return out
}

// probe examines one server. The first connection offers what a current
// browser offers, which shows what the server chooses by default. Follow-up
// connections then offer one thing at a time: each post-quantum group the
// server did not choose, and each TLS version older than the one negotiated.
func (s *Scanner) probe(ctx context.Context, t target) Result {
	if t.proto == "ssh" {
		return s.probeSSH(ctx, t)
	}
	r := Result{Host: t.Host, Port: t.Port, Service: t.Service}
	suites := allCipherSuites()

	first := func(groups []tls.CurveID) *tls.Config {
		cfg := &tls.Config{
			MinVersion:       tls.VersionTLS10,
			CipherSuites:     suites, // include obsolete suites so old servers still answer
			CurvePreferences: groups,
		}
		if t.alpn {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		}
		return cfg
	}
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	how := "TLS"
	if t.startTLS {
		how = strings.ToUpper(t.proto) + " STARTTLS"
	}
	s.logf("%s: connecting (%s), offering X25519MLKEM768 and classical groups like a current browser", addr, how)
	var fallback string
	hs, err := s.handshake(ctx, t, first(browserGroups))
	if err != nil {
		var ce *connectError
		if errors.As(err, &ce) {
			s.logf("%s: cannot connect: %s", addr, reason(ce.err))
			return r.failed(t, ce.err)
		}
		// Some servers and middleboxes fail on the larger post-quantum
		// ClientHello, so try again with classical groups only.
		fallback = reason(err)
		s.logf("%s: handshake with a post-quantum offer failed (%s); retrying with classical groups only", addr, fallback)
		hs, err = s.handshake(ctx, t, first(classicalGroups))
		if err != nil {
			if errors.As(err, &ce) {
				err = ce.err
			}
			s.logf("%s: classical handshake failed too: %s", addr, reason(err))
			return r.failed(t, err)
		}
	}
	cs := hs.cs
	s.logf("%s: %s with %s, group %s, %s (handshake %d ms, %s)", addr, tls.VersionName(cs.Version),
		tls.CipherSuiteName(cs.CipherSuite), groupName(cs.CurveID), certSummary(cs), hs.took.Milliseconds(), hs.ip)

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		sem      = make(chan struct{}, followUpLimit)
		accepted = map[tls.CurveID]bool{}
		versions = map[uint16]bool{cs.Version: true}
		groupRes = map[tls.CurveID]Attempt{}
		verRes   = map[uint16]Attempt{}
	)
	// try offers one thing and records the outcome under key.
	try := func(label string, cfg *tls.Config, done func(ok bool, a Attempt)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			a := Attempt{Offered: label}
			hs, err := s.handshake(ctx, t, cfg)
			if err == nil {
				a.Accepted = true
				a.Detail = tls.VersionName(hs.cs.Version) + ", " + tls.CipherSuiteName(hs.cs.CipherSuite)
				if hs.cs.CurveID != 0 {
					a.Detail += ", " + groupName(hs.cs.CurveID)
				}
				s.logf("%s: offered only %s: accepted (%s)", addr, label, a.Detail)
			} else {
				a.Detail = reason(err)
				s.logf("%s: offered only %s: not accepted (%s)", addr, label, a.Detail)
			}
			mu.Lock()
			done(a.Accepted, a)
			mu.Unlock()
		}()
	}
	if isPQ(cs.CurveID) {
		accepted[cs.CurveID] = true
	}
	for _, g := range append(append([]tls.CurveID(nil), pqGroups...), classicalGroups...) {
		if g == cs.CurveID {
			groupRes[g] = Attempt{Offered: groupName(g), Accepted: true, Detail: "chosen in the first handshake"}
			continue
		}
		if isPQ(g) && cs.Version != tls.VersionTLS13 {
			groupRes[g] = Attempt{Offered: groupName(g), Detail: "not tried: needs TLS 1.3, which the server did not choose"}
			continue
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: suites, CurvePreferences: []tls.CurveID{g}}
		if isPQ(g) { // post-quantum groups exist only in TLS 1.3
			cfg = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g}}
		}
		try(groupName(g), cfg, func(ok bool, a Attempt) {
			groupRes[g] = a
			if ok && isPQ(g) {
				accepted[g] = true
			}
		})
	}
	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
		switch {
		case v == cs.Version:
			verRes[v] = Attempt{Offered: tls.VersionName(v), Accepted: true,
				Detail: "chosen in the first handshake, " + tls.CipherSuiteName(cs.CipherSuite)}
		case v > cs.Version:
			verRes[v] = Attempt{Offered: tls.VersionName(v), Detail: "offered in the first handshake, but the server chose " + tls.VersionName(cs.Version)}
		default:
			try(tls.VersionName(v), &tls.Config{MinVersion: v, MaxVersion: v, CipherSuites: suites, CurvePreferences: classicalGroups},
				func(ok bool, a Attempt) {
					verRes[v] = a
					if ok {
						versions[v] = true
					}
				})
		}
	}
	wg.Wait()
	for _, g := range append(append([]tls.CurveID(nil), pqGroups...), classicalGroups...) {
		r.GroupTests = append(r.GroupTests, groupRes[g])
	}
	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
		r.VersionTests = append(r.VersionTests, verRes[v])
	}

	r.Reachable = true
	r.IP = hs.ip
	r.HandshakeMS = hs.took.Milliseconds()
	r.TLSVersion = tls.VersionName(cs.Version)
	r.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	r.ALPN = cs.NegotiatedProtocol
	r.NegotiatedGroup = groupName(cs.CurveID)
	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
		if versions[v] {
			r.TLSVersions = append(r.TLSVersions, tls.VersionName(v))
		}
	}
	for _, g := range pqGroups {
		if accepted[g] {
			r.PQGroups = append(r.PQGroups, groupName(g))
		}
	}
	if len(r.PQGroups) > 0 {
		r.PQKex = true
		r.PQGroup = r.PQGroups[0]
		if isPQ(cs.CurveID) {
			r.PQPreferred = true
			r.PQGroup = r.NegotiatedGroup
		}
	}
	if len(cs.PeerCertificates) > 0 {
		r.Cert = certInfo(cs.PeerCertificates, t.Host, time.Now())
	}

	switch {
	case r.PQKex:
		r.Verdict = VerdictReady
		r.Advice = "Accepts post-quantum key exchange (" + strings.Join(r.PQGroups, ", ") + "). Connections from clients that also support it are protected against being recorded now and decrypted by a future quantum computer."
	case cs.Version == tls.VersionTLS13:
		r.Verdict = VerdictUpgradeable
		r.Advice = "Uses TLS 1.3 but accepted no post-quantum group. Enable X25519MLKEM768 in the server, load balancer or CDN settings. Older TLS libraries need an update first (OpenSSL gained it in 3.5)."
	default:
		r.Verdict = VerdictLegacy
		r.Advice = "Negotiated " + r.TLSVersion + " at best. Post-quantum key exchange requires TLS 1.3, so the server software or its TLS configuration has to be upgraded first."
	}
	r.Findings = findings(&r, t, cs)
	if fallback != "" {
		r.Findings = append(r.Findings, Finding{LevelWarn, "The first handshake, offering post-quantum and classical groups as a browser does, failed (" +
			fallback + "). It worked when only classical groups were offered, so some clients may fail to connect: check for a firewall or load balancer that drops larger ClientHello messages."})
	}
	s.logf("%s: verdict %s", addr, r.Verdict)
	return r
}

// certSummary describes the leaf certificate for the progress log.
func certSummary(cs tls.ConnectionState) string {
	if len(cs.PeerCertificates) == 0 {
		return "no certificate"
	}
	key, _ := keyDescription(cs.PeerCertificates[0])
	return "certificate " + key
}

// findings turns the collected facts into a list of observations, most
// important first within each topic.
func findings(r *Result, t target, cs tls.ConnectionState) []Finding {
	var out []Finding
	add := func(level, format string, args ...any) {
		out = append(out, Finding{level, fmt.Sprintf(format, args...)})
	}

	switch {
	case r.PQPreferred:
		add(LevelGood, "Chooses post-quantum key exchange (%s) when a client offers it alongside classical groups.", r.NegotiatedGroup)
	case r.PQKex:
		add(LevelWarn, "Accepts %s, but chose classical %s when offered both. Clients only get post-quantum protection if the server prefers it, so put the post-quantum group first in the server's group order.", strings.Join(r.PQGroups, ", "), r.NegotiatedGroup)
	case cs.Version == tls.VersionTLS13:
		add(LevelWarn, "No post-quantum key exchange. Traffic recorded today could be decrypted later by a quantum computer.")
	default:
		add(LevelBad, "No TLS 1.3, which post-quantum key exchange requires.")
	}
	if r.PQPreferred && len(r.PQGroups) > 1 {
		add(LevelInfo, "Accepts %d post-quantum groups: %s.", len(r.PQGroups), strings.Join(r.PQGroups, ", "))
	}

	var old []string
	for _, v := range r.TLSVersions {
		if v == "TLS 1.0" || v == "TLS 1.1" {
			old = append(old, v)
		}
	}
	if len(old) > 0 {
		add(LevelWarn, "Still accepts %s, formally deprecated in 2021 (RFC 8996).", strings.Join(old, " and "))
	}
	if cs.Version < tls.VersionTLS13 && cs.CurveID == 0 {
		add(LevelBad, "Used RSA key exchange, which has no forward secrecy: anyone who later obtains the server's private key can decrypt recorded traffic.")
	}

	if c := r.Cert; c != nil {
		switch {
		case c.DaysLeft < 0:
			add(LevelBad, "Certificate expired on %s.", c.NotAfter.Format("2006-01-02"))
		case c.DaysLeft <= expirySoonDays:
			add(LevelWarn, "Certificate expires in %d days (%s).", c.DaysLeft, c.NotAfter.Format("2006-01-02"))
		}
		switch {
		case c.Trusted:
			add(LevelGood, "Certificate is valid for %s and chains to a trusted root.", t.Host)
		case c.DaysLeft < 0:
			// already reported as expired
		case t.alpn:
			add(LevelBad, "Certificate would not pass validation (%s). Browsers will show a warning.", c.TrustError)
		case t.Port == 25:
			add(LevelWarn, "Certificate would not pass validation (%s). Mail servers that verify certificates, for example under MTA-STS, would refuse to deliver.", c.TrustError)
		default:
			add(LevelWarn, "Certificate would not pass validation (%s). Clients that verify certificates will refuse to connect.", c.TrustError)
		}
		if c.rsaBits > 0 && c.rsaBits < 2048 {
			add(LevelBad, "Certificate uses a %d-bit RSA key, which is too short to be secure today.", c.rsaBits)
		}
	}
	return out
}

func (r Result) failed(t target, err error) Result {
	switch {
	case errors.Is(err, errNoStartTLS):
		r.Verdict = VerdictLegacy
		r.Error = "The server does not offer STARTTLS, so traffic to it travels unencrypted."
		r.Advice = "Enable STARTTLS with TLS 1.3 on the server before post-quantum key exchange can be used."
	case errors.Is(err, errNotPublic):
		r.Verdict = VerdictUnreachable
		r.Error = "The host resolves to a private or reserved address, which this scanner does not connect to."
		r.Advice = "Only publicly reachable servers can be checked."
	default:
		r.Verdict = VerdictUnreachable
		r.Error = err.Error()
		r.Advice = "Could not complete a TLS connection, so nothing can be said about this server."
		if t.Port == 25 {
			r.Advice += " Many networks block outbound port 25, so this may reflect the scanner's network and not the mail server."
		}
	}
	return r
}

// connectError marks a failure before the TLS handshake started (TCP connect
// or the SMTP exchange), where retrying with other TLS settings is pointless.
type connectError struct{ err error }

func (e *connectError) Error() string { return e.err.Error() }
func (e *connectError) Unwrap() error { return e.err }

var (
	errNoStartTLS = errors.New("server does not offer STARTTLS")
	errNotPublic  = errors.New("refusing to connect to a non-public address")
)

type handshakeInfo struct {
	cs   tls.ConnectionState
	ip   string
	took time.Duration // TLS handshake only
}

func (s *Scanner) handshake(ctx context.Context, t target, cfg *tls.Config) (*handshakeInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()

	var d net.Dialer
	if !s.AllowPrivate {
		d.Control = publicOnly
	}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return nil, &connectError{err}
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if t.startTLS {
		if err := startTLS(conn, t.proto); err != nil {
			return nil, &connectError{err}
		}
	}

	// The handshake itself accepts any certificate, so that servers with
	// expired or private certificates can still be examined. certInfo
	// validates the certificate separately and reports the outcome.
	cfg.InsecureSkipVerify = true
	if _, err := netip.ParseAddr(t.Host); err != nil {
		cfg.ServerName = t.Host
	}
	tc := tls.Client(conn, cfg)
	start := time.Now()
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	info := &handshakeInfo{cs: tc.ConnectionState(), took: time.Since(start)}
	if ap, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
		info.ip = ap.Addr().Unmap().String()
	}
	return info, nil
}

// smtpStartTLS reads the greeting and asks the server to switch to TLS.
func smtpStartTLS(conn net.Conn) error {
	tp := textproto.NewConn(conn)
	if _, _, err := tp.ReadResponse(220); err != nil {
		return fmt.Errorf("SMTP greeting: %w", err)
	}
	if err := tp.PrintfLine("EHLO %s", ehloName); err != nil {
		return err
	}
	_, msg, err := tp.ReadResponse(250)
	if err != nil {
		return fmt.Errorf("SMTP EHLO: %w", err)
	}
	offered := false
	for _, line := range strings.Split(msg, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.EqualFold(f[0], "STARTTLS") {
			offered = true
		}
	}
	if !offered {
		return errNoStartTLS
	}
	if err := tp.PrintfLine("STARTTLS"); err != nil {
		return err
	}
	if _, _, err := tp.ReadResponse(220); err != nil {
		return fmt.Errorf("SMTP STARTTLS: %w", err)
	}
	return nil
}

// publicOnly is a net.Dialer Control hook. It runs on the address actually
// being connected to, after DNS resolution, so a name cannot be used to reach
// an internal address.
func publicOnly(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !isPublicAddr(ap.Addr()) {
		return errNotPublic
	}
	return nil
}

var reservedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8",       // "this network"
		"100.64.0.0/10",   // carrier-grade NAT
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // documentation
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation
		"203.0.113.0/24",  // documentation
		"240.0.0.0/4",     // reserved, includes broadcast
		"64:ff9b::/96",    // NAT64, embeds an IPv4 address
		"2002::/16",       // 6to4, embeds an IPv4 address
		"2001:db8::/32",   // documentation
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

func isPublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsMulticast() {
		return false
	}
	for _, p := range reservedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func isPQ(id tls.CurveID) bool { return slices.Contains(pqGroups, id) }

func groupName(id tls.CurveID) string {
	switch id {
	case 0:
		return "RSA (no key exchange group)"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	}
	return id.String()
}

func allCipherSuites() []uint16 {
	var ids []uint16
	for _, c := range tls.CipherSuites() {
		ids = append(ids, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		ids = append(ids, c.ID)
	}
	return ids
}

// certInfo describes the leaf of chain and checks whether it would be
// accepted for host at the given time.
func certInfo(chain []*x509.Certificate, host string, now time.Time) *CertInfo {
	c := chain[0]
	info := &CertInfo{
		Subject:      c.Subject.CommonName,
		NameCount:    len(c.DNSNames),
		KeyAlgorithm: c.PublicKeyAlgorithm.String(),
		SigAlgorithm: c.SignatureAlgorithm.String(),
		Issuer:       c.Issuer.CommonName,
		NotBefore:    c.NotBefore,
		NotAfter:     c.NotAfter,
		ChainLength:  len(chain),
	}
	info.Names = c.DNSNames[:min(len(c.DNSNames), maxCertNames)]
	if info.Subject == "" && len(c.DNSNames) > 0 {
		info.Subject = c.DNSNames[0]
	}
	if info.Issuer == "" && len(c.Issuer.Organization) > 0 {
		info.Issuer = c.Issuer.Organization[0]
	}
	if info.Issuer == "" {
		info.Issuer = c.Issuer.String()
	}
	info.KeyAlgorithm, info.rsaBits = keyDescription(c)
	info.Serial = c.SerialNumber.Text(16)
	sum := sha256.Sum256(c.Raw)
	info.SHA256 = hex.EncodeToString(sum[:])
	for _, cc := range chain {
		key, _ := keyDescription(cc)
		info.Chain = append(info.Chain, ChainCert{
			Subject:      certName(cc.Subject),
			Issuer:       certName(cc.Issuer),
			KeyAlgorithm: key,
			SigAlgorithm: cc.SignatureAlgorithm.String(),
			NotAfter:     cc.NotAfter,
		})
	}

	// Whole days remaining, negative once expired.
	left := c.NotAfter.Sub(now)
	info.DaysLeft = int(left / (24 * time.Hour))
	if left < 0 {
		info.DaysLeft--
	}

	inter := x509.NewCertPool()
	for _, ic := range chain[1:] {
		inter.AddCert(ic)
	}
	_, err := c.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter, CurrentTime: now})
	if err == nil {
		info.Trusted = true
	} else {
		info.TrustError = strings.TrimPrefix(err.Error(), "x509: ")
	}
	return info
}

// keyDescription names a certificate's key, such as "RSA 2048" or
// "ECDSA P-256", and returns the RSA size if it is RSA.
func keyDescription(c *x509.Certificate) (string, int) {
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", pub.N.BitLen()), pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA " + pub.Curve.Params().Name, 0
	}
	return c.PublicKeyAlgorithm.String(), 0
}

// certName is a short readable name: the common name, else the organization.
func certName(n pkix.Name) string {
	switch {
	case n.CommonName != "":
		return n.CommonName
	case len(n.Organization) > 0:
		return n.Organization[0]
	}
	return n.String()
}

func summarize(results []Result) string {
	var reachable, ready int
	for _, r := range results {
		if r.Reachable {
			reachable++
		}
		if r.PQKex {
			ready++
		}
	}
	switch {
	case reachable == 0:
		return "None of the servers could be checked."
	case ready == reachable:
		return fmt.Sprintf("All %d reachable servers support post-quantum key exchange.", reachable)
	case ready == 0:
		return fmt.Sprintf("None of the %d reachable servers support post-quantum key exchange.", reachable)
	default:
		return fmt.Sprintf("%d of %d reachable servers support post-quantum key exchange.", ready, reachable)
	}
}

func caveats() []string {
	return []string{
		"Only key exchange is post-quantum today. Certificates still use classical signatures, because public certificate authorities do not generally issue post-quantum ones yet, so a classical certificate is expected.",
		"A group or TLS version is reported as accepted only if a connection offering just that one succeeded. A dropped or rate-limited connection can therefore make something look unsupported.",
		"Results describe what answers from this scanner's network. Behind a CDN or load balancer, that is the CDN, not the origin server.",
		"Certificate trust is judged against this machine's root store, which can differ from a browser's.",
		"Web hardening is judged from one request for the home page's headers, not a crawl. Email checks are passive DNS and HTTPS lookups; DKIM selectors cannot be enumerated, and pqscan does not validate the DNSSEC chain itself.",
		fmt.Sprintf("By default only port 443 on the domain and its www host, and port 25 on the first %d mail exchangers, are checked. The -ports option adds other ports on the domain itself.", maxMXHosts),
	}
}
