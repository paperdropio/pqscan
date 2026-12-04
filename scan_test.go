package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNormalizeDomain(t *testing.T) {
	good := map[string]string{
		"example.com":                  "example.com",
		"  Example.COM. ":              "example.com",
		"https://www.example.com/a?b":  "www.example.com",
		"example.com:8443":             "example.com",
		"http://sub.example.co.uk#top": "sub.example.co.uk",
		"xn--bcher-kva.example":        "xn--bcher-kva.example",
	}
	for in, want := range good {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "localhost", "127.0.0.1", "[::1]:443", "exa mple.com", "-a.com", "a-.com",
		"a..com", "user@example.com", "bücher.example", "a_b.com", strings.Repeat("a", 64) + ".com"}
	for _, in := range bad {
		if got, err := NormalizeDomain(in); err == nil {
			t.Errorf("NormalizeDomain(%q) = %q, want error", in, got)
		}
	}
}

func TestIsPublicAddr(t *testing.T) {
	cases := map[string]bool{
		"1.1.1.1":              true,
		"2606:4700:4700::1111": true,
		"127.0.0.1":            false,
		"10.1.2.3":             false,
		"192.168.1.1":          false,
		"172.16.0.1":           false,
		"169.254.169.254":      false,
		"100.64.0.1":           false,
		"0.0.0.0":              false,
		"255.255.255.255":      false,
		"::1":                  false,
		"fe80::1":              false,
		"fd00::1":              false,
		"::ffff:10.0.0.1":      false,
		"64:ff9b::a00:1":       false,
	}
	for in, want := range cases {
		if got := isPublicAddr(netip.MustParseAddr(in)); got != want {
			t.Errorf("isPublicAddr(%s) = %v, want %v", in, got, want)
		}
	}
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqscan test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serve starts a loopback server and returns a target for it. With smtp set
// it speaks enough SMTP to reach STARTTLS (if cfg is non-nil) first.
func serve(t *testing.T, cfg *tls.Config, smtp bool) target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if cfg != nil && !smtp {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if smtp {
					br := bufio.NewReader(c)
					io.WriteString(c, "220 test ESMTP\r\n")
					br.ReadString('\n') // EHLO
					if cfg == nil {
						io.WriteString(c, "250-test\r\n250 SIZE 1000\r\n")
						return
					}
					io.WriteString(c, "250-test\r\n250-SIZE 1000\r\n250 STARTTLS\r\n")
					br.ReadString('\n') // STARTTLS
					io.WriteString(c, "220 go ahead\r\n")
				}
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					io.Copy(io.Discard, tc)
				}
			}()
		}
	}()
	return target{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Service: "test", startTLS: smtp, alpn: !smtp}
}

func TestProbe(t *testing.T) {
	certs := []tls.Certificate{testCert(t)}
	s := &Scanner{Timeout: 5 * time.Second, AllowPrivate: true}
	cases := []struct {
		name      string
		cfg       *tls.Config
		smtp      bool
		verdict   string
		versions  string
		group     string // negotiated on the first connection
		pqGroups  string
		preferred bool
	}{
		{"pq", &tls.Config{Certificates: certs, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
			false, VerdictReady, "TLS 1.3, TLS 1.2", "X25519MLKEM768", "X25519MLKEM768", true},
		{"several pq groups", &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.CurveP256}},
			false, VerdictReady, "TLS 1.3", "X25519MLKEM768", "X25519MLKEM768, SecP384r1MLKEM1024, MLKEM1024", true},
		{"pq not chosen", &tls.Config{Certificates: certs, CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519}},
			false, VerdictReady, "TLS 1.3, TLS 1.2", "X25519", "SecP256r1MLKEM768", false},
		{"classical tls13", &tls.Config{Certificates: certs, CurvePreferences: []tls.CurveID{tls.CurveP256}},
			false, VerdictUpgradeable, "TLS 1.3, TLS 1.2", "P-256", "", false},
		{"old versions", &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12},
			false, VerdictLegacy, "TLS 1.2, TLS 1.1, TLS 1.0", "X25519", "", false},
		{"smtp pq", &tls.Config{Certificates: certs, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
			true, VerdictReady, "TLS 1.3, TLS 1.2", "X25519MLKEM768", "X25519MLKEM768", true},
		{"smtp classical", &tls.Config{Certificates: certs, CurvePreferences: []tls.CurveID{tls.X25519}},
			true, VerdictUpgradeable, "TLS 1.3, TLS 1.2", "X25519", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := s.probe(context.Background(), serve(t, c.cfg, c.smtp))
			if r.Verdict != c.verdict || !r.Reachable {
				t.Fatalf("verdict %q, reachable %v, error %q; want %q", r.Verdict, r.Reachable, r.Error, c.verdict)
			}
			if got := strings.Join(r.TLSVersions, ", "); got != c.versions {
				t.Errorf("TLS versions = %q, want %q", got, c.versions)
			}
			if r.NegotiatedGroup != c.group {
				t.Errorf("negotiated group = %q, want %q", r.NegotiatedGroup, c.group)
			}
			if got := strings.Join(r.PQGroups, ", "); got != c.pqGroups {
				t.Errorf("PQ groups = %q, want %q", got, c.pqGroups)
			}
			if r.PQKex != (c.pqGroups != "") || r.PQPreferred != c.preferred {
				t.Errorf("PQKex = %v, PQPreferred = %v", r.PQKex, r.PQPreferred)
			}
			if c.pqGroups != "" && !strings.Contains(c.pqGroups, r.PQGroup) {
				t.Errorf("PQGroup = %q", r.PQGroup)
			}
			if r.IP != "127.0.0.1" || r.CipherSuite == "" || r.Advice == "" {
				t.Errorf("missing details: %+v", r)
			}
			if wantALPN := !c.smtp; (r.ALPN != "") != wantALPN {
				t.Errorf("ALPN = %q", r.ALPN)
			}
			cert := r.Cert
			if cert == nil || cert.KeyAlgorithm != "ECDSA P-256" || cert.Issuer != "pqscan test" ||
				cert.Trusted || cert.TrustError == "" || cert.DaysLeft != 0 {
				t.Errorf("unexpected certificate info: %+v", cert)
			}
			var levels []string
			for _, f := range r.Findings {
				levels = append(levels, f.Level)
			}
			wantFirst := map[string]string{VerdictReady: LevelGood, VerdictUpgradeable: LevelWarn, VerdictLegacy: LevelBad}[c.verdict]
			if c.pqGroups != "" && !c.preferred {
				wantFirst = LevelWarn
			}
			if len(levels) == 0 || levels[0] != wantFirst {
				t.Errorf("finding levels = %v, want first %q", levels, wantFirst)
			}
		})
	}
}

func hasFinding(r Result, level, substr string) bool {
	for _, f := range r.Findings {
		if f.Level == level && strings.Contains(f.Text, substr) {
			return true
		}
	}
	return false
}

func TestFindings(t *testing.T) {
	certs := []tls.Certificate{testCert(t)}
	s := &Scanner{Timeout: 5 * time.Second, AllowPrivate: true}

	old := s.probe(context.Background(), serve(t, &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS10}, false))
	if !hasFinding(old, LevelWarn, "TLS 1.1 and TLS 1.0") {
		t.Errorf("no warning for obsolete TLS versions: %+v", old.Findings)
	}
	if !hasFinding(old, LevelWarn, "expires in 0 days") {
		t.Errorf("no warning for imminent expiry: %+v", old.Findings)
	}
	if !hasFinding(old, LevelBad, "would not pass validation") {
		t.Errorf("no finding for untrusted web certificate: %+v", old.Findings)
	}

	mail := s.probe(context.Background(), serve(t, &tls.Config{Certificates: certs}, true))
	if !hasFinding(mail, LevelWarn, "would not pass validation") {
		t.Errorf("untrusted mail certificate should be a warning: %+v", mail.Findings)
	}
}

func TestCertInfoExpired(t *testing.T) {
	cert := testCert(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	info := certInfo([]*x509.Certificate{leaf}, "example.com", leaf.NotAfter.Add(36*time.Hour))
	if info.DaysLeft != -2 || info.Trusted {
		t.Errorf("DaysLeft = %d, Trusted = %v", info.DaysLeft, info.Trusted)
	}
	info = certInfo([]*x509.Certificate{leaf}, "example.com", leaf.NotAfter.Add(-50*time.Hour))
	if info.DaysLeft != 2 {
		t.Errorf("DaysLeft = %d, want 2", info.DaysLeft)
	}
}

func TestAllReady(t *testing.T) {
	ready := Result{Reachable: true, PQKex: true}
	cases := []struct {
		in   []Result
		want bool
	}{
		{[]Result{ready, {}}, true},
		{[]Result{ready, {Reachable: true}}, false},
		{[]Result{{}}, false},
	}
	for _, c := range cases {
		if got := allReady([]*Report{{Results: c.in}}); got != c.want {
			t.Errorf("allReady(%+v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestProbeNoStartTLS(t *testing.T) {
	s := &Scanner{Timeout: 5 * time.Second, AllowPrivate: true}
	r := s.probe(context.Background(), serve(t, nil, true))
	if r.Verdict != VerdictLegacy || r.Reachable || !strings.Contains(r.Error, "STARTTLS") {
		t.Fatalf("got %+v", r)
	}
}

func TestProbeRefusesPrivateAddress(t *testing.T) {
	tgt := serve(t, &tls.Config{Certificates: []tls.Certificate{testCert(t)}}, false)
	s := &Scanner{Timeout: 5 * time.Second}
	r := s.probe(context.Background(), tgt)
	if r.Verdict != VerdictUnreachable || r.Reachable || !strings.Contains(r.Error, "private") {
		t.Fatalf("got %+v", r)
	}
}

func TestProbeConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	s := &Scanner{Timeout: 2 * time.Second, AllowPrivate: true}
	r := s.probe(context.Background(), target{Host: "127.0.0.1", Port: port, Service: "test"})
	if r.Verdict != VerdictUnreachable || r.Reachable || r.Error == "" {
		t.Fatalf("got %+v", r)
	}
}

func TestSummarize(t *testing.T) {
	ready := Result{Reachable: true, PQKex: true}
	classical := Result{Reachable: true}
	down := Result{}
	cases := []struct {
		in   []Result
		want string
	}{
		{[]Result{down}, "None of the servers could be checked."},
		{[]Result{ready, ready, down}, "All 2 reachable servers"},
		{[]Result{classical, down}, "None of the 1 reachable servers"},
		{[]Result{ready, classical, classical}, "1 of 3 reachable servers"},
	}
	for _, c := range cases {
		if got := summarize(c.in); !strings.HasPrefix(got, c.want) {
			t.Errorf("summarize = %q, want prefix %q", got, c.want)
		}
	}
}

func TestHandler(t *testing.T) {
	h := newHandler(NewScanner())

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<title>") {
		t.Errorf("GET / = %d", w.Code)
	}

	for _, q := range []string{"", "?domain=127.0.0.1", "?domain=localhost"} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/scan"+q, nil))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"error"`) {
			t.Errorf("GET /api/scan%s = %d %s", q, w.Code, w.Body.String())
		}
	}
}
