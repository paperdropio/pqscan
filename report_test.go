package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseSPF(t *testing.T) {
	info := parseSPF([]string{"v=spf1 include:_spf.example.com mx -all"})
	if !info.Found || info.All != "-all" || info.Lookups != 2 || len(info.Problems) != 0 {
		t.Errorf("got %+v", info)
	}
	open := parseSPF([]string{"v=spf1 +all"})
	if len(open.Problems) == 0 || open.All != "+all" {
		t.Errorf("permissive SPF not flagged: %+v", open)
	}
	none := parseSPF([]string{"v=spf1 include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example include:h.example include:i.example include:j.example include:k.example -all"})
	if len(none.Problems) == 0 || !strings.Contains(strings.Join(none.Problems, " "), "limit is 10") {
		t.Errorf("lookup limit not flagged: %+v", none)
	}
	if parseSPF([]string{"google-site-verification=x"}).Found {
		t.Error("non-SPF TXT treated as SPF")
	}
}

func TestParseDMARC(t *testing.T) {
	info := parseDMARC([]string{"v=DMARC1; p=reject; pct=100; rua=mailto:d@example.com"})
	if !info.Found || info.Policy != "reject" || info.Percent != 100 || info.ReportURI == "" || len(info.Problems) != 0 {
		t.Errorf("got %+v", info)
	}
	monitor := parseDMARC([]string{"v=DMARC1; p=none; pct=25"})
	if monitor.Policy != "none" || monitor.Percent != 25 || len(monitor.Problems) != 1 {
		t.Errorf("monitoring policy not flagged: %+v", monitor)
	}
}

func TestDKIMKeyPresent(t *testing.T) {
	for _, rec := range []string{
		"v=DKIM1; k=rsa; p=MIIBIjANBgkq",
		"k=rsa; p=abc123",
	} {
		if !dkimKeyPresent(rec) {
			t.Errorf("%q not recognised as a key", rec)
		}
	}
	for _, rec := range []string{
		"v=DKIM1; p=",
		"v=DKIM1; k=rsa; p= ;",
		"google-site-verification=abc",
		"",
	} {
		if dkimKeyPresent(rec) {
			t.Errorf("%q recognised as a key", rec)
		}
	}
}

func TestRSAExposure(t *testing.T) {
	exp := rsaExposure([]Result{
		{Host: "a", Port: 443, Reachable: true, Cert: &CertInfo{KeyAlgorithm: "RSA 1024", SigAlgorithm: "SHA1-RSA", rsaBits: 1024}},
		{Host: "b", Port: 443, Reachable: true, NegotiatedGroup: "RSA (no key exchange group)"},
		{Host: "c", Port: 443, Reachable: true, Cert: &CertInfo{KeyAlgorithm: "ECDSA P-256", SigAlgorithm: "ECDSA-SHA256"}},
		{Host: "d", Port: 22, Reachable: true, SSH: &SSHInfo{HostKeyAlgorithms: []string{"ssh-rsa"}}},
		{Host: "e", Port: 443},
	})
	if exp.ServersChecked != 4 || exp.ServersWithRSA != 3 || exp.QuantumVulnerable != 3 || len(exp.Servers) != 3 {
		t.Fatalf("counts = %+v", exp)
	}
	if len(exp.WeakKeys) != 1 || len(exp.WeakSignatures) != 2 || len(exp.RSAKeyExchange) != 1 {
		t.Errorf("details = %+v", exp)
	}
	if len(exp.SSHHostKeys) != 1 || exp.SSHHostKeys[0] != "d:22 ssh-rsa" {
		t.Errorf("SSH host keys = %+v", exp.SSHHostKeys)
	}
	if len(exp.Findings) == 0 || exp.Findings[len(exp.Findings)-1].Level != LevelInfo {
		t.Errorf("findings = %+v", exp.Findings)
	}
}

func TestDomainRecommendations(t *testing.T) {
	rep := &Report{
		Domain: "example.com",
		Results: []Result{{
			Host: "example.com", Port: 443, Reachable: true, TLSVersion: "TLS 1.3",
			Cert: &CertInfo{KeyAlgorithm: "RSA 2048", SigAlgorithm: "SHA256-RSA", Trusted: true, DaysLeft: 90},
		}},
	}
	rep.RSA = rsaExposure(rep.Results)
	recs := domainRecommendations(rep)
	titles := map[string]bool{}
	for _, r := range recs {
		titles[r.Title] = true
	}
	for _, want := range []string{"Plan the migration from RSA to post-quantum algorithms", "Enable post-quantum key exchange"} {
		if !titles[want] {
			t.Errorf("missing recommendation %q in %+v", want, recs)
		}
	}
	if got := riskLevel(recs); got != "high" {
		t.Errorf("risk = %q, want high", got)
	}
	if recs[0].Area != "RSA" {
		t.Errorf("RSA is not the first action: %+v", recs)
	}
	for i := 1; i < len(recs); i++ {
		if recs[i].Priority < recs[i-1].Priority {
			t.Errorf("recommendations are not sorted: %+v", recs)
		}
	}

	sshRep := &Report{Results: []Result{{
		Host: "git.example.com", Port: 22, Reachable: true,
		SSH: &SSHInfo{KexAlgorithms: []string{"curve25519-sha256", "diffie-hellman-group14-sha1"}},
	}}}
	sshRep.RSA = rsaExposure(sshRep.Results)
	sshRecs := domainRecommendations(sshRep)
	for _, r := range sshRecs {
		if r.Title == "Upgrade to TLS 1.3" {
			t.Errorf("SSH server got a TLS recommendation: %+v", r)
		}
	}
	titles = map[string]bool{}
	for _, r := range sshRecs {
		titles[r.Title] = true
	}
	if !titles["Upgrade SSH for post-quantum key exchange"] || !titles["Disable SHA-1 SSH key exchange"] {
		t.Errorf("missing SSH recommendations: %+v", sshRecs)
	}

	weakRep := &Report{Results: []Result{{
		Host: "legacy.example.com", Port: 443, Reachable: true,
		Cert: &CertInfo{KeyAlgorithm: "RSA 1024", SigAlgorithm: "SHA1-RSA", rsaBits: 1024},
	}}}
	weakRep.RSA = rsaExposure(weakRep.Results)
	weakRecs := domainRecommendations(weakRep)
	if got := riskLevel(weakRecs); got != "critical" {
		t.Errorf("weak RSA risk = %q, want critical", got)
	}
	foundWeak := false
	for _, r := range weakRecs {
		if r.Title == "Replace weak RSA keys" && r.Priority == PriorityCritical {
			foundWeak = true
		}
	}
	if !foundWeak {
		t.Errorf("missing weak RSA recommendation: %+v", weakRecs)
	}
}

func TestCheckWeb(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "geolocation=()")
		w.Header().Set("Server", "test/1.2.3")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "x", Secure: true})
		http.SetCookie(w, &http.Cookie{Name: "tracking", Value: "y"})
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())

	s := &Scanner{Timeout: 3 * time.Second, AllowPrivate: true}
	w := s.checkWeb(context.Background(), "127.0.0.1", port)
	if w.Error != "" || !w.HSTS || w.HSTSMaxAge != 31536000 || !w.CSP || !w.XContentTypeOptions ||
		!w.ReferrerPolicy || !w.PermissionsPolicy {
		t.Fatalf("web info = %+v", w)
	}
	if len(w.InsecureCookies) != 1 || w.InsecureCookies[0] != "tracking" {
		t.Errorf("insecure cookies = %v", w.InsecureCookies)
	}
	if len(w.Missing) != 0 {
		t.Errorf("missing headers = %v", w.Missing)
	}
	found := false
	for _, f := range webFindings(w) {
		if f.Level == LevelWarn && strings.Contains(f.Text, "tracking") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning for insecure cookie: %+v", webFindings(w))
	}
}

// fakeDNS answers every query with one record of the requested type when
// rdata has an entry, and with NXDOMAIN otherwise.
func fakeDNS(t *testing.T, rdata map[uint16][]byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			if len(q) < 12 {
				continue
			}
			off := 12
			for off < len(q) && q[off] != 0 {
				off += int(q[off]) + 1
			}
			if off+5 > len(q) {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[off+1:])
			resp := append([]byte(nil), q...)
			data, ok := rdata[qtype]
			if !ok {
				binary.BigEndian.PutUint16(resp[2:], 0x8183) // NXDOMAIN
				binary.BigEndian.PutUint16(resp[6:], 0)
				conn.WriteTo(resp, addr)
				continue
			}
			binary.BigEndian.PutUint16(resp[2:], 0x8180)
			binary.BigEndian.PutUint16(resp[6:], 1)
			resp = binary.BigEndian.AppendUint16(resp, 0xC00C)
			resp = binary.BigEndian.AppendUint16(resp, qtype)
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint32(resp, 300)
			resp = binary.BigEndian.AppendUint16(resp, uint16(len(data)))
			resp = append(resp, data...)
			conn.WriteTo(resp, addr)
		}
	}()
	return conn.LocalAddr().String()
}

func TestDNSClient(t *testing.T) {
	caaData := append([]byte{0, 5}, []byte("issueletsencrypt.org")...)
	dsData := append([]byte{0x30, 0x39, 13, 2}, bytes.Repeat([]byte{0xab}, 32)...)
	tlsaData := append([]byte{3, 1, 1}, bytes.Repeat([]byte{0xcd}, 32)...)
	addr := fakeDNS(t, map[uint16][]byte{dnsTypeCAA: caaData, dnsTypeDS: dsData, dnsTypeTLSA: tlsaData})

	c := &dnsClient{addr: addr, timeout: 2 * time.Second}
	ctx := context.Background()

	caa, err := c.lookupCAA(ctx, "example.com")
	if err != nil || len(caa) != 1 || caa[0].Tag != "issue" || caa[0].Value != "letsencrypt.org" {
		t.Errorf("CAA = %+v, %v", caa, err)
	}
	ds, err := c.lookupDS(ctx, "example.com")
	if err != nil || len(ds) != 1 || ds[0].KeyTag != 0x3039 || ds[0].Algorithm != 13 || len(ds[0].Digest) != 64 {
		t.Errorf("DS = %+v, %v", ds, err)
	}
	tlsa, err := c.lookupTLSA(ctx, "_25._tcp.mail.example.com")
	if err != nil || len(tlsa) != 1 || tlsa[0].Usage != 3 || tlsa[0].Selector != 1 || tlsa[0].Matching != 1 {
		t.Errorf("TLSA = %+v, %v", tlsa, err)
	}
	if answers, err := c.lookup(ctx, "unsigned.example", 99); err != nil || len(answers) != 0 {
		t.Errorf("NXDOMAIN = %+v, %v", answers, err)
	}
}

func TestParentDomains(t *testing.T) {
	got := parentDomains("www.eu.example.com")
	want := []string{"www.eu.example.com", "eu.example.com", "example.com"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("parentDomains = %v, want %v", got, want)
	}
	if got := parentDomains("example.com"); len(got) != 1 || got[0] != "example.com" {
		t.Errorf("parentDomains(example.com) = %v", got)
	}
	if got := atName("example.com", "www.example.com"); got != " (record at example.com)" {
		t.Errorf("atName = %q", got)
	}
	if atName("example.com", "example.com") != "" {
		t.Error("atName should be empty for the same domain")
	}
	if got := organizationalDomain("www.eu.example.com"); got != "eu.example.com" {
		t.Errorf("organizationalDomain = %q, want eu.example.com", got)
	}
	if got := organizationalDomain("example.com"); got != "example.com" {
		t.Errorf("organizationalDomain(example.com) = %q", got)
	}
	if got := organizationalDomain("www.com"); got != "www.com" {
		t.Errorf("organizationalDomain(www.com) = %q, want www.com", got)
	}
}

func TestRenderMarkdownAndHTML(t *testing.T) {
	rep := &Report{
		Domain:  "example.com",
		Summary: "All 1 reachable servers support post-quantum key exchange.",
		Risk:    "high",
		Results: []Result{{
			Host: "example.com", Port: 443, Reachable: true, TLSVersion: "TLS 1.3",
			Cert: &CertInfo{KeyAlgorithm: "RSA 2048", SigAlgorithm: "SHA256-RSA", Trusted: true, DaysLeft: 90},
		}},
		Caveats: []string{"test caveat"},
	}
	rep.RSA = rsaExposure(rep.Results)
	rep.Recommendations = domainRecommendations(rep)
	rep.Email = &EmailInfo{
		Domain: "example.com",
		SPF:    &SPFInfo{Found: true, Domain: "example.com", Record: "v=spf1 -all", All: "-all"},
		DMARC:  &DMARCInfo{Found: true, Domain: "example.com", Policy: "reject", Percent: 100},
		DKIM:   &DKIMInfo{Checked: []string{"default"}, Selectors: []string{"default"}},
		MTASTS: &MTASTSInfo{},
		DANE:   &DANEInfo{Records: map[string][]TLSARecord{}},
	}
	rep.DNS = &DNSInfo{
		Domain: "example.com", CAAFound: true, CAAName: "example.com",
		CAA:    []CAARecord{{Tag: "issue", Value: "letsencrypt.org"}},
		DNSSEC: true, DNSSECName: "example.com",
	}

	var mdOut bytes.Buffer
	printDomainMarkdown(&mdOut, rep)
	mdText := mdOut.String()
	for _, want := range []string{"# RSA and post-quantum readiness", "## Priority actions", "## RSA exposure", "Plan the migration from RSA", "Checked for **example.com**"} {
		if !strings.Contains(mdText, want) {
			t.Errorf("markdown missing %q", want)
		}
	}

	var htmlOut bytes.Buffer
	if err := printDomainHTML(&htmlOut, rep); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RSA and post-quantum readiness", "Priority actions", "RSA exposure", "example.com", "Email authentication"} {
		if !strings.Contains(htmlOut.String(), want) {
			t.Errorf("html missing %q", want)
		}
	}
}

func TestNetAndCodeRecommendations(t *testing.T) {
	netRep := &NetReport{Hosts: []NetHost{{
		IP:        "192.168.1.10",
		OpenPorts: []OpenPort{{Port: 23, Service: "Telnet", Level: LevelBad, Note: "unencrypted"}},
		Results:   []Result{{Host: "192.168.1.10", Port: 443, Reachable: true}},
	}}}
	recs := netRecommendations(netRep)
	if len(recs) < 2 || recs[0].Priority != PriorityHigh {
		t.Errorf("net recommendations = %+v", recs)
	}

	codeRep := &CodeReport{Algorithms: []AlgCount{
		{Algorithm: "MD5", Level: LevelBad, Uses: 3, Files: 2, Advice: "broken"},
		{Algorithm: "RSA", Level: LevelWarn, Quantum: true, Uses: 5, Files: 3, Advice: "quantum"},
	}}
	codeRecs := codeRecommendations(codeRep)
	if len(codeRecs) != 2 || codeRecs[0].Priority != PriorityCritical || codeRecs[1].Priority != PriorityHigh {
		t.Errorf("code recommendations = %+v", codeRecs)
	}
}
