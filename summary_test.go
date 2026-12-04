package main

import (
	"strings"
	"testing"
	"time"
)

func TestDomainSummary(t *testing.T) {
	rep := &Report{
		Domain: "example.com",
		Risk:   "high",
		Results: []Result{
			{Host: "example.com", Port: 443, Verdict: VerdictUpgradeable, Reachable: true, TLSVersion: "TLS 1.3",
				NegotiatedGroup: "X25519", TLSVersions: []string{"TLS 1.3", "TLS 1.0"},
				Cert: &CertInfo{KeyAlgorithm: "RSA 2048", DaysLeft: 40, Trusted: true}},
			{Host: "mx.example.com", Port: 25, Verdict: VerdictReady, Reachable: true, TLSVersion: "TLS 1.3",
				NegotiatedGroup: "X25519MLKEM768", PQKex: true, PQPreferred: true},
		},
		ScannedAt: time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC),
	}
	for i := 0; i < 7; i++ {
		rep.Recommendations = append(rep.Recommendations, Recommendation{Priority: PriorityHigh, Title: "Action " + string(rune('A'+i)),
			Action: "Do the first thing. Then the second.", Affects: []string{"a", "b", "c"}})
	}
	var b strings.Builder
	domainSummary(rep).text(&b)
	out := b.String()
	for _, want := range []string{
		"Risk: HIGH. 1 of 2 reachable servers are post-quantum ready (1 ready, 1 upgradeable).",
		"TLS 1.3, X25519, still allows TLS 1.0",
		"RSA 2048, 40 days",
		"X25519MLKEM768 (PQ)",
		"5. [high] Action E (a, b and 1 more)",
		"     Do the first thing.\n",
		"+ 2 lower-priority actions (see -full)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Then the second") || strings.Contains(out, "Action F") {
		t.Errorf("summary is not short:\n%s", out)
	}
	b.Reset()
	domainSummary(rep).markdown(&b)
	if !strings.Contains(b.String(), "| 1 | High | Action A | a, b and 1 more | Do the first thing. |") {
		t.Errorf("markdown:\n%s", b.String())
	}
}

func TestFirstSentence(t *testing.T) {
	for in, want := range map[string]string{
		"One. Two.":                   "One.",
		"Use e.g. this. Then that.":   "Use e.g. this.",
		"Upgrade to OpenSSL 3.5 now.": "Upgrade to OpenSSL 3.5 now.",
	} {
		if got := firstSentence(in); got != want {
			t.Errorf("firstSentence(%q) = %q", in, got)
		}
	}
}

func TestRSAPriority(t *testing.T) {
	pq := Result{Host: "a", Port: 443, Reachable: true, PQKex: true}
	classical := Result{Host: "b", Port: 443, Reachable: true}
	x := &RSAExposure{Servers: []string{"a:443"}, ServersWithRSA: 1, ServersChecked: 2}
	if p, _, a := rsaPriority([]Result{pq, classical}, x); p != PriorityMedium || !strings.Contains(a, "ML-DSA") {
		t.Errorf("RSA certificate on a post-quantum server: priority %d", p)
	}
	x.Servers = []string{"a:443", "b:443"}
	if p, _, _ := rsaPriority([]Result{pq, classical}, x); p != PriorityHigh {
		t.Errorf("RSA on a classical-only server: priority %d", p)
	}
	x.Servers, x.RSAKeyExchange = []string{"a:443"}, []string{"a:443"}
	if p, _, _ := rsaPriority([]Result{pq}, x); p != PriorityHigh {
		t.Errorf("RSA key exchange: priority %d", p)
	}
}
