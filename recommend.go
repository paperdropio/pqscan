package main

// Recommendations turn raw findings into a client-facing action list. RSA is
// the headline: every RSA key, signature and key exchange is quantum
// vulnerable, and some RSA choices are already weak today.

import (
	"fmt"
	"sort"
	"strings"
)

// Priorities used by Recommendation.
const (
	PriorityCritical = 1
	PriorityHigh     = 2
	PriorityMedium   = 3
	PriorityLow      = 4
)

// Recommendation is one prioritised action for the client.
type Recommendation struct {
	Priority   int      `json:"priority"`
	Area       string   `json:"area"`
	Title      string   `json:"title"`
	Detail     string   `json:"detail"`
	Action     string   `json:"action"`
	References []string `json:"references,omitempty"`
	Affects    []string `json:"affects,omitempty"`
}

// PriorityName is the human label for a priority.
func PriorityName(p int) string {
	switch p {
	case PriorityCritical:
		return "critical"
	case PriorityHigh:
		return "high"
	case PriorityMedium:
		return "medium"
	default:
		return "low"
	}
}

// RSAExposure aggregates RSA use across the scanned servers.
type RSAExposure struct {
	ServersChecked        int       `json:"servers_checked"`
	ServersWithRSA        int       `json:"servers_with_rsa"`
	QuantumVulnerable     int       `json:"quantum_vulnerable"` // servers using RSA for keys, signatures or exchange
	Servers               []string  `json:"servers,omitempty"`  // hosts:ports where RSA was found
	CertificateKeys       []string  `json:"certificate_keys,omitempty"`
	CertificateSignatures []string  `json:"certificate_signatures,omitempty"` // RSA signatures on non-RSA certificate keys
	SSHHostKeys           []string  `json:"ssh_host_keys,omitempty"`
	WeakKeys              []string  `json:"weak_keys,omitempty"`
	WeakSignatures        []string  `json:"weak_signatures,omitempty"`
	RSAKeyExchange        []string  `json:"rsa_key_exchange,omitempty"` // no forward secrecy
	Findings              []Finding `json:"findings,omitempty"`
}

// rsaExposure looks at each reachable server and records where RSA appears:
// certificate keys, certificate signatures, RSA key exchange and SSH host keys.
func rsaExposure(results []Result) *RSAExposure {
	out := &RSAExposure{}
	for _, r := range results {
		if !r.Reachable {
			continue
		}
		out.ServersChecked++
		where := fmt.Sprintf("%s:%d", r.Host, r.Port)
		usesRSA := false

		if c := r.Cert; c != nil {
			certKeyRSA := strings.HasPrefix(c.KeyAlgorithm, "RSA")
			if certKeyRSA {
				usesRSA = true
				out.CertificateKeys = append(out.CertificateKeys, where+" "+c.KeyAlgorithm)
				if c.rsaBits > 0 && c.rsaBits < 2048 {
					out.WeakKeys = append(out.WeakKeys, where+" "+c.KeyAlgorithm)
				}
			}
			sig := strings.ToUpper(c.SigAlgorithm)
			if strings.Contains(sig, "RSA") {
				usesRSA = true
				if !certKeyRSA {
					out.CertificateSignatures = append(out.CertificateSignatures, where+" "+c.SigAlgorithm)
				}
				if strings.Contains(sig, "SHA1") || strings.Contains(sig, "MD5") {
					out.WeakSignatures = append(out.WeakSignatures, where+" "+c.SigAlgorithm)
				}
			}
		}
		if strings.HasPrefix(r.NegotiatedGroup, "RSA") {
			usesRSA = true
			out.RSAKeyExchange = append(out.RSAKeyExchange, where)
		}
		if r.SSH != nil {
			for _, hk := range r.SSH.HostKeyAlgorithms {
				lower := strings.ToLower(hk)
				if strings.Contains(lower, "rsa") {
					usesRSA = true
					out.SSHHostKeys = append(out.SSHHostKeys, where+" "+hk)
					if lower == "ssh-rsa" {
						out.WeakSignatures = append(out.WeakSignatures, where+" host key "+hk)
					}
					break
				}
			}
		}
		if usesRSA {
			out.ServersWithRSA++
			out.QuantumVulnerable++
			out.Servers = append(out.Servers, where)
		}
	}

	add := func(level, format string, args ...any) {
		out.Findings = append(out.Findings, Finding{level, fmt.Sprintf(format, args...)})
	}
	switch {
	case out.ServersChecked == 0:
		// Nothing reachable; the per-server errors already explain why.
	case out.ServersWithRSA == 0:
		add(LevelGood, "No RSA keys, signatures or key exchange found on the reachable servers.")
	default:
		add(LevelWarn, "%d of %d reachable servers use RSA. Every RSA key, signature and key exchange is vulnerable to a future quantum computer (Shor's algorithm).", out.ServersWithRSA, out.ServersChecked)
	}
	if len(out.WeakKeys) > 0 {
		add(LevelBad, "%d RSA key(s) are below 2048 bits and can be broken by classical computers today: %s.", len(out.WeakKeys), strings.Join(out.WeakKeys, ", "))
	}
	if len(out.WeakSignatures) > 0 {
		add(LevelBad, "%d RSA signature(s) use SHA-1 or MD5 and are weak today: %s.", len(out.WeakSignatures), strings.Join(out.WeakSignatures, ", "))
	}
	if len(out.RSAKeyExchange) > 0 {
		add(LevelWarn, "%d server(s) use RSA key exchange without forward secrecy, so recorded traffic can be decrypted if the private key later leaks: %s.", len(out.RSAKeyExchange), strings.Join(out.RSAKeyExchange, ", "))
	}
	if out.ServersWithRSA > 0 {
		add(LevelInfo, "RSA certificates are expected until public certificate authorities issue post-quantum certificates. The urgent RSA exposure is key exchange, followed by signatures.")
	}
	return out
}

// recBuilder merges recommendations that affect several servers.
type recBuilder struct {
	list  []Recommendation
	index map[string]int
}

func newRecBuilder() *recBuilder {
	return &recBuilder{index: map[string]int{}}
}

func (b *recBuilder) add(priority int, area, title, detail, action string, affects ...string) {
	if len(affects) == 0 && detail == "" && action == "" {
		return
	}
	key := area + "\x00" + title
	if i, ok := b.index[key]; ok {
		b.list[i].Affects = appendUnique(b.list[i].Affects, affects...)
		return
	}
	b.index[key] = len(b.list)
	b.list = append(b.list, Recommendation{
		Priority: priority,
		Area:     area,
		Title:    title,
		Detail:   detail,
		Action:   action,
		Affects:  appendUnique(nil, affects...),
	})
}

func (b *recBuilder) refs(title string, refs ...string) {
	for i := range b.list {
		if b.list[i].Title == title {
			b.list[i].References = appendUnique(b.list[i].References, refs...)
			return
		}
	}
}

func (b *recBuilder) sorted() []Recommendation {
	out := append([]Recommendation(nil), b.list...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		if areaOrder(out[i].Area) != areaOrder(out[j].Area) {
			return areaOrder(out[i].Area) < areaOrder(out[j].Area)
		}
		if out[i].Area != out[j].Area {
			return out[i].Area < out[j].Area
		}
		return out[i].Title < out[j].Title
	})
	return out
}

// areaOrder keeps RSA and key exchange at the top of each priority band, so the
// client sees the headline exposure before supporting web, email and DNS work.
func areaOrder(area string) int {
	switch area {
	case "RSA":
		return 0
	case "Key exchange":
		return 1
	case "Protocol", "Certificate":
		return 2
	case "SSH":
		return 3
	case "Web":
		return 4
	case "Email":
		return 5
	case "DNS":
		return 6
	default:
		return 7
	}
}

func appendUnique(list []string, add ...string) []string {
	for _, s := range add {
		if s == "" {
			continue
		}
		found := false
		for _, have := range list {
			if have == s {
				found = true
				break
			}
		}
		if !found {
			list = append(list, s)
		}
	}
	return list
}

// riskLevel reduces the recommendation list to one word for the report header.
func riskLevel(recs []Recommendation) string {
	if len(recs) == 0 {
		return "none"
	}
	min := PriorityLow
	for _, r := range recs {
		if r.Priority < min {
			min = r.Priority
		}
	}
	switch min {
	case PriorityCritical:
		return "critical"
	case PriorityHigh:
		return "high"
	case PriorityMedium:
		return "medium"
	default:
		return "low"
	}
}

// domainRecommendations builds the client action list for a domain scan.
func domainRecommendations(rep *Report) []Recommendation {
	b := newRecBuilder()

	// RSA is the headline, so it is added first. It is not critical: RSA is
	// not broken by classical computers at current sizes.
	if rep.RSA != nil && rep.RSA.ServersWithRSA > 0 {
		prio, detail, action := rsaPriority(rep.Results, rep.RSA)
		b.add(prio, "RSA", "Plan the migration from RSA to post-quantum algorithms", detail, action,
			shortList(rep.RSA.Servers, 8)...)
		b.refs("Plan the migration from RSA to post-quantum algorithms",
			"NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)")
	}

	for _, r := range rep.Results {
		if !r.Reachable {
			continue
		}
		where := fmt.Sprintf("%s:%d", r.Host, r.Port)
		if r.SSH == nil {
			switch {
			case !r.PQKex && r.TLSVersion == "TLS 1.3":
				b.add(PriorityHigh, "Key exchange",
					"Enable post-quantum key exchange",
					"The server speaks TLS 1.3 but accepts no post-quantum group. Its traffic is recorded today and can be decrypted later.",
					"Upgrade the TLS stack to one with X25519MLKEM768 (OpenSSL 3.5+, Go 1.24+, current BoringSSL) and enable it in the server, load balancer or CDN.",
					where)
				b.refs("Enable post-quantum key exchange", "IETF draft-ietf-tls-ecdhe-mlkem")
			case !r.PQKex:
				b.add(PriorityHigh, "Protocol",
					"Upgrade to TLS 1.3",
					fmt.Sprintf("The server offers %s at best. Post-quantum key exchange requires TLS 1.3, so the software must be upgraded first.", r.TLSVersion),
					"Upgrade the server or TLS library, then enable TLS 1.3 with X25519MLKEM768.",
					where)
			case r.PQKex && !r.PQPreferred:
				b.add(PriorityMedium, "Key exchange",
					"Prefer the post-quantum group",
					fmt.Sprintf("The server accepts %s but chooses classical %s when offered both. Clients only get protection if the server prefers the post-quantum group.", strings.Join(r.PQGroups, ", "), r.NegotiatedGroup),
					"Put X25519MLKEM768 first in the server's group order.",
					where)
			}
		}

		if r.SSH != nil && !r.PQKex {
			b.add(PriorityHigh, "Key exchange",
				"Upgrade SSH for post-quantum key exchange",
				"The SSH server offers only classical key exchange, so recorded sessions can be decrypted later.",
				"Upgrade to OpenSSH 9.0+ for sntrup761x25519, or 9.9+ for mlkem768x25519.",
				where)
		}
		if r.SSH != nil {
			for _, k := range r.SSH.KexAlgorithms {
				if strings.HasSuffix(strings.ToLower(k), "-sha1") {
					b.add(PriorityMedium, "SSH", "Disable SHA-1 SSH key exchange",
						fmt.Sprintf("The SSH server still offers %s, which uses SHA-1.", k),
						"Remove SHA-1 key exchange algorithms from the server's KexAlgorithms.", where)
				}
			}
			for _, hk := range r.SSH.HostKeyAlgorithms {
				if strings.EqualFold(hk, "ssh-rsa") {
					b.add(PriorityCritical, "SSH", "Disable ssh-rsa host keys",
						"The SSH server offers an ssh-rsa host key, which uses SHA-1 signatures and is rejected by current OpenSSH clients.",
						"Replace the host key with Ed25519, ECDSA or an RSA key used only with rsa-sha2-256/512.", where)
				}
			}
		}
		if len(r.TLSVersions) > 0 {
			var old []string
			for _, v := range r.TLSVersions {
				if v == "TLS 1.0" || v == "TLS 1.1" {
					old = append(old, v)
				}
			}
			if len(old) > 0 {
				b.add(PriorityMedium, "Protocol", "Disable TLS 1.0 and 1.1",
					fmt.Sprintf("The server still accepts %s, deprecated since 2021.", strings.Join(old, " and ")),
					"Set the minimum protocol version to TLS 1.2, and prefer TLS 1.3.", where)
			}
		}

		if c := r.Cert; c != nil {
			switch {
			case c.DaysLeft < 0:
				b.add(PriorityHigh, "Certificate", "Renew the expired certificate",
					fmt.Sprintf("The certificate expired on %s.", c.NotAfter.Format("2006-01-02")),
					"Renew and deploy the certificate.", where)
			case !c.Trusted:
				b.add(PriorityHigh, "Certificate", "Fix certificate validation",
					fmt.Sprintf("The certificate would not validate for %s: %s.", r.Host, c.TrustError),
					"Install the full chain and a certificate valid for the host name, or add the internal root to the clients that need it.", where)
			}
			if c.rsaBits > 0 && c.rsaBits < 2048 {
				b.add(PriorityCritical, "RSA", "Replace weak RSA keys",
					fmt.Sprintf("The certificate uses a %d-bit RSA key, which is breakable today.", c.rsaBits),
					"Reissue the certificate with at least RSA 3072, or move to ECDSA/Ed25519 now and ML-DSA later.", where)
			}
			sig := strings.ToUpper(c.SigAlgorithm)
			if strings.Contains(sig, "SHA1") || strings.Contains(sig, "MD5") {
				b.add(PriorityCritical, "Certificate", "Reissue a weakly signed certificate",
					fmt.Sprintf("The certificate is signed with %s, which clients no longer accept.", c.SigAlgorithm),
					"Reissue the certificate with SHA-256 or stronger.", where)
			}
			if r.NegotiatedGroup != "" && strings.HasPrefix(r.NegotiatedGroup, "RSA") {
				b.add(PriorityHigh, "Key exchange", "Enable forward secrecy",
					"The server uses RSA key exchange, so recorded traffic can be decrypted if the private key later leaks.",
					"Prefer ECDHE or a post-quantum hybrid such as X25519MLKEM768; disable RSA key exchange suites.", where)
			}
		}

		if w := r.Web; w != nil && w.Error == "" {
			if !w.HSTS {
				b.add(PriorityMedium, "Web", "Enable HSTS",
					"Without Strict-Transport-Security, browsers will accept a downgrade to plain HTTP on later visits.",
					"Send Strict-Transport-Security: max-age=31536000; includeSubDomains (add preload only after confirming every subdomain uses HTTPS).", where)
			}
			if w.HTTPSRedirectChecked && !w.HTTPSRedirect && w.HTTPSRedirectError == "" {
				b.add(PriorityHigh, "Web", "Redirect HTTP to HTTPS",
					"Port 80 answers without redirecting to HTTPS, so users can be downgraded.",
					"Return a 301 or 308 redirect to the HTTPS URL for every plain-HTTP request.", where)
			}
			if len(w.InsecureCookies) > 0 {
				b.add(PriorityMedium, "Web", "Mark cookies Secure",
					fmt.Sprintf("Cookies set without the Secure flag: %s.", strings.Join(w.InsecureCookies, ", ")),
					"Set the Secure flag on every cookie; use HttpOnly and SameSite where appropriate.", where)
			}
			if len(w.Missing) > 0 {
				b.add(PriorityLow, "Web", "Add browser hardening headers",
					fmt.Sprintf("Missing headers: %s.", strings.Join(w.Missing, ", ")),
					"Add a Content-Security-Policy, X-Content-Type-Options: nosniff, frame protection (X-Frame-Options or CSP frame-ancestors), Referrer-Policy and Permissions-Policy.", where)
			}
			if w.Server != "" && strings.ContainsAny(w.Server, "0123456789") {
				b.add(PriorityLow, "Web", "Reduce version disclosure",
					fmt.Sprintf("The Server header exposes %q and X-Powered-By may expose more.", w.Server),
					"Remove or genericise version headers at the server or proxy.", where)
			}
		}
	}

	if e := rep.Email; e != nil {
		if e.SPF != nil {
			switch {
			case !e.SPF.Found:
				b.add(PriorityHigh, "Email", "Publish an SPF record",
					"Without SPF, anyone can send mail claiming to come from this domain.",
					"Publish a v=spf1 record ending in -all, listing only the systems that send mail.")
			case len(e.SPF.Problems) > 0:
				b.add(PriorityMedium, "Email", "Fix the SPF policy",
					"SPF problems: "+strings.Join(e.SPF.Problems, "; ")+".",
					"Use one SPF record, keep DNS lookups at or below 10, and end with -all.")
			}
		}
		if e.DMARC != nil {
			switch {
			case !e.DMARC.Found:
				b.add(PriorityHigh, "Email", "Publish a DMARC record",
					"Without DMARC, receivers have no policy for forged mail from this domain.",
					"Publish _dmarc TXT with v=DMARC1; p=quarantine (then p=reject) and a reporting address.")
			case e.DMARC.Policy == "none":
				b.add(PriorityMedium, "Email", "Move DMARC from monitoring to enforcement",
					"DMARC p=none only reports; it does not stop forged mail.",
					"After reviewing reports, move to p=quarantine and then p=reject.")
			}
		}
		if m := e.MTASTS; m != nil {
			switch {
			case m.DNSRecord == "" && m.Error != "":
				// The record could not be checked; do not recommend adding one.
			case m.DNSRecord == "":
				b.add(PriorityLow, "Email", "Add MTA-STS",
					"No MTA-STS policy, so SMTP TLS is opportunistic.",
					"Publish _mta-sts TXT and an HTTPS policy with mode: enforce once all MX hosts have valid certificates.")
			case m.Mode == "testing":
				b.add(PriorityMedium, "Email", "Enforce MTA-STS",
					"The MTA-STS policy is still in testing mode.",
					"Change the policy mode to enforce after confirming every MX host presents a valid certificate.")
			}
		}
		if d := e.DANE; d != nil && len(d.Records) == 0 && rep.DNS != nil && !rep.DNS.DNSSEC && rep.DNS.DNSSECError == "" {
			b.add(PriorityLow, "Email", "Consider DNSSEC and DANE",
				"Without DNSSEC the zone cannot use DANE to authenticate its mail servers.",
				"Sign the zone, publish DS at the registrar, then add TLSA records for each MX host.")
		}
	}

	if rep.DNS != nil {
		if !rep.DNS.CAAFound && rep.DNS.CAAError == "" && rep.DNS.Error == "" {
			b.add(PriorityLow, "DNS", "Publish a CAA record",
				"Without CAA, any certificate authority may issue a certificate for this domain.",
				`Publish CAA records such as: example.com. CAA 0 issue "letsencrypt.org"`)
		}
		if !rep.DNS.DNSSEC && rep.DNS.DNSSECError == "" && rep.DNS.Error == "" {
			b.add(PriorityLow, "DNS", "Sign the zone with DNSSEC",
				"The zone has no DS record, so responses can be spoofed and DANE cannot be used.",
				"Enable DNSSEC at the DNS provider and publish the DS record at the registrar.")
		}
	}

	return b.sorted()
}

func shortList(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	out := append([]string(nil), list[:n]...)
	out = append(out, fmt.Sprintf("and %d more", len(list)-n))
	return out
}

// netRecommendations builds the client action list for a network scan.
func netRecommendations(rep *NetReport) []Recommendation {
	b := newRecBuilder()
	if rep.RSA != nil && rep.RSA.ServersWithRSA > 0 {
		var all []Result
		for _, h := range rep.Hosts {
			all = append(all, h.Results...)
		}
		prio, detail, action := rsaPriority(all, rep.RSA)
		b.add(prio, "RSA", "Plan the migration from RSA to post-quantum algorithms", detail, action,
			shortList(rep.RSA.Servers, 8)...)
		b.refs("Plan the migration from RSA to post-quantum algorithms",
			"NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)")
	}
	if rep.RSA != nil && (len(rep.RSA.WeakKeys) > 0 || len(rep.RSA.WeakSignatures) > 0) {
		weak := append(append([]string(nil), rep.RSA.WeakKeys...), rep.RSA.WeakSignatures...)
		b.add(PriorityCritical, "RSA", "Replace weak RSA keys and signatures now",
			"Some services use RSA keys below 2048 bits or RSA signatures with SHA-1 or MD5. These are breakable with classical computers today.",
			"Reissue certificates with RSA-2048 or stronger, or move to ECDSA or Ed25519. Disable ssh-rsa host keys and SHA-1 signatures.",
			shortList(weak, 8)...)
		b.refs("Replace weak RSA keys and signatures now",
			"NIST SP 800-57 Part 1", "RFC 8332 (SHA-2 SSH host keys)")
	}
	for _, h := range rep.Hosts {
		for _, op := range h.OpenPorts {
			switch {
			case op.Level == LevelBad:
				b.add(PriorityHigh, "Plaintext", "Replace insecure service: "+op.Service,
					op.Note, "Disable the service or replace it with an encrypted equivalent.", fmt.Sprintf("%s:%d", h.IP, op.Port))
			case op.Level == LevelWarn:
				b.add(PriorityMedium, "Plaintext", "Review exposed service: "+op.Service,
					op.Note, "Restrict access and enable authentication and TLS.", fmt.Sprintf("%s:%d", h.IP, op.Port))
			}
		}
		for _, r := range h.Results {
			if !r.Reachable {
				continue
			}
			where := fmt.Sprintf("%s:%d", r.Host, r.Port)
			if !r.PQKex {
				b.add(PriorityHigh, "Key exchange", "Enable post-quantum key exchange",
					"A reachable TLS or SSH service does not support post-quantum key exchange.",
					"Upgrade the TLS stack or SSH server, then enable X25519MLKEM768 or mlkem768x25519.", where)
			}
			if c := r.Cert; c != nil && !c.Trusted {
				b.add(PriorityLow, "Certificate", "Replace internal certificates",
					"Internal service certificates do not chain to a public root. This is often expected on a private network.",
					"Use an internal CA that clients trust, or install the private root on the clients.", where)
			}
		}
	}
	if len(rep.Hosts) == 0 {
		return nil
	}
	return b.sorted()
}

// usesInFiles formats "3 uses in 2 files" with correct singular forms.
func usesInFiles(uses, files int) string {
	u, f := "uses", "files"
	if uses == 1 {
		u = "use"
	}
	if files == 1 {
		f = "file"
	}
	return fmt.Sprintf("%d %s in %d %s", uses, u, files, f)
}

// codeRecommendations builds the client action list for a code scan.
func codeRecommendations(rep *CodeReport) []Recommendation {
	b := newRecBuilder()
	for _, a := range rep.Algorithms {
		switch {
		case a.Algorithm == "Private key in file":
			b.add(PriorityCritical, "Secret", "Remove private keys from the codebase",
				fmt.Sprintf("%s. %s", usesInFiles(a.Uses, a.Files), a.Advice),
				"Move the key to a secret manager, rotate it, and purge it from version control history.")
		case a.Algorithm == "Plaintext allowed":
			b.add(PriorityCritical, "Encryption in transit", "Require encrypted connections",
				fmt.Sprintf("%s. %s", usesInFiles(a.Uses, a.Files), a.Advice),
				"Change these settings before the next deployment.")
		case a.Algorithm == "Key rotation off":
			b.add(PriorityMedium, "Keys", "Enable automatic key rotation",
				fmt.Sprintf("%s. %s", usesInFiles(a.Uses, a.Files), a.Advice),
				"Set key rotation to on in these definitions.")
		case a.Algorithm == "Old TLS/SSL":
			b.add(PriorityCritical, "TLS", "Require TLS 1.2 or newer",
				fmt.Sprintf("%s. %s", usesInFiles(a.Uses, a.Files), a.Advice),
				"Raise the minimum TLS version, or choose a newer TLS policy, in these settings.")
		case a.Algorithm == "Weak RSA key":
			b.add(PriorityCritical, "Keys", "Use RSA keys of at least 2048 bits",
				fmt.Sprintf("%s. %s", usesInFiles(a.Uses, a.Files), a.Advice),
				"Generate new keys of 3072 bits or more, replace the short ones, and revoke anything they signed.")
		case a.Level == LevelBad:
			b.add(PriorityCritical, "Cryptography", "Replace "+a.Algorithm,
				fmt.Sprintf("%s. %s", usesInFiles(a.Uses, a.Files), a.Advice),
				"Replace it now; this is a problem today, not only after quantum computers arrive.")
		case a.Quantum:
			b.add(PriorityHigh, "Cryptography", "Plan the migration away from "+a.Algorithm,
				fmt.Sprintf("%s. %s", usesInFiles(a.Uses, a.Files), a.Advice),
				"Track each use and replace key exchange first, then signatures.")
		case a.Level == LevelWarn:
			b.add(PriorityMedium, "Cryptography", "Review "+a.Algorithm,
				fmt.Sprintf("%s. %s", usesInFiles(a.Uses, a.Files), a.Advice),
				"Review each use and replace it where it protects data that must stay secret.")
		}
	}
	return b.sorted()
}

// rsaPriority rates the RSA migration. It is high when recorded traffic is
// exposed: RSA key exchange, or a server that uses RSA without post-quantum
// key exchange. When RSA appears only in certificates and signatures on
// servers whose key exchange is already post-quantum, recorded traffic is
// protected and the remaining work, ML-DSA signatures, is a medium-term plan.
func rsaPriority(results []Result, x *RSAExposure) (prio int, detail, action string) {
	exposed := len(x.RSAKeyExchange) > 0
	inList := map[string]bool{}
	for _, s := range x.Servers {
		inList[s] = true
	}
	for _, r := range results {
		if r.Reachable && !r.PQKex && inList[fmt.Sprintf("%s:%d", r.Host, r.Port)] {
			exposed = true
		}
	}
	if exposed {
		return PriorityHigh, fmt.Sprintf("%d of %d reachable servers use RSA keys, RSA signatures or RSA key exchange, and not all of them protect traffic with post-quantum key exchange. RSA is broken by a future quantum computer, and traffic recorded today can be decrypted later. Replace RSA key exchange with a hybrid such as X25519MLKEM768 now, and RSA signatures with ML-DSA (FIPS 204) as support arrives.", x.ServersWithRSA, x.ServersChecked),
			"Enable X25519MLKEM768 on every TLS endpoint and sntrup761x25519 or mlkem768x25519 on SSH. Inventory systems that verify RSA signatures and plan an ML-DSA migration."
	}
	return PriorityMedium, fmt.Sprintf("%d of %d reachable servers use RSA, but only for certificates and signatures: their key exchange is already post-quantum, so recorded traffic stays protected. A quantum computer could later forge RSA signatures, so plan the move to ML-DSA (FIPS 204) once certificate authorities and clients support it.", x.ServersWithRSA, x.ServersChecked),
		"Plan the move of RSA certificates and signatures to ML-DSA, starting with an inventory of the systems that issue and verify them. Keep post-quantum key exchange on."
}
