package main

// Domain-level checks that do not belong to a single TLS connection: email
// authentication (SPF, DMARC, DKIM, MTA-STS), DANE, DNSSEC and CAA. They are
// all non-invasive lookups of public records.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const mtaSTSFetchLimit = 4 * time.Second

// dkimSelectors are the provider-agnostic names most commonly used. DKIM has
// no discovery mechanism, so anything beyond this list cannot be found.
var dkimSelectors = []string{
	"default", "google", "selector1", "selector2", "s1", "s2", "k1", "dkim", "mail", "mandrill",
}

// SPFInfo summarises a domain's SPF policy.
type SPFInfo struct {
	Found    bool     `json:"found"`
	Domain   string   `json:"domain,omitempty"` // where the record was found
	Record   string   `json:"record,omitempty"`
	All      string   `json:"all,omitempty"` // -, ~, ?, + prefixed "all" mechanism
	Lookups  int      `json:"lookups"`
	Problems []string `json:"problems,omitempty"`
}

// DMARCInfo summarises a domain's DMARC policy.
type DMARCInfo struct {
	Found           bool     `json:"found"`
	Domain          string   `json:"domain,omitempty"` // where the record was found
	Record          string   `json:"record,omitempty"`
	Policy          string   `json:"policy,omitempty"`
	SubdomainPolicy string   `json:"subdomain_policy,omitempty"`
	Percent         int      `json:"percent,omitempty"`
	ReportURI       string   `json:"report_uri,omitempty"`
	Problems        []string `json:"problems,omitempty"`
}

// DKIMInfo lists the selectors where a key was found. DKIM selectors cannot
// be enumerated, so a negative result is not proof that DKIM is unused.
type DKIMInfo struct {
	Checked   []string `json:"checked"`
	Selectors []string `json:"selectors,omitempty"`
}

// MTASTSInfo summarises MTA-STS (RFC 8461).
type MTASTSInfo struct {
	DNSRecord string   `json:"dns_record,omitempty"`
	PolicyURL string   `json:"policy_url,omitempty"`
	Mode      string   `json:"mode,omitempty"` // enforce, testing, none
	MaxAge    int      `json:"max_age,omitempty"`
	MX        []string `json:"mx,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// DANEInfo lists TLSA records for the domain's mail exchangers. DANE is only
// effective when the zone is DNSSEC-signed; DNSInfo reports that separately.
type DANEInfo struct {
	Records map[string][]TLSARecord `json:"records,omitempty"` // MX host -> TLSA records
	Error   string                  `json:"error,omitempty"`
}

// DNSInfo summarises DNS-level policy: CAA, DNSSEC and nameservers.
type DNSInfo struct {
	Domain      string      `json:"domain,omitempty"`
	Nameservers []string    `json:"nameservers,omitempty"`
	CAA         []CAARecord `json:"caa,omitempty"`
	CAAFound    bool        `json:"caa_found"`
	CAAName     string      `json:"caa_name,omitempty"` // where the CAA record was found
	CAAError    string      `json:"caa_error,omitempty"`
	DNSSEC      bool        `json:"dnssec"` // a DS record exists; the chain is not validated
	DS          []DSRecord  `json:"ds,omitempty"`
	DNSSECName  string      `json:"dnssec_name,omitempty"` // where the DS record was found
	DNSSECError string      `json:"dnssec_error,omitempty"`
	Error       string      `json:"error,omitempty"`
	Findings    []Finding   `json:"findings,omitempty"`
}

// EmailInfo groups the email-authentication checks.
type EmailInfo struct {
	Domain   string      `json:"domain,omitempty"` // the domain these checks apply to
	SPF      *SPFInfo    `json:"spf,omitempty"`
	DMARC    *DMARCInfo  `json:"dmarc,omitempty"`
	DKIM     *DKIMInfo   `json:"dkim,omitempty"`
	MTASTS   *MTASTSInfo `json:"mta_sts,omitempty"`
	DANE     *DANEInfo   `json:"dane,omitempty"`
	Error    string      `json:"error,omitempty"`
	Findings []Finding   `json:"findings,omitempty"`
}

func (s *Scanner) dnsClient() *dnsClient {
	addr := s.DNSAddr
	if addr == "" {
		addr = defaultDNSAddr()
	}
	return &dnsClient{addr: addr, timeout: min(s.timeout(), 3*time.Second)}
}

// checkDomain runs the email and DNS checks concurrently and returns their
// findings. Failures are reported as notes, never as a claim that a record is
// missing: a resolver outage must not look like a misconfiguration.
func (s *Scanner) checkDomain(ctx context.Context, domain string) (*EmailInfo, *DNSInfo) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()

	email := &EmailInfo{
		Domain: domain,
		SPF:    &SPFInfo{},
		DMARC:  &DMARCInfo{},
		DKIM:   &DKIMInfo{Checked: append([]string(nil), dkimSelectors...)},
		MTASTS: &MTASTSInfo{},
		DANE:   &DANEInfo{},
	}
	dnsInfo := &DNSInfo{Domain: domain}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.checkEmail(ctx, domain, email)
	}()
	go func() {
		defer wg.Done()
		s.checkDNS(ctx, domain, dnsInfo)
	}()
	wg.Wait()

	email.Findings = emailFindings(email)
	dnsInfo.Findings = dnsFindings(dnsInfo)
	for _, f := range append(append([]Finding(nil), email.Findings...), dnsInfo.Findings...) {
		s.logf("%s: %s %s", domain, marks[f.Level], f.Text)
	}
	return email, dnsInfo
}

func (s *Scanner) checkEmail(ctx context.Context, domain string, info *EmailInfo) {
	spf, err := s.lookupSPF(ctx, domain)
	if err != nil {
		info.Error = "SPF: " + err.Error()
		info.SPF = nil
	} else {
		info.SPF = spf
	}
	dmarc, err := s.lookupDMARC(ctx, domain)
	if err != nil {
		info.Error = joinError(info.Error, "DMARC: "+err.Error())
		info.DMARC = nil
	} else {
		info.DMARC = dmarc
	}

	mxs := s.mxHosts(ctx, domain)
	info.DKIM = s.checkDKIM(ctx, domain)
	info.MTASTS = s.checkMTASTS(ctx, domain)
	info.DANE = s.checkDANE(ctx, domain, mxs)
}

// parentDomains lists name and its parent suffixes down to two labels, so a
// policy on the organizational domain is found for a subdomain. It is a
// heuristic: the public suffix list is not embedded.
func parentDomains(name string) []string {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".")
	var out []string
	for i := 0; i <= len(labels)-2; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// lookupSPF checks the domain and its parents. SPF is not formally inherited
// by subdomains, but reporting where the record was found keeps a scan of
// www.example.com from claiming example.com has no SPF.
func (s *Scanner) lookupSPF(ctx context.Context, domain string) (*SPFInfo, error) {
	for _, name := range parentDomains(domain) {
		txt, err := net.DefaultResolver.LookupTXT(ctx, name)
		if err != nil {
			if isDNSNotFound(err) {
				continue
			}
			return nil, err
		}
		if info := parseSPF(txt); info.Found {
			info.Domain = name
			return info, nil
		}
	}
	return &SPFInfo{}, nil
}

// lookupDMARC follows the DMARC organizational-domain fallback (RFC 7489,
// section 3.2) down to two labels.
func (s *Scanner) lookupDMARC(ctx context.Context, domain string) (*DMARCInfo, error) {
	for _, name := range parentDomains(domain) {
		txt, err := net.DefaultResolver.LookupTXT(ctx, "_dmarc."+name)
		if err != nil {
			if isDNSNotFound(err) {
				continue
			}
			return nil, err
		}
		if info := parseDMARC(txt); info.Found {
			info.Domain = name
			return info, nil
		}
	}
	return &DMARCInfo{}, nil
}

// isDNSNotFound distinguishes a missing record from a resolver failure. A
// missing record is a finding; a dead resolver is not.
func isDNSNotFound(err error) bool {
	var d *net.DNSError
	return errors.As(err, &d) && d.IsNotFound
}

func (s *Scanner) mxHosts(ctx context.Context, domain string) []string {
	mxs, _ := net.DefaultResolver.LookupMX(ctx, domain)
	var out []string
	seen := map[string]bool{}
	for _, mx := range mxs {
		h := strings.ToLower(strings.TrimSuffix(mx.Host, "."))
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
		if len(out) == maxMXHosts {
			break
		}
	}
	return out
}

func parseSPF(records []string) *SPFInfo {
	info := &SPFInfo{}
	var matches []string
	for _, r := range records {
		r = strings.TrimSpace(r)
		if strings.HasPrefix(strings.ToLower(r), "v=spf1") {
			matches = append(matches, r)
		}
	}
	if len(matches) == 0 {
		return info
	}
	info.Found = true
	info.Record = matches[0]
	if len(matches) > 1 {
		info.Problems = append(info.Problems, "more than one SPF record")
	}
	fields := strings.Fields(matches[0])
	ptr := false
	for _, f := range fields[1:] {
		lf := strings.ToLower(f)
		if q, ok := spfAll(lf); ok {
			info.All = string(q) + "all"
			continue
		}
		name := lf
		if i := strings.IndexAny(name, ":=/"); i >= 0 {
			name = name[:i]
		}
		name = strings.TrimLeft(name, "+-~?")
		switch name {
		case "include", "a", "mx", "ptr", "exists":
			info.Lookups++
			if name == "ptr" {
				ptr = true
			}
		}
		if strings.HasPrefix(lf, "redirect=") {
			info.Lookups++
		}
	}
	if ptr {
		info.Problems = append(info.Problems, "uses the deprecated ptr mechanism")
	}
	if info.Lookups > 10 {
		info.Problems = append(info.Problems, fmt.Sprintf("needs %d DNS lookups; the SPF limit is 10", info.Lookups))
	}
	if info.All == "" {
		info.Problems = append(info.Problems, "has no all mechanism")
	}
	if info.All == "+all" {
		info.Problems = append(info.Problems, "allows every sender (+all)")
	}
	if info.All == "?all" {
		info.Problems = append(info.Problems, "expresses no opinion about unlisted senders (?all)")
	}
	return info
}

// spfAll reports the qualifier of an SPF "all" mechanism.
func spfAll(field string) (byte, bool) {
	field = strings.ToLower(field)
	if field == "all" {
		return '+', true
	}
	if len(field) == 4 && field[1:] == "all" && strings.ContainsRune("+-~?", rune(field[0])) {
		return field[0], true
	}
	return 0, false
}

func parseDMARC(records []string) *DMARCInfo {
	info := &DMARCInfo{Percent: 100}
	var matches []string
	for _, r := range records {
		r = strings.TrimSpace(r)
		if strings.HasPrefix(strings.ToLower(r), "v=dmarc1") {
			matches = append(matches, r)
		}
	}
	if len(matches) == 0 {
		return info
	}
	info.Found = true
	info.Record = matches[0]
	if len(matches) > 1 {
		info.Problems = append(info.Problems, "more than one DMARC record")
	}
	for _, tag := range strings.Split(matches[0], ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(tag), "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "p":
			info.Policy = strings.ToLower(v)
		case "sp":
			info.SubdomainPolicy = strings.ToLower(v)
		case "pct":
			fmt.Sscanf(v, "%d", &info.Percent)
		case "rua":
			info.ReportURI = v
		}
	}
	if info.Policy == "" {
		info.Problems = append(info.Problems, "has no p= policy")
	}
	if info.Percent < 100 {
		info.Problems = append(info.Problems, fmt.Sprintf("applies to only %d%% of messages", info.Percent))
	}
	return info
}

// dkimKeyPresent reports whether a TXT record is a DKIM key with a non-empty
// public key. A record with "p=" and nothing after it marks a revoked selector,
// not a usable key.
func dkimKeyPresent(record string) bool {
	for _, tag := range strings.Split(record, ";") {
		tag = strings.TrimSpace(tag)
		i := strings.IndexByte(tag, '=')
		if i < 0 || !strings.EqualFold(strings.TrimSpace(tag[:i]), "p") {
			continue
		}
		return strings.TrimSpace(tag[i+1:]) != ""
	}
	return false
}

func (s *Scanner) checkDKIM(ctx context.Context, domain string) *DKIMInfo {
	info := &DKIMInfo{Checked: append([]string(nil), dkimSelectors...)}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, 4)
	)
	for _, sel := range dkimSelectors {
		wg.Add(1)
		go func(sel string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			records, err := net.DefaultResolver.LookupTXT(ctx, sel+"._domainkey."+domain)
			if err != nil {
				return
			}
			for _, r := range records {
				if dkimKeyPresent(r) {
					mu.Lock()
					info.Selectors = append(info.Selectors, sel)
					mu.Unlock()
					return
				}
			}
		}(sel)
	}
	wg.Wait()
	sort.Strings(info.Selectors)
	return info
}

func (s *Scanner) checkMTASTS(ctx context.Context, domain string) *MTASTSInfo {
	info := &MTASTSInfo{}
	records, err := net.DefaultResolver.LookupTXT(ctx, "_mta-sts."+domain)
	if err != nil {
		if !isDNSNotFound(err) {
			info.Error = err.Error()
		}
		return info
	}
	for _, r := range records {
		r = strings.TrimSpace(r)
		if strings.HasPrefix(strings.ToLower(r), "v=stsv1") {
			info.DNSRecord = r
			break
		}
	}
	if info.DNSRecord == "" {
		return info
	}

	info.PolicyURL = "https://mta-sts." + domain + "/.well-known/mta-sts.txt"
	ctx, cancel := context.WithTimeout(ctx, min(s.timeout(), mtaSTSFetchLimit))
	defer cancel()
	client := s.httpClient("mta-sts."+domain, false, true)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.PolicyURL, nil)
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
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		info.Error = "policy returned HTTP " + resp.Status
		return info
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		info.Error = err.Error()
		return info
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, ":"); ok {
			v = strings.TrimSpace(v)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "mode":
				info.Mode = strings.ToLower(v)
			case "max_age":
				fmt.Sscanf(v, "%d", &info.MaxAge)
			case "mx":
				info.MX = append(info.MX, strings.ToLower(strings.TrimSuffix(v, ".")))
			}
		}
	}
	if info.Mode == "" {
		info.Error = "policy has no mode"
	}
	return info
}

func (s *Scanner) checkDANE(ctx context.Context, domain string, mxs []string) *DANEInfo {
	info := &DANEInfo{Records: map[string][]TLSARecord{}}
	c := s.dnsClient()
	if c.addr == "" {
		info.Error = "no DNS resolver available"
		return info
	}
	if len(mxs) == 0 {
		return info
	}
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		sem      = make(chan struct{}, 3)
		firstErr error
	)
	for _, mx := range mxs {
		wg.Add(1)
		go func(mx string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			records, err := c.lookupTLSA(ctx, "_25._tcp."+mx)
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			if len(records) > 0 {
				mu.Lock()
				info.Records[mx] = records
				mu.Unlock()
			}
		}(mx)
	}
	wg.Wait()
	if len(info.Records) == 0 && firstErr != nil {
		info.Error = firstErr.Error()
	}
	return info
}

func (s *Scanner) checkDNS(ctx context.Context, domain string, info *DNSInfo) {
	if ns, err := net.DefaultResolver.LookupNS(ctx, domain); err == nil {
		for _, n := range ns {
			info.Nameservers = append(info.Nameservers, strings.TrimSuffix(n.Host, "."))
		}
		sort.Strings(info.Nameservers)
	}
	c := s.dnsClient()
	if c.addr == "" {
		info.Error = "no DNS resolver available"
		return
	}
	if caa, name, err := c.lookupCAAParents(ctx, domain); err != nil {
		info.CAAError = err.Error()
	} else {
		info.CAA = caa
		info.CAAFound = len(caa) > 0
		info.CAAName = name
	}
	if ds, name, err := c.lookupDSParents(ctx, domain); err != nil {
		info.DNSSECError = err.Error()
	} else {
		info.DS = ds
		info.DNSSEC = len(ds) > 0
		info.DNSSECName = name
	}
}

// lookupCAAParents follows CAA tree climbing (RFC 8659, section 3): a record
// on a parent applies when the child has none.
func (c *dnsClient) lookupCAAParents(ctx context.Context, domain string) ([]CAARecord, string, error) {
	for _, name := range parentDomains(domain) {
		records, err := c.lookupCAA(ctx, name)
		if err != nil {
			return nil, "", err
		}
		if len(records) > 0 {
			return records, name, nil
		}
	}
	return nil, "", nil
}

// lookupDSParents finds the closest DS record, which marks the zone that is
// actually signed rather than a subdomain with no delegation.
func (c *dnsClient) lookupDSParents(ctx context.Context, domain string) ([]DSRecord, string, error) {
	for _, name := range parentDomains(domain) {
		records, err := c.lookupDS(ctx, name)
		if err != nil {
			return nil, "", err
		}
		if len(records) > 0 {
			return records, name, nil
		}
	}
	return nil, "", nil
}

func joinError(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}

func emailFindings(info *EmailInfo) []Finding {
	var out []Finding
	add := func(level, format string, args ...any) {
		out = append(out, Finding{level, fmt.Sprintf(format, args...)})
	}
	if info.Error != "" {
		add(LevelInfo, "Some email checks could not run: %s.", info.Error)
	}

	if info.SPF != nil {
		switch {
		case !info.SPF.Found:
			add(LevelWarn, "No SPF record. Anyone can send mail claiming to come from this domain.")
		case len(info.SPF.Problems) > 0:
			add(LevelWarn, "SPF problems: %s.", strings.Join(info.SPF.Problems, "; "))
		case info.SPF.All == "-all":
			add(LevelGood, "SPF rejects unlisted senders (-all)%s.", atName(info.SPF.Domain, info.Domain))
		default:
			add(LevelInfo, "SPF uses %s, a soft policy. -all is stricter%s.", info.SPF.All, atName(info.SPF.Domain, info.Domain))
		}
	}

	if info.DMARC != nil {
		switch {
		case !info.DMARC.Found:
			add(LevelWarn, "No DMARC record. Receivers have no policy for forged mail from this domain.")
		case len(info.DMARC.Problems) > 0:
			add(LevelWarn, "DMARC problems: %s.", strings.Join(info.DMARC.Problems, "; "))
		case info.DMARC.Policy == "reject":
			add(LevelGood, "DMARC rejects forged mail (p=reject)%s.", atName(info.DMARC.Domain, info.Domain))
		case info.DMARC.Policy == "quarantine":
			add(LevelInfo, "DMARC quarantines forged mail (p=quarantine)%s.", atName(info.DMARC.Domain, info.Domain))
		default:
			add(LevelWarn, "DMARC policy is p=%s, which only monitors%s.", info.DMARC.Policy, atName(info.DMARC.Domain, info.Domain))
		}
	}

	if info.DKIM != nil {
		switch {
		case len(info.DKIM.Selectors) > 0:
			add(LevelGood, "DKIM keys found for selector(s): %s.", strings.Join(info.DKIM.Selectors, ", "))
		default:
			add(LevelInfo, "No DKIM key found at the %d common selectors. Selectors cannot be enumerated, so this is not proof that DKIM is unused.", len(info.DKIM.Checked))
		}
	}

	if info.MTASTS != nil {
		switch {
		case info.MTASTS.DNSRecord == "" && info.MTASTS.Error != "":
			add(LevelInfo, "MTA-STS could not be checked: %s.", info.MTASTS.Error)
		case info.MTASTS.DNSRecord == "":
			add(LevelInfo, "No MTA-STS policy. SMTP TLS is opportunistic unless the sending server is pinned another way.")
		case info.MTASTS.Error != "":
			add(LevelWarn, "MTA-STS policy could not be fetched: %s.", info.MTASTS.Error)
		case info.MTASTS.Mode == "enforce":
			add(LevelGood, "MTA-STS enforces TLS for inbound mail (mode %s, max_age %d).", info.MTASTS.Mode, info.MTASTS.MaxAge)
		case info.MTASTS.Mode == "testing":
			add(LevelInfo, "MTA-STS is in testing mode and does not enforce TLS yet.")
		default:
			add(LevelWarn, "MTA-STS mode is %q, which does not protect mail.", info.MTASTS.Mode)
		}
	}

	if info.DANE != nil {
		switch {
		case len(info.DANE.Records) > 0:
			var mx []string
			for h := range info.DANE.Records {
				mx = append(mx, h)
			}
			sort.Strings(mx)
			add(LevelGood, "DANE TLSA records exist for %s. They are only effective if the zone is DNSSEC-signed.", strings.Join(mx, ", "))
		case info.DANE.Error != "":
			add(LevelInfo, "DANE could not be checked: %s.", info.DANE.Error)
		default:
			add(LevelInfo, "No DANE TLSA records for the mail exchangers. DANE would let senders verify the mail server certificate.")
		}
	}
	return out
}

func dnsFindings(info *DNSInfo) []Finding {
	var out []Finding
	add := func(level, format string, args ...any) {
		out = append(out, Finding{level, fmt.Sprintf(format, args...)})
	}
	switch {
	case info.CAAFound:
		var tags []string
		for _, c := range info.CAA {
			tags = append(tags, c.Tag+"="+c.Value)
		}
		add(LevelGood, "CAA restricts certificate issuance%s: %s.", atName(info.CAAName, info.Domain), strings.Join(tags, ", "))
	case info.CAAError != "":
		add(LevelInfo, "CAA could not be checked: %s.", info.CAAError)
	case info.Error != "":
		add(LevelInfo, "CAA could not be checked: %s.", info.Error)
	default:
		add(LevelInfo, "No CAA record. Any certificate authority may issue a certificate for this domain.")
	}
	switch {
	case info.DNSSEC:
		add(LevelGood, "A DS record exists%s, so the zone is DNSSEC-signed. pqscan does not validate the chain.", atName(info.DNSSECName, info.Domain))
	case info.DNSSECError != "":
		add(LevelInfo, "DNSSEC could not be checked: %s.", info.DNSSECError)
	case info.Error != "":
		add(LevelInfo, "DNSSEC could not be checked: %s.", info.Error)
	default:
		add(LevelInfo, "No DS record, so the zone is not DNSSEC-signed and DANE cannot be used.")
	}
	return out
}

// atName notes that a record was found on a parent domain.
func atName(found, checked string) string {
	if found != "" && found != checked {
		return " (record at " + found + ")"
	}
	return ""
}
