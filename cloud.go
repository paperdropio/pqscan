package main

// Cloud inventory. pqscan asks the provider's own command-line tool (aws, az
// or gcloud) for read-only metadata about keys, certificates, TLS policies
// and endpoints, using whatever sign-in that tool already has. It never asks
// for secret values or private key material, and it changes nothing.
//
// With -probe it also connects to the endpoints the inventory found and
// network-scans the private addresses of running instances, which only
// reaches them when pqscan runs inside the cloud network.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cloudCallTimeout = 90 * time.Second
	cloudParallel    = 8 // concurrent CLI processes
	cloudProbeLimit  = 8 // concurrent endpoint probes
)

// Providers and the command-line tool each one needs.
var cloudCLIs = map[string]string{"aws": "aws", "azure": "az", "gcp": "gcloud"}

var cloudNames = map[string]string{"aws": "AWS", "azure": "Azure", "gcp": "Google Cloud"}

// cliRunner runs a command and returns its standard output. Tests replace it.
type cliRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, cloudCallTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	// No pagers or interactive prompts: pqscan reads the output itself.
	cmd.Env = append(os.Environ(), "AWS_PAGER=", "CLOUDSDK_CORE_DISABLE_PROMPTS=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, errors.New("timed out")
		}
		if msg := cliError(stderr.String()); msg != "" {
			return nil, errors.New(msg)
		}
		return nil, err
	}
	return out, nil
}

// cliError picks the most useful line of a command's error output.
func cliError(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(strings.ToLower(line), "warning") {
			continue
		}
		if r := []rune(line); len(r) > 200 {
			line = string(r[:200]) + "…"
		}
		return line
	}
	return ""
}

// CloudOptions controls a cloud scan.
type CloudOptions struct {
	Regions string    // AWS only: "" for the configured region, "all", or a list
	Probe   bool      // also connect to endpoints and scan instance addresses
	Run     cliRunner // nil runs the real command-line tools
}

// CloudReport is the result of a cloud scan.
type CloudReport struct {
	Provider        string           `json:"provider"`
	Account         string           `json:"account"` // AWS account, Azure subscription or GCP project
	Identity        string           `json:"identity,omitempty"`
	Regions         []string         `json:"regions,omitempty"`
	Summary         string           `json:"summary"`
	Risk            string           `json:"risk"`
	Recommendations []Recommendation `json:"recommendations,omitempty"`
	Assets          []CloudAsset     `json:"assets"`
	EndpointsFound  int              `json:"endpoints_found"`
	InstancesFound  int              `json:"instances_found"`
	Endpoints       []Result         `json:"endpoints,omitempty"` // with -probe
	Network         *NetReport       `json:"network,omitempty"`   // with -probe: instances' private addresses
	Skipped         []string         `json:"skipped,omitempty"`   // checks that could not run
	Caveats         []string         `json:"caveats"`
	ScannedAt       time.Time        `json:"scanned_at"`
	DurationMS      int64            `json:"duration_ms"`
}

// CloudAsset is one key, certificate, policy or setting found in the account.
type CloudAsset struct {
	Service   string    `json:"service"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Region    string    `json:"region,omitempty"`
	Algorithm string    `json:"algorithm,omitempty"` // key type, policy name or minimum TLS version
	Level     string    `json:"level"`               // worst finding
	Quantum   bool      `json:"quantum_vulnerable"`
	Findings  []Finding `json:"findings"`

	recs []cloudRec
}

type cloudRec struct {
	priority                    int
	area, title, detail, action string
}

func (a *CloudAsset) note(level, text string) {
	a.Findings = append(a.Findings, Finding{level, text})
	if a.Level == "" || levelOrder[level] < levelOrder[a.Level] {
		a.Level = level
	}
}

func (a *CloudAsset) rec(priority int, area, title, detail, action string) {
	a.recs = append(a.recs, cloudRec{priority, area, title, detail, action})
}

func (a *CloudAsset) label() string {
	s := a.Service + " " + a.Name
	if a.Region != "" {
		s += " (" + a.Region + ")"
	}
	return s
}

// cloudCollector gathers results from many concurrent CLI calls.
type cloudCollector struct {
	run cliRunner
	sem chan struct{}
	now time.Time

	mu        sync.Mutex
	assets    []CloudAsset
	skipped   []string
	endpoints []target
	seen      map[string]bool
	hosts     []netip.Addr
}

func newCloudCollector(run cliRunner, now time.Time) *cloudCollector {
	return &cloudCollector{run: run, sem: make(chan struct{}, cloudParallel), now: now, seen: map[string]bool{}}
}

// must runs a command and decodes its JSON output into out.
func (c *cloudCollector) must(ctx context.Context, out any, name string, args ...string) error {
	c.sem <- struct{}{}
	data, err := c.run(ctx, name, args...)
	<-c.sem
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		data = []byte("null")
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("unexpected output: %v", err)
	}
	return nil
}

// call is must for optional checks: a failure is recorded as skipped and the
// scan carries on.
func (c *cloudCollector) call(ctx context.Context, what string, out any, name string, args ...string) bool {
	if err := c.must(ctx, out, name, args...); err != nil {
		c.mu.Lock()
		c.skipped = append(c.skipped, what+": "+err.Error())
		c.mu.Unlock()
		return false
	}
	return true
}

func (c *cloudCollector) add(a CloudAsset) {
	if a.Level == "" {
		a.Level = LevelGood
	}
	c.mu.Lock()
	c.assets = append(c.assets, a)
	c.mu.Unlock()
}

// endpoint records a TLS endpoint for -probe.
func (c *cloudCollector) endpoint(host string, port int, source string) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || port <= 0 || port > 65535 {
		return
	}
	key := host + ":" + strconv.Itoa(port)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	t := portTarget(host, port)
	if _, plain := plaintextPorts[port]; plain {
		return
	}
	t.Service = source + ", " + t.Service
	c.endpoints = append(c.endpoints, t)
}

// host records an instance's private address for -probe.
func (c *cloudCollector) host(ip string) {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return
	}
	a = a.Unmap()
	c.mu.Lock()
	if !slices.Contains(c.hosts, a) {
		c.hosts = append(c.hosts, a)
	}
	c.mu.Unlock()
}

// parallel runs each function in its own goroutine and waits for all.
func parallel(fns ...func()) {
	var wg sync.WaitGroup
	for _, f := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}
	wg.Wait()
}

// ScanCloud inventories one cloud account and, with opt.Probe, connects to
// what it found.
func (s *Scanner) ScanCloud(ctx context.Context, provider string, opt CloudOptions) (*CloudReport, error) {
	start := time.Now()
	cli, ok := cloudCLIs[provider]
	if !ok {
		return nil, fmt.Errorf("unknown cloud %q: use aws, azure or gcp", provider)
	}
	run := opt.Run
	if run == nil {
		if _, err := exec.LookPath(cli); err != nil {
			return nil, fmt.Errorf("the %s command-line tool is not installed or not on PATH; install it and sign in first", cli)
		}
		run = execRunner
	}
	if s.Progress != nil {
		inner := run
		run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			label := name
			for _, a := range args { // "aws kms list-keys", without flags
				if strings.HasPrefix(a, "-") || len(strings.Fields(label)) >= 4 {
					break
				}
				label += " " + a
			}
			id := fmt.Sprintf("%s #%p", label, &args)
			s.Progress.Begin(id)
			defer s.Progress.End(id)
			return inner(ctx, name, args...)
		}
		s.Progress.Stage("Reading "+cloudNames[provider]+" inventory (read-only)", 0, "calls")
	}
	if s.Log != nil {
		inner := run
		run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			t := time.Now()
			out, err := inner(ctx, name, args...)
			cmd := name + " " + strings.Join(args, " ")
			if err != nil {
				s.logf("%s: failed after %.1fs: %s", cmd, time.Since(t).Seconds(), firstLine(err.Error()))
			} else {
				s.logf("%s: ok, %.1fs, %s", cmd, time.Since(t).Seconds(), countJSON(out))
			}
			return out, err
		}
		s.logf("using the %s command-line tool with its current sign-in; read-only list and describe calls", cli)
	}
	c := newCloudCollector(run, start)
	rep := &CloudReport{Provider: provider}

	var err error
	switch provider {
	case "aws":
		err = scanAWS(ctx, c, rep, opt.Regions)
	case "azure":
		err = scanAzure(ctx, c, rep)
	case "gcp":
		err = scanGCP(ctx, c, rep)
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sort.SliceStable(c.assets, func(i, j int) bool {
		a, b := c.assets[i], c.assets[j]
		if levelOrder[a.Level] != levelOrder[b.Level] {
			return levelOrder[a.Level] < levelOrder[b.Level]
		}
		if a.Service != b.Service {
			return a.Service < b.Service
		}
		return a.label() < b.label()
	})
	sort.Strings(c.skipped)
	sort.Slice(c.endpoints, func(i, j int) bool {
		if c.endpoints[i].Host != c.endpoints[j].Host {
			return c.endpoints[i].Host < c.endpoints[j].Host
		}
		return c.endpoints[i].Port < c.endpoints[j].Port
	})
	slices.SortFunc(c.hosts, func(a, b netip.Addr) int { return a.Compare(b) })
	rep.Assets = c.assets
	if rep.Assets == nil {
		rep.Assets = []CloudAsset{}
	}
	rep.Skipped = c.skipped
	rep.EndpointsFound = len(c.endpoints)
	rep.InstancesFound = len(c.hosts)

	s.logf("inventory done: %d assets, %d endpoints, %d instance addresses, %d checks skipped",
		len(rep.Assets), len(c.endpoints), len(c.hosts), len(c.skipped))
	if opt.Probe {
		s.logf("probing %d endpoints and scanning %d instance addresses", len(c.endpoints), len(c.hosts))
		// Everything here came from the client's own account, and internal
		// endpoints resolve to private addresses.
		ps := *s
		ps.AllowPrivate = true
		rep.Endpoints = make([]Result, len(c.endpoints))
		s.Progress.Stage("Probing endpoints", len(c.endpoints), "endpoints")
		sem := make(chan struct{}, cloudProbeLimit)
		var wg sync.WaitGroup
		for i, t := range c.endpoints {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				name := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
				s.Progress.Begin(name)
				rep.Endpoints[i] = ps.probe(ctx, t)
				s.Progress.End(name)
			}()
		}
		wg.Wait()
		if len(c.hosts) > 0 {
			hosts := c.hosts[:min(len(c.hosts), maxNetHosts)]
			var nets []netip.Prefix
			for _, h := range hosts {
				nets = append(nets, netip.PrefixFrom(h, h.BitLen()))
			}
			nr, err := ps.ScanNetwork(ctx, nets, s.Ports)
			if err != nil {
				rep.Skipped = append(rep.Skipped, "network scan of instances: "+err.Error())
			} else {
				rep.Network = nr
			}
			if len(c.hosts) > maxNetHosts {
				rep.Skipped = append(rep.Skipped, fmt.Sprintf("network scan of instances: only the first %d of %d addresses were scanned", maxNetHosts, len(c.hosts)))
			}
		}
	}

	rep.Recommendations = cloudRecommendations(rep)
	rep.Risk = riskLevel(rep.Recommendations)
	rep.Summary = cloudSummary(rep, opt.Probe)
	rep.Caveats = cloudCaveats(provider)
	rep.ScannedAt = start.UTC().Truncate(time.Second)
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

// Assessments shared by the providers.

const (
	recPQPolicy  = "Switch load balancers and CDNs to post-quantum TLS"
	recMinTLS    = "Require TLS 1.2 or newer"
	recPlaintext = "Require encrypted connections"
	recRotation  = "Enable automatic key rotation"
)

// assessKey judges a key by its family ("rsa", "ec", "symmetric", "hmac",
// "pq" or anything else), size in bits if known, and use ("encrypt",
// "agree", "sign" or ""). offer names the provider's post-quantum signing
// keys, if it has them.
func assessKey(a *CloudAsset, family string, bits int, usage, offer string) {
	switch family {
	case "pq":
		a.note(LevelGood, "Post-quantum key.")
	case "symmetric":
		if bits > 0 && bits < 256 {
			a.note(LevelInfo, fmt.Sprintf("Symmetric AES-%d key. Secure today; AES-256 is the conservative choice for data that must stay secret for decades.", bits))
		} else {
			a.note(LevelGood, "Symmetric key: not broken by a quantum computer.")
		}
	case "hmac":
		a.note(LevelGood, "HMAC key: not broken by a quantum computer.")
	case "rsa", "ec":
		a.Quantum = true
		name := "RSA"
		if family == "ec" {
			name = "Elliptic-curve"
		}
		if family == "rsa" && bits > 0 && bits < 2048 {
			a.note(LevelBad, fmt.Sprintf("RSA-%d is too short and can be broken with classical computers today.", bits))
			a.rec(PriorityCritical, "Keys", "Replace weak RSA keys",
				"RSA keys under 2048 bits can be broken with classical computers today.",
				"Create a replacement key of at least 3072 bits, or a post-quantum key where the service offers one, move users to it and disable the old key.")
		}
		if usage == "encrypt" || usage == "agree" {
			a.note(LevelWarn, name+" key used for encryption or key agreement. Data protected with it today can be recorded and decrypted once a quantum computer exists.")
			a.rec(PriorityHigh, "Keys", "Move encryption and key-agreement keys off RSA and elliptic curves",
				"Asymmetric encryption and key-agreement keys are exposed to harvest-now, decrypt-later attacks: data recorded today can be decrypted later.",
				"Use ML-KEM (FIPS 203) or a hybrid where the service supports it. Where it does not, encrypt data with symmetric keys, which quantum computers do not break.")
		} else {
			a.note(LevelWarn, name+" signing key. A quantum computer could forge its signatures.")
			action := "Find what verifies these signatures, then plan a move to ML-DSA (FIPS 204)."
			if offer != "" {
				action += " " + offer
			}
			a.rec(PriorityMedium, "Keys", "Plan the move of signing keys to ML-DSA",
				"RSA and elliptic-curve signatures can be forged by a quantum computer. Past signatures cannot be forged retroactively, so this is less urgent than key exchange.",
				action)
		}
	default:
		a.note(LevelInfo, "Key type not recognised; review it by hand.")
	}
}

// assessCert judges a certificate by key family, key size and expiry.
func assessCert(a *CloudAsset, family string, bits int, notAfter, now time.Time) {
	if family == "rsa" && bits > 0 && bits < 2048 {
		a.note(LevelBad, fmt.Sprintf("RSA-%d certificate key is too short and can be broken today.", bits))
		a.rec(PriorityCritical, "Certificates", "Reissue certificates with weak keys",
			"Certificate keys under 2048 bits can be broken with classical computers today.",
			"Reissue with ECDSA P-256 or RSA-3072 or stronger.")
	}
	if !notAfter.IsZero() {
		left := notAfter.Sub(now)
		days := int(left / (24 * time.Hour))
		switch {
		case left < 0:
			a.note(LevelBad, "Expired on "+notAfter.Format("2006-01-02")+".")
			a.rec(PriorityHigh, "Certificates", "Renew or remove expired certificates",
				"Expired certificates break connections and clutter the inventory.",
				"Renew certificates that are in use and delete the rest.")
		case days <= expirySoonDays:
			a.note(LevelWarn, fmt.Sprintf("Expires in %d days (%s).", days, notAfter.Format("2006-01-02")))
			a.rec(PriorityHigh, "Certificates", "Renew certificates that expire soon",
				fmt.Sprintf("Some certificates expire within %d days.", expirySoonDays),
				"Renew them, and prefer managed or automatically renewed certificates.")
		}
	}
	if family == "rsa" || family == "ec" {
		a.Quantum = true
		a.note(LevelInfo, "Classical certificate. Expected: public certificate authorities do not issue post-quantum certificates yet.")
	}
}

var tlsVersionRE = regexp.MustCompile(`^(?:TLS)?V?_?1[._]([0-3])$`)

// minTLSVersion normalises the many spellings of a minimum TLS version
// ("TLS1_0", "1.2", "TLS_1_1", "TLSv1_2") to "1.0" to "1.3". It returns ""
// for unset values and "?" for anything it does not recognise.
func minTLSVersion(v string) string {
	u := strings.ToUpper(strings.TrimSpace(v))
	switch {
	case u == "" || u == "NONE":
		return ""
	case strings.HasPrefix(u, "SSL"):
		return "SSL 3.0"
	}
	if m := tlsVersionRE.FindStringSubmatch(u); m != nil {
		return "1." + m[1]
	}
	return "?"
}

// assessMinTLS judges a minimum TLS version setting. unset is what an empty
// value means for this service, or "" if that is not known.
func assessMinTLS(a *CloudAsset, raw, unset string) {
	v := minTLSVersion(raw)
	label := raw
	if v == "" {
		label = "not set"
		if unset != "" {
			v, label = unset, "not set, so "+unset
		}
	}
	if a.Algorithm == "" {
		a.Algorithm = "minimum TLS: " + label
	}
	switch v {
	case "SSL 3.0", "1.0", "1.1":
		name := "TLS " + v
		if v == "SSL 3.0" {
			name = v
		}
		a.note(LevelWarn, "Allows "+name+" connections, which are deprecated (RFC 8996).")
		a.rec(PriorityMedium, "TLS", recMinTLS,
			"Some services still accept TLS 1.0 or 1.1. Post-quantum key exchange requires TLS 1.3, and the old versions are deprecated.",
			"Set the minimum TLS version to 1.2, and to 1.3 where all clients support it.")
	case "1.2", "1.3":
		a.note(LevelGood, "Requires TLS "+v+" or newer.")
	case "":
		a.note(LevelInfo, "Minimum TLS version is not set; the service default applies.")
	default:
		a.note(LevelInfo, "Minimum TLS version "+raw+" not recognised.")
	}
}

// assessPlaintext records a setting that allows unencrypted connections.
func assessPlaintext(a *CloudAsset, text string) {
	a.note(LevelBad, text)
	a.rec(PriorityHigh, "Encryption in transit", recPlaintext,
		"Some services accept unencrypted connections, so data and credentials can cross the network in clear text.",
		"Require HTTPS or TLS on every service and disable plaintext ports.")
}

// assessRotation records a symmetric key without automatic rotation.
func assessRotation(a *CloudAsset) {
	a.note(LevelWarn, "Automatic key rotation is off.")
	a.rec(PriorityMedium, "Keys", recRotation,
		"Customer-managed symmetric keys without automatic rotation keep using the same key material indefinitely.",
		"Turn on automatic rotation, yearly or more often.")
}

// assessSSHKey judges an SSH public key by its type, e.g. "ssh-rsa" or "rsa".
func assessSSHKey(a *CloudAsset, keyType string) {
	t := strings.ToLower(strings.TrimPrefix(strings.ToLower(keyType), "ssh-"))
	a.Quantum = true
	switch {
	case strings.Contains(t, "rsa"):
		a.note(LevelInfo, "RSA SSH key. Prefer Ed25519 for new keys. No standard post-quantum SSH authentication key exists yet, so there is nothing to migrate to today.")
		a.rec(PriorityLow, "SSH", "Prefer Ed25519 over RSA for SSH keys",
			"RSA SSH keys are larger and slower than Ed25519 and offer no extra protection against quantum computers.",
			"Create new SSH keys as Ed25519 and retire RSA keys as they are rotated.")
	case strings.Contains(t, "dss") || t == "dsa":
		a.note(LevelBad, "DSA SSH key, which current OpenSSH no longer accepts.")
		a.rec(PriorityHigh, "SSH", "Replace DSA SSH keys", "DSA keys are obsolete and insecure.", "Replace them with Ed25519 keys.")
	case strings.Contains(t, "ed25519"), strings.Contains(t, "ecdsa"):
		a.note(LevelInfo, "Elliptic-curve SSH key. No standard post-quantum SSH authentication key exists yet.")
	default:
		a.Quantum = false
		a.note(LevelInfo, "SSH key type "+keyType+" not recognised.")
	}
}

// pqDecidedByProvider notes that post-quantum support on a managed endpoint
// can only be seen by connecting to it.
func pqDecidedByProvider(a *CloudAsset, provider string) {
	a.note(LevelInfo, "Whether post-quantum key exchange is negotiated is decided by "+provider+"; run with -probe to check.")
}

// certKey describes a DER or PEM certificate: key family, bits and expiry.
func certKey(der []byte) (family string, bits int, desc string, notAfter time.Time, ok bool) {
	if block, _ := pem.Decode(der); block != nil {
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", 0, "", time.Time{}, false
	}
	alg, desc, _ := describeKey(cert.PublicKey)
	switch alg {
	case "RSA":
		family = "rsa"
		fmt.Sscanf(desc, "RSA %d", &bits)
	case "ECDSA", "Ed25519":
		family = "ec"
	}
	return family, bits, desc, cert.NotAfter, true
}

// decodeB64 accepts standard and URL-safe base64, padded or not.
func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

// modulusBits is the size of an RSA modulus given in base64.
func modulusBits(n string) int {
	b, err := decodeB64(n)
	if err != nil {
		return 0
	}
	return new(big.Int).SetBytes(b).BitLen()
}

// parseCloudTime reads a timestamp that a CLI printed as an ISO 8601 string
// or as seconds since 1970.
func parseCloudTime(raw json.RawMessage) time.Time {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05-07:00"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t
			}
		}
		return time.Time{}
	}
	var f float64
	if json.Unmarshal(raw, &f) == nil && f > 0 {
		sec := int64(f)
		return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC()
	}
	return time.Time{}
}

func lastPathPart(s string) string {
	s = strings.TrimRight(s, "/")
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// Report.

func cloudRecommendations(rep *CloudReport) []Recommendation {
	b := newRecBuilder()
	for _, a := range rep.Assets {
		for _, r := range a.recs {
			b.add(r.priority, r.area, r.title, r.detail, r.action, a.label())
		}
	}
	for _, r := range rep.Endpoints {
		if r.Reachable && !r.PQKex {
			b.add(PriorityHigh, "Key exchange", "Enable post-quantum key exchange",
				"Endpoints found in the cloud account do not negotiate post-quantum key exchange.",
				"Switch the load balancer, CDN or gateway to a post-quantum TLS policy, or upgrade the server's TLS stack and enable X25519MLKEM768.",
				fmt.Sprintf("%s:%d", r.Host, r.Port))
		}
	}
	if rep.Network != nil {
		for _, r := range rep.Network.Recommendations {
			b.add(r.Priority, r.Area, r.Title, r.Detail, r.Action, r.Affects...)
		}
	}
	b.refs("Move encryption and key-agreement keys off RSA and elliptic curves", "NIST FIPS 203 (ML-KEM)")
	b.refs("Plan the move of signing keys to ML-DSA", "NIST FIPS 204 (ML-DSA)")
	b.refs(recMinTLS, "RFC 8996 (deprecating TLS 1.0 and 1.1)")
	return b.sorted()
}

func cloudSummary(rep *CloudReport, probed bool) string {
	var quantum, bad int
	for _, a := range rep.Assets {
		if a.Quantum {
			quantum++
		}
		if a.Level == LevelBad {
			bad++
		}
	}
	s := fmt.Sprintf("%d assets checked in %s %s: %d quantum-vulnerable, %d with problems today.",
		len(rep.Assets), cloudNames[rep.Provider], rep.Account, quantum, bad)
	if probed {
		var reachable, ready int
		for _, r := range rep.Endpoints {
			if r.Reachable {
				reachable++
				if r.PQKex {
					ready++
				}
			}
		}
		s += fmt.Sprintf(" %d of %d reachable endpoints negotiate post-quantum key exchange (%d found).", ready, reachable, rep.EndpointsFound)
		if rep.Network != nil {
			s += fmt.Sprintf(" %d of %d instance addresses answered.", rep.Network.HostsUp, rep.Network.HostsScanned)
		}
	} else if rep.EndpointsFound+rep.InstancesFound > 0 {
		s += fmt.Sprintf(" %s and %s found; add -probe to test them.",
			plural(rep.EndpointsFound, "endpoint", "endpoints"), plural(rep.InstancesFound, "instance address", "instance addresses"))
	}
	if len(rep.Skipped) > 0 {
		s += fmt.Sprintf(" %d checks could not run; see Skipped.", len(rep.Skipped))
	}
	return s
}

var cloudCoverage = map[string]string{
	"aws":   "KMS keys, ACM certificates, load balancer (ALB/NLB) TLS listeners, CloudFront distributions, EC2 key pairs and running instances",
	"azure": "Key Vault keys and certificates, storage accounts, Azure SQL servers, Azure Cache for Redis, Application Gateways, SSH keys and virtual machines",
	"gcp":   "Cloud KMS keys, load balancer SSL policies, HTTPS and SSL proxies, SSL certificates, forwarding rules, Cloud SQL instances and VM instances",
}

func cloudCaveats(provider string) []string {
	return []string{
		"Read-only: only list and describe calls are made, using the signed-in account of the provider's own CLI. Secret values and private key material are never requested.",
		"Checked: " + cloudCoverage[provider] + ". Other services are not inventoried yet.",
		"A check listed under Skipped could not run, usually for lack of permission or because the service's API is not enabled. The inventory is incomplete for that service.",
		"Classical certificates are expected: public certificate authorities do not issue post-quantum certificates yet.",
		"With -probe, internal endpoints and instance addresses are reachable only when pqscan runs inside the cloud network, for example on a VM in the same VPC or VNet. Scan only accounts you own or are authorised to test.",
	}
}

func printCloudReport(w io.Writer, rep *CloudReport) {
	fmt.Fprintf(w, "Cloud scan: %s %s\n", cloudNames[rep.Provider], rep.Account)
	if rep.Identity != "" {
		fmt.Fprintf(w, "Signed in as: %s\n", rep.Identity)
	}
	if len(rep.Regions) > 0 {
		fmt.Fprintf(w, "Regions: %s\n", strings.Join(rep.Regions, ", "))
	}
	fmt.Fprintf(w, "Risk: %s\n%s\n\n", rep.Risk, rep.Summary)
	printRecs(w, rep.Recommendations)
	fmt.Fprintln(w, "Assets:")
	if len(rep.Assets) == 0 {
		fmt.Fprintln(w, "  none found")
	}
	for _, a := range rep.Assets {
		fmt.Fprintf(w, "  %s %-14s %-18s %s", marks[a.Level], a.Service, a.Kind, a.Name)
		if a.Region != "" {
			fmt.Fprintf(w, " (%s)", a.Region)
		}
		if a.Algorithm != "" {
			fmt.Fprintf(w, "  [%s]", a.Algorithm)
		}
		fmt.Fprintln(w)
		for _, f := range a.Findings {
			fmt.Fprintf(w, "      %s %s\n", marks[f.Level], f.Text)
		}
	}
	fmt.Fprintln(w)
	if len(rep.Endpoints) > 0 {
		fmt.Fprintln(w, "Endpoints:")
		for _, r := range rep.Endpoints {
			printResult(r)
		}
	}
	if n := rep.Network; n != nil {
		fmt.Fprintf(w, "Instances: %s\n\n", n.Summary)
		for _, h := range n.Hosts {
			fmt.Fprintf(w, "== %s\n", h.IP)
			for _, op := range h.OpenPorts {
				note := op.Note
				if op.Probed {
					note = "examined below"
				}
				fmt.Fprintf(w, "   %s %5d/tcp  %-32s %s\n", marks[op.Level], op.Port, op.Service, note)
			}
			fmt.Fprintln(w)
			for _, r := range h.Results {
				printResult(r)
			}
		}
	}
	if len(rep.Skipped) > 0 {
		fmt.Fprintln(w, "Skipped:")
		for _, s := range rep.Skipped {
			fmt.Fprintln(w, "  -", s)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "Caveats:")
	for _, c := range rep.Caveats {
		fmt.Fprintln(w, "  -", c)
	}
	fmt.Fprintf(w, "\nScanned %s in %.1fs. + good, - note, ! warning, x problem.\n",
		rep.ScannedAt.Format("2006-01-02 15:04 UTC"), float64(rep.DurationMS)/1000)
}

func printCloudMarkdown(w io.Writer, rep *CloudReport) {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s post-quantum readiness\n\n", cloudNames[rep.Provider])
	fmt.Fprintf(&b, "**Risk:** %s  \n", titleCase(rep.Risk))
	fmt.Fprintf(&b, "**Account:** %s  \n", md(rep.Account))
	if len(rep.Regions) > 0 {
		fmt.Fprintf(&b, "**Regions:** %s  \n", strings.Join(rep.Regions, ", "))
	}
	fmt.Fprintf(&b, "**Summary:** %s  \n", md(rep.Summary))
	fmt.Fprintf(&b, "**Scanned:** %s in %.1f s\n\n", rep.ScannedAt.Format("2006-01-02 15:04 MST"), float64(rep.DurationMS)/1000)
	b.WriteString("## Priority actions\n\n")
	writeRecs(&b, rep.Recommendations)

	b.WriteString("## Inventory\n\n")
	if len(rep.Assets) == 0 {
		b.WriteString("No assets found.\n\n")
	} else {
		b.WriteString("| | Service | Kind | Name | Region | Algorithm or setting | Quantum-vulnerable |\n|---|---|---|---|---|---|---|\n")
		for _, a := range rep.Assets {
			fmt.Fprintf(&b, "| %s | %s | %s | `%s` | %s | %s | %s |\n", marks[a.Level], md(a.Service), md(a.Kind),
				md(a.Name), md(a.Region), md(a.Algorithm), yesNo(a.Quantum))
		}
		b.WriteString("\n## Findings\n\n")
		for _, a := range rep.Assets {
			if a.Level == LevelGood {
				continue
			}
			fmt.Fprintf(&b, "### %s\n\n", md(a.label()))
			for _, f := range a.Findings {
				fmt.Fprintf(&b, "- %s %s\n", marks[f.Level], md(f.Text))
			}
			b.WriteString("\n")
		}
	}
	if len(rep.Endpoints) > 0 {
		b.WriteString("## Endpoints\n\n| Endpoint | Source | Verdict | Key exchange | TLS |\n|---|---|---|---|---|\n")
		for _, r := range rep.Endpoints {
			kex := r.NegotiatedGroup
			if !r.Reachable {
				kex = md(r.Error)
			}
			fmt.Fprintf(&b, "| `%s:%d` | %s | %s | %s | %s |\n", r.Host, r.Port, md(r.Service), r.Verdict, kex, r.TLSVersion)
		}
		b.WriteString("\n")
	}
	if n := rep.Network; n != nil {
		fmt.Fprintf(&b, "## Instances\n\n%s\n\n", md(n.Summary))
		for _, h := range n.Hosts {
			fmt.Fprintf(&b, "- `%s`:", h.IP)
			for _, op := range h.OpenPorts {
				fmt.Fprintf(&b, " %s %d/%s", marks[op.Level], op.Port, md(op.Service))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	if len(rep.Skipped) > 0 {
		b.WriteString("## Skipped\n\n")
		for _, s := range rep.Skipped {
			fmt.Fprintf(&b, "- %s\n", md(s))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Caveats\n\n")
	for _, c := range rep.Caveats {
		fmt.Fprintf(&b, "- %s\n", md(c))
	}
	b.WriteString("\n")
	io.WriteString(w, b.String())
}

// plural writes n with the singular or plural noun.
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
