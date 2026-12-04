package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var indexHTML []byte

// version is set at build time by the release workflow (-ldflags "-X main.version=v1.2.3").
var version = "dev"

func main() {
	serve := flag.String("serve", "", "run the web UI on this address (e.g. :8080) instead of scanning once")
	asJSON := flag.Bool("json", false, "print the report as JSON")
	markdown := flag.Bool("md", false, "print a client-facing Markdown report")
	asHTML := flag.Bool("html", false, "print a standalone HTML report")
	pdfPath := flag.String("pdf", "", "write the report as a PDF to this file (needs Chrome, Chromium or Edge)")
	network := flag.String("net", "", "scan a network instead of a domain: \"auto\" for this machine's own networks, or ranges such as 192.168.1.0/24 (CLI only)")
	cloud := flag.String("cloud", "", "inventory a cloud account read-only through its CLI: aws, azure or gcp (CLI only)")
	regions := flag.String("regions", "", "with -cloud aws: regions to check, as a list or \"all\" (default: the configured region)")
	probe := flag.Bool("probe", false, "with -cloud: also connect to the endpoints found and scan running instances' private addresses")
	code := flag.Bool("code", false, "scan files and source code for the cryptography they use; arguments are paths")
	strict := flag.Bool("strict", false, "exit with status 3 unless every reachable server supports post-quantum key exchange (with -code: if any quantum-vulnerable or broken cryptography is found)")
	ports := flag.String("ports", "", "also check these ports on the domain itself: \"common\" or a list such as 22,993,8443 (CLI only)")
	allowPrivate := flag.Bool("allow-private", false, "allow scanning private/loopback addresses (CLI only)")
	timeout := flag.Duration("timeout", 8*time.Second, "per-connection timeout")
	full := flag.Bool("full", false, "print the full report: every handshake, certificate chain, finding and action in detail (default: a one-page summary)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	verbose := flag.Bool("v", false, "show each step as it runs (on stderr): connections, every group and TLS version tried, DNS lookups, cloud CLI calls, files read")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: pqscan [flags] <domain> [domain...]\n       pqscan -net auto|<cidr>[,<cidr>...] [flags]\n       pqscan -cloud aws|azure|gcp [-regions ...] [-probe] [flags]\n       pqscan -code [flags] <path> [path...]\n       pqscan -serve :8080\n\n")
		flag.PrintDefaults()
	}
	args := parseArgs(flag.CommandLine, os.Args[1:])
	if *showVersion {
		fmt.Println("pqscan", version)
		return
	}

	s := NewScanner()
	s.Timeout = *timeout
	if *verbose {
		s.Log = NewProgressLog(os.Stderr)
	} else if *serve == "" {
		// Without -v, one status line says what is running and what is left.
		s.Progress = NewProgress(os.Stderr)
		defer s.Progress.Finish()
	}

	if *serve != "" {
		log.Printf("pqscan listening on %s", *serve)
		log.Fatal(http.ListenAndServe(*serve, newHandler(s)))
	}
	format := "text"
	chosen := 0
	for f, on := range map[string]bool{"json": *asJSON, "md": *markdown, "html": *asHTML, "pdf": *pdfPath != ""} {
		if on {
			format = f
			chosen++
		}
	}
	if chosen > 1 {
		fmt.Fprintln(os.Stderr, "error: choose one of -json, -md, -html or -pdf")
		os.Exit(2)
	}
	// out writes the finished report in the chosen format.
	out := func(v any, text func(), md func(io.Writer), page func() ([]byte, error)) {
		s.Progress.Finish() // clear the status line before the report
		if err := emit(format, *pdfPath, v, text, md, page); err != nil {
			s.Progress.Clear()
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	}
	if len(args) == 0 && *network == "" && *cloud == "" {
		flag.Usage()
		os.Exit(2)
	}
	s.AllowPrivate = *allowPrivate
	var err error
	if s.Ports, err = ParsePorts(*ports); err != nil {
		s.Progress.Clear()
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	if *cloud != "" {
		if len(args) > 0 || *network != "" || *code {
			fmt.Fprintln(os.Stderr, "error: -cloud takes no domains or paths and cannot be combined with -net or -code")
			os.Exit(2)
		}
		if *probe {
			fmt.Fprintln(os.Stderr, "Probing endpoints and instances found in the account. Only scan accounts you own or are authorised to test.")
		}
		rep, err := s.ScanCloud(context.Background(), strings.ToLower(*cloud), CloudOptions{Regions: *regions, Probe: *probe})
		if err != nil {
			s.Progress.Clear()
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		if *full {
			out(rep, func() { printCloudReport(os.Stdout, rep) }, func(w io.Writer) { printCloudMarkdown(w, rep) }, nil)
		} else {
			sm := cloudSummaryView(rep)
			out(rep, func() { sm.text(os.Stdout) }, sm.markdown, nil)
		}
		if *strict && !cloudReady(rep) {
			os.Exit(3)
		}
		return
	}
	if *regions != "" || *probe {
		fmt.Fprintln(os.Stderr, "error: -regions and -probe need -cloud")
		os.Exit(2)
	}

	if *network != "" {
		nets, err := ParseNetworks(*network)
		if err != nil {
			s.Progress.Clear()
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		var names []string
		for _, n := range nets {
			names = append(names, n.String())
		}
		nports := len(s.Ports)
		if nports == 0 {
			nports = len(netPorts)
		}
		fmt.Fprintf(os.Stderr, "Scanning %s on %d ports. Only scan networks you own or are authorised to test.\n",
			strings.Join(names, ", "), nports)
		rep, err := s.ScanNetwork(context.Background(), nets, s.Ports)
		if err != nil {
			s.Progress.Clear()
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		if *full {
			out(rep, func() { printNetReport(rep) }, func(w io.Writer) { printNetMarkdown(w, rep) }, nil)
		} else {
			sm := netSummary(rep)
			out(rep, func() { sm.text(os.Stdout) }, sm.markdown, nil)
		}
		if *strict {
			for _, h := range rep.Hosts {
				for _, r := range h.Results {
					if r.Reachable && !r.PQKex {
						os.Exit(3)
					}
				}
			}
		}
		return
	}

	if *code {
		rep, err := ScanCodeLog(args, s.Log, s.Progress)
		if err != nil {
			s.Progress.Clear()
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		if *full {
			out(rep, func() { printCodeReport(rep) }, func(w io.Writer) { printCodeMarkdown(w, rep) }, nil)
		} else {
			sm := codeSummary(rep)
			out(rep, func() { sm.text(os.Stdout) }, sm.markdown, nil)
		}
		if *strict {
			for _, a := range rep.Algorithms {
				if a.Level == LevelBad || a.Quantum {
					os.Exit(3)
				}
			}
		}
		return
	}

	var reports []*Report
	status := 0
	for _, domain := range args {
		rep, err := s.Scan(context.Background(), domain)
		if err != nil {
			s.Progress.Clear()
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", domain, err)
			status = 1
			continue
		}
		reports = append(reports, rep)
		if format == "text" { // print each domain as soon as it is done
			s.Progress.Clear()
			if len(reports) > 1 {
				fmt.Println()
			}
			if *full {
				printReport(rep)
			} else {
				domainSummary(rep).text(os.Stdout)
			}
		}
	}
	if len(reports) > 0 && format != "text" {
		var v any = reports
		if len(args) == 1 && len(reports) == 1 {
			v = reports[0]
		}
		md := func(w io.Writer) {
			for i, rep := range reports {
				if i > 0 {
					fmt.Fprintln(w)
				}
				if *full {
					printDomainMarkdown(w, rep)
				} else {
					domainSummary(rep).markdown(w)
				}
			}
		}
		var page func() ([]byte, error)
		if *full && len(reports) == 1 { // the designed single-domain report
			page = func() ([]byte, error) {
				var b bytes.Buffer
				err := printDomainHTML(&b, reports[0])
				return b.Bytes(), err
			}
		}
		out(v, nil, md, page)
	}
	if status == 0 && *strict && !allReady(reports) {
		status = 3
	}
	s.Progress.Finish()
	os.Exit(status)
}

// emit writes a finished report as JSON, Markdown, HTML or PDF, or calls
// text for the plain-text report. Without a dedicated page, the HTML and PDF
// are built from the Markdown report.
func emit(format, pdfPath string, v any, text func(), md func(io.Writer), page func() ([]byte, error)) error {
	html := func() ([]byte, error) {
		if page != nil {
			return page()
		}
		var b strings.Builder
		md(&b)
		return markdownPage(b.String()), nil
	}
	switch format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	case "md":
		md(os.Stdout)
	case "html":
		b, err := html()
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	case "pdf":
		// A browser prints the styled HTML report; without one, pqscan lays
		// out the Markdown report itself.
		how := "printed with " + "a browser"
		b, err := html()
		if err == nil {
			err = writePDF(context.Background(), pdfPath, b)
		}
		if err != nil {
			var m strings.Builder
			md(&m)
			if werr := os.WriteFile(pdfPath, markdownToPDF(m.String()), 0o644); werr != nil {
				return werr
			}
			how = "built-in layout (" + err.Error() + "; install Chrome or Chromium for the styled version)"
		}
		fmt.Fprintf(os.Stderr, "Wrote %s, %s\n", pdfPath, how)
	default:
		text()
	}
	return nil
}

// cloudReady reports whether a cloud scan found nothing quantum-vulnerable
// that needs action, no problems today, and no probed endpoint without
// post-quantum key exchange.
func cloudReady(rep *CloudReport) bool {
	for _, a := range rep.Assets {
		if a.Level == LevelBad || a.Quantum && a.Level == LevelWarn {
			return false
		}
	}
	for _, r := range rep.Endpoints {
		if r.Reachable && !r.PQKex {
			return false
		}
	}
	return true
}

// allReady reports whether every reachable server in every report supports
// post-quantum key exchange, and at least one server was reachable.
func allReady(reports []*Report) bool {
	reachable := 0
	for _, rep := range reports {
		for _, r := range rep.Results {
			if !r.Reachable {
				continue
			}
			reachable++
			if !r.PQKex {
				return false
			}
		}
	}
	return reachable > 0
}

var marks = map[string]string{LevelGood: "+", LevelInfo: "-", LevelWarn: "!", LevelBad: "x"}

// printResult prints one probed server.
func printResult(r Result) {
	fmt.Printf("[%-11s] %s:%d (%s)\n", r.Verdict, r.Host, r.Port, r.Service)
	if !r.Reachable {
		fmt.Printf("    %s\n    %s\n\n", r.Error, r.Advice)
		return
	}
	row := func(k, v string) {
		if k != "" {
			k += ":"
		}
		fmt.Printf("    %-14s %s\n", k, v)
	}
	if r.SSH != nil {
		row("address", r.IP)
		row("server", r.SSH.Banner)
		row("key exchange", strings.Join(r.SSH.KexAlgorithms, ", "))
		pq := "none offered"
		if r.PQKex {
			pq = strings.Join(r.PQGroups, ", ")
		}
		row("pq exchange", pq)
		row("host keys", strings.Join(r.SSH.HostKeyAlgorithms, ", "))
		if len(r.SSH.Ciphers) > 0 {
			row("ciphers", strings.Join(r.SSH.Ciphers, ", "))
		}
		if len(r.SSH.MACs) > 0 {
			row("MACs", strings.Join(r.SSH.MACs, ", "))
		}
		for _, f := range r.Findings {
			fmt.Printf("    %s %s\n", marks[f.Level], f.Text)
		}
		fmt.Printf("    %s\n\n", r.Advice)
		return
	}
	row("address", fmt.Sprintf("%s (handshake %d ms)", r.IP, r.HandshakeMS))
	proto := r.TLSVersion + ", " + r.CipherSuite
	if r.ALPN != "" {
		proto += ", ALPN " + r.ALPN
	}
	row("protocol", proto)
	row("tls versions", strings.Join(r.TLSVersions, ", "))
	kex := r.NegotiatedGroup + " (classical)"
	if r.PQPreferred {
		kex = r.NegotiatedGroup + " (post-quantum)"
	}
	row("key exchange", kex)
	pq := "none accepted"
	if r.PQKex {
		pq = strings.Join(r.PQGroups, ", ")
	}
	row("pq groups", pq)
	if c := r.Cert; c != nil {
		trust := "trusted"
		if !c.Trusted {
			trust = "NOT trusted"
		}
		row("certificate", fmt.Sprintf("%s, %s, signed with %s", c.Subject, c.KeyAlgorithm, c.SigAlgorithm))
		row("", fmt.Sprintf("issuer %s, expires %s (%d days), %s",
			c.Issuer, c.NotAfter.Format("2006-01-02"), c.DaysLeft, trust))
	}
	if w := r.Web; w != nil && w.Error == "" {
		row("web headers", fmt.Sprintf("HSTS %s, HTTPS redirect %s, missing: %s",
			yesNo(w.HSTS), yesNo(w.HTTPSRedirect), strings.Join(w.Missing, ", ")))
	}
	printTests(os.Stdout, r)
	for _, f := range r.Findings {
		fmt.Printf("    %s %s\n", marks[f.Level], f.Text)
	}
	fmt.Printf("    %s\n\n", r.Advice)
}

func printNetReport(rep *NetReport) {
	fmt.Printf("Network scan: %s\nRisk: %s\n%s\n", strings.Join(rep.Networks, ", "), rep.Risk, rep.Summary)
	if rep.RSA != nil {
		printRSA(rep.RSA)
	}
	fmt.Println()
	printRecs(os.Stdout, rep.Recommendations)
	for _, h := range rep.Hosts {
		name := ""
		if len(h.Names) > 0 {
			name = " (" + strings.Join(h.Names, ", ") + ")"
		}
		fmt.Printf("== %s%s\n", h.IP, name)
		for _, op := range h.OpenPorts {
			note := op.Note
			if op.Probed {
				note = "examined below"
			}
			fmt.Printf("   %s %5d/tcp  %-32s %s\n", marks[op.Level], op.Port, op.Service, note)
		}
		fmt.Println()
		for _, r := range h.Results {
			printResult(r)
		}
	}
	fmt.Println("Caveats:")
	for _, c := range rep.Caveats {
		fmt.Println("  -", c)
	}
	fmt.Printf("\nScanned %s in %.1fs. + good, - note, ! warning, x problem.\n",
		rep.ScannedAt.Format("2006-01-02 15:04 UTC"), float64(rep.DurationMS)/1000)
}

func printReport(rep *Report) {
	fmt.Printf("RSA and post-quantum readiness: %s\n%s\n", rep.Domain, rep.Summary)
	if rep.RSA != nil {
		printRSA(rep.RSA)
	}
	fmt.Println()
	printRecs(os.Stdout, rep.Recommendations)
	for _, r := range rep.Results {
		printResult(r)
	}
	if len(rep.ClosedPorts) > 0 {
		var ps []string
		for _, p := range rep.ClosedPorts {
			ps = append(ps, fmt.Sprint(p))
		}
		fmt.Printf("Ports on %s that did not answer: %s\n\n", rep.Domain, strings.Join(ps, ", "))
	}
	if len(rep.Findings) > 0 {
		if rep.Email != nil && rep.Email.Domain != "" {
			fmt.Printf("Domain findings (email and DNS checked for %s):\n", rep.Email.Domain)
		} else {
			fmt.Println("Domain findings:")
		}
		for _, f := range rep.Findings {
			fmt.Printf("  %s %s\n", marks[f.Level], f.Text)
		}
		fmt.Println()
	}
	fmt.Println("Caveats:")
	for _, c := range rep.Caveats {
		fmt.Println("  -", c)
	}
	fmt.Printf("\nScanned %s in %.1fs. Findings: + good, - note, ! warning, x problem.\n",
		rep.ScannedAt.Format("2006-01-02 15:04 UTC"), float64(rep.DurationMS)/1000)
}

// printRSA prints the RSA exposure summary.
func printRSA(r *RSAExposure) {
	if r.ServersChecked == 0 {
		fmt.Println("\nRSA exposure: no reachable TLS or SSH services.")
	} else {
		fmt.Printf("\nRSA exposure: %d of %d reachable servers use RSA.\n", r.ServersWithRSA, r.ServersChecked)
	}
	for _, f := range r.Findings {
		fmt.Printf("  %s %s\n", marks[f.Level], f.Text)
	}
}

func printCodeReport(rep *CodeReport) {
	fmt.Printf("Cryptography in: %s\nRisk: %s\n%s\n", strings.Join(rep.Paths, ", "), rep.Risk, rep.Summary)
	fmt.Printf("%s scanned, %d skipped.\n", plural(rep.FilesScanned, "file", "files"), rep.FilesSkipped)
	fmt.Println()
	printRecs(os.Stdout, rep.Recommendations)
	if len(rep.Findings) == 0 {
		fmt.Println()
	} else {
		fmt.Println("\nBy algorithm:")
		for _, a := range rep.Algorithms {
			fmt.Printf("  %s %-20s %-13s %d uses in %d files\n", marks[a.Level], a.Algorithm, a.Category, a.Uses, a.Files)
		}
		fmt.Println("\nWhat to do:")
		for _, a := range rep.Algorithms {
			if a.Level != LevelGood {
				fmt.Printf("  %s: %s\n", a.Algorithm, a.Advice)
			}
		}
		fmt.Println("\nWhere:")
		file := ""
		for _, f := range rep.Findings {
			if f.File != file {
				file = f.File
				fmt.Printf("  %s\n", file)
			}
			fmt.Printf("    %5d  %s %-20s %s\n", f.Line, marks[f.Level], f.Algorithm, f.Snippet)
		}
		fmt.Println()
	}
	fmt.Println("Caveats:")
	for _, c := range rep.Caveats {
		fmt.Println("  -", c)
	}
	fmt.Printf("\nScanned %s in %.1fs. + good, - note, ! quantum-vulnerable or warning, x problem today.\n",
		rep.ScannedAt.Format("2006-01-02 15:04 UTC"), float64(rep.DurationMS)/1000)
}

// newHandler serves the web UI and the JSON API. The public service never
// scans private addresses, limits each client to one scan every few seconds
// and caps concurrent scans.
func newHandler(s *Scanner) http.Handler {
	var (
		mu   sync.Mutex
		last = map[string]time.Time{}
		sem  = make(chan struct{}, 8)
	)
	const perClient = 5 * time.Second

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})
	mux.HandleFunc("GET /api/scan", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fail := func(code int, msg string) {
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]string{"error": msg})
		}
		domain, err := NormalizeDomain(r.URL.Query().Get("domain"))
		if err != nil {
			fail(http.StatusBadRequest, "Enter a domain name such as example.com.")
			return
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		mu.Lock()
		now := time.Now()
		for k, t := range last {
			if now.Sub(t) > perClient {
				delete(last, k)
			}
		}
		_, limited := last[ip]
		if !limited {
			last[ip] = now
		}
		mu.Unlock()
		if limited {
			fail(http.StatusTooManyRequests, "Please wait a few seconds between scans.")
			return
		}
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			fail(http.StatusServiceUnavailable, "The scanner is busy. Try again shortly.")
			return
		}
		rep, err := s.Scan(r.Context(), domain)
		if err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		json.NewEncoder(w).Encode(rep)
	})
	return mux
}

// parseArgs parses flags wherever they appear, so "pqscan -code ./src -pdf
// report.pdf" works as well as "pqscan -pdf report.pdf -code ./src".
// Everything after "--" is taken as an argument, even if it starts with "-".
func parseArgs(fs *flag.FlagSet, rest []string) []string {
	var args []string
	for {
		var after []string
		for i, a := range rest {
			if a == "--" {
				rest, after = rest[:i], rest[i+1:]
				break
			}
		}
		fs.Parse(rest) // exits with a usage message on a bad flag
		rest = fs.Args()
		if len(rest) == 0 {
			return append(args, after...)
		}
		args = append(args, rest[0])
		rest = append(rest[1:], func() []string {
			if after != nil {
				return append([]string{"--"}, after...)
			}
			return nil
		}()...)
	}
}
