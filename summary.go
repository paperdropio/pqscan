package main

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
)

// The summary is the default report: the verdict, one line per server or
// asset, the top actions with a one-line fix, and the few domain-wide facts
// worth knowing. -full prints everything.

const summaryActions = 5

type summary struct {
	Title    string
	Risk     string
	Headline string
	Facts    []string // short "label: value" lines under the headline

	TableTitle string
	Header     []string
	Rows       [][]string // first cell is the mark (+ - ! x)
	MoreRows   int        // rows left out

	Actions []Recommendation
	Notes   []string // one-line extras, such as email and DNS
	Footer  string
}

func (sm *summary) actions(recs []Recommendation) {
	sm.Actions = recs
}

// firstSentence shortens advice to its first sentence.
func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '.' && s[i+1] == ' ' && !strings.HasSuffix(s[:i], "e.g") && !strings.HasSuffix(s[:i], "i.e") {
			return s[:i+1]
		}
	}
	return s
}

func affectsCount(r Recommendation) string {
	if len(r.Affects) == 0 {
		return ""
	}
	if len(r.Affects) <= 2 {
		return strings.Join(r.Affects, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(r.Affects[:2], ", "), len(r.Affects)-2)
}

func (sm *summary) text(w io.Writer) {
	fmt.Fprintf(w, "%s\n", sm.Title)
	fmt.Fprintf(w, "Risk: %s. %s\n", strings.ToUpper(sm.Risk), sm.Headline)
	for _, f := range sm.Facts {
		writeWrapped(w, "  ", f)
	}
	if len(sm.Rows) > 0 {
		fmt.Fprintf(w, "\n%s\n", sm.TableTitle)
		width := make([]int, len(sm.Header))
		rows := make([][]string, len(sm.Rows))
		for i, r := range sm.Rows { // keep the table narrow: shorten very long names
			rows[i] = append([]string(nil), r...)
			if len(rows[i]) > 1 {
				rows[i][1] = middleTrim(rows[i][1], 40)
			}
		}
		for _, r := range append([][]string{sm.Header}, rows...) {
			for i, c := range r {
				if i < len(width) {
					width[i] = max(width[i], len(c))
				}
			}
		}
		line := func(r []string) {
			var b strings.Builder
			b.WriteString("  ")
			for i, c := range r {
				if i == len(r)-1 {
					b.WriteString(c)
				} else {
					fmt.Fprintf(&b, "%-*s  ", width[i], c)
				}
			}
			fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
		}
		line(sm.Header)
		for _, r := range rows {
			line(r)
		}
		if sm.MoreRows > 0 {
			fmt.Fprintf(w, "  ... and %d more (see -full)\n", sm.MoreRows)
		}
	}
	fmt.Fprintln(w)
	if len(sm.Actions) == 0 {
		fmt.Fprintln(w, "No actions needed.")
	} else {
		fmt.Fprintln(w, "What to do:")
		for i, r := range sm.Actions[:min(len(sm.Actions), summaryActions)] {
			title := fmt.Sprintf("[%s] %s", PriorityName(r.Priority), r.Title)
			if a := affectsCount(r); a != "" {
				title += " (" + a + ")"
			}
			writeWrapped(w, fmt.Sprintf("  %d. ", i+1), title)
			if r.Action != "" {
				writeWrapped(w, "     ", firstSentence(r.Action))
			}
		}
		if n := len(sm.Actions) - summaryActions; n > 0 {
			fmt.Fprintf(w, "  + %d lower-priority %s (see -full)\n", n, map[bool]string{true: "action", false: "actions"}[n == 1])
		}
	}
	if len(sm.Notes) > 0 {
		fmt.Fprintln(w)
		for _, n := range sm.Notes {
			writeWrapped(w, "", n)
		}
	}
	fmt.Fprintf(w, "\n%s\n", sm.Footer)
}

func (sm *summary) markdown(w io.Writer) {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n**Risk: %s.** %s\n\n", sm.Title, titleCase(sm.Risk), md(sm.Headline))
	for _, f := range sm.Facts {
		fmt.Fprintf(&b, "- %s\n", md(f))
	}
	if len(sm.Facts) > 0 {
		b.WriteString("\n")
	}
	b.WriteString("## What to do\n\n")
	if len(sm.Actions) == 0 {
		b.WriteString("No actions needed.\n\n")
	} else {
		b.WriteString("| # | Priority | Action | Affects | How |\n|---|---|---|---|---|\n")
		for i, r := range sm.Actions[:min(len(sm.Actions), summaryActions)] {
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s |\n", i+1, titleCase(PriorityName(r.Priority)), md(r.Title),
				md(affectsCount(r)), md(firstSentence(r.Action)))
		}
		if n := len(sm.Actions) - summaryActions; n > 0 {
			fmt.Fprintf(&b, "\nPlus %d lower-priority %s in the full report.\n", n, map[bool]string{true: "action", false: "actions"}[n == 1])
		}
		b.WriteString("\n")
	}
	if len(sm.Rows) > 0 {
		fmt.Fprintf(&b, "## %s\n\n|", sm.TableTitle)
		for _, h := range sm.Header {
			fmt.Fprintf(&b, " %s |", md(h))
		}
		b.WriteString("\n|" + strings.Repeat("---|", len(sm.Header)) + "\n")
		for _, r := range sm.Rows {
			b.WriteString("|")
			for _, c := range r {
				fmt.Fprintf(&b, " %s |", md(c))
			}
			b.WriteString("\n")
		}
		if sm.MoreRows > 0 {
			fmt.Fprintf(&b, "\n%d more in the full report.\n", sm.MoreRows)
		}
		b.WriteString("\n")
	}
	if len(sm.Notes) > 0 {
		for _, n := range sm.Notes {
			fmt.Fprintf(&b, "%s\n\n", md(n))
		}
	}
	fmt.Fprintf(&b, "_%s_\n", md(sm.Footer))
	io.WriteString(w, b.String())
}

var verdictMark = map[string]string{VerdictReady: "+", VerdictUpgradeable: "!", VerdictLegacy: "x", VerdictUnreachable: "-"}

// serverRow is one line per TLS or SSH service.
func serverRow(r Result, name string) []string {
	if !r.Reachable {
		return []string{"-", name, r.Verdict, firstSentence(r.Error), ""}
	}
	if r.SSH != nil {
		kex := "classical only"
		if r.PQKex {
			kex = r.PQGroups[0]
		}
		return []string{verdictMark[r.Verdict], name, r.Verdict, "SSH, " + kex, strings.TrimPrefix(r.SSH.Banner, "SSH-2.0-")}
	}
	kex := r.NegotiatedGroup
	if r.PQPreferred {
		kex += " (PQ)"
	} else if r.PQKex {
		kex += " (PQ accepted, not preferred)"
	}
	proto := r.TLSVersion + ", " + kex
	for _, v := range r.TLSVersions {
		if v == "TLS 1.0" || v == "TLS 1.1" {
			proto += ", still allows " + v
			break
		}
	}
	cert := ""
	if c := r.Cert; c != nil {
		cert = fmt.Sprintf("%s, %d days", c.KeyAlgorithm, c.DaysLeft)
		if !c.Trusted {
			cert += ", untrusted"
		}
	}
	return []string{verdictMark[r.Verdict], name, r.Verdict, proto, cert}
}

func verdictCounts(results []Result) string {
	n := map[string]int{}
	reach := 0
	for _, r := range results {
		n[r.Verdict]++
		if r.Reachable {
			reach++
		}
	}
	if len(results) == 0 {
		return "No TLS or SSH services found."
	}
	var parts []string
	for _, v := range []string{VerdictReady, VerdictUpgradeable, VerdictLegacy, VerdictUnreachable} {
		if n[v] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n[v], v))
		}
	}
	return fmt.Sprintf("%d of %d reachable servers are post-quantum ready (%s).", n[VerdictReady], reach, strings.Join(parts, ", "))
}

func domainSummary(rep *Report) *summary {
	sm := &summary{
		Title:      "Post-quantum readiness: " + rep.Domain,
		Risk:       rep.Risk,
		Headline:   verdictCounts(rep.Results),
		TableTitle: "Servers",
		Header:     []string{" ", "Server", "Verdict", "Connection", "Certificate"},
	}
	for _, r := range rep.Results {
		sm.Rows = append(sm.Rows, serverRow(r, fmt.Sprintf("%s:%d", r.Host, r.Port)))
	}
	if x := rep.RSA; x != nil && x.ServersWithRSA > 0 {
		sm.Facts = append(sm.Facts, fmt.Sprintf("RSA: used by %d of %d servers (%s).", x.ServersWithRSA, x.ServersChecked, strings.Join(shortList(x.Servers, 3), ", ")))
	}
	if e := rep.Email; e != nil {
		var parts []string
		if e.SPF != nil {
			parts = append(parts, "SPF "+map[bool]string{true: e.SPF.All, false: "missing"}[e.SPF.Found])
		}
		if e.DMARC != nil {
			parts = append(parts, "DMARC "+map[bool]string{true: "p=" + e.DMARC.Policy, false: "missing"}[e.DMARC.Found])
		}
		if e.DKIM != nil {
			parts = append(parts, "DKIM "+map[bool]string{true: "found", false: "not found"}[len(e.DKIM.Selectors) > 0])
		}
		if e.MTASTS != nil {
			m := "none"
			if e.MTASTS.Mode != "" {
				m = e.MTASTS.Mode
			}
			parts = append(parts, "MTA-STS "+m)
		}
		if d := rep.DNS; d != nil {
			parts = append(parts, "DNSSEC "+yesNo(d.DNSSEC), "CAA "+yesNo(d.CAAFound))
		}
		sm.Notes = append(sm.Notes, "Email and DNS ("+e.Domain+"): "+strings.Join(parts, ", ")+".")
	}
	sm.actions(rep.Recommendations)
	sm.Footer = fmt.Sprintf("Scanned %s in %.1fs. -full shows every handshake, certificate chain and finding; -json has everything.",
		rep.ScannedAt.Format("2006-01-02 15:04 UTC"), float64(rep.DurationMS)/1000)
	return sm
}

const maxSummaryRows = 25

func netSummary(rep *NetReport) *summary {
	sm := &summary{
		Title:      "Network scan: " + strings.Join(rep.Networks, ", "),
		Risk:       rep.Risk,
		TableTitle: "Hosts",
		Header:     []string{" ", "Host", "Open ports", "Post-quantum"},
	}
	var all []Result
	for _, h := range rep.Hosts {
		all = append(all, h.Results...)
	}
	sm.Headline = fmt.Sprintf("%d of %d addresses answered, %d with open ports. %s", rep.HostsUp, rep.HostsScanned, len(rep.Hosts), verdictCounts(all))
	for _, h := range rep.Hosts {
		worst := LevelGood
		raise := func(l string) {
			if levelOrder[l] < levelOrder[worst] {
				worst = l
			}
		}
		var ports []string
		for _, op := range h.OpenPorts {
			p := fmt.Sprintf("%d %s", op.Port, op.Service)
			if op.Level == LevelBad || op.Level == LevelWarn {
				p += " (" + marks[op.Level] + ")"
				raise(op.Level)
			}
			ports = append(ports, p)
		}
		pq := "no TLS or SSH"
		ready, n := 0, 0
		for _, r := range h.Results {
			if !r.Reachable {
				continue
			}
			n++
			if r.PQKex {
				ready++
			} else {
				raise(LevelWarn)
			}
		}
		if n > 0 {
			pq = fmt.Sprintf("%d of %d services", ready, n)
		} else if worst == LevelGood {
			worst = LevelInfo
		}
		mark := marks[worst]
		name := h.IP
		if len(h.Names) > 0 {
			name += " (" + h.Names[0] + ")"
		}
		sm.Rows = append(sm.Rows, []string{mark, name, strings.Join(ports, ", "), pq})
	}
	sortRows(sm.Rows)
	if len(sm.Rows) > maxSummaryRows {
		sm.MoreRows = len(sm.Rows) - maxSummaryRows
		sm.Rows = sm.Rows[:maxSummaryRows]
	}
	sm.actions(rep.Recommendations)
	sm.Footer = fmt.Sprintf("Scanned %s in %.1fs. -full shows every service in detail; -json has everything.",
		rep.ScannedAt.Format("2006-01-02 15:04 UTC"), float64(rep.DurationMS)/1000)
	return sm
}

func mark2level(m string) string {
	for l, mk := range marks {
		if mk == m {
			return l
		}
	}
	return LevelInfo
}

// sortRows puts the worst rows first, keeping the original order otherwise.
func sortRows(rows [][]string) {
	sort.SliceStable(rows, func(i, j int) bool {
		return levelOrder[mark2level(rows[i][0])] < levelOrder[mark2level(rows[j][0])]
	})
}

func cloudSummaryView(rep *CloudReport) *summary {
	sm := &summary{
		Title:      fmt.Sprintf("Cloud scan: %s %s", cloudNames[rep.Provider], rep.Account),
		Risk:       rep.Risk,
		Headline:   rep.Summary,
		TableTitle: "Assets needing attention",
		Header:     []string{" ", "Service", "Asset", "Algorithm or setting", "Issue"},
	}
	if len(rep.Regions) > 0 {
		sm.Facts = append(sm.Facts, "Regions: "+strings.Join(rep.Regions, ", "))
	}
	byService := map[string][2]int{}
	var services []string
	for _, a := range rep.Assets {
		c, seen := byService[a.Service]
		if !seen {
			services = append(services, a.Service)
		}
		c[0]++
		if a.Level == LevelBad || a.Level == LevelWarn {
			c[1]++
		}
		byService[a.Service] = c
		if a.Level != LevelBad && a.Level != LevelWarn {
			continue
		}
		issue := ""
		for _, f := range a.Findings {
			if f.Level == a.Level {
				issue = firstSentence(f.Text)
				break
			}
		}
		sm.Rows = append(sm.Rows, []string{marks[a.Level], a.Service, a.label(), a.Algorithm, issue})
	}
	sort.Strings(services)
	var counts []string
	for _, s := range services {
		c := byService[s]
		counts = append(counts, fmt.Sprintf("%s %d (%d need attention)", s, c[0], c[1]))
	}
	if len(counts) > 0 {
		sm.Facts = append(sm.Facts, "Checked: "+strings.Join(counts, "; ")+".")
	}
	if len(rep.Skipped) > 0 {
		sm.Facts = append(sm.Facts, fmt.Sprintf("Skipped: %s could not run, so the inventory is incomplete (see -full).", plural(len(rep.Skipped), "check", "checks")))
	}
	if len(sm.Rows) > maxSummaryRows {
		sm.MoreRows = len(sm.Rows) - maxSummaryRows
		sm.Rows = sm.Rows[:maxSummaryRows]
	}
	sm.actions(rep.Recommendations)
	sm.Footer = fmt.Sprintf("Scanned %s in %.1fs. -full lists every asset and finding; -json has everything.",
		rep.ScannedAt.Format("2006-01-02 15:04 UTC"), float64(rep.DurationMS)/1000)
	return sm
}

func codeSummary(rep *CodeReport) *summary {
	sm := &summary{
		Title:      "Cryptography in code: " + strings.Join(rep.Paths, ", "),
		Risk:       rep.Risk,
		Headline:   rep.Summary,
		TableTitle: "Algorithms found",
		Header:     []string{" ", "Algorithm", "Uses", "Where"},
	}
	sm.Facts = append(sm.Facts, fmt.Sprintf("%s scanned, %d skipped.", plural(rep.FilesScanned, "file", "files"), rep.FilesSkipped))
	where := map[string][]string{}
	for _, f := range rep.Findings {
		loc := fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)
		where[f.Algorithm] = append(where[f.Algorithm], loc)
	}
	for _, a := range rep.Algorithms {
		w := where[a.Algorithm]
		loc := strings.Join(w[:min(len(w), 2)], ", ")
		if len(w) > 2 {
			loc += fmt.Sprintf(" and %d more", len(w)-2)
		}
		sm.Rows = append(sm.Rows, []string{marks[a.Level], a.Algorithm, fmt.Sprintf("%d in %s", a.Uses, plural(a.Files, "file", "files")), loc})
	}
	sm.actions(rep.Recommendations)
	sm.Footer = fmt.Sprintf("Scanned %s in %.1fs. -full lists every line found; -json has everything.",
		rep.ScannedAt.Format("2006-01-02 15:04 UTC"), float64(rep.DurationMS)/1000)
	return sm
}

// middleTrim shortens s to n characters by cutting out its middle, which
// keeps both the start and the port or domain at the end readable.
func middleTrim(s string, n int) string {
	if len(s) <= n || n < 8 {
		return s
	}
	head := (n - 3) / 2
	return s[:head] + "..." + s[len(s)-(n-3-head):]
}
