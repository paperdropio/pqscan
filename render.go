package main

// Client-facing report renderers. Markdown is available for every mode; a
// standalone HTML report is available for domain scans.

import (
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"
)

func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func md(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s)
}

func writeRecs(b *strings.Builder, recs []Recommendation) {
	if len(recs) == 0 {
		b.WriteString("No actions recommended.\n\n")
		return
	}
	b.WriteString("| Priority | Area | Action |\n|---|---|---|\n")
	for _, r := range recs {
		fmt.Fprintf(b, "| %s | %s | %s |\n", titleCase(PriorityName(r.Priority)), md(r.Area), md(r.Title))
	}
	b.WriteString("\n")
	for i, r := range recs {
		fmt.Fprintf(b, "### %d. [%s] %s\n\n", i+1, titleCase(PriorityName(r.Priority)), r.Title)
		if r.Detail != "" {
			b.WriteString(md(r.Detail) + "\n\n")
		}
		if r.Action != "" {
			fmt.Fprintf(b, "**Action:** %s\n\n", md(r.Action))
		}
		if len(r.Affects) > 0 {
			var a []string
			for _, s := range r.Affects {
				a = append(a, "`"+s+"`")
			}
			fmt.Fprintf(b, "**Affects:** %s\n\n", strings.Join(a, ", "))
		}
		if len(r.References) > 0 {
			fmt.Fprintf(b, "**References:** %s\n\n", strings.Join(r.References, ", "))
		}
	}
}

func printDomainMarkdown(w io.Writer, rep *Report) {
	var b strings.Builder
	fmt.Fprintf(&b, "# RSA and post-quantum readiness: %s\n\n", rep.Domain)
	fmt.Fprintf(&b, "**Risk:** %s  \n", titleCase(rep.Risk))
	fmt.Fprintf(&b, "**Summary:** %s  \n", md(rep.Summary))
	fmt.Fprintf(&b, "**Scanned:** %s in %.1f s\n\n", rep.ScannedAt.Format("2006-01-02 15:04 MST"), float64(rep.DurationMS)/1000)

	b.WriteString("## Priority actions\n\n")
	writeRecs(&b, rep.Recommendations)

	if r := rep.RSA; r != nil {
		b.WriteString("## RSA exposure\n\n")
		if r.ServersChecked == 0 {
			b.WriteString("No servers were reachable.\n\n")
		} else {
			fmt.Fprintf(&b, "%d of %d reachable servers use RSA.\n\n", r.ServersWithRSA, r.ServersChecked)
		}
		if len(r.CertificateKeys) > 0 {
			fmt.Fprintf(&b, "- **RSA certificate keys:** %s\n", strings.Join(r.CertificateKeys, ", "))
		}
		if len(r.CertificateSignatures) > 0 {
			fmt.Fprintf(&b, "- **RSA certificate signatures:** %s\n", strings.Join(r.CertificateSignatures, ", "))
		}
		if len(r.SSHHostKeys) > 0 {
			fmt.Fprintf(&b, "- **RSA SSH host keys:** %s\n", strings.Join(r.SSHHostKeys, ", "))
		}
		if len(r.WeakKeys) > 0 {
			fmt.Fprintf(&b, "- **Weak RSA keys:** %s\n", strings.Join(r.WeakKeys, ", "))
		}
		if len(r.WeakSignatures) > 0 {
			fmt.Fprintf(&b, "- **Weak RSA signatures:** %s\n", strings.Join(r.WeakSignatures, ", "))
		}
		if len(r.RSAKeyExchange) > 0 {
			fmt.Fprintf(&b, "- **RSA key exchange (no forward secrecy):** %s\n", strings.Join(r.RSAKeyExchange, ", "))
		}
		if len(r.CertificateKeys)+len(r.CertificateSignatures)+len(r.SSHHostKeys)+len(r.WeakKeys)+len(r.WeakSignatures)+len(r.RSAKeyExchange) == 0 && r.ServersChecked > 0 {
			b.WriteString("- No RSA keys, signatures or key exchange found.\n")
		}
		b.WriteString("\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "- %s %s\n", marks[f.Level], md(f.Text))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Server results\n\n")
	for _, r := range rep.Results {
		fmt.Fprintf(&b, "### %s:%d — %s\n\n", r.Host, r.Port, r.Verdict)
		fmt.Fprintf(&b, "**Service:** %s  \n", r.Service)
		if !r.Reachable {
			fmt.Fprintf(&b, "**Error:** %s  \n**Advice:** %s\n\n", md(r.Error), md(r.Advice))
			continue
		}
		fmt.Fprintf(&b, "**Address:** %s (handshake %d ms)  \n", r.IP, r.HandshakeMS)
		if r.SSH != nil {
			fmt.Fprintf(&b, "**SSH server:** %s  \n", md(r.SSH.Banner))
			fmt.Fprintf(&b, "**Key exchange:** %s  \n", md(strings.Join(r.SSH.KexAlgorithms, ", ")))
			fmt.Fprintf(&b, "**Host keys:** %s  \n", md(strings.Join(r.SSH.HostKeyAlgorithms, ", ")))
			if len(r.SSH.Ciphers) > 0 {
				fmt.Fprintf(&b, "**Ciphers:** %s  \n", md(strings.Join(r.SSH.Ciphers, ", ")))
			}
			if len(r.SSH.MACs) > 0 {
				fmt.Fprintf(&b, "**MACs:** %s  \n", md(strings.Join(r.SSH.MACs, ", ")))
			}
		} else {
			fmt.Fprintf(&b, "**Protocol:** %s, %s  \n", r.TLSVersion, md(r.CipherSuite))
			fmt.Fprintf(&b, "**TLS versions:** %s  \n", md(strings.Join(r.TLSVersions, ", ")))
			fmt.Fprintf(&b, "**Key exchange:** %s  \n", md(r.NegotiatedGroup))
			pq := "none accepted"
			if r.PQKex {
				pq = strings.Join(r.PQGroups, ", ")
			}
			fmt.Fprintf(&b, "**Post-quantum groups:** %s  \n", md(pq))
			if c := r.Cert; c != nil {
				fmt.Fprintf(&b, "**Certificate:** %s, %s, signed with %s, expires %s (%d days)  \n",
					md(c.Subject), md(c.KeyAlgorithm), md(c.SigAlgorithm), c.NotAfter.Format("2006-01-02"), c.DaysLeft)
				trust := "trusted"
				if !c.Trusted {
					trust = "NOT trusted: " + c.TrustError
				}
				fmt.Fprintf(&b, "**Trust:** %s  \n", md(trust))
			}
		}
		if w := r.Web; w != nil {
			b.WriteString("\n**Web hardening:** ")
			if w.Error != "" {
				fmt.Fprintf(&b, "could not fetch the page (%s).\n", md(w.Error))
			} else {
				fmt.Fprintf(&b, "HSTS %s, HTTPS redirect %s, CSP %s, missing headers: %s.\n",
					yesNo(w.HSTS), yesNo(w.HTTPSRedirect), yesNo(w.CSP), md(strings.Join(w.Missing, ", ")))
			}
		}
		writeTestsMarkdown(&b, r)
		if len(r.Findings) > 0 {
			b.WriteString("\n")
			for _, f := range r.Findings {
				fmt.Fprintf(&b, "- %s %s\n", marks[f.Level], md(f.Text))
			}
		}
		fmt.Fprintf(&b, "\n%s\n\n", md(r.Advice))
	}

	if e := rep.Email; e != nil {
		b.WriteString("## Email authentication\n\n")
		if e.Domain != "" {
			fmt.Fprintf(&b, "Checked for **%s**.\n\n", e.Domain)
		}
		if e.SPF != nil {
			if e.SPF.Found {
				fmt.Fprintf(&b, "- **SPF:** `%s` (all: %s, lookups: %d)%s\n", e.SPF.Record, e.SPF.All, e.SPF.Lookups, atName(e.SPF.Domain, e.Domain))
			} else {
				b.WriteString("- **SPF:** not found\n")
			}
		}
		if e.DMARC != nil {
			if e.DMARC.Found {
				fmt.Fprintf(&b, "- **DMARC:** p=%s, pct=%d%s\n", e.DMARC.Policy, e.DMARC.Percent, atName(e.DMARC.Domain, e.Domain))
			} else {
				b.WriteString("- **DMARC:** not found\n")
			}
		}
		if e.DKIM != nil {
			if len(e.DKIM.Selectors) > 0 {
				fmt.Fprintf(&b, "- **DKIM:** found for %s\n", strings.Join(e.DKIM.Selectors, ", "))
			} else {
				fmt.Fprintf(&b, "- **DKIM:** no key at the %d common selectors (not proof of absence)\n", len(e.DKIM.Checked))
			}
		}
		if e.MTASTS != nil {
			switch {
			case e.MTASTS.DNSRecord == "" && e.MTASTS.Error != "":
				fmt.Fprintf(&b, "- **MTA-STS:** could not be checked: %s\n", md(e.MTASTS.Error))
			case e.MTASTS.DNSRecord == "":
				b.WriteString("- **MTA-STS:** not found\n")
			case e.MTASTS.Error != "":
				fmt.Fprintf(&b, "- **MTA-STS:** policy error: %s\n", md(e.MTASTS.Error))
			default:
				fmt.Fprintf(&b, "- **MTA-STS:** mode %s, max_age %d\n", e.MTASTS.Mode, e.MTASTS.MaxAge)
			}
		}
		if e.DANE != nil {
			switch {
			case len(e.DANE.Records) > 0:
				var mx []string
				for h := range e.DANE.Records {
					mx = append(mx, h)
				}
				sort.Strings(mx)
				fmt.Fprintf(&b, "- **DANE:** TLSA records for %s\n", strings.Join(mx, ", "))
			case e.DANE.Error != "":
				fmt.Fprintf(&b, "- **DANE:** could not be checked: %s\n", md(e.DANE.Error))
			default:
				b.WriteString("- **DANE:** no TLSA records\n")
			}
		}
		b.WriteString("\n")
	}

	if d := rep.DNS; d != nil {
		b.WriteString("## DNS\n\n")
		if d.Domain != "" {
			fmt.Fprintf(&b, "Checked for **%s**.\n\n", d.Domain)
		}
		if len(d.Nameservers) > 0 {
			fmt.Fprintf(&b, "- **Nameservers:** %s\n", strings.Join(d.Nameservers, ", "))
		}
		if d.CAAFound {
			var caa []string
			for _, c := range d.CAA {
				caa = append(caa, c.Tag+"="+c.Value)
			}
			fmt.Fprintf(&b, "- **CAA:** %s%s\n", strings.Join(caa, ", "), atName(d.CAAName, d.Domain))
		} else if d.CAAError != "" || d.Error != "" {
			errText := d.CAAError
			if errText == "" {
				errText = d.Error
			}
			fmt.Fprintf(&b, "- **CAA:** could not be checked: %s\n", md(errText))
		} else {
			b.WriteString("- **CAA:** none\n")
		}
		if d.DNSSECError != "" || (!d.DNSSEC && d.Error != "") {
			errText := d.DNSSECError
			if errText == "" {
				errText = d.Error
			}
			fmt.Fprintf(&b, "- **DNSSEC:** could not be checked: %s\n", md(errText))
		} else {
			fmt.Fprintf(&b, "- **DNSSEC:** %s%s\n", yesNo(d.DNSSEC), atName(d.DNSSECName, d.Domain))
		}
		b.WriteString("\n")
	}

	if len(rep.Findings) > 0 {
		b.WriteString("## Domain findings\n\n")
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, "- %s %s\n", marks[f.Level], md(f.Text))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Caveats\n\n")
	for _, c := range rep.Caveats {
		fmt.Fprintf(&b, "- %s\n", md(c))
	}
	if len(rep.ClosedPorts) > 0 {
		var ps []string
		for _, p := range rep.ClosedPorts {
			ps = append(ps, fmt.Sprint(p))
		}
		fmt.Fprintf(&b, "- Ports that did not answer on %s: %s\n", rep.Domain, strings.Join(ps, ", "))
	}
	b.WriteString("\n")
	io.WriteString(w, b.String())
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func printNetMarkdown(w io.Writer, rep *NetReport) {
	var b strings.Builder
	fmt.Fprintf(&b, "# Network RSA and post-quantum readiness\n\n")
	fmt.Fprintf(&b, "**Risk:** %s  \n", titleCase(rep.Risk))
	fmt.Fprintf(&b, "**Networks:** %s  \n", strings.Join(rep.Networks, ", "))
	fmt.Fprintf(&b, "**Summary:** %s  \n", md(rep.Summary))
	fmt.Fprintf(&b, "**Scanned:** %s in %.1f s\n\n", rep.ScannedAt.Format("2006-01-02 15:04 MST"), float64(rep.DurationMS)/1000)
	b.WriteString("## Priority actions\n\n")
	writeRecs(&b, rep.Recommendations)

	if r := rep.RSA; r != nil {
		b.WriteString("## RSA exposure\n\n")
		if r.ServersChecked == 0 {
			b.WriteString("No TLS or SSH services were reachable.\n\n")
		} else {
			fmt.Fprintf(&b, "%d of %d reachable TLS and SSH services use RSA.\n\n", r.ServersWithRSA, r.ServersChecked)
		}
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "- %s %s\n", marks[f.Level], md(f.Text))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Hosts\n\n")
	for _, h := range rep.Hosts {
		name := ""
		if len(h.Names) > 0 {
			name = " (" + strings.Join(h.Names, ", ") + ")"
		}
		fmt.Fprintf(&b, "### %s%s\n\n", h.IP, name)
		for _, op := range h.OpenPorts {
			note := op.Note
			if op.Probed {
				note = "examined below"
			}
			fmt.Fprintf(&b, "- %s `%d/tcp` %s — %s\n", marks[op.Level], op.Port, op.Service, md(note))
		}
		b.WriteString("\n")
		for _, r := range h.Results {
			fmt.Fprintf(&b, "#### %s:%d — %s\n\n", r.Host, r.Port, r.Verdict)
			if !r.Reachable {
				fmt.Fprintf(&b, "%s\n\n", md(r.Error))
				continue
			}
			if r.SSH != nil {
				fmt.Fprintf(&b, "- Server: %s\n- Key exchange: %s\n- Host keys: %s\n\n",
					md(r.SSH.Banner), md(strings.Join(r.SSH.KexAlgorithms, ", ")), md(strings.Join(r.SSH.HostKeyAlgorithms, ", ")))
			} else {
				fmt.Fprintf(&b, "- Protocol: %s, %s\n- Key exchange: %s\n- Post-quantum groups: %s\n\n",
					r.TLSVersion, md(r.CipherSuite), md(r.NegotiatedGroup), md(strings.Join(r.PQGroups, ", ")))
			}
			writeTestsMarkdown(&b, r)
			for _, f := range r.Findings {
				fmt.Fprintf(&b, "- %s %s\n", marks[f.Level], md(f.Text))
			}
			fmt.Fprintf(&b, "\n%s\n\n", md(r.Advice))
		}
	}
	b.WriteString("## Caveats\n\n")
	for _, c := range rep.Caveats {
		fmt.Fprintf(&b, "- %s\n", md(c))
	}
	b.WriteString("\n")
	io.WriteString(w, b.String())
}

func printCodeMarkdown(w io.Writer, rep *CodeReport) {
	var b strings.Builder
	fmt.Fprintf(&b, "# Cryptography in code\n\n")
	fmt.Fprintf(&b, "**Risk:** %s  \n", titleCase(rep.Risk))
	fmt.Fprintf(&b, "**Paths:** %s  \n", strings.Join(rep.Paths, ", "))
	fmt.Fprintf(&b, "**Summary:** %s  \n", md(rep.Summary))
	fmt.Fprintf(&b, "**Scanned:** %s in %.1f s (%s, %d skipped)\n\n", rep.ScannedAt.Format("2006-01-02 15:04 MST"), float64(rep.DurationMS)/1000, plural(rep.FilesScanned, "file", "files"), rep.FilesSkipped)
	b.WriteString("## Priority actions\n\n")
	writeRecs(&b, rep.Recommendations)

	b.WriteString("## By algorithm\n\n")
	b.WriteString("| Level | Algorithm | Category | Uses | Files |\n|---|---|---|---|---|\n")
	for _, a := range rep.Algorithms {
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d |\n", marks[a.Level], md(a.Algorithm), md(a.Category), a.Uses, a.Files)
	}
	b.WriteString("\n## Where\n\n")
	file := ""
	for _, f := range rep.Findings {
		if f.File != file {
			file = f.File
			fmt.Fprintf(&b, "**%s**\n\n", file)
		}
		fmt.Fprintf(&b, "- line %d: %s %s — `%s`\n", f.Line, marks[f.Level], f.Algorithm, md(f.Snippet))
	}
	b.WriteString("\n## Caveats\n\n")
	for _, c := range rep.Caveats {
		fmt.Fprintf(&b, "- %s\n", md(c))
	}
	b.WriteString("\n")
	io.WriteString(w, b.String())
}

// domainHTMLTemplate is a standalone report a consultant can send on. It uses
// html/template, so every scanned value is escaped.
const domainHTMLTemplate = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RSA and post-quantum readiness: {{.Domain}}</title>
<style>
:root { --fg:#16202a; --muted:#5b6875; --line:#dfe4ea; --bg:#f7f8fa; --card:#fff;
        --ok:#0f7b4f; --warn:#a15c00; --bad:#b3261e; --accent:#1f4fd8; }
* { box-sizing: border-box; }
body { margin:0; font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif; color:var(--fg); background:var(--bg); }
main { max-width:900px; margin:0 auto; padding:44px 22px 80px; }
h1 { font-size:1.8rem; line-height:1.2; margin:0 0 6px; }
h2 { margin-top:36px; border-bottom:1px solid var(--line); padding-bottom:6px; }
h3 { margin-top:24px; }
.meta { color:var(--muted); font-size:.9rem; margin:0 0 18px; }
.risk { display:inline-block; padding:3px 12px; border-radius:99px; font-weight:700; font-size:.85rem; margin-bottom:12px; }
.risk-critical,.risk-high { color:var(--bad); background:#fbe6e4; }
.risk-medium { color:var(--warn); background:#fbefd9; }
.risk-low,.risk-none { color:var(--ok); background:#e3f4ec; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px 18px; margin:12px 0; }
.rec { border-left:4px solid var(--accent); }
.rec.critical,.rec.high { border-left-color:var(--bad); }
.rec.medium { border-left-color:var(--warn); }
.rec.low { border-left-color:var(--ok); }
.tag { font-size:.78rem; font-weight:700; text-transform:uppercase; letter-spacing:.03em; color:var(--muted); }
ul { padding-left:22px; }
li { margin:3px 0; }
table { border-collapse:collapse; width:100%; font-size:.92rem; }
th,td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; }
code { background:#eef1f5; padding:1px 5px; border-radius:4px; font-size:.88em; }
.good::marker { color:var(--ok); } .warn::marker { color:var(--warn); }
.bad::marker { color:var(--bad); }
.advice { background:#eef1f5; border-radius:8px; padding:10px 12px; font-size:.94rem; }
.caveats { color:var(--muted); font-size:.88rem; }
.sub { font-weight:600; margin:16px 0 4px; font-size:.92rem; }
table.tests { font-size:.85rem; }
td.yes { color:var(--ok); font-weight:600; } td.no { color:var(--bad); } td.na { color:var(--muted); }
.fp { font-size:.8rem; color:var(--muted); word-break:break-all; }
@media print { body { background:#fff; font-size:12px; } main { max-width:none; padding:0; }
  .card { break-inside:avoid-page; } h2 { break-after:avoid; } table { break-inside:auto; } tr { break-inside:avoid; } }
@page { size:A4; margin:16mm 14mm; }
</style></head><body><main>
<h1>RSA and post-quantum readiness: {{.Domain}}</h1>
<p class="meta">Scanned {{date .ScannedAt}} in {{secs .DurationMS}} s</p>
<div class="risk risk-{{.Risk}}">Overall risk: {{.Risk}}</div>
<p>{{.Summary}}</p>

<h2>Priority actions</h2>
{{range $i, $r := .Recommendations}}
<div class="card rec {{prio $r.Priority}}">
<div class="tag">{{prio $r.Priority}} · {{$r.Area}}</div>
<h3>{{add $i 1}}. {{$r.Title}}</h3>
{{if $r.Detail}}<p>{{$r.Detail}}</p>{{end}}
{{if $r.Action}}<p class="advice"><strong>Action:</strong> {{$r.Action}}</p>{{end}}
{{if $r.Affects}}<p><strong>Affects:</strong> {{range $j, $a := $r.Affects}}{{if $j}}, {{end}}<code>{{$a}}</code>{{end}}</p>{{end}}
{{if $r.References}}<p><strong>References:</strong> {{range $j, $x := $r.References}}{{if $j}}, {{end}}{{$x}}{{end}}</p>{{end}}
</div>
{{else}}<p>No actions recommended.</p>{{end}}

{{with .RSA}}
<h2>RSA exposure</h2>
<p>{{if .ServersChecked}}{{.ServersWithRSA}} of {{.ServersChecked}} reachable servers use RSA.{{else}}No servers were reachable.{{end}}</p>
<ul>
{{if .CertificateKeys}}<li><strong>RSA certificate keys:</strong> {{range $i, $v := .CertificateKeys}}{{if $i}}, {{end}}{{$v}}{{end}}</li>{{end}}
{{if .CertificateSignatures}}<li><strong>RSA certificate signatures:</strong> {{range $i, $v := .CertificateSignatures}}{{if $i}}, {{end}}{{$v}}{{end}}</li>{{end}}
{{if .SSHHostKeys}}<li><strong>RSA SSH host keys:</strong> {{range $i, $v := .SSHHostKeys}}{{if $i}}, {{end}}{{$v}}{{end}}</li>{{end}}
{{if .WeakKeys}}<li><strong>Weak RSA keys:</strong> {{range $i, $v := .WeakKeys}}{{if $i}}, {{end}}{{$v}}{{end}}</li>{{end}}
{{if .WeakSignatures}}<li><strong>Weak RSA signatures:</strong> {{range $i, $v := .WeakSignatures}}{{if $i}}, {{end}}{{$v}}{{end}}</li>{{end}}
{{if .RSAKeyExchange}}<li><strong>RSA key exchange (no forward secrecy):</strong> {{range $i, $v := .RSAKeyExchange}}{{if $i}}, {{end}}{{$v}}{{end}}</li>{{end}}
</ul>
{{range .Findings}}<p class="{{.Level}}">{{mark .Level}} {{.Text}}</p>{{end}}
{{end}}

<h2>Server results</h2>
{{range .Results}}
<div class="card">
<h3>{{.Host}}:{{.Port}} — {{.Verdict}}</h3>
<p class="tag">{{.Service}}</p>
{{if not .Reachable}}
<p><strong>Error:</strong> {{.Error}}</p><p class="advice">{{.Advice}}</p>
{{else}}
<table>
{{if .SSH}}
<tr><th>SSH server</th><td>{{.SSH.Banner}}</td></tr>
<tr><th>Key exchange</th><td>{{join .SSH.KexAlgorithms ", "}}</td></tr>
<tr><th>Host keys</th><td>{{join .SSH.HostKeyAlgorithms ", "}}</td></tr>
{{if .SSH.Ciphers}}<tr><th>Ciphers</th><td>{{join .SSH.Ciphers ", "}}</td></tr>{{end}}
{{if .SSH.MACs}}<tr><th>MACs</th><td>{{join .SSH.MACs ", "}}</td></tr>{{end}}
{{else}}
<tr><th>Address</th><td>{{.IP}} (handshake {{.HandshakeMS}} ms)</td></tr>
<tr><th>Protocol</th><td>{{.TLSVersion}}, {{.CipherSuite}}</td></tr>
<tr><th>TLS versions</th><td>{{join .TLSVersions ", "}}</td></tr>
<tr><th>Key exchange</th><td>{{.NegotiatedGroup}}</td></tr>
<tr><th>Post-quantum groups</th><td>{{if .PQKex}}{{join .PQGroups ", "}}{{else}}none accepted{{end}}</td></tr>
{{with .Cert}}<tr><th>Certificate</th><td>{{.Subject}}, {{.KeyAlgorithm}}, signed with {{.SigAlgorithm}}</td></tr>
<tr><th>Expires</th><td>{{date .NotAfter}} ({{.DaysLeft}} days)</td></tr>
<tr><th>Trust</th><td>{{if .Trusted}}trusted{{else}}NOT trusted: {{.TrustError}}{{end}}</td></tr>{{end}}
{{end}}
</table>
{{with .Web}}
<p><strong>Web hardening:</strong> {{if .Error}}could not fetch the page ({{.Error}}){{else}}HSTS {{if .HSTS}}yes{{else}}no{{end}}, HTTPS redirect {{if .HTTPSRedirect}}yes{{else}}no{{end}}, CSP {{if .CSP}}yes{{else}}no{{end}}{{if .Missing}}, missing {{join .Missing ", "}}{{end}}{{end}}</p>
{{end}}
{{if .GroupTests}}<p class="sub">Key exchange groups, each offered on its own</p>
<table class="tests"><tr><th>Group</th><th>Accepted</th><th>Result</th></tr>
{{range .GroupTests}}<tr><td>{{.Offered}}</td><td class="{{acc .}}">{{acc .}}</td><td>{{.Detail}}</td></tr>{{end}}</table>{{end}}
{{if .VersionTests}}<p class="sub">TLS versions, each offered on its own</p>
<table class="tests"><tr><th>Version</th><th>Accepted</th><th>Result</th></tr>
{{range .VersionTests}}<tr><td>{{.Offered}}</td><td class="{{acc .}}">{{acc .}}</td><td>{{.Detail}}</td></tr>{{end}}</table>{{end}}
{{with .Cert}}{{if .Chain}}<p class="sub">Certificate chain</p>
<table class="tests"><tr><th>#</th><th>Subject</th><th>Key</th><th>Signature</th><th>Issuer</th><th>Expires</th></tr>
{{range $i, $c := .Chain}}<tr><td>{{add $i 1}}</td><td>{{$c.Subject}}</td><td>{{$c.KeyAlgorithm}}</td><td>{{$c.SigAlgorithm}}</td><td>{{$c.Issuer}}</td><td>{{$c.NotAfter.Format "2006-01-02"}}</td></tr>{{end}}</table>
<p class="fp">Serial <code>{{.Serial}}</code><br>SHA-256 <code>{{.SHA256}}</code></p>{{end}}{{end}}
{{if .Findings}}<ul>{{range .Findings}}<li class="{{.Level}}">{{mark .Level}} {{.Text}}</li>{{end}}</ul>{{end}}
<p class="advice">{{.Advice}}</p>
{{end}}
</div>
{{end}}

{{with .Email}}
<h2>Email authentication</h2>
{{if .Domain}}<p>Checked for <strong>{{.Domain}}</strong>.</p>{{end}}
<ul>
{{with .SPF}}<li><strong>SPF:</strong> {{if .Found}}<code>{{.Record}}</code> (all: {{.All}}, lookups: {{.Lookups}}){{atname .Domain $.Email.Domain}}{{else}}not found{{end}}</li>{{end}}
{{with .DMARC}}<li><strong>DMARC:</strong> {{if .Found}}p={{.Policy}}, pct={{.Percent}}{{atname .Domain $.Email.Domain}}{{else}}not found{{end}}</li>{{end}}
{{with .DKIM}}<li><strong>DKIM:</strong> {{if .Selectors}}{{join .Selectors ", "}}{{else}}no key at the {{len .Checked}} common selectors (not proof of absence){{end}}</li>{{end}}
{{with .MTASTS}}<li><strong>MTA-STS:</strong> {{if and (not .DNSRecord) .Error}}could not be checked: {{.Error}}{{else if not .DNSRecord}}not found{{else if .Error}}policy error: {{.Error}}{{else}}mode {{.Mode}}, max_age {{.MaxAge}}{{end}}</li>{{end}}
{{with .DANE}}<li><strong>DANE:</strong> {{if .Records}}{{range $mx, $rs := .Records}}{{$mx}} {{end}}{{else if .Error}}could not be checked: {{.Error}}{{else}}no TLSA records{{end}}</li>{{end}}
</ul>
{{end}}

{{with .DNS}}
<h2>DNS</h2>
{{if .Domain}}<p>Checked for <strong>{{.Domain}}</strong>.</p>{{end}}
<ul>
<li><strong>Nameservers:</strong> {{if .Nameservers}}{{join .Nameservers ", "}}{{else}}unknown{{end}}</li>
<li><strong>CAA:</strong> {{if .CAAFound}}{{range $i, $c := .CAA}}{{if $i}}, {{end}}{{.Tag}}={{.Value}}{{end}}{{atname .CAAName .Domain}}{{else if or .CAAError .Error}}could not be checked{{else}}none{{end}}</li>
<li><strong>DNSSEC:</strong> {{if .DNSSEC}}DS record present (chain not validated){{atname .DNSSECName .Domain}}{{else if or .DNSSECError .Error}}could not be checked{{else}}not signed{{end}}</li>
</ul>
{{end}}

{{if .Findings}}
<h2>Domain findings</h2>
<ul>{{range .Findings}}<li class="{{.Level}}">{{mark .Level}} {{.Text}}</li>{{end}}</ul>
{{end}}

<h2>Caveats</h2>
<ul class="caveats">{{range .Caveats}}<li>{{.}}</li>{{end}}</ul>
</main></body></html>`

// printDomainHTML writes a standalone HTML report.
func printDomainHTML(w io.Writer, rep *Report) error {
	funcs := template.FuncMap{
		"date":   func(t time.Time) string { return t.Format("2006-01-02 15:04 MST") },
		"secs":   func(ms int64) string { return fmt.Sprintf("%.1f", float64(ms)/1000) },
		"prio":   PriorityName,
		"mark":   func(level string) string { return marks[level] },
		"join":   strings.Join,
		"add":    func(a, b int) int { return a + b },
		"atname": atName,
		"acc":    attemptMark,
	}
	t, err := template.New("report").Funcs(funcs).Parse(domainHTMLTemplate)
	if err != nil {
		return err
	}
	return t.Execute(w, rep)
}

// writeTestsMarkdown lists every test handshake and the certificate chain.
func writeTestsMarkdown(b *strings.Builder, r Result) {
	table := func(title string, tests []Attempt) {
		if len(tests) == 0 {
			return
		}
		fmt.Fprintf(b, "\n**%s, each offered on its own:**\n\n| Offered | Accepted | Result |\n|---|---|---|\n", title)
		for _, a := range tests {
			acc := "no"
			switch {
			case a.Accepted:
				acc = "yes"
			case strings.HasPrefix(a.Detail, "not tried"), strings.HasPrefix(a.Detail, "offered in the first"):
				acc = "—"
			}
			fmt.Fprintf(b, "| %s | %s | %s |\n", md(a.Offered), acc, md(a.Detail))
		}
	}
	table("Key exchange groups", r.GroupTests)
	table("TLS versions", r.VersionTests)
	if c := r.Cert; c != nil && len(c.Chain) > 0 {
		b.WriteString("\n**Certificate chain:**\n\n| # | Subject | Key | Signature | Issuer | Expires |\n|---|---|---|---|---|---|\n")
		for i, cc := range c.Chain {
			fmt.Fprintf(b, "| %d | %s | %s | %s | %s | %s |\n", i+1, md(cc.Subject), md(cc.KeyAlgorithm),
				md(cc.SigAlgorithm), md(cc.Issuer), cc.NotAfter.Format("2006-01-02"))
		}
		fmt.Fprintf(b, "\nSerial `%s`, SHA-256 fingerprint `%s`\n", c.Serial, c.SHA256)
	}
}

// attemptMark is "yes", "no" or "na" (not tried) for one test handshake.
func attemptMark(a Attempt) string {
	switch {
	case a.Accepted:
		return "yes"
	case strings.HasPrefix(a.Detail, "not tried"), strings.HasPrefix(a.Detail, "offered in the first"):
		return "na"
	}
	return "no"
}
