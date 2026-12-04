package main

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
	"time"
)

// A small PDF writer for reports when no browser is available. It lays out
// pqscan's Markdown with the standard PDF fonts (Courier for text and tables,
// Helvetica Bold for headings), so it needs no font files and no other
// programs. Courier's fixed width makes wrapping and table columns exact.

const (
	pageW, pageH   = 595.0, 842.0 // A4 in points
	marginX        = 42.0
	marginTop      = 48.0
	marginBottom   = 50.0
	bodySize       = 8.6
	charW          = 0.6 // Courier advance, as a fraction of the font size
	lineGap        = 1.32
	headingCharW   = 0.62 // generous estimate for Helvetica Bold
	textWidthChars = 99   // (pageW - 2*marginX) / (bodySize * charW), rounded down
)

var (
	colorText  = [3]float64{0.09, 0.13, 0.16}
	colorMuted = [3]float64{0.36, 0.41, 0.46}
	colorGood  = [3]float64{0.06, 0.48, 0.31}
	colorWarn  = [3]float64{0.63, 0.36, 0}
	colorBad   = [3]float64{0.70, 0.15, 0.12}
	colorRule  = [3]float64{0.80, 0.83, 0.87}
)

type pdfLayout struct {
	pages [][]byte
	cur   *bytes.Buffer
	y     float64
	title string
}

func (l *pdfLayout) newPage() {
	if l.cur != nil {
		l.pages = append(l.pages, l.cur.Bytes())
	}
	l.cur = &bytes.Buffer{}
	l.y = pageH - marginTop
}

// need starts a new page unless h points still fit.
func (l *pdfLayout) need(h float64) {
	if l.cur == nil || l.y-h < marginBottom {
		l.newPage()
	}
}

func (l *pdfLayout) gap(h float64) {
	if l.cur != nil && l.y < pageH-marginTop {
		l.y -= h
	}
}

// text draws one line at x and moves down.
func (l *pdfLayout) text(font string, size, x float64, s string, c [3]float64) {
	h := size * lineGap
	l.need(h)
	l.y -= h
	fmt.Fprintf(l.cur, "%.3f %.3f %.3f rg BT /%s %.2f Tf %.2f %.2f Td (%s) Tj ET\n",
		c[0], c[1], c[2], font, size, x, l.y+size*0.25, pdfString(s))
}

func (l *pdfLayout) rule(x0, x1 float64, c [3]float64) {
	l.need(2)
	fmt.Fprintf(l.cur, "%.3f %.3f %.3f RG 0.6 w %.2f %.2f m %.2f %.2f l S\n", c[0], c[1], c[2], x0, l.y-1, x1, l.y-1)
	l.y -= 2
}

// wrap breaks s into lines of at most n characters, at spaces where possible.
func wrap(s string, n int) []string {
	if n < 4 {
		n = 4
	}
	var out []string
	for _, para := range strings.Split(s, "\n") {
		line := ""
		for _, word := range strings.Fields(para) {
			for len(word) > n { // break very long words, such as fingerprints
				if line != "" {
					out = append(out, line)
					line = ""
				}
				out = append(out, word[:n])
				word = word[n:]
			}
			switch {
			case line == "":
				line = word
			case len(line)+1+len(word) <= n:
				line += " " + word
			default:
				out = append(out, line)
				line = word
			}
		}
		out = append(out, line)
	}
	return out
}

// plainInline removes Markdown emphasis and escapes from a line.
func plainInline(s string) string {
	if len(s) > 2 && strings.HasPrefix(s, "_") && strings.HasSuffix(s, "_") {
		s = s[1 : len(s)-1]
	}
	s = strings.ReplaceAll(s, `\|`, "|")
	s = strings.ReplaceAll(s, "**", "")
	return strings.ReplaceAll(s, "`", "")
}

// pdfASCII replaces characters the standard fonts cannot show.
var pdfASCII = strings.NewReplacer("—", "-", "–", "-", "’", "'", "‘", "'", "“", `"`, "”", `"`,
	"…", "...", "≥", ">=", "≤", "<=", "×", "x", "→", "->", "•", "-", " ", " ")

func pdfString(s string) string {
	s = pdfASCII.Replace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r >= 32 && r < 127:
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

// markColor picks the colour of a finding from its leading mark.
func markColor(s string) [3]float64 {
	switch {
	case strings.HasPrefix(s, "x "):
		return colorBad
	case strings.HasPrefix(s, "! "):
		return colorWarn
	case strings.HasPrefix(s, "+ "):
		return colorGood
	}
	return colorText
}

// table lays out a Markdown table in fixed-width columns.
func (l *pdfLayout) table(rows [][]string) {
	if len(rows) == 0 {
		return
	}
	cols := 0
	for _, r := range rows {
		cols = max(cols, len(r))
	}
	width := make([]int, cols)
	for _, r := range rows {
		for i, c := range r {
			width[i] = max(width[i], len(plainInline(c)))
		}
	}
	avail := textWidthChars - 2*(cols-1)
	for sum(width) > avail { // shrink the widest column until it fits
		wi := 0
		for i := range width {
			if width[i] > width[wi] {
				wi = i
			}
		}
		if width[wi] <= 6 {
			break
		}
		width[wi]--
	}
	cw := bodySize * charW
	for ri, r := range rows {
		cells := make([][]string, cols)
		height := 1
		for i := 0; i < cols; i++ {
			txt := ""
			if i < len(r) {
				txt = plainInline(r[i])
			}
			cells[i] = wrap(txt, width[i])
			height = max(height, len(cells[i]))
		}
		l.need(float64(height) * bodySize * lineGap)
		font := "F1"
		if ri == 0 {
			font = "F2"
		}
		for k := 0; k < height; k++ {
			l.y -= bodySize * lineGap
			x := marginX
			for i := 0; i < cols; i++ {
				if k < len(cells[i]) && cells[i][k] != "" {
					c := colorText
					if ri == 0 {
						c = colorMuted
					}
					fmt.Fprintf(l.cur, "%.3f %.3f %.3f rg BT /%s %.2f Tf %.2f %.2f Td (%s) Tj ET\n",
						c[0], c[1], c[2], font, bodySize, x, l.y+bodySize*0.25, pdfString(cells[i][k]))
				}
				x += float64(width[i]+2) * cw
			}
		}
		l.rule(marginX, pageW-marginX, colorRule)
	}
	l.gap(6)
}

func sum(xs []int) int {
	n := 0
	for _, x := range xs {
		n += x
	}
	return n
}

// markdownToPDF renders a Markdown report as a PDF document.
func markdownToPDF(md string) []byte {
	l := &pdfLayout{}
	l.newPage()
	lines := strings.Split(md, "\n")
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		switch {
		case t == "":
			l.gap(4)
		case mdHead.MatchString(t):
			m := mdHead.FindStringSubmatch(t)
			level := len(m[1])
			size := map[int]float64{1: 17, 2: 13, 3: 11, 4: 10}[level]
			head := plainInline(m[2])
			if level == 1 && l.title == "" {
				l.title = head
			}
			l.gap(map[int]float64{1: 0, 2: 10, 3: 6, 4: 4}[level])
			// Keep a heading with at least two lines of what follows it.
			l.need(size*lineGap + 3*bodySize*lineGap)
			for _, w := range wrap(head, int((pageW-2*marginX)/(size*headingCharW))) {
				l.text("F3", size, marginX, w, colorText)
			}
			if level <= 2 {
				l.rule(marginX, pageW-marginX, colorRule)
			}
			l.gap(3)
		case strings.HasPrefix(t, "|") && i+1 < len(lines) && mdSep.MatchString(strings.TrimSpace(lines[i+1])):
			var rows [][]string
			rows = append(rows, mdCells(t))
			i += 2
			for ; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
				rows = append(rows, mdCells(lines[i]))
			}
			i--
			l.table(rows)
		case strings.HasPrefix(t, "- "):
			item := plainInline(strings.TrimPrefix(t, "- "))
			c := markColor(item)
			bullet := "- "
			for _, m := range marks { // a finding's own mark is its bullet
				if strings.HasPrefix(item, m+" ") {
					bullet, item = m+" ", item[len(m)+1:]
				}
			}
			for k, w := range wrap(item, textWidthChars-2) {
				prefix := bullet
				if k > 0 {
					prefix = "  "
				}
				l.text("F1", bodySize, marginX, prefix+w, c)
			}
		default:
			for _, w := range wrap(plainInline(t), textWidthChars) {
				l.text("F1", bodySize, marginX, w, colorText)
			}
		}
	}
	l.pages = append(l.pages, l.cur.Bytes())
	return assemblePDF(l.pages, l.title)
}

func mdCells(row string) []string {
	row = strings.ReplaceAll(strings.TrimSpace(row), `\|`, "\x01")
	row = strings.TrimSuffix(strings.TrimPrefix(row, "|"), "|")
	var out []string
	for _, c := range strings.Split(row, "|") {
		out = append(out, strings.ReplaceAll(strings.TrimSpace(c), "\x01", "|"))
	}
	return out
}

// assemblePDF writes the page contents into a PDF file with page numbers.
func assemblePDF(pages [][]byte, title string) []byte {
	var b bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	b.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	// 1 catalog, 2 pages, 3-5 fonts, 6 info, then a content and page object per page.
	n := len(pages)
	kids := make([]string, n)
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", 7+2*i+1)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] >>", n, strings.Join(kids, " ")))
	for _, f := range []string{"Courier", "Courier-Bold", "Helvetica-Bold"} {
		obj("<< /Type /Font /Subtype /Type1 /BaseFont /" + f + " /Encoding /WinAnsiEncoding >>")
	}
	if title == "" {
		title = "pqscan report"
	}
	obj(fmt.Sprintf("<< /Title (%s) /Producer (pqscan) /CreationDate (D:%s) >>",
		pdfString(title), time.Now().UTC().Format("20060102150405Z")))
	for i, content := range pages {
		var c bytes.Buffer
		c.Write(content)
		footer := fmt.Sprintf("%s  -  page %d of %d", title, i+1, n)
		fmt.Fprintf(&c, "%.3f %.3f %.3f rg BT /F1 7.5 Tf %.2f %.2f Td (%s) Tj ET\n",
			colorMuted[0], colorMuted[1], colorMuted[2], marginX, marginBottom-22, pdfString(footer))
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		zw.Write(c.Bytes())
		zw.Close()
		obj(fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", z.Len(), z.String()))
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>",
			pageW, pageH, len(offsets)))
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return b.Bytes()
}
