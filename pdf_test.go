package main

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const sampleMD = "# Report: example.com\n\n**Risk:** High  \n**Summary:** 1 of 2 <servers> ready.\n\n" +
	"## Priority actions\n\n| Priority | Area | Action |\n|---|---|---|\n| High | TLS | Use `X25519MLKEM768` a\\|b |\n\n" +
	"- x Broken today\n- ! Warning (with parentheses) and a back\\slash\n- + Good — fine\n"

func TestMarkdownToHTML(t *testing.T) {
	h := markdownToHTML(sampleMD)
	for _, want := range []string{
		"<h1>Report: example.com</h1>",
		"<strong>Risk:</strong> High<br>",
		"1 of 2 &lt;servers&gt; ready.",
		"<th>Priority</th><th>Area</th><th>Action</th>",
		"<td>Use <code>X25519MLKEM768</code> a|b</td>",
		`<li class="bad">x Broken today</li>`,
		`<li class="good">+ Good — fine</li>`,
	} {
		if !strings.Contains(h, want) {
			t.Errorf("missing %q in:\n%s", want, h)
		}
	}
	page := string(markdownPage(sampleMD))
	if !strings.Contains(page, "<title>Report: example.com</title>") || !strings.Contains(page, "@page") {
		t.Error("page lacks title or print styles")
	}
}

func TestMarkdownToPDF(t *testing.T) {
	var long strings.Builder
	long.WriteString(sampleMD)
	for i := 0; i < 200; i++ { // force several pages
		fmt.Fprintf(&long, "- ! Finding number %d with enough words to wrap past the end of a single line of fixed-width text in the report\n", i)
	}
	pdf := markdownToPDF(long.String())
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) || !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatal("not a PDF")
	}
	// Every xref offset must point at the start of its object.
	m := regexp.MustCompile(`startxref\n(\d+)`).FindSubmatch(pdf)
	if m == nil {
		t.Fatal("no startxref")
	}
	xref, _ := strconv.Atoi(string(m[1]))
	if !bytes.HasPrefix(pdf[xref:], []byte("xref\n")) {
		t.Fatal("startxref does not point at the xref table")
	}
	entries := regexp.MustCompile(`(\d{10}) 00000 n `).FindAllSubmatch(pdf[xref:], -1)
	for i, e := range entries {
		off, _ := strconv.Atoi(string(e[1]))
		if want := fmt.Sprintf("%d 0 obj", i+1); !bytes.HasPrefix(pdf[off:], []byte(want)) {
			t.Fatalf("xref entry %d points at %q", i+1, pdf[off:off+12])
		}
	}
	pages := regexp.MustCompile(`/Count (\d+)`).FindSubmatch(pdf)
	if n, _ := strconv.Atoi(string(pages[1])); n < 3 {
		t.Errorf("expected several pages, got %d", n)
	}
	if !bytes.Contains(pdf, []byte("/Title (Report: example.com)")) {
		t.Error("missing document title")
	}
}

func TestPDFHelpers(t *testing.T) {
	if got := pdfString(`a(b)c\d — é`); got != `a\(b\)c\\d - ?` {
		t.Errorf("pdfString = %q", got)
	}
	got := wrap("one two three 0123456789abcdef", 8)
	want := []string{"one two", "three", "01234567", "89abcdef"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("wrap = %q", got)
	}
}
