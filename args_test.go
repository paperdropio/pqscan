package main

import (
	"flag"
	"slices"
	"testing"
)

func TestParseArgs(t *testing.T) {
	for _, tc := range []struct {
		in       []string
		pdf      string
		code     bool
		wantArgs []string
	}{
		{[]string{"-code", "./src", "-pdf", "r.pdf"}, "r.pdf", true, []string{"./src"}},
		{[]string{"-pdf", "r.pdf", "-code", "./src"}, "r.pdf", true, []string{"./src"}},
		{[]string{"a.com", "-pdf=r.pdf", "b.com"}, "r.pdf", false, []string{"a.com", "b.com"}},
		{[]string{"-code", "--", "-odd-name", "x"}, "", true, []string{"-odd-name", "x"}},
		{[]string{"a", "--", "-pdf", "b"}, "", false, []string{"a", "-pdf", "b"}},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		pdf := fs.String("pdf", "", "")
		code := fs.Bool("code", false, "")
		got := parseArgs(fs, tc.in)
		if !slices.Equal(got, tc.wantArgs) || *pdf != tc.pdf || *code != tc.code {
			t.Errorf("%q: args %q pdf %q code %v", tc.in, got, *pdf, *code)
		}
	}
}
