package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// NewProgressLog returns a Scanner.Log function that writes one timestamped
// line per step to w. It is safe for concurrent use.
func NewProgressLog(w io.Writer) func(string) {
	var mu sync.Mutex
	start := time.Now()
	return func(msg string) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(w, "[%6.1fs] %s\n", time.Since(start).Seconds(), msg)
	}
}

// logf reports a progress step when -v is on.
func (s *Scanner) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log(fmt.Sprintf(format, args...))
	}
}

// reason turns a handshake or connection error into a short explanation.
func reason(err error) string {
	if err == nil {
		return ""
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timed out"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "handshake failure"):
		return "refused by the server (handshake failure)"
	case strings.Contains(msg, "protocol version"):
		return "refused by the server (protocol version not supported)"
	case strings.Contains(msg, "insufficient security"):
		return "refused by the server (insufficient security)"
	case strings.Contains(msg, "illegal parameter"):
		return "refused by the server (illegal parameter)"
	case strings.Contains(msg, "connection reset"):
		return "connection reset by the server"
	case strings.Contains(msg, "EOF"):
		return "server closed the connection"
	case strings.Contains(msg, "connection refused"):
		return "connection refused"
	}
	msg = strings.TrimPrefix(msg, "remote error: ")
	return strings.TrimPrefix(msg, "tls: ")
}

// firstLine returns the first line of s.
func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return s
}

// countJSON describes a CLI's JSON answer for the progress log.
func countJSON(out []byte) string {
	var v any
	if err := json.Unmarshal(out, &v); err != nil {
		return fmt.Sprintf("%d bytes", len(out))
	}
	switch x := v.(type) {
	case []any:
		return plural(len(x), "item", "items")
	case map[string]any:
		for _, val := range x { // AWS wraps lists: {"Keys": [...]}
			if l, ok := val.([]any); ok && len(x) <= 2 {
				return plural(len(l), "item", "items")
			}
		}
		return "1 object"
	}
	return "answer received"
}

// printRecs prints the prioritised actions in full: why each matters, what
// to do, what it affects and where to read more.
func printRecs(w io.Writer, recs []Recommendation) {
	if len(recs) == 0 {
		fmt.Fprintln(w, "Priority actions: none.")
		fmt.Fprintln(w)
		return
	}
	fmt.Fprintln(w, "Priority actions:")
	for i, r := range recs {
		fmt.Fprintf(w, "\n  %d. [%s] %s: %s\n", i+1, PriorityName(r.Priority), r.Area, r.Title)
		if r.Detail != "" {
			writeWrapped(w, "     Why:     ", r.Detail)
		}
		if r.Action != "" {
			writeWrapped(w, "     Fix:     ", r.Action)
		}
		if len(r.Affects) > 0 {
			writeWrapped(w, "     Affects: ", fmt.Sprintf("%s: %s", plural(len(r.Affects), "item", "items"), strings.Join(r.Affects, ", ")))
		}
		if len(r.References) > 0 {
			writeWrapped(w, "     See:     ", strings.Join(r.References, ", "))
		}
	}
	fmt.Fprintln(w)
}

// writeWrapped prints text after prefix, wrapped at 100 columns, with
// continuation lines indented to line up.
func writeWrapped(w io.Writer, prefix, text string) {
	const width = 100
	indent := strings.Repeat(" ", len(prefix))
	line := prefix
	for _, word := range strings.Fields(text) {
		if len(line) > len(indent) && len(line)+1+len(word) > width {
			fmt.Fprintln(w, line)
			line = indent
		}
		if len(line) > len(indent) {
			line += " "
		}
		line += word
	}
	fmt.Fprintln(w, line)
}

// printTests prints every test handshake made against one server.
func printTests(w io.Writer, r Result) {
	mark := func(a Attempt) string {
		switch {
		case a.Accepted:
			return "yes"
		case strings.HasPrefix(a.Detail, "not tried"), strings.HasPrefix(a.Detail, "offered in the first"):
			return " - "
		}
		return "no "
	}
	if len(r.GroupTests) > 0 {
		fmt.Fprintln(w, "    key exchange groups, each offered on its own:")
		for _, a := range r.GroupTests {
			kind := "classical"
			if strings.Contains(a.Offered, "MLKEM") {
				kind = "post-quantum"
			}
			fmt.Fprintf(w, "      %s  %-20s %-13s %s\n", mark(a), a.Offered, kind, a.Detail)
		}
	}
	if len(r.VersionTests) > 0 {
		fmt.Fprintln(w, "    TLS versions, each offered on its own:")
		for _, a := range r.VersionTests {
			fmt.Fprintf(w, "      %s  %-20s %s\n", mark(a), a.Offered, a.Detail)
		}
	}
	if c := r.Cert; c != nil && len(c.Chain) > 0 {
		fmt.Fprintln(w, "    certificate chain sent by the server:")
		for i, cc := range c.Chain {
			fmt.Fprintf(w, "      %d. %s, %s, signed with %s by %s, expires %s\n",
				i+1, cc.Subject, cc.KeyAlgorithm, cc.SigAlgorithm, cc.Issuer, cc.NotAfter.Format("2006-01-02"))
		}
		if len(c.Names) > 0 {
			more := ""
			if c.NameCount > len(c.Names) {
				more = fmt.Sprintf(" and %d more", c.NameCount-len(c.Names))
			}
			writeWrapped(w, "      names:   ", strings.Join(c.Names, ", ")+more)
		}
		fmt.Fprintf(w, "      serial:  %s\n      SHA-256: %s\n", c.Serial, c.SHA256)
		if !c.Trusted && c.TrustError != "" {
			fmt.Fprintf(w, "      trust:   %s\n", c.TrustError)
		}
	}
}
