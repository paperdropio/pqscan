package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestProgressStatus(t *testing.T) {
	var buf bytes.Buffer
	p := &Progress{w: &buf, start: time.Now(), active: map[string]time.Time{}, stop: make(chan struct{}), width: 100}
	p.Stage("example.com: testing servers", 4, "servers")
	p.Begin("a.example.com:443")
	p.Begin("mx.example.com:25 #1")
	p.active["mx.example.com:25 #1"] = time.Now().Add(-5 * time.Second)
	p.End("a.example.com:443")
	p.Add(1)
	if got, want := p.status(), "example.com: testing servers: 2/4 servers done, 2 left; waiting on mx.example.com:25 (5s)"; got != want {
		t.Errorf("status = %q, want %q", got, want)
	}
	p.Finish()
	out := buf.String()
	if !strings.Contains(out, "] example.com: testing servers: 4 servers") || !strings.Contains(out, "] Done.") {
		t.Errorf("log output:\n%s", out)
	}
	var nilP *Progress // a nil Progress must be safe to use
	nilP.Stage("x", 1, "y")
	nilP.Begin("x")
	nilP.End("x")
	nilP.Finish()
}
