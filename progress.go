package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Progress shows what a scan is doing and what is left, without the
// step-by-step detail of -v. On a terminal it is one status line, redrawn in
// place and cleared when the scan ends. Elsewhere (a pipe or a CI log) it
// prints a line when each stage starts and a status line every ten seconds.
// All methods are safe on a nil *Progress, which shows nothing.
type Progress struct {
	mu     sync.Mutex
	w      io.Writer
	tty    bool
	width  int
	start  time.Time
	stage  string
	total  int // 0 when unknown
	done   int
	unit   string // "servers", "files", ...
	note   string // extra counts, such as "5 hosts up"
	active map[string]time.Time
	shown  bool
	stop   chan struct{}
	wg     sync.WaitGroup
}

// NewProgress starts a progress display on f (normally os.Stderr).
func NewProgress(f *os.File) *Progress {
	p := &Progress{w: f, start: time.Now(), active: map[string]time.Time{}, stop: make(chan struct{}), width: 100}
	if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb" {
		p.tty = true
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 20 {
		p.width = c
	}
	every := 10 * time.Second
	if p.tty {
		every = 200 * time.Millisecond
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				p.mu.Lock()
				if p.stage != "" {
					p.render()
				}
				p.mu.Unlock()
			case <-p.stop:
				return
			}
		}
	}()
	return p
}

// Stage starts a new step of the scan. total is the number of items in it,
// or 0 if not known in advance.
func (p *Progress) Stage(name string, total int, unit string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stage, p.total, p.done, p.unit, p.note = name, total, 0, unit, ""
	clear(p.active)
	if !p.tty {
		what := name
		if total > 0 {
			what += fmt.Sprintf(": %d %s", total, unit)
		}
		fmt.Fprintf(p.w, "[%s] %s\n", p.elapsed(), what)
		return
	}
	p.render()
}

// Begin marks an item as in progress; End marks it done.
func (p *Progress) Begin(item string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.active[item] = time.Now()
	p.mu.Unlock()
}

func (p *Progress) End(item string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	delete(p.active, item)
	p.done++
	p.mu.Unlock()
}

// Add counts n items done without naming them.
func (p *Progress) Add(n int) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.done += n
	p.mu.Unlock()
}

// Note sets a short status, such as "12 hosts up".
func (p *Progress) Note(s string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.note = s
	p.mu.Unlock()
}

// Finish clears the status line and stops the display.
func (p *Progress) Finish() {
	if p == nil {
		return
	}
	select {
	case <-p.stop:
		return // already finished
	default:
	}
	close(p.stop)
	p.wg.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tty && p.shown {
		fmt.Fprint(p.w, "\r\033[K")
	} else if !p.tty && p.stage != "" {
		fmt.Fprintf(p.w, "[%s] Done.\n", p.elapsed())
	}
	p.stage = ""
}

func (p *Progress) elapsed() string {
	d := time.Since(p.start).Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}

// status is the current line, without the elapsed time.
func (p *Progress) status() string {
	var b strings.Builder
	b.WriteString(p.stage)
	switch {
	case p.total > 0:
		fmt.Fprintf(&b, ": %d/%d %s done", min(p.done, p.total), p.total, p.unit)
		if left := p.total - p.done; left > 0 {
			fmt.Fprintf(&b, ", %d left", left)
		}
	case p.done > 0:
		fmt.Fprintf(&b, ": %d %s done", p.done, p.unit)
	}
	if p.note != "" {
		b.WriteString(", " + p.note)
	}
	if len(p.active) > 0 {
		// Name the item that has been running longest: that is what the
		// scan is waiting on.
		items := make([]string, 0, len(p.active))
		for k := range p.active {
			items = append(items, k)
		}
		sort.Slice(items, func(i, j int) bool { return p.active[items[i]].Before(p.active[items[j]]) })
		wait := time.Since(p.active[items[0]])
		label, _, _ := strings.Cut(items[0], " #") // items may carry a unique suffix
		if len(label) > 28 {
			label = label[:12] + "..." + label[len(label)-13:]
		}
		fmt.Fprintf(&b, "; waiting on %s", label)
		if wait >= 2*time.Second {
			fmt.Fprintf(&b, " (%ds)", int(wait.Seconds()))
		}
		if len(items) > 1 {
			fmt.Fprintf(&b, " and %d more", len(items)-1)
		}
	}
	return b.String()
}

var spinner = []string{"|", "/", "-", "\\"}

func (p *Progress) render() {
	if !p.tty {
		fmt.Fprintf(p.w, "[%s] %s\n", p.elapsed(), p.status())
		return
	}
	spin := spinner[int(time.Since(p.start)/(200*time.Millisecond))%len(spinner)]
	line := fmt.Sprintf("%s %s  %s", spin, p.elapsed(), p.status())
	if len(line) > p.width-1 {
		line = line[:p.width-4] + "..."
	}
	fmt.Fprint(p.w, "\r\033[K"+line)
	p.shown = true
}

// Clear erases the status line so other output can be printed; it is
// redrawn at the next update.
func (p *Progress) Clear() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tty && p.shown {
		fmt.Fprint(p.w, "\r\033[K")
		p.shown = false
	}
}
