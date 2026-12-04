package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxPorts        = 100
	portOpenTimeout = 3 * time.Second
)

// commonPorts is what "-ports common" checks: the usual places TLS and SSH
// are found. It is a short fixed list, not a sweep of every port.
var commonPorts = []int{21, 22, 25, 110, 143, 465, 587, 636, 853, 990, 993, 995, 5061, 8443, 8883, 9443}

// portServices says how to talk to a well-known port. Ports not listed are
// tried as plain TLS.
var portServices = map[int]target{
	21:   {Service: "FTP (STARTTLS)", startTLS: true, proto: "ftp"},
	22:   {Service: "SSH", proto: "ssh"},
	25:   {Service: "mail (SMTP STARTTLS)", startTLS: true, proto: "smtp"},
	110:  {Service: "POP3 (STARTTLS)", startTLS: true, proto: "pop3"},
	143:  {Service: "IMAP (STARTTLS)", startTLS: true, proto: "imap"},
	443:  {Service: "web (HTTPS)", alpn: true},
	465:  {Service: "mail submission (SMTPS)"},
	587:  {Service: "mail submission (SMTP STARTTLS)", startTLS: true, proto: "smtp"},
	636:  {Service: "LDAPS"},
	853:  {Service: "DNS over TLS"},
	990:  {Service: "FTPS"},
	993:  {Service: "IMAPS"},
	995:  {Service: "POP3S"},
	5061: {Service: "SIP over TLS"},
	8443: {Service: "web (HTTPS)", alpn: true},
	8883: {Service: "MQTT over TLS"},
	9443: {Service: "web (HTTPS)", alpn: true},
}

// SSHInfo is what an SSH server announces before any authentication.
type SSHInfo struct {
	Banner            string   `json:"banner"`
	KexAlgorithms     []string `json:"kex_algorithms"`
	HostKeyAlgorithms []string `json:"host_key_algorithms"`
	Ciphers           []string `json:"ciphers,omitempty"` // server to client
	MACs              []string `json:"macs,omitempty"`    // server to client
}

// ParsePorts reads the -ports flag: "common" or a comma-separated list.
func ParsePorts(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if s == "common" {
		return commonPorts, nil
	}
	var out []int
	seen := map[int]bool{}
	for _, f := range strings.Split(s, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q: use \"common\" or a list such as 22,8443", f)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > maxPorts {
		return nil, fmt.Errorf("too many ports: at most %d", maxPorts)
	}
	return out, nil
}

func portTarget(host string, port int) target {
	t, ok := portServices[port]
	if !ok {
		t = target{Service: "TLS"}
	}
	t.Host, t.Port = host, port
	return t
}

func (s *Scanner) dialer() *net.Dialer {
	d := &net.Dialer{}
	if !s.AllowPrivate {
		d.Control = publicOnly
	}
	return d
}

// portTargets tries a TCP connection to each of s.Ports on host and returns
// a target for every port that answered, and the ports that did not.
func (s *Scanner) portTargets(ctx context.Context, host string, have []target) (open []target, closed []int) {
	var ports []int
	for _, p := range s.Ports {
		dup := false
		for _, t := range have {
			dup = dup || (t.Host == host && t.Port == p)
		}
		if !dup {
			ports = append(ports, p)
		}
	}
	isOpen := make([]bool, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(ctx, min(s.timeout(), portOpenTimeout))
			defer cancel()
			conn, err := s.dialer().DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(p)))
			if err == nil {
				conn.Close()
				isOpen[i] = true
			}
		}()
	}
	wg.Wait()
	for i, p := range ports {
		if isOpen[i] {
			open = append(open, portTarget(host, p))
			s.logf("%s port %d: open, will examine as %s", host, p, portTarget(host, p).Service)
		} else {
			closed = append(closed, p)
			s.logf("%s port %d: no answer", host, p)
		}
	}
	return open, closed
}

// startTLS runs the plaintext exchange that asks a server to switch to TLS.
func startTLS(conn net.Conn, proto string) error {
	switch proto {
	case "imap":
		br := bufio.NewReader(io.LimitReader(conn, 64<<10))
		if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "* OK") {
			return fmt.Errorf("IMAP greeting: %q %v", strings.TrimSpace(line), err)
		}
		if _, err := io.WriteString(conn, "a1 STARTTLS\r\n"); err != nil {
			return err
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return fmt.Errorf("IMAP STARTTLS: %w", err)
			}
			if strings.HasPrefix(line, "a1 OK") {
				return nil
			}
			if strings.HasPrefix(line, "a1 ") {
				return errNoStartTLS
			}
		}
	case "pop3":
		br := bufio.NewReader(io.LimitReader(conn, 64<<10))
		if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "+OK") {
			return fmt.Errorf("POP3 greeting: %q %v", strings.TrimSpace(line), err)
		}
		if _, err := io.WriteString(conn, "STLS\r\n"); err != nil {
			return err
		}
		line, err := br.ReadString('\n')
		if err != nil {
			return fmt.Errorf("POP3 STLS: %w", err)
		}
		if !strings.HasPrefix(line, "+OK") {
			return errNoStartTLS
		}
		return nil
	case "ftp":
		tp := textproto.NewConn(conn)
		if _, _, err := tp.ReadResponse(220); err != nil {
			return fmt.Errorf("FTP greeting: %w", err)
		}
		if err := tp.PrintfLine("AUTH TLS"); err != nil {
			return err
		}
		if _, _, err := tp.ReadResponse(234); err != nil {
			var pe *textproto.Error
			if errors.As(err, &pe) {
				return errNoStartTLS
			}
			return fmt.Errorf("FTP AUTH TLS: %w", err)
		}
		return nil
	}
	return smtpStartTLS(conn)
}

// probeSSH reads the algorithms an SSH server announces. SSH servers send
// their full list before authentication, so one connection that never logs
// in is enough.
func (s *Scanner) probeSSH(ctx context.Context, t target) Result {
	r := Result{Host: t.Host, Port: t.Port, Service: t.Service}
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	s.logf("%s: connecting (SSH), reading the server's algorithm list without logging in", addr)
	conn, err := s.dialer().DialContext(ctx, "tcp", addr)
	if err != nil {
		s.logf("%s: cannot connect: %s", addr, reason(err))
		return r.failed(t, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	start := time.Now()
	info, err := readSSHKexInit(conn)
	if err != nil {
		s.logf("%s: SSH exchange failed: %s", addr, reason(err))
		return r.failed(t, err)
	}
	s.logf("%s: %s, %d key exchange methods, %d host key types", addr, info.Banner, len(info.KexAlgorithms), len(info.HostKeyAlgorithms))

	r.Reachable = true
	r.SSH = info
	r.HandshakeMS = time.Since(start).Milliseconds()
	if ap, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
		r.IP = ap.Addr().Unmap().String()
	}
	var sha1Kex []string
	for _, k := range info.KexAlgorithms {
		lower := strings.ToLower(k)
		if strings.Contains(lower, "mlkem") || strings.Contains(lower, "sntrup") || strings.Contains(lower, "kyber") {
			r.PQGroups = append(r.PQGroups, k)
		}
		if strings.HasSuffix(lower, "-sha1") {
			sha1Kex = append(sha1Kex, k)
		}
	}
	add := func(level, format string, args ...any) {
		r.Findings = append(r.Findings, Finding{level, fmt.Sprintf(format, args...)})
	}
	if len(r.PQGroups) > 0 {
		// In SSH the client's preference decides, and current clients put
		// post-quantum first, so offering it is what matters.
		r.PQKex, r.PQPreferred, r.PQGroup = true, true, r.PQGroups[0]
		r.Verdict = VerdictReady
		r.Advice = "Offers post-quantum SSH key exchange. Sessions from clients that support it, such as OpenSSH 9.0 or newer, are protected against being recorded now and decrypted later."
		add(LevelGood, "Offers post-quantum key exchange: %s.", strings.Join(r.PQGroups, ", "))
	} else {
		r.Verdict = VerdictUpgradeable
		r.Advice = "Offers only classical SSH key exchange. OpenSSH has offered a post-quantum hybrid by default since version 9.0 (sntrup761x25519) and added mlkem768x25519 in 9.9, so upgrading the SSH server is usually enough."
		add(LevelWarn, "No post-quantum key exchange offered. Sessions recorded today could be decrypted later by a quantum computer.")
	}
	if len(sha1Kex) > 0 {
		add(LevelWarn, "Still offers SHA-1 based key exchange: %s.", strings.Join(sha1Kex, ", "))
	}
	add(LevelInfo, "Host keys use classical signatures (%s), as on every SSH server today.", strings.Join(info.HostKeyAlgorithms, ", "))
	s.logf("%s: verdict %s", addr, r.Verdict)
	return r
}

// readSSHKexInit exchanges version banners and parses the server's first
// packet, SSH_MSG_KEXINIT (RFC 4253, section 7.1).
func readSSHKexInit(conn net.Conn) (*SSHInfo, error) {
	br := bufio.NewReader(io.LimitReader(conn, 512<<10))
	info := &SSHInfo{}
	for i := 0; i < 20 && info.Banner == ""; i++ { // servers may send other lines first
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("reading SSH banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			info.Banner = strings.TrimRight(line, "\r\n")
		}
	}
	if info.Banner == "" {
		return nil, errors.New("no SSH banner received")
	}
	if _, err := io.WriteString(conn, "SSH-2.0-pqscan\r\n"); err != nil {
		return nil, err
	}

	var hdr [5]byte // packet length, padding length
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("reading SSH key exchange: %w", err)
	}
	n, pad := int(binary.BigEndian.Uint32(hdr[:4])), int(hdr[4])
	if n < 2 || n > 256<<10 {
		return nil, errors.New("malformed SSH packet")
	}
	payload := make([]byte, n-1)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, fmt.Errorf("reading SSH key exchange: %w", err)
	}
	if pad > len(payload) {
		return nil, errors.New("malformed SSH packet")
	}
	payload = payload[:len(payload)-pad]
	const kexInit, cookieLen = 20, 16
	if len(payload) < 1+cookieLen || payload[0] != kexInit {
		return nil, errors.New("server did not send its key exchange list")
	}
	rest := payload[1+cookieLen:]
	kex, rest, ok := sshNameList(rest)
	hostKeys, rest, ok2 := sshNameList(rest)
	if !ok || !ok2 {
		return nil, errors.New("malformed SSH key exchange list")
	}
	// Then ciphers and MACs, client to server and server to client.
	if _, rest, ok := sshNameList(rest); ok {
		if ciphers, rest, ok := sshNameList(rest); ok {
			info.Ciphers = ciphers
			if _, rest, ok := sshNameList(rest); ok {
				if macs, _, ok := sshNameList(rest); ok {
					info.MACs = macs
				}
			}
		}
	}
	for _, k := range kex {
		// Not algorithms: markers for protocol extensions.
		if !strings.HasPrefix(k, "ext-info-") && !strings.HasPrefix(k, "kex-strict-") {
			info.KexAlgorithms = append(info.KexAlgorithms, k)
		}
	}
	info.HostKeyAlgorithms = hostKeys
	return info, nil
}

// sshNameList reads one length-prefixed, comma-separated list.
func sshNameList(b []byte) (names []string, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint32(b))
	if n > len(b)-4 {
		return nil, nil, false
	}
	if n > 0 {
		names = strings.Split(string(b[4:4+n]), ",")
	}
	return names, b[4+n:], true
}
