package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	if got, err := ParsePorts("common"); err != nil || len(got) != len(commonPorts) {
		t.Errorf("common = %v, %v", got, err)
	}
	if got, err := ParsePorts(" 22, 8443,22 "); err != nil || !reflect.DeepEqual(got, []int{22, 8443}) {
		t.Errorf("list = %v, %v", got, err)
	}
	if got, err := ParsePorts(""); err != nil || got != nil {
		t.Errorf("empty = %v, %v", got, err)
	}
	for _, bad := range []string{"0", "65536", "ssh", "22,,23", "1-100"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("ParsePorts(%q): want error", bad)
		}
	}
}

// listen runs handle for every connection to a loopback listener.
func listen(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				handle(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestStartTLSDialects(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t)}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	scripts := map[string][3]string{ // greeting, expected command, reply
		"imap": {"* OK ready\r\n", "a1 STARTTLS", "* CAPABILITY x\r\na1 OK begin\r\n"},
		"pop3": {"+OK ready\r\n", "STLS", "+OK begin\r\n"},
		"ftp":  {"220-hello\r\n220 ready\r\n", "AUTH TLS", "234 begin\r\n"},
	}
	refusals := map[string]string{"imap": "a1 BAD no\r\n", "pop3": "-ERR no\r\n", "ftp": "502 no\r\n"}
	s := &Scanner{Timeout: 5 * time.Second, AllowPrivate: true}
	for proto, sc := range scripts {
		for _, refuse := range []bool{false, true} {
			port := listen(t, func(c net.Conn) {
				br := bufio.NewReader(c)
				io.WriteString(c, sc[0])
				if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != sc[1] {
					return
				}
				if refuse {
					io.WriteString(c, refusals[proto])
					return
				}
				io.WriteString(c, sc[2])
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					io.Copy(io.Discard, tc)
				}
			})
			tgt := portTarget("127.0.0.1", port)
			tgt.startTLS, tgt.proto = true, proto
			r := s.probe(context.Background(), tgt)
			if refuse {
				if r.Verdict != VerdictLegacy || r.Reachable || !strings.Contains(r.Error, "STARTTLS") {
					t.Errorf("%s refused: %+v", proto, r)
				}
			} else if r.Verdict != VerdictReady || r.PQGroup != "X25519MLKEM768" || r.ALPN != "" {
				t.Errorf("%s: verdict %q, group %q, error %q", proto, r.Verdict, r.PQGroup, r.Error)
			}
		}
	}
}

// sshKexInit builds the first packet an SSH server sends.
func sshKexInit(kex, hostKeys string) []byte {
	payload := append([]byte{20}, make([]byte, 16)...)
	for _, list := range []string{kex, hostKeys, "", "", "", "", "", "", "", ""} {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(list)))
		payload = append(payload, list...)
	}
	payload = append(payload, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
	const pad = 6
	pkt := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	pkt = append(pkt, pad)
	pkt = append(pkt, payload...)
	return append(pkt, make([]byte, pad)...)
}

func TestProbeSSH(t *testing.T) {
	s := &Scanner{Timeout: 5 * time.Second, AllowPrivate: true}
	server := func(kex string) target {
		port := listen(t, func(c net.Conn) {
			io.WriteString(c, "welcome\r\nSSH-2.0-OpenSSH_test\r\n")
			c.Write(sshKexInit(kex, "ssh-ed25519,rsa-sha2-512"))
			io.Copy(io.Discard, c)
		})
		return portTarget("127.0.0.1", port)
	}

	tgt := server("mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com")
	tgt.proto = "ssh"
	r := s.probe(context.Background(), tgt)
	if r.Verdict != VerdictReady || !r.PQKex || r.SSH == nil || r.SSH.Banner != "SSH-2.0-OpenSSH_test" {
		t.Fatalf("got %+v", r)
	}
	if got := strings.Join(r.PQGroups, ","); got != "mlkem768x25519-sha256,sntrup761x25519-sha512" {
		t.Errorf("PQ groups = %q", got)
	}
	if len(r.SSH.KexAlgorithms) != 3 || !reflect.DeepEqual(r.SSH.HostKeyAlgorithms, []string{"ssh-ed25519", "rsa-sha2-512"}) {
		t.Errorf("SSH info = %+v", r.SSH)
	}

	tgt = server("curve25519-sha256,diffie-hellman-group14-sha1")
	tgt.proto = "ssh"
	r = s.probe(context.Background(), tgt)
	if r.Verdict != VerdictUpgradeable || r.PQKex || !hasFinding(r, LevelWarn, "group14-sha1") {
		t.Errorf("classical SSH: %+v", r)
	}

	port := listen(t, func(c net.Conn) { io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n") })
	tgt = portTarget("127.0.0.1", port)
	tgt.proto = "ssh"
	if r = s.probe(context.Background(), tgt); r.Verdict != VerdictUnreachable || r.Reachable {
		t.Errorf("not SSH: %+v", r)
	}
}

func TestPortTargets(t *testing.T) {
	open := listen(t, func(c net.Conn) {})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	shut := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	s := &Scanner{Timeout: 2 * time.Second, AllowPrivate: true, Ports: []int{open, shut, 443}}
	got, closed := s.portTargets(context.Background(), "127.0.0.1", []target{{Host: "127.0.0.1", Port: 443}})
	if len(got) != 1 || got[0].Port != open || got[0].Service != "TLS" || !reflect.DeepEqual(closed, []int{shut}) {
		t.Errorf("open = %+v, closed = %v", got, closed)
	}
	if ssh := portTarget("h", 22); ssh.proto != "ssh" || ssh.Host != "h" || ssh.Port != 22 {
		t.Errorf("port 22 target = %+v", ssh)
	}
}
