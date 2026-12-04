package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseNetworks(t *testing.T) {
	got, err := ParseNetworks("192.168.1.7/24, 10.0.0.5")
	if err != nil || len(got) != 2 || got[0].String() != "192.168.1.0/24" || got[1].String() != "10.0.0.5/32" {
		t.Errorf("got %v, %v", got, err)
	}
	if _, err := ParseNetworks("10.0.0.0/20"); err != nil {
		t.Errorf("/20 should be allowed: %v", err)
	}
	for _, bad := range []string{"10.0.0.0/19", "10.0.0.0/20,10.1.0.0/24", "fd00::/64", "nonsense", "300.1.1.1"} {
		if _, err := ParseNetworks(bad); err == nil {
			t.Errorf("ParseNetworks(%q): want error", bad)
		}
	}
}

func TestHostsIn(t *testing.T) {
	cases := map[string]int{"192.168.1.0/24": 254, "10.0.0.4/30": 2, "10.0.0.4/31": 2, "10.0.0.9/32": 1, "fd00::/126": 4}
	for p, want := range cases {
		hs := hostsIn(netip.MustParsePrefix(p))
		if len(hs) != want {
			t.Errorf("hostsIn(%s) = %d addresses, want %d", p, len(hs), want)
		}
	}
	if hs := hostsIn(netip.MustParsePrefix("192.168.1.0/24")); hs[0].String() != "192.168.1.1" || hs[253].String() != "192.168.1.254" {
		t.Errorf("first/last = %s/%s", hs[0], hs[253])
	}
}

func TestScanNetwork(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t)}, CurvePreferences: []tls.CurveID{tls.X25519}}
	tlsPort := listen(t, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if tc.Handshake() == nil {
			io.Copy(io.Discard, tc)
		}
	})
	sshPort := listen(t, func(c net.Conn) {
		io.WriteString(c, "SSH-2.0-OpenSSH_test\r\n")
		c.Write(sshKexInit("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519"))
		io.Copy(io.Discard, c)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	// The test SSH server is not on port 22, so map its port to SSH.
	portServices[sshPort] = target{Service: "SSH", proto: "ssh"}
	t.Cleanup(func() { delete(portServices, sshPort) })

	s := &Scanner{Timeout: 3 * time.Second} // AllowPrivate unset: network scans allow it themselves
	nets := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	rep, err := s.ScanNetwork(context.Background(), nets, []int{tlsPort, sshPort, closedPort})
	if err != nil {
		t.Fatal(err)
	}
	if rep.HostsScanned != 1 || rep.HostsUp != 1 || len(rep.Hosts) != 1 {
		t.Fatalf("report = %+v", rep)
	}
	h := rep.Hosts[0]
	if h.IP != "127.0.0.1" || len(h.OpenPorts) != 2 || len(h.Results) != 2 {
		t.Fatalf("host = %+v", h)
	}
	verdicts := map[int]string{}
	for _, r := range h.Results {
		verdicts[r.Port] = r.Verdict
	}
	if verdicts[tlsPort] != VerdictUpgradeable || verdicts[sshPort] != VerdictReady {
		t.Errorf("verdicts = %v", verdicts)
	}
	if !strings.Contains(rep.Summary, "1 of 2 TLS and SSH services support post-quantum") {
		t.Errorf("summary = %q", rep.Summary)
	}
}

func TestScanNetworkPlaintextPort(t *testing.T) {
	port := listen(t, func(c net.Conn) {})
	plaintextPorts[port] = plaintextPort{"Telnet", LevelBad, "test"}
	t.Cleanup(func() { delete(plaintextPorts, port) })

	s := &Scanner{Timeout: 3 * time.Second}
	rep, err := s.ScanNetwork(context.Background(), []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, []int{port})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Hosts) != 1 || len(rep.Hosts[0].Results) != 0 || rep.Hosts[0].OpenPorts[0].Probed ||
		!strings.Contains(rep.Summary, "1 open ports run services that are insecure today") {
		t.Errorf("report = %+v", rep)
	}
}
