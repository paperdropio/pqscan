package main

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxNetHosts      = 4096 // addresses per network scan
	netDialLimit     = 256  // concurrent connection attempts during discovery
	netProbeLimit    = 16   // concurrent TLS/SSH probes
	netDialTimeout   = 1500 * time.Millisecond
	reverseDNSTimout = 2 * time.Second
)

// netPorts is what a network scan checks by default: the TLS and SSH ports
// from commonPorts plus the usual plaintext services, which are reported as
// open but not probed further.
var netPorts = func() []int {
	ps := append([]int{23, 80, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 9200, 27017}, commonPorts...)
	slices.Sort(ps)
	return slices.Compact(ps)
}()

// plaintextPort describes a port whose service does not start with TLS and
// has no STARTTLS dialect implemented here.
type plaintextPort struct {
	Service string
	Level   string
	Note    string
}

var plaintextPorts = map[int]plaintextPort{
	23:    {"Telnet", LevelBad, "Telnet sends everything, passwords included, unencrypted. Replace it with SSH."},
	80:    {"HTTP", LevelInfo, "Unencrypted web. Fine if it only redirects to HTTPS."},
	445:   {"SMB", LevelInfo, "Windows file sharing. Should not be reachable from untrusted networks."},
	3306:  {"MySQL", LevelInfo, "Database port. TLS is negotiated inside the MySQL protocol and is not checked here."},
	3389:  {"RDP", LevelInfo, "Remote desktop. Should be reachable only through a VPN or gateway."},
	5432:  {"PostgreSQL", LevelInfo, "Database port. TLS is negotiated inside the PostgreSQL protocol and is not checked here."},
	5900:  {"VNC", LevelWarn, "VNC is often unencrypted. Tunnel it over SSH or a VPN."},
	6379:  {"Redis", LevelWarn, "Redis often runs without authentication or TLS. Confirm both are enabled."},
	8080:  {"HTTP (alternate)", LevelInfo, "Often an unencrypted admin or development server."},
	9200:  {"Elasticsearch", LevelWarn, "Elasticsearch is often left open without authentication. Confirm access is restricted."},
	27017: {"MongoDB", LevelWarn, "MongoDB is often left open without authentication. Confirm access is restricted."},
}

// NetReport is the result of scanning a range of addresses.
type NetReport struct {
	Networks        []string         `json:"networks"`
	Ports           []int            `json:"ports"`
	Summary         string           `json:"summary"`
	HostsScanned    int              `json:"hosts_scanned"`
	HostsUp         int              `json:"hosts_up"` // answered on at least one port, open or refused
	Hosts           []NetHost        `json:"hosts"`    // hosts with at least one open port
	RSA             *RSAExposure     `json:"rsa,omitempty"`
	Caveats         []string         `json:"caveats"`
	Risk            string           `json:"risk"`
	Recommendations []Recommendation `json:"recommendations,omitempty"`
	ScannedAt       time.Time        `json:"scanned_at"`
	DurationMS      int64            `json:"duration_ms"`
}

// NetHost is one address with open ports.
type NetHost struct {
	IP        string     `json:"ip"`
	Names     []string   `json:"names,omitempty"` // from reverse DNS
	OpenPorts []OpenPort `json:"open_ports"`
	Results   []Result   `json:"results,omitempty"` // TLS and SSH services
}

// OpenPort is a port that accepted a connection.
type OpenPort struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Level   string `json:"level"`
	Note    string `json:"note,omitempty"`
	Probed  bool   `json:"probed"` // examined as TLS or SSH; details in the host's results
}

// ParseNetworks reads the -net flag: "auto" for the networks this machine
// is on, or a comma-separated list of addresses and CIDR ranges.
func ParseNetworks(spec string) ([]netip.Prefix, error) {
	spec = strings.TrimSpace(spec)
	var out []netip.Prefix
	if spec == "auto" {
		out = localNetworks()
		if len(out) == 0 {
			return nil, errors.New("found no private IPv4 network on this machine's interfaces; give a range such as 192.168.1.0/24")
		}
	} else {
		for _, f := range strings.Split(spec, ",") {
			f = strings.TrimSpace(f)
			p, err := netip.ParsePrefix(f)
			if err != nil {
				a, err2 := netip.ParseAddr(f)
				if err2 != nil {
					return nil, fmt.Errorf("invalid network %q: use an address or a range such as 192.168.1.0/24", f)
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			out = append(out, p.Masked())
		}
	}
	total := new(big.Int)
	for _, p := range out {
		total.Add(total, new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits())))
	}
	if total.Cmp(big.NewInt(maxNetHosts)) > 0 {
		return nil, fmt.Errorf("range too large: at most %d addresses (a /20 in IPv4); split it into smaller scans", maxNetHosts)
	}
	return out, nil
}

// virtualInterfaces are skipped by -net auto: container and VM bridges
// that only lead back to this machine.
var virtualInterfaces = []string{"docker", "br-", "veth", "virbr", "lxc", "lxd", "cni", "podman", "vmnet", "vboxnet"}

// localNetworks returns the private IPv4 networks of this machine's active
// interfaces. Networks larger than a /24 are narrowed to the /24 around the
// machine's own address, to keep an automatic scan small.
func localNetworks() []netip.Prefix {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		virtual := false
		for _, v := range virtualInterfaces {
			virtual = virtual || strings.HasPrefix(ifc.Name, v)
		}
		if virtual {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			ones, _ := ipn.Mask.Size()
			if !addr.Is4() || !addr.IsPrivate() {
				continue
			}
			p := netip.PrefixFrom(addr, max(ones, 24)).Masked()
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// hostsIn lists the addresses of p to scan. In IPv4 ranges of four or more
// addresses, the network and broadcast addresses are left out.
func hostsIn(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	a := p.Masked().Addr()
	for ; a.IsValid() && p.Contains(a); a = a.Next() {
		out = append(out, a)
	}
	if a.Is4() && p.Bits() <= 30 && len(out) >= 4 {
		out = out[1 : len(out)-1]
	}
	return out
}

// ScanNetwork finds which hosts in the given ranges have the given ports
// open, then examines every TLS and SSH service it found.
func (s *Scanner) ScanNetwork(ctx context.Context, nets []netip.Prefix, ports []int) (*NetReport, error) {
	start := time.Now()
	if len(ports) == 0 {
		ports = netPorts
	}
	var hosts []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, p := range nets {
		for _, a := range hostsIn(p) {
			if !seen[a] {
				seen[a] = true
				hosts = append(hosts, a)
			}
		}
	}

	// Discovery: one TCP connection attempt per host and port. A refused
	// connection still shows the host is up.
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		sem  = make(chan struct{}, netDialLimit)
		up   = map[netip.Addr]bool{}
		open = map[netip.Addr][]int{}
		d    = net.Dialer{Timeout: min(s.timeout(), netDialTimeout)}
		done int
	)
	total := len(hosts) * len(ports)
	s.Progress.Stage("Finding hosts on "+plural(len(hosts), "address", "addresses"), total, "port checks")
	s.logf("discovery: %d addresses x %d ports = %d connection attempts, %d at a time, %s timeout each",
		len(hosts), len(ports), total, netDialLimit, d.Timeout)
	if s.Log != nil {
		tick := time.NewTicker(2 * time.Second)
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			defer tick.Stop()
			for {
				select {
				case <-tick.C:
					mu.Lock()
					s.logf("discovery: %d of %d attempts done, %d hosts up, %d with open ports", done, total, len(up), len(open))
					mu.Unlock()
				case <-stop:
					return
				}
			}
		}()
	}
	for _, h := range hosts {
		for _, p := range ports {
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(h.String(), strconv.Itoa(p)))
				if err == nil {
					conn.Close()
				}
				refused := errors.Is(err, syscall.ECONNREFUSED)
				mu.Lock()
				defer mu.Unlock()
				done++
				s.Progress.Add(1)
				if err != nil && !refused {
					return
				}
				if !up[h] {
					s.logf("discovery: %s is up (port %d %s)", h, p, map[bool]string{true: "refused", false: "open"}[refused])
				}
				up[h] = true
				s.Progress.Note(fmt.Sprintf("%s up", plural(len(up), "host", "hosts")))
				if err == nil {
					open[h] = append(open[h], p)
					s.logf("discovery: %s port %d open", h, p)
				}
			}()
		}
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.logf("discovery finished: %d of %d addresses answered, %d have open ports", len(up), len(hosts), len(open))
	rep := &NetReport{Ports: ports, HostsScanned: len(hosts), HostsUp: len(up), Hosts: []NetHost{}}
	for _, p := range nets {
		rep.Networks = append(rep.Networks, p.String())
	}
	var live []netip.Addr
	for h := range open {
		live = append(live, h)
	}
	slices.SortFunc(live, func(a, b netip.Addr) int { return a.Compare(b) })

	// Examine each open TLS and SSH service. Private addresses are the point
	// of a network scan, so they are allowed here.
	probeScanner := *s
	probeScanner.AllowPrivate = true
	rep.Hosts = make([]NetHost, len(live))
	psem := make(chan struct{}, netProbeLimit)
	services := 0
	for _, h := range live {
		for _, p := range open[h] {
			if _, plain := plaintextPorts[p]; !plain {
				services++
			}
		}
	}
	s.Progress.Stage(fmt.Sprintf("Testing TLS and SSH on %s", plural(len(live), "host", "hosts")), services, "services")
	for i, h := range live {
		ps := open[h]
		sort.Ints(ps)
		nh := &rep.Hosts[i]
		nh.IP = h.String()
		for _, p := range ps {
			op := OpenPort{Port: p}
			if pt, ok := plaintextPorts[p]; ok {
				op.Service, op.Level, op.Note = pt.Service, pt.Level, pt.Note
			} else {
				op.Service, op.Level, op.Probed = portTarget(nh.IP, p).Service, LevelInfo, true
			}
			nh.OpenPorts = append(nh.OpenPorts, op)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			psem <- struct{}{}
			defer func() { <-psem }()
			rctx, cancel := context.WithTimeout(ctx, reverseDNSTimout)
			names, _ := net.DefaultResolver.LookupAddr(rctx, nh.IP)
			cancel()
			for _, n := range names {
				nh.Names = append(nh.Names, strings.TrimSuffix(n, "."))
			}
			if len(nh.Names) > 0 {
				s.logf("%s: reverse DNS %s", nh.IP, strings.Join(nh.Names, ", "))
			} else {
				s.logf("%s: no reverse DNS name", nh.IP)
			}
			for _, op := range nh.OpenPorts {
				if op.Probed {
					name := net.JoinHostPort(nh.IP, strconv.Itoa(op.Port))
					s.Progress.Begin(name)
					nh.Results = append(nh.Results, probeScanner.probe(ctx, portTarget(nh.IP, op.Port)))
					s.Progress.End(name)
				}
			}
		}()
	}
	wg.Wait()

	rep.Summary = summarizeNet(rep)
	rep.Caveats = netCaveats()
	var all []Result
	for _, h := range rep.Hosts {
		all = append(all, h.Results...)
	}
	rep.RSA = rsaExposure(all)
	rep.Recommendations = netRecommendations(rep)
	rep.Risk = riskLevel(rep.Recommendations)
	rep.ScannedAt = start.UTC().Truncate(time.Second)
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

func summarizeNet(rep *NetReport) string {
	var openPorts, services, ready, bad int
	for _, h := range rep.Hosts {
		openPorts += len(h.OpenPorts)
		for _, op := range h.OpenPorts {
			if op.Level == LevelBad {
				bad++
			}
		}
		for _, r := range h.Results {
			if r.Reachable {
				services++
				if r.PQKex {
					ready++
				}
			}
		}
	}
	s := fmt.Sprintf("%d of %d addresses answered; %d hosts have %d open ports.", rep.HostsUp, rep.HostsScanned, len(rep.Hosts), openPorts)
	if services > 0 {
		s += fmt.Sprintf(" %d of %d TLS and SSH services support post-quantum key exchange.", ready, services)
	}
	if bad > 0 {
		s += fmt.Sprintf(" %d open ports run services that are insecure today.", bad)
	}
	return s
}

func netCaveats() []string {
	return []string{
		"Only scan networks you own or have written permission to test. Port scans can trip intrusion detection and may be against the rules of networks you do not control.",
		"Hosts are found with TCP connections only (no ping), so a host that answers on none of the listed ports, or drops connections at a firewall, is not reported.",
		"Only the listed ports are checked, not all 65,535. Plaintext services are reported as open but not examined further.",
		"Internal servers usually use private certificates, so certificate trust warnings are expected on a private network.",
	}
}
