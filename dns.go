package main

// Minimal DNS client for record types the standard library does not expose:
// CAA, TLSA and DS. Everything else uses net.Resolver. Keeping this small and
// dependency-free matches the rest of pqscan; it is not a general DNS library.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"time"
)

const (
	dnsTypeDS   = 43
	dnsTypeTLSA = 52
	dnsTypeCAA  = 257
)

// dnsClient asks one resolver a single question over UDP, falling back to TCP
// when the reply is truncated.
type dnsClient struct {
	addr    string // host:port
	timeout time.Duration
}

// dnsAnswer is one resource record in the answer section.
type dnsAnswer struct {
	Name string
	Type uint16
	TTL  uint32
	Data []byte
}

// defaultDNSAddr reads the first nameserver from /etc/resolv.conf. It returns
// "" when none can be found, in which case DNS-only checks are skipped.
func defaultDNSAddr() string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 64<<10)
	n, _ := f.Read(buf)
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if host := strings.TrimSpace(fields[1]); host != "" {
				return net.JoinHostPort(host, "53")
			}
		}
	}
	return ""
}

func (c *dnsClient) lookup(ctx context.Context, name string, qtype uint16) ([]dnsAnswer, error) {
	if c.addr == "" {
		return nil, errors.New("no DNS resolver configured")
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	q, id, err := buildDNSQuery(name, qtype)
	if err != nil {
		return nil, err
	}

	msg, err := c.exchangeUDP(ctx, q, timeout)
	if err == nil {
		_, truncated, err2 := parseDNSResponse(msg, id)
		if err2 == nil && truncated {
			return c.exchangeTCP(ctx, q, id, timeout)
		}
	}
	if err != nil {
		return nil, err
	}
	answers, _, err := parseDNSResponse(msg, id)
	return answers, err
}

func (c *dnsClient) exchangeUDP(ctx context.Context, q []byte, timeout time.Duration) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(cctx, "udp", c.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 64<<10)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (c *dnsClient) exchangeTCP(ctx context.Context, q []byte, id uint16, timeout time.Duration) ([]dnsAnswer, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(cctx, "tcp", c.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	framed = append(framed, q...)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := readFull(conn, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	buf := make([]byte, n)
	if _, err := readFull(conn, buf); err != nil {
		return nil, err
	}
	answers, _, err := parseDNSResponse(buf, id)
	return answers, err
}

func readFull(conn net.Conn, b []byte) (int, error) {
	got := 0
	for got < len(b) {
		n, err := conn.Read(b[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

func buildDNSQuery(name string, qtype uint16) ([]byte, uint16, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return nil, 0, errors.New("invalid DNS name")
	}
	id := uint16(rand.Uint32())
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // recursion desired
	binary.BigEndian.PutUint16(b[4:], 1)      // one question
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, errors.New("invalid DNS name")
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN class
	return b, id, nil
}

func parseDNSResponse(msg []byte, id uint16) (answers []dnsAnswer, truncated bool, err error) {
	if len(msg) < 12 {
		return nil, false, errors.New("short DNS response")
	}
	if binary.BigEndian.Uint16(msg[0:]) != id {
		return nil, false, errors.New("DNS response ID mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 {
		return nil, false, errors.New("DNS response is not a response")
	}
	truncated = flags&0x0200 != 0
	if rcode := flags & 0x000F; rcode != 0 {
		if rcode == 3 { // NXDOMAIN: an answer with no records
			return nil, truncated, nil
		}
		return nil, truncated, fmt.Errorf("DNS server returned error code %d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		var e error
		_, off, e = parseDNSName(msg, off)
		if e != nil {
			return nil, truncated, e
		}
		if off+4 > len(msg) {
			return nil, truncated, errors.New("short DNS question")
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		name, next, e := parseDNSName(msg, off)
		if e != nil {
			return nil, truncated, e
		}
		off = next
		if off+10 > len(msg) {
			return nil, truncated, errors.New("short DNS record")
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		ttl := binary.BigEndian.Uint32(msg[off+4:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if rdlen < 0 || off+rdlen > len(msg) {
			return nil, truncated, errors.New("short DNS record data")
		}
		answers = append(answers, dnsAnswer{Name: name, Type: typ, TTL: ttl, Data: append([]byte(nil), msg[off:off+rdlen]...)})
		off += rdlen
	}
	return answers, truncated, nil
}

// parseDNSName decodes a possibly compressed name and returns the offset just
// past it in the original message.
func parseDNSName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := off
	jumped := false
	for hops := 0; ; hops++ {
		if hops > 100 || off >= len(msg) {
			return "", 0, errors.New("malformed DNS name")
		}
		n := int(msg[off])
		switch {
		case n == 0:
			if !jumped {
				next = off + 1
			}
			return strings.Join(labels, "."), next, nil
		case n&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errors.New("malformed DNS name pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			if !jumped {
				next = off + 2
				jumped = true
			}
			off = ptr
		case n > 63 || off+1+n > len(msg):
			return "", 0, errors.New("malformed DNS label")
		default:
			labels = append(labels, string(msg[off+1:off+1+n]))
			off += 1 + n
		}
	}
}

// CAARecord is a Certification Authority Authorization record (RFC 8659).
type CAARecord struct {
	Flags int    `json:"flags"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

func (c CAARecord) String() string {
	return fmt.Sprintf("%d %s %q", c.Flags, c.Tag, c.Value)
}

func (c *dnsClient) lookupCAA(ctx context.Context, name string) ([]CAARecord, error) {
	answers, err := c.lookup(ctx, name, dnsTypeCAA)
	if err != nil {
		return nil, err
	}
	var out []CAARecord
	for _, a := range answers {
		if a.Type != dnsTypeCAA || len(a.Data) < 2 {
			continue
		}
		flags := int(a.Data[0])
		tagLen := int(a.Data[1])
		if 2+tagLen > len(a.Data) {
			continue
		}
		out = append(out, CAARecord{
			Flags: flags,
			Tag:   strings.ToLower(string(a.Data[2 : 2+tagLen])),
			Value: string(a.Data[2+tagLen:]),
		})
	}
	return out, nil
}

// TLSARecord is one DANE certificate association (RFC 6698).
type TLSARecord struct {
	Usage    int    `json:"usage"`
	Selector int    `json:"selector"`
	Matching int    `json:"matching"`
	Data     string `json:"data"` // hex
}

func (t TLSARecord) String() string {
	return fmt.Sprintf("%d %d %d %s", t.Usage, t.Selector, t.Matching, t.Data)
}

func (c *dnsClient) lookupTLSA(ctx context.Context, name string) ([]TLSARecord, error) {
	answers, err := c.lookup(ctx, name, dnsTypeTLSA)
	if err != nil {
		return nil, err
	}
	var out []TLSARecord
	for _, a := range answers {
		if a.Type != dnsTypeTLSA || len(a.Data) < 3 {
			continue
		}
		out = append(out, TLSARecord{
			Usage:    int(a.Data[0]),
			Selector: int(a.Data[1]),
			Matching: int(a.Data[2]),
			Data:     fmt.Sprintf("%x", a.Data[3:]),
		})
	}
	return out, nil
}

// DSRecord is a Delegation Signer record (RFC 4034), used as evidence that a
// zone is DNSSEC-signed. pqscan does not validate the chain itself.
type DSRecord struct {
	KeyTag     int    `json:"key_tag"`
	Algorithm  int    `json:"algorithm"`
	DigestType int    `json:"digest_type"`
	Digest     string `json:"digest"`
}

func (c *dnsClient) lookupDS(ctx context.Context, name string) ([]DSRecord, error) {
	answers, err := c.lookup(ctx, name, dnsTypeDS)
	if err != nil {
		return nil, err
	}
	var out []DSRecord
	for _, a := range answers {
		if a.Type != dnsTypeDS || len(a.Data) < 4 {
			continue
		}
		out = append(out, DSRecord{
			KeyTag:     int(binary.BigEndian.Uint16(a.Data[0:])),
			Algorithm:  int(a.Data[2]),
			DigestType: int(a.Data[3]),
			Digest:     fmt.Sprintf("%x", a.Data[4:]),
		})
	}
	return out, nil
}
