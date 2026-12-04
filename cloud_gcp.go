package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const gcpOffer = "Cloud KMS offers post-quantum signing keys (ML-DSA and SLH-DSA)."

func gArgs(project string, args ...string) []string {
	return append(append([]string(nil), args...), "--format=json", "--project="+project, "--quiet")
}

func scanGCP(ctx context.Context, c *cloudCollector, rep *CloudReport) error {
	var cfg struct {
		Core struct {
			Project string `json:"project"`
			Account string `json:"account"`
		} `json:"core"`
	}
	if err := c.must(ctx, &cfg, "gcloud", "config", "list", "--format=json"); err != nil {
		return fmt.Errorf("gcp: cannot read the gcloud configuration (%v). Sign in with gcloud auth login", err)
	}
	if cfg.Core.Project == "" {
		return errors.New("gcp: no project is set; choose one with gcloud config set project PROJECT_ID")
	}
	p := cfg.Core.Project
	rep.Account, rep.Identity = p, cfg.Core.Account
	parallel(
		func() { gcpKMS(ctx, c, p) },
		func() { gcpLoadBalancing(ctx, c, p) },
		func() { gcpSQL(ctx, c, p) },
		func() { gcpInstances(ctx, c, p) },
	)
	return nil
}

var gcpBits = regexp.MustCompile(`_(\d{3,4})(?:_|$)`)

// gcpAlgorithm maps a Cloud KMS algorithm to a key family and size.
func gcpAlgorithm(alg string) (family string, bits int) {
	u := strings.ToUpper(alg)
	if m := gcpBits.FindStringSubmatch(u); m != nil {
		bits, _ = strconv.Atoi(m[1])
	}
	switch {
	case strings.Contains(u, "ML_DSA"), strings.Contains(u, "SLH_DSA"), strings.Contains(u, "ML_KEM"), strings.Contains(u, "KEM_XWING"):
		return "pq", 0
	case strings.HasPrefix(u, "RSA_"):
		return "rsa", bits
	case strings.HasPrefix(u, "EC_"):
		return "ec", 0
	case strings.HasPrefix(u, "HMAC_"):
		return "hmac", 0
	case u == "GOOGLE_SYMMETRIC_ENCRYPTION", u == "EXTERNAL_SYMMETRIC_ENCRYPTION":
		return "symmetric", 256
	case strings.HasPrefix(u, "AES_"):
		return "symmetric", bits
	}
	return "unknown", 0
}

var gcpUsage = map[string]string{
	"ENCRYPT_DECRYPT": "encrypt", "RAW_ENCRYPT_DECRYPT": "encrypt", "ASYMMETRIC_DECRYPT": "encrypt",
	"KEY_ENCAPSULATION": "encrypt", "ASYMMETRIC_SIGN": "sign",
}

func gcpKMS(ctx context.Context, c *cloudCollector, project string) {
	var locs []struct {
		LocationID string `json:"locationId"`
	}
	if !c.call(ctx, "kms locations list", &locs, "gcloud", gArgs(project, "kms", "locations", "list")...) {
		return
	}
	var wg sync.WaitGroup
	for _, loc := range locs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var rings []struct {
				Name string `json:"name"`
			}
			if !c.call(ctx, "kms keyrings list ("+loc.LocationID+")", &rings, "gcloud",
				gArgs(project, "kms", "keyrings", "list", "--location="+loc.LocationID)...) {
				return
			}
			for _, ring := range rings {
				var keys []struct {
					Name            string `json:"name"`
					Purpose         string `json:"purpose"`
					RotationPeriod  string `json:"rotationPeriod"`
					VersionTemplate struct {
						Algorithm string `json:"algorithm"`
					} `json:"versionTemplate"`
				}
				if !c.call(ctx, "kms keys list ("+lastPathPart(ring.Name)+")", &keys, "gcloud",
					gArgs(project, "kms", "keys", "list", "--keyring="+ring.Name)...) {
					continue
				}
				for _, k := range keys {
					alg := k.VersionTemplate.Algorithm
					a := CloudAsset{Service: "Cloud KMS", Kind: "key", Name: lastPathPart(ring.Name) + "/" + lastPathPart(k.Name),
						Region: loc.LocationID, Algorithm: alg}
					family, bits := gcpAlgorithm(alg)
					assessKey(&a, family, bits, gcpUsage[k.Purpose], gcpOffer)
					if k.Purpose == "ENCRYPT_DECRYPT" && k.RotationPeriod == "" {
						assessRotation(&a)
					}
					c.add(a)
				}
			}
		}()
	}
	wg.Wait()
}

func gcpLoadBalancing(ctx context.Context, c *cloudCollector, project string) {
	var pols []struct {
		Name          string `json:"name"`
		MinTLSVersion string `json:"minTlsVersion"`
		Profile       string `json:"profile"`
	}
	if c.call(ctx, "compute ssl-policies list", &pols, "gcloud", gArgs(project, "compute", "ssl-policies", "list")...) {
		for _, p := range pols {
			a := CloudAsset{Service: "Load balancing", Kind: "SSL policy", Name: p.Name}
			assessMinTLS(&a, p.MinTLSVersion, "1.0")
			a.Algorithm += ", profile " + p.Profile
			if p.Profile == "COMPATIBLE" {
				a.note(LevelInfo, "COMPATIBLE profile: the widest and oldest set of cipher suites.")
			}
			c.add(a)
		}
	}

	for _, kind := range []string{"target-https-proxies", "target-ssl-proxies"} {
		var proxies []struct {
			Name      string `json:"name"`
			SSLPolicy string `json:"sslPolicy"`
		}
		if !c.call(ctx, "compute "+kind+" list", &proxies, "gcloud", gArgs(project, "compute", kind, "list")...) {
			continue
		}
		label := map[string]string{"target-https-proxies": "HTTPS proxy", "target-ssl-proxies": "SSL proxy"}[kind]
		for _, px := range proxies {
			a := CloudAsset{Service: "Load balancing", Kind: label, Name: px.Name}
			if px.SSLPolicy == "" {
				a.Algorithm = "default SSL policy"
				a.note(LevelWarn, "Uses Google's default SSL policy, which allows TLS 1.0 with the COMPATIBLE profile.")
				a.rec(PriorityMedium, "TLS", recMinTLS,
					"Some services still accept TLS 1.0 or 1.1. Post-quantum key exchange requires TLS 1.3, and the old versions are deprecated.",
					"Attach an SSL policy with minimum TLS 1.2 and the MODERN or RESTRICTED profile.")
			} else {
				a.Algorithm = "SSL policy " + lastPathPart(px.SSLPolicy)
				a.note(LevelInfo, "Uses SSL policy "+lastPathPart(px.SSLPolicy)+"; see that policy for its TLS versions.")
			}
			pqDecidedByProvider(&a, "Google's load balancers")
			c.add(a)
		}
	}

	var certs []struct {
		Name        string `json:"name"`
		Type        string `json:"type"`
		Certificate string `json:"certificate"`
		ExpireTime  string `json:"expireTime"`
	}
	if c.call(ctx, "compute ssl-certificates list", &certs, "gcloud", gArgs(project, "compute", "ssl-certificates", "list")...) {
		for _, ct := range certs {
			a := CloudAsset{Service: "Load balancing", Kind: "certificate", Name: ct.Name}
			if family, bits, desc, notAfter, ok := certKey([]byte(ct.Certificate)); ok {
				a.Algorithm = desc
				assessCert(&a, family, bits, notAfter, c.now)
			} else {
				exp, _ := time.Parse(time.RFC3339, ct.ExpireTime)
				a.Algorithm = strings.ToLower(ct.Type)
				assessCert(&a, "", 0, exp, c.now)
				a.note(LevelInfo, "Certificate not issued yet or not readable; key type unknown.")
			}
			c.add(a)
		}
	}

	var rules []struct {
		Name      string   `json:"name"`
		IPAddress string   `json:"IPAddress"`
		PortRange string   `json:"portRange"`
		Ports     []string `json:"ports"`
	}
	if c.call(ctx, "compute forwarding-rules list", &rules, "gcloud", gArgs(project, "compute", "forwarding-rules", "list")...) {
		for _, r := range rules {
			for _, p := range forwardingPorts(r.PortRange, r.Ports) {
				if p == 443 || p == 8443 || portServices[p].Service != "" && portServices[p].proto != "ssh" {
					c.endpoint(r.IPAddress, p, "Forwarding rule "+r.Name)
				}
			}
		}
	}
}

// forwardingPorts lists the ports of a forwarding rule. A range is reduced
// to the well-known TLS ports inside it.
func forwardingPorts(portRange string, ports []string) []int {
	var out []int
	for _, p := range ports {
		if n, err := strconv.Atoi(p); err == nil {
			out = append(out, n)
		}
	}
	if lo, hi, ok := strings.Cut(portRange, "-"); ok {
		l, err1 := strconv.Atoi(lo)
		h, err2 := strconv.Atoi(hi)
		if err1 == nil && err2 == nil {
			for _, p := range []int{443, 8443, 465, 636, 853, 993, 995, 5061, 8883, 9443} {
				if p >= l && p <= h {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func gcpSQL(ctx context.Context, c *cloudCollector, project string) {
	var insts []struct {
		Name     string `json:"name"`
		Region   string `json:"region"`
		Settings struct {
			IPConfiguration struct {
				RequireSSL bool   `json:"requireSsl"`
				SSLMode    string `json:"sslMode"`
			} `json:"ipConfiguration"`
		} `json:"settings"`
	}
	if !c.call(ctx, "sql instances list", &insts, "gcloud", gArgs(project, "sql", "instances", "list")...) {
		return
	}
	for _, in := range insts {
		ipc := in.Settings.IPConfiguration
		a := CloudAsset{Service: "Cloud SQL", Kind: "instance", Name: in.Name, Region: in.Region, Algorithm: ipc.SSLMode}
		if ipc.SSLMode == "ALLOW_UNENCRYPTED_AND_ENCRYPTED" || (ipc.SSLMode == "" && !ipc.RequireSSL) {
			if a.Algorithm == "" {
				a.Algorithm = "SSL not required"
			}
			assessPlaintext(&a, "Accepts unencrypted database connections.")
		} else {
			a.note(LevelGood, "Requires encrypted connections.")
		}
		c.add(a)
	}
}

func gcpInstances(ctx context.Context, c *cloudCollector, project string) {
	var insts []struct {
		Status            string `json:"status"`
		NetworkInterfaces []struct {
			NetworkIP string `json:"networkIP"`
		} `json:"networkInterfaces"`
	}
	if !c.call(ctx, "compute instances list", &insts, "gcloud", gArgs(project, "compute", "instances", "list")...) {
		return
	}
	for _, in := range insts {
		if in.Status != "RUNNING" {
			continue
		}
		for _, ni := range in.NetworkInterfaces {
			c.host(ni.NetworkIP)
		}
	}
}
