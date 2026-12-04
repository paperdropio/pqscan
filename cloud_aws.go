package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const awsOffer = "AWS KMS offers ML-DSA signing keys (key specs ML_DSA_44, ML_DSA_65 and ML_DSA_87)."

// awsArgs adds JSON output and, if given, the region to an aws command.
func awsArgs(region string, args ...string) []string {
	out := append(append([]string(nil), args...), "--output", "json")
	if region != "" {
		out = append(out, "--region", region)
	}
	return out
}

func scanAWS(ctx context.Context, c *cloudCollector, rep *CloudReport, regionsFlag string) error {
	var id struct{ Account, Arn string }
	if err := c.must(ctx, &id, "aws", awsArgs("", "sts", "get-caller-identity")...); err != nil {
		return fmt.Errorf("aws: cannot read the signed-in identity (%v). Sign in with aws configure or aws sso login, or set AWS_PROFILE", err)
	}
	rep.Account, rep.Identity = id.Account, id.Arn

	regions, err := awsRegions(ctx, c, regionsFlag)
	if err != nil {
		return err
	}
	rep.Regions = regions

	fns := []func(){func() { awsCloudFront(ctx, c) }}
	for _, r := range regions {
		fns = append(fns,
			func() { awsKMS(ctx, c, r) },
			func() { awsACM(ctx, c, r) },
			func() { awsELB(ctx, c, r) },
			func() { awsEC2(ctx, c, r) },
		)
	}
	parallel(fns...)
	return nil
}

func awsRegions(ctx context.Context, c *cloudCollector, flag string) ([]string, error) {
	flag = strings.TrimSpace(flag)
	switch flag {
	case "":
		for _, env := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
			if r := os.Getenv(env); r != "" {
				return []string{r}, nil
			}
		}
		c.sem <- struct{}{}
		out, err := c.run(ctx, "aws", "configure", "get", "region")
		<-c.sem
		if r := strings.TrimSpace(string(out)); err == nil && r != "" {
			return []string{r}, nil
		}
		return nil, errors.New("aws: no region is configured; pass -regions us-east-1,eu-west-1 or -regions all")
	case "all":
		var regions []string
		if err := c.must(ctx, &regions, "aws", awsArgs("us-east-1", "ec2", "describe-regions", "--query", "Regions[].RegionName")...); err != nil {
			return nil, fmt.Errorf("aws: cannot list regions: %v", err)
		}
		slices.Sort(regions)
		return regions, nil
	}
	var regions []string
	for _, r := range strings.Split(flag, ",") {
		if r = strings.TrimSpace(r); r != "" && !slices.Contains(regions, r) {
			regions = append(regions, r)
		}
	}
	return regions, nil
}

// awsKeySpec maps a KMS key spec to a key family and size.
func awsKeySpec(spec string) (family string, bits int) {
	switch {
	case spec == "SYMMETRIC_DEFAULT":
		return "symmetric", 256
	case strings.HasPrefix(spec, "RSA_"):
		bits, _ = strconv.Atoi(strings.TrimPrefix(spec, "RSA_"))
		return "rsa", bits
	case strings.HasPrefix(spec, "ECC_"), spec == "SM2":
		return "ec", 0
	case strings.HasPrefix(spec, "HMAC_"):
		return "hmac", 0
	case strings.HasPrefix(spec, "ML_DSA"), strings.HasPrefix(spec, "ML_KEM"):
		return "pq", 0
	}
	return "unknown", 0
}

var kmsUsage = map[string]string{"ENCRYPT_DECRYPT": "encrypt", "SIGN_VERIFY": "sign", "KEY_AGREEMENT": "agree"}

func awsKMS(ctx context.Context, c *cloudCollector, region string) {
	var keys struct{ Keys []struct{ KeyId string } }
	if !c.call(ctx, "kms list-keys ("+region+")", &keys, "aws", awsArgs(region, "kms", "list-keys")...) {
		return
	}
	var aliases struct {
		Aliases []struct{ AliasName, TargetKeyId string }
	}
	c.call(ctx, "kms list-aliases ("+region+")", &aliases, "aws", awsArgs(region, "kms", "list-aliases")...)
	names := map[string]string{}
	for _, a := range aliases.Aliases {
		if a.TargetKeyId != "" && names[a.TargetKeyId] == "" {
			names[a.TargetKeyId] = a.AliasName
		}
	}

	var wg sync.WaitGroup
	for _, k := range keys.Keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var d struct {
				KeyMetadata struct{ KeyId, KeySpec, KeyUsage, KeyState, KeyManager string }
			}
			if !c.call(ctx, "kms describe-key "+k.KeyId+" ("+region+")", &d, "aws", awsArgs(region, "kms", "describe-key", "--key-id", k.KeyId)...) {
				return
			}
			m := d.KeyMetadata
			// AWS-managed keys are symmetric and rotated by AWS; keys being
			// deleted are on their way out.
			if m.KeyManager == "AWS" || strings.HasPrefix(m.KeyState, "Pending") {
				return
			}
			name := names[m.KeyId]
			if name == "" {
				name = m.KeyId
			}
			a := CloudAsset{Service: "KMS", Kind: "key", Name: name, Region: region, Algorithm: m.KeySpec}
			family, bits := awsKeySpec(m.KeySpec)
			assessKey(&a, family, bits, kmsUsage[m.KeyUsage], awsOffer)
			if m.KeyState == "Disabled" {
				a.note(LevelInfo, "Key is disabled.")
			}
			if family == "symmetric" && m.KeyState == "Enabled" {
				var rot struct{ KeyRotationEnabled bool }
				if c.call(ctx, "kms get-key-rotation-status "+m.KeyId+" ("+region+")", &rot, "aws",
					awsArgs(region, "kms", "get-key-rotation-status", "--key-id", m.KeyId)...) && !rot.KeyRotationEnabled {
					assessRotation(&a)
				}
			}
			c.add(a)
		}()
	}
	wg.Wait()
}

// acmKeyTypes makes list-certificates return every key type; by default it
// returns RSA-2048 certificates only.
const acmKeyTypes = "keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"

func awsACM(ctx context.Context, c *cloudCollector, region string) {
	var out struct {
		CertificateSummaryList []struct {
			DomainName, KeyAlgorithm, Status, Type string
			InUse                                  *bool
			NotAfter                               json.RawMessage
		}
	}
	if !c.call(ctx, "acm list-certificates ("+region+")", &out, "aws", awsArgs(region, "acm", "list-certificates", "--includes", acmKeyTypes)...) {
		return
	}
	for _, cs := range out.CertificateSummaryList {
		a := CloudAsset{Service: "ACM", Kind: "certificate", Name: cs.DomainName, Region: region, Algorithm: cs.KeyAlgorithm}
		family, bits := "", 0
		switch {
		case strings.HasPrefix(cs.KeyAlgorithm, "RSA"):
			family = "rsa"
			bits, _ = strconv.Atoi(strings.TrimLeft(cs.KeyAlgorithm, "RSA-_"))
		case strings.HasPrefix(cs.KeyAlgorithm, "EC"):
			family = "ec"
		}
		assessCert(&a, family, bits, parseCloudTime(cs.NotAfter), c.now)
		if cs.Status != "" && cs.Status != "ISSUED" && cs.Status != "EXPIRED" {
			a.note(LevelInfo, "Status: "+strings.ToLower(strings.ReplaceAll(cs.Status, "_", " "))+".")
		}
		if cs.InUse != nil && !*cs.InUse && cs.Status == "ISSUED" {
			a.note(LevelInfo, "Not attached to any resource.")
			a.rec(PriorityLow, "Certificates", "Remove unused certificates",
				"Issued certificates that nothing uses add to the inventory without serving a purpose.",
				"Delete certificates that are no longer needed.")
		}
		c.add(a)
	}
}

var oldELBPolicy = regexp.MustCompile(`^ELBSecurityPolicy-(?:2016-08|2015-05|2015-03|2015-02|2014-10|2014-01|2011-08|TLS-1-0-2015-04|TLS-1-1-2017-01|FS-2018-06|FS-1-1-2019-08|TLS13-1-[01]-\d{4}-\d{2})$`)

// assessELBPolicy judges a load balancer security policy from its TLS
// versions, or from its name if those are not known.
func assessELBPolicy(a *CloudAsset, name string, protocols []string, known bool) {
	pq := strings.Contains(strings.ToUpper(name), "PQ")
	has13, old := strings.Contains(name, "TLS13"), oldELBPolicy.MatchString(name)
	if known {
		has13 = slices.Contains(protocols, "TLSv1.3")
		old = slices.Contains(protocols, "TLSv1") || slices.Contains(protocols, "TLSv1.1")
	}
	switch {
	case pq:
		a.note(LevelGood, "Post-quantum TLS policy: hybrid ML-KEM key exchange is offered.")
	case has13:
		a.Quantum = true
		a.note(LevelWarn, "TLS 1.3 policy without post-quantum key exchange.")
	default:
		a.Quantum = true
		a.note(LevelWarn, "No TLS 1.3, so post-quantum key exchange is impossible.")
	}
	if !pq {
		a.rec(PriorityHigh, "Key exchange", recPQPolicy,
			"Load balancers and CDNs without a post-quantum TLS policy expose traffic to harvest-now, decrypt-later attacks. AWS load balancers offer security policies with hybrid ML-KEM key exchange; their names contain PQ.",
			"Find them with aws elbv2 describe-ssl-policies, check client compatibility, then switch each HTTPS and TLS listener to a PQ policy.")
	}
	if old {
		a.note(LevelWarn, "Policy still allows TLS 1.0 or 1.1.")
		a.rec(PriorityMedium, "TLS", recMinTLS,
			"Some services still accept TLS 1.0 or 1.1. Post-quantum key exchange requires TLS 1.3, and the old versions are deprecated.",
			"Set the minimum TLS version to 1.2, and to 1.3 where all clients support it.")
	}
	if !known {
		a.note(LevelInfo, "Policy details unavailable; judged by its name.")
	}
}

func awsELB(ctx context.Context, c *cloudCollector, region string) {
	var lbs struct {
		LoadBalancers []struct{ LoadBalancerArn, LoadBalancerName, DNSName, Scheme string }
	}
	if !c.call(ctx, "elbv2 describe-load-balancers ("+region+")", &lbs, "aws", awsArgs(region, "elbv2", "describe-load-balancers")...) {
		return
	}
	if len(lbs.LoadBalancers) == 0 {
		return
	}
	var pols struct {
		SslPolicies []struct {
			Name         string
			SslProtocols []string
		}
	}
	c.call(ctx, "elbv2 describe-ssl-policies ("+region+")", &pols, "aws", awsArgs(region, "elbv2", "describe-ssl-policies")...)
	protocols := map[string][]string{}
	for _, p := range pols.SslPolicies {
		protocols[p.Name] = p.SslProtocols
	}

	var wg sync.WaitGroup
	for _, lb := range lbs.LoadBalancers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var ls struct {
				Listeners []struct {
					Port                int
					Protocol, SslPolicy string
				}
			}
			if !c.call(ctx, "elbv2 describe-listeners "+lb.LoadBalancerName+" ("+region+")", &ls, "aws",
				awsArgs(region, "elbv2", "describe-listeners", "--load-balancer-arn", lb.LoadBalancerArn)...) {
				return
			}
			for _, l := range ls.Listeners {
				name := fmt.Sprintf("%s:%d", lb.LoadBalancerName, l.Port)
				switch l.Protocol {
				case "HTTPS", "TLS":
					a := CloudAsset{Service: "ELB", Kind: "TLS listener", Name: name, Region: region, Algorithm: l.SslPolicy}
					p, known := protocols[l.SslPolicy]
					assessELBPolicy(&a, l.SslPolicy, p, known)
					if lb.Scheme == "internal" {
						a.note(LevelInfo, "Internal load balancer: reachable only from inside the VPC.")
					}
					c.add(a)
					c.endpoint(lb.DNSName, l.Port, "ELB "+lb.LoadBalancerName)
				case "HTTP":
					a := CloudAsset{Service: "ELB", Kind: "HTTP listener", Name: name, Region: region, Algorithm: "plaintext"}
					a.note(LevelInfo, "Plaintext HTTP listener. Fine if it only redirects to HTTPS.")
					c.add(a)
				}
			}
		}()
	}
	wg.Wait()
}

var oldCloudFront = map[string]bool{"SSLv3": true, "TLSv1": true, "TLSv1_2016": true, "TLSv1.1_2016": true}

func awsCloudFront(ctx context.Context, c *cloudCollector) {
	var out struct {
		DistributionList struct {
			Items []struct {
				Id, DomainName    string
				Aliases           struct{ Items []string }
				ViewerCertificate struct {
					CloudFrontDefaultCertificate bool
					MinimumProtocolVersion       string
				}
			}
		}
	}
	if !c.call(ctx, "cloudfront list-distributions", &out, "aws", awsArgs("", "cloudfront", "list-distributions")...) {
		return
	}
	for _, d := range out.DistributionList.Items {
		name := d.DomainName
		if len(d.Aliases.Items) > 0 {
			name = d.Aliases.Items[0] + " (" + d.Id + ")"
		}
		vc := d.ViewerCertificate
		a := CloudAsset{Service: "CloudFront", Kind: "distribution", Name: name, Algorithm: "minimum " + vc.MinimumProtocolVersion}
		switch {
		case vc.CloudFrontDefaultCertificate:
			a.Algorithm = "default certificate"
			a.note(LevelInfo, "Uses the default *.cloudfront.net certificate, which keeps TLS 1.0 enabled. Attach your own certificate to set a minimum TLS version.")
		case oldCloudFront[vc.MinimumProtocolVersion]:
			a.note(LevelWarn, "Minimum protocol "+vc.MinimumProtocolVersion+" still allows TLS 1.0 or 1.1.")
			a.rec(PriorityMedium, "TLS", recMinTLS,
				"Some services still accept TLS 1.0 or 1.1. Post-quantum key exchange requires TLS 1.3, and the old versions are deprecated.",
				"Set the minimum TLS version to 1.2, and to 1.3 where all clients support it. On CloudFront, choose TLSv1.2_2021 or newer.")
		default:
			a.note(LevelGood, "Minimum protocol "+vc.MinimumProtocolVersion+".")
		}
		pqDecidedByProvider(&a, "CloudFront")
		c.add(a)
		c.endpoint(d.DomainName, 443, "CloudFront "+d.Id)
	}
}

func awsEC2(ctx context.Context, c *cloudCollector, region string) {
	var kp struct {
		KeyPairs []struct{ KeyName, KeyType string }
	}
	if c.call(ctx, "ec2 describe-key-pairs ("+region+")", &kp, "aws", awsArgs(region, "ec2", "describe-key-pairs")...) {
		for _, k := range kp.KeyPairs {
			a := CloudAsset{Service: "EC2", Kind: "SSH key pair", Name: k.KeyName, Region: region, Algorithm: k.KeyType}
			assessSSHKey(&a, k.KeyType)
			c.add(a)
		}
	}
	var inst struct {
		Reservations []struct {
			Instances []struct{ PrivateIpAddress string }
		}
	}
	if c.call(ctx, "ec2 describe-instances ("+region+")", &inst, "aws",
		awsArgs(region, "ec2", "describe-instances", "--filters", "Name=instance-state-name,Values=running")...) {
		for _, r := range inst.Reservations {
			for _, i := range r.Instances {
				c.host(i.PrivateIpAddress)
			}
		}
	}
}
