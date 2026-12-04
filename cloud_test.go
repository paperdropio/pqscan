package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeCLI answers commands from a table. Unknown commands fail, so a test
// notices arguments that drifted from what the provider code sends.
type fakeCLI struct {
	t       *testing.T
	answers map[string]string
	errs    map[string]string
}

func (f *fakeCLI) run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	if msg, ok := f.errs[key]; ok {
		return nil, errors.New(msg)
	}
	if out, ok := f.answers[key]; ok {
		return []byte(out), nil
	}
	return nil, fmt.Errorf("not mocked: %s", key)
}

func assetsByName(rep *CloudReport) map[string]CloudAsset {
	out := map[string]CloudAsset{}
	for _, a := range rep.Assets {
		out[a.Service+" "+a.Name] = a
	}
	return out
}

func hasRec(rep *CloudReport, title string) bool {
	for _, r := range rep.Recommendations {
		if r.Title == title {
			return true
		}
	}
	return false
}

func assetFinding(a CloudAsset, level, substr string) bool {
	for _, f := range a.Findings {
		if f.Level == level && strings.Contains(f.Text, substr) {
			return true
		}
	}
	return false
}

const r1 = " --output json --region us-east-1"

func awsAnswers(lbDNS string, lbPort int, instanceIP string) map[string]string {
	soon := time.Now().Add(5 * 24 * time.Hour).UTC().Format(time.RFC3339)
	later := time.Now().Add(200 * 24 * time.Hour).UTC().Format(time.RFC3339)
	return map[string]string{
		"aws sts get-caller-identity --output json": `{"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/audit"}`,
		"aws cloudfront list-distributions --output json": `{"DistributionList":{"Items":[
			{"Id":"E1","DomainName":"d1.cloudfront.net","Aliases":{"Quantity":0},"ViewerCertificate":{"CloudFrontDefaultCertificate":true,"MinimumProtocolVersion":"TLSv1"}},
			{"Id":"E2","DomainName":"d2.cloudfront.net","Aliases":{"Quantity":1,"Items":["www.example.com"]},"ViewerCertificate":{"CloudFrontDefaultCertificate":false,"MinimumProtocolVersion":"TLSv1_2016"}}]}}`,
		"aws kms list-keys" + r1:                              `{"Keys":[{"KeyId":"k-sym"},{"KeyId":"k-rsa"},{"KeyId":"k-ecdh"},{"KeyId":"k-mldsa"},{"KeyId":"k-aws"},{"KeyId":"k-gone"}]}`,
		"aws kms list-aliases" + r1:                           `{"Aliases":[{"AliasName":"alias/signing","TargetKeyId":"k-rsa"},{"AliasName":"alias/aws/s3","TargetKeyId":"k-aws"}]}`,
		"aws kms describe-key --key-id k-sym" + r1:            `{"KeyMetadata":{"KeyId":"k-sym","KeySpec":"SYMMETRIC_DEFAULT","KeyUsage":"ENCRYPT_DECRYPT","KeyState":"Enabled","KeyManager":"CUSTOMER"}}`,
		"aws kms describe-key --key-id k-rsa" + r1:            `{"KeyMetadata":{"KeyId":"k-rsa","KeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY","KeyState":"Enabled","KeyManager":"CUSTOMER"}}`,
		"aws kms describe-key --key-id k-ecdh" + r1:           `{"KeyMetadata":{"KeyId":"k-ecdh","KeySpec":"ECC_NIST_P256","KeyUsage":"KEY_AGREEMENT","KeyState":"Enabled","KeyManager":"CUSTOMER"}}`,
		"aws kms describe-key --key-id k-mldsa" + r1:          `{"KeyMetadata":{"KeyId":"k-mldsa","KeySpec":"ML_DSA_65","KeyUsage":"SIGN_VERIFY","KeyState":"Enabled","KeyManager":"CUSTOMER"}}`,
		"aws kms describe-key --key-id k-aws" + r1:            `{"KeyMetadata":{"KeyId":"k-aws","KeySpec":"SYMMETRIC_DEFAULT","KeyUsage":"ENCRYPT_DECRYPT","KeyState":"Enabled","KeyManager":"AWS"}}`,
		"aws kms describe-key --key-id k-gone" + r1:           `{"KeyMetadata":{"KeyId":"k-gone","KeySpec":"RSA_4096","KeyUsage":"SIGN_VERIFY","KeyState":"PendingDeletion","KeyManager":"CUSTOMER"}}`,
		"aws kms get-key-rotation-status --key-id k-sym" + r1: `{"KeyRotationEnabled":false}`,
		"aws acm list-certificates --includes " + acmKeyTypes + r1: `{"CertificateSummaryList":[
			{"DomainName":"api.example.com","KeyAlgorithm":"RSA-2048","Status":"ISSUED","InUse":true,"NotAfter":"` + later + `"},
			{"DomainName":"old.example.com","KeyAlgorithm":"EC-prime256v1","Status":"EXPIRED","InUse":false,"NotAfter":"2024-01-01T00:00:00+00:00"},
			{"DomainName":"legacy.example.com","KeyAlgorithm":"RSA-1024","Status":"ISSUED","InUse":false,"NotAfter":"` + soon + `"}]}`,
		"aws elbv2 describe-load-balancers" + r1: `{"LoadBalancers":[{"LoadBalancerArn":"arn:lb/web","LoadBalancerName":"web","DNSName":"` + lbDNS + `","Scheme":"internal","Type":"application"}]}`,
		"aws elbv2 describe-ssl-policies" + r1: `{"SslPolicies":[
			{"Name":"ELBSecurityPolicy-2016-08","SslProtocols":["TLSv1","TLSv1.1","TLSv1.2"]},
			{"Name":"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09","SslProtocols":["TLSv1.2","TLSv1.3"]}]}`,
		"aws elbv2 describe-listeners --load-balancer-arn arn:lb/web" + r1: `{"Listeners":[
			{"Port":` + strconv.Itoa(lbPort) + `,"Protocol":"HTTPS","SslPolicy":"ELBSecurityPolicy-2016-08"},
			{"Port":9443,"Protocol":"TLS","SslPolicy":"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"},
			{"Port":80,"Protocol":"HTTP"}]}`,
		"aws ec2 describe-key-pairs" + r1: `{"KeyPairs":[{"KeyName":"deploy","KeyType":"rsa"},{"KeyName":"admin","KeyType":"ed25519"}]}`,
		"aws ec2 describe-instances --filters Name=instance-state-name,Values=running" + r1: `{"Reservations":[{"Instances":[{"PrivateIpAddress":"` + instanceIP + `"}]},{"Instances":[{"PrivateIpAddress":"` + instanceIP + `"}]}]}`,
	}
}

func TestScanAWS(t *testing.T) {
	f := &fakeCLI{t: t, answers: awsAnswers("internal-web.elb.amazonaws.com", 443, "10.0.1.5")}
	s := &Scanner{Timeout: time.Second}
	rep, err := s.ScanCloud(context.Background(), "aws", CloudOptions{Regions: "us-east-1", Run: f.run})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Skipped) != 0 {
		t.Fatalf("skipped: %v", rep.Skipped)
	}
	if rep.Account != "123456789012" || rep.Regions[0] != "us-east-1" {
		t.Errorf("account %q regions %v", rep.Account, rep.Regions)
	}
	got := assetsByName(rep)
	// 4 KMS keys (AWS-managed and pending deletion skipped), 3 certificates,
	// 3 listeners, 2 distributions, 2 key pairs.
	if len(rep.Assets) != 14 {
		t.Errorf("%d assets: %v", len(rep.Assets), got)
	}
	checks := []struct{ name, level, text string }{
		{"KMS k-sym", LevelWarn, "rotation is off"},
		{"KMS alias/signing", LevelWarn, "signing key"},
		{"KMS k-ecdh", LevelWarn, "key agreement"},
		{"KMS k-mldsa", LevelGood, "Post-quantum key"},
		{"ACM old.example.com", LevelBad, "Expired on 2024-01-01"},
		{"ACM legacy.example.com", LevelBad, "RSA-1024"},
		{"ACM legacy.example.com", LevelWarn, "Expires in"},
		{"ACM api.example.com", LevelInfo, "Classical certificate"},
		{"ELB web:443", LevelWarn, "No TLS 1.3"},
		{"ELB web:443", LevelWarn, "TLS 1.0 or 1.1"},
		{"ELB web:443", LevelInfo, "Internal load balancer"},
		{"ELB web:9443", LevelGood, "Post-quantum TLS policy"},
		{"ELB web:80", LevelInfo, "Plaintext HTTP"},
		{"CloudFront d1.cloudfront.net", LevelInfo, "default *.cloudfront.net"},
		{"CloudFront www.example.com (E2)", LevelWarn, "TLSv1_2016"},
		{"EC2 deploy", LevelInfo, "RSA SSH key"},
	}
	for _, c := range checks {
		a, ok := got[c.name]
		if !ok {
			t.Errorf("missing asset %s", c.name)
			continue
		}
		if !assetFinding(a, c.level, c.text) {
			t.Errorf("%s: no %s finding containing %q: %+v", c.name, c.level, c.text, a.Findings)
		}
	}
	if !got["KMS alias/signing"].Quantum || got["KMS k-sym"].Quantum || got["ELB web:9443"].Quantum {
		t.Error("quantum flags wrong")
	}
	for _, title := range []string{"Replace weak RSA keys", "Reissue certificates with weak keys", recPQPolicy, recMinTLS, recRotation,
		"Move encryption and key-agreement keys off RSA and elliptic curves", "Plan the move of signing keys to ML-DSA",
		"Renew or remove expired certificates", "Renew certificates that expire soon"} {
		if title == "Replace weak RSA keys" {
			continue // no weak KMS key in this account
		}
		if !hasRec(rep, title) {
			t.Errorf("missing recommendation %q", title)
		}
	}
	if rep.Recommendations[0].Priority != PriorityCritical || rep.Risk != "critical" {
		t.Errorf("risk %q, first recommendation %+v", rep.Risk, rep.Recommendations[0])
	}
	if rep.EndpointsFound != 4 || rep.InstancesFound != 1 || rep.Endpoints != nil || rep.Network != nil {
		t.Errorf("endpoints %d, instances %d", rep.EndpointsFound, rep.InstancesFound)
	}
	if !strings.Contains(rep.Summary, "14 assets checked in AWS 123456789012") || !strings.Contains(rep.Summary, "add -probe") {
		t.Errorf("summary %q", rep.Summary)
	}
	if cloudReady(rep) {
		t.Error("cloudReady should be false")
	}
	// JSON keeps internal recommendation state out of the output.
	data, _ := json.Marshal(rep)
	if strings.Contains(string(data), "recs") {
		t.Error("internal fields leaked into JSON")
	}
}

func TestScanAWSProbe(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t)}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	port := listen(t, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if tc.Handshake() == nil {
			io.Copy(io.Discard, tc)
		}
	})
	answers := awsAnswers("127.0.0.1", port, "127.0.0.1")
	answers["aws cloudfront list-distributions --output json"] = `{"DistributionList":{"Items":null}}`
	answers["aws elbv2 describe-listeners --load-balancer-arn arn:lb/web"+r1] = `{"Listeners":[{"Port":` + strconv.Itoa(port) + `,"Protocol":"TLS","SslPolicy":"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"}]}`
	f := &fakeCLI{t: t, answers: answers}
	s := &Scanner{Timeout: 3 * time.Second, Ports: []int{port}} // AllowPrivate unset: -probe allows it itself
	rep, err := s.ScanCloud(context.Background(), "aws", CloudOptions{Regions: "us-east-1", Probe: true, Run: f.run})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Endpoints) != 1 || !rep.Endpoints[0].Reachable || rep.Endpoints[0].Verdict != VerdictReady {
		t.Fatalf("endpoints %+v", rep.Endpoints)
	}
	if !strings.HasPrefix(rep.Endpoints[0].Service, "ELB web, ") {
		t.Errorf("service %q", rep.Endpoints[0].Service)
	}
	if rep.Network == nil || rep.Network.HostsUp != 1 || len(rep.Network.Hosts) != 1 {
		t.Fatalf("network %+v", rep.Network)
	}
	if !strings.Contains(rep.Summary, "1 of 1 reachable endpoints negotiate post-quantum") {
		t.Errorf("summary %q", rep.Summary)
	}
}

func TestScanAWSErrors(t *testing.T) {
	f := &fakeCLI{t: t, errs: map[string]string{"aws sts get-caller-identity --output json": "Unable to locate credentials"}}
	_, err := (&Scanner{}).ScanCloud(context.Background(), "aws", CloudOptions{Regions: "us-east-1", Run: f.run})
	if err == nil || !strings.Contains(err.Error(), "Unable to locate credentials") {
		t.Errorf("err = %v", err)
	}

	// A denied service is skipped, the rest still runs.
	answers := awsAnswers("lb", 443, "10.0.0.1")
	f = &fakeCLI{t: t, answers: answers, errs: map[string]string{
		"aws kms list-keys" + r1: "An error occurred (AccessDeniedException) when calling the ListKeys operation",
	}}
	rep, err := (&Scanner{}).ScanCloud(context.Background(), "aws", CloudOptions{Regions: "us-east-1", Run: f.run})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Skipped) != 1 || !strings.HasPrefix(rep.Skipped[0], "kms list-keys (us-east-1): An error occurred (AccessDenied") {
		t.Errorf("skipped %v", rep.Skipped)
	}
	if _, ok := assetsByName(rep)["ACM api.example.com"]; !ok {
		t.Error("other services should still be inventoried")
	}

	if _, err := (&Scanner{}).ScanCloud(context.Background(), "ibm", CloudOptions{Run: f.run}); err == nil {
		t.Error("unknown provider should fail")
	}
}

func TestAWSRegionsAll(t *testing.T) {
	f := &fakeCLI{t: t, answers: map[string]string{
		"aws ec2 describe-regions --query Regions[].RegionName --output json --region us-east-1": `["us-west-2","eu-west-1"]`,
	}}
	c := newCloudCollector(f.run, time.Now())
	got, err := awsRegions(context.Background(), c, "all")
	if err != nil || strings.Join(got, ",") != "eu-west-1,us-west-2" {
		t.Errorf("all = %v, %v", got, err)
	}
	if got, _ := awsRegions(context.Background(), c, " eu-west-1, us-east-1,eu-west-1"); strings.Join(got, ",") != "eu-west-1,us-east-1" {
		t.Errorf("list = %v", got)
	}
}

func TestScanAzure(t *testing.T) {
	n := make([]byte, 256)
	n[0] = 0x80 // a 2048-bit modulus
	cert := testCert(t)
	cer := base64.StdEncoding.EncodeToString(cert.Certificate[0])
	j := func(rest string) string { return rest + " -o json --only-show-errors" }
	f := &fakeCLI{t: t, answers: map[string]string{
		j("az account show"):                                            `{"id":"sub-1","name":"Production","user":{"name":"auditor@example.com"}}`,
		j("az keyvault list"):                                           `[{"name":"kv1","location":"westeurope","properties":{"vaultUri":"https://kv1.vault.azure.net/"}}]`,
		j("az keyvault key list --vault-name kv1"):                      `[{"name":"wrap","managed":null},{"name":"sign","managed":null},{"name":"cert1","managed":true}]`,
		j("az keyvault key show --vault-name kv1 --name wrap"):          `{"key":{"kty":"RSA-HSM","n":"` + base64.RawURLEncoding.EncodeToString(n) + `","keyOps":["wrapKey","unwrapKey"]}}`,
		j("az keyvault key show --vault-name kv1 --name sign"):          `{"key":{"kty":"EC","crv":"P-256","keyOps":["sign","verify"]}}`,
		j("az keyvault certificate list --vault-name kv1"):              `[{"name":"cert1"}]`,
		j("az keyvault certificate show --vault-name kv1 --name cert1"): `{"cer":"` + cer + `","policy":{"keyProperties":{"keyType":"EC","keySize":256}}}`,
		j("az storage account list"): `[
			{"name":"oldstore","location":"westeurope","minimumTlsVersion":"TLS1_0","enableHttpsTrafficOnly":false,"primaryEndpoints":{"blob":"https://oldstore.blob.core.windows.net/"}},
			{"name":"newstore","location":"westeurope","minimumTlsVersion":"TLS1_2","enableHttpsTrafficOnly":true,"primaryEndpoints":{"blob":"https://newstore.blob.core.windows.net/"}}]`,
		j("az sql server list"): `[{"name":"sql1","location":"westeurope","minimalTlsVersion":"None"}]`,
		j("az redis list"):      `[{"name":"cache1","location":"westeurope","hostName":"cache1.redis.cache.windows.net","sslPort":6380,"enableNonSslPort":true,"minimumTlsVersion":"1.2"}]`,
		j("az network application-gateway list"): `[{"name":"gw-default","location":"westeurope","sslPolicy":null},
			{"name":"gw-modern","location":"westeurope","sslPolicy":{"policyType":"Predefined","policyName":"AppGwSslPolicy20220101S"}},
			{"name":"gw-old","location":"westeurope","sslPolicy":{"policyType":"Predefined","policyName":"AppGwSslPolicy20150501"}}]`,
		j("az sshkey list"):          `[{"name":"ops","location":"westeurope","publicKey":"ssh-rsa AAAAB3Nza user@host"}]`,
		j("az vm list-ip-addresses"): `[{"virtualMachine":{"name":"vm1","network":{"privateIpAddresses":["10.1.0.4"]}}}]`,
	}}
	rep, err := (&Scanner{}).ScanCloud(context.Background(), "azure", CloudOptions{Run: f.run})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Skipped) != 0 {
		t.Fatalf("skipped: %v", rep.Skipped)
	}
	if rep.Account != "Production (sub-1)" || rep.Identity != "auditor@example.com" {
		t.Errorf("account %q identity %q", rep.Account, rep.Identity)
	}
	got := assetsByName(rep)
	checks := []struct{ name, level, text string }{
		{"Key Vault kv1/wrap", LevelWarn, "encryption or key agreement"},
		{"Key Vault kv1/sign", LevelWarn, "signing key"},
		{"Key Vault kv1/cert1", LevelInfo, "Classical certificate"},
		{"Storage oldstore", LevelWarn, "Allows TLS 1.0"},
		{"Storage oldstore", LevelBad, "unencrypted HTTP"},
		{"Storage newstore", LevelGood, "Requires TLS 1.2"},
		{"Azure SQL sql1", LevelWarn, "Allows TLS 1.0"},
		{"Redis cache1", LevelBad, "non-TLS port"},
		{"App Gateway gw-default", LevelWarn, "No TLS policy"},
		{"App Gateway gw-modern", LevelGood, "AppGwSslPolicy20220101S"},
		{"App Gateway gw-old", LevelWarn, "Allows TLS 1.0"},
		{"SSH keys ops", LevelInfo, "RSA SSH key"},
	}
	for _, c := range checks {
		a, ok := got[c.name]
		if !ok {
			t.Errorf("missing asset %s", c.name)
			continue
		}
		if !assetFinding(a, c.level, c.text) {
			t.Errorf("%s: no %s finding containing %q: %+v", c.name, c.level, c.text, a.Findings)
		}
	}
	if got["Key Vault kv1/wrap"].Algorithm != "RSA-HSM 2048" || got["Key Vault kv1/cert1"].Algorithm != "ECDSA P-256" {
		t.Errorf("algorithms %q %q", got["Key Vault kv1/wrap"].Algorithm, got["Key Vault kv1/cert1"].Algorithm)
	}
	if len(rep.Assets) != 11 || rep.EndpointsFound != 4 || rep.InstancesFound != 1 {
		t.Errorf("assets %d, endpoints %d, instances %d", len(rep.Assets), rep.EndpointsFound, rep.InstancesFound)
	}
	if !hasRec(rep, recPlaintext) || !hasRec(rep, recMinTLS) {
		t.Error("missing recommendations")
	}
}

func TestScanGCP(t *testing.T) {
	cert := testCert(t)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	certJSON, _ := json.Marshal(certPEM)
	g := func(rest string) string { return "gcloud " + rest + " --format=json --project=proj --quiet" }
	ring := "projects/proj/locations/europe-west1/keyRings/main"
	f := &fakeCLI{t: t, answers: map[string]string{
		"gcloud config list --format=json":             `{"core":{"project":"proj","account":"auditor@example.com"}}`,
		g("kms locations list"):                        `[{"locationId":"europe-west1"},{"locationId":"us"}]`,
		g("kms keyrings list --location=europe-west1"): `[{"name":"` + ring + `"}]`,
		g("kms keyrings list --location=us"):           `[]`,
		g("kms keys list --keyring=" + ring): `[
			{"name":"` + ring + `/cryptoKeys/data","purpose":"ENCRYPT_DECRYPT","versionTemplate":{"algorithm":"GOOGLE_SYMMETRIC_ENCRYPTION"}},
			{"name":"` + ring + `/cryptoKeys/rotated","purpose":"ENCRYPT_DECRYPT","rotationPeriod":"7776000s","versionTemplate":{"algorithm":"GOOGLE_SYMMETRIC_ENCRYPTION"}},
			{"name":"` + ring + `/cryptoKeys/sign","purpose":"ASYMMETRIC_SIGN","versionTemplate":{"algorithm":"EC_SIGN_P256_SHA256"}},
			{"name":"` + ring + `/cryptoKeys/oaep","purpose":"ASYMMETRIC_DECRYPT","versionTemplate":{"algorithm":"RSA_DECRYPT_OAEP_3072_SHA256"}},
			{"name":"` + ring + `/cryptoKeys/pq","purpose":"ASYMMETRIC_SIGN","versionTemplate":{"algorithm":"PQ_SIGN_ML_DSA_65"}}]`,
		g("compute ssl-policies list"):         `[{"name":"modern","minTlsVersion":"TLS_1_2","profile":"MODERN"},{"name":"compat","minTlsVersion":"TLS_1_0","profile":"COMPATIBLE"}]`,
		g("compute target-https-proxies list"): `[{"name":"web-proxy"},{"name":"api-proxy","sslPolicy":"https://www.googleapis.com/compute/v1/projects/proj/global/sslPolicies/modern"}]`,
		g("compute target-ssl-proxies list"):   `[]`,
		g("compute ssl-certificates list"):     `[{"name":"web-cert","type":"SELF_MANAGED","certificate":` + string(certJSON) + `},{"name":"pending","type":"MANAGED","expireTime":""}]`,
		g("compute forwarding-rules list"):     `[{"name":"web","IPAddress":"34.1.2.3","portRange":"443-443"},{"name":"wide","IPAddress":"34.1.2.4","portRange":"1-1000"},{"name":"ilb","IPAddress":"10.2.0.9","ports":["22","8443"]}]`,
		g("sql instances list"):                `[{"name":"db1","region":"europe-west1","settings":{"ipConfiguration":{"requireSsl":false,"sslMode":"ALLOW_UNENCRYPTED_AND_ENCRYPTED"}}},{"name":"db2","region":"europe-west1","settings":{"ipConfiguration":{"sslMode":"ENCRYPTED_ONLY"}}}]`,
		g("compute instances list"):            `[{"status":"RUNNING","networkInterfaces":[{"networkIP":"10.2.0.5"}]},{"status":"TERMINATED","networkInterfaces":[{"networkIP":"10.2.0.6"}]}]`,
	}}
	rep, err := (&Scanner{}).ScanCloud(context.Background(), "gcp", CloudOptions{Run: f.run})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Skipped) != 0 {
		t.Fatalf("skipped: %v", rep.Skipped)
	}
	got := assetsByName(rep)
	checks := []struct{ name, level, text string }{
		{"Cloud KMS main/data", LevelWarn, "rotation is off"},
		{"Cloud KMS main/rotated", LevelGood, "Symmetric key"},
		{"Cloud KMS main/sign", LevelWarn, "signing key"},
		{"Cloud KMS main/oaep", LevelWarn, "encryption or key agreement"},
		{"Cloud KMS main/pq", LevelGood, "Post-quantum key"},
		{"Load balancing compat", LevelWarn, "Allows TLS 1.0"},
		{"Load balancing modern", LevelGood, "Requires TLS 1.2"},
		{"Load balancing web-proxy", LevelWarn, "default SSL policy"},
		{"Load balancing api-proxy", LevelInfo, "SSL policy modern"},
		{"Load balancing web-cert", LevelInfo, "Classical certificate"},
		{"Load balancing pending", LevelInfo, "not issued yet"},
		{"Cloud SQL db1", LevelBad, "unencrypted"},
		{"Cloud SQL db2", LevelGood, "Requires encrypted"},
	}
	for _, c := range checks {
		a, ok := got[c.name]
		if !ok {
			t.Errorf("missing asset %s", c.name)
			continue
		}
		if !assetFinding(a, c.level, c.text) {
			t.Errorf("%s: no %s finding containing %q: %+v", c.name, c.level, c.text, a.Findings)
		}
	}
	if !strings.Contains(got["Cloud KMS main/oaep"].Algorithm, "3072") {
		t.Errorf("oaep algorithm %q", got["Cloud KMS main/oaep"].Algorithm)
	}
	// web 443, wide (1-1000): 443, 465, 636, 853, 993, 995; ilb: 8443 (22 is SSH).
	if rep.EndpointsFound != 8 || rep.InstancesFound != 1 {
		t.Errorf("endpoints %d, instances %d", rep.EndpointsFound, rep.InstancesFound)
	}

	f.answers["gcloud config list --format=json"] = `{"core":{"account":"a@example.com"}}`
	if _, err := (&Scanner{}).ScanCloud(context.Background(), "gcp", CloudOptions{Run: f.run}); err == nil || !strings.Contains(err.Error(), "no project") {
		t.Errorf("err = %v", err)
	}
}

func TestCloudHelpers(t *testing.T) {
	versions := map[string]string{
		"TLS1_0": "1.0", "TLS1_2": "1.2", "1.1": "1.1", "1.3": "1.3", "TLS_1_0": "1.0", "TLSv1_2": "1.2",
		"TLSV1_1": "1.1", "": "", "None": "", "SSLv3": "SSL 3.0", "weird": "?",
	}
	for in, want := range versions {
		if got := minTLSVersion(in); got != want {
			t.Errorf("minTLSVersion(%q) = %q, want %q", in, got, want)
		}
	}
	algs := map[string]string{
		"RSA_SIGN_PSS_2048_SHA256": "rsa 2048", "RSA_DECRYPT_OAEP_4096_SHA512": "rsa 4096", "EC_SIGN_P384_SHA384": "ec 0",
		"GOOGLE_SYMMETRIC_ENCRYPTION": "symmetric 256", "AES_128_GCM": "symmetric 128", "HMAC_SHA256": "hmac 0",
		"PQ_SIGN_ML_DSA_65": "pq 0", "PQ_SIGN_SLH_DSA_SHA2_128S": "pq 0", "ML_KEM_768": "pq 0",
	}
	for in, want := range algs {
		f, b := gcpAlgorithm(in)
		if got := fmt.Sprintf("%s %d", f, b); got != want {
			t.Errorf("gcpAlgorithm(%q) = %q, want %q", in, got, want)
		}
	}
	specs := map[string]string{"RSA_3072": "rsa 3072", "ECC_NIST_P521": "ec 0", "ECC_SECG_P256K1": "ec 0", "SM2": "ec 0",
		"SYMMETRIC_DEFAULT": "symmetric 256", "HMAC_512": "hmac 0", "ML_DSA_87": "pq 0", "OTHER": "unknown 0"}
	for in, want := range specs {
		f, b := awsKeySpec(in)
		if got := fmt.Sprintf("%s %d", f, b); got != want {
			t.Errorf("awsKeySpec(%q) = %q, want %q", in, got, want)
		}
	}
	if got := parseCloudTime(json.RawMessage(`"2027-03-01T12:00:00+00:00"`)); got.Year() != 2027 || got.Month() != 3 {
		t.Errorf("string time = %v", got)
	}
	if got := parseCloudTime(json.RawMessage(`1700000000.5`)); got.Unix() != 1700000000 {
		t.Errorf("epoch time = %v", got)
	}
	if got := parseCloudTime(json.RawMessage(`null`)); !got.IsZero() {
		t.Errorf("null time = %v", got)
	}
	if got := cliError("\nWARNING: something\nAn error occurred (AccessDenied)\nmore\n"); got != "An error occurred (AccessDenied)" {
		t.Errorf("cliError = %q", got)
	}
	if got := modulusBits(base64.StdEncoding.EncodeToString(append([]byte{0x01}, make([]byte, 383)...))); got != 3065 {
		t.Errorf("modulusBits = %d", got)
	}
	if got := forwardingPorts("440-1000", []string{"8883"}); fmt.Sprint(got) != "[8883 443 465 636 853 993 995]" {
		t.Errorf("forwardingPorts = %v", got)
	}
}

func TestCloudRender(t *testing.T) {
	f := &fakeCLI{t: t, answers: awsAnswers("lb.example", 443, "10.0.0.1")}
	f.errs = map[string]string{"aws ec2 describe-key-pairs" + r1: "AccessDenied"}
	rep, err := (&Scanner{}).ScanCloud(context.Background(), "aws", CloudOptions{Regions: "us-east-1", Run: f.run})
	if err != nil {
		t.Fatal(err)
	}
	var text, mdOut strings.Builder
	printCloudReport(&text, rep)
	printCloudMarkdown(&mdOut, rep)
	for _, want := range []string{"Cloud scan: AWS 123456789012", "Regions: us-east-1", "Priority actions:", "Assets:",
		"[ELBSecurityPolicy-2016-08]", "Skipped:", "ec2 describe-key-pairs (us-east-1): AccessDenied", "Caveats:"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text report lacks %q", want)
		}
	}
	for _, want := range []string{"# AWS post-quantum readiness", "**Risk:** Critical", "## Priority actions", "## Inventory",
		"| x | ACM | certificate | `legacy.example.com` |", "## Findings", "## Skipped", "## Caveats"} {
		if !strings.Contains(mdOut.String(), want) {
			t.Errorf("markdown report lacks %q", want)
		}
	}
}
