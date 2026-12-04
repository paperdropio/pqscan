package main

// Rules for infrastructure as code: Terraform, CloudFormation, Bicep, ARM
// templates, Kubernetes manifests and Helm values. They find key types,
// TLS policies and plaintext settings before anything is deployed, without
// any cloud credentials. They run as part of the code scan.

import "regexp"

// keyField matches the setting names that hold a key or certificate
// algorithm across the common tools, quoted (JSON) or not.
const keyField = `(?i)\b(?:algorithm|key_?type|kty|key_?algorithm|key_?spec|customer_master_key_spec|private_?key_?algorithm)['"]?\s*[=:]\s*['"]?`

// k8sPrivateKey matches the base64 form of a PEM private key header, as
// stored in Kubernetes Secrets and Helm values.
var k8sPrivateKey = regexp.MustCompile(`LS0tLS1CRUdJTiB(?:QUklWQVRFIEtFW|SU0EgUFJJVkFURSBLRV|FQyBQUklWQVRFIEtFW|PUEVOU1NIIFBSSVZBVEUgS0VZ|FTkNSWVBURUQgUFJJVkFURSBLRV|EU0EgUFJJVkFURSBLRV)`)

// longBase64 is used to redact secrets from snippets.
var longBase64 = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)

var iacRules = []codeRule{
	// Key and certificate algorithms: AWS KMS key_spec and ACM key_algorithm,
	// Azure Key Vault key_type, GCP KMS algorithm, Terraform tls_private_key,
	// cert-manager privateKey.algorithm, EC2 key pair key_type.
	{"RSA", regexp.MustCompile(keyField + `RSA(?:\b|[-_])`)},
	{"Elliptic curve", regexp.MustCompile(keyField + `(?:ECDSA|ECC[-_]\w+|EC(?:-HSM)?\b|EC[-_](?:SIGN|prime|secp)\w*)|(?i)\becdsa_curve['"]?\s*[=:]`)},
	{"Weak RSA key", regexp.MustCompile(`(?i)\b(?:rsa_bits|key_?size|key_?length)['"]?\s*[=:]\s*['"]?(?:512|1024|1536)\b`)},

	// TLS policies that still allow TLS 1.0 or 1.1.
	{"Old TLS/SSL", regexp.MustCompile(`\bTLSv1(?:\.1)?_2016\b|\bTLSv1_[01]\b|\bAppGwSslPolicy(?:20150501|20170401)\b|ELBSecurityPolicy-(?:2016-08|2015-05|2015-03|2015-02|2014-10|2014-01|2011-08|TLS-1-0-2015-04|TLS-1-1-2017-01|FS-2018-06|FS-1-1-2019-08|TLS13-1-[01]-\d{4}-\d{2})\b|(?i)\bmin(?:imum|imal)?_?(?:tls|protocol)_?version['"]?\s*[=:]\s*['"]?(?:TLS_?)?1[._]?[01]\b`)},

	// Post-quantum TLS policies on AWS load balancers carry "PQ" in the name.
	{"Post-quantum in use", regexp.MustCompile(`ELBSecurityPolicy-[\w-]*PQ`)},

	// Settings that allow unencrypted connections.
	{"Plaintext allowed", regexp.MustCompile(`(?i)\b(?:enable_https_traffic_only|https_traffic_only_enabled|supportsHttpsTrafficOnly|require_ssl|ssl_enforcement_enabled)['"]?\s*[=:]\s*['"]?false\b|(?i)\b(?:enableNonSslPort|non_ssl_port_enabled)['"]?\s*[=:]\s*['"]?true\b|\bALLOW_UNENCRYPTED_AND_ENCRYPTED\b|(?i)viewer_?protocol_?policy['"]?\s*[=:]\s*['"]?allow-all\b|(?i)\bsslEnforcement['"]?\s*[=:]\s*['"]?Disabled\b`)},

	// Key rotation explicitly switched off.
	{"Key rotation off", regexp.MustCompile(`(?i)\benable_?key_?rotation['"]?\s*[=:]\s*['"]?false\b`)},

	// Private keys embedded in base64, as in Kubernetes Secrets.
	{"Private key in file", k8sPrivateKey},
}

func init() {
	codeRules = append(codeRules, iacRules...)
	algs["Plaintext allowed"] = algInfo{"protocol", LevelBad, false, "A setting allows unencrypted connections. Require TLS: enforce HTTPS-only on storage and CDNs, disable non-TLS ports, and require encrypted database connections."}
	algs["Key rotation off"] = algInfo{"key", LevelWarn, false, "Automatic key rotation is switched off. Enable it, so that a leaked key version stops being useful."}
}

// redactSecrets hides anything that looks like encoded key material.
func redactSecrets(s string) string {
	return longBase64.ReplaceAllString(s, "[redacted]")
}
