package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestIaCRules(t *testing.T) {
	cases := map[string]string{
		// Terraform
		`  key_spec = "RSA_2048"`:                                 "RSA",
		`  customer_master_key_spec = "ECC_NIST_P256"`:            "Elliptic curve",
		`  algorithm   = "RSA"`:                                   "RSA",
		`  rsa_bits    = 1024`:                                    "Weak RSA key",
		`  key_type = "RSA-HSM"`:                                  "RSA",
		`  key_type = "EC"`:                                       "Elliptic curve",
		`  key_algorithm = "RSA_2048"`:                            "RSA",
		`  algorithm = "EC_SIGN_P256_SHA256"`:                     "Elliptic curve",
		`  algorithm = "RSA_SIGN_PSS_2048_SHA256"`:                "RSA",
		`  algorithm = "PQ_SIGN_ML_DSA_65"`:                       "Post-quantum in use",
		`  ssl_policy = "ELBSecurityPolicy-2016-08"`:              "Old TLS/SSL",
		`  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"`: "Post-quantum in use",
		`    minimum_protocol_version = "TLSv1.1_2016"`:           "Old TLS/SSL",
		`  min_tls_version = "TLS1_0"`:                            "Old TLS/SSL",
		`  minimum_tls_version = "1.1"`:                           "Old TLS/SSL",
		`  min_tls_version = "TLS_1_0"`:                           "Old TLS/SSL",
		`  enable_https_traffic_only = false`:                     "Plaintext allowed",
		`  non_ssl_port_enabled = true`:                           "Plaintext allowed",
		`    viewer_protocol_policy = "allow-all"`:                "Plaintext allowed",
		`    ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"`:        "Plaintext allowed",
		`  enable_key_rotation = false`:                           "Key rotation off",
		// CloudFormation (YAML and JSON)
		`      KeySpec: RSA_4096`:                            "RSA",
		`      "KeySpec": "ECC_NIST_P384",`:                  "Elliptic curve",
		`      SslPolicy: ELBSecurityPolicy-TLS-1-1-2017-01`: "Old TLS/SSL",
		`        MinimumProtocolVersion: TLSv1_2016`:         "Old TLS/SSL",
		`      EnableKeyRotation: false`:                     "Key rotation off",
		`        ViewerProtocolPolicy: allow-all`:            "Plaintext allowed",
		// Bicep and ARM
		`    minimumTlsVersion: 'TLS1_0'`:            "Old TLS/SSL",
		`    supportsHttpsTrafficOnly: false`:        "Plaintext allowed",
		`    "enableNonSslPort": true,`:              "Plaintext allowed",
		`      policyName: 'AppGwSslPolicy20150501'`: "Old TLS/SSL",
		`      minProtocolVersion: 'TLSv1_1'`:        "Old TLS/SSL",
		`    kty: 'RSA'`:                             "RSA",
		// Kubernetes and cert-manager
		`    algorithm: ECDSA`: "Elliptic curve",
		`    algorithm: RSA`:   "RSA",
		`    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1 TLSv1.1 TLSv1.2"`: "Old TLS/SSL",
	}
	for line, want := range cases {
		found, _ := scanFile("main.tf", []byte(line), testNow)
		got := false
		for _, f := range found {
			got = got || f.Algorithm == want
		}
		if !got {
			var algs []string
			for _, f := range found {
				algs = append(algs, f.Algorithm)
			}
			t.Errorf("%q: want %s, got %v", line, want, algs)
		}
	}
}

func TestIaCNoFalseAlarms(t *testing.T) {
	clean := []string{
		`  key_spec = "SYMMETRIC_DEFAULT"`,
		`  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"`,
		`    minimum_protocol_version = "TLSv1.2_2021"`,
		`  min_tls_version = "TLS1_2"`,
		`  minimumTlsVersion: '1.2'`,
		`  enable_https_traffic_only = true`,
		`  enable_key_rotation = true`,
		`    viewer_protocol_policy = "redirect-to-https"`,
		`  rsa_bits = 4096`,
		`  size: 1024`,
		`  storage: 10Gi`,
		`    policyName: 'AppGwSslPolicy20220101S'`,
		`  algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION"`,
	}
	for _, line := range clean {
		found, _ := scanFile("main.tf", []byte(line), testNow)
		for _, f := range found {
			if f.Level != LevelGood {
				t.Errorf("%q flagged as %s", line, f.Algorithm)
			}
		}
	}
}

func TestKubernetesSecretKeyRedacted(t *testing.T) {
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEpAIBAAKCAQEA", 120) + "\n-----END RSA PRIVATE KEY-----\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(pemKey))
	for _, line := range []string{
		"  tls.key: " + b64,             // longer than maxLineLength
		"  tls.key: " + b64[:200] + "=", // short enough for the normal path
	} {
		found, _ := scanFile("secret.yaml", []byte("apiVersion: v1\nkind: Secret\ndata:\n"+line+"\n"), testNow)
		if len(found) != 1 || found[0].Algorithm != "Private key in file" || found[0].Line != 4 {
			t.Fatalf("found %+v", found)
		}
		if strings.Contains(found[0].Snippet, "LS0tLS1CRUdJTi") || !strings.Contains(found[0].Snippet, "[redacted]") {
			t.Errorf("key material not redacted: %q", found[0].Snippet)
		}
	}
}
