package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testNow = time.Now()

func TestScanCode(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cert := testCert(t)
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}

	write("a.go", "package a\n\nimport (\n\t\"crypto/rsa\"\n\t\"crypto/mlkem\"\n)\n\nvar g = tls.X25519MLKEM768\nvar c = tls.X25519\n")
	write("b.py", "import hashlib\nh = hashlib.md5(data)\nkey = ec.generate_private_key(ec.SECP256R1())\ntoken = jwt.encode(p, k, algorithm=\"RS256\")\n")
	write("srv/app.js", "const dh = crypto.createECDH('prime256v1');\nconst c = crypto.createCipheriv('aes-128-gcm', k, iv);\n")
	write("nginx.conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;\n")
	write("ok.conf", "ssl_protocols TLSv1.2 TLSv1.3;\n")
	write("cert.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})))
	write("key.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	write("id.pub", "ssh-rsa AAAAB3NzaC1yc2E user@host\n")
	write("weak.py", "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n")
	write("README.md", "We use \"crypto/rsa\" and hashlib.md5 here.\n")
	write("node_modules/x/index.js", "crypto.createECDH('secp256k1')\n")
	write("blob.bin", "\x00\x01\"crypto/rsa\"")

	rep, err := ScanCode([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	type key struct {
		file string
		line int
		alg  string
	}
	got := map[key]CodeFinding{}
	for _, f := range rep.Findings {
		rel, _ := filepath.Rel(dir, f.File)
		got[key{filepath.ToSlash(rel), f.Line, f.Algorithm}] = f
	}
	want := []key{
		{"a.go", 4, "RSA"},
		{"a.go", 5, "Post-quantum in use"},
		{"a.go", 8, "Post-quantum in use"},
		{"a.go", 9, "X25519"},
		{"b.py", 2, "MD5"},
		{"b.py", 3, "Elliptic curve"},
		{"b.py", 4, "RSA"},
		{"srv/app.js", 1, "ECDH"},
		{"srv/app.js", 2, "AES-128"},
		{"nginx.conf", 1, "Old TLS/SSL"},
		{"cert.pem", 1, "ECDSA"},
		{"key.pem", 1, "Private key in file"},
		{"key.pem", 1, "ECDSA"},
		{"id.pub", 1, "RSA"},
		{"weak.py", 1, "RSA"},
		{"weak.py", 1, "Weak RSA key"},
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing finding %+v", k)
		}
		delete(got, k)
	}
	for k, f := range got {
		t.Errorf("unexpected finding %+v: %q", k, f.Snippet)
	}
	if rep.FilesScanned != 9 || rep.FilesSkipped != 2 {
		t.Errorf("scanned %d, skipped %d; want 9 and 2", rep.FilesScanned, rep.FilesSkipped)
	}
	if !strings.Contains(rep.Summary, "Found 10 uses of quantum-vulnerable cryptography in 7 of 9 files") ||
		!strings.Contains(rep.Summary, "4 findings are problems today") ||
		!strings.Contains(rep.Summary, "already referenced") {
		t.Errorf("summary = %q", rep.Summary)
	}
	if len(rep.Algorithms) == 0 || rep.Algorithms[0].Level != LevelBad || rep.Algorithms[len(rep.Algorithms)-1].Level != LevelGood {
		t.Errorf("algorithms not ordered worst first: %+v", rep.Algorithms)
	}
	for _, f := range rep.Findings {
		if strings.HasSuffix(f.File, "key.pem") && f.Algorithm == "Private key in file" &&
			(f.Snippet != "-----BEGIN PRIVATE KEY----- (EC)" || f.Level != LevelBad) {
			t.Errorf("private key finding = %+v", f)
		}
		if strings.HasSuffix(f.File, "cert.pem") && !strings.Contains(f.Snippet, "ECDSA P-256") {
			t.Errorf("certificate finding = %+v", f)
		}
	}
}

func TestScanCodeMissingPath(t *testing.T) {
	if _, err := ScanCode([]string{filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Error("want error for a missing path")
	}
}

func TestCodeRulesNoFalseAlarms(t *testing.T) {
	clean := []string{
		`ssl_protocols TLSv1.2 TLSv1.3;`,
		`groups := []tls.CurveID{tls.X25519MLKEM768}`,
		`// we should migrate away from RSA and ECDSA some day`,
		`h := sha256.Sum256(data)`,
		`cipher = "aes-256-gcm"`,
		`MinVersion: tls.VersionTLS12,`,
	}
	for _, line := range clean {
		found, _ := scanFile("x", []byte(line), testNow)
		for _, f := range found {
			if f.Level != LevelGood {
				t.Errorf("%q flagged as %s", line, f.Algorithm)
			}
		}
	}
}
