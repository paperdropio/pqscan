package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Limits and skip lists for the file scan.
const (
	maxFileSize   = 2 << 20 // larger files are skipped
	maxLineLength = 2000    // longer lines are minified or generated
	maxSnippet    = 120
)

var (
	skipDirs = map[string]bool{
		".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true,
		"target": true, "dist": true, "build": true, ".venv": true, "venv": true,
		"__pycache__": true, ".tox": true, ".idea": true, ".vscode": true,
	}
	skipNames = map[string]bool{
		"go.sum": true, "package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
		"Cargo.lock": true, "poetry.lock": true, "composer.lock": true, "Gemfile.lock": true,
	}
	// Prose is skipped: it talks about algorithms without using them.
	skipSuffixes = []string{".md", ".rst", ".adoc", ".min.js", ".min.css", ".map", ".svg"}
	derSuffixes  = []string{".der", ".cer", ".crt"}
)

// algInfo describes one thing the file scan can report.
type algInfo struct {
	Category string
	Level    string
	Quantum  bool // breakable by a quantum computer, as opposed to weak already
	Advice   string
}

const (
	adviceKex = "Key exchange is the urgent case: traffic recorded today can be decrypted once a quantum computer exists. Move to a hybrid with ML-KEM (FIPS 203), such as X25519MLKEM768 in TLS."
	adviceSig = "A quantum computer could forge these signatures. Plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Less urgent than key exchange, because past signatures cannot be forged retroactively."
)

var algs = map[string]algInfo{
	"RSA":                  {"public-key", LevelWarn, true, "Broken by a quantum computer (Shor's algorithm) at any key size. Replace RSA encryption and key transport with ML-KEM (FIPS 203), and RSA signatures with ML-DSA (FIPS 204)."},
	"Elliptic curve":       {"public-key", LevelWarn, true, "All elliptic-curve cryptography is broken by a quantum computer. Replace key agreement with ML-KEM (FIPS 203) and signatures with ML-DSA (FIPS 204)."},
	"ECDH":                 {"key exchange", LevelWarn, true, adviceKex},
	"X25519":               {"key exchange", LevelWarn, true, adviceKex},
	"Diffie-Hellman":       {"key exchange", LevelWarn, true, adviceKex},
	"ECDSA":                {"signature", LevelWarn, true, adviceSig},
	"Ed25519":              {"signature", LevelWarn, true, adviceSig},
	"DSA":                  {"signature", LevelBad, true, "DSA is obsolete today and also broken by a quantum computer. Replace it now; ML-DSA (FIPS 204) is the post-quantum choice."},
	"MD5":                  {"hash", LevelBad, false, "Broken today, with or without quantum computers. Use SHA-256 or SHA-3. Harmless only for non-security uses such as cache keys."},
	"SHA-1":                {"hash", LevelBad, false, "Collisions are practical today. Use SHA-256 or SHA-3 for anything security-related."},
	"DES/3DES":             {"cipher", LevelBad, false, "Obsolete today. Use AES-256-GCM or ChaCha20-Poly1305."},
	"RC4":                  {"cipher", LevelBad, false, "Broken today. Use AES-256-GCM or ChaCha20-Poly1305."},
	"Old TLS/SSL":          {"protocol", LevelBad, false, "SSL, TLS 1.0 and TLS 1.1 are deprecated, and post-quantum key exchange exists only in TLS 1.3. Require TLS 1.2 at minimum and enable TLS 1.3."},
	"AES-128":              {"cipher", LevelInfo, false, "Still secure. A quantum computer weakens symmetric keys in theory (Grover's algorithm), so AES-256 is the conservative choice for data that must stay secret for decades."},
	"Private key in file":  {"secret", LevelBad, false, "A private key is stored in a scanned file. If this is a real key and the files are shared or in version control, treat it as compromised: replace it and keep keys in a secret store."},
	"Expired certificate":  {"certificate", LevelWarn, false, "The certificate has expired. Remove it if unused, or renew it."},
	"Post-quantum in use":  {"post-quantum", LevelGood, false, "Post-quantum cryptography is already referenced here."},
	"Weak RSA key":         {"key", LevelBad, true, "RSA keys under 2048 bits can be broken with classical computers. Replace the key."},
	"Weak certificate":     {"certificate", LevelBad, false, "The certificate is signed with MD5 or SHA-1, which no current client accepts. Reissue it."},
	"Unknown key material": {"key", LevelInfo, false, "Key material of a type this scan does not recognise. Review it by hand."},
}

type codeRule struct {
	alg string
	re  *regexp.Regexp
}

// Rules match API calls, imports and algorithm identifiers, not bare words,
// to keep comments and prose from producing noise.
var codeRules = []codeRule{
	{"RSA", regexp.MustCompile(`"crypto/rsa"|\bRSA_\w+\(|EVP_PKEY_RSA|\brsa\.(?:generate_private_key|GenerateKey|newkeys)|RSACryptoServiceProvider|RSACng|\bRSA\.Create\(|OpenSSL::PKey::RSA|Crypto\.PublicKey(?:\.| import )RSA|getInstance\(\s*"RSA|generateKeyPair(?:Sync)?\(\s*['"]rsa|RSA-OAEP|RSASSA-PKCS1|RSA-PSS|PKCS1_OAEP|\bPKCS1v15\b|RSAES-PKCS1|\bRsaPrivateKey\b|\brsa::|OPENSSL_KEYTYPE_RSA|"kty"\s*:\s*"RSA"|\bssh-rsa\b|(?i:SHA\d+with-?RSA)|['"](?:RS|PS)(?:256|384|512)['"]`)},
	{"Weak RSA key", regexp.MustCompile(`(?i)(?:rsa\.GenerateKey|rsa\.generate_private_key|RSA\.generate|generateKeyPair\w*\([^)]*rsa).{0,100}\b(?:512|1024|1536)\b`)},
	{"ECDSA", regexp.MustCompile(`"crypto/ecdsa"|\bECDSA_\w+\(|\becdsa\.(?:Sign|SignASN1|GenerateKey|Verify|VerifyASN1)\b|\bECDsa(?:Cng)?\b|\bec\.ECDSA\(|\b[pk]256::ecdsa|ecdsa-sha2-nistp|(?i:SHA\d+with-?ECDSA)|['"]ES(?:256K?|384|512)['"]`)},
	{"ECDH", regexp.MustCompile(`"crypto/ecdh"|\bECDH_compute_key|\bcreateECDH\(|ECDiffieHellman|getInstance\(\s*"ECDH|\bec\.ECDH\(|['"]ECDH(?:-ES)?['"]`)},
	{"X25519", regexp.MustCompile(`(?i:curve25519)|\bX25519\b|x25519_dalek|\bX25519(?:PrivateKey|PublicKey)\b`)},
	{"Ed25519", regexp.MustCompile(`(?i:\bed25519)|['"]EdDSA['"]`)},
	{"Diffie-Hellman", regexp.MustCompile(`\bcreateDiffieHellman|\bDH_generate_\w+\(|getInstance\(\s*"(?:DH|DiffieHellman)"|\bdh\.generate_parameters|diffie-hellman-group|\bDHE-RSA\b|\bEVP_PKEY_DH\b`)},
	{"DSA", regexp.MustCompile(`"crypto/dsa"|\bDSA_(?:generate|sign|verify)\w*\(|getInstance\(\s*"(?:SHA\d+with)?DSA"|\bdsa\.generate_private_key|DSACryptoServiceProvider|\bssh-dss\b`)},
	{"Elliptic curve", regexp.MustCompile(`"crypto/elliptic"|\bEC_KEY_\w+\(|\bEVP_PKEY_EC\b|\bec\.generate_private_key|getInstance\(\s*"EC"|generateKeyPair(?:Sync)?\(\s*['"]ec['"]|\b(?:secp(?:256|384|521)r1|secp256k1|prime256v1|nistp(?:256|384|521)|SECP(?:256|384|521)R1)\b|['"]P-(?:256|384|521)['"]|\belliptic\.P(?:256|384|521)\(|\bCurveP(?:256|384|521)\b|"kty"\s*:\s*"EC"`)},
	{"MD5", regexp.MustCompile(`"crypto/md5"|\bmd5\.(?:New|Sum)\(|\bhashlib\.md5\b|\bMD5_(?:Init|Update)\b|getInstance\(\s*"MD5"|createHash\(\s*['"]md5['"]|\bMD5\.Create\(|\bmd5\(`)},
	{"SHA-1", regexp.MustCompile(`"crypto/sha1"|\bsha1\.(?:New|Sum)\(|\bhashlib\.sha1\b|\bSHA1_(?:Init|Update)\b|getInstance\(\s*"SHA-?1"|createHash\(\s*['"]sha1['"]|\bSHA1\.Create\(|(?i:SHA1with-?(?:RSA|ECDSA|DSA))|\bsha1\(`)},
	{"DES/3DES", regexp.MustCompile(`"crypto/des"|\bDES_(?:ecb|cbc|ede3)\w*\(|getInstance\(\s*"(?:DES|DESede|TripleDES)[/"]|(?i:\bdes-(?:ede3?-)?(?:cbc|ecb)\b)|TripleDES|DESCryptoServiceProvider|\bDES3\b`)},
	{"RC4", regexp.MustCompile(`"crypto/rc4"|\bA?RC4\b|\barcfour\b`)},
	{"AES-128", regexp.MustCompile(`(?i:\baes[-_]?128)`)},
	{"Old TLS/SSL", regexp.MustCompile(`\btls\.VersionTLS1[01]\b|\bVersionSSL30\b|\bTLSv1(?:\.[01])?(?:[\s;"',]|$)|\bSSLv[23]\b|\bPROTOCOL_(?:TLSv1(?:_1)?|SSLv\d+)\b|\bSslProtocols\.(?:Tls|Tls11|Ssl3)\b|\bTLS1(?:_1)?_VERSION\b`)},
	{"Post-quantum in use", regexp.MustCompile(`(?i:ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|sphincs|liboqs|oqs[-_]?provider|frodokem)`)},
}

var pemBegin = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----`)

// CodeReport is the result of scanning files and source code.
type CodeReport struct {
	Paths           []string         `json:"paths"`
	Summary         string           `json:"summary"`
	FilesScanned    int              `json:"files_scanned"`
	FilesSkipped    int              `json:"files_skipped"`
	Algorithms      []AlgCount       `json:"algorithms"`
	Findings        []CodeFinding    `json:"findings"`
	Caveats         []string         `json:"caveats"`
	Risk            string           `json:"risk"`
	Recommendations []Recommendation `json:"recommendations,omitempty"`
	ScannedAt       time.Time        `json:"scanned_at"`
	DurationMS      int64            `json:"duration_ms"`
}

// AlgCount totals the findings for one algorithm.
type AlgCount struct {
	Algorithm string `json:"algorithm"`
	Category  string `json:"category"`
	Level     string `json:"level"`
	Quantum   bool   `json:"quantum_vulnerable"`
	Uses      int    `json:"uses"`
	Files     int    `json:"files"`
	Advice    string `json:"advice"`
}

// CodeFinding is one place where an algorithm is used.
type CodeFinding struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Algorithm string `json:"algorithm"`
	Category  string `json:"category"`
	Level     string `json:"level"`
	Snippet   string `json:"snippet"`
}

// ScanCode walks the given files and directories and reports the
// cryptography they use.
func ScanCode(paths []string) (*CodeReport, error) { return ScanCodeLog(paths, nil, nil) }

// ScanCodeLog is ScanCode with an optional step-by-step log (-v) and status
// line.
func ScanCodeLog(paths []string, log func(string), prog *Progress) (*CodeReport, error) {
	logf := func(format string, args ...any) {
		if log != nil {
			log(fmt.Sprintf(format, args...))
		}
	}
	start := time.Now()
	rep := &CodeReport{Paths: paths, Findings: []CodeFinding{}}
	skip := func(path, why string) {
		prog.Add(1)
		rep.FilesSkipped++
		logf("skip %s: %s", path, why)
	}
	if prog != nil {
		// Count first, so the status line can say how many files are left.
		prog.Stage("Counting files", 0, "files")
		total := 0
		for _, root := range paths {
			filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				switch {
				case err != nil:
				case d.IsDir() && path != root && skipDirs[d.Name()]:
					return filepath.SkipDir
				case d.Type().IsRegular():
					total++
					if total%1000 == 0 {
						prog.Add(1000)
					}
				}
				return nil
			})
		}
		prog.Stage("Scanning files", total, "files")
	}
	for _, root := range paths {
		if _, err := os.Stat(root); err != nil {
			return nil, err
		}
		logf("scanning %s", root)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				skip(path, err.Error())
				return nil
			}
			if d.IsDir() {
				if path != root && skipDirs[d.Name()] {
					logf("skip folder %s: dependency, version-control or build output", path)
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				skip(path, "not a regular file")
				return nil
			}
			if skipFile(d.Name()) {
				skip(path, "lock file, prose or binary type")
				return nil
			}
			if info, err := d.Info(); err != nil || info.Size() > maxFileSize {
				skip(path, "larger than 2 MB")
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				skip(path, err.Error())
				return nil
			}
			found, ok := scanFile(path, data, start)
			if !ok {
				skip(path, "binary file that is not a certificate or key")
				return nil
			}
			rep.FilesScanned++
			prog.Add(1)
			if len(found) > 0 {
				prog.Note(fmt.Sprintf("%s so far", plural(len(rep.Findings)+len(found), "finding", "findings")))
				algs := map[string]bool{}
				var names []string
				for _, f := range found {
					if !algs[f.Algorithm] {
						algs[f.Algorithm] = true
						names = append(names, f.Algorithm)
					}
				}
				logf("%s: %s (%s)", path, plural(len(found), "finding", "findings"), strings.Join(names, ", "))
			} else if rep.FilesScanned%200 == 0 {
				logf("%d files scanned so far", rep.FilesScanned)
			}
			rep.Findings = append(rep.Findings, found...)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	logf("done: %d files scanned, %d skipped, %d findings", rep.FilesScanned, rep.FilesSkipped, len(rep.Findings))
	rep.Algorithms = countAlgorithms(rep.Findings)
	rep.Summary = summarizeCode(rep)
	rep.Caveats = codeCaveats()
	rep.Recommendations = codeRecommendations(rep)
	rep.Risk = riskLevel(rep.Recommendations)
	rep.ScannedAt = start.UTC().Truncate(time.Second)
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

func skipFile(name string) bool {
	if skipNames[name] {
		return true
	}
	lower := strings.ToLower(name)
	for _, s := range skipSuffixes {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	return false
}

// scanFile returns the findings in one file. ok is false if the file is
// binary and not a certificate, so was not examined.
func scanFile(path string, data []byte, now time.Time) (found []CodeFinding, ok bool) {
	add := func(line int, alg, snippet string) {
		info := algs[alg]
		found = append(found, CodeFinding{path, line, alg, info.Category, info.Level, clip(snippet)})
	}

	if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		lower := strings.ToLower(path)
		for _, s := range derSuffixes {
			if strings.HasSuffix(lower, s) {
				if cert, err := x509.ParseCertificate(data); err == nil {
					certFindings(cert, now, func(alg, snippet string) { add(1, alg, snippet) })
					return found, true
				}
			}
		}
		return nil, false
	}

	inPEM := false
	offset := 0
	for n := 1; offset < len(data); n++ {
		end := bytes.IndexByte(data[offset:], '\n')
		lineStart := offset
		var line []byte
		if end < 0 {
			line, offset = data[offset:], len(data)
		} else {
			line, offset = data[offset:offset+end], offset+end+1
		}
		if len(line) > maxLineLength {
			// Usually minified code, but Kubernetes Secrets keep a whole
			// base64 private key on one line.
			if k8sPrivateKey.Match(line[:300]) {
				add(n, "Private key in file", redactSecrets(string(line[:300])))
			}
			continue
		}
		if m := pemBegin.FindSubmatch(line); m != nil {
			pemFindings(string(m[1]), data[lineStart:], now, func(alg, snippet string) { add(n, alg, snippet) })
			inPEM = !bytes.Contains(line, []byte("-----END "))
			continue
		}
		if inPEM { // base64 key material, never matched or shown
			inPEM = !bytes.Contains(line, []byte("-----END "))
			continue
		}
		hit := map[string]bool{}
		for _, r := range codeRules {
			if r.re.Match(line) {
				hit[r.alg] = true
			}
		}
		// A specific match makes the generic one redundant.
		if hit["ECDSA"] || hit["ECDH"] {
			delete(hit, "Elliptic curve")
		}
		for _, r := range codeRules {
			if hit[r.alg] {
				snippet := strings.TrimSpace(string(line))
				if r.alg == "Private key in file" {
					snippet = redactSecrets(snippet)
				}
				add(n, r.alg, snippet)
				delete(hit, r.alg) // an algorithm can have several rules; report it once per line
			}
		}
	}
	return found, true
}

// pemFindings reports on a PEM block that starts at the beginning of data.
// Only the label and facts parsed from the block are reported, never the
// key material itself.
func pemFindings(label string, data []byte, now time.Time, add func(alg, snippet string)) {
	header := "-----BEGIN " + label + "-----"
	block, _ := pem.Decode(data)
	if block != nil && block.Type != label {
		block = nil // a later block; this one is embedded or malformed
	}
	switch {
	case strings.HasSuffix(label, "PRIVATE KEY"):
		kind := strings.TrimSpace(strings.TrimSuffix(label, "PRIVATE KEY"))
		var key any
		if block != nil {
			switch label {
			case "RSA PRIVATE KEY":
				key, _ = x509.ParsePKCS1PrivateKey(block.Bytes)
			case "EC PRIVATE KEY":
				key, _ = x509.ParseECPrivateKey(block.Bytes)
			default:
				key, _ = x509.ParsePKCS8PrivateKey(block.Bytes)
			}
		}
		if kind == "" {
			switch key.(type) {
			case *rsa.PrivateKey:
				kind = "RSA"
			case *ecdsa.PrivateKey:
				kind = "EC"
			case ed25519.PrivateKey:
				kind = "Ed25519"
			}
		}
		if kind != "" {
			header += " (" + kind + ")"
		}
		add("Private key in file", header)
		// Name the algorithm and size without ever showing key material.
		if pub := publicOf(key); pub != nil {
			alg, desc, weak := describeKey(pub)
			add(alg, "private key: "+desc)
			if weak {
				add("Weak RSA key", "private key: "+desc)
			}
		}
	case label == "CERTIFICATE" && block != nil:
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			certFindings(cert, now, add)
		}
	case strings.HasSuffix(label, "PUBLIC KEY") && block != nil:
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
		}
		if err != nil {
			add("Unknown key material", header)
			return
		}
		alg, desc, weak := describeKey(pub)
		add(alg, "public key: "+desc)
		if weak {
			add("Weak RSA key", "public key: "+desc)
		}
	}
}

func certFindings(c *x509.Certificate, now time.Time, add func(alg, snippet string)) {
	alg, desc, weak := describeKey(c.PublicKey)
	name := c.Subject.CommonName
	if name == "" && len(c.DNSNames) > 0 {
		name = c.DNSNames[0]
	}
	snippet := fmt.Sprintf("certificate for %q: %s, signed with %s, expires %s",
		name, desc, c.SignatureAlgorithm, c.NotAfter.Format("2006-01-02"))
	add(alg, snippet)
	if weak {
		add("Weak RSA key", snippet)
	}
	if now.After(c.NotAfter) {
		add("Expired certificate", snippet)
	}
	switch c.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		add("Weak certificate", snippet)
	}
}

// describeKey names a public key's algorithm and says whether it is an RSA
// key too short to be safe today.
func describeKey(pub any) (alg, desc string, weak bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return "RSA", fmt.Sprintf("RSA %d", bits), bits < 2048
	case *ecdsa.PublicKey:
		return "ECDSA", "ECDSA " + k.Curve.Params().Name, false
	case ed25519.PublicKey:
		return "Ed25519", "Ed25519", false
	}
	return "Unknown key material", fmt.Sprintf("%T", pub), false
}

// publicOf returns the public half of a parsed private key.
func publicOf(key any) any {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	}
	return nil
}

func clip(s string) string {
	r := []rune(s)
	if len(r) > maxSnippet {
		return string(r[:maxSnippet]) + "…"
	}
	return s
}

var levelOrder = map[string]int{LevelBad: 0, LevelWarn: 1, LevelInfo: 2, LevelGood: 3}

// countAlgorithms totals findings per algorithm, worst and most used first.
func countAlgorithms(findings []CodeFinding) []AlgCount {
	uses := map[string]int{}
	files := map[string]map[string]bool{}
	for _, f := range findings {
		uses[f.Algorithm]++
		if files[f.Algorithm] == nil {
			files[f.Algorithm] = map[string]bool{}
		}
		files[f.Algorithm][f.File] = true
	}
	out := []AlgCount{}
	for alg, n := range uses {
		info := algs[alg]
		out = append(out, AlgCount{alg, info.Category, info.Level, info.Quantum, n, len(files[alg]), info.Advice})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if levelOrder[a.Level] != levelOrder[b.Level] {
			return levelOrder[a.Level] < levelOrder[b.Level]
		}
		if a.Uses != b.Uses {
			return a.Uses > b.Uses
		}
		return a.Algorithm < b.Algorithm
	})
	return out
}

func summarizeCode(rep *CodeReport) string {
	var quantum, broken int
	qFiles := map[string]bool{}
	pq := false
	for _, f := range rep.Findings {
		info := algs[f.Algorithm]
		switch {
		case info.Quantum:
			quantum++
			qFiles[f.File] = true
			if info.Level == LevelBad {
				broken++
			}
		case info.Level == LevelBad:
			broken++
		case info.Level == LevelGood:
			pq = true
		}
	}
	var parts []string
	fileWord := "files"
	if rep.FilesScanned == 1 {
		fileWord = "file"
	}
	if quantum == 0 {
		parts = append(parts, fmt.Sprintf("No quantum-vulnerable cryptography found in %d %s.", rep.FilesScanned, fileWord))
	} else {
		useWord := "uses"
		if quantum == 1 {
			useWord = "use"
		}
		parts = append(parts, fmt.Sprintf("Found %d %s of quantum-vulnerable cryptography in %d of %d %s.",
			quantum, useWord, len(qFiles), rep.FilesScanned, fileWord))
	}
	if broken > 0 {
		if broken == 1 {
			parts = append(parts, "1 finding is a problem today, regardless of quantum computers.")
		} else {
			parts = append(parts, fmt.Sprintf("%d findings are problems today, regardless of quantum computers.", broken))
		}
	}
	if pq {
		parts = append(parts, "Post-quantum cryptography is already referenced.")
	}
	return strings.Join(parts, " ")
}

func codeCaveats() []string {
	return []string{
		"This is pattern matching on text, not program analysis. It finds where algorithms are named, not whether that code runs or how the result is used, so expect some false alarms (tests, examples, comments that quote code).",
		"Cryptography reached only through a library, such as an HTTP client or database driver doing TLS, is invisible here. Dependencies are not inspected.",
		"Skipped: version-control and dependency folders (.git, node_modules, vendor), build output (target, dist, build), lock files, prose (.md, .rst), binaries and files over 2 MB.",
		"Private keys are reported by their header line only. Key material is never printed.",
	}
}
