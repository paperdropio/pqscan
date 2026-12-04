# pqscan

pqscan checks whether servers, networks and code are ready for post-quantum
cryptography, and shows where RSA is still used: RSA keys, RSA signatures,
RSA key exchange and weak key sizes. Encryption that a future quantum
computer cannot break is the goal; finding the RSA exposure is the first step.

It is a single Go program with no dependencies. It has five modes:

| Mode | Command | Checks |
|---|---|---|
| Domain | `pqscan example.com` | A domain's public web and mail servers |
| Network | `pqscan -net 192.168.1.0/24` | Every host on a network you own: open ports, TLS and SSH |
| Cloud | `pqscan -cloud aws` | Keys, certificates, TLS policies and endpoints in an AWS, Azure or Google Cloud account |
| Code | `pqscan -code ./src` | Source code and infrastructure as code for the cryptography they use |
| Web UI | `pqscan -serve :8080` | Domain scans from a browser |

![pqscan's one-page summary for cloudflare.com: every server post-quantum ready, with the remaining actions listed by priority](docs/summary.svg)

Every scan ends with a one-page summary like this; `-full`, `-pdf`, `-md` and
`-json` give the detailed and client-ready versions.

We used pqscan to test 102 major websites: 68% already use post-quantum key
exchange. [Read the results](https://paperdrop.io/blog/post-quantum-tls-102-sites/).

## Why it matters

Traffic encrypted today with classical key exchange (RSA, elliptic curves,
X25519) can be recorded now and decrypted once a large quantum computer
exists ("harvest now, decrypt later"). The fix is post-quantum key exchange,
such as the hybrid X25519MLKEM768 that current browsers and OpenSSH already
use. pqscan finds where you have it and where you do not.

## Download

Ready-made programs for Linux, macOS and Windows (x86-64 and ARM) are on the
[releases page](https://github.com/paperdropio/pqscan/releases/latest). Unpack
the archive and run `pqscan` from a terminal; nothing else needs installing.

On macOS or Linux with [Homebrew](https://brew.sh):

```
brew install paperdropio/tap/pqscan
```

Or download directly:

```
curl -L https://github.com/paperdropio/pqscan/releases/latest/download/pqscan_0.1.0_linux_amd64.tar.gz | tar xz
./pqscan_0.1.0_linux_amd64/pqscan example.com
```

Each release lists SHA-256 checksums in `SHA256SUMS`. `pqscan -version` prints
the version.

## Build from source

Requires Go 1.27 or newer.

```
go build -o pqscan .
go test ./...
```

Pushing a tag such as `v0.2.0` builds every platform and publishes a release
(see `.github/workflows/release.yml`).

## Domain scan

```
./pqscan example.com
./pqscan example.com other.org          # several domains
./pqscan -ports common example.com      # also check 16 usual TLS and SSH ports
./pqscan -ports 22,993,8443 example.com # or your own list
```

It checks port 443 on the domain, its `www.` host, and the apex when the input
starts with `www.`, plus port 25 on the first three mail servers. For each
server it reports:

- every post-quantum group it accepts (X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024, MLKEM1024), and which group it picks when offered
  post-quantum and classical together
- every TLS version it accepts, from 1.3 down to 1.0
- with `-full`, every test handshake behind those answers: each post-quantum and classical
  group (X25519, P-256, P-384, P-521) and each TLS version offered on its own,
  with what was negotiated or why the server refused
- the certificate: names, key, issuer, expiry and whether it is trusted, plus
  the full chain the server sent, the serial number and SHA-256 fingerprint
- for SSH: the server version, every key exchange it offers, its host keys,
  ciphers and MACs
- web hardening headers for HTTPS servers: HSTS, CSP, frame and content-type
  protection, HTTPS redirect and cookie flags
- a verdict and plain-language findings and advice

Domain-wide checks add:

- **RSA exposure**: which servers use RSA, RSA key sizes, certificate
  signatures, SSH host keys, SHA-1/MD5 signatures and RSA key exchange without
  forward secrecy
- SPF, DMARC, DKIM (common selectors), MTA-STS, DANE/TLSA, DNSSEC (DS record)
  and CAA
- a prioritised action list and an overall risk rating for the client

Email checks use the organizational domain: scanning `www.example.com` checks
`example.com` for SPF and DMARC. SPF, DMARC, CAA and DS records are also looked
up on parent suffixes down to two labels, and the report says where a record was
found.

Verdicts:

| Verdict | Meaning |
|---|---|
| `ready` | Accepts post-quantum key exchange |
| `upgradeable` | TLS 1.3 but classical only; usually a configuration change |
| `legacy` | No TLS 1.3 (or no STARTTLS); needs a software upgrade first |
| `unreachable` | Could not connect |

STARTTLS is supported for SMTP, IMAP, POP3 and FTP.

## Client report

Every scan produces a prioritised action list and a risk rating. RSA and key
exchange actions come first, followed by protocol, web, email and DNS work.

By default the report is a one-page summary: the risk and headline, one line
per server, host, asset or algorithm, the top five actions with a one-line fix,
and a line of email and DNS results. For example:

```
Post-quantum readiness: github.com
Risk: CRITICAL. 1 of 4 reachable servers are post-quantum ready (1 ready, 3 upgradeable).

Servers
     Server              Verdict      Connection                  Certificate
  !  github.com:443      upgradeable  TLS 1.3, X25519             ECDSA P-256, 54 days
  +  github.com:22       ready        SSH, mlkem768x25519-sha256  91c8027f

What to do:
  1. [critical] Disable ssh-rsa host keys (github.com:22)
     Replace the host key with Ed25519, ECDSA or an RSA key used only with rsa-sha2-256/512.
  2. [high] Enable post-quantum key exchange (github.com:443, www.github.com:443 and 1 more)
     Upgrade the TLS stack to one with X25519MLKEM768 (OpenSSL 3.5+, Go 1.24+, current BoringSSL) ...

Email and DNS (github.com): SPF ~all, DMARC p=quarantine, DKIM found, MTA-STS none, DNSSEC no, CAA yes.
```

Add `-full` for everything: why each action matters, every test handshake,
certificate chains and every finding. `-json` always has everything.

For something to send to a client:

```
./pqscan -pdf report.pdf example.com
./pqscan -pdf network.pdf -net 10.0.0.0/24
./pqscan -pdf aws.pdf -cloud aws -regions all
./pqscan -pdf code.pdf -code ./src
./pqscan -md example.com > report.md
./pqscan -html example.com > report.html
```

`-pdf` works for every scan type. If Chrome, Chromium or Edge is installed,
pqscan prints the styled HTML report with it in the background (set
`PQSCAN_BROWSER` to choose a browser). Without one, pqscan lays out the PDF
itself: plainer, with fixed-width text, but it needs nothing installed. The
message after the scan says which was used.

With `-full`, each action says why it matters, how to fix it, which servers or assets it
affects, and where to read more.

Markdown, HTML and PDF are available for domain, network, cloud and code
scans. A single domain scan has its own designed HTML layout; the others, and
several domains at once, are built from the Markdown report. JSON output (`-json`) also carries the
`rsa`, `recommendations` and `risk` fields, so the results can feed another
tool.

## Watching a scan

While a scan runs, one status line on stderr says what pqscan is doing, how
much is done, what is left and what it is waiting on, then clears itself
before the report prints:

```
| 6s  github.com: testing servers: 3/4 servers done, 1 left; waiting on github-com.m...utlook.com:25 (6s)
```

When stderr is not a terminal (a pipe or a CI log), it prints one line per
stage and a status line every ten seconds instead.

### Step by step (`-v`)

`-v` prints every step to stderr as it happens, so it does not mix with the
report on stdout:

```
./pqscan -v example.com
./pqscan -v -net 10.0.0.0/24 -md > network.md   # progress on screen, report in the file
```

```
[   0.1s] example.com:443: connecting (TLS), offering X25519MLKEM768 and classical groups like a current browser
[   0.1s] example.com:443: TLS 1.3 with TLS_AES_128_GCM_SHA256, group X25519, certificate ECDSA P-256 (handshake 14 ms, 203.0.113.10)
[   0.1s] example.com:443: offered only X25519MLKEM768: not accepted (refused by the server (handshake failure))
[   0.2s] example.com:443: offered only TLS 1.2: accepted (TLS 1.2, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, X25519)
[   0.3s] example.com:443: verdict upgradeable
```

It shows DNS lookups and email checks for domain scans; hosts coming up, open
ports and progress every two seconds for network scans; each `aws`, `az` or
`gcloud` command with its timing and result for cloud scans; and each file with
findings or the reason it was skipped for code scans.

## Network scan

**Only scan networks you own or have written permission to test.** Port
scans can trip intrusion detection and can break the rules of networks you do
not control.

```
./pqscan -net auto                    # this machine's own private networks
./pqscan -net 192.168.1.0/24
./pqscan -net 10.0.0.0/24,10.0.1.5    # several ranges and single hosts
./pqscan -net 192.168.1.0/24 -ports 22,443,8443
```

From the machine it runs on, it:

1. tries a TCP connection to each listed port on each address (27 ports by
   default), so it finds hosts without needing root or ping
2. looks up each live host's name in reverse DNS
3. examines every open TLS and SSH service with the same TLS and SSH probing
   as a domain scan
4. lists plaintext services, flagging the risky ones: Telnet as a problem,
   VNC, Redis, Elasticsearch and MongoDB as warnings
5. summarises RSA exposure and gives a prioritised action list

`-net auto` uses the private IPv4 networks on active interfaces, skips
Docker and VM bridges, and narrows anything larger than a /24 to the /24
around this machine. A scan is limited to 4,096 addresses (a /20).

## Cloud scan

**Only scan accounts you own or have written permission to test.**

```
./pqscan -cloud aws                          # the configured region
./pqscan -cloud aws -regions all             # every enabled region
./pqscan -cloud aws -regions eu-west-1,us-east-1
./pqscan -cloud azure                        # the current subscription
./pqscan -cloud gcp                          # the current project
./pqscan -cloud aws -probe                   # also test what it found
./pqscan -cloud azure -md > azure-report.md
```

pqscan calls the provider's own command-line tool (`aws`, `az` or `gcloud`)
and uses whatever sign-in that tool already has. The tool must be installed
and signed in first:

| Cloud | Install | Sign in | Choose the account |
|---|---|---|---|
| AWS | AWS CLI v2 | `aws login` or `aws sso login` | `AWS_PROFILE=client-audit` |
| Azure | Azure CLI | `az login` | `az account set -s SUBSCRIPTION` |
| Google Cloud | Google Cloud CLI | `gcloud auth login` | `gcloud config set project PROJECT_ID` |

One scan covers one AWS account, one Azure subscription or one Google Cloud
project. AWS scans the configured region unless `-regions` says otherwise;
Azure and Google Cloud cover all regions of the subscription or project. Each
CLI call has a 90-second limit and at most eight run at once.

It is read-only: it makes only list and describe calls, never asks for secret
values or private key material, and changes nothing. Ask the client for a
read-only role:

| Cloud | Suggested access |
|---|---|
| AWS | `SecurityAudit` managed policy (or `ReadOnlyAccess`) |
| Azure | `Reader` on the subscription, plus `Key Vault Reader` for key and certificate details |
| Google Cloud | `Viewer` on the project, plus `Cloud KMS Viewer` |

What it inventories:

| Cloud | Checked |
|---|---|
| AWS | KMS keys and rotation, ACM certificates, ALB/NLB TLS listeners and their security policies, CloudFront distributions, EC2 key pairs, running instances |
| Azure | Key Vault keys and certificates, storage accounts, Azure SQL servers, Azure Cache for Redis, Application Gateway TLS policies, SSH keys, virtual machines |
| Google Cloud | Cloud KMS keys and rotation, load balancer SSL policies, HTTPS and SSL proxies, SSL certificates, forwarding rules, Cloud SQL instances, VM instances |

For each key it reports the algorithm and size and whether a quantum computer
breaks it, separating encryption keys (urgent: harvest now, decrypt later)
from signing keys. It also flags RSA keys under 2048 bits, expired and
expiring certificates, TLS policies without post-quantum key exchange or with
TLS 1.0/1.1, settings that allow unencrypted connections, and keys without
automatic rotation. A check that fails for lack of permission is listed under
**Skipped** and the rest of the scan carries on. Keys the provider manages for
its own services (AWS-managed KMS keys, Key Vault keys behind certificates)
are left out.

A text report looks like this:

```
Cloud scan: AWS 123456789012
Signed in as: arn:aws:iam::123456789012:user/audit
Regions: us-east-1
Risk: critical
14 assets checked in AWS 123456789012: 8 quantum-vulnerable, 2 with problems today. 4 endpoints and 1 instance address found; add -probe to test them.

Priority actions:
  1. [critical] Certificates: Reissue certificates with weak keys (1 affected)
  2. [high] Key exchange: Switch load balancers and CDNs to post-quantum TLS (1 affected)
  3. [high] Keys: Move encryption and key-agreement keys off RSA and elliptic curves (1 affected)
  4. [medium] TLS: Require TLS 1.2 or newer (2 affected)
  ...

Assets:
  x ACM            certificate        legacy.example.com (us-east-1)  [RSA-1024]
      x RSA-1024 certificate key is too short and can be broken today.
      ! Expires in 4 days (2026-12-09).
  ! ELB            TLS listener       web:443 (us-east-1)  [ELBSecurityPolicy-2016-08]
      ! No TLS 1.3, so post-quantum key exchange is impossible.
      ! Policy still allows TLS 1.0 or 1.1.
  ! KMS            key                k-ecdh (us-east-1)  [ECC_NIST_P256]
      ! Elliptic-curve key used for encryption or key agreement. Data protected
        with it today can be recorded and decrypted once a quantum computer exists.
  + ELB            TLS listener       web:9443 (us-east-1)  [ELBSecurityPolicy-TLS13-1-2-PQ-2025-09]
      + Post-quantum TLS policy: hybrid ML-KEM key exchange is offered.
  + KMS            key                k-mldsa (us-east-1)  [ML_DSA_65]
      + Post-quantum key.
  ...
```

`+` good, `-` note, `!` warning, `x` problem. The report ends with caveats
and any skipped checks.

### Inside the cloud network (`-probe`)

With `-probe`, pqscan also connects to the endpoints the inventory found (load
balancers, CloudFront, Key Vaults, storage, Redis, forwarding rules) and
network-scans the private addresses of running instances, with the same checks
as `-net`. Internal endpoints and instance addresses are only reachable from
inside the cloud network, so run it on a VM in the client's VPC or VNet:

```
./pqscan -cloud aws -regions eu-west-1 -probe -md > aws-eu-west-1.md
```

Probing tests up to eight endpoints at once and skips plaintext ports. It
reaches private addresses on purpose, so use it only on accounts in scope.

## A client engagement

1. Get written scope: the domains, network ranges and cloud accounts you may
   test.
2. Scan the code and infrastructure repositories they share:
   `./pqscan -code ./client-repo -md > code.md`
3. Scan the public domains: `./pqscan -ports common -md client.com > domain.md`
4. With a read-only cloud role, inventory each account:
   `./pqscan -cloud aws -regions all -md > aws.md`
5. From a VM inside their network, probe what the inventory found and scan the
   internal ranges: `./pqscan -cloud aws -probe -md > aws-inside.md` and
   `./pqscan -net 10.0.0.0/22 -md > network.md`
6. Combine the priority actions into the client's plan. Rerun the same
   commands after fixes to show progress; `-json` output can be compared
   between runs.

## Code scan

```
./pqscan -code ./src
./pqscan -code -json . > crypto-inventory.json
```

It reports, with file and line:

- quantum-vulnerable algorithms: RSA, ECDSA, ECDH, X25519, Ed25519,
  Diffie-Hellman, DSA, named elliptic curves
- algorithms broken today: MD5, SHA-1, DES/3DES, RC4, SSL and TLS 1.0/1.1
- certificates and public keys, including weak and expired ones
- private keys stored in files, reported by algorithm and size; key material is
  never printed
- post-quantum algorithms already in use, such as ML-KEM and ML-DSA

It recognises Go, Python, Java, JavaScript, C/OpenSSL, C#, Rust, Ruby, PHP and
common server configs.

It also reads infrastructure as code (Terraform, CloudFormation, Bicep, ARM
templates, Kubernetes manifests and Helm values), so problems are caught before
they deploy and without cloud credentials:

- key types: KMS key specs, Key Vault key types, Cloud KMS algorithms,
  `tls_private_key`, cert-manager `privateKey.algorithm`, short `rsa_bits`
- TLS policies that allow TLS 1.0/1.1: AWS load balancer policies, CloudFront
  minimum protocol, Azure and Google Cloud minimum TLS settings, Application
  Gateway policies, ingress `ssl-protocols`
- post-quantum load balancer policies (names containing `PQ`)
- settings that allow unencrypted connections: storage without HTTPS-only,
  Redis non-TLS ports, Cloud SQL without required SSL, CloudFront `allow-all`
- `enable_key_rotation = false`
- private keys inside Kubernetes Secrets (base64), redacted in the report

It is pattern matching, not program analysis: expect some false alarms, and
dependencies are not inspected. Findings become a prioritised action list,
with private keys, plaintext settings and already-broken algorithms first.

## Options

| Flag | Meaning |
|---|---|
| `-json` | Print the report as JSON |
| `-md` | Print a client-facing Markdown report |
| `-html` | Print a standalone HTML report |
| `-pdf` | Write the report as a PDF to this file |
| `-strict` | Exit with status 3 if anything is not post-quantum ready. With `-code`: anything quantum-vulnerable or broken. With `-cloud`: any problem, any quantum-vulnerable asset with a warning, or any probed endpoint without post-quantum key exchange. For CI. |
| `-ports` | `common` or a comma-separated list |
| `-net` | `auto` or addresses and CIDR ranges |
| `-code` | Treat arguments as files and folders to scan |
| `-cloud` | `aws`, `azure` or `gcp`: inventory that cloud account |
| `-regions` | With `-cloud aws`: a list of regions, or `all` |
| `-probe` | With `-cloud`: also test the endpoints and instances found |
| `-full` | Print the full report instead of the one-page summary |
| `-v` | Show each step as it runs, on stderr |
| `-version` | Print the version and exit |
| `-timeout` | Per-connection timeout, default `8s` |
| `-allow-private` | Allow domain scans to reach private addresses |
| `-serve` | Run the web UI on this address |

Exit status: 0 success, 1 scan error, 2 bad usage, 3 `-strict` check failed.

## Web UI

```
./pqscan -serve :8080
```

Open http://localhost:8080, or link straight to a result with
`http://localhost:8080/?domain=example.com`. The web UI only runs domain
scans: it never scans private addresses, extra ports or networks, limits each
client to one scan every five seconds, and runs at most eight scans at once.

## What it does not check

- Ports beyond the listed ones; it is not a full port scanner like nmap
- Service versions and known vulnerabilities (CVEs), exploits, or passwords
- Website security beyond response headers and cookie flags: authentication,
  application flaws, and anything requiring a crawl
- Full DKIM selector enumeration (selectors have no discovery mechanism) and
  DNSSEC chain validation (pqscan only notes whether a DS record exists)
- SPF/DKIM/DMARC alignment testing against real mail, MTA-STS enforcement
  checks, certificate revocation
- HTTP/3 (QUIC), or TLS inside MySQL, PostgreSQL and RDP
- Cryptography inside dependencies or compiled programs (code scan)
- Cloud services beyond the ones listed under Cloud scan, such as API
  gateways, RDS TLS settings or IoT; cloud configuration drift between IaC and
  what is deployed
- Several cloud accounts in one run: scan each AWS account, Azure subscription
  or Google Cloud project separately
- Secret values in cloud secret stores (Secrets Manager, Key Vault secrets,
  Secret Manager): pqscan deliberately never reads them

## Files

| File | Contents |
|---|---|
| `main.go` | Command line, report printing, web handler |
| `scan.go` | Domain scan and TLS probing |
| `ports.go` | Extra ports, STARTTLS dialects, SSH |
| `netscan.go` | Network scan |
| `codescan.go` | File and code scan |
| `iac.go` | Infrastructure-as-code rules for the code scan |
| `cloud.go` | Cloud scan: CLI runner, assessments, probing, reports |
| `cloud_aws.go`, `cloud_azure.go`, `cloud_gcp.go` | Provider inventories |
| `domaincheck.go` | SPF, DMARC, DKIM, MTA-STS, DANE, DNSSEC, CAA |
| `dns.go` | Minimal DNS client for CAA, TLSA and DS records |
| `webcheck.go` | HTTP hardening headers, HTTPS redirect, cookies |
| `pdf.go` | HTML pages for every report, printing to PDF with a browser |
| `pdfwriter.go` | Built-in PDF layout when no browser is installed |
| `docs/summary.svg`, `docs/screenshot.py` | README screenshot and the script that draws it from real output |
| `summary.go` | The default one-page summary for every scan type |
| `verbose.go` | `-v` progress log, detailed action and handshake printing |
| `recommend.go` | RSA exposure, risk rating and prioritised actions |
| `render.go` | Markdown and standalone HTML reports |
| `index.html` | Web UI, embedded in the binary |
