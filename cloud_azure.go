package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

func azArgs(args ...string) []string {
	return append(append([]string(nil), args...), "-o", "json", "--only-show-errors")
}

func scanAzure(ctx context.Context, c *cloudCollector, rep *CloudReport) error {
	var acct struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		User struct {
			Name string `json:"name"`
		} `json:"user"`
	}
	if err := c.must(ctx, &acct, "az", azArgs("account", "show")...); err != nil {
		return fmt.Errorf("azure: cannot read the current subscription (%v). Sign in with az login and choose one with az account set", err)
	}
	rep.Account = acct.Name + " (" + acct.ID + ")"
	rep.Identity = acct.User.Name
	parallel(
		func() { azKeyVaults(ctx, c) },
		func() { azStorage(ctx, c) },
		func() { azSQL(ctx, c) },
		func() { azRedis(ctx, c) },
		func() { azAppGateways(ctx, c) },
		func() { azSSHKeys(ctx, c) },
		func() { azVMs(ctx, c) },
	)
	return nil
}

// azKeyUsage is "encrypt" if the key may encrypt or wrap, else "sign".
func azKeyUsage(ops []string) string {
	for _, op := range ops {
		switch strings.ToLower(op) {
		case "encrypt", "decrypt", "wrapkey", "unwrapkey":
			return "encrypt"
		}
	}
	return "sign"
}

func azKeyVaults(ctx context.Context, c *cloudCollector) {
	var vaults []struct {
		Name       string `json:"name"`
		Location   string `json:"location"`
		Properties *struct {
			VaultURI string `json:"vaultUri"`
		} `json:"properties"`
	}
	if !c.call(ctx, "keyvault list", &vaults, "az", azArgs("keyvault", "list")...) {
		return
	}
	var wg sync.WaitGroup
	for _, v := range vaults {
		host := v.Name + ".vault.azure.net"
		if v.Properties != nil {
			if u, err := url.Parse(v.Properties.VaultURI); err == nil && u.Host != "" {
				host = u.Host
			}
		}
		c.endpoint(host, 443, "Key Vault "+v.Name)

		var keys []struct {
			Name    string `json:"name"`
			Managed *bool  `json:"managed"`
		}
		if c.call(ctx, "keyvault key list ("+v.Name+")", &keys, "az", azArgs("keyvault", "key", "list", "--vault-name", v.Name)...) {
			for _, k := range keys {
				if k.Managed != nil && *k.Managed {
					continue // the key behind a certificate; reported with the certificate
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					var ks struct {
						Key struct {
							Kty    string   `json:"kty"`
							N      string   `json:"n"`
							Crv    string   `json:"crv"`
							KeyOps []string `json:"keyOps"`
							Ops2   []string `json:"key_ops"`
						} `json:"key"`
					}
					if !c.call(ctx, "keyvault key show "+v.Name+"/"+k.Name, &ks, "az",
						azArgs("keyvault", "key", "show", "--vault-name", v.Name, "--name", k.Name)...) {
						return
					}
					kt := ks.Key
					a := CloudAsset{Service: "Key Vault", Kind: "key", Name: v.Name + "/" + k.Name, Region: v.Location}
					family, bits := "unknown", 0
					switch strings.ToUpper(strings.TrimSuffix(strings.ToUpper(kt.Kty), "-HSM")) {
					case "RSA":
						family, bits = "rsa", modulusBits(kt.N)
						a.Algorithm = fmt.Sprintf("%s %d", kt.Kty, bits)
					case "EC":
						family = "ec"
						a.Algorithm = strings.TrimSpace(kt.Kty + " " + kt.Crv)
					case "OCT":
						family = "symmetric"
						a.Algorithm = kt.Kty
					default:
						a.Algorithm = kt.Kty
					}
					assessKey(&a, family, bits, azKeyUsage(append(kt.KeyOps, kt.Ops2...)), "")
					c.add(a)
				}()
			}
		}

		var certs []struct {
			Name string `json:"name"`
		}
		if c.call(ctx, "keyvault certificate list ("+v.Name+")", &certs, "az", azArgs("keyvault", "certificate", "list", "--vault-name", v.Name)...) {
			for _, ct := range certs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					var cs struct {
						Cer    string `json:"cer"`
						Policy struct {
							KeyProperties struct {
								KeyType string `json:"keyType"`
								KeySize int    `json:"keySize"`
							} `json:"keyProperties"`
						} `json:"policy"`
						Attributes struct {
							Expires json.RawMessage `json:"expires"`
						} `json:"attributes"`
					}
					if !c.call(ctx, "keyvault certificate show "+v.Name+"/"+ct.Name, &cs, "az",
						azArgs("keyvault", "certificate", "show", "--vault-name", v.Name, "--name", ct.Name)...) {
						return
					}
					a := CloudAsset{Service: "Key Vault", Kind: "certificate", Name: v.Name + "/" + ct.Name, Region: v.Location}
					der, _ := decodeB64(cs.Cer)
					if family, bits, desc, notAfter, ok := certKey(der); ok {
						a.Algorithm = desc
						assessCert(&a, family, bits, notAfter, c.now)
					} else {
						kp := cs.Policy.KeyProperties
						family := strings.ToLower(strings.TrimSuffix(strings.ToUpper(kp.KeyType), "-HSM"))
						a.Algorithm = strings.TrimSpace(fmt.Sprintf("%s %d", kp.KeyType, kp.KeySize))
						assessCert(&a, family, kp.KeySize, parseCloudTime(cs.Attributes.Expires), c.now)
					}
					c.add(a)
				}()
			}
		}
	}
	wg.Wait()
}

func azStorage(ctx context.Context, c *cloudCollector) {
	var accts []struct {
		Name              string `json:"name"`
		Location          string `json:"location"`
		MinimumTLSVersion string `json:"minimumTlsVersion"`
		HTTPSOnly         *bool  `json:"enableHttpsTrafficOnly"`
		PrimaryEndpoints  struct {
			Blob string `json:"blob"`
		} `json:"primaryEndpoints"`
	}
	if !c.call(ctx, "storage account list", &accts, "az", azArgs("storage", "account", "list")...) {
		return
	}
	for _, s := range accts {
		a := CloudAsset{Service: "Storage", Kind: "storage account", Name: s.Name, Region: s.Location}
		// Accounts created before November 2023 default to TLS 1.0 when unset.
		assessMinTLS(&a, s.MinimumTLSVersion, "1.0")
		if s.HTTPSOnly != nil && !*s.HTTPSOnly {
			assessPlaintext(&a, "Accepts unencrypted HTTP requests (secure transfer is not required).")
		}
		if u, err := url.Parse(s.PrimaryEndpoints.Blob); err == nil && u.Host != "" {
			pqDecidedByProvider(&a, "Azure")
			c.endpoint(u.Host, 443, "Storage "+s.Name)
		}
		c.add(a)
	}
}

func azSQL(ctx context.Context, c *cloudCollector) {
	var servers []struct {
		Name       string `json:"name"`
		Location   string `json:"location"`
		MinimalTLS string `json:"minimalTlsVersion"`
	}
	if !c.call(ctx, "sql server list", &servers, "az", azArgs("sql", "server", "list")...) {
		return
	}
	for _, s := range servers {
		a := CloudAsset{Service: "Azure SQL", Kind: "server", Name: s.Name, Region: s.Location}
		// "None" or unset means no minimum: TLS 1.0 is accepted.
		assessMinTLS(&a, s.MinimalTLS, "1.0")
		c.add(a)
	}
}

func azRedis(ctx context.Context, c *cloudCollector) {
	var caches []struct {
		Name       string `json:"name"`
		Location   string `json:"location"`
		HostName   string `json:"hostName"`
		SSLPort    int    `json:"sslPort"`
		NonSSLPort bool   `json:"enableNonSslPort"`
		MinTLS     string `json:"minimumTlsVersion"`
	}
	if !c.call(ctx, "redis list", &caches, "az", azArgs("redis", "list")...) {
		return
	}
	for _, r := range caches {
		a := CloudAsset{Service: "Redis", Kind: "cache", Name: r.Name, Region: r.Location}
		assessMinTLS(&a, r.MinTLS, "")
		if r.NonSSLPort {
			assessPlaintext(&a, "The non-TLS port 6379 is enabled, so clients can connect without encryption.")
		}
		if r.SSLPort == 0 {
			r.SSLPort = 6380
		}
		c.endpoint(r.HostName, r.SSLPort, "Redis "+r.Name)
		c.add(a)
	}
}

var oldAppGwPolicy = regexp.MustCompile(`^AppGwSslPolicy(?:20150501|20170401)$`)

func azAppGateways(ctx context.Context, c *cloudCollector) {
	var gws []struct {
		Name      string `json:"name"`
		Location  string `json:"location"`
		SSLPolicy *struct {
			PolicyType         string `json:"policyType"`
			PolicyName         string `json:"policyName"`
			MinProtocolVersion string `json:"minProtocolVersion"`
		} `json:"sslPolicy"`
	}
	if !c.call(ctx, "network application-gateway list", &gws, "az", azArgs("network", "application-gateway", "list")...) {
		return
	}
	for _, g := range gws {
		a := CloudAsset{Service: "App Gateway", Kind: "TLS policy", Name: g.Name, Region: g.Location}
		p := g.SSLPolicy
		switch {
		case p == nil || (p.PolicyName == "" && p.MinProtocolVersion == ""):
			a.Algorithm = "default policy"
			a.note(LevelWarn, "No TLS policy is set. Gateways on older API versions then use AppGwSslPolicy20150501, which allows TLS 1.0.")
			a.rec(PriorityMedium, "TLS", recMinTLS,
				"Some services still accept TLS 1.0 or 1.1. Post-quantum key exchange requires TLS 1.3, and the old versions are deprecated.",
				"Set the minimum TLS version to 1.2, and to 1.3 where all clients support it. On Application Gateway, select AppGwSslPolicy20220101S or a custom policy.")
		case p.PolicyName != "":
			a.Algorithm = p.PolicyName
			if oldAppGwPolicy.MatchString(p.PolicyName) {
				assessMinTLS(&a, "1.0", "")
			} else {
				a.note(LevelGood, "Predefined policy "+p.PolicyName+".")
			}
		default:
			assessMinTLS(&a, p.MinProtocolVersion, "")
		}
		pqDecidedByProvider(&a, "Application Gateway")
		c.add(a)
	}
}

func azSSHKeys(ctx context.Context, c *cloudCollector) {
	var keys []struct {
		Name      string `json:"name"`
		Location  string `json:"location"`
		PublicKey string `json:"publicKey"`
	}
	if !c.call(ctx, "sshkey list", &keys, "az", azArgs("sshkey", "list")...) {
		return
	}
	for _, k := range keys {
		kt := strings.Fields(k.PublicKey + " unknown")[0]
		a := CloudAsset{Service: "SSH keys", Kind: "SSH public key", Name: k.Name, Region: k.Location, Algorithm: kt}
		assessSSHKey(&a, kt)
		c.add(a)
	}
}

func azVMs(ctx context.Context, c *cloudCollector) {
	var vms []struct {
		VirtualMachine struct {
			Network struct {
				PrivateIPAddresses []string `json:"privateIpAddresses"`
			} `json:"network"`
		} `json:"virtualMachine"`
	}
	if !c.call(ctx, "vm list-ip-addresses", &vms, "az", azArgs("vm", "list-ip-addresses")...) {
		return
	}
	for _, v := range vms {
		for _, ip := range v.VirtualMachine.Network.PrivateIPAddresses {
			c.host(ip)
		}
	}
}
