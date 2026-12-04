package configengine

// CREDENTIAL DIGEST AND THE MIHOMO YAML RENDERER.
//
// The digest is the ONE definition in the system, and it is frozen:
//
//	SHA256(uuid + "\n" + password)      lowercase hex
//
// `cm_cred_digest_of` implements it in Shell, and every caller
// (cm_old_cred_digest, cm_planned_cred_digest, the worker's ledger intents) goes
// through that one function on purpose: a caller that concatenated the two values
// itself would invent a second definition, and a journal written with one would be
// unverifiable by the other. Reproducing it here means reproducing the separator
// exactly — a trailing newline would change every digest in the system.
//
// The YAML renderer reproduces cm_render_client_mihomo_yaml, which is the single
// Mihomo template in the repository. Byte parity is achievable and already pinned on
// the Shell side (tests/e3/test-m4-renderer.sh), so this is the one product where a
// byte-for-byte comparison is unambiguous: there is exactly one target form, and it
// is a literal in the Shell source.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// CredentialDigest computes SHA256(uuid + "\n" + password), lowercase hex.
//
// Empty inputs are refused rather than hashed: the Shell's cm_cred_digest_of returns
// rc!=0 when either value is empty, and a digest of two empty strings would look like a
// valid digest of a credential that does not exist.
func CredentialDigest(uuid, password string) (string, error) {
	if uuid == "" || password == "" {
		return "", errors.New("configengine: credential digest needs a non-empty uuid and password")
	}
	h := sha256.New()
	h.Write([]byte(uuid))
	h.Write([]byte("\n"))
	h.Write([]byte(password))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// StateFileValues are the values the Mihomo renderer reads from /root/sbox/config.
//
// The Shell reads them with `grep -o "KEY='[^']*'"` and `cut -d= -f2`, i.e. a literal
// single-quoted value on its own line. That is a deliberately simple format: the file
// is written once by the installer and never regenerated, so a parser is not needed and
// a parser would be a second definition of the format.
type StateFileValues struct {
	ServerIP      string
	PublicKey     string
	Hysteria2Name string
	Hopping       string // "TRUE" enables the ports/hop-interval form
	HoppingStart  string
	HoppingEnd    string
}

// MihomoInput is everything the YAML needs. It exists so a caller cannot accidentally
// pass the server document where the state values belong: the two files are different
// sources and mixing them would produce a plausible but wrong config.
type MihomoInput struct {
	// Credentials is the exporting client's pair.
	Credentials Credentials
	// RealityPort, RealityServerName and ShortID come from the server document.
	RealityPort       string
	RealityServerName string
	ShortID           string
	// Hysteria2Port comes from the server document.
	Hysteria2Port string
	// State carries the four values that live in /root/sbox/config.
	State StateFileValues
}

// ErrMihomoRefused means the renderer refused to produce output. Like the Shell's, the
// failure carries no message the caller shows: the caller owns the wording.
var ErrMihomoRefused = errors.New("configengine: mihomo render refused")

// RenderMihomo reproduces cm_render_client_mihomo_yaml.
//
// GLOBAL GATE. The Shell refuses to render when ANY inconsistency exists anywhere in
// the shared document, not only in the requested client's own gap — because the
// document is the single source of truth for every export, and exporting from an
// inconsistent one would hand out a config whose peer half disagrees. The same gate is
// applied here, and for the same reason, before a single byte is produced.
//
// ZERO OUTPUT ON REFUSAL. A refusal returns no bytes at all, never a partial document.
// The Shell's renderer is silent on failure (rc only) and the tests assert zero stdout;
// a partial YAML would be worse than none, because it would be written to a file.
func RenderMihomo(doc *Value, name string, input MihomoInput) ([]byte, error) {
	if code, ok := ValidateClientName(name); !ok {
		return nil, fmt.Errorf("%w: %s", ErrMihomoRefused, code)
	}
	// The caller-supplied credential must be the one the document actually holds.
	// Without this check a stale pair could be rendered against a live document, and
	// the two would disagree with no signal.
	live, err := GetCredentials(doc, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMihomoRefused, err)
	}
	if live.UUID != input.Credentials.UUID || live.Password != input.Credentials.Password {
		return nil, fmt.Errorf("%w: the supplied credential does not match the document", ErrMihomoRefused)
	}
	if ok, problems, err := Consistent(doc); err != nil {
		return nil, fmt.Errorf("%w: the audit did not complete: %v", ErrMihomoRefused, err)
	} else if !ok {
		return nil, fmt.Errorf("%w: the configuration is inconsistent (%s)", ErrMihomoRefused, summarize(problems))
	}
	// The five document-derived values must be present. The Shell lets jq print `null`
	// into the YAML for an absent one, which produces a config that fails to load; a
	// refusal is the honest answer, and the divergence is recorded rather than silently
	// reproduced.
	if input.RealityPort == "" || input.RealityServerName == "" || input.ShortID == "" ||
		input.Hysteria2Port == "" {
		return nil, fmt.Errorf("%w: the server document is missing a required field", ErrMihomoRefused)
	}
	if input.State.ServerIP == "" || input.State.PublicKey == "" || input.State.Hysteria2Name == "" {
		return nil, fmt.Errorf("%w: the state file is missing a required value", ErrMihomoRefused)
	}

	portLine := "    port: " + input.Hysteria2Port
	if input.State.Hopping == "TRUE" && isDigits(input.State.HoppingStart) && isDigits(input.State.HoppingEnd) {
		// The Shell interpolates the range as start-end and adds a 30 s hop interval.
		portLine = "    port: " + input.Hysteria2Port + "\n" +
			"    ports: " + input.State.HoppingStart + "-" + input.State.HoppingEnd + "\n" +
			"    hop-interval: 30"
	}

	return []byte(fmt.Sprintf(mihomoTemplate,
		input.State.ServerIP,       // Reality server
		input.RealityPort,          // Reality port
		input.Credentials.UUID,     // Reality uuid
		input.RealityServerName,    // Reality servername
		input.State.PublicKey,      // Reality public-key
		input.ShortID,              // Reality short-id
		input.State.ServerIP,       // Hysteria2 server
		portLine,                   // Hysteria2 port block
		input.Credentials.Password, // Hysteria2 password
		input.State.Hysteria2Name,  // Hysteria2 sni
	)), nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// mihomoTemplate is the literal from lib/client-management.sh::cm_render_client_mihomo_yaml
// (lines 582-677). It is reproduced verbatim, including the two blank lines before
// `rules:` and the trailing newline, because the Shell tests pin those bytes.
//
// Every interpolated value rides a %s ARGUMENT, exactly as the Shell passes each one as
// a printf argument rather than into the format. A credential containing '%' or '\' is
// therefore data in both implementations.
const mihomoTemplate = `mixed-port: 7897
allow-lan: true
bind-address: "*"
mode: rule
log-level: info
unified-delay: true
ipv6: true
profile:
  store-selected: true
  store-fake-ip: true
dns:
  enable: true
  listen: "0.0.0.0:53"
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - 223.5.5.5
    - 8.8.8.8
  nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query
  fallback:
    - https://1.0.0.1/dns-query
    - tls://dns.google
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 240.0.0.0/4

tun:
  enable: true
  stack: mixed
  device: Mihomo
  mtu: 1420
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true
  dns-hijack:
    - any:53
    - tcp://any:53

proxies:
  - name: Reality
    type: vless
    server: %s
    port: %s
    uuid: %s
    network: tcp
    udp: true
    tls: true
    flow: xtls-rprx-vision
    servername: %s
    client-fingerprint: chrome
    reality-opts:
      public-key: %s
      short-id: %s

  - name: Hysteria2
    type: hysteria2
    server: %s
%s
    password: %s
    sni: %s
    skip-cert-verify: true
    alpn:
      - h3

proxy-groups:
  - name: 节点选择
    type: select
    default-selected: 自动选择
    proxies:
      - Reality
      - Hysteria2
      - 自动选择
      - DIRECT

  - name: 自动选择
    type: fallback
    proxies:
      - Reality
      - Hysteria2
    url: "https://www.gstatic.com/generate_204"
    interval: 60
    timeout: 5000
    lazy: false
    expected-status: "204"


rules:
  - GEOIP,LAN,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,节点选择

`
