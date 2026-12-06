// Package registry is the Go port of monitor-v2/web/remote_registry.py (the
// closed probe-registry authority) plus the sbox-cm/p6_provision.py device
// lifecycle that publishes that authority.
//
// Two planes live here, exactly as in the oracle:
//
//   - the READ authority: config “remote-probes.json“ plus per-identity key
//     files under “remote-probes.d/“. An absent config is the normal DARK
//     state (not_configured); a malformed config degrades the whole plane; a
//     malformed/weak KEY degrades only that identity. Nothing here raises into
//     the caller -- the worst outcome is a degraded registry that authenticates
//     nobody.
//   - the WRITE lifecycle: a root-only desired-state ledger
//     (“devices.json“), atomic registry publication under an exclusive lock,
//     and a live proof (an intentionally invalid signed ingest request). The
//     ledger is the idempotency/revocation tombstone store; operations never
//     touch the Remote Probes SQLite store or proxy credentials.
//
// The registry filesystem contract is frozen:
//
//	config   regular, root:sboxweb 0640
//	key dir  real dir, root:sboxweb 0750
//	keys     regular, no-follow, root:sboxweb 0640
//
// On non-POSIX hosts the oracle's shape checks still run and the POSIX
// authority bits are skipped; the write lifecycle additionally refuses to run
// as a production provisioning worker there, mirroring the oracle's
// E_P6_AUTHORITY gate. A fixture constructor (tests only) is provided for the
// read plane on every host.
package registry

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Frozen registry paths and bounds.
const (
	DefaultConfigPath = "/etc/singbox-monitor/remote-probes.json"
	DefaultKeyDir     = "/etc/singbox-monitor/remote-probes.d"

	MaxProbes       = 64
	MaxLabelChars   = 64
	MaxKeyFileChars = 128
	maxConfigBytes  = 256 * 1024
	maxKeyReadBytes = 4097
	secretHexChars  = 64
)

// Closed registry health.
const (
	StateNotConfigured = "not_configured"
	StateReady         = "ready"
	StateDegraded      = "degraded"

	SubcodeConfigInvalid = "remote_config_invalid"
)

// ErrRegistry is the sanitized whole-plane registry failure.
var ErrRegistry = errors.New("registry unavailable")

// ErrRegistryBusy is returned when the managed publication lock cannot be
// acquired inside the fence budget.
var ErrRegistryBusy = errors.New("registry busy")

// DummyKey is the fixed non-secret HMAC key unknown identities still use, so
// authentication timing has no identity-enumeration oracle. (The same value
// wire.DummyKey carries; exported here for direct registry consumers.)
var DummyKey = func() [32]byte {
	return sha256Bytes([]byte("p6-v1 remote-probe dummy identity key"))
}()

var (
	probeIDRE = regexp.MustCompile(`^` + probeIDPattern + `$`)
	keyFileRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	labelRE   = regexp.MustCompile(`^[ -~]{1,64}$`)
)

const (
	probeIDPattern = `[a-z0-9-]{1,64}`
	runPattern     = `[0-9a-f]{32}`
)

// Entry is one closed registry row. Labels are operator assertions, never
// facts, and no IP/ASN inference exists anywhere in this package.
type Entry struct {
	ProbeID   string
	Enabled   bool
	SiteLabel string
	PathLabel string
	KeyFile   string
	Key       []byte
}

// Registry is the closed probe registry (config + per-identity key material).
type Registry struct {
	configPath string
	keyDir     string

	// authorityOverride, when set, replaces the frozen POSIX gate. Only the
	// fixture constructor sets it (tests / non-production harnesses).
	authorityOverride authorityFunc

	lifecycleMu sync.Mutex
	mu          sync.RWMutex
	entries     map[string]*Entry
	problems    map[string]string
	state       string
	subcode     string
}

// NewRegistry builds and loads a registry. Loading never fails outward: an
// absent config is not_configured and anything malformed is degraded.
func NewRegistry(configPath, keyDir string) *Registry {
	registry := &Registry{configPath: configPath, keyDir: keyDir}
	registry.Load()
	return registry
}

// NewFixtureRegistry is the test-only loader that skips the POSIX
// owner/group/mode gate while keeping every shape, grammar and object-identity
// check. Production code uses NewRegistry.
func NewFixtureRegistry(configPath, keyDir string) *Registry {
	registry := &Registry{
		configPath:        configPath,
		keyDir:            keyDir,
		authorityOverride: func(os.FileInfo, os.FileMode) error { return nil },
	}
	registry.Load()
	return registry
}

// authorityFn is the gate this registry enforces.
func (r *Registry) authorityFn() authorityFunc {
	if r.authorityOverride != nil {
		return r.authorityOverride
	}
	return authorityCheck
}

// ConfigPath is the frozen config path for this registry.
func (r *Registry) ConfigPath() string { return r.configPath }

// KeyDir is the frozen per-identity key directory for this registry.
func (r *Registry) KeyDir() string { return r.keyDir }

// Configured reports whether the operator has configured the remote plane at
// all (the DARK default). An enrollment can bring a running DARK plane online
// without a restart, so this is a filesystem question, not a cached state.
func (r *Registry) Configured() bool {
	if r == nil {
		return false
	}
	_, err := os.Lstat(r.configPath)
	return err == nil
}

// Live reloads and fences authentication THROUGH the evidence commit.
//
// When the managed publication anchor (config + ".lock") exists, an exclusive
// flock held by the root writer drains previously authenticated ingest; this
// method takes the shared lock, reloads the published registry, and only then
// runs fn. On a non-POSIX host a managed registry cannot be fenced, which is a
// closed registry failure for the caller.
func (r *Registry) Live(fn func() error) error {
	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()
	lockPath := r.configPath + ".lock"
	if pathExists(lockPath) {
		if !posixHost {
			return ErrRegistry
		}
		file, _, err := openRegular(lockPath, 0o640, r.authorityFn())
		if err != nil {
			return ErrRegistry
		}
		if err := flockFile(file, false, registryLockBudget); err != nil {
			_ = file.Close()
			return ErrRegistryBusy
		}
		defer func() { _ = file.Close() }()
	}
	r.Load()
	return fn()
}

// Load reloads config + keys, fail-closed per identity. It never returns an
// error: the worst outcome is a degraded registry that authenticates nobody.
func (r *Registry) Load() {
	entries := map[string]*Entry{}
	problems := map[string]string{}
	state := StateNotConfigured
	subcode := ""

	if pathExists(r.configPath) {
		configEntries, perIdentity, err := r.loadConfig()
		if err != nil {
			state = StateDegraded
			subcode = SubcodeConfigInvalid
		} else {
			entries = configEntries
			problems = perIdentity
			if len(entries) > 0 && len(perIdentity) == 0 {
				state = StateReady
			} else {
				state = StateDegraded
				subcode = SubcodeConfigInvalid
			}
		}
	}
	r.mu.Lock()
	r.entries = entries
	r.problems = problems
	r.state = state
	r.subcode = subcode
	r.mu.Unlock()
}

// Lookup returns the entry for probeID, or nil when unknown.
func (r *Registry) Lookup(probeID string) *Entry {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.entries[probeID]
}

// Health returns the closed (state, subcode) pair for the remote status plane.
func (r *Registry) Health() (string, string) {
	if r == nil {
		return StateNotConfigured, ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	switch r.state {
	case StateReady:
		return StateReady, ""
	case StateDegraded:
		if r.subcode != "" {
			return StateDegraded, r.subcode
		}
		return StateDegraded, SubcodeConfigInvalid
	default:
		return StateNotConfigured, ""
	}
}

// Entries returns the current closed registry rows (sorted by probe id).
func (r *Registry) Entries() []*Entry {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.entries))
	for probeID := range r.entries {
		ids = append(ids, probeID)
	}
	sort.Strings(ids)
	rows := make([]*Entry, 0, len(ids))
	for _, probeID := range ids {
		rows = append(rows, r.entries[probeID])
	}
	return rows
}

// IdentityProblems returns the closed probe_id -> sanitized reason mapping for
// identities whose key material could not be used.
func (r *Registry) IdentityProblems() map[string]string {
	if r == nil {
		return map[string]string{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	problems := make(map[string]string, len(r.problems))
	for probeID, reason := range r.problems {
		problems[probeID] = reason
	}
	return problems
}

// -- config loading ----------------------------------------------------------

func (r *Registry) loadConfig() (map[string]*Entry, map[string]string, error) {
	file, _, err := openRegular(r.configPath, 0o640, r.authorityFn())
	if err != nil {
		return nil, nil, err
	}
	raw, err := readBounded(file, maxConfigBytes+1)
	_ = file.Close()
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > maxConfigBytes {
		return nil, nil, ErrRegistry
	}
	value, err := decodeJSON(raw)
	if err != nil {
		return nil, nil, ErrRegistry
	}
	config, ok := value.(map[string]any)
	if !ok || !sameKeys(config, []string{"v", "probes"}) {
		return nil, nil, ErrRegistry
	}
	if !numberIsInt(config["v"], 1) {
		return nil, nil, ErrRegistry
	}
	probes, ok := config["probes"].([]any)
	if !ok || len(probes) > MaxProbes {
		return nil, nil, ErrRegistry
	}
	entries := map[string]*Entry{}
	problems := map[string]string{}
	seen := map[string]struct{}{}
	for _, rawProbe := range probes {
		item, ok := rawProbe.(map[string]any)
		if !ok || !sameKeys(item, []string{"probe_id", "enabled", "site_label", "path_label", "key_file"}) {
			return nil, nil, ErrRegistry
		}
		probeID, ok := item["probe_id"].(string)
		if !ok || !probeIDRE.MatchString(probeID) {
			return nil, nil, ErrRegistry
		}
		if _, duplicate := seen[probeID]; duplicate {
			return nil, nil, ErrRegistry
		}
		seen[probeID] = struct{}{}
		enabled, ok := item["enabled"].(bool)
		if !ok {
			return nil, nil, ErrRegistry
		}
		labels := make([]string, 0, 2)
		for _, key := range []string{"site_label", "path_label"} {
			label, ok := item[key].(string)
			if !ok || !labelRE.MatchString(label) {
				return nil, nil, ErrRegistry
			}
			labels = append(labels, label)
		}
		keyFile, ok := item["key_file"].(string)
		if !ok || !keyFileRE.MatchString(keyFile) || keyFile == "." || keyFile == ".." {
			return nil, nil, ErrRegistry
		}
		key, problem := r.loadKey(keyFile)
		if key == nil {
			problems[probeID] = problem
			continue
		}
		entries[probeID] = &Entry{
			ProbeID:   probeID,
			Enabled:   enabled,
			SiteLabel: labels[0],
			PathLabel: labels[1],
			KeyFile:   keyFile,
			Key:       key,
		}
	}
	return entries, problems, nil
}

func (r *Registry) loadKey(keyFile string) ([]byte, string) {
	file, _, err := openKeyInDir(r.keyDir, keyFile, 0o640, r.authorityFn())
	if err != nil {
		return nil, SubcodeConfigInvalid
	}
	raw, err := readBounded(file, maxKeyReadBytes)
	_ = file.Close()
	if err != nil {
		return nil, SubcodeConfigInvalid
	}
	key := ParseSecretKey(raw)
	if key == nil {
		return nil, SubcodeConfigInvalid
	}
	return key, ""
}

// ParseSecretKey maps key-file bytes to the exact 32-byte key, or nil when the
// material is unusable: exactly 64 LOWERCASE hex characters with optional
// surrounding ASCII whitespace; uppercase, short, long, non-hex and binary are
// all weak/malformed and refused.
func ParseSecretKey(raw []byte) []byte {
	if len(raw) > 4096 {
		return nil
	}
	for _, value := range raw {
		if value > 0x7f {
			return nil
		}
	}
	text := strings.Trim(string(raw), " \t\r\n")
	if len(text) != secretHexChars {
		return nil
	}
	for index := 0; index < len(text); index++ {
		if !strings.ContainsRune("0123456789abcdef", rune(text[index])) {
			return nil
		}
	}
	key, err := hex.DecodeString(text)
	if err != nil || len(key) != 32 {
		return nil
	}
	return key
}

// -- generic JSON helpers ----------------------------------------------------

func decodeJSON(raw []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func sameKeys(object map[string]any, expected []string) bool {
	if len(object) != len(expected) {
		return false
	}
	for _, key := range expected {
		if _, ok := object[key]; !ok {
			return false
		}
	}
	return true
}

func numberIsInt(value any, expected int64) bool {
	number, ok := value.(json.Number)
	if !ok {
		return false
	}
	text := number.String()
	if strings.ContainsAny(text, ".eE") {
		return false
	}
	parsed, err := number.Int64()
	if err != nil {
		return false
	}
	return parsed == expected
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func lexists(path string) bool { return pathExists(path) }
