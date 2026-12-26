package registry

// The root-only P6B2 device lifecycle worker: a durable desired-state ledger
// precedes registry publication, retried operations reconcile the same identity
// and key, revoked slots remain tombstones, and no operation changes the Remote
// Probes SQLite store or proxy credentials.
//
// This is a faithful port of sbox-cm/p6_provision.py. The production
// constructor refuses a non-POSIX host or a non-root process with
// E_P6_AUTHORITY exactly like the oracle. A fixture construction (tests only)
// relaxes that POSIX-root gate so the same state machine can be exercised on
// any host; the state transitions, publication checks, capacity gates and
// closed error codes are identical in both modes.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/wire"
)

// Frozen lifecycle bounds.
const (
	DefaultMaxRecords       = 4096
	DefaultMaxIdentities    = 64
	DefaultMaxConfirmations = 64
	MaxStateBytes           = 4 * 1024 * 1024
)

// Closed provision error codes (never exception text).
const (
	ErrSchema              = "E_P6_SCHEMA"
	ErrAuthority           = "E_P6_AUTHORITY"
	ErrCapacity            = "E_P6_CAPACITY"
	ErrBinding             = "E_P6_BINDING"
	ErrBindingChanged      = "E_P6_BINDING_CHANGED"
	ErrState               = "E_P6_STATE"
	ErrRegistryCode        = "E_P6_REGISTRY"
	ErrRegistryChanged     = "E_P6_REGISTRY_CHANGED"
	ErrKeyChanged          = "E_P6_KEY_CHANGED"
	ErrIdempotencyConflict = "E_P6_IDEMPOTENCY_CONFLICT"
	ErrDeviceExists        = "E_P6_DEVICE_EXISTS"
	ErrIdentityCollision   = "E_P6_IDENTITY_COLLISION"
	ErrNotEnrolled         = "E_P6_NOT_ENROLLED"
	ErrRevoked             = "E_P6_REVOKED"
	ErrLiveUnconfirmed     = "E_P6_LIVE_UNCONFIRMED"
	ErrConfirmPending      = "E_P6_CONFIRM_PENDING"
	ErrBusy                = "E_P6_BUSY"
)

// ProvisionError carries one closed lifecycle code.
type ProvisionError struct {
	Code string
}

func (e *ProvisionError) Error() string { return e.Code }

func provisionError(code string) error { return &ProvisionError{Code: code} }

var (
	nameRE             = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	idempotencyRE      = regexp.MustCompile(`^[A-Za-z0-9._:-]{16,128}$`)
	hex32RE            = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex64RE            = regexp.MustCompile(`^[0-9a-f]{64}$`)
	provisionProbeRE   = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	provisionLabelRE   = regexp.MustCompile(`^[ -~]{1,64}$`)
	provisionKeyFileRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
)

// Record is one desired-state ledger row. VerifiedEpoch is nil while pending.
type Record struct {
	Name             string
	Device           string
	ClientGeneration string
	Enrollment       string
	ProbeID          string
	Secret           string
	SiteLabel        string
	PathLabel        string
	Desired          string
	Verified         string
	VerifiedEpoch    *int64
}

// Binding is the frozen server binding document.
type Binding struct {
	V                 int64
	ServerID          string
	IngestURL         string
	CertificateSHA256 string
}

// RegistryRow is one frozen registry config entry.
type RegistryRow struct {
	ProbeID   string
	Enabled   bool
	SiteLabel string
	PathLabel string
	KeyFile   string
}

// PublicRecord is the closed operator projection of one ledger row plus the
// server binding identity.
type PublicRecord struct {
	Name              string `json:"name"`
	Device            string `json:"device"`
	ProbeID           string `json:"probe_id"`
	Desired           string `json:"desired"`
	Verified          string `json:"verified"`
	VerifiedEpoch     *int64 `json:"verified_epoch"`
	SiteLabel         string `json:"site_label"`
	PathLabel         string `json:"path_label"`
	ServerID          string `json:"server_id"`
	CertificateSHA256 string `json:"certificate_sha256"`
	IngestURL         string `json:"ingest_url"`
}

// RevokeResult is the closed revoke projection.
type RevokeResult struct {
	Revoked bool `json:"revoked"`
	Count   int  `json:"count"`
}

// Listing is one bounded tombstone page.
type Listing struct {
	Devices    []PublicRecord `json:"devices"`
	NextCursor *string        `json:"next_cursor"`
}

// ExportMaterial is the fresh sensitive read for one live device of the
// current Client.
type ExportMaterial struct {
	Binding     Binding
	ProbeID     string
	Secret      string
	Certificate string
	SiteLabel   string
	PathLabel   string
}

// RevokeOptions selects the ledger rows to retire.
type RevokeOptions struct {
	Device     *string
	Generation *string
	ProbeID    *string
}

// Options configures a Provisioner. Zero values select the frozen defaults.
type Options struct {
	Port    int
	Fixture bool
	Proof   func(row *Record, active bool) bool
	Fault   func(phase string)
	Now     func() int64
	// Test-only bound overrides (0 selects the frozen constant).
	MaxRecords       int
	MaxIdentities    int
	MaxConfirmations int
}

// Provisioner is the desired-state ledger + registry publication worker.
type Provisioner struct {
	mu sync.Mutex

	stateDir   string
	configDir  string
	keyDir     string
	configPath string
	gatePath   string
	statePath  string

	port    int
	proof   func(row *Record, active bool) bool
	fault   func(phase string)
	fixture bool
	gid     int
	now     func() int64

	maxRecords       int
	maxIdentities    int
	maxConfirmations int
}

// NewProvisioner validates authority and prepares the frozen directories.
func NewProvisioner(stateDir, configDir string, opts Options) (*Provisioner, error) {
	absoluteState, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, provisionError(ErrAuthority)
	}
	absoluteConfig, err := filepath.Abs(configDir)
	if err != nil {
		return nil, provisionError(ErrAuthority)
	}
	worker := &Provisioner{
		stateDir:         absoluteState,
		configDir:        absoluteConfig,
		keyDir:           filepath.Join(absoluteConfig, "remote-probes.d"),
		configPath:       filepath.Join(absoluteConfig, "remote-probes.json"),
		gatePath:         filepath.Join(absoluteConfig, "remote-probes.json.lock"),
		statePath:        filepath.Join(absoluteState, "devices.json"),
		port:             opts.Port,
		fixture:          opts.Fixture,
		fault:            opts.Fault,
		now:              opts.Now,
		maxRecords:       opts.MaxRecords,
		maxIdentities:    opts.MaxIdentities,
		maxConfirmations: opts.MaxConfirmations,
	}
	if worker.fault == nil {
		worker.fault = func(string) {}
	}
	if worker.now == nil {
		worker.now = func() int64 { return time.Now().Unix() }
	}
	if worker.maxRecords <= 0 {
		worker.maxRecords = DefaultMaxRecords
	}
	if worker.maxIdentities <= 0 {
		worker.maxIdentities = DefaultMaxIdentities
	}
	if worker.maxConfirmations <= 0 {
		worker.maxConfirmations = DefaultMaxConfirmations
	}
	if opts.Proof == nil {
		port := opts.Port
		worker.proof = func(row *Record, active bool) bool {
			return LiveProof(port, row.ProbeID, row.Secret, active)
		}
	} else {
		worker.proof = opts.Proof
	}
	if !worker.fixture {
		if !posixHost || currentEUID() != 0 {
			return nil, provisionError(ErrAuthority)
		}
		gid, err := serviceGID()
		if err != nil {
			return nil, provisionError(ErrAuthority)
		}
		worker.gid = gid
		for _, path := range []string{worker.configDir, worker.stateDir} {
			if err := worker.validateAncestors(filepath.Dir(path)); err != nil {
				return nil, err
			}
		}
	}
	// An existing Monitor installation owns a root:root 0755 config directory;
	// preserve it rather than chmod/chown unrelated operator configuration.
	if worker.configDirLooksOwnedByMonitor() {
		// Nothing to create.
	} else if err := worker.ensureDirectory(worker.configDir, 0o750, worker.gid); err != nil {
		return nil, err
	}
	if err := worker.ensureDirectory(worker.stateDir, 0o700, 0); err != nil {
		return nil, err
	}
	return worker, nil
}

func (p *Provisioner) configDirLooksOwnedByMonitor() bool {
	if !lexists(p.configDir) {
		return false
	}
	info, err := os.Lstat(p.configDir)
	if err != nil || !info.IsDir() || !posixHost || p.fixture {
		return false
	}
	uid, gid, ok := fileOwner(info)
	return ok && uid == 0 && gid == 0 && info.Mode().Perm() == 0o755
}

func (p *Provisioner) validateAncestors(start string) error {
	path := start
	for {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() {
			return provisionError(ErrAuthority)
		}
		uid, _, ok := fileOwner(info)
		if !ok || uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return provisionError(ErrAuthority)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

func (p *Provisioner) ensureDirectory(path string, modeBits os.FileMode, gid int) error {
	if !lexists(path) {
		if err := os.Mkdir(path, modeBits); err != nil && !errors.Is(err, fs.ErrExist) {
			return provisionError(ErrAuthority)
		}
		if posixHost && !p.fixture {
			if err := setPathOwner(path, 0, gid); err != nil {
				return provisionError(ErrAuthority)
			}
			if err := setPathMode(path, modeBits); err != nil {
				return provisionError(ErrAuthority)
			}
		} else {
			_ = setPathMode(path, modeBits)
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil && posixHost && !p.fixture {
			return provisionError(ErrAuthority)
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return provisionError(ErrAuthority)
	}
	if posixHost && !p.fixture {
		uid, fileGID, ok := fileOwner(info)
		if !ok || uid != 0 || int(fileGID) != gid || info.Mode().Perm() != modeBits {
			return provisionError(ErrAuthority)
		}
	}
	return nil
}

// openChecked opens a no-follow regular file and verifies the frozen authority
// on the OPEN descriptor. Missing paths stay ordinary os errors (the oracle's
// FileNotFoundError); object/authority violations are closed E_P6_AUTHORITY.
func (p *Provisioner) openChecked(path string, modeBits os.FileMode, gid int) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, provisionError(ErrAuthority)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|noFollowFlag()|nonblockFlag(), 0)
	if err != nil {
		return nil, nil, provisionError(ErrAuthority)
	}
	info, statErr := file.Stat()
	after, afterErr := os.Lstat(path)
	valid := statErr == nil && afterErr == nil && os.SameFile(before, info) &&
		os.SameFile(after, info) && info.Mode().IsRegular()
	if valid && posixHost && !p.fixture {
		uid, fileGID, ownerOK := fileOwner(info)
		valid = ownerOK && uid == 0 && int(fileGID) == gid &&
			info.Mode().Perm() == modeBits && singleLink(info)
	}
	if !valid {
		_ = file.Close()
		return nil, nil, provisionError(ErrAuthority)
	}
	return file, info, nil
}

func (p *Provisioner) readFile(path string, modeBits os.FileMode, gid, limit int) ([]byte, error) {
	file, _, err := p.openChecked(path, modeBits, gid)
	if err != nil {
		return nil, err
	}
	raw, readErr := readBoundedExact(file, limit)
	_ = file.Close()
	if readErr != nil {
		if errors.Is(readErr, errCapacityClosed) {
			return nil, provisionError(ErrCapacity)
		}
		return nil, readErr
	}
	return raw, nil
}

func (p *Provisioner) writeFile(path string, raw []byte, modeBits os.FileMode, gid int) error {
	if lexists(path) {
		file, _, err := p.openChecked(path, modeBits, gid)
		if err != nil {
			return err
		}
		_ = file.Close()
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".p6-*")
	if err != nil {
		return provisionError(ErrAuthority)
	}
	temporaryPath := temporary.Name()
	cleanup := func() {
		_ = temporary.Close()
		if lexists(temporaryPath) {
			_ = os.Remove(temporaryPath)
		}
	}
	if posixHost && !p.fixture {
		if err := setFileOwner(temporary, 0, gid); err != nil {
			cleanup()
			return provisionError(ErrAuthority)
		}
	}
	if err := setFileMode(temporary, modeBits); err != nil {
		cleanup()
		return provisionError(ErrAuthority)
	}
	view := raw
	for len(view) > 0 {
		count, err := temporary.Write(view)
		if err != nil || count <= 0 {
			cleanup()
			return provisionError(ErrAuthority)
		}
		view = view[count:]
	}
	if err := syncFile(temporary); err != nil {
		cleanup()
		return provisionError(ErrAuthority)
	}
	if err := temporary.Close(); err != nil {
		cleanup()
		return provisionError(ErrAuthority)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		cleanup()
		return provisionError(ErrAuthority)
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil && posixHost && !p.fixture {
		return provisionError(ErrAuthority)
	}
	return nil
}

// lock takes the named exclusive lock (provision.lock or the registry gate).
func (p *Provisioner) lock(path string, modeBits os.FileMode, gid int) (func(), error) {
	if !lexists(path) {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag(), modeBits)
		if err == nil {
			if posixHost && !p.fixture {
				if err := setFileOwner(file, 0, gid); err != nil {
					_ = file.Close()
					_ = os.Remove(path)
					return nil, provisionError(ErrAuthority)
				}
			}
			_ = setFileMode(file, modeBits)
			_ = syncFile(file)
			_ = file.Close()
			_ = syncDirectory(filepath.Dir(path))
		}
	}
	file, _, err := p.openChecked(path, modeBits, gid)
	if err != nil {
		return nil, err
	}
	if err := flockFile(file, true, 5*time.Second); err != nil {
		_ = file.Close()
		return nil, provisionError(ErrBusy)
	}
	return func() { _ = file.Close() }, nil
}

// cleanStaging reconciles interrupted root-owned .p6-* staging while
// provision.lock is held.
func (p *Provisioner) cleanStaging() error {
	for _, directory := range []string{p.stateDir, p.configDir, p.keyDir} {
		if !lexists(directory) {
			continue
		}
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() {
			return provisionError(ErrAuthority)
		}
		if posixHost && !p.fixture {
			uid, fileGID, ok := fileOwner(info)
			expectedGID := p.gid
			if directory == p.stateDir {
				expectedGID = 0
			}
			if !ok || uid != 0 || int(fileGID) != expectedGID {
				return provisionError(ErrAuthority)
			}
			mode := info.Mode().Perm()
			if directory == p.configDir {
				if mode != 0o750 && mode != 0o755 {
					return provisionError(ErrAuthority)
				}
			} else if mode != 0o750 && directory != p.stateDir {
				return provisionError(ErrAuthority)
			} else if directory == p.stateDir && mode != 0o700 {
				return provisionError(ErrAuthority)
			}
		}
		entries, err := os.ReadDir(directory)
		if err != nil {
			return provisionError(ErrAuthority)
		}
		if len(entries) > p.maxRecords*2+64 {
			return provisionError(ErrCapacity)
		}
		for _, entry := range entries {
			if len(entry.Name()) < 4 || entry.Name()[:4] != ".p6-" {
				continue
			}
			stagedPath := filepath.Join(directory, entry.Name())
			stagedInfo, err := os.Lstat(stagedPath)
			if err != nil {
				return provisionError(ErrAuthority)
			}
			mode := stagedInfo.Mode().Perm()
			gid := 0
			if posixHost && !p.fixture {
				uid, fileGID, ok := fileOwner(stagedInfo)
				if !ok || uid != 0 || (mode != 0o600 && mode != 0o640) ||
					(int(fileGID) != 0 && int(fileGID) != p.gid) {
					return provisionError(ErrAuthority)
				}
				gid = int(fileGID)
			}
			file, _, err := p.openChecked(stagedPath, mode, gid)
			if err != nil {
				return provisionError(ErrAuthority)
			}
			_ = file.Close()
			if err := os.Remove(stagedPath); err != nil {
				return provisionError(ErrAuthority)
			}
			if err := syncDirectory(directory); err != nil && posixHost && !p.fixture {
				return provisionError(ErrAuthority)
			}
		}
	}
	return nil
}

// -- durable state -----------------------------------------------------------

type ledger struct {
	V       int64
	Binding Binding
	Records []*Record
}

var recordKeys = []string{"name", "device", "client_generation", "enrollment",
	"probe_id", "secret", "site_label", "path_label", "desired", "verified",
	"verified_epoch"}

// load reads and fully validates the desired-state ledger. A nil binding means
// "do not compare the stored binding" (revoke/listing); a non-nil binding must
// equal the stored one.
func (p *Provisioner) load(binding *Binding) (*ledger, error) {
	if !lexists(p.statePath) {
		if binding == nil {
			return nil, nil
		}
		return &ledger{V: 1, Binding: *binding, Records: []*Record{}}, nil
	}
	raw, err := p.readFile(p.statePath, 0o600, 0, MaxStateBytes)
	if err != nil {
		return nil, err
	}
	value, err := decodeJSON(raw)
	if err != nil {
		return nil, provisionError(ErrState)
	}
	object, ok := value.(map[string]any)
	if !ok || !sameKeys(object, []string{"v", "binding", "records"}) ||
		!numberIsInt(object["v"], 1) {
		return nil, provisionError(ErrState)
	}
	records, ok := object["records"].([]any)
	if !ok || len(records) > p.maxRecords {
		return nil, provisionError(ErrState)
	}
	storedBinding, err := parseStoredBinding(object["binding"])
	if err != nil {
		return nil, err
	}
	if binding != nil && !bindingEqual(storedBinding, *binding) {
		return nil, provisionError(ErrBindingChanged)
	}
	state := &ledger{V: 1, Binding: storedBinding, Records: make([]*Record, 0, len(records))}
	probes := map[string]struct{}{}
	enrollments := map[string]struct{}{}
	slots := map[string]struct{}{}
	for _, rawRecord := range records {
		record, err := parseRecord(rawRecord)
		if err != nil {
			return nil, err
		}
		slot := record.Name + "\x00" + record.ClientGeneration + "\x00" + record.Device
		if _, duplicate := probes[record.ProbeID]; duplicate {
			return nil, provisionError(ErrState)
		}
		if _, duplicate := enrollments[record.Enrollment]; duplicate {
			return nil, provisionError(ErrState)
		}
		if _, duplicate := slots[slot]; duplicate {
			return nil, provisionError(ErrState)
		}
		probes[record.ProbeID] = struct{}{}
		enrollments[record.Enrollment] = struct{}{}
		slots[slot] = struct{}{}
		state.Records = append(state.Records, record)
	}
	return state, nil
}

func parseStoredBinding(value any) (Binding, error) {
	object, ok := value.(map[string]any)
	if !ok || !sameKeys(object, []string{"v", "server_id", "ingest_url", "certificate_sha256"}) ||
		!numberIsInt(object["v"], 1) {
		return Binding{}, provisionError(ErrState)
	}
	serverID, ok := object["server_id"].(string)
	if !ok || !hex32RE.MatchString(serverID) {
		return Binding{}, provisionError(ErrState)
	}
	ingestURL, ok := object["ingest_url"].(string)
	if !ok || len(ingestURL) > 256 {
		return Binding{}, provisionError(ErrState)
	}
	certificate, ok := object["certificate_sha256"].(string)
	if !ok || !hex64RE.MatchString(certificate) {
		return Binding{}, provisionError(ErrState)
	}
	return Binding{V: 1, ServerID: serverID, IngestURL: ingestURL, CertificateSHA256: certificate}, nil
}

func parseRecord(value any) (*Record, error) {
	object, ok := value.(map[string]any)
	if !ok || !sameKeys(object, recordKeys) {
		return nil, provisionError(ErrState)
	}
	fields := map[string]string{}
	patterns := map[string]*regexp.Regexp{
		"name": nameRE, "device": nameRE,
		"client_generation": hex64RE, "enrollment": hex64RE,
		"probe_id": provisionProbeRE, "secret": hex64RE,
		"site_label": provisionLabelRE, "path_label": provisionLabelRE,
	}
	for key, pattern := range patterns {
		text, ok := object[key].(string)
		if !ok || !pattern.MatchString(text) {
			return nil, provisionError(ErrState)
		}
		fields[key] = text
	}
	desired, _ := object["desired"].(string)
	verified, _ := object["verified"].(string)
	if (desired != "active" && desired != "revoked") ||
		(verified != "pending" && verified != "active" && verified != "revoked") ||
		(desired == "revoked" && verified == "active") {
		return nil, provisionError(ErrState)
	}
	record := &Record{
		Name:             fields["name"],
		Device:           fields["device"],
		ClientGeneration: fields["client_generation"],
		Enrollment:       fields["enrollment"],
		ProbeID:          fields["probe_id"],
		Secret:           fields["secret"],
		SiteLabel:        fields["site_label"],
		PathLabel:        fields["path_label"],
		Desired:          desired,
		Verified:         verified,
	}
	if verified == "pending" {
		if object["verified_epoch"] != nil {
			return nil, provisionError(ErrState)
		}
		return record, nil
	}
	epoch, ok := jsonInt64(object["verified_epoch"])
	if !ok || epoch < 0 {
		return nil, provisionError(ErrState)
	}
	record.VerifiedEpoch = &epoch
	return record, nil
}

func jsonInt64(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	if len(number.String()) > 0 && (number.String()[0] == '-') {
		return 0, false
	}
	if containsDecimal(number.String()) {
		return 0, false
	}
	parsed, err := strconv.ParseInt(number.String(), 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func containsDecimal(text string) bool {
	for index := 0; index < len(text); index++ {
		switch text[index] {
		case '.', 'e', 'E':
			return true
		}
	}
	return false
}

func bindingEqual(left, right Binding) bool {
	return left.V == right.V && left.ServerID == right.ServerID &&
		left.IngestURL == right.IngestURL &&
		left.CertificateSHA256 == right.CertificateSHA256
}

func (p *Provisioner) save(state *ledger) error {
	records := make([]any, 0, len(state.Records))
	for _, record := range state.Records {
		var epoch any
		if record.VerifiedEpoch != nil {
			epoch = *record.VerifiedEpoch
		}
		records = append(records, map[string]any{
			"name":              record.Name,
			"device":            record.Device,
			"client_generation": record.ClientGeneration,
			"enrollment":        record.Enrollment,
			"probe_id":          record.ProbeID,
			"secret":            record.Secret,
			"site_label":        record.SiteLabel,
			"path_label":        record.PathLabel,
			"desired":           record.Desired,
			"verified":          record.Verified,
			"verified_epoch":    epoch,
		})
	}
	document := map[string]any{
		"v": 1,
		"binding": map[string]any{
			"v":                  state.Binding.V,
			"server_id":          state.Binding.ServerID,
			"ingest_url":         state.Binding.IngestURL,
			"certificate_sha256": state.Binding.CertificateSHA256,
		},
		"records": records,
	}
	encoded, err := encodedJSON(document)
	if err != nil {
		return provisionError(ErrState)
	}
	if len(encoded) > MaxStateBytes {
		return provisionError(ErrCapacity)
	}
	return p.writeFile(p.statePath, encoded, 0o600, 0)
}

// encodedJSON is the oracle's encoded(): canonical compact JSON + "\n".
func encodedJSON(value any) ([]byte, error) {
	encoded, err := wire.CanonicalJSON(value)
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// -- registry config ---------------------------------------------------------

func (p *Provisioner) readRegistry() ([]RegistryRow, error) {
	if !lexists(p.configPath) {
		return []RegistryRow{}, nil
	}
	raw, err := p.readFile(p.configPath, 0o640, p.gid, 256*1024)
	if err != nil {
		return nil, provisionError(ErrRegistryCode)
	}
	value, err := decodeJSON(raw)
	if err != nil {
		return nil, provisionError(ErrRegistryCode)
	}
	object, ok := value.(map[string]any)
	if !ok || !sameKeys(object, []string{"v", "probes"}) || !numberIsInt(object["v"], 1) {
		return nil, provisionError(ErrRegistryCode)
	}
	probes, ok := object["probes"].([]any)
	if !ok || len(probes) > p.maxIdentities {
		return nil, provisionError(ErrRegistryCode)
	}
	rows := make([]RegistryRow, 0, len(probes))
	seen := map[string]struct{}{}
	for _, rawRow := range probes {
		item, ok := rawRow.(map[string]any)
		if !ok || !sameKeys(item, []string{"probe_id", "enabled", "site_label", "path_label", "key_file"}) {
			return nil, provisionError(ErrRegistryCode)
		}
		probeID, ok := item["probe_id"].(string)
		if !ok || !provisionProbeRE.MatchString(probeID) {
			return nil, provisionError(ErrRegistryCode)
		}
		siteLabel, siteOK := item["site_label"].(string)
		pathLabel, pathOK := item["path_label"].(string)
		keyFile, keyOK := item["key_file"].(string)
		enabled, enabledOK := item["enabled"].(bool)
		if !siteOK || !provisionLabelRE.MatchString(siteLabel) ||
			!pathOK || !provisionLabelRE.MatchString(pathLabel) ||
			!keyOK || !provisionKeyFileRE.MatchString(keyFile) || !enabledOK {
			return nil, provisionError(ErrRegistryCode)
		}
		if _, duplicate := seen[probeID]; duplicate {
			return nil, provisionError(ErrRegistryCode)
		}
		seen[probeID] = struct{}{}
		rows = append(rows, RegistryRow{ProbeID: probeID, Enabled: enabled,
			SiteLabel: siteLabel, PathLabel: pathLabel, KeyFile: keyFile})
	}
	return rows, nil
}

func registryRowsEncoded(rows []RegistryRow) []any {
	encoded := make([]any, 0, len(rows))
	for _, row := range rows {
		encoded = append(encoded, map[string]any{
			"probe_id":   row.ProbeID,
			"enabled":    row.Enabled,
			"site_label": row.SiteLabel,
			"path_label": row.PathLabel,
			"key_file":   row.KeyFile,
		})
	}
	return encoded
}

func registryRowEqual(actual, expected RegistryRow) bool {
	return actual == expected
}

// publish reconciles the managed identities into the registry authority.
func (p *Provisioner) publish(state *ledger) error {
	if err := p.ensureDirectory(p.keyDir, 0o750, p.gid); err != nil {
		return err
	}
	unlock, err := p.lock(p.gatePath, 0o640, p.gid)
	if err != nil {
		return err
	}
	defer unlock()
	own := map[string]struct{}{}
	for _, record := range state.Records {
		own[record.ProbeID] = struct{}{}
	}
	existing, err := p.readRegistry()
	if err != nil {
		return err
	}
	byID := map[string]RegistryRow{}
	for _, row := range existing {
		byID[row.ProbeID] = row
	}
	rows := make([]RegistryRow, 0, len(existing)+len(state.Records))
	for _, row := range existing {
		if _, ours := own[row.ProbeID]; !ours {
			rows = append(rows, row)
		}
	}
	for _, record := range state.Records {
		expected := RegistryRow{
			ProbeID:   record.ProbeID,
			Enabled:   true,
			SiteLabel: record.SiteLabel,
			PathLabel: record.PathLabel,
			KeyFile:   record.ProbeID + ".key",
		}
		if current, present := byID[record.ProbeID]; present && !registryRowEqual(current, expected) {
			return provisionError(ErrRegistryChanged)
		}
		if record.Desired == "active" && record.Verified == "active" {
			if _, present := byID[record.ProbeID]; !present {
				return provisionError(ErrRegistryChanged)
			}
		}
		if record.Desired == "active" {
			keyPath := filepath.Join(p.keyDir, record.ProbeID+".key")
			raw := []byte(record.Secret + "\n")
			if lexists(keyPath) {
				current, err := p.readFile(keyPath, 0o640, p.gid, 4096)
				if err != nil || string(current) != string(raw) {
					return provisionError(ErrKeyChanged)
				}
			} else if err := p.writeFile(keyPath, raw, 0o640, p.gid); err != nil {
				return err
			}
			rows = append(rows, expected)
		}
	}
	if len(rows) > p.maxIdentities {
		return provisionError(ErrCapacity)
	}
	p.fault("keys_durable")
	document := map[string]any{"v": 1, "probes": registryRowsEncoded(rows)}
	encoded, err := encodedJSON(document)
	if err != nil {
		return provisionError(ErrRegistryCode)
	}
	if err := p.writeFile(p.configPath, encoded, 0o640, p.gid); err != nil {
		return err
	}
	p.fault("registry_durable")
	return nil
}

// confirm proves every selected row against the running Monitor, checkpoints
// once, then removes retired identity key files.
func (p *Provisioner) confirm(state *ledger, rows []*Record) error {
	for _, record := range rows {
		active := record.Desired == "active"
		if !p.proof(record, active) {
			return provisionError(ErrLiveUnconfirmed)
		}
		p.fault("live_confirmed")
		epoch := p.now()
		record.Verified = record.Desired
		record.VerifiedEpoch = &epoch
	}
	if err := p.save(state); err != nil {
		return err
	}
	for _, record := range rows {
		if record.Desired == "active" {
			continue
		}
		keyPath := filepath.Join(p.keyDir, record.ProbeID+".key")
		if !lexists(keyPath) {
			continue
		}
		file, _, err := p.openChecked(keyPath, 0o640, p.gid)
		if err != nil {
			return err
		}
		_ = file.Close()
		if err := os.Remove(keyPath); err != nil {
			return provisionError(ErrAuthority)
		}
		if err := syncDirectory(p.keyDir); err != nil && posixHost && !p.fixture {
			return provisionError(ErrAuthority)
		}
	}
	return nil
}

// public builds the closed operator projection.
func (p *Provisioner) public(state *ledger, record *Record) PublicRecord {
	return PublicRecord{
		Name:              record.Name,
		Device:            record.Device,
		ProbeID:           record.ProbeID,
		Desired:           record.Desired,
		Verified:          record.Verified,
		VerifiedEpoch:     record.VerifiedEpoch,
		SiteLabel:         record.SiteLabel,
		PathLabel:         record.PathLabel,
		ServerID:          state.Binding.ServerID,
		CertificateSHA256: state.Binding.CertificateSHA256,
		IngestURL:         state.Binding.IngestURL,
	}
}

// -- small helpers -----------------------------------------------------------

func randomHex(bytes int) (string, error) {
	buffer := make([]byte, bytes)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return hex.EncodeToString(buffer), nil
}

func requirePattern(pattern *regexp.Regexp, value string) error {
	if !pattern.MatchString(value) {
		return provisionError(ErrSchema)
	}
	return nil
}
