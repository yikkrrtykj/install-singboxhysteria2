package registry

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/wire"
)

const (
	fixtureGeneration = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	fixtureName       = "event-pc"
	fixtureDevice     = "laptop-01"
)

type provisionFixture struct {
	root       string
	stateDir   string
	configDir  string
	worker     *Provisioner
	binding    Binding
	certPEM    []byte
	proof      func(row *Record, active bool) bool
	proofCalls []string
}

func newProvisionFixture(t *testing.T, opts Options) *provisionFixture {
	t.Helper()
	f := &provisionFixture{
		root:  t.TempDir(),
		proof: func(*Record, bool) bool { return true },
	}
	f.stateDir = filepath.Join(f.root, "provision")
	f.configDir = filepath.Join(f.root, "config")
	opts.Fixture = true
	opts.Proof = func(row *Record, active bool) bool {
		f.proofCalls = append(f.proofCalls, fmt.Sprintf("%s:%v", row.ProbeID, active))
		return f.proof(row, active)
	}
	worker, err := NewProvisioner(f.stateDir, f.configDir, opts)
	if err != nil {
		t.Fatalf("new fixture provisioner: %v", err)
	}
	f.worker = worker
	certPEM, pin := issueCertificate(t, "192.0.2.10", -time.Hour, time.Hour)
	f.certPEM = certPEM
	f.binding = Binding{
		V:                 1,
		ServerID:          strings.Repeat("a", 32),
		IngestURL:         "https://192.0.2.10:38443" + wireIngestPath(),
		CertificateSHA256: pin,
	}
	f.writeBinding(t)
	return f
}

func wireIngestPath() string { return "/api/v1/remote-probes/ingest" }

// issueCertificate creates a self-signed certificate with the given IP SAN.
func issueCertificate(t *testing.T, ipAddress string, notBeforeOffset, notAfterOffset time.Duration) ([]byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "p6-fixture"},
		NotBefore:             now.Add(notBeforeOffset),
		NotAfter:              now.Add(notAfterOffset),
		IPAddresses:           []net.IP{net.ParseIP(ipAddress)},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if ipAddress == "" {
		template.IPAddresses = nil
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	digest := sha256.Sum256(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return pemBytes, hex.EncodeToString(digest[:])
}

func (f *provisionFixture) writeBinding(t *testing.T) {
	t.Helper()
	document := map[string]any{
		"v":                  1,
		"server_id":          f.binding.ServerID,
		"ingest_url":         f.binding.IngestURL,
		"certificate_sha256": f.binding.CertificateSHA256,
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal binding: %v", err)
	}
	if err := os.WriteFile(filepath.Join(f.configDir, "p6-server.json"), encoded, 0o600); err != nil {
		t.Fatalf("write binding: %v", err)
	}
	if err := os.WriteFile(filepath.Join(f.configDir, "p6-server.pem"), f.certPEM, 0o640); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
}

func (f *provisionFixture) enroll(t *testing.T, device, idempotency string) PublicRecord {
	t.Helper()
	record, err := f.worker.Enroll(fixtureName, device, fixtureGeneration, idempotency, "office", "operator-path")
	if err != nil {
		t.Fatalf("enroll %s: %v", device, err)
	}
	return record
}

func (f *provisionFixture) ledger(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.stateDir, "devices.json"))
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	value, err := decodeJSON(raw)
	if err != nil {
		t.Fatalf("decode ledger: %v", err)
	}
	return value.(map[string]any)
}

func (f *provisionFixture) ledgerRecord(t *testing.T, device string) map[string]any {
	t.Helper()
	ledger := f.ledger(t)
	for _, rawRecord := range ledger["records"].([]any) {
		record := rawRecord.(map[string]any)
		if record["device"] == device {
			return record
		}
	}
	t.Fatalf("ledger record for %s not found", device)
	return nil
}

func (f *provisionFixture) writeLedger(t *testing.T, document map[string]any) {
	t.Helper()
	encoded, err := encodedJSON(document)
	if err != nil {
		t.Fatalf("encode ledger: %v", err)
	}
	if err := os.WriteFile(filepath.Join(f.stateDir, "devices.json"), encoded, 0o600); err != nil {
		t.Fatalf("write ledger: %v", err)
	}
}

func (f *provisionFixture) registryRows(t *testing.T) []RegistryRow {
	t.Helper()
	rows, err := f.worker.readRegistry()
	if err != nil {
		t.Fatalf("read registry: %v", err)
	}
	return rows
}

func (f *provisionFixture) registry() *Registry {
	return NewRegistry(filepath.Join(f.configDir, "remote-probes.json"),
		filepath.Join(f.configDir, "remote-probes.d"))
}

func provisionErrorCode(t *testing.T, err error) string {
	t.Helper()
	var provisionErr *ProvisionError
	if !errors.As(err, &provisionErr) {
		t.Fatalf("error %v is not a ProvisionError", err)
	}
	return provisionErr.Code
}

func TestProductionConstructorRefusesNonAuthority(t *testing.T) {
	if posixHost && currentEUID() == 0 {
		t.Skip("process has POSIX root authority; the refusal gate is not exercisable")
	}
	root := t.TempDir()
	_, err := NewProvisioner(filepath.Join(root, "state"), filepath.Join(root, "config"), Options{})
	if err == nil {
		t.Fatal("production worker constructed without authority")
	}
	if code := provisionErrorCode(t, err); code != ErrAuthority {
		t.Fatalf("code = %s", code)
	}
}

func TestEnrollPublishesIdentityAndRegistry(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	record := fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	if record.ProbeID[:3] != "p6-" || len(record.ProbeID) != 35 {
		t.Fatalf("probe id = %q", record.ProbeID)
	}
	if record.Desired != "active" || record.Verified != "active" {
		t.Fatalf("record state = %+v", record)
	}
	if record.VerifiedEpoch == nil || *record.VerifiedEpoch <= 0 {
		t.Fatalf("verified_epoch = %v", record.VerifiedEpoch)
	}
	if record.SiteLabel != "office" || record.PathLabel != "operator-path" ||
		record.ServerID != fixture.binding.ServerID ||
		record.CertificateSHA256 != fixture.binding.CertificateSHA256 ||
		record.IngestURL != fixture.binding.IngestURL {
		t.Fatalf("public record = %+v", record)
	}
	ledgerRow := fixture.ledgerRecord(t, fixtureDevice)
	if ledgerRow["probe_id"] != record.ProbeID || ledgerRow["desired"] != "active" ||
		ledgerRow["verified"] != "active" || ledgerRow["name"] != fixtureName ||
		ledgerRow["client_generation"] != fixtureGeneration {
		t.Fatalf("ledger row = %v", ledgerRow)
	}
	rows := fixture.registryRows(t)
	if len(rows) != 1 || rows[0].ProbeID != record.ProbeID || !rows[0].Enabled ||
		rows[0].KeyFile != record.ProbeID+".key" {
		t.Fatalf("registry rows = %+v", rows)
	}
	keyRaw, err := os.ReadFile(filepath.Join(fixture.configDir, "remote-probes.d", record.ProbeID+".key"))
	if err != nil || string(keyRaw) != ledgerRow["secret"].(string)+"\n" {
		t.Fatalf("key file = %q, %v", keyRaw, err)
	}
	loaded := fixture.registry()
	if state, subcode := loaded.Health(); state != StateReady || subcode != "" {
		t.Fatalf("published registry health = %q/%q", state, subcode)
	}
	entry := loaded.Lookup(record.ProbeID)
	if entry == nil || !entry.Enabled || entry.SiteLabel != "office" ||
		entry.PathLabel != "operator-path" {
		t.Fatalf("published entry = %+v", entry)
	}
	if len(fixture.proofCalls) != 1 || !strings.HasSuffix(fixture.proofCalls[0], ":true") {
		t.Fatalf("proof calls = %v", fixture.proofCalls)
	}
}

func TestEnrollIdempotentRetryIsStable(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	first := fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	secret := fixture.ledgerRecord(t, fixtureDevice)["secret"].(string)
	var second PublicRecord
	second, err := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if err != nil {
		t.Fatalf("retry enroll: %v", err)
	}
	if second.ProbeID != first.ProbeID || second.Verified != "active" {
		t.Fatalf("retry = %+v vs %+v", second, first)
	}
	if second.VerifiedEpoch == nil || first.VerifiedEpoch == nil ||
		*second.VerifiedEpoch < *first.VerifiedEpoch {
		t.Fatalf("verified epochs = %v / %v", second.VerifiedEpoch, first.VerifiedEpoch)
	}
	if fixture.ledgerRecord(t, fixtureDevice)["secret"].(string) != secret {
		t.Fatal("idempotent retry rotated the secret")
	}
	if len(ledgerRecords(t, fixture)) != 1 {
		t.Fatalf("retry duplicated the ledger rows")
	}
}

func ledgerRecords(t *testing.T, fixture *provisionFixture) []any {
	t.Helper()
	return fixture.ledger(t)["records"].([]any)
}

func TestEnrollRefusals(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	if _, err := fixture.worker.Enroll(fixtureName, "laptop-01", fixtureGeneration,
		"short", "office", "path"); provisionErrorCode(t, err) != ErrSchema {
		t.Fatalf("short idempotency code = %v", err)
	}
	if _, err := fixture.worker.Enroll("bad name", "laptop-01", fixtureGeneration,
		"enrollment-00000001", "office", "path"); provisionErrorCode(t, err) != ErrSchema {
		t.Fatalf("bad name code = %v", err)
	}
	fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	_, err := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "different-path")
	if code := provisionErrorCode(t, err); code != ErrIdempotencyConflict {
		t.Fatalf("semantic conflict code = %s", code)
	}
	_, err = fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000099", "office", "operator-path")
	if code := provisionErrorCode(t, err); code != ErrDeviceExists {
		t.Fatalf("device exists code = %s", code)
	}
	if len(ledgerRecords(t, fixture)) != 1 {
		t.Fatal("refused enroll mutated the ledger")
	}
}

func TestTwoDevicesHaveIndependentKeys(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	first := fixture.enroll(t, "laptop-01", "enrollment-00000001")
	second := fixture.enroll(t, "laptop-02", "enrollment-00000002")
	if first.ProbeID == second.ProbeID {
		t.Fatal("devices share a probe id")
	}
	secretA := fixture.ledgerRecord(t, "laptop-01")["secret"].(string)
	secretB := fixture.ledgerRecord(t, "laptop-02")["secret"].(string)
	if secretA == secretB || len(secretA) != 64 {
		t.Fatalf("secrets = %s / %s", secretA, secretB)
	}
	listing, err := fixture.worker.Listing(fixtureName, nil)
	if err != nil || len(listing.Devices) != 2 {
		t.Fatalf("listing = %+v, %v", listing, err)
	}
	for _, row := range listing.Devices {
		if strings.Contains(fmt.Sprintf("%v", row), secretA) || strings.Contains(fmt.Sprintf("%v", row), secretB) {
			t.Fatal("listing leaked a secret")
		}
	}
}

func TestRevokeRetiresIdentityAndRegistryKey(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	first := fixture.enroll(t, "laptop-01", "enrollment-00000001")
	second := fixture.enroll(t, "laptop-02", "enrollment-00000002")
	original := fixture.ledgerRecord(t, "laptop-01")
	result, err := fixture.worker.Revoke(fixtureName, RevokeOptions{Device: stringPtr("laptop-01")})
	if err != nil || !result.Revoked || result.Count != 1 {
		t.Fatalf("revoke = %+v, %v", result, err)
	}
	row := fixture.ledgerRecord(t, "laptop-01")
	if row["desired"] != "revoked" || row["verified"] != "revoked" ||
		row["secret"] != original["secret"] || row["probe_id"] != original["probe_id"] {
		t.Fatalf("tombstone = %v", row)
	}
	if _, err := os.Stat(filepath.Join(fixture.configDir, "remote-probes.d", first.ProbeID+".key")); !os.IsNotExist(err) {
		t.Fatalf("retired key file still present: %v", err)
	}
	rows := fixture.registryRows(t)
	if len(rows) != 1 || rows[0].ProbeID != second.ProbeID {
		t.Fatalf("registry rows after revoke = %+v", rows)
	}
	loaded := fixture.registry()
	if loaded.Lookup(first.ProbeID) != nil {
		t.Fatal("revoked identity still authenticated")
	}
	if loaded.Lookup(second.ProbeID) == nil {
		t.Fatal("revoked another device's identity")
	}
	sawInactiveProof := false
	for _, call := range fixture.proofCalls {
		if strings.HasSuffix(call, ":false") {
			sawInactiveProof = true
		}
	}
	if !sawInactiveProof {
		t.Fatalf("no retirement proof was performed: %v", fixture.proofCalls)
	}
}

func TestRevokedEnrollmentReplayNeverRevives(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	first := fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	secret := fixture.ledgerRecord(t, fixtureDevice)["secret"].(string)
	if _, err := fixture.worker.Revoke(fixtureName, RevokeOptions{}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	replay, err := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if err != nil {
		t.Fatalf("revoked replay: %v", err)
	}
	if replay.ProbeID != first.ProbeID || replay.Verified != "revoked" || replay.Desired != "revoked" {
		t.Fatalf("replay revived = %+v", replay)
	}
	if fixture.ledgerRecord(t, fixtureDevice)["secret"].(string) != secret {
		t.Fatal("replay rotated the retired secret")
	}
	if _, err := os.Stat(filepath.Join(fixture.configDir, "remote-probes.d", first.ProbeID+".key")); !os.IsNotExist(err) {
		t.Fatal("replay republished the retired key")
	}
	again, err := fixture.worker.Revoke(fixtureName, RevokeOptions{Device: stringPtr(fixtureDevice)})
	if err != nil || again.Count != 1 {
		t.Fatalf("second revoke = %+v, %v", again, err)
	}
}

func TestLiveFailureLeavesPendingAndRetryRecovers(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	fixture.proof = func(*Record, bool) bool { return false }
	_, err := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if code := provisionErrorCode(t, err); code != ErrLiveUnconfirmed {
		t.Fatalf("live failure code = %s", code)
	}
	row := fixture.ledgerRecord(t, fixtureDevice)
	if row["verified"] != "pending" || row["verified_epoch"] != nil {
		t.Fatalf("pending row = %v", row)
	}
	if _, err := os.Stat(filepath.Join(fixture.configDir, "remote-probes.d",
		row["probe_id"].(string)+".key")); err != nil {
		t.Fatalf("pending identity key missing: %v", err)
	}
	originalProbe := row["probe_id"].(string)
	originalSecret := row["secret"].(string)
	fixture.proof = func(*Record, bool) bool { return true }
	recovered, err := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if err != nil {
		t.Fatalf("recovering retry: %v", err)
	}
	if recovered.ProbeID != originalProbe || recovered.Verified != "active" {
		t.Fatalf("recovered = %+v", recovered)
	}
	if fixture.ledgerRecord(t, fixtureDevice)["secret"].(string) != originalSecret {
		t.Fatal("recovery rotated the secret")
	}
}

func TestRevokeFailureLeavesDurablePendingRetirement(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	enrolled := fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	fixture.proof = func(*Record, bool) bool { return false }
	_, err := fixture.worker.Revoke(fixtureName, RevokeOptions{Device: stringPtr(fixtureDevice)})
	if code := provisionErrorCode(t, err); code != ErrLiveUnconfirmed {
		t.Fatalf("revoke failure code = %s", code)
	}
	row := fixture.ledgerRecord(t, fixtureDevice)
	if row["desired"] != "revoked" || row["verified"] != "pending" {
		t.Fatalf("pending retirement = %v", row)
	}
	fixture.proof = func(*Record, bool) bool { return true }
	result, err := fixture.worker.Revoke(fixtureName, RevokeOptions{Device: stringPtr(fixtureDevice)})
	if err != nil || !result.Revoked {
		t.Fatalf("retry revoke = %+v, %v", result, err)
	}
	if fixture.ledgerRecord(t, fixtureDevice)["verified"] != "revoked" {
		t.Fatal("retirement did not become terminal")
	}
	if _, err := os.Stat(filepath.Join(fixture.configDir, "remote-probes.d", enrolled.ProbeID+".key")); !os.IsNotExist(err) {
		t.Fatal("retired key file survived confirmation")
	}
}

func TestResumeRecoversLostKeyOnlyForLiveIntent(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	enrolled := fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	keyPath := filepath.Join(fixture.configDir, "remote-probes.d", enrolled.ProbeID+".key")
	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("remove key: %v", err)
	}
	resumed, err := fixture.worker.Resume(fixtureName, fixtureDevice, fixtureGeneration)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if resumed.ProbeID != enrolled.ProbeID || resumed.Verified != "active" {
		t.Fatalf("resume = %+v", resumed)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("resume did not republish the key: %v", err)
	}
	if _, err := fixture.worker.Resume(fixtureName, "unknown-device", fixtureGeneration); provisionErrorCode(t, err) != ErrNotEnrolled {
		t.Fatalf("resume unknown = %v", err)
	}
	fixture.enroll(t, "laptop-02", "enrollment-00000002")
	if _, err := fixture.worker.Revoke(fixtureName, RevokeOptions{Device: stringPtr("laptop-02")}); err != nil {
		t.Fatalf("revoke second: %v", err)
	}
	if _, err := fixture.worker.Resume(fixtureName, "laptop-02", fixtureGeneration); provisionErrorCode(t, err) != ErrRevoked {
		t.Fatalf("resume revoked = %v", err)
	}
}

func TestListingPaginationBounded(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	ledger := fixture.ledger(t)
	original := ledger["records"].([]any)[0].(map[string]any)
	records := make([]any, 0, 150)
	for index := 0; index < 150; index++ {
		record := map[string]any{}
		for key, value := range original {
			record[key] = value
		}
		record["probe_id"] = fmt.Sprintf("p6-%032x", index)
		record["device"] = fmt.Sprintf("device-%d", index)
		record["enrollment"] = fmt.Sprintf("%064x", index)
		record["desired"] = "revoked"
		record["verified"] = "revoked"
		record["verified_epoch"] = int64(1700000000)
		records = append(records, record)
	}
	ledger["records"] = records
	fixture.writeLedger(t, ledger)
	var seen []string
	var cursor *string
	pages := 0
	for {
		page, err := fixture.worker.Listing(fixtureName, cursor)
		if err != nil {
			t.Fatalf("listing: %v", err)
		}
		if len(page.Devices) > 64 {
			t.Fatalf("page size = %d", len(page.Devices))
		}
		for _, device := range page.Devices {
			seen = append(seen, device.ProbeID)
		}
		pages++
		cursor = page.NextCursor
		if cursor == nil {
			break
		}
		if pages > 5 {
			t.Fatal("pagination did not terminate")
		}
	}
	if len(seen) != 150 || pages != 3 {
		t.Fatalf("listing returned %d rows in %d pages", len(seen), pages)
	}
	unique := map[string]struct{}{}
	for _, probeID := range seen {
		unique[probeID] = struct{}{}
	}
	if len(unique) != 150 {
		t.Fatalf("duplicate listing rows: %d unique", len(unique))
	}
}

func TestCapacityIdentitiesIncludesManualRows(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	keyDir := filepath.Join(fixture.configDir, "remote-probes.d")
	if err := os.MkdirAll(keyDir, 0o750); err != nil {
		t.Fatalf("key dir: %v", err)
	}
	rows := make([]any, 0, 64)
	for index := 0; index < 64; index++ {
		probeID := fmt.Sprintf("manual-%d", index)
		rows = append(rows, map[string]any{
			"probe_id": probeID, "enabled": false, "site_label": "site",
			"path_label": "path", "key_file": probeID + ".key",
		})
	}
	config, err := encodedJSON(map[string]any{"v": 1, "probes": rows})
	if err != nil {
		t.Fatalf("encode config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(fixture.configDir, "remote-probes.json"), config, 0o640); err != nil {
		t.Fatalf("write config: %v", err)
	}
	before, err := os.ReadFile(filepath.Join(fixture.configDir, "remote-probes.json"))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	_, enrollErr := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if code := provisionErrorCode(t, enrollErr); code != ErrCapacity {
		t.Fatalf("capacity code = %s", code)
	}
	after, err := os.ReadFile(filepath.Join(fixture.configDir, "remote-probes.json"))
	if err != nil || string(before) != string(after) {
		t.Fatal("capacity refusal mutated the registry")
	}
	if _, err := os.Stat(filepath.Join(fixture.stateDir, "devices.json")); !os.IsNotExist(err) {
		t.Fatal("capacity refusal wrote a ledger")
	}
}

func TestCapacityRecordsBound(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{MaxRecords: 1})
	fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	_, err := fixture.worker.Enroll(fixtureName, "laptop-02", fixtureGeneration,
		"enrollment-00000002", "office", "operator-path")
	if code := provisionErrorCode(t, err); code != ErrCapacity {
		t.Fatalf("records capacity code = %s", code)
	}
}

func TestConfirmPendingBoundedBatches(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	ledger := fixture.ledger(t)
	original := ledger["records"].([]any)[0].(map[string]any)
	records := make([]any, 0, 66)
	for index := 0; index < 66; index++ {
		record := map[string]any{}
		for key, value := range original {
			record[key] = value
		}
		record["probe_id"] = fmt.Sprintf("p6-%032x", index)
		record["device"] = fmt.Sprintf("device-%d", index)
		record["enrollment"] = fmt.Sprintf("%064x", index)
		record["desired"] = "revoked"
		record["verified"] = "pending"
		record["verified_epoch"] = nil
		records = append(records, record)
	}
	ledger["records"] = records
	fixture.writeLedger(t, ledger)
	fixture.proofCalls = nil
	_, err := fixture.worker.Revoke(fixtureName, RevokeOptions{})
	if code := provisionErrorCode(t, err); code != ErrConfirmPending {
		t.Fatalf("bounded batch code = %s", code)
	}
	if len(fixture.proofCalls) != 64 {
		t.Fatalf("proof calls = %d, want 64", len(fixture.proofCalls))
	}
	revoked := 0
	for _, rawRecord := range ledgerRecords(t, fixture) {
		if rawRecord.(map[string]any)["verified"] == "revoked" {
			revoked++
		}
	}
	if revoked != 64 {
		t.Fatalf("verified revoked = %d", revoked)
	}
	result, err := fixture.worker.Revoke(fixtureName, RevokeOptions{})
	if err != nil || !result.Revoked || result.Count != 66 {
		t.Fatalf("retry revoke = %+v, %v", result, err)
	}
	revoked = 0
	for _, rawRecord := range ledgerRecords(t, fixture) {
		if rawRecord.(map[string]any)["verified"] == "revoked" {
			revoked++
		}
	}
	if revoked != 66 {
		t.Fatalf("terminal revoked = %d", revoked)
	}
}

func TestOperatorChangedRegistryRowIsNotReactivated(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	enrolled := fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	configPath := filepath.Join(fixture.configDir, "remote-probes.json")
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	value, err := decodeJSON(raw)
	if err != nil {
		t.Fatalf("decode config: %v", err)
	}
	rows := value.(map[string]any)["probes"].([]any)
	rows[0].(map[string]any)["enabled"] = false
	updated, err := encodedJSON(map[string]any{"v": 1, "probes": rows})
	if err != nil {
		t.Fatalf("encode config: %v", err)
	}
	if err := os.WriteFile(configPath, updated, 0o640); err != nil {
		t.Fatalf("write config: %v", err)
	}
	_, enrollErr := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if code := provisionErrorCode(t, enrollErr); code != ErrRegistryChanged {
		t.Fatalf("registry changed code = %s", code)
	}
	after, err := os.ReadFile(configPath)
	if err != nil || string(after) != string(updated) {
		t.Fatal("refusal rewrote the operator config")
	}
	if enrolled.ProbeID == "" {
		t.Fatal("enrollment lost")
	}
}

func TestChangedKeyIsNotOverwritten(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	enrolled := fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	keyPath := filepath.Join(fixture.configDir, "remote-probes.d", enrolled.ProbeID+".key")
	changed := []byte(strings.Repeat("0", 64) + "\n")
	if err := os.WriteFile(keyPath, changed, 0o640); err != nil {
		t.Fatalf("change key: %v", err)
	}
	_, err := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if code := provisionErrorCode(t, err); code != ErrKeyChanged {
		t.Fatalf("key changed code = %s", code)
	}
	after, err := os.ReadFile(keyPath)
	if err != nil || string(after) != string(changed) {
		t.Fatal("refusal overwrote the operator key")
	}
}

func TestExportMaterialFreshRead(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	enrolled := fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	secret := fixture.ledgerRecord(t, fixtureDevice)["secret"].(string)
	material, err := fixture.worker.ExportMaterial(fixtureName, fixtureDevice, fixtureGeneration)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if material.ProbeID != enrolled.ProbeID || material.Secret != secret ||
		material.SiteLabel != "office" || material.PathLabel != "operator-path" ||
		material.Binding.ServerID != fixture.binding.ServerID ||
		string(material.Certificate) != string(fixture.certPEM) {
		t.Fatalf("export = %+v", material)
	}
	if _, err := fixture.worker.ExportMaterial(fixtureName, "unknown", fixtureGeneration); provisionErrorCode(t, err) != ErrNotEnrolled {
		t.Fatalf("unknown export = %v", err)
	}
	if _, err := fixture.worker.Revoke(fixtureName, RevokeOptions{Device: stringPtr(fixtureDevice)}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := fixture.worker.ExportMaterial(fixtureName, fixtureDevice, fixtureGeneration); provisionErrorCode(t, err) != ErrRevoked {
		t.Fatalf("revoked export = %v", err)
	}
}

func TestBindingChangedRefusedWithoutKeyRotation(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	enrolled := fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	originalSecret := fixture.ledgerRecord(t, fixtureDevice)["secret"].(string)
	fixture.binding.ServerID = strings.Repeat("c", 32)
	fixture.writeBinding(t)
	_, err := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if code := provisionErrorCode(t, err); code != ErrBindingChanged {
		t.Fatalf("binding changed code = %s", code)
	}
	if fixture.ledgerRecord(t, fixtureDevice)["secret"].(string) != originalSecret {
		t.Fatal("binding refusal rotated the key")
	}
	if _, err := os.Stat(filepath.Join(fixture.configDir, "remote-probes.d", enrolled.ProbeID+".key")); err != nil {
		t.Fatal("binding refusal removed the live key")
	}
}

func TestBindingValidationRefusals(t *testing.T) {
	permissiveAuthority(t)
	cases := map[string]func(t *testing.T, fixture *provisionFixture){
		"bad-url": func(t *testing.T, fixture *provisionFixture) {
			fixture.binding.IngestURL = "https://192.0.2.10:38443/api/v1/remote-probes/other"
			fixture.writeBinding(t)
		},
		"loopback-url": func(t *testing.T, fixture *provisionFixture) {
			fixture.binding.IngestURL = "https://127.0.0.1:38443/api/v1/remote-probes/ingest"
			fixture.writeBinding(t)
		},
		"low-port": func(t *testing.T, fixture *provisionFixture) {
			fixture.binding.IngestURL = "https://192.0.2.10:443/api/v1/remote-probes/ingest"
			fixture.writeBinding(t)
		},
		"hostname-url": func(t *testing.T, fixture *provisionFixture) {
			fixture.binding.IngestURL = "https://monitor.example:38443/api/v1/remote-probes/ingest"
			fixture.writeBinding(t)
		},
		"query-url": func(t *testing.T, fixture *provisionFixture) {
			fixture.binding.IngestURL = "https://192.0.2.10:38443/api/v1/remote-probes/ingest?x=1"
			fixture.writeBinding(t)
		},
		"wrong-pin": func(t *testing.T, fixture *provisionFixture) {
			fixture.binding.CertificateSHA256 = strings.Repeat("0", 64)
			fixture.writeBinding(t)
		},
		"expired-cert": func(t *testing.T, fixture *provisionFixture) {
			certPEM, pin := issueCertificate(t, "192.0.2.10", -2*time.Hour, -time.Hour)
			fixture.certPEM = certPEM
			fixture.binding.CertificateSHA256 = pin
			fixture.writeBinding(t)
		},
		"wrong-san": func(t *testing.T, fixture *provisionFixture) {
			certPEM, pin := issueCertificate(t, "192.0.2.11", -time.Hour, time.Hour)
			fixture.certPEM = certPEM
			fixture.binding.CertificateSHA256 = pin
			fixture.writeBinding(t)
		},
		"private-key-in-cert": func(t *testing.T, fixture *provisionFixture) {
			fixture.certPEM = append(fixture.certPEM, []byte("-----BEGIN PRIVATE KEY-----\n")...)
			fixture.writeBinding(t)
		},
		"missing-binding": func(t *testing.T, fixture *provisionFixture) {
			if err := os.Remove(filepath.Join(fixture.configDir, "p6-server.json")); err != nil {
				t.Fatalf("remove binding: %v", err)
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fixture := newProvisionFixture(t, Options{})
			mutate(t, fixture)
			_, err := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
				"enrollment-00000001", "office", "operator-path")
			if name == "missing-binding" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("missing binding error = %v", err)
				}
				return
			}
			if code := provisionErrorCode(t, err); code != ErrBinding {
				t.Fatalf("binding refusal code = %s", code)
			}
			if _, statErr := os.Stat(filepath.Join(fixture.stateDir, "devices.json")); !os.IsNotExist(statErr) {
				t.Fatal("binding refusal wrote a ledger")
			}
		})
	}
}

func TestCorruptStateAndRegistryAreNotReplaced(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	statePath := filepath.Join(fixture.stateDir, "devices.json")
	originalState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if err := os.WriteFile(statePath, []byte("{}"), 0o600); err != nil {
		t.Fatalf("corrupt state: %v", err)
	}
	_, enrollErr := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if code := provisionErrorCode(t, enrollErr); code != ErrState {
		t.Fatalf("corrupt state code = %s", code)
	}
	after, err := os.ReadFile(statePath)
	if err != nil || string(after) != "{}" {
		t.Fatal("corrupt state was replaced")
	}
	if err := os.WriteFile(statePath, originalState, 0o600); err != nil {
		t.Fatalf("restore state: %v", err)
	}
	configPath := filepath.Join(fixture.configDir, "remote-probes.json")
	if err := os.WriteFile(configPath, []byte(`{"v":1,"probes":[{}]}`), 0o640); err != nil {
		t.Fatalf("corrupt registry: %v", err)
	}
	_, registryErr := fixture.worker.Enroll(fixtureName, fixtureDevice, fixtureGeneration,
		"enrollment-00000001", "office", "operator-path")
	if code := provisionErrorCode(t, registryErr); code != ErrRegistryCode {
		t.Fatalf("corrupt registry code = %s", code)
	}
	afterRegistry, err := os.ReadFile(configPath)
	if err != nil || string(afterRegistry) != `{"v":1,"probes":[{}]}` {
		t.Fatal("corrupt registry was replaced")
	}
}

func TestInterruptedStagingCleanupPreservesUnrelatedFiles(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	staged := filepath.Join(fixture.stateDir, ".p6-interrupted")
	if err := os.WriteFile(staged, []byte("private staging"), 0o600); err != nil {
		t.Fatalf("stage: %v", err)
	}
	unrelated := filepath.Join(fixture.configDir, "monitor.conf")
	if err := os.WriteFile(unrelated, []byte("existing config"), 0o644); err != nil {
		t.Fatalf("unrelated: %v", err)
	}
	fixture.enroll(t, "laptop-02", "enrollment-00000002")
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatal("interrupted staging was not cleaned")
	}
	content, err := os.ReadFile(unrelated)
	if err != nil || string(content) != "existing config" {
		t.Fatal("cleanup touched an unrelated config file")
	}
}

func TestManualRegistryRowsAndKeysPreserved(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	fixture.enroll(t, fixtureDevice, "enrollment-00000001")
	configPath := filepath.Join(fixture.configDir, "remote-probes.json")
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	value, err := decodeJSON(raw)
	if err != nil {
		t.Fatalf("decode config: %v", err)
	}
	rows := value.(map[string]any)["probes"].([]any)
	rows = append(rows, map[string]any{
		"probe_id": "manual", "enabled": true, "site_label": "other",
		"path_label": "other", "key_file": "manual.key",
	})
	updated, err := encodedJSON(map[string]any{"v": 1, "probes": rows})
	if err != nil {
		t.Fatalf("encode config: %v", err)
	}
	if err := os.WriteFile(configPath, updated, 0o640); err != nil {
		t.Fatalf("write config: %v", err)
	}
	keyPath := filepath.Join(fixture.configDir, "remote-probes.d", "manual.key")
	if err := os.WriteFile(keyPath, []byte(strings.Repeat("c", 64)+"\n"), 0o640); err != nil {
		t.Fatalf("manual key: %v", err)
	}
	if _, err := fixture.worker.Revoke(fixtureName, RevokeOptions{}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	after := fixture.registryRows(t)
	if len(after) != 1 || after[0].ProbeID != "manual" {
		t.Fatalf("manual rows after revoke = %+v", after)
	}
	content, err := os.ReadFile(keyPath)
	if err != nil || string(content) != strings.Repeat("c", 64)+"\n" {
		t.Fatal("manual key was modified")
	}
}

func TestListingRefusals(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	if _, err := fixture.worker.Listing("bad name", nil); provisionErrorCode(t, err) != ErrSchema {
		t.Fatalf("bad listing name = %v", err)
	}
	badCursor := "BAD"
	if _, err := fixture.worker.Listing(fixtureName, &badCursor); provisionErrorCode(t, err) != ErrSchema {
		t.Fatalf("bad cursor = %v", err)
	}
}

func TestRevokeRefusals(t *testing.T) {
	permissiveAuthority(t)
	fixture := newProvisionFixture(t, Options{})
	result, err := fixture.worker.Revoke(fixtureName, RevokeOptions{})
	if err != nil || !result.Revoked || result.Count != 0 {
		t.Fatalf("revoke on absent ledger = %+v, %v", result, err)
	}
	unknownProbe := "p6-00000000000000000000000000000000"
	if _, err := fixture.worker.Revoke(fixtureName, RevokeOptions{ProbeID: &unknownProbe}); provisionErrorCode(t, err) != ErrNotEnrolled {
		t.Fatalf("revoke unknown probe = %v", err)
	}
}

func TestLiveProofHTTPClient(t *testing.T) {
	permissiveAuthority(t)
	secretHex := strings.Repeat("0123456789abcdef", 4)
	probeID := "p6-00112233445566778899aabbccddeeff"
	var seenPath string
	var seenMethod string
	var seenBody []byte
	var signatureOK bool
	active := true
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seenPath, seenMethod = request.URL.Path, request.Method
		seenBody, _ = io.ReadAll(request.Body)
		key, keyErr := hex.DecodeString(secretHex)
		sent, sentErr := strconv.ParseInt(request.Header.Get("X-Remote-Probe-Sent-Epoch"), 10, 64)
		signatureOK = keyErr == nil && sentErr == nil && wire.VerifySignature(key, probeID,
			sent, request.Header.Get("X-Remote-Probe-Run"), 1, seenBody,
			request.Header.Get("X-Remote-Probe-Signature"))
		writer.Header().Set("Content-Type", "application/json")
		if active {
			writer.WriteHeader(http.StatusBadRequest)
			_, _ = writer.Write([]byte(`{"error":"invalid_body"}`))
			return
		}
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = writer.Write([]byte(`{"error":"unauthorized"}`))
	}))
	defer server.Close()
	port, err := strconv.Atoi(strings.TrimPrefix(server.URL, "http://127.0.0.1:"))
	if err != nil {
		t.Skipf("unexpected httptest address %q", server.URL)
	}
	if !LiveProof(port, probeID, secretHex, true) {
		t.Fatal("active live proof refused")
	}
	if !signatureOK {
		t.Fatal("live proof signature did not verify with the shared verifier")
	}
	if seenPath != wireIngestPath() || seenMethod != "POST" || string(seenBody) != "{}" {
		t.Fatalf("live proof request = %s %s %q", seenMethod, seenPath, seenBody)
	}
	if LiveProof(port, probeID, secretHex, false) {
		t.Fatal("active server confirmed a retirement proof")
	}
	active = false
	if !LiveProof(port, probeID, secretHex, false) {
		t.Fatal("retirement live proof refused")
	}
	if LiveProof(port, probeID, secretHex, true) {
		t.Fatal("retired secret confirmed as live")
	}
	if LiveProof(0, probeID, secretHex, true) {
		t.Fatal("invalid port confirmed")
	}
}

func stringPtr(value string) *string { return &value }
