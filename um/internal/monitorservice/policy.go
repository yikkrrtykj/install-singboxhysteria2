package monitorservice

// The run id and the listener policy.
//
// Two small things that look like details and are not:
//
//   - The run id makes restart boundaries visible in the timeline. It is random
//     and non-secret: it exists so a reader can tell "the monitor restarted here"
//     from "the monitor kept running and the network changed".
//   - The loopback rule is what keeps a local dashboard local. It is enforced by
//     the RUNTIME, not by the flag parser, because a caller that constructs a
//     Config directly must get the same refusal.

import (
	"crypto/rand"
	"encoding/hex"

	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorauth"
)

// newRunID returns a 32-hex run token.
func newRunID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// LoopbackListen reports whether an address keeps the listener local.
//
// An empty address is NOT loopback: Go's ":9191" binds every interface, and
// treating "" as local would silently publish the dashboard to the network.
func LoopbackListen(address string) bool {
	switch strings.TrimSpace(address) {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}

// RemoteGate is the set of facts a non-loopback listener requires.
//
// It is data rather than a chain of ifs so the entry point can report ALL the
// missing pieces at once. An operator who fixes one problem only to be told about
// the next one tends to stop reading.
type RemoteGate struct {
	TLSConfigured      bool
	TLSVerifies        bool
	WhitelistNonEmpty  bool
	PasswordConfigured bool
	RecoveryConfigured bool
}

// Problems lists the refusals in the order the oracle lists them.
func (g RemoteGate) Problems() []string {
	var problems []string
	if !g.TLSConfigured {
		problems = append(problems, "TLS is not configured (--tls-cert/--tls-key)")
	} else if !g.TLSVerifies {
		problems = append(problems, "TLS material is unusable")
	}
	if !g.WhitelistNonEmpty {
		problems = append(problems, "the IP whitelist is empty")
	}
	if !g.PasswordConfigured {
		problems = append(problems, "the admin password is not configured")
	}
	if !g.RecoveryConfigured {
		problems = append(problems, "the recovery key is not configured")
	}
	return problems
}

// RefuseRemoteStart returns a single error listing every problem, or nil.
func RefuseRemoteStart(gate RemoteGate) error {
	problems := gate.Problems()
	if len(problems) == 0 {
		return nil
	}
	return &RemoteRefusal{Problems: problems}
}

// RemoteRefusal is the "refusing to start remote listener" error.
//
// It carries one sanitized sentence per problem and nothing else: no paths, no
// certificate subjects, no key material. The entry point prints them one per line
// the way the oracle does.
type RemoteRefusal struct {
	Problems []string
}

func (e *RemoteRefusal) Error() string {
	return "refusing to start remote listener: " + strings.Join(e.Problems, "; ")
}

// ValidateListen refuses a port that cannot be bound.
func ValidateListen(address string, port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("monitorservice: port %d is out of range", port)
	}
	trimmed := strings.TrimSpace(address)
	if trimmed == "" {
		// ":9191" binds every interface. That is never what a local dashboard
		// wants, and accepting it here would make the loopback rule bypassable by
		// leaving a flag empty.
		return errors.New("monitorservice: listen address is required (use 127.0.0.1)")
	}
	if net.ParseIP(trimmed) == nil && trimmed != "localhost" {
		// A hostname would be resolved at bind time, and a resolution that changes
		// between the gate check and the bind is a policy bypass. Only literals and
		// the documented localhost name are accepted.
		return fmt.Errorf("monitorservice: listen address %q is not an IP literal", address)
	}
	return nil
}

// DataDirEnv is the environment variable that names the state directory, kept
// identical to the oracle's so a deployment's existing configuration keeps
// working unchanged during the cutover.
const DataDirEnv = "SINGBOX_MONITOR_DATA_DIR"

// AccessStore looks for the access data the Python deployment already wrote.
//
// The cutover must not force every operator to re-run setup: the existing files
// are the input, and this only READS them. A missing file means the gate reports
// the corresponding piece as absent, which a loopback start does not care about
// and a remote start refuses.
type AccessStore struct {
	dir string
}

// NewAccessStore names the directory holding access.json and auth.json.
func NewAccessStore(dataDir string) AccessStore { return AccessStore{dir: dataDir} }

// AccessPath is the whitelist document.
func (a AccessStore) AccessPath() string { return filepath.Join(a.dir, "access.json") }

// AuthPath is the credential document.
func (a AccessStore) AuthPath() string { return filepath.Join(a.dir, "auth.json") }

// WhitelistNonEmpty reports whether the whitelist has at least one entry.
//
// The decision is delegated to LoadAccessPolicy rather than re-parsed here. That is
// not tidiness: the gate and the request-time decision must agree about what counts as
// a whitelist entry, and two readers of the same file drift the first time one of them
// learns a shape the other does not. A document this package cannot read is reported
// as "not configured" rather than being repaired, because silently replacing an
// operator's access policy is worse than refusing to start remotely.
func (a AccessStore) WhitelistNonEmpty() bool {
	return LoadAccessPolicy(a.dir).Status().Entries > 0
}

// CredentialsConfigured reports whether auth.json holds a password hash and a
// recovery-key hash. Both are required for a remote listener.
//
// The parse is delegated to monitorauth, which is the ONE reader of that document. A
// second reader here once looked for `password_hash`/`recovery_key_hash` keys that the
// Python AuthStore has never written: on a correctly configured deployment it reported
// both credentials absent and refused the remote listener. Delegating is what keeps
// the gate and the login route agreeing about what "configured" means.
func (a AccessStore) CredentialsConfigured() (password bool, recovery bool) {
	store, err := monitorauth.Open(a.dir, monitorauth.Options{})
	if err != nil {
		return false, false
	}
	return store.PasswordConfigured(), store.RecoveryConfigured()
}

// GateFor assembles the remote gate from the existing deployment's files.
//
// TLS is reported by the caller: it is a pair of paths the operator passes, and
// this store has no opinion about them.
func (a AccessStore) GateFor(tlsConfigured, tlsVerifies bool) RemoteGate {
	password, recovery := a.CredentialsConfigured()
	return RemoteGate{
		TLSConfigured:      tlsConfigured,
		TLSVerifies:        tlsVerifies,
		WhitelistNonEmpty:  a.WhitelistNonEmpty(),
		PasswordConfigured: password,
		RecoveryConfigured: recovery,
	}
}
