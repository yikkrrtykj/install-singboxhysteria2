package main

// Version identity and the TLS gate for a non-loopback listener.
//
// The TLS half is here rather than in `monitorservice` because it needs `crypto/tls`
// to actually LOAD the material. A gate that only checked that two file paths were
// non-empty would green-light a listener that fails on its first handshake, which
// is the worst possible time to find out.

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorservice"
)

// version is the reported monitor.component_version. It tracks monitor-v2/VERSION
// so a cutover can be audited against the release it replaced.
const version = "0.7.0-rc"

// tlsResult is the outcome of loading the operator's certificate pair.
type tlsResult struct {
	configured bool
	verifies   bool
	config     *tls.Config
	// problem is a sanitized sentence: no paths, no subjects, no key material.
	problem string
}

// loadTLS loads the pair, without ever echoing what it read.
func loadTLS(certPath, keyPath string) tlsResult {
	if certPath == "" || keyPath == "" {
		return tlsResult{}
	}
	result := tlsResult{configured: true}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		// The error text can carry a path, so it is classified rather than printed.
		result.problem = classifyTLSError(err)
		return result
	}
	// A pair that loads but carries no leaf is not usable material; the handshake
	// would fail later with a less actionable message.
	if len(pair.Certificate) == 0 {
		result.problem = "TLS material contains no certificate"
		return result
	}
	result.verifies = true
	result.config = &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
	}
	return result
}

// classifyTLSError maps a load failure to a closed sentence.
func classifyTLSError(err error) string {
	var pathError *os.PathError
	switch {
	case errors.As(err, &pathError):
		return "TLS material is unusable: file cannot be read"
	case strings.Contains(err.Error(), "no such file"):
		return "TLS material is unusable: file is missing"
	case strings.Contains(err.Error(), "private key"):
		return "TLS material is unusable: the key does not match the certificate"
	default:
		return "TLS material is unusable"
	}
}

// remoteGate assembles the full gate for a non-loopback listener.
//
// The TLS result is passed in rather than loaded here so the entry point can report
// the gate and use the loaded config for the listener from one load, instead of
// reading the operator's key material twice.
func gateForRemote(dataDir string, tlsState tlsResult) monitorservice.RemoteGate {
	gate := monitorservice.NewAccessStore(dataDir).GateFor(
		tlsState.configured, tlsState.verifies)
	return gate
}

// remoteGate loads the operator's TLS material and assembles the gate.
//
// It returns the loaded config as well as the gate so the caller that mounts the
// listener uses the SAME material the gate judged -- loading twice would let the
// gate approve one pair and the listener serve another.
func remoteGate(dataDir, certPath, keyPath string) (monitorservice.RemoteGate, tlsResult, error) {
	tlsState := loadTLS(certPath, keyPath)
	gate := gateForRemote(dataDir, tlsState)
	if tlsState.problem != "" {
		return gate, tlsState, errors.New(tlsState.problem)
	}
	return gate, tlsState, nil
}

var _ = fmt.Sprintf
