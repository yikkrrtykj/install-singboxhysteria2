package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configengine"
)

// maxCredentialBytes bounds the descriptor read. A planned credential is two short
// strings; 64 KiB is far above any real value and keeps a wrong descriptor (a file, a
// terminal, a socket that never closes) from being read forever.
const maxCredentialBytes = 64 << 10

// secretEnvNames are the names a caller might reach for to pass a credential through the
// environment. The binary does not read them -- and, more importantly, refuses to run
// when they are set, because "we ignore it" leaves a credential sitting in
// /proc/<pid>/environ and in any child's inherited environment, while "we refuse" does
// not.
//
// The names themselves are not secrets; only their values would be.
var secretEnvNames = []string{
	"CM_PLAN_UUID", "CM_PLAN_PASSWORD",
	"SB_PLAN_UUID", "SB_PLAN_PASSWORD",
	"UM_CONFIG_UUID", "UM_CONFIG_PASSWORD",
}

// refuseSecretsInEnv fails when a credential-shaped variable is present.
func refuseSecretsInEnv() error {
	for _, name := range secretEnvNames {
		if _, ok := os.LookupEnv(name); ok {
			return fmt.Errorf(
				"um-config-txn: %s is set; a credential must arrive on a file descriptor, never in the environment",
				name)
		}
	}
	return nil
}

// fdCredentialSource supplies the planned credential from an inherited descriptor.
//
// It implements configengine.CredentialSource so the pair is created inside the
// generator and handed straight to the transform: nothing in this process ever holds the
// credential longer than the add itself.
type fdCredentialSource struct{ fd int }

// Credentials reads and validates one pair.
func (s fdCredentialSource) Credentials() (configengine.Credentials, error) {
	return readCredentialFD(s.fd)
}

// readCredentialFD reads the planned credential object from an inherited descriptor.
//
// The read is bounded and the error messages carry no bytes from the input: a malformed
// credential is still a credential, and an error that quotes it would put it in a log.
//
// Only POSIX address a descriptor by NUMBER. On Windows os.NewFile takes an OS HANDLE, so
// `os.NewFile(3)` there is not "the fourth descriptor" and reading it fails with "the
// handle is invalid" -- which is why the three standard descriptors are mapped explicitly
// and anything above them is refused rather than misread. Production is Linux; the Shell
// transport this mirrors is a POSIX one.
func readCredentialFD(fd int) (configengine.Credentials, error) {
	if fd < 0 {
		return configengine.Credentials{}, fmt.Errorf("um-config-txn: invalid credential descriptor %d", fd)
	}
	f, owned := descriptorFile(fd)
	if f == nil {
		return configengine.Credentials{}, fmt.Errorf("um-config-txn: descriptor %d is not an open file", fd)
	}
	if owned {
		defer f.Close()
	}

	data, err := io.ReadAll(io.LimitReader(f, maxCredentialBytes+1))
	if err != nil {
		return configengine.Credentials{}, fmt.Errorf(
			"um-config-txn: reading the credential from descriptor %d: %w", fd, err)
	}
	if len(data) > maxCredentialBytes {
		return configengine.Credentials{}, fmt.Errorf(
			"um-config-txn: the credential on descriptor %d is larger than %d bytes", fd, maxCredentialBytes)
	}
	return parseCredential(data)
}

// descriptorFile resolves a descriptor number to a file, reporting whether the caller owns
// the result (and must close it). The standard streams are borrowed, not owned.
func descriptorFile(fd int) (*os.File, bool) {
	switch fd {
	case 0:
		return os.Stdin, false
	case 1:
		return os.Stdout, false
	case 2:
		return os.Stderr, false
	}
	if runtime.GOOS == "windows" {
		// Not addressable by number on Windows; see readCredentialFD.
		return nil, false
	}
	return os.NewFile(uintptr(fd), "credential"), true
}

// parseCredential reproduces the shape check at the top of cm_add_candidate_planned:
// the object must carry a non-empty STRING uuid and password. The jq version rejects a
// number or a boolean with `($cred.uuid | type) != "string"`; decoding into *string
// rejects the same inputs, and using pointers keeps "absent" distinguishable from
// "present but empty" so both are refused for their own reason.
func parseCredential(data []byte) (configengine.Credentials, error) {
	var raw struct {
		UUID     *string `json:"uuid"`
		Password *string `json:"password"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return configengine.Credentials{}, errors.New(
			"um-config-txn: the planned credential is not a JSON object with string uuid and password fields")
	}
	if raw.UUID == nil || raw.Password == nil {
		return configengine.Credentials{}, errors.New(
			"um-config-txn: the planned credential must carry both a uuid and a password")
	}
	if *raw.UUID == "" || *raw.Password == "" {
		return configengine.Credentials{}, errors.New(
			"um-config-txn: the planned credential has an empty field")
	}
	return configengine.Credentials{UUID: *raw.UUID, Password: *raw.Password}, nil
}
