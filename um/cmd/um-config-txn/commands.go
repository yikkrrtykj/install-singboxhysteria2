package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configengine"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configtxn"
)

// loadDocument reads and parses a configuration. The error never quotes the document:
// the file carries every client's uuid and password, and a parse failure is exactly the
// moment a caller is most tempted to print it.
func loadDocument(path string) (*configengine.Value, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("um-config-txn: reading %s: %w", path, err)
	}
	doc, err := configengine.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("um-config-txn: %s is not valid JSON: %w", path, err)
	}
	return doc, nil
}

// writeDocument writes candidate bytes either to stdout or to a protected temp file
// renamed into place.
//
// The temp file matters: a candidate holds credentials, so it must never exist with a
// wider mode, and it must never be observed half-written. os.CreateTemp gives 0600 and a
// name in the TARGET directory, so the rename cannot cross a filesystem.
func writeDocument(path string, data []byte) error {
	if path == "" {
		if _, err := os.Stdout.Write(data); err != nil {
			return fmt.Errorf("um-config-txn: writing the candidate to stdout: %w", err)
		}
		return nil
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("um-config-txn: creating a temp candidate in %s: %w", dir, err)
	}
	tmp := f.Name()
	fail := func(cause error) error {
		f.Close()
		os.Remove(tmp)
		return cause
	}
	if _, err := f.Write(data); err != nil {
		return fail(fmt.Errorf("um-config-txn: writing the candidate: %w", err))
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(fmt.Errorf("um-config-txn: setting 0600 on the candidate: %w", err))
	}
	if err := f.Sync(); err != nil {
		return fail(fmt.Errorf("um-config-txn: syncing the candidate: %w", err))
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("um-config-txn: closing the candidate: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("um-config-txn: moving the candidate into %s: %w", path, err)
	}
	return nil
}

func runAdd(args []string) error {
	fs := newFlagSet("add")
	configPath := fs.String("config", "", "live server config to read (never modified)")
	name := fs.String("name", "", "client name to add")
	out := fs.String("out", "", "write the candidate here instead of stdout")
	credFD := fs.Int("cred-fd", 8, "inherited descriptor carrying the planned credential")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *configPath == "" || *name == "" {
		return usageError{errors.New("add needs --config and --name")}
	}
	if err := refuseSecretsInEnv(); err != nil {
		return err
	}
	doc, err := loadDocument(*configPath)
	if err != nil {
		return err
	}
	// The refusal is judged HERE, before the generator runs, so that exit 3 keeps its
	// precise meaning: the request was evaluated and rejected. If these checks were left
	// to the generator, its ErrCandidateNotGenerated would also cover "no credential
	// source", and a broken engine would be reported as a bad client name.
	if code, ok := configengine.AddableClientName(*name); !ok {
		return fmt.Errorf("%w: %s", configengine.ErrCandidateNotGenerated, code)
	}
	if ok, problems, err := configengine.Consistent(doc); err != nil {
		return fmt.Errorf("um-config-txn: the live configuration could not be audited: %w", err)
	} else if !ok {
		return fmt.Errorf("%w: the live configuration is inconsistent (%s)",
			configengine.ErrCandidateNotGenerated, configtxn.SummariseProblems(problems))
	}
	if configengine.NameExists(doc, *name) {
		return fmt.Errorf("%w: %s", configengine.ErrCandidateNotGenerated, configengine.CodeNameExists)
	}

	candidate, err := configengine.GenerateAddCandidate(doc, *name, fdCredentialSource{fd: *credFD})
	if err != nil {
		return err
	}
	return writeDocument(*out, candidate)
}

func runDelete(args []string) error {
	fs := newFlagSet("delete")
	configPath := fs.String("config", "", "live server config to read (never modified)")
	name := fs.String("name", "", "client name to delete")
	out := fs.String("out", "", "write the candidate here instead of stdout")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *configPath == "" || *name == "" {
		return usageError{errors.New("delete needs --config and --name")}
	}
	doc, err := loadDocument(*configPath)
	if err != nil {
		return err
	}
	candidate, err := configengine.GenerateDeleteCandidate(doc, *name)
	if err != nil {
		return err
	}
	return writeDocument(*out, candidate)
}

func runAudit(args []string) error {
	if len(args) != 1 {
		return usageError{errors.New("audit needs exactly one candidate path")}
	}
	return configtxn.Default().AuditCandidate(args[0])
}

func runDigest(args []string) error {
	fs := newFlagSet("digest")
	configPath := fs.String("config", "", "config holding the stored credential")
	name := fs.String("name", "", "client name")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *configPath == "" || *name == "" {
		return usageError{errors.New("digest needs --config and --name")}
	}
	doc, err := loadDocument(*configPath)
	if err != nil {
		return err
	}
	cred, err := configengine.GetCredentials(doc, *name)
	if err != nil {
		return err
	}
	digest, err := configengine.CredentialDigest(cred.UUID, cred.Password)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, digest)
	return nil
}

func runPlannedDigest(args []string) error {
	fs := newFlagSet("planned-digest")
	credFD := fs.Int("cred-fd", 8, "inherited descriptor carrying the planned credential")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := refuseSecretsInEnv(); err != nil {
		return err
	}
	cred, err := readCredentialFD(*credFD)
	if err != nil {
		return err
	}
	digest, err := configengine.CredentialDigest(cred.UUID, cred.Password)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, digest)
	return nil
}

func runBackup(args []string) error {
	if len(args) != 2 {
		return usageError{errors.New("backup needs a live path and a backup path")}
	}
	return configtxn.Default().Backup(args[0], args[1])
}

func runReplace(args []string) error {
	fs := newFlagSet("replace")
	// --expect-sha256 is the digest of the candidate the CALLER validated with the real
	// sing-box check. It is optional so the step is usable on its own, but the production
	// orchestrator always supplies it: without it, "we validated a candidate" and "we
	// committed the file we validated" are different claims.
	expect := fs.String("expect-sha256", "", "digest of the candidate bytes the caller validated")
	// Flags must precede the positional arguments; the caller does exactly that.
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return usageError{errors.New("replace needs a candidate path and a live path")}
	}
	pos := fs.Args()
	return configtxn.Default().Replace(pos[0], pos[1], configtxn.ReplaceOptions{ExpectSHA256: *expect})
}

func runRestore(args []string) error {
	if len(args) < 2 || len(args) > 3 {
		return usageError{errors.New("restore needs a backup path, a live path and an optional mode")}
	}
	mode := "0600"
	if len(args) == 3 {
		mode = args[2]
	}
	perm, err := parseMode(mode)
	if err != nil {
		return err
	}
	return configtxn.Default().Restore(args[0], args[1], perm)
}

// parseMode accepts only the three modes the product uses. A wrong mode is a caller
// mistake, so it is a usage error rather than a step failure: exit 1 would suggest the
// filesystem refused something.
func parseMode(s string) (os.FileMode, error) {
	switch s {
	case "0600", "600":
		return 0o600, nil
	case "0644", "644":
		return 0o644, nil
	case "0755", "755":
		return 0o755, nil
	}
	return 0, usageError{fmt.Errorf("restore mode %q is not one of 0600, 0644, 0755", s)}
}

func runVerify(args []string) error {
	if len(args) != 1 {
		return usageError{errors.New("verify needs exactly one live path")}
	}
	return configtxn.Default().VerifyLive(args[0])
}

func runCleanup(args []string) error {
	if len(args) == 0 {
		return usageError{errors.New("cleanup needs at least one path")}
	}
	configtxn.Default().Cleanup(args...)
	return nil
}
