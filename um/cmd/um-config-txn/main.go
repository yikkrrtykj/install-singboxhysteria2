// Command um-config-txn exposes the canonical server-config transaction STEPS to the
// Shell orchestrator in lib/client-management.sh.
//
// # WHAT THIS BINARY IS NOT
//
// It is not a commit engine. It does not take config.lock, it does not write the phase
// journal, it does not reload sing-box, it does not run the health check and it does not
// print 配置已提交. Those stay in `commit_server_config`, which remains the only
// orchestrator. The reason is measured and recorded in internal/configtxn: the journal
// hook is a Shell FUNCTION in one process, and a child process that does not host it
// writes no journal entry while still reporting success. A Go orchestrator would
// therefore produce transactions with an empty journal and no way to notice.
//
// So this binary is a library with a command line: each invocation performs exactly one
// step, reports whether it worked, and exits.
//
// # STDOUT IS THE DOCUMENT
//
// Every command reserves stdout for document bytes and writes diagnostics to stderr. A
// refused operation emits ZERO bytes on stdout. That is a property the caller can rely
// on and the tests assert, because the dangerous failure is not "the add failed" -- it is
// "the add failed and still left something that looked like a candidate".
//
// # CREDENTIALS ARRIVE ON A FILE DESCRIPTOR
//
// The planned credential is read from an inherited descriptor (--cred-fd, default 8),
// never from argv and never from the environment. There is no flag that accepts a uuid or
// a password: `--password ...` is an unknown flag and exits 2. The environment is checked
// explicitly as well, because "we do not read it" and "we refuse to run when it is there"
// are different promises and only the second one is testable.
//
// This mirrors cm_add_candidate_planned, which passes the credential object as jq's MAIN
// INPUT over an FD so that jq's argv holds only a path and a client name.
//
// # EXIT CODES
//
//	0  the step succeeded
//	1  the step failed: an I/O error, or an audit that could not run at all
//	2  usage error
//	3  refused: the request is not committable and nothing was produced
//
// The 1/3 split is the distinction `commit_server_config` already makes between
// "candidate 结构审计执行失败" (the engine is broken) and "candidate 结构一致性检查失败"
// (this candidate is wrong). Collapsing them would report a broken deployment as a bad
// client name.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configengine"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configtxn"
)

const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
	exitRefused = 3
	// exitUnverified means the step RAN and the result could not be confirmed. For
	// `replace` that is not the same as failing: the rename already happened, so the
	// live file is the new one and the caller must roll back rather than return.
	// Reporting this as a plain failure would leave a config in place that nobody
	// verified, while the caller believed nothing had changed.
	exitUnverified = 4
)

// usageError is a caller mistake, not a step failure. It exists so main can exit 2
// without guessing from an error string.
type usageError struct{ err error }

func (u usageError) Error() string { return u.err.Error() }
func (u usageError) Unwrap() error { return u.err }

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(exitUsage)
	}
	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "version":
		err = runVersion(args)
	case "add":
		err = runAdd(args)
	case "delete":
		err = runDelete(args)
	case "audit":
		err = runAudit(args)
	case "digest":
		err = runDigest(args)
	case "planned-digest":
		err = runPlannedDigest(args)
	case "names":
		err = runNames(args)
	case "list":
		err = runList(args)
	case "credentials":
		err = runCredentials(args)
	case "render-mihomo":
		err = runRenderMihomo(args)
	case "backup":
		err = runBackup(args)
	case "replace":
		err = runReplace(args)
	case "restore":
		err = runRestore(args)
	case "verify":
		err = runVerify(args)
	case "cleanup":
		err = runCleanup(args)
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "um-config-txn: unknown command %q\n", os.Args[1])
		usage()
		os.Exit(exitUsage)
	}
	os.Exit(exitCode(err))
}

// version is stamped by the release build (-ldflags -X main.version=...). It stays "dev"
// for a local `go build`, which is the value the installer REFUSES: a binary that cannot
// name its own release is a binary nobody can pin, so it must never be deployed as one.
var version = "dev"

// runVersion prints one machine-readable line. The installer compares the FIRST FIELD
// against the version it expected to install, so the format is a contract, not a
// convenience: changing the field order would silently turn the check into a no-op.
func runVersion(args []string) error {
	if len(args) != 0 {
		return usageError{errors.New("version takes no arguments")}
	}
	fmt.Fprintf(os.Stdout, "%s %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
	return nil
}

// exitCode maps an error onto the documented contract. The only errors that mean
// "refused" are the two sentinels the libraries define for it; everything else is a
// failure, because guessing "refused" for an unclassified error would hide a broken
// engine behind a plausible-sounding refusal.
func exitCode(err error) int {
	var ue usageError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &ue):
		report(err)
		return exitUsage
	case errors.Is(err, configtxn.ErrNotCommittable),
		errors.Is(err, configengine.ErrCandidateNotGenerated):
		report(fmt.Errorf("refused: %w", err))
		return exitRefused
	case errors.Is(err, configtxn.ErrUnverifiable):
		report(fmt.Errorf("unverified: %w", err))
		return exitUnverified
	default:
		report(err)
		return exitFailure
	}
}

// report writes one diagnostic line to stderr, adding the command prefix only when the
// error does not already carry it. Without this a wrapped library error reads
// "um-config-txn: um-config-txn: ...", which looks like two failures.
func report(err error) {
	msg := err.Error()
	if !strings.HasPrefix(msg, "um-config-txn:") {
		msg = "um-config-txn: " + msg
	}
	fmt.Fprintln(os.Stderr, msg)
}

func usage() {
	fmt.Fprint(os.Stderr, `um-config-txn -- the steps of the server-config transaction, for the Shell orchestrator.

The Shell keeps the lock, the journal, the reload and the 配置已提交 marker. This binary
performs one step per invocation and reserves stdout for document bytes.

  add      --config <cfg> --name <n> [--out <path>] [--cred-fd 8]
  delete   --config <cfg> --name <n> [--out <path>]
  audit    <candidate>
  digest   --config <cfg> --name <n>
  planned-digest [--cred-fd 8]
  names    --config <cfg> --inbound reality|hy2|<tag>     one name per line, "" if unnamed
  list     --config <cfg> [--reserved legacy]             {"clients":[...],"truncated":}
  credentials --config <cfg> --name <n>                   uuid, newline, password
  render-mihomo --config <cfg> --state <state> --name <n>  the canonical Mihomo YAML
  backup   <live> <backup>
  replace  [--expect-sha256 <hex>] <candidate> <live>
  restore  <backup> <live> [mode]        mode defaults to 0600
  verify   <live>
  cleanup  <path>...
  version                                "<release> <goos>/<goarch>" on one line

Every command is READ-ONLY except add/delete (they write a candidate path or stdout),
backup, replace, restore and cleanup. None takes config.lock, journals, or reloads: those
stay in the Shell orchestrator.

Credentials arrive on the inherited descriptor only for the PLANNED pair; there is no flag
that takes a uuid or a password. "credentials" and "render-mihomo" read the stored pair
from the document, which is the sanctioned delivery boundary the Shell already has.
Exit: 0 ok, 1 failure, 2 usage, 3 refused (nothing produced),
4 unverified (the step ran and its result could not be confirmed; for "replace" the
caller must roll back, because the rename already happened).
`)
}

// newFlagSet returns a flag set that reports to stderr and never writes to stdout, so
// the "stdout is the document" invariant survives a typo.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageError{err}
	}
	return nil
}
