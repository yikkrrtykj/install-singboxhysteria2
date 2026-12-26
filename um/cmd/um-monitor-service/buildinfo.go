package main

// Build identity for the um-monitor-service COMPONENT artifact.
//
// This is deliberately a different thing from `--monitor-version`.
//
//   --monitor-version  the value recorded in the history database's `meta` row. It tracks
//                      monitor-v2/VERSION so a cutover can be audited against the Python
//                      release it replaced. An operator may legitimately override it, and
//                      it is a string about DATA COMPATIBILITY, not about these bytes.
//   --version          who THESE BYTES are: which component, which version, built from
//                      which commit and tree, for which architecture, with which Go
//                      toolchain, in which build class.
//
// The installer verifies a digest from SHA256SUMS before it runs anything, and then asks
// the binary who it is. A digest proves the bytes are the ones we published; the build
// identity proves the bytes are the release we intended to install. Either check alone is
// defeatable, so both exist. That is why `--version` may never be sourced from a flag the
// operator can set: a build identity an operator can rewrite is not an identity.
//
// The values are stamped at link time by um/scripts/build-release.sh with
// -ldflags "-X main.buildXxx=...". They stay at their unstamped defaults for a plain
// `go build`, and the release class REFUSES to report itself as a release unless every
// stamp is present -- see refuseUnstampedRelease below. An unstamped binary that printed
// a plausible-looking identity would be the one failure mode this file exists to prevent.

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strings"
)

// component is the fixed component name. It is a constant rather than a stamped variable
// because a build that could rename itself would let two different components share a
// release tag and an installer pin.
const component = "um-monitor-service"

// Stamped at link time. Defaults describe a local `go build`, never a release.
var (
	buildVersion = "dev"
	buildCommit  = ""
	buildTree    = ""
	buildClass   = "dev"
)

// buildIdentity is the machine-readable answer to `--version`.
//
// Every field the installer or an auditor needs is here, and nothing that would require
// the binary to be run inside a configured deployment: `--version` must answer on a host
// that has no data dir, no secret, no listener and no sing-box.
type buildIdentity struct {
	Component   string `json:"component"`
	Version     string `json:"version"`
	Commit      string `json:"source_commit"`
	Tree        string `json:"source_tree"`
	OS          string `json:"goos"`
	Arch        string `json:"architecture"`
	GoToolchain string `json:"go_toolchain"`
	BuildClass  string `json:"build_class"`
}

// identity assembles the answer from the stamps and the runtime.
//
// commit and tree are echoed as the empty string rather than a placeholder like
// "unknown" when unstamped: a placeholder reads like a fact, and a consumer that compared
// it to a manifest value would have to special-case it. Empty is unambiguous.
func identity() buildIdentity {
	return buildIdentity{
		Component:   component,
		Version:     buildVersion,
		Commit:      buildCommit,
		Tree:        buildTree,
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		GoToolchain: runtime.Version(),
		BuildClass:  buildClass,
	}
}

// missingReleaseStamps lists the stamps a release-class build must carry.
//
// A release artifact is one whose manifest claims a commit and a tree. If the binary
// cannot report the same commit and tree, the manifest is a claim the artifact does not
// support, and the only safe answer is to refuse rather than to print a half-identity that
// an installer might accept.
func missingReleaseStamps() []string {
	var missing []string
	if buildVersion == "" || buildVersion == "dev" {
		missing = append(missing, "version")
	}
	if buildCommit == "" {
		missing = append(missing, "source_commit")
	}
	if buildTree == "" {
		missing = append(missing, "source_tree")
	}
	sort.Strings(missing)
	return missing
}

// refuseUnstampedRelease returns a reason string when a build claims to be a release but
// was not stamped, and "" when the identity may be printed.
//
// This is checked even for a plain `--version` invocation, because the failure this
// prevents is precisely "an unstamped binary answering a version question". Refusing
// loudly on stdout would be worse than useless: an installer that parsed the refusal as
// JSON would fail in a confusing way, so the refusal goes to stderr and the exit code is
// non-zero.
func refuseUnstampedRelease() string {
	if buildClass != "release" {
		return ""
	}
	missing := missingReleaseStamps()
	if len(missing) == 0 {
		return ""
	}
	return fmt.Sprintf(
		"build class is release but %s %s not stamped; this binary cannot identify itself",
		strings.Join(missing, ", "), map[bool]string{true: "is", false: "are"}[len(missing) == 1])
}

// writeIdentity prints the identity as one line of JSON.
//
// One line, not pretty-printed: the output is a contract for `jq` and for a shell `read`,
// and a multi-line document forces every consumer to know how to join it. Key order is
// fixed by the struct, so the line is stable across builds of the same version.
func writeIdentity(w io.Writer) error {
	encoded, err := json.Marshal(identity())
	if err != nil {
		return fmt.Errorf("encode build identity: %w", err)
	}
	if _, err := fmt.Fprintf(w, "%s\n", encoded); err != nil {
		return fmt.Errorf("write build identity: %w", err)
	}
	return nil
}
