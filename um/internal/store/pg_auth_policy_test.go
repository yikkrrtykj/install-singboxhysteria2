//go:build linux || windows || darwin

package store

// E6.2 / E6.3 — the PostgreSQL listener and authentication policy must be the reviewed
// shape, and this must be ASSERTED rather than assumed.
//
// Contract gate text:
//
//	E6.2 "`pg_hba.conf` dumped and diffed to the reviewed policy; no `trust`/`md5` for
//	       the app role; SCRAM verified"
//	E6.3 "No public PG listener: `listen_addresses` loopback only, no firewall opening,
//	       no tunnel hostname, no container port"
//
// What can be proven from a process is: the effective `listen_addresses`, the effective
// `password_encryption`, that the REVIEWED policy artifact is strong, and — when the
// operator supplies the live data directory — that the live policy matches it. The
// deployment-only claims (firewall, tunnel, container ports) are stated honestly in the
// acceptance matrix as out of scope here.
//
//	UM_E_PGDATA=<data dir>   enables the live diff; without it that half SKIPS explicitly.

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// requireDeploymentShapedCluster marks these gates as needing a cluster configured the
// way a DEPLOYMENT configures it.
//
// CI runs PostgreSQL in a service container that must listen broadly for the job to
// reach it, so asserting "loopback only" there would be a false failure. These checks
// therefore run only when the operator opts in, against a cluster that is meant to look
// like production.
func requireDeploymentShapedCluster(t *testing.T) {
	t.Helper()
	if strings.TrimSpace(os.Getenv("UM_E_DEPLOYMENT_POLICY")) != "1" {
		t.Skip("UM_E_DEPLOYMENT_POLICY not set: this gate asserts a deployment-shaped " +
			"cluster (loopback listener, SCRAM, reviewed pg_hba), not a CI service container")
	}
}

func TestListenerIsLoopbackOnly(t *testing.T) {
	requireDeploymentShapedCluster(t)
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("listener policy is a PostgreSQL property")
	}
	ctx := context.Background()
	st := OpenForTestOnly(t)

	var listen string
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT setting FROM pg_settings WHERE name = 'listen_addresses'`).Scan(&listen); err != nil {
		t.Fatalf("read listen_addresses: %v", err)
	}
	trimmed := strings.TrimSpace(listen)
	if trimmed == "" || trimmed == "*" || trimmed == "0.0.0.0" || trimmed == "::" {
		t.Fatalf("listen_addresses = %q: the Center's database must never listen on a "+
			"public interface (gate E6.3)", listen)
	}
	for _, entry := range strings.Split(trimmed, ",") {
		host := strings.TrimSpace(entry)
		if host == "" {
			continue
		}
		if !isLoopbackHost(host) {
			t.Fatalf("listen_addresses contains %q, which is not loopback "+
				"(allowed: 127.0.0.1, ::1, localhost) — gate E6.3", host)
		}
	}
	t.Logf("listen_addresses = %q (loopback only)", listen)
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1", "127.0.0.1/32":
		return true
	}
	return false
}

func TestPasswordEncryptionIsSCRAM(t *testing.T) {
	requireDeploymentShapedCluster(t)
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("password_encryption is a PostgreSQL property")
	}
	ctx := context.Background()
	st := OpenForTestOnly(t)
	var mode string
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT setting FROM pg_settings WHERE name = 'password_encryption'`).Scan(&mode); err != nil {
		t.Fatalf("read password_encryption: %v", err)
	}
	if mode != "scram-sha-256" {
		t.Fatalf("password_encryption = %q, want scram-sha-256 (gate E6.2 forbids the "+
			"weaker md5/plain modes for the application role)", mode)
	}
	t.Logf("password_encryption = %s", mode)
}

// reviewedHBAPath is the shipped, reviewed policy artifact.
func reviewedHBAPath(t *testing.T) string {
	t.Helper()
	// package dir: um/internal/store → repo root is ../../..
	path := filepath.Join("..", "..", "deploy", "postgres", "pg_hba.reviewed.conf")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the reviewed pg_hba policy is missing at %s: gate E6.2 diffs against it, "+
			"so it must exist in the repo", path)
	}
	return path
}

// activeHBARules returns the non-comment, non-blank rules of a pg_hba file, normalised so
// that whitespace differences do not create false diffs.
func activeHBARules(raw string) []string {
	var rules []string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		rules = append(rules, strings.Join(strings.Fields(trimmed), " "))
	}
	sort.Strings(rules)
	return rules
}

// TestReviewedHBAPolicyIsStrong asserts the SHIPPED policy artifact has no weak method
// and no public address. This half always runs.
func TestReviewedHBAPolicyIsStrong(t *testing.T) {
	raw, err := os.ReadFile(reviewedHBAPath(t))
	if err != nil {
		t.Fatalf("read reviewed policy: %v", err)
	}
	rules := activeHBARules(string(raw))
	if len(rules) == 0 {
		t.Fatal("the reviewed pg_hba policy has no active rule, so 'no weak rule' would be " +
			"vacuous")
	}
	for _, rule := range rules {
		fields := strings.Fields(rule)
		method := fields[len(fields)-1]
		// POSITIVE form: only SCRAM is acceptable. An independent review noted that a
		// blocklist (trust/md5/password) would happily accept `cert` or `peer`, so "SCRAM
		// only" was never actually asserted.
		if method != "scram-sha-256" {
			t.Fatalf("the REVIEWED policy uses %q; only scram-sha-256 is acceptable "+
				"(gate E6.2 requires SCRAM, not merely `not trust/md5`) : %s", method, rule)
		}
		// Only `host*` rules carry an ADDRESS field:
		//   local   DATABASE USER METHOD                  (4 fields)
		//   host    DATABASE USER ADDRESS METHOD          (5 fields)
		ruleType := fields[0]
		if ruleType == "host" || ruleType == "hostssl" || ruleType == "hostnossl" {
			if len(fields) < 5 {
				t.Fatalf("malformed host rule in the reviewed policy: %s", rule)
			}
			address := fields[3]
			// Only loopback CIDRs are allowed, because the listener is loopback-only.
			if address != "127.0.0.1/32" && address != "::1/128" {
				t.Fatalf("the reviewed policy grants a non-loopback address %q: %s",
					address, rule)
			}
		}
	}
	t.Logf("reviewed policy: %d rule(s), SCRAM only, loopback only", len(rules))
}

// TestLiveHBAMatchesReviewedPolicy diffs a LIVE cluster's pg_hba.conf against the
// reviewed artifact. It needs the data directory on this host.
func TestLiveHBAMatchesReviewedPolicy(t *testing.T) {
	requireDeploymentShapedCluster(t)
	pgdata := strings.TrimSpace(os.Getenv("UM_E_PGDATA"))
	if pgdata == "" {
		t.Skip("UM_E_PGDATA not set: the live diff needs the data directory on this host")
	}
	livePath := filepath.Join(pgdata, "pg_hba.conf")
	liveRaw, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatalf("read live pg_hba.conf: %v", err)
	}
	reviewedRaw, err := os.ReadFile(reviewedHBAPath(t))
	if err != nil {
		t.Fatalf("read reviewed policy: %v", err)
	}
	live := activeHBARules(string(liveRaw))
	reviewed := activeHBARules(string(reviewedRaw))

	if strings.Join(live, "\n") != strings.Join(reviewed, "\n") {
		t.Fatalf("the live pg_hba.conf DIVERGES from the reviewed policy (gate E6.2 requires "+
			"them to match).\n--- live (%d rules) ---\n%s\n--- reviewed (%d rules) ---\n%s",
			len(live), strings.Join(live, "\n"), len(reviewed), strings.Join(reviewed, "\n"))
	}
	t.Logf("live pg_hba.conf matches the reviewed policy (%d rules)", len(live))
}
