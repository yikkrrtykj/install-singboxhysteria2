// Command um-agent runs the UM-B3 node agent for Linux VPS and Windows
// terminal nodes. It is a thin CLI over the shared internal/agent runtime; the
// platform build selects the read-only collector.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/agent"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/linuxobs"
)

// version is the reported agent.version. 1.1.0 is the first revision that
// understands the optional rev-7 collect.monitor_export switch; the center only
// emits that switch to agents reporting >= center.MinMonitorExportAgentVersion
// (OD-LT-14), so this constant and the minimum must move together.
const version = "1.1.0"

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

type commonFlags struct {
	stateDir  string
	centerURL string
	nodeClass string
	// monitorExportFile is the operator-local fixed absolute path of the optional
	// monitor-v2 read-only traffic export. It is never accepted from center
	// config; empty disables the local read path even when the center source is
	// enabled (the report then carries an honest unavailable observation).
	monitorExportFile string
	// The expected POSIX owner/group/mode of the export are local operator
	// flags, never center-supplied. When monitorExportFile is set, ALL THREE
	// must be present and valid (non-root owner UID > 0, dedicated export group
	// GID > 0, exact octal mode 0640); missing or malformed values fail closed
	// so the export source is not collected (no no-check compatibility bypass).
	monitorExportOwnerUIDText string
	monitorExportGroupGIDText string
	monitorExportModeText     string
}

func addCommon(fs *flag.FlagSet, c *commonFlags) {
	fs.StringVar(&c.stateDir, "state-dir", envOr("UM_AGENT_STATE_DIR", ""), "owner-only agent state directory")
	fs.StringVar(&c.centerURL, "center", envOr("UM_AGENT_CENTER_URL", ""), "center ingest base URL")
	fs.StringVar(&c.nodeClass, "node-class", envOr("UM_AGENT_NODE_CLASS", ""), "linux_vps or windows_terminal")
	fs.StringVar(&c.monitorExportFile, "monitor-export-file", envOr("UM_AGENT_MONITOR_EXPORT_FILE", ""),
		"optional fixed absolute path of the monitor-v2 read-only traffic export (linux_vps only; empty disables)")
	fs.StringVar(&c.monitorExportOwnerUIDText, "monitor-export-owner-uid", envOr("UM_AGENT_MONITOR_EXPORT_OWNER_UID", ""),
		"required non-root numeric owner uid of the export when monitor-export-file is set (fail-closed if missing/invalid)")
	fs.StringVar(&c.monitorExportGroupGIDText, "monitor-export-group-gid", envOr("UM_AGENT_MONITOR_EXPORT_GROUP_GID", ""),
		"required dedicated numeric export group gid when monitor-export-file is set (fail-closed if missing/invalid)")
	fs.StringVar(&c.monitorExportModeText, "monitor-export-mode", envOr("UM_AGENT_MONITOR_EXPORT_MODE", ""),
		"required exact octal POSIX mode of the export when monitor-export-file is set (must be 0640; fail-closed if missing/invalid)")
}

func (c commonFlags) validate() error {
	if strings.TrimSpace(c.stateDir) == "" {
		return errors.New("--state-dir is required")
	}
	if strings.TrimSpace(c.centerURL) == "" {
		return errors.New("--center is required")
	}
	if c.nodeClass != "linux_vps" && c.nodeClass != "windows_terminal" {
		return errors.New("--node-class must be linux_vps or windows_terminal")
	}
	return nil
}

// resolveMonitorExportAuth parses and validates the required local POSIX source
// authorization config when monitor-export-file is set. It never falls back to
// a skip-check zero value on empty, negative, zero (root), overflow, non-octal
// or non-0640 input.
func (c commonFlags) resolveMonitorExportAuth() (ownerUID, groupGID int, mode uint32, err error) {
	uid, err := parsePositivePOSIXID(c.monitorExportOwnerUIDText)
	if err != nil {
		return 0, 0, 0, errors.New("invalid or missing monitor export owner uid")
	}
	gid, err := parsePositivePOSIXID(c.monitorExportGroupGIDText)
	if err != nil {
		return 0, 0, 0, errors.New("invalid or missing monitor export group gid")
	}
	parsedMode, err := parseMonitorExportMode(c.monitorExportModeText)
	if err != nil {
		return 0, 0, 0, errors.New("invalid or missing monitor export mode (must be 0640)")
	}
	return int(uid), int(gid), parsedMode, nil
}

func parsePositivePOSIXID(raw string) (uint32, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("missing")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-decimal")
		}
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 || v > math.MaxUint32 {
		return 0, errors.New("out of range")
	}
	return uint32(v), nil
}

func parseMonitorExportMode(raw string) (uint32, error) {
	s := strings.TrimSpace(raw)
	if len(s) < 3 || len(s) > 4 {
		return 0, errors.New("invalid length")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return 0, errors.New("non-octal")
		}
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v != 0o640 {
		return 0, errors.New("mode must be 0640")
	}
	return uint32(v), nil
}

func newRuntime(c commonFlags, once bool) (*agent.Runtime, error) {
	col, err := platformCollector(c)
	if err != nil {
		return nil, err
	}
	return agent.NewRuntime(agent.Options{
		StateDir: c.stateDir, CenterURL: c.centerURL, NodeClass: c.nodeClass,
		AgentVersion: version, Collector: col,
	})
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "enroll":
		os.Exit(runEnroll(os.Args[2:]))
	case "run":
		os.Exit(runAgent(os.Args[2:]))
	case "rotate":
		os.Exit(runRotate(os.Args[2:]))
	case "status":
		os.Exit(runStatus(os.Args[2:]))
	case "diagnose-export":
		os.Exit(runDiagnoseExport(os.Args[2:]))
	case "service":
		os.Exit(runService(os.Args[2:]))
	case "r1-provision":
		os.Exit(runR1Provision(os.Args[2:]))
	case "version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: um-agent <enroll|run|rotate|status|diagnose-export|service|r1-provision|version> [flags]")
}

// runDiagnoseExport reports a closed, payload-free diagnosis of the optional
// rev-7 monitor-v2 export using the same fail-closed local source-authorization
// pipeline as snapshot collection. It prints one JSON object and emits no file
// contents, paths, group names or secrets. Exit 0 = ok/disabled; 2 = rejected.
func runDiagnoseExport(args []string) int {
	fs := flag.NewFlagSet("diagnose-export", flag.ContinueOnError)
	var c commonFlags
	addCommon(fs, &c)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	diagnosis := linuxobs.MonitorExportDiagnosis{Code: linuxobs.MonitorExportDiagDisabled}
	if err := linuxobs.ValidateMonitorExportPath(c.monitorExportFile); err != nil {
		diagnosis.Code = linuxobs.MonitorExportDiagPathInvalid
	} else if c.monitorExportFile != "" {
		ownerUID, groupGID, mode, authErr := c.resolveMonitorExportAuth()
		if authErr != nil {
			diagnosis.Code = linuxobs.MonitorExportDiagAuthInvalid
		} else {
			diagnosis = linuxobs.DiagnoseMonitorExport(c.monitorExportFile, ownerUID, groupGID, mode)
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(diagnosis); err != nil {
		return 2
	}
	if diagnosis.Code == linuxobs.MonitorExportDiagOK || diagnosis.Code == linuxobs.MonitorExportDiagDisabled {
		return 0
	}
	return 2
}

func runEnroll(args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	var c commonFlags
	var tokenFile string
	var tokenStdin bool
	addCommon(fs, &c)
	fs.StringVar(&tokenFile, "token-file", envOr("UM_AGENT_TOKEN_FILE", ""), "single-use enrollment token file (0600 recommended)")
	fs.BoolVar(&tokenStdin, "token-stdin", false, "read the single-use enrollment token from stdin (recommended root-opened pipe)")
	_ = fs.Parse(args)
	if err := c.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "um-agent:", err)
		return 2
	}
	if tokenFile == "" && !tokenStdin {
		fmt.Fprintln(os.Stderr, "um-agent: --token-file or --token-stdin is required")
		return 2
	}
	if tokenFile != "" && tokenStdin {
		fmt.Fprintln(os.Stderr, "um-agent: choose exactly one of --token-file/--token-stdin")
		return 2
	}
	var raw []byte
	var err error
	if tokenStdin {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 4096))
	} else {
		raw, err = os.ReadFile(filepath.Clean(tokenFile))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "um-agent: cannot read enrollment token")
		return 1
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		fmt.Fprintln(os.Stderr, "um-agent: empty enrollment token")
		return 1
	}
	r, err := newRuntime(c, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, "um-agent:", err)
		return 1
	}
	defer r.Close()
	ctx, stop := signalContext()
	defer stop()
	if err := r.Enroll(ctx, token); err != nil {
		fmt.Fprintln(os.Stderr, "um-agent: enrollment failed:", err)
		return 1
	}
	if err := r.PullConfig(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "um-agent: enrollment succeeded but config pull failed:", err)
		return 1
	}
	fmt.Println("enrolled")
	return 0
}

func runAgent(args []string) int {
	ctx, stop := signalContext()
	defer stop()
	if err := runAgentContext(ctx, args); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "um-agent:", err)
		return 1
	}
	return 0
}

// runAgentContext is shared by the console CLI and the Windows service host.
func runAgentContext(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var c commonFlags
	var once bool
	addCommon(fs, &c)
	fs.BoolVar(&once, "once", false, "collect and send one snapshot, then exit")
	_ = fs.Parse(args)
	if err := c.validate(); err != nil {
		return err
	}
	r, err := newRuntime(c, once)
	if err != nil {
		return err
	}
	defer r.Close()
	if once {
		// A committed rotation proof may have lost its ACK; recover it before
		// pulling config, otherwise the center has already revoked the old key
		// and this one-shot path would write fail_closed. Flush also drains any
		// fsynced spool records, which is safe before the single snapshot.
		if err := r.Flush(ctx); err != nil {
			return err
		}
		if err := r.PullConfig(ctx); err != nil {
			return err
		}
		if _, err := r.QueueReport(ctx, "snapshot"); err != nil {
			return err
		}
		return r.Flush(ctx)
	}
	return r.Run(ctx)
}

func runRotate(args []string) int {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	var c commonFlags
	addCommon(fs, &c)
	_ = fs.Parse(args)
	if err := c.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "um-agent:", err)
		return 2
	}
	r, err := newRuntime(c, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, "um-agent:", err)
		return 1
	}
	defer r.Close()
	ctx, stop := signalContext()
	defer stop()
	if err := r.Rotate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "um-agent:", err)
		return 1
	}
	if err := r.Flush(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "um-agent:", err)
		return 1
	}
	fmt.Println("rotation complete")
	return 0
}

func runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	var stateDir string
	fs.StringVar(&stateDir, "state-dir", envOr("UM_AGENT_STATE_DIR", ""), "state directory")
	_ = fs.Parse(args)
	if stateDir == "" {
		fmt.Fprintln(os.Stderr, "um-agent: --state-dir is required")
		return 2
	}
	s, err := agent.InspectState(stateDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "um-agent:", err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(s); err != nil {
		return 1
	}
	return 0
}

func runService(args []string) int {
	if err := platformService(args); err != nil {
		fmt.Fprintln(os.Stderr, "um-agent:", err)
		return 1
	}
	return 0
}

func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-ch:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}
