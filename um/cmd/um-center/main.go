// Command um-center runs the UM-B2 center: an isolated machine-ingest listener,
// an isolated admin boundary, and the SQLite store. It only listens on the
// explicitly configured addresses and loads contracts from the explicitly
// configured trusted deployment path; there is no cwd fallback.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/center"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/fileguard"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/management"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/recovery"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/umcauth"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/web"
)

func main() {
	hardenProcessUmask()
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		os.Exit(runAdminCLI(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "auth" {
		if err := runAuthCLI(os.Args[2:]); err != nil {
			log.Printf("um-center auth: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
	}
	if err := run(); err != nil {
		log.Printf("um-center: %v", err)
		os.Exit(1)
	}
}

func envOr(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func run() error {
	hardenProcessUmask()
	var (
		ingestAddr          = flag.String("ingest", envOr("UM_CENTER_INGEST_ADDR", ""), "machine-ingest listen address (required; loopback preferred)")
		adminAddr           = flag.String("admin", envOr("UM_CENTER_ADMIN_ADDR", ""), "isolated admin listen address (required)")
		dbPath              = flag.String("db", envOr("UM_CENTER_DB", ""), "Center database: postgres:// DSN (production). A plain path selects the retired SQLite runtime and requires UM_CENTER_ALLOW_SQLITE_RUNTIME=1")
		contractDir         = flag.String("contracts", envOr("UM_CENTER_CONTRACTS", ""), "explicit trusted path to docs/um/contracts/v1 (required)")
		adminAuthFile       = flag.String("admin-auth-file", envOr("UM_CENTER_ADMIN_AUTH_FILE", ""), "protected 0600 local admin auth JSON; enables /api/v1 management API")
		webAddr             = flag.String("web", envOr("UM_CENTER_WEB_ADDR", ""), "UM-C web listener (loopback only; Access + local session)")
		webStatic           = flag.String("web-static", envOr("UM_CENTER_WEB_STATIC", ""), "built UM-C frontend static directory")
		webTLSFlag          = flag.Bool("web-tls", false, "serve Web listener with TLS 1.3 (requires -web-tls-cert/-web-tls-key)")
		webTLSCert          = flag.String("web-tls-cert", envOr("UM_CENTER_WEB_TLS_CERT", ""), "Web TLS certificate")
		webTLSKey           = flag.String("web-tls-key", envOr("UM_CENTER_WEB_TLS_KEY", ""), "Web TLS private key")
		webOrigin           = flag.String("web-origin", envOr("UM_CENTER_WEB_ORIGIN", ""), "comma-separated allowed https Web origins")
		masterKeyFile       = flag.String("master-key", envOr("UM_CENTER_MASTER_KEY", ""), "protected UM-C master-key file")
		quarantineConfirm   = flag.String("quarantine-confirmation", envOr("UM_CENTER_QUARANTINE_CONFIRMATION", ""), "path to an owner-signed quarantine-release confirmation (JSON, 0600)")
		checkpointKeyFile   = flag.String("checkpoint-key", envOr("UM_CENTER_CHECKPOINT_KEY_FILE", ""), "Ed25519 PRIVATE key file (hex) used to sign ledger checkpoints; the public half must be published to verifiers")
		checkpointInterval  = flag.Duration("checkpoint-interval", envOrDuration("UM_CENTER_CHECKPOINT_INTERVAL", 5*time.Minute), "how often to publish a signed ledger checkpoint (0 disables the periodic writer)")
		ledgerPath          = flag.String("ledger", envOr("UM_CENTER_LEDGER", ""), "independent append-only security ledger path (outside the database; required to start)")
		accessIssuer        = flag.String("access-issuer", envOr("UM_CENTER_ACCESS_ISSUER", ""), "Cloudflare Access issuer")
		accessAudienceience = flag.String("access-audience", envOr("UM_CENTER_ACCESS_AUDIENCE", ""), "Cloudflare Access audience")
		accessJWKS          = flag.String("access-jwks", envOr("UM_CENTER_ACCESS_JWKS", ""), "trusted Cloudflare Access JWKS URL")

		machineTLS         = flag.String("machine-tls", envOr("UM_CENTER_MACHINE_TLS_ADDR", ""), "optional independent machine TLS listener")
		machineCert        = flag.String("machine-tls-cert", envOr("UM_CENTER_MACHINE_TLS_CERT", ""), "machine listener TLS certificate")
		machineKey         = flag.String("machine-tls-key", envOr("UM_CENTER_MACHINE_TLS_KEY", ""), "machine listener TLS private key")
		monitorExportAudit = flag.String("monitor-export-source-audit", envOr("UM_CENTER_MONITOR_EXPORT_SOURCE_AUDIT", ""), "versioned rev-7 source-authorization audit id (UM-LT-SOURCE-AUDIT-v1 required to emit monitor_export)")
	)
	flag.Parse()

	if *dbPath == "" || *contractDir == "" || *ledgerPath == "" {
		// The security ledger is not optional: starting without it would mean
		// running the Center with an unverifiable security history.
		return errors.New("-db, -contracts and -ledger are required (or UM_CENTER_DB / UM_CENTER_CONTRACTS / UM_CENTER_LEDGER)")
	}
	// The Center's production database is PostgreSQL. A non-postgres DSN is
	// refused unless the operator explicitly opts into the retired SQLite runtime
	// (local recovery CLI / one-shot compatibility runs). There is no silent
	// fallback in either direction.
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(*dbPath)), "postgres://") &&
		!strings.HasPrefix(strings.ToLower(strings.TrimSpace(*dbPath)), "postgresql://") &&
		!store.SQLiteRuntimeAllowed() {
		return errors.New("-db must be a postgres:// DSN: the SQLite Center runtime is retired. " +
			"Set UM_CENTER_ALLOW_SQLITE_RUNTIME=1 only for local migration/recovery work")
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer st.Close()
	// The independent security ledger is loaded and fully verified BEFORE the
	// service starts serving: a tampered or unreadable ledger must fail closed,
	// never degrade into "audit disabled". The ledger lives outside the database
	// precisely so a database restore cannot rewind revocations/purges.
	securityLedger, err := ledger.Open(*ledgerPath)
	if err != nil {
		return fmt.Errorf("open security ledger: %w", err)
	}
	// Wire the independent ledger as the store's fact sink. From here on EVERY
	// security mutation appends its fact to this file (fsynced) BEFORE the database
	// commit, so after a restore the ledger can prove which revocations happened even
	// though the database rewind lost them. Without this the ledger stays empty and
	// the restore gate has nothing to reconcile against.
	st.SetLedgerAppender(securityLedger)

	ledgerSeq, ledgerHead := securityLedger.Head()
	log.Printf("um-center: security ledger verified seq=%d head=%s engine=%s",
		ledgerSeq, ledgerHead[:16], st.RuntimeDialect())

	// Restore quarantine (contract 05 §6.3). A restore is a point-in-time rollback:
	// it can resurrect identities or data revoked/purged AFTER the backup was taken.
	// The ledger is the authority for those facts, so the database must be reconciled
	// against it BEFORE the Center serves machine ingest. Anything that cannot be
	// proven keeps the Center out of service rather than silently permissive.
	startupCtx, startupCancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer startupCancel()
	// Restore quarantine is ENFORCED when either the restore runbook left a pending
	// marker next to the ledger, or the operator set UM_CENTER_REQUIRE_QUARANTINE=1
	// (the production requirement). A routine start of an un-restored database is not
	// a restore, so it is not blocked — but the state is always ASSESSED and logged so
	// the operator System page shows the real gate result either way.
	enforceQuarantine := strings.TrimSpace(os.Getenv("UM_CENTER_REQUIRE_QUARANTINE")) == "1" ||
		restoreMarkerPresent(*ledgerPath)
	quarantineDecision, err := assessRestoreQuarantine(startupCtx, st, securityLedger, *ledgerPath, *quarantineConfirm)
	if err != nil {
		return fmt.Errorf("restore quarantine: %w", err)
	}
	if enforceQuarantine && !quarantineDecision.IngestEnabled {
		return fmt.Errorf("refusing to serve: restore quarantine is not released (%s); "+
			"reconcile the restored database with the independent security ledger before starting",
			quarantineDecision.Summary())
	}
	if !enforceQuarantine {
		log.Printf("um-center: restore quarantine NOT enforced (no restore marker and "+
			"UM_CENTER_REQUIRE_QUARANTINE is not set); assessed state: %s", quarantineDecision.Summary())
	} else {
		log.Printf("um-center: restore quarantine released (%s)", quarantineDecision.Summary())
	}

	// Publish a SIGNED checkpoint so a restored Center can prove the ledger it was
	// handed is the newest state (a chain that merely verifies only proves a known
	// prefix).
	//
	// ORDER IS LOAD-BEARING: this runs only AFTER the assessment. Publishing first
	// would re-sign the (possibly rewound) local head with the trusted key and thereby
	// DESTROY the evidence the gate needs — a truncated ledger could then never be
	// detected as stale.
	stopCheckpoints := startCheckpointPublisher(securityLedger, *ledgerPath, *checkpointKeyFile, *checkpointInterval)
	defer stopCheckpoints()
	if *ingestAddr == "" || *adminAddr == "" {
		return errors.New("-ingest and -admin are required (or UM_CENTER_INGEST_ADDR / UM_CENTER_ADMIN_ADDR)")
	}
	// DISK PRESSURE ENFORCEMENT (E2; contract 05, ladder 70/80/90/95 %).
	//
	// The ladder is only an enforcement if the serving path consults it, so the Center installs
	// the decision source here, and the System page reports the SAME source. Two independent
	// computations would let the dashboard say "emergency" while ingest kept accepting data.
	//
	// MEASUREMENT IS REAL. The used side comes from the filesystem the configured paths live on
	// (`statfs` Bavail on Unix, GetDiskFreeSpaceEx on Windows), deduplicated by volume, not from
	// `pg_database_size` over an operator-supplied constant. The database's bytes say nothing
	// about the WAL, the ledger, the backup target or the temporary workspace sharing the volume,
	// so that ratio could report a comfortable percentage while the filesystem was full.
	//
	// A CENTER WITH NO CONFIGURED PATHS DOES NOT START. Owner decision B forbids running a
	// production Center with disk-pressure protection silently absent, and the previous behaviour
	// — log a warning and carry on — is exactly that. The escape hatch is explicit and loud, and
	// exists only for the SQLite compatibility path and the process-level tests.
	// diskPressureMonitor, when non-nil, is the measured source the System page reports. It is
	// declared here because the gate is armed before the management service is constructed.
	var diskPressureMonitor *store.DiskSpaceMonitor
	diskPaths := management.DiskPressurePathsFromEnv(os.Getenv("UM_CENTER_DISK_PATHS"))
	if len(diskPaths) == 0 {
		if !management.DiskPressureUnconfiguredAllowsStart() {
			return errors.New("refusing to serve: UM_CENTER_DISK_PATHS is not set, so disk " +
				"pressure cannot be measured and the 70/80/90/95 ladder cannot be enforced. " +
				"Set it to the comma-separated paths whose volume the Center must protect " +
				"(the PostgreSQL data directory, the WAL directory, the security ledger, the " +
				"backup target and the maintenance workspace), or set " +
				"UM_CENTER_ALLOW_UNPROTECTED_DISK=1 to run with NO disk protection — which is " +
				"not a healthy configuration and is reported as `unknown`")
		}
		log.Printf("um-center: DISK PRESSURE UNPROTECTED: UM_CENTER_ALLOW_UNPROTECTED_DISK is " +
			"set and UM_CENTER_DISK_PATHS is empty, so the 70/80/90/95 ladder is NOT enforced. " +
			"This configuration cannot detect a filling volume")
	} else {
		interval := time.Duration(management.DiskSampleIntervalFromEnv(
			os.Getenv("UM_CENTER_DISK_SAMPLE_SECONDS"))) * time.Second
		monitor := store.NewDiskSpaceMonitor(diskPaths, interval,
			management.DiskPressureThresholds())
		monitorCtx, cancelMonitor := context.WithCancel(context.Background())
		defer cancelMonitor()
		// Sample once BEFORE serving, so the first request is judged on a real reading rather
		// than on a zero value that would look like an empty disk.
		snapshot := monitor.Sample()
		for _, volume := range snapshot.Volumes {
			log.Printf("um-center: disk volume %s (%s): %d of %d bytes available (%d%% used)",
				volume.ID, strings.Join(volume.Paths, ","),
				volume.AvailableBytes, volume.TotalBytes, volume.UsedPercent())
		}
		for _, failure := range snapshot.Failures {
			log.Printf("um-center: disk measurement FAILED for %s; the ladder treats an "+
				"unmeasurable volume as `unknown`, not as healthy", failure)
		}
		monitor.Start(monitorCtx)
		st.SetDiskPolicySource(monitor.Policy)
		decision := monitor.Policy()
		log.Printf("um-center: disk pressure gate armed: class=%s used=%d%% "+
			"binding_volume=%q hysteresis=%d points",
			decision.Class, decision.UsedPercent, decision.BindingVolumeID,
			monitor.Thresholds().Hysteresis)
		if decision.Unmeasured {
			log.Printf("um-center: disk pressure is UNMEASURED: %s", decision.Reason)
		}
		// Hand the same monitor to the System page. The page must never compute a second answer.
		diskPressureMonitor = monitor
	}

	var mgmtSvc *management.Service
	if *adminAuthFile != "" || *webAddr != "" {
		mgmtSvc, err = management.NewService(st)
		if err != nil {
			return err
		}
		// Surface the REAL gate decision on the operator System page instead of the
		// "no restore detected" default.
		quarantine := quarantineDecision
		mgmtSvc.SetQuarantineProvider(func() management.QuarantineState {
			return management.QuarantineState{
				State:         string(quarantine.State),
				Reasons:       quarantine.Reasons,
				IngestEnabled: quarantine.IngestEnabled,
			}
		})
		// Report the MEASURED disk decision on the System page. With no monitor (an explicitly
		// unprotected deployment) the provider is left unset, which reports `unknown` — never
		// `normal`.
		if diskPressureMonitor != nil {
			monitor := diskPressureMonitor
			mgmtSvc.SetDiskPressureProvider(func() management.DiskPressure {
				return management.DiskPressureFromPolicy(monitor.Policy())
			})
		}
	}
	cfg := center.Config{
		IngestAddr: *ingestAddr, AdminAddr: *adminAddr,
		DBPath: *dbPath, ContractDir: *contractDir,
	}
	if *adminAuthFile != "" {
		if err := requireLoopbackAdmin(*adminAddr); err != nil {
			return err
		}
		auth, err := management.LoadFileAuthenticator(*adminAuthFile)
		if err != nil {
			return fmt.Errorf("admin auth: %w", err)
		}
		adminAPI, err := management.NewHandler(mgmtSvc, auth)
		if err != nil {
			return err
		}
		cfg.AdminAPI = adminAPI
	}
	var webHandler *web.Handler
	// The plain ingest listener is a legacy/local compatibility path. Production
	// machine traffic must use the independent TLS listener; an accidentally
	// public plain listener is fail-closed rather than silently exposed.
	if !isLoopbackHostPort(*ingestAddr) {
		return errors.New("plain -ingest must be loopback; use -machine-tls for non-loopback machine traffic")
	}
	if *webAddr != "" {
		if err := requireLoopbackAdmin(*webAddr); err != nil {
			return fmt.Errorf("web listener: %w", err)
		}
		if *masterKeyFile == "" || *accessIssuer == "" || *accessAudienceience == "" || *accessJWKS == "" || *webOrigin == "" {
			return errors.New("-web requires -master-key, -access-issuer, -access-audience, -access-jwks and -web-origin")
		}
		masterKey, err := umcauth.LoadMasterKey(*masterKeyFile)
		if err != nil {
			return fmt.Errorf("web master key: %w", err)
		}
		access, err := umcauth.NewVerifier(umcauth.Config{Issuer: *accessIssuer, Audience: *accessAudienceience,
			JWKSURL: *accessJWKS})
		if err != nil {
			return fmt.Errorf("access verifier: %w", err)
		}
		webHandler, err = web.NewHandler(web.Config{Store: st, ManagementService: mgmtSvc, Access: access,
			MasterKey: masterKey, StaticDir: *webStatic, AllowedOrigins: strings.Split(*webOrigin, ",")})
		if err != nil {
			return fmt.Errorf("web handler: %w", err)
		}
	}
	if *machineTLS != "" {
		if *machineCert == "" || *machineKey == "" {
			return errors.New("-machine-tls requires -machine-tls-cert and -machine-tls-key")
		}
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	schemas, err := cfg.LoadContracts()
	if err != nil {
		return err
	}
	svc, err := center.NewService(center.ServiceConfig{
		Store:                           st,
		Schemas:                         schemas,
		MonitorExportSourceAuditVersion: *monitorExportAudit,
	})
	if err != nil {
		return err
	}
	srv, err := center.NewServer(cfg, svc)
	if err != nil {
		return err
	}
	if err := srv.Start(); err != nil {
		return fmt.Errorf("start center: %w", err)
	}
	log.Printf("um-center ingest listening on %s (machine plane)", srv.IngestAddr())
	if cfg.AdminAPI != nil {
		log.Printf("um-center admin listening on %s (admin plane; authenticated /api/v1 management API)", srv.AdminAddr())
	} else {
		log.Printf("um-center admin listening on %s (admin plane; health only, management API disabled)", srv.AdminAddr())
	}
	log.Printf("um-center contract set loaded from %s", *contractDir)

	var webSrv, machineSrv *http.Server
	var webLn, machineLn net.Listener
	if webHandler != nil {
		webLn, err = net.Listen("tcp", *webAddr)
		if err != nil {
			return fmt.Errorf("web listen: %w", err)
		}
		if *webTLSFlag {
			if err := fileguard.CheckPrivateFile(*webTLSKey); err != nil {
				_ = webLn.Close()
				return fmt.Errorf("web TLS private key must be owner-private: %w", err)
			}
			cert, err := tls.LoadX509KeyPair(*webTLSCert, *webTLSKey)
			if err != nil {
				_ = webLn.Close()
				return fmt.Errorf("web TLS certificate: %w", err)
			}
			webLn = tls.NewListener(webLn, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
		}
		webSrv = &http.Server{Handler: webHandler, ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
		go func() { _ = webSrv.Serve(webLn) }()
		scheme := "http"
		if *webTLSFlag {
			scheme = "https"
		}
		log.Printf("um-center web listening on %s (%s; Cloudflare Access + local session)", webLn.Addr(), scheme)
	}
	if *machineTLS != "" {
		if err := fileguard.CheckPrivateFile(*machineKey); err != nil {
			return fmt.Errorf("machine TLS private key must be owner-private: %w", err)
		}
		cert, err := tls.LoadX509KeyPair(*machineCert, *machineKey)
		if err != nil {
			return fmt.Errorf("machine TLS certificate: %w", err)
		}
		machineLn, err = tls.Listen("tcp", *machineTLS, center.MachineTLSConfig(cert))
		if err != nil {
			return fmt.Errorf("machine TLS listen: %w", err)
		}
		machineSrv = &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
		go func() { _ = machineSrv.Serve(machineLn) }()
		log.Printf("um-center machine TLS listening on %s (independent machine plane, TLS 1.3)", machineLn.Addr())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Bounded maintenance: rotate expirations and policy-B retention. The sweep
	// itself is repeatable, bounded and never deletes node_boot.
	//
	// E2: under disk pressure the due retention is run PROMPTLY instead of waiting for the hourly
	// tick. That is the whole content of the 80 % rung — reclaim what has ALREADY expired — and
	// it is the only sense in which pressure makes retention more eager. It never shortens a
	// window: the sweep prunes exactly what the contract says has expired, on the same clock.
	maintCtx, cancelMaint := context.WithCancel(context.Background())
	defer cancelMaint()
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		// The pressure check is a cheap read of the cached sample, not a filesystem call, so a
		// one-minute tick costs nothing.
		pressureTicker := time.NewTicker(time.Minute)
		defer pressureTicker.Stop()
		lastRetention := time.Now()
		runRetention := func() {
			lastRetention = time.Now()
			if _, err := st.RunRetentionB2(maintCtx, time.Now().Unix()); err != nil {
				log.Printf("um-center maintenance: retention: %v", err)
			}
		}
		for {
			select {
			case <-maintCtx.Done():
				return
			case <-ticker.C:
				if _, err := st.AbortExpiredRotations(maintCtx, time.Now().Unix()); err != nil {
					log.Printf("um-center maintenance: abort rotations: %v", err)
				}
				runRetention()
				// E2, 80 %: the optional auth-state sweep is deferred while the volume is under
				// pressure. Retention above is NOT optional (it is the legal-expiry sweep) and
				// partition creation is not either, so this is the only hourly job that can wait.
				skipped, err := st.RunOptionalAuthCleanup(maintCtx, time.Now().Unix())
				if err != nil {
					log.Printf("um-center maintenance: auth cleanup: %v", err)
				} else if skipped {
					p := st.DiskPolicy()
					log.Printf("um-center maintenance: skipped the optional auth-state sweep "+
						"while the volume is at %s (%d%% used); expired rows are still rejected "+
						"on read, so this defers reclamation and nothing else", p.Class, p.UsedPercent)
				}
			case <-pressureTicker.C:
				policy := st.DiskPolicy()
				if !policy.RunDueRetention {
					continue
				}
				// Five minutes is the floor: running the sweep on every tick would make a full
				// disk into a busy loop of delete transactions competing with the writes that are
				// still being admitted.
				if time.Since(lastRetention) < 5*time.Minute {
					continue
				}
				log.Printf("um-center maintenance: running due retention early under disk "+
					"pressure (class=%s used=%d%%); this prunes only what has already expired",
					policy.Class, policy.UsedPercent)
				runRetention()
			}
		}
	}()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if webSrv != nil {
		_ = webSrv.Shutdown(shutdownCtx)
	}
	if machineSrv != nil {
		_ = machineSrv.Shutdown(shutdownCtx)
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	log.Printf("um-center stopped")
	return nil
}

// requireLoopbackAdmin refuses to expose the management API on a non-loopback
// listener. UM-C (Cloudflare Tunnel/TLS/login/session) is not implemented in
// B4; an unauthenticated public admin listener is never acceptable.
func requireLoopbackAdmin(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("admin address must be host:port")
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("management API requires a loopback admin address in B4")
	}
	return nil
}

func isLoopbackHostPort(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// assessRestoreQuarantine reconciles the opened database against the independent
// ledger. The signed checkpoint next to the ledger proves latestness; without it
// the gate reports an unproven ledger and refuses to release.
func assessRestoreQuarantine(ctx context.Context, st *store.Store, securityLedger *ledger.Ledger,
	ledgerPath, confirmationPath string) (recovery.Decision, error) {

	checkpoint, checkpointKey, err := loadLedgerCheckpoint(ledgerPath)
	if err != nil {
		// A missing checkpoint is not fatal to the assessment: it is precisely the
		// condition that keeps the Center quarantined, which is the safe outcome.
		log.Printf("um-center: no verified ledger checkpoint (%v); quarantine cannot release automatically", err)
		checkpoint, checkpointKey = nil, nil
	}
	assessment, err := recovery.Assess(ctx, recovery.Options{
		Ledger:        securityLedger,
		Checkpoint:    checkpoint,
		CheckpointKey: checkpointKey,
		Observer: func(ctx context.Context, fact recovery.SecurityFact) (bool, error) {
			return st.SecurityFactReflected(ctx, fact.Action, fact.Target)
		},
	})
	if err != nil {
		return recovery.Decision{}, err
	}
	// Owner-confirmed release (contract 05 §6.3). A genuine restore the owner has
	// approved would otherwise be refused forever, because the ledger can never
	// "prove" that an operator deliberately rewound the database. The confirmation is
	// validated against THIS assessment (verified checkpoint + matching ledger head +
	// every required acknowledgement) and the release is audited loudly.
	confirmation, err := loadQuarantineConfirmation(strings.TrimSpace(confirmationPath))
	if err != nil {
		return recovery.Decision{}, err
	}
	decision := recovery.Decide(assessment, confirmation)
	if decision.ManualRelease {
		c := *confirmation
		log.Printf("um-center: QUARANTINE RELEASED BY OWNER CONFIRMATION operator=%q at=%d backup=%q ledger_seq=%d note=%q",
			c.Operator, c.At, c.BackupIdentity, c.LedgerSeq, c.Note)
	}
	return decision, nil
}

// loadQuarantineConfirmation reads the owner's release record. A missing path means
// "no manual release", which is the normal case. A path that exists but is invalid
// is a hard error: a half-valid confirmation must never silently fall through to
// "no confirmation" and then be reported as a plain quarantine.
func loadQuarantineConfirmation(path string) (*recovery.Confirmation, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("quarantine confirmation: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("quarantine confirmation %s must not be group/world accessible (mode %o)",
			path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("quarantine confirmation: %w", err)
	}
	var confirmation recovery.Confirmation
	if err := json.Unmarshal(raw, &confirmation); err != nil {
		return nil, fmt.Errorf("quarantine confirmation: parse: %w", err)
	}
	return &confirmation, nil
}

// loadLedgerCheckpoint reads the signed checkpoint published next to the ledger.
// The verification key comes from UM_CENTER_LEDGER_CHECKPOINT_KEY (hex-encoded
// Ed25519 public key) — never from the ledger itself, so a forged checkpoint cannot
// vouch for itself.
func loadLedgerCheckpoint(ledgerPath string) (*ledger.Checkpoint, []byte, error) {
	keyHex := strings.TrimSpace(os.Getenv("UM_CENTER_LEDGER_CHECKPOINT_KEY"))
	if keyHex == "" {
		return nil, nil, errors.New("UM_CENTER_LEDGER_CHECKPOINT_KEY is not set")
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, nil, errors.New("UM_CENTER_LEDGER_CHECKPOINT_KEY must be a hex Ed25519 public key")
	}
	checkpointPath := ledgerPath + ".checkpoint.json"
	checkpoint, err := ledger.ReadCheckpoint(checkpointPath, key)
	if err != nil {
		return nil, nil, err
	}
	return &checkpoint, key, nil
}

// restoreMarkerPresent reports whether the restore runbook marked this database as
// awaiting reconciliation. The marker lives beside the ledger so it survives a
// database restore (which is exactly the event it describes).
func restoreMarkerPresent(ledgerPath string) bool {
	_, err := os.Stat(ledgerPath + ".restore-pending")
	return err == nil
}

// startCheckpointPublisher publishes a signed ledger checkpoint at startup and then
// periodically. It returns a stop function.
//
// With no key file configured it does nothing and logs that fact: an unsigned or
// missing checkpoint must never be silently treated as "latest".
func startCheckpointPublisher(l *ledger.Ledger, ledgerPath, keyFile string, interval time.Duration) func() {
	keyFile = strings.TrimSpace(keyFile)
	if keyFile == "" {
		log.Printf("um-center: no -checkpoint-key configured; the ledger checkpoint is NOT being published, " +
			"so restore-quarantine cannot prove latestness and cannot release automatically")
		return func() {}
	}
	key, err := loadCheckpointPrivateKey(keyFile)
	if err != nil {
		// Fail closed at the caller: a configured-but-unusable key is a config error,
		// not something to paper over.
		log.Fatalf("um-center: load checkpoint key: %v", err)
	}
	publish := func() {
		now := time.Now().Unix()
		cp, err := l.SignCheckpoint(now, "um-center", key)
		if err != nil {
			log.Printf("um-center: sign ledger checkpoint: %v", err)
			return
		}
		if err := ledger.WriteCheckpoint(checkpointPathFor(ledgerPath), cp); err != nil {
			log.Printf("um-center: publish ledger checkpoint: %v", err)
			return
		}
		log.Printf("um-center: published signed ledger checkpoint seq=%d at=%d", cp.Seq, cp.At)
	}
	publish()
	if interval <= 0 {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				publish()
			}
		}
	}()
	return func() { close(done) }
}

// checkpointPathFor is the canonical checkpoint location beside the ledger; the
// verifier and the backup tool both use it.
func checkpointPathFor(ledgerPath string) string { return ledgerPath + ".checkpoint.json" }

// loadCheckpointPrivateKey reads a hex-encoded Ed25519 private key from a file that
// must not be world readable.
func loadCheckpointPrivateKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("checkpoint key file %s must not be group/world accessible (mode %o)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		return nil, errors.New("checkpoint key must be a hex Ed25519 private key (64 bytes)")
	}
	return ed25519.PrivateKey(decoded), nil
}

// envOrDuration parses a duration from the environment with a default.
func envOrDuration(name string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fallback
	}
	return parsed
}
