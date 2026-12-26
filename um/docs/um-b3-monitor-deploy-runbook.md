# UM-G2-B B3 — Go Monitor service deployment, upgrade, rollback and default switch

- Status: **B3 IN PROGRESS** (rc.1 published, integration pin under review,
  no real-host deployment). The product remains on `PRODUCTION HOLD` / `R1 HOLD` /
  `singbox_api DISABLED` / `P1-10 FAIL / NOT PROVEN` / `UM-F DEFERRED` / `UM-E
  G1A-C1..C3` / Issue #127 OPEN / PR #146 Draft.
- Scope: the **Monitor service component** (`um-monitor-service`) only. It does not
  touch sing-box, the sbox-cm daemon/socket or its worker, `/root/sbox`, P6
  publications, or the config engine.
- Components in this change:
  - `um/deploy/linux/singbox-monitor.service` — the unit (`User=sboxweb`, `StateDirectory`
    0700, hardening set).
  - `um/deploy/linux/um-monitor-service-run` — fixed-flag launcher; file-based optional
    secret; DARK probe path; no export/journal flags.
  - `um/deploy/linux/install-monitor-service.sh` — install/upgrade/rollback/status/
    uninstall.
  - `lib/um-monitor-service-pin.sh` — rc.1 digests on the integration branch.
  - `lib/um-monitor-service-static.sha256` — the reviewed 4-file static shell manifest.
- Evidence: `docs/um/um-127/25-um-g2b-b2-checkpoint.md` §27–§29.

## 1. What a DARK deployment is (the default)

On a clean host satisfying §3, the unit launches with these flags:

```
--data-dir /var/lib/singbox-monitor  --listen 127.0.0.1 --port 9191
--url http://127.0.0.1:9091  --poll 1.0 --interval 2.0 --closed-ttl 600
--static-dir /usr/local/share/singbox-monitor/static
--management-socket /run/sbox-cm/sbox-cm.sock
--probe-targets-file /etc/singbox-monitor/probe-targets.json
```

- **DARK by default**: no probe target document exists (the scheduler is DARK with
  `target_file_absent`, zero cycles, zero outbound traffic); no P6 authority exists
  (the eight P6 routes answer closed `E_P6_*` or helper-unreachable `e3_unavailable`);
  no remote-probe registry exists (`POST /api/v1/remote-probes/ingest` is a plain 404);
  no traffic-export file and no journal exchange directory are passed, so both
  features are OFF.
- **Optional secret, file-based**: `--secret-file /etc/singbox-monitor/service-api.secret`
  is added only when the root-owned `0640 root:sboxweb` file exists. The token never
  enters the environment or argv. With the §3 preconditions the collector has no token and reports
  its own degraded state (`api_status: STALE`).
- **Never writes credentials**: `install-monitor-service.sh` never writes `auth.json`
  or `access.json`. A fresh host uses the existing Python setup path
  (`monitor-v2/webapp.py setup`) to create them, or adopts an existing Python
  deployment's files at the same paths (`<data-dir>/auth.json`, `access.json`,
  `diagnostics/history.sqlite3`).
- **History layout is shared with Python**: Go opens
  `<data-dir>/diagnostics/history.sqlite3` — the same file `monitor-v2/webapp.py`
  writes — so an upgrade opens the existing database and a rollback still finds it.
  Schema is never downgraded by this installer.

## 2. Publication states and trust

[0.10.0-rc.1](https://github.com/yikkrrtykj/install-singboxhysteria2/releases/tag/um-monitor-service-v0.10.0-rc.1)
was published by [run 51927612109](https://github.com/yikkrrtykj/install-singboxhysteria2/actions/runs/51927612109).
Its source is commit `c0138f758fcb7b45a0df6e9fee10df743bf2c7bc`,
tree `8d85017cfd23ac28b2b84c622e5d4bddd52830e5`. The evidence-only
follow-up `2b205733` has a different tree. The integration branch pins the
released source. The release checkout itself still has an unpublished pin.
The installer reads the pin as data and refuses unpublished versions.
Each future release follows these steps:

1. All B3 release gates pass (exact-HEAD CI green, independent review, owner
   approval).
2. Push tag `um-monitor-service-v<version>` at exactly the accepted code commit.
   `.github/workflows/um-monitor-service-release.yml` runs preflight (tag→commit,
   immutability), builds amd64 + arm64 on pinned ubuntu-24.04, executes both
   identities (qemu for arm64), re-proves identity from outside the build, verifies
   `SHA256SUMS`, and publishes a **pre-release** (never Latest). It does not edit the
   pin.
3. The workflow's Step Summary prints the pin block. Paste **all seven** values into
   `lib/um-monitor-service-pin.sh` in the follow-up Integration Commit:
   `PIN_STATE="published"`, `PIN_VERSION`, `PIN_COMMIT` (40-hex commit),
   `PIN_TREE` (40-hex tree), `PIN_BASE_URL`, `PIN_SHA256_AMD64`, `PIN_SHA256_ARM64`
   (and the arm64 digest only if that arch was published). The installer requires
   `PIN_COMMIT`/`PIN_TREE` for a published pin and compares them to the binary's own
   `source_commit`/`source_tree`. That edit is reviewed source.

**Exercising the pipeline without publishing (dry run).** Pushing to a branch (paths include
`.github/workflows/um-monitor-service-release.yml` / `um/scripts/*release*`) makes UM-G2-B
Service Qualification call the release workflow via `workflow_call` with
`version: 0.0.0-dryrun, dry_run: true`: both architectures are built and identity-re-proven
(arm64 under qemu), manifest/notes/pin block are produced, while the publish job must be
`skipped` and the aggregator prints `DRY RUN PASSED — nothing was published`. The candidate
tag exists only inside the ephemeral runner and is never pushed; no release, asset or pin
edit is created. This is NOT a publication: the real tag push path (upload + immutable
refusal) is still only exercised when an owner pushes the tag. The run's evidence is
archived under `docs/um/um-127/conformance/g2b-b3-monitor/release-dryrun-e7967daf/`.

At install/upgrade time the order is: pin shape/state → download (or `--release-dir`)
→ SHA-256 vs pin → `artifact.json` schema/component/class/version/digest (when a
release directory carries one) → ONLY THEN execute `--version` and compare component,
version, goos/arch, build_class, and source commit/tree against the **reviewed pin**
(`PIN_COMMIT`/`PIN_TREE`; with `--release-dir` also the manifest's commit/tree/toolchain)
→ static shell vs `lib/um-monitor-service-static.sha256` → mutate files. An unpublished
pin, wrong digest, dev-class manifest or tampered static file is refused **before any
file is installed** and before any candidate byte is executed.

Source binding from the default (URL) path: the digest is the anchor; commit/tree are
verified against the reviewed pin, so the binary cannot merely *claim* some other
source. The artifact manifest itself is not downloaded on that path (it is only
cross-checked when a release directory carries it); the pin is the reviewed trust
anchor. The pin's summary block from the release workflow prints every value to paste
(state, version, commit, tree, base URL and both digests).

## 3. Install (fresh host or Python → Go cutover)

Only proceed on a separately approved Ubuntu 24.04 systemd host as root.
Before either install, require an independent review of the pin and these DARK checks:

- Confirm both `/etc/singbox-monitor/service-api.secret` and
  `/etc/singbox-monitor/probe-targets.json` are absent, including dangling links.
  Check the effective unit, drop-ins and environment for overrides including
  `BOX_API_SECRET`. Confirm no remote-probe registry (`/etc/singbox-monitor/remote-probes.json`),
  P6 authority or active management access, and no unauthenticated collector
  access at `127.0.0.1:9091`. Stop on uncertainty or unexpected state.
  Leave sing-box and existing secrets untouched.
- Keep a verified, consistent root-only backup of the data directory (including
  SQLite history), configuration, original unit and drop-ins outside all installer
  paths. Record the original service's active/enabled state, executable, arguments
  and runtime location. Keep Python available. The installer's own backup is
  deleted on uninstall. A fresh host still needs separate credential setup.

```bash
# 1. read the reviewed source and pin state (the pin is DATA ONLY — never executed)
grep -E '^SBXCM_UM_MONITOR_SERVICE_PIN_(STATE|VERSION|COMMIT|TREE|BASE_URL|SHA256)' \
  lib/um-monitor-service-pin.sh

# 2. (fresh host only) write credentials with the Python oracle — installer never does
#    e.g. sudo python3 monitor-v2/webapp.py setup --data-dir /var/lib/singbox-monitor
#    or: AuthStore(data_dir).set_password(...) + AccessPolicy(data_dir).add('127.0.0.1')
#    On a Python cutover host the files already exist; do not rewrite them.

# 3a. fresh host: install (DARK; starts the unit)
sudo bash um/deploy/linux/install-monitor-service.sh install

# 3b. Python -> Go cutover on a host with an existing hand-managed/Python
#     singbox-monitor.service: the plain install REFUSES to overwrite an unmanaged
#     unit. The explicit opt-in stops that unit, saves its unit file and adopts it:
sudo bash um/deploy/linux/install-monitor-service.sh install --cutover-from-python

# 4. inspect
sudo systemctl status singbox-monitor.service --no-pager
sudo bash um/deploy/linux/install-monitor-service.sh status
curl -fsS http://127.0.0.1:9191/api/v1/session | jq .
```

Acceptance after install (the CI lab asserts these; see §7):
`/api/v1/session` 200 `authenticated:false`, `monitor_running:true`,
`password_configured:true`, `history_enabled:true`; login with the Python-oracle
password 200 + `monitor_session`; authenticated `GET /api/v1/snapshot` is a 200
tracker document (`snapshot_version`, `web_status`, `batch_count`, ...) and not a
pyval dump; `/api/v1/stream` gives `retry:` + `event: snapshot`; timeline reports
`history.enabled:true` and probes DARK; `POST /api/v1/remote-probes/ingest` is 404;
P6 routes are closed refusals; static shell bytes equal the reviewed manifest;
ALL EIGHT P6 routes are closed refusals (`E_P6_*` or helper-unreachable
`e3_unavailable`; `probes.enabled:false` with `startup_error:"target_file_absent"`);
history DB at `/var/lib/singbox-monitor/diagnostics/history.sqlite3` with
`PRAGMA integrity_check=ok` and `schema_version=5`, no second DB at the data-root;
data root is `sboxweb:sboxweb 0700`; `systemctl stop` exits 0 (`ExecMainStatus=0`)
with no surviving process; restart comes back healthy.

If an install fails, inspect the effective unit, process and files first.
A preflight refusal leaves the previous service alone. Never run `uninstall`
against an unmanaged Python unit. For an adopted unit follow the recovery order below.

**Python → Go cutover details.** A host coming from monitor-v2 has an unmanaged
`/etc/systemd/system/singbox-monitor.service` (and often an active Python process). The
installer refuses an unmanaged unit on a plain `install`. With `--cutover-from-python`:

1. It refuses first if the data root is not `sboxweb:sboxweb 0700` (existing Python
   installs are expected to use the service user; do not rewrite the credentials).
2. Saves the old unit verbatim at
   `/var/lib/um-monitor-service-install/python-unit.backup`, stops the old unit if
   active, then installs the Go release and starts the unit.
3. Success requires the running unit's `MainPID` executable to be the installed Go
   binary **and** `/api/v1/session` to be healthy. This is the guard that prevents a
   still-running Python process (whose `/api/v1/session` answers the same
   `authenticated:false, monitor_running:true`) from being mistaken for the Go service.
4. State records `cutover_from: "python"`. There is no Go rollback slot for a cutover,
   so `rollback` refuses. For manual recovery after a full or partial cutover,
   first verify the independent backup and stop the replacement service. If the
   installer owns the unit, run `uninstall` without `--purge-state` **before**
   restoring Python. It removes the unit and the entire installer state directory.
   Restore the original unit and drop-ins from the external backup, run
   `systemctl daemon-reload`, restore the recorded enablement and running state,
   and verify the Python executable and arguments, session, login, history integrity
   and credential hashes. If ownership is unclear, stop for manual reconciliation.

## 4. Upgrade and rollback

Only rc.1 is published. First install has no previous slot and same-version
upgrade is refused. Real Go-to-Go upgrade and rollback acceptance requires a
second independently reviewed, published and pinned version. CI uses locally
built fixtures for this drill. An incomplete current or previous file set
blocks upgrade or rollback respectively before stopping the running service.

```bash
sudo bash um/deploy/linux/install-monitor-service.sh upgrade
```

- Refuses when not installed, refuses an older version (use rollback), refuses the
  same version, refuses an unpublished pin or any digest/identity/static mismatch
  before touching the host.
- Version order is **SemVer 2.0.0 precedence**, not `sort -V`: `0.10.0-rc.N` is older
  than `0.10.0` (so an rc.N → final upgrade is accepted and a final → rc.N upgrade is
  refused as a downgrade). Equal versions are refused as already installed.
- Stops only `singbox-monitor.service`; stages the current **binary, launcher, static
  tree and unit** in the pending slot; installs launcher/static/binary/unit in that
  order; starts the unit and requires the unit's MainPID executable to be the installed
  Go binary and `/api/v1/session` to be healthy.
- **Any failure after staging** — a file step, the start, or the health probe — restores
  the staged previous release (numbers, launcher, static, unit), restarts it and exits
  non-zero. The rollback slot is not consumed by a failed upgrade. The launcher is
  staged too because an older binary must never be left running under a newer launcher
  that passes flags it does not know.
- On success the staged copy becomes the rollback slot (`.prev` files for binary,
  launcher, static tree and unit); the data root, credentials and history DB are not
  touched; the state file records `installed` and `previous` (and preserves
  `cutover_from`).
- If the rollback slot cannot be rotated, or the new state cannot be written, the
  upgrade is itself rolled back to the previous release rather than left half-recorded.
  A restore that cannot complete keeps the pending copy
  (`/var/lib/um-monitor-service-install/pending`) and says so; it does not claim success.

```bash
sudo bash um/deploy/linux/install-monitor-service.sh rollback
```

Restores the previous slot (binary + launcher + static tree + unit), restarts, requires
the MainPID executable to be the installed binary and session healthy, then clears the
previous slot. Data root and schema untouched. If there is no previous slot it refuses
(for a Python cutover it points at the manual unit restore above). A rollback to a
release that cannot read the current schema cannot be performed by this installer
(schema is never downgraded); restore the whole data root from the pre-upgrade backup
instead (see §5).

`uninstall` removes unit/binary/launcher/static/state and **keeps** the data root and
config. `uninstall --purge-state` removes `/var/lib/singbox-monitor` and
`/etc/singbox-monitor` too.

## 5. Database rollback rule (unchanged from the B3 checklist)

- History is never downgraded in place. The install/upgrade/rollback commands never
  edit or delete the database. Rolling back to a release that understands schema 5 is
  safe (the CI drill asserts the same inode/integrity/schema across upgrade, both
  failed-upgrade restores and rollback; for the Python cutover it asserts the
  `diagnostics/history.sqlite3` path, same inode, retained Python samples, integrity,
  schema 5 and that the data root survives uninstall).
- If an operator must restore an older history file, stop the unit, restore the whole
  `/var/lib/singbox-monitor` from the root-only pre-upgrade backup, verify with the
  Python oracle (`inspect`: v5, `PRAGMA integrity_check=ok`, no `-journal`/`-wal`
  residue), then start.
- Credentials: the installer never rewrites `auth.json`/`access.json`; the CI drill
  asserts their SHA-256 is unchanged across install, upgrade and rollback.

## 6. Explicit opt-in default switch (DARK → active monitoring)

DARK depends on the preconditions in §3. Existing configuration can enable
features at startup. Active monitoring requires separate explicit owner approval.
The default switch is **NOT RUN** and this section is the checklist for it.

**Lab rehearsal of the opt-in mechanics (not the switch itself).** The disposable CI
systemd lab (§29.11) rehearses the two file-based opt-ins on the installed unit:
placing the 0640 root:sboxweb `service-api.secret` makes the launcher pass
`--secret-file <path>` only (the token value never appears in argv or the process
environment; `BOX_API_SECRET` stays absent) and removing it drops the flag again;
placing the reviewed `{"v":1,"source":"production"}` target document at
`/etc/singbox-monitor/probe-targets.json` arms the production probe scheduler
(`enabled=true, running=true, target_source=production, startup_error empty,
cadence_seconds=60, cycles_completed=1, cycles_rejected=0, runtime_failures=0`; one
cycle per restart, so two cycles in the whole rehearsal), persists across a restart,
and removing the file returns it to DARK (`target_file_absent`, 0 cycles). This proves the unit/launcher plumbing only:
it does NOT prove a collector `CONNECTED` with `batch_count>0` against a real
sing-box, the management plane, P6 authority, traffic-export/journal, the 60-minute
bar, or any real-host switch — those remain NOT RUN.

Preconditions: exact-HEAD CI green for the release commit; independent review closed;
a published, pinned component release; an owner-approved change window with the
pre-upgrade backup in hand.

1. **Restricted traffic export / journal ingest**: OFF in this release. The packaged
   launcher has no `--traffic-export-file` / `--traffic-export-inbound` /
   `--journal-exchange-dir` flags. Enabling either requires a separately reviewed
   change to the launcher/unit (and the UM-LT export rules); do not pass them by
   editing the unit ad hoc.
2. **Collector secret**: install the root-owned `0640 root:sboxweb`
   `/etc/singbox-monitor/service-api.secret` (one line, no trailing content issues).
   Confirm `/api/v1/session` still 200 and after restart the snapshot shows
   `api_status: CONNECTED`, `batch_count > 0`, `stale: false` (this is a real
   connection to the loopback `service.api` on `127.0.0.1:9091`; sing-box itself is
   not reconfigured and `singbox_api DISABLED` stays). **Do not accept on `api_status`
   alone:** the lab rehearsal saw the first snapshot after restart report
   `api_status:"CONNECTED"`, `stale:false`, `web_status:"HEALTHY"` with
   `batch_count:0` before the first collector poll. Require `batch_count > 0` and a
   fresh `last_success_at` after at least one poll interval; the 60-minute active soak
   (§6.6) is the real bar.
3. **Management plane (optional)**: start `sbox-cm.socket` (root) so the existing
   read path reaches `/run/sbox-cm/sbox-cm.sock`; `management_active` becomes true only
   through the reviewed activate flow. Until then management reads stay closed.
4. **P6 authority (optional)**: publish the root-owned artifact/Windows release/quality
   recipient with the existing Python publisher (`p6_distribution.publish`,
   `publish-quality-windows.py`) — never by copying files into the server's paths.
5. **Probe plane (optional)**: placing a reviewed target document at
   `/etc/singbox-monitor/probe-targets.json` arms the probe scheduler (persists across
   restarts until the file is removed). Absent = DARK.
6. **Health/Soak bar before declaring the switch complete**: the active 60-minute soak
   (Checkpoint D evidence, `651d12e8` re-run: 60.00 min / 18/18) and a healthy
   post-switch observation; watch `history_code`/`web_status`/`probe`/incident
   runtime fields for null/unavailable vs healthy.

Switch-back: remove `service-api.secret` (collector returns to degraded/no-token),
remove the probe target file, `systemctl restart singbox-monitor`, or roll back with
the installer. The data root and Python runtime remain in place (do not delete the
Python runtime during the B3 window).

## 7. What is verified and what is not

Verified in real CI (see checkpoint §29 for runs/artifacts):
- real systemd unit start/stop/restart as sboxweb with the DARK HTTP/disk suite
  (session, login, snapshot, SSE, timeline, all eight P6 routes closed, static bytes);
- the opt-in switch **mechanics** rehearsed on the installed unit in the disposable CI
  lab (§29.11): file-based secret makes the launcher add `--secret-file` while the token
  value is absent from argv and the process environment (`BOX_API_SECRET` absent); the
  reviewed production probe target document arms the probe scheduler (1 completed,
  accepted cycle; persists across restart) and its removal returns to DARK; the real
  default switch, real collector CONNECTED/batch_count>0 through the unit, management
  plane, P6 authority, traffic-export/journal and the post-switch 60-minute soak remain
  NOT RUN;
- real installer refusals (non-root, unpublished, bad digest not executed, dev
  manifest, tampered static, absent upgrade, downgrade, unmanaged unit without the
  cutover flag, cutover flag without a unit); explicit Python → Go cutover of the REAL
  monitor-v2 Python runtime active as an unmanaged systemd unit (its history DB schema 5
  is adopted by Go: same inode, integrity ok, samples kept, auth/access byte-identical);
  install, upgrade, automatic restore after a failed file-install phase AND after a
  failed start phase (broken launcher), manual rollback restoring the previous release's
  own launcher / static / unit copies, rollback refusing a previous slot whose binary
  digest does not match `state.previous.sha256` (N1 guard), rc.N → final accepted,
  final → rc.N refused, uninstall/purge — with release-class artifacts built from the
  checkout and real Python-oracle credentials;
- tag-triggered rc.1 publication and both release identities (see §2);
- not run: a real production/staging host install (the Python → Go cutover is proven
  only in the disposable CI lab with the real monitor-v2 runtime and synthetic traffic),
  actual P6/quality publication through the unit, traffic-export/journal opt-in, the
  default switch itself, and the symlink/tamper cases a compromised root could create on
  a host (out of the installer's threat model: it runs as root).

- Failure injection granularity (honest): the drill injects a failure at the first
  file-install step and a failure at the start phase; it does not separately inject a
  failure at each intermediate install_static / install_binary / install_unit step or
  a start-fails-but-binary-is-right health-probe timeout. Those paths share the same
  guarded `apply_release_files && start_unit && wait_healthy` condition and the same
  pending-restore code.
- `release-notes.sh` / `build-release.sh` regressions found by the B3-H review are
  covered by `tests/test-release-binding.sh` (native engine target recorded as
  version_executed; rendered notes contain no over-escaped backticks), run in
  `shell-tests`.

- B3-H re-review N1 (MINOR) hardening: if an upgrade gets as far as starting the new
  release and then fails while rotating the rollback slot or writing the state file, the
  installer restores the running previous release and tries to reconcile `state.json`
  to `previous: null` (the slot now holds the running release's own copy). If that
  write also fails, `rollback` compares the saved slot binary's SHA-256 with
  `state.previous.sha256` and **refuses** when they differ ("the rollback slot is
  inconsistent ... refusing to install the wrong version") instead of installing an
  unexpected release under the old name. The drill corrupts the slot on purpose and
  asserts that refusal leaves the running release and state untouched. No data is
  lost; recovery is to re-run an upgrade or install the wanted release to rebuild the
  slot.
- The lab now performs 41 checks (all eight P6 routes + the probes token) and its pass
  messages say so; the reports (`monitor-systemd-http.json` `checks` count, `failures: 0`)
  remain authoritative.
